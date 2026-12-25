"""Defense-in-depth security controls: SSRF guard, scrypt auth, signed tokens, DNS TXT verification, log scrubbing."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import socket
import time
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urljoin, urlparse

import dns.resolver
import httpx

from ..config.settings import config

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "169.254.169.254",
    "0.0.0.0",
    "::1",
}

BLOCKED_SUFFIXES = (
    ".local",
    ".internal",
    ".localhost",
    ".lan",
    ".home.arpa",
    ".corp",
)

DOMAIN_RE = re.compile(
    r"^(?=.{3,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)

SENSITIVE_LOG_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._\-]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(x-api-key|api[_-]?key|password|secret|token)(\s*[:=]\s*['\"]?)([^\s'\",;}{]+)"), r"\1\2[REDACTED]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,255}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"), "[REDACTED_STRIPE_KEY]"),
    (re.compile(r"\bomni_live_[a-f0-9]{16,}\b"), "[REDACTED_OMNI_KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
]


class SSRFError(ValueError):
    """Raised when a URL or IP fails public-routable SSRF validation."""


def scrub_sensitive_text(text: str) -> str:
    """Scrub credentials, bearer tokens, and keys from log messages."""
    if not text:
        return text
    cleaned = text
    for pattern, repl in SENSITIVE_LOG_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    return cleaned


def is_private_or_reserved_ip(ip_str: str) -> bool:
    """Return True if IP is RFC1918, loopback, link-local, CGNAT, multicast, or reserved."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return True
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or (isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in ipaddress.ip_network("100.64.0.0/10"))
    )


def validate_public_ip(ip_str: str) -> str:
    """Validate that an IP address is syntactically valid and globally routable."""
    candidate = (ip_str or "").strip()
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError as exc:
        raise SSRFError(f"Invalid IP address: {candidate!r}") from exc
    if is_private_or_reserved_ip(str(ip_obj)):
        raise SSRFError(
            f"Blocked non-public IP address ({ip_obj}): private, loopback, and metadata IPs are forbidden."
        )
    return str(ip_obj)


def validate_domain(domain: str) -> str:
    """Normalize and validate an external domain name."""
    cleaned = (domain or "").strip().lower().rstrip(".")
    if cleaned.startswith(("http://", "https://")):
        cleaned = (urlparse(cleaned).hostname or "").lower().rstrip(".")
    if not cleaned or cleaned in BLOCKED_HOSTNAMES or cleaned.endswith(BLOCKED_SUFFIXES):
        raise SSRFError(f"Blocked or internal hostname: {cleaned!r}")
    if not DOMAIN_RE.match(cleaned):
        raise ValueError(f"Invalid domain name: {domain!r}")
    return cleaned


def validate_public_url(
    url: str,
    *,
    allow_onion: bool = False,
    resolve_dns: bool = False,
) -> str:
    """Validate an outbound URL against SSRF to internal/loopback/metadata endpoints."""
    raw = (url or "").strip()
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        raise SSRFError(f"Unsupported URL scheme {parsed.scheme!r}; only http and https are allowed.")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise SSRFError("URL must contain a valid hostname.")

    if host.endswith(".onion"):
        if not allow_onion:
            raise SSRFError("Hidden .onion URLs require Tor mode (`use_tor=True`).")
        return raw

    if host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_SUFFIXES):
        raise SSRFError(f"SSRF Guard blocked internal/metadata host: {host}")

    # Direct IP literal check (keep SSRFError outside ValueError catch!)
    ip_obj = None
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None
    if ip_obj is not None and is_private_or_reserved_ip(host):
        raise SSRFError(f"SSRF Guard blocked private/reserved IP URL: {host}")

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
            for info in infos:
                resolved_ip = info[4][0]
                if is_private_or_reserved_ip(resolved_ip):
                    raise SSRFError(
                        f"SSRF Guard blocked {host}: resolves to non-public IP {resolved_ip}"
                    )
        except SSRFError:
            raise
        except OSError:
            # Unresolvable host will fail cleanly during fetch
            pass

    return raw


async def safe_httpx_get(
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 8.0,
    max_redirects: int = 3,
    allow_onion: bool = False,
    resolve_dns: bool = True,
) -> httpx.Response:
    """
    SSRF-safe HTTP GET that disables blind redirects and validates EVERY redirect hop
    (including resolved DNS IPs) before following, preventing 302 -> 169.254.169.254 bypasses.
    """
    current_url = validate_public_url(url, allow_onion=allow_onion, resolve_dns=resolve_dns)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        for _ in range(max_redirects + 1):
            resp = await client.get(current_url, headers=headers)
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("location")
                if not loc:
                    return resp
                next_url = urljoin(current_url, loc.strip())
                current_url = validate_public_url(
                    next_url, allow_onion=allow_onion, resolve_dns=resolve_dns
                )
                continue
            return resp
    raise SSRFError(f"Blocked request: exceeded maximum safe redirects ({max_redirects}).")


# --- Signed Per-Browser Anonymous Workspace Cookie (Prevents Cross-User Data Bleed) ---

def create_anon_workspace_cookie(
    workspace_id: Optional[str] = None, *, secret_key: Optional[str] = None
) -> Tuple[str, str]:
    """Create an HMAC-signed anonymous workspace ID cookie. Returns (workspace_id, cookie_value)."""
    ws_id = workspace_id or f"anon_{secrets.token_hex(12)}"
    key = (secret_key or config.get("platform.secret_key") or "dev-fallback-key").encode("utf-8")
    sig = _b64u_encode(hmac.new(key, ws_id.encode("ascii"), hashlib.sha256).digest())
    return ws_id, f"{ws_id}.{sig}"


def verify_anon_workspace_cookie(
    cookie_value: Optional[str], *, secret_key: Optional[str] = None
) -> Optional[str]:
    """Verify HMAC signature on an anonymous workspace cookie; returns workspace_id or None."""
    if not cookie_value or "." not in cookie_value:
        return None
    ws_id, _, sig = cookie_value.strip().partition(".")
    if not ws_id.startswith("anon_") or len(ws_id) > 40:
        return None
    key = (secret_key or config.get("platform.secret_key") or "dev-fallback-key").encode("utf-8")
    expected = _b64u_encode(hmac.new(key, ws_id.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(expected, sig):
        return None
    return ws_id


# --- Password Hashing (stdlib scrypt — salted, memory-hard, zero native build friction) ---

def hash_password(password: str) -> str:
    """Hash a user account password using salted scrypt."""
    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    salt = secrets.token_bytes(16)
    n, r, p = 16384, 8, 1
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32)
    return (
        f"scrypt${n}${r}${p}$"
        f"{base64.b64encode(salt).decode('ascii')}$"
        f"{base64.b64encode(derived).decode('ascii')}"
    )


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored scrypt hash in constant time."""
    try:
        algo, n_s, r_s, p_s, salt_b64, dk_b64 = stored_hash.split("$")
        if algo != "scrypt":
            return False
        salt = base64.b64decode(salt_b64.encode("ascii"))
        expected = base64.b64decode(dk_b64.encode("ascii"))
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


# --- Short-Lived Signed Access Tokens (HMAC-SHA256 JWT-compatible) ---

def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + pad).encode("ascii"))


def create_access_token(
    *,
    user_id: str,
    email: str,
    org_id: str,
    role: str = "individual",
    ttl_seconds: Optional[int] = None,
    secret_key: Optional[str] = None,
) -> Tuple[str, str, int]:
    """Create a short-lived signed access token. Returns (token, jti, exp)."""
    key = (secret_key or config.get("platform.secret_key") or "dev-fallback-key").encode("utf-8")
    ttl = int(ttl_seconds or config.get("platform.session_ttl_seconds", 3600))
    now = int(time.time())
    exp = now + ttl
    jti = secrets.token_hex(16)
    header = _b64u_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64u_encode(
        json.dumps(
            {
                "sub": user_id,
                "email": email,
                "org_id": org_id,
                "role": role,
                "jti": jti,
                "iat": now,
                "exp": exp,
            },
            separators=(",", ":"),
        ).encode()
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = _b64u_encode(hmac.new(key, signing_input, hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}", jti, exp


def verify_access_token(
    token: str,
    *,
    secret_key: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Verify HMAC signature and expiry of an access token."""
    try:
        parts = token.strip().split(".")
        if len(parts) != 3:
            return None
        header_b64, payload_b64, sig_b64 = parts
        key = (secret_key or config.get("platform.secret_key") or "dev-fallback-key").encode("utf-8")
        expected_sig = _b64u_encode(
            hmac.new(key, f"{header_b64}.{payload_b64}".encode("ascii"), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(expected_sig, sig_b64):
            return None
        payload = json.loads(_b64u_decode(payload_b64).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


def generate_api_key() -> Tuple[str, str, str]:
    """Generate an organization API key. Returns (plaintext_once, prefix, sha256_hash)."""
    raw = f"omni_live_{secrets.token_hex(24)}"
    prefix = raw[:16]
    return raw, prefix, hash_api_key(raw)


def hash_api_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


# --- Organization Domain Ownership Verification (DNS TXT Challenge) ---

def generate_domain_challenge(domain: str) -> Tuple[str, str]:
    """Create a DNS TXT verification token for authorized org-wide scanning."""
    clean_domain = validate_domain(domain)
    token = f"omni-scraper-verify={secrets.token_hex(16)}"
    return clean_domain, token


def verify_domain_txt(domain: str, expected_token: str, timeout: float = 4.0) -> Tuple[bool, str]:
    """Check whether expected_token exists in TXT records on domain or _omni-verify.<domain>."""
    clean_domain = validate_domain(domain)
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    checked_hosts = [clean_domain, f"_omni-verify.{clean_domain}"]
    for host in checked_hosts:
        try:
            answers = resolver.resolve(host, "TXT")
            for rdata in answers:
                txt = "".join(
                    part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part)
                    for part in rdata.strings
                )
                if expected_token in txt:
                    return True, f"Verified via DNS TXT on {host}"
        except Exception:
            continue
    return False, (
        f"TXT record containing '{expected_token}' not found on "
        f"{clean_domain} or _omni-verify.{clean_domain}"
    )
