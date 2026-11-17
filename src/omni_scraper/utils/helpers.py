import hashlib
import re
from typing import Dict, List
from urllib.parse import urljoin, urlparse, urldefrag

EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")

LEAK_PATTERNS = {
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{36,255}\b"),
    "slack_token": re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,128}\b"),
    "slack_webhook": re.compile(
        r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"
    ),
    "private_key_header": re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
    ),
    "jwt_token": re.compile(
        r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
    ),
    "credential_combo": re.compile(
        r"\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z]{2,}:[^\s:<>{}\"']{6,64}\b"
    ),
}


def mask_secret(value: str) -> str:
    """Mask sensitive secrets or combo lines for safe forensic reporting."""
    if not value:
        return value
    if ":" in value and "@" in value.split(":", 1)[0]:
        user_part = value.split(":", 1)[0]
        local, _, domain = user_part.partition("@")
        masked_local = (local[:2] + "***") if len(local) > 2 else "***"
        return f"{masked_local}@{domain}:[REDACTED]"
    if "@" in value and " " not in value:
        local, _, domain = value.partition("@")
        masked_local = (local[:2] + "***") if len(local) > 2 else "***"
        return f"{masked_local}@{domain}"
    if len(value) <= 8:
        return "***"
    return f"{value[:4]}...{value[-4:]}"


def extract_emails(text: str, redact: bool = False) -> List[str]:
    if not text:
        return []
    found = sorted(set(EMAIL_RE.findall(text)))
    if redact:
        return [mask_secret(e) for e in found]
    return found


def extract_leaks(text: str, redact: bool = True) -> Dict[str, List[str]]:
    """Scan page text for exposed credentials, cloud keys, tokens, and combo dumps."""
    if not text:
        return {}
    findings: Dict[str, List[str]] = {}
    for kind, pattern in LEAK_PATTERNS.items():
        matches = sorted(set(pattern.findall(text)))
        if matches:
            if kind == "private_key_header":
                findings[kind] = matches
            else:
                findings[kind] = [mask_secret(m) if redact else m for m in matches[:25]]
    return findings


def sha256_text(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8", errors="ignore")).hexdigest()


def normalize_url(base: str, link: str):
    try:
        joined = urljoin(base, link)
        clean, _ = urldefrag(joined)
        parsed = urlparse(clean)
        if parsed.scheme not in ("http", "https"):
            return None
        return clean
    except Exception:
        return None


def is_onion(url: str) -> bool:
    try:
        parsed = urlparse(url)
        return bool(parsed.hostname and parsed.hostname.lower().endswith(".onion"))
    except Exception:
        return False


def same_origin_or_onion(seed_url: str, candidate_url: str, use_tor: bool = True) -> bool:
    """Allow .onion links in Tor mode, or same-host links when crawling clearnet."""
    if not candidate_url:
        return False
    if use_tor and is_onion(candidate_url):
        return True
    try:
        seed_host = (urlparse(seed_url).hostname or "").lower()
        cand_host = (urlparse(candidate_url).hostname or "").lower()
        return bool(seed_host and cand_host and seed_host == cand_host)
    except Exception:
        return False
