"""Zero-knowledge k-anonymity password breach checker (HIBP Pwned Passwords Range API) + strength analyzer."""

from __future__ import annotations

import hashlib
import math
import re
from typing import Any, Dict, List, Optional

import httpx

from ..config.settings import config
from ..core.resilience import CircuitBreakerRegistry, SingleFlightCache, async_retry
from ..utils.logger import setup_logger

logger = setup_logger(__name__)

COMMON_PATTERNS = (
    "password",
    "qwerty",
    "123456",
    "admin",
    "welcome",
    "letmein",
    "moniepoint",
    "iloveyou",
    "passw0rd",
)


def analyze_password_strength(password: str) -> Dict[str, Any]:
    """Evaluate password strength offline without persisting or logging the plaintext."""
    if not password:
        return {"score": 0, "rating": "empty", "entropy_bits": 0.0, "warnings": ["Password is empty"]}

    charset = 0
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))
    if has_lower:
        charset += 26
    if has_upper:
        charset += 26
    if has_digit:
        charset += 10
    if has_symbol:
        charset += 32

    entropy_bits = round(len(password) * math.log2(max(charset, 1)), 1)
    warnings: List[str] = []
    if len(password) < 12:
        warnings.append("Shorter than 12 characters; NIST SP 800-63B recommends 12–16+ characters.")
    if not (has_lower and has_upper and has_digit):
        warnings.append("Low character-class diversity.")
    lower = password.lower()
    if any(pat in lower for pat in COMMON_PATTERNS):
        warnings.append("Contains a high-frequency dictionary or keyboard pattern.")
    if re.search(r"(19|20)\d{2}", password):
        warnings.append("Contains a predictable year pattern.")
    if len(set(password)) <= max(3, len(password) // 3):
        warnings.append("High character repetition reduces effective entropy.")

    score = min(100, int(entropy_bits * 1.15))
    score = max(0, score - len(warnings) * 18)
    rating = (
        "strong"
        if score >= 75 and len(password) >= 12
        else "moderate"
        if score >= 45
        else "weak"
    )
    return {
        "length": len(password),
        "entropy_bits": entropy_bits,
        "score": score,
        "rating": rating,
        "classes": {
            "lowercase": has_lower,
            "uppercase": has_upper,
            "digits": has_digit,
            "symbols": has_symbol,
        },
        "warnings": warnings,
    }


def sha1_hex_upper(secret: str) -> str:
    return hashlib.sha1(secret.encode("utf-8")).hexdigest().upper()


class PasswordExposureChecker:
    """
    Checks password breach exposure via HIBP Pwned Passwords k-anonymity API.
    ONLY the 5-character SHA-1 prefix is transmitted (with Add-Padding: true).
    Plaintext passwords are NEVER logged, cached, or stored.
    """

    def __init__(
        self,
        cache: Optional[SingleFlightCache] = None,
        circuits: Optional[CircuitBreakerRegistry] = None,
        base_url: Optional[str] = None,
    ):
        self.base_url = (
            base_url
            or config.get("hibp.pwned_passwords_url")
            or "https://api.pwnedpasswords.com/range"
        ).rstrip("/")
        self.cache = cache or SingleFlightCache(default_ttl=3600)
        self.circuits = circuits or CircuitBreakerRegistry()
        self.timeout = float(config.get("resilience.http_timeout_seconds", 12))

    async def fetch_range_prefix(self, sha1_prefix: str) -> Dict[str, int]:
        """Fetch suffix->count map for a 5-hex SHA-1 prefix with k-anonymity padding."""
        prefix = (sha1_prefix or "").strip().upper()
        if not re.fullmatch(r"[0-9A-F]{5}", prefix):
            raise ValueError("sha1_prefix must be exactly 5 hexadecimal characters.")

        cache_key = f"hibp_range:{prefix}"

        async def _load() -> Dict[str, int]:
            cb = self.circuits.get("hibp_passwords")

            async def _request() -> str:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"{self.base_url}/{prefix}",
                        headers={
                            "User-Agent": "OmniScraper/1.0",
                            "Add-Padding": "true",
                        },
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        raise RuntimeError(f"Pwned Passwords API returned HTTP {resp.status_code}")
                    return resp.text

            body = await cb.call(
                lambda: async_retry(
                    _request,
                    max_retries=2,
                    retry_if=lambda e: isinstance(e, (httpx.HTTPError, httpx.TimeoutException)),
                )
            )
            mapping: Dict[str, int] = {}
            for line in body.splitlines():
                if ":" not in line:
                    continue
                suffix, _, count_str = line.partition(":")
                try:
                    cnt = int(count_str.strip())
                except ValueError:
                    continue
                if cnt > 0:
                    mapping[suffix.strip().upper()] = cnt
            return mapping

        mapping, _ = await self.cache.get_or_load(cache_key, _load, ttl=3600)
        return mapping

    async def check_password(self, password: str) -> Dict[str, Any]:
        """Hash password locally, query k-anonymity range, and return exposure + strength report."""
        if not password:
            raise ValueError("Password is required.")
        digest = sha1_hex_upper(password)
        prefix, suffix = digest[:5], digest[5:]
        strength = analyze_password_strength(password)
        try:
            range_map = await self.fetch_range_prefix(prefix)
            breach_count = range_map.get(suffix, 0)
            pwned = breach_count > 0
            status = "verified"
            error = None
        except Exception as exc:
            logger.warning(f"k-Anonymity range lookup degraded: {exc}")
            breach_count = 0
            pwned = False
            status = "unavailable"
            error = str(exc)

        severity = (
            "critical"
            if breach_count >= 100
            else "high"
            if pwned
            else "medium"
            if strength["rating"] == "weak"
            else "info"
        )
        return {
            "mode": "k_anonymity_sha1_prefix",
            "sha1_prefix_sent": prefix,
            "plaintext_transmitted": False,
            "pwned": pwned,
            "breach_count": breach_count,
            "severity": severity,
            "lookup_status": status,
            "error": error,
            "strength": strength,
            "recommendation": (
                "Rotate this password immediately everywhere it is reused and enable phishing-resistant MFA (FIDO2/Passkeys)."
                if pwned
                else "Not observed in Pwned Passwords corpus; use a unique 16+ char passphrase in a password manager."
                if status == "verified"
                else "Upstream Pwned Passwords API unreachable; rely on strength metrics and retry shortly."
            ),
        }

    async def check_sha1_hash(self, sha1_hash: str) -> Dict[str, Any]:
        """Check an already client-side hashed SHA-1 (zero plaintext sent to backend)."""
        clean = (sha1_hash or "").strip().upper()
        if not re.fullmatch(r"[0-9A-F]{40}", clean):
            raise ValueError("sha1_hash must be a 40-character hexadecimal SHA-1 digest.")
        prefix, suffix = clean[:5], clean[5:]
        range_map = await self.fetch_range_prefix(prefix)
        breach_count = range_map.get(suffix, 0)
        return {
            "mode": "client_side_k_anonymity",
            "sha1_prefix_sent": prefix,
            "plaintext_transmitted": False,
            "pwned": breach_count > 0,
            "breach_count": breach_count,
            "severity": "critical" if breach_count >= 100 else "high" if breach_count > 0 else "info",
            "lookup_status": "verified",
        }
