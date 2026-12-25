import hashlib
from typing import Dict, List
from urllib.parse import urldefrag, urljoin, urlparse

from ..modules.pii_secret_scanner import (
    EMAIL_RE,
    SECRET_PATTERNS,
    mask_sensitive,
    scan_text_for_exposure,
)

# Preserved backward-compatible LEAK_PATTERNS mapping
LEAK_PATTERNS = {k: v["regex"] for k, v in SECRET_PATTERNS.items()}


def mask_secret(value: str) -> str:
    """Mask sensitive secrets or combo lines for safe forensic reporting."""
    return mask_sensitive(value)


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
    report = scan_text_for_exposure(text, redact=redact)
    return report["leak_indicators"]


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
