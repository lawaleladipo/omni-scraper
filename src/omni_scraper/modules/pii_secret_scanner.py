"""Comprehensive Secret, Credential & PII Leak Scanner with Luhn validation, Shannon entropy, and redaction."""

from __future__ import annotations

import math
import re
from typing import Any, Dict, List

SECRET_PATTERNS: Dict[str, Dict[str, Any]] = {
    "aws_access_key": {
        "regex": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "severity": "critical",
        "category": "secret",
        "title": "Exposed AWS Access Key ID",
    },
    "gcp_api_key": {
        "regex": re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        "severity": "high",
        "category": "secret",
        "title": "Exposed Google Cloud / Firebase API Key",
    },
    "github_token": {
        "regex": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"),
        "severity": "critical",
        "category": "secret",
        "title": "Exposed GitHub Personal Access Token",
    },
    "gitlab_token": {
        "regex": re.compile(r"\bglpat-[A-Za-z0-9\-_]{20,64}\b"),
        "severity": "critical",
        "category": "secret",
        "title": "Exposed GitLab Personal Access Token",
    },
    "slack_token": {
        "regex": re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,128}\b"),
        "severity": "high",
        "category": "secret",
        "title": "Exposed Slack API Token",
    },
    "slack_webhook": {
        "regex": re.compile(
            r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"
        ),
        "severity": "medium",
        "category": "secret",
        "title": "Exposed Slack Incoming Webhook URL",
    },
    "stripe_live_key": {
        "regex": re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{20,99}\b"),
        "severity": "critical",
        "category": "secret",
        "title": "Exposed Stripe Live Secret Key",
    },
    "openai_api_key": {
        "regex": re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9\-_]{32,128}\b"),
        "severity": "high",
        "category": "secret",
        "title": "Exposed OpenAI API Key",
    },
    "anthropic_api_key": {
        "regex": re.compile(r"\bsk-ant-api[0-9]{2}-[A-Za-z0-9\-_]{32,128}\b"),
        "severity": "high",
        "category": "secret",
        "title": "Exposed Anthropic API Key",
    },
    "sendgrid_api_key": {
        "regex": re.compile(r"\bSG\.[A-Za-z0-9\-_]{20,}\.[A-Za-z0-9\-_]{20,}\b"),
        "severity": "high",
        "category": "secret",
        "title": "Exposed SendGrid API Key",
    },
    "npm_token": {
        "regex": re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
        "severity": "high",
        "category": "secret",
        "title": "Exposed npm Registry Token",
    },
    "pypi_token": {
        "regex": re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{30,}\b"),
        "severity": "high",
        "category": "secret",
        "title": "Exposed PyPI API Token",
    },
    "private_key_header": {
        "regex": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        "severity": "critical",
        "category": "secret",
        "title": "Exposed Cryptographic Private Key Block",
    },
    "jwt_token": {
        "regex": re.compile(
            r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
        ),
        "severity": "medium",
        "category": "secret",
        "title": "Exposed JSON Web Token (JWT)",
    },
    "database_uri_with_creds": {
        "regex": re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]{2,64}:[^@\s]{4,128}@[^\s'\"<>]+"
        ),
        "severity": "critical",
        "category": "credential",
        "title": "Exposed Database Connection URI with Embedded Password",
    },
    "credential_combo": {
        "regex": re.compile(
            r"\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z]{2,}:[^\s:<>{}\"']{6,64}\b"
        ),
        "severity": "critical",
        "category": "credential",
        "title": "Exposed Email:Password Credential Combo",
    },
}

EMAIL_RE = re.compile(r"\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]{2,}\b")
PHONE_RE = re.compile(
    r"(?<!\w)(?:\+[1-9]\d{0,2}[\s.-]?(?:\(?\d{2,4}\)?[\s.-]?){2,4}\d{2,4})(?!\w)"
)
CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
US_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
LABELED_GOV_ID_RE = re.compile(r"(?i)\b(?:nin|bvn|national[_\s-]?id)\s*[:=#-]?\s*(\d{11})\b")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
ETH_ADDR_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
BTC_ADDR_RE = re.compile(r"\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(value)
    return round(
        -sum((count / length) * math.log2(count / length) for count in freq.values()),
        2,
    )


def luhn_valid(digits: str) -> bool:
    """Validate payment card candidate using the Luhn checksum."""
    clean = re.sub(r"\D", "", digits)
    if not (13 <= len(clean) <= 19) or len(set(clean)) == 1:
        return False
    total = 0
    reverse = clean[::-1]
    for idx, ch in enumerate(reverse):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def mask_sensitive(value: str, kind: str = "generic") -> str:
    """Mask PII, emails, credentials, and secrets safely for reports & UI."""
    if not value:
        return value
    if kind == "private_key_header":
        return value
    if kind == "database_uri_with_creds" or "://" in value and "@" in value:
        scheme, _, rest = value.partition("://")
        creds, _, host_part = rest.rpartition("@")
        user, _, _ = creds.partition(":")
        return f"{scheme}://{user[:2]}***:[REDACTED]@{host_part}"
    if ":" in value and "@" in value.split(":", 1)[0]:
        user_part = value.split(":", 1)[0]
        local, _, domain = user_part.partition("@")
        masked_local = (local[:2] + "***") if len(local) > 2 else "***"
        return f"{masked_local}@{domain}:[REDACTED]"
    if "@" in value and " " not in value:
        local, _, domain = value.partition("@")
        masked_local = (local[:2] + "***") if len(local) > 2 else "***"
        return f"{masked_local}@{domain}"
    if kind in ("payment_card", "us_ssn", "gov_id_nin_bvn"):
        digits = re.sub(r"\D", "", value)
        return f"***-***-{digits[-4:]}" if len(digits) >= 4 else "***"
    if kind == "phone_number":
        stripped = value.strip()
        return f"{stripped[:4]}***{stripped[-3:]}" if len(stripped) >= 8 else "***"
    if len(value) <= 8:
        return "***"
    return f"{value[:4]}...{value[-4:]}"


def scan_text_for_exposure(text: str, *, redact: bool = True, max_per_kind: int = 25) -> Dict[str, Any]:
    """
    Scan arbitrary text, paste, log, or document content for leaked secrets, credentials, and PII.
    Returns structured findings + summary counts + legacy flat leak_indicators map.
    """
    if not text:
        return {
            "total_matches": 0,
            "risk_score": 0,
            "severity": "info",
            "findings": [],
            "leak_indicators": {},
            "pii_indicators": {},
        }

    findings: List[Dict[str, Any]] = []
    leak_indicators: Dict[str, List[str]] = {}
    pii_indicators: Dict[str, List[str]] = {}

    # 1. Secrets & Credentials
    for kind, spec in SECRET_PATTERNS.items():
        matches = sorted(set(spec["regex"].findall(text)))[:max_per_kind]
        if not matches:
            continue
        rendered = [
            mask_sensitive(m, kind) if redact and kind != "private_key_header" else m
            for m in matches
        ]
        leak_indicators[kind] = rendered
        for raw, disp in zip(matches, rendered):
            findings.append(
                {
                    "collector": "pii_secret_scanner",
                    "category": spec["category"],
                    "kind": kind,
                    "severity": spec["severity"],
                    "title": spec["title"],
                    "entity_type": kind,
                    "normalized_value": disp,
                    "confidence": "verified",
                    "evidence": {
                        "indicator_type": kind,
                        "sample": disp,
                        "entropy": shannon_entropy(raw),
                        "redacted": redact,
                    },
                }
            )

    # 2. PII: Luhn-verified payment cards
    card_matches: List[str] = []
    for m in CARD_CANDIDATE_RE.findall(text):
        digits = re.sub(r"\D", "", m)
        if digits[0] in ("3", "4", "5", "6") and luhn_valid(digits):
            card_matches.append(digits)
    card_matches = sorted(set(card_matches))[:max_per_kind]
    if card_matches:
        disp_cards = [mask_sensitive(c, "payment_card") if redact else c for c in card_matches]
        pii_indicators["payment_card"] = disp_cards
        for disp in disp_cards:
            findings.append(
                {
                    "collector": "pii_secret_scanner",
                    "category": "pii",
                    "kind": "payment_card",
                    "severity": "critical",
                    "title": "Exposed Luhn-Validated Payment Card Number",
                    "entity_type": "payment_card",
                    "normalized_value": disp,
                    "confidence": "verified",
                    "evidence": {"indicator_type": "payment_card", "sample": disp, "luhn_valid": True},
                }
            )

    # 3. PII: US SSN
    ssn_matches = sorted(set(US_SSN_RE.findall(text)))[:max_per_kind]
    if ssn_matches:
        disp_ssns = [mask_sensitive(s, "us_ssn") if redact else s for s in ssn_matches]
        pii_indicators["us_ssn"] = disp_ssns
        for disp in disp_ssns:
            findings.append(
                {
                    "collector": "pii_secret_scanner",
                    "category": "pii",
                    "kind": "us_ssn",
                    "severity": "high",
                    "title": "Exposed US Social Security Number Pattern",
                    "entity_type": "us_ssn",
                    "normalized_value": disp,
                    "confidence": "possible",
                    "evidence": {"indicator_type": "us_ssn", "sample": disp},
                }
            )

    # 4. PII: Context-labeled NIN / BVN / National ID
    gov_matches = sorted(set(LABELED_GOV_ID_RE.findall(text)))[:max_per_kind]
    if gov_matches:
        disp_gov = [mask_sensitive(g, "gov_id_nin_bvn") if redact else g for g in gov_matches]
        pii_indicators["gov_id_nin_bvn"] = disp_gov
        for disp in disp_gov:
            findings.append(
                {
                    "collector": "pii_secret_scanner",
                    "category": "pii",
                    "kind": "gov_id_nin_bvn",
                    "severity": "high",
                    "title": "Exposed Labeled National ID (NIN/BVN)",
                    "entity_type": "gov_id_nin_bvn",
                    "normalized_value": disp,
                    "confidence": "verified",
                    "evidence": {"indicator_type": "gov_id_nin_bvn", "sample": disp},
                }
            )

    # 5. PII: International Phone Numbers
    phone_matches = sorted(
        set(p.strip() for p in PHONE_RE.findall(text) if len(re.sub(r"\D", "", p)) >= 9)
    )[:max_per_kind]
    if phone_matches:
        disp_phones = [mask_sensitive(p, "phone_number") if redact else p for p in phone_matches]
        pii_indicators["phone_number"] = disp_phones
        findings.append(
            {
                "collector": "pii_secret_scanner",
                "category": "pii",
                "kind": "phone_number",
                "severity": "medium",
                "title": f"Exposed Phone Number(s) ({len(disp_phones)} detected)",
                "entity_type": "phone_number",
                "normalized_value": disp_phones[0],
                "confidence": "verified",
                "evidence": {"count": len(disp_phones), "samples": disp_phones[:10]},
            }
        )

    # 6. PII: Email Addresses
    email_matches = sorted(set(EMAIL_RE.findall(text)))[:max_per_kind]
    if email_matches:
        disp_emails = [mask_sensitive(e, "email") if redact else e for e in email_matches]
        pii_indicators["email"] = disp_emails
        findings.append(
            {
                "collector": "pii_secret_scanner",
                "category": "pii",
                "kind": "email",
                "severity": "low" if len(disp_emails) < 5 else "medium",
                "title": f"Exposed Email Address(es) ({len(disp_emails)} detected)",
                "entity_type": "email",
                "normalized_value": disp_emails[0],
                "confidence": "verified",
                "evidence": {"count": len(disp_emails), "samples": disp_emails[:15]},
            }
        )

    # 7. Financial / Crypto indicators (IBAN, ETH, BTC)
    iban_matches = sorted(set(IBAN_RE.findall(text)))[:max_per_kind]
    if iban_matches:
        disp_ibans = [mask_sensitive(i, "iban") if redact else i for i in iban_matches]
        pii_indicators["iban"] = disp_ibans
        findings.append(
            {
                "collector": "pii_secret_scanner",
                "category": "pii",
                "kind": "iban",
                "severity": "medium",
                "title": f"Exposed IBAN Financial Identifier(s) ({len(disp_ibans)})",
                "entity_type": "iban",
                "normalized_value": disp_ibans[0],
                "confidence": "possible",
                "evidence": {"count": len(disp_ibans), "samples": disp_ibans[:5]},
            }
        )

    crypto = sorted(set(ETH_ADDR_RE.findall(text)) | set(BTC_ADDR_RE.findall(text)))[:max_per_kind]
    if crypto:
        pii_indicators["crypto_wallet"] = crypto
        findings.append(
            {
                "collector": "pii_secret_scanner",
                "category": "intel",
                "kind": "crypto_wallet",
                "severity": "info",
                "title": f"Cryptocurrency Wallet Indicator(s) ({len(crypto)})",
                "entity_type": "crypto_wallet",
                "normalized_value": crypto[0],
                "confidence": "verified",
                "evidence": {"count": len(crypto), "samples": crypto[:10]},
            }
        )

    # Deterministic exposure risk score
    weights = {"critical": 35, "high": 22, "medium": 10, "low": 4, "info": 1}
    raw_score = sum(weights.get(f["severity"], 1) for f in findings)
    risk_score = min(100, raw_score)
    top_sev = (
        "critical"
        if any(f["severity"] == "critical" for f in findings)
        else "high"
        if any(f["severity"] == "high" for f in findings)
        else "medium"
        if any(f["severity"] == "medium" for f in findings)
        else "low"
        if any(f["severity"] == "low" for f in findings)
        else "info"
    )

    return {
        "total_matches": len(findings),
        "risk_score": risk_score,
        "severity": top_sev,
        "findings": findings,
        "leak_indicators": leak_indicators,
        "pii_indicators": pii_indicators,
    }
