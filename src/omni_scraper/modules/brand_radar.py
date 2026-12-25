"""Brand Protection, Typosquatting, Homoglyph & Lookalike Domain Radar."""

from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Optional, Tuple

import dns.resolver

from ..core.resilience import SingleFlightCache
from ..core.security import validate_domain

COMBOSQUAT_AFFIXES = (
    "login",
    "verify",
    "support",
    "security",
    "portal",
    "pay",
    "auth",
    "help",
    "account",
    "secure",
)

ALT_TLDS = ("net", "org", "co", "io", "app", "xyz", "online", "site", "info")

HOMOGLYPH_SWAPS = (
    ("m", "rn"),
    ("rn", "m"),
    ("w", "vv"),
    ("l", "1"),
    ("o", "0"),
    ("i", "l"),
    ("a", "e"),
)


def generate_lookalike_candidates(domain: str, max_candidates: int = 45) -> List[Tuple[str, str]]:
    """Generate prioritized typosquatting, homoglyph, combosquatting, and TLD-swap candidates."""
    clean = validate_domain(domain)
    parts = clean.split(".")
    if len(parts) < 2:
        return []
    label = parts[0]
    tld = ".".join(parts[1:])

    candidates: List[Tuple[str, str]] = []
    seen = {clean}

    def _add(cand: str, kind: str) -> None:
        cand = cand.lower().strip(".")
        if cand not in seen and len(cand) <= 253 and ".." not in cand:
            seen.add(cand)
            candidates.append((cand, kind))

    # 1. High-risk phishing combosquatting (highest priority for brands!)
    for affix in COMBOSQUAT_AFFIXES:
        _add(f"{label}-{affix}.{tld}", "combosquatting")
        _add(f"{affix}-{label}.{tld}", "combosquatting")

    # 2. TLD swaps
    for alt in ALT_TLDS:
        if alt != tld:
            _add(f"{label}.{alt}", "tld_swap")

    # 3. Homoglyph / visual swaps
    for src, dst in HOMOGLYPH_SWAPS:
        if src in label:
            _add(f"{label.replace(src, dst, 1)}.{tld}", "homoglyph")

    # 4. Character omission
    if len(label) >= 4:
        for i in range(len(label)):
            omitted = label[:i] + label[i + 1:]
            if len(omitted) >= 3:
                _add(f"{omitted}.{tld}", "omission")

    # 5. Adjacent transposition
    if len(label) >= 4:
        for i in range(len(label) - 1):
            if label[i] != label[i + 1]:
                swapped = label[:i] + label[i + 1] + label[i] + label[i + 2:]
                _add(f"{swapped}.{tld}", "transposition")

    # 6. Double-letter typo
    if len(label) >= 3:
        for i in range(min(len(label), 6)):
            doubled = label[:i] + label[i] + label[i:]
            _add(f"{doubled}.{tld}", "repetition")

    return candidates[: max(5, min(120, max_candidates))]


def _probe_domain_sync(candidate: str, timeout: float = 2.0) -> Dict[str, Any]:
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    ips: List[str] = []
    mx: List[str] = []
    try:
        ips = sorted(str(r) for r in resolver.resolve(candidate, "A"))
    except Exception:
        pass
    try:
        mx = sorted(str(r.exchange).rstrip(".") for r in resolver.resolve(candidate, "MX"))
    except Exception:
        pass
    return {"domain": candidate, "registered": bool(ips or mx), "a_records": ips, "mx_records": mx}


class BrandRadar:
    """Detects live typosquatting, homoglyph, and phishing-ready MX lookalike domains."""

    def __init__(self, cache: Optional[SingleFlightCache] = None):
        self.cache = cache or SingleFlightCache(default_ttl=900)

    async def scan_brand(
        self,
        domain: str,
        *,
        max_candidates: int = 35,
        concurrency: int = 10,
    ) -> Dict[str, Any]:
        clean = validate_domain(domain)
        cache_key = f"brand_radar:{clean}:{max_candidates}"

        async def _load() -> Dict[str, Any]:
            candidates = generate_lookalike_candidates(clean, max_candidates=max_candidates)
            sem = asyncio.Semaphore(max(2, min(20, concurrency)))

            async def _check(cand: str, kind: str) -> Dict[str, Any]:
                async with sem:
                    probe = await asyncio.to_thread(_probe_domain_sync, cand, 2.0)
                    probe["technique"] = kind
                    return probe

            probed = await asyncio.gather(*[_check(c, k) for c, k in candidates])
            live = [p for p in probed if p["registered"]]

            findings: List[Dict[str, Any]] = []
            for item in live:
                has_mx = bool(item["mx_records"])
                sev = "high" if has_mx else "medium"
                title = (
                    f"Phishing-Ready Brand Lookalike Domain with Active MX: {item['domain']}"
                    if has_mx
                    else f"Active Brand Lookalike Domain ({item['technique']}): {item['domain']}"
                )
                findings.append(
                    {
                        "collector": "brand_radar",
                        "category": "brand_impersonation",
                        "severity": sev,
                        "title": title,
                        "entity_type": "lookalike_domain",
                        "normalized_value": item["domain"],
                        "source_url": f"https://crt.sh/?q={item['domain']}",
                        "confidence": "verified",
                        "evidence": {
                            "target_brand": clean,
                            "technique": item["technique"],
                            "a_records": item["a_records"],
                            "mx_records": item["mx_records"],
                            "mail_capable": has_mx,
                        },
                    }
                )

            return {
                "brand_domain": clean,
                "candidates_checked": len(candidates),
                "live_lookalikes_count": len(live),
                "mail_capable_lookalikes": sum(1 for x in live if x["mx_records"]),
                "live_lookalikes": live,
                "findings": findings,
            }

        data, hit = await self.cache.get_or_load(cache_key, _load, ttl=900)
        out = dict(data)
        out["cache_hit"] = hit
        return out
