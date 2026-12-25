"""Unified Email & Bulk Organization Staff Breach Intelligence Engine."""

from __future__ import annotations

import asyncio
import hashlib
import re
from typing import Any, Dict, List, Optional
from urllib.parse import quote

import httpx

from ..config.settings import config
from ..core.resilience import CircuitBreakerRegistry, SingleFlightCache, async_retry
from ..core.storage import Storage
from ..utils.logger import setup_logger
from .breach_checker import BreachChecker
from .pii_secret_scanner import mask_sensitive

logger = setup_logger(__name__)

EMAIL_VALID_RE = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]{2,}$")


def validate_email(email: str) -> str:
    clean = (email or "").strip().lower()
    if not EMAIL_VALID_RE.match(clean):
        raise ValueError(f"Invalid email address: {email!r}")
    return clean


class LeakIntelligenceEngine:
    """
    Correlates email & staff credential leaks across:
    1. XposedOrNot (free public breach intelligence)
    2. Have I Been Pwned v3 (when HIBP_API_KEY is configured)
    3. Intelligence X (when INTELX_API_KEY is configured)
    4. Omni-Scraper local crawled paste/dark-web leak index
    5. Gravatar passive footprint presence
    """

    def __init__(
        self,
        *,
        storage: Optional[Storage] = None,
        cache: Optional[SingleFlightCache] = None,
        circuits: Optional[CircuitBreakerRegistry] = None,
    ):
        self.storage = storage
        self.cache = cache or SingleFlightCache(default_ttl=600)
        self.circuits = circuits or CircuitBreakerRegistry()
        self.timeout = float(config.get("resilience.http_timeout_seconds", 12))
        self.hibp_key = config.get("hibp.api_key", "")
        self.intelx_key = config.get("intelx.api_key", "")

    async def _query_xposedornot(self, email: str) -> Dict[str, Any]:
        cache_key = f"xon:{email}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("xposedornot")

            async def _req() -> Dict[str, Any]:
                url = f"https://api.xposedornot.com/v1/check-email/{quote(email)}"
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(url, headers={"User-Agent": "OmniScraper/1.0"})
                    if resp.status_code == 404:
                        return {"provider": "xposedornot", "status": "clean", "breaches": []}
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {
                            "provider": "xposedornot",
                            "status": "degraded",
                            "breaches": [],
                            "note": f"HTTP {resp.status_code}",
                        }
                    payload = resp.json()
                    raw_breaches = payload.get("breaches") or []
                    flat: List[str] = []
                    for item in raw_breaches:
                        if isinstance(item, list):
                            flat.extend(str(x) for x in item)
                        elif isinstance(item, str):
                            flat.append(item)
                    return {
                        "provider": "xposedornot",
                        "status": "exposed" if flat else "clean",
                        "breaches": sorted(set(flat)),
                        "source_url": "https://xposedornot.com/",
                    }

            return await cb.call(
                lambda: async_retry(
                    _req,
                    max_retries=1,
                    retry_if=lambda e: isinstance(e, (httpx.HTTPError, httpx.TimeoutException)),
                )
            )

        try:
            data, hit = await self.cache.get_or_load(cache_key, _load, ttl=600)
            data = dict(data)
            data["cache_hit"] = hit
            return data
        except Exception as exc:
            logger.warning(f"XposedOrNot lookup degraded: {exc}")
            return {"provider": "xposedornot", "status": "unavailable", "breaches": [], "error": str(exc)}

    async def _query_hibp_v3(self, email: str) -> Dict[str, Any]:
        if not self.hibp_key:
            return {
                "provider": "hibp_v3",
                "status": "not_configured",
                "breaches": [],
                "note": "Set HIBP_API_KEY in .env to enable HIBP v3 breach & paste telemetry.",
            }
        cache_key = f"hibp3:{email}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("hibp_v3")

            async def _req() -> Dict[str, Any]:
                base = (config.get("hibp.base_url") or "https://haveibeenpwned.com/api/v3").rstrip("/")
                headers = {
                    "hibp-api-key": self.hibp_key,
                    "user-agent": "OmniScraper/1.0",
                }
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"{base}/breachedaccount/{quote(email)}",
                        params={"truncateResponse": "false"},
                        headers=headers,
                    )
                    if resp.status_code == 404:
                        return {"provider": "hibp_v3", "status": "clean", "breaches": []}
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {
                            "provider": "hibp_v3",
                            "status": "degraded",
                            "breaches": [],
                            "note": f"HTTP {resp.status_code}",
                        }
                    items = resp.json() or []
                    normalized = [
                        {
                            "name": b.get("Name"),
                            "domain": b.get("Domain"),
                            "breach_date": b.get("BreachDate"),
                            "data_classes": b.get("DataClasses", []),
                            "is_verified": b.get("IsVerified", True),
                        }
                        for b in items
                    ]
                    return {
                        "provider": "hibp_v3",
                        "status": "exposed" if normalized else "clean",
                        "breaches": normalized,
                        "source_url": "https://haveibeenpwned.com/",
                    }

            return await cb.call(
                lambda: async_retry(
                    _req,
                    max_retries=1,
                    retry_if=lambda e: isinstance(e, (httpx.HTTPError, httpx.TimeoutException)),
                )
            )

        try:
            data, hit = await self.cache.get_or_load(cache_key, _load, ttl=900)
            data = dict(data)
            data["cache_hit"] = hit
            return data
        except Exception as exc:
            logger.warning(f"HIBP v3 lookup degraded: {exc}")
            return {"provider": "hibp_v3", "status": "unavailable", "breaches": [], "error": str(exc)}

    async def _query_intelx(self, email: str) -> Dict[str, Any]:
        if not self.intelx_key:
            return {
                "provider": "intelx",
                "status": "not_configured",
                "records": [],
                "note": "Set INTELX_API_KEY in .env for Intelligence X paste & dark-web records.",
            }
        cache_key = f"intelx:{email}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("intelx")

            async def _req() -> Dict[str, Any]:
                checker = BreachChecker()
                records = await asyncio.to_thread(checker.check_email, email, True)
                return {
                    "provider": "intelx",
                    "status": "exposed" if records else "clean",
                    "records": records,
                    "source_url": "https://intelx.io/",
                }

            return await cb.call(_req)

        try:
            data, hit = await self.cache.get_or_load(cache_key, _load, ttl=900)
            data = dict(data)
            data["cache_hit"] = hit
            return data
        except Exception as exc:
            logger.warning(f"IntelX lookup degraded: {exc}")
            return {"provider": "intelx", "status": "unavailable", "records": [], "error": str(exc)}

    async def _query_gravatar(self, email: str) -> Dict[str, Any]:
        digest = hashlib.sha256(email.encode("utf-8")).hexdigest()
        cache_key = f"gravatar:{digest}"

        async def _load() -> Dict[str, Any]:
            url = f"https://www.gravatar.com/avatar/{digest}?d=404"
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.head(url, headers={"User-Agent": "OmniScraper/1.0"})
                return {
                    "provider": "gravatar",
                    "exists": resp.status_code == 200,
                    "profile_hash": digest,
                    "source_url": f"https://gravatar.com/{digest}" if resp.status_code == 200 else None,
                }

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=1800)
            return dict(data)
        except Exception:
            return {"provider": "gravatar", "exists": False, "profile_hash": digest}

    async def check_email_exposure(self, email: str, *, redact: bool = True) -> Dict[str, Any]:
        """Run parallel multi-source breach & leak intelligence for an email address."""
        clean_email = validate_email(email)
        domain = clean_email.split("@", 1)[1]
        display_email = mask_sensitive(clean_email, "email") if redact else clean_email

        xon_res, hibp_res, intelx_res, gravatar_res = await asyncio.gather(
            self._query_xposedornot(clean_email),
            self._query_hibp_v3(clean_email),
            self._query_intelx(clean_email),
            self._query_gravatar(clean_email),
        )

        local_hits = (
            self.storage.search_crawled_leaks(clean_email, limit=20)
            if self.storage
            else []
        )

        findings: List[Dict[str, Any]] = []
        breach_names: List[str] = []

        for bname in xon_res.get("breaches", []):
            breach_names.append(bname)
        if xon_res.get("breaches"):
            cnt = len(xon_res["breaches"])
            findings.append(
                {
                    "collector": "xposedornot",
                    "category": "breach",
                    "severity": "critical" if cnt >= 5 else "high",
                    "title": f"Email Exposed in {cnt} Known Data Breach(es) (XposedOrNot)",
                    "entity_type": "email",
                    "normalized_value": display_email,
                    "source_url": "https://xposedornot.com/",
                    "confidence": "verified",
                    "evidence": {
                        "breach_count": cnt,
                        "breaches": xon_res["breaches"][:25],
                        "domain": domain,
                    },
                }
            )

        for b in hibp_res.get("breaches", []):
            bname = b.get("name") or "Unknown Breach"
            breach_names.append(bname)
            has_pw = any("password" in dc.lower() for dc in b.get("data_classes", []))
            findings.append(
                {
                    "collector": "hibp_v3",
                    "category": "breach",
                    "severity": "critical" if has_pw else "high",
                    "title": f"HIBP Breach Exposure: {bname}",
                    "entity_type": "email",
                    "normalized_value": display_email,
                    "source_url": "https://haveibeenpwned.com/",
                    "confidence": "verified" if b.get("is_verified", True) else "possible",
                    "evidence": b,
                }
            )

        if intelx_res.get("records"):
            findings.append(
                {
                    "collector": "intelx",
                    "category": "darkweb_leak",
                    "severity": "critical",
                    "title": f"Intelligence X Paste / Dark-Web Records ({len(intelx_res['records'])})",
                    "entity_type": "email",
                    "normalized_value": display_email,
                    "source_url": "https://intelx.io/",
                    "confidence": "verified",
                    "evidence": {"records": intelx_res["records"][:10]},
                }
            )

        if local_hits:
            findings.append(
                {
                    "collector": "crawled_leak_index",
                    "category": "darkweb_leak",
                    "severity": "critical",
                    "title": f"Matched {len(local_hits)} Locally Crawled Paste/Dark-Web Leak(s)",
                    "entity_type": "email",
                    "normalized_value": display_email,
                    "source_url": local_hits[0].get("url"),
                    "confidence": "verified",
                    "evidence": {
                        "matches": [
                            {
                                "url": h.get("url"),
                                "indicator_type": h.get("indicator_type"),
                                "discovered_at": h.get("discovered_at"),
                            }
                            for h in local_hits[:10]
                        ]
                    },
                }
            )

        if gravatar_res.get("exists"):
            findings.append(
                {
                    "collector": "gravatar",
                    "category": "footprint",
                    "severity": "info",
                    "title": "Public Gravatar Profile Linked to Email",
                    "entity_type": "email",
                    "normalized_value": display_email,
                    "source_url": gravatar_res.get("source_url"),
                    "confidence": "verified",
                    "evidence": {"profile_hash": gravatar_res.get("profile_hash")},
                }
            )

        unique_breaches = sorted(set(breach_names))
        exposed = bool(unique_breaches or intelx_res.get("records") or local_hits)
        risk_score = min(
            100,
            len(unique_breaches) * 14
            + len(intelx_res.get("records", [])) * 20
            + len(local_hits) * 30,
        )
        return {
            "email": display_email,
            "domain": domain,
            "exposed": exposed,
            "breach_count": len(unique_breaches),
            "breaches": unique_breaches,
            "risk_score": risk_score,
            "providers": {
                "xposedornot": xon_res.get("status"),
                "hibp_v3": hibp_res.get("status"),
                "intelx": intelx_res.get("status"),
                "crawled_leak_index": f"{len(local_hits)}_hits",
                "gravatar": "found" if gravatar_res.get("exists") else "none",
            },
            "findings": findings,
        }

    async def audit_staff_emails(
        self,
        emails: List[str],
        *,
        redact: bool = True,
        concurrency: int = 5,
    ) -> Dict[str, Any]:
        """Run bounded concurrent breach exposure audit across an organization's staff email list."""
        deduped: List[str] = []
        invalid: List[str] = []
        seen = set()
        for raw in emails[:250]:
            candidate = (raw or "").strip().lower()
            if not candidate:
                continue
            if not EMAIL_VALID_RE.match(candidate):
                invalid.append(raw)
                continue
            if candidate not in seen:
                seen.add(candidate)
                deduped.append(candidate)

        sem = asyncio.Semaphore(max(1, min(10, concurrency)))

        async def _check_one(addr: str) -> Dict[str, Any]:
            async with sem:
                return await self.check_email_exposure(addr, redact=redact)

        results = await asyncio.gather(*[_check_one(addr) for addr in deduped])
        exposed_staff = [r for r in results if r["exposed"]]
        all_findings: List[Dict[str, Any]] = []
        breach_freq: Dict[str, int] = {}
        for r in results:
            all_findings.extend(r["findings"])
            for b in r["breaches"]:
                breach_freq[b] = breach_freq.get(b, 0) + 1

        top_breaches = sorted(breach_freq.items(), key=lambda kv: kv[1], reverse=True)[:15]
        exposure_pct = round((len(exposed_staff) / len(deduped)) * 100.0, 1) if deduped else 0.0
        return {
            "total_checked": len(deduped),
            "invalid_entries": len(invalid),
            "exposed_count": len(exposed_staff),
            "exposure_percentage": exposure_pct,
            "top_breaches": [{"breach": k, "affected_staff": v} for k, v in top_breaches],
            "staff_results": [
                {
                    "email": r["email"],
                    "exposed": r["exposed"],
                    "breach_count": r["breach_count"],
                    "breaches": r["breaches"][:10],
                    "risk_score": r["risk_score"],
                }
                for r in sorted(results, key=lambda x: x["risk_score"], reverse=True)
            ],
            "findings": all_findings,
        }
