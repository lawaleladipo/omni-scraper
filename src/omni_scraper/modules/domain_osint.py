"""Organization Domain, DNS/SPF/DMARC/CAA Grader, RDAP, CT Logs (crt.sh), Wayback CDX, urlscan.io & HTTP Headers OSINT."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import re
from typing import Any, Dict, List, Optional
from urllib.parse import quote

import dns.resolver
import httpx

from ..config.settings import config
from ..core.resilience import CircuitBreakerRegistry, SingleFlightCache, async_retry
from ..core.security import validate_domain, validate_public_url
from ..utils.logger import setup_logger

logger = setup_logger(__name__)

SENSITIVE_SUBDOMAIN_KEYWORDS = (
    "admin",
    "dev",
    "staging",
    "stage",
    "test",
    "uat",
    "qa",
    "jenkins",
    "gitlab",
    "git",
    "vpn",
    "bastion",
    "kibana",
    "grafana",
    "internal",
    "db",
    "backup",
    "jira",
    "confluence",
    "vault",
    "sonar",
    "minio",
    "s3",
)

SENSITIVE_WAYBACK_RE = re.compile(
    r"(?i)(?:\.env|\.git|\.sql|\.bak|\.zip|\.tar\.gz|wp-config|phpinfo|swagger|api-docs|graphql|actuator|jolokia|admin|backup|config\.json|credentials)"
)

DKIM_SELECTORS = ("google", "selector1", "selector2", "default", "k1", "s1", "dkim")


def _resolve_dns_sync(domain: str, timeout: float = 4.0) -> Dict[str, Any]:
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    def q(host: str, rtype: str) -> List[str]:
        try:
            ans = resolver.resolve(host, rtype)
            vals = []
            for r in ans:
                if rtype == "TXT":
                    vals.append(
                        "".join(
                            p.decode("utf-8", errors="ignore") if isinstance(p, bytes) else str(p)
                            for p in r.strings
                        )
                    )
                else:
                    vals.append(str(r).rstrip("."))
            return sorted(set(vals))
        except Exception:
            return []

    records = {
        "A": q(domain, "A"),
        "AAAA": q(domain, "AAAA"),
        "MX": q(domain, "MX"),
        "NS": q(domain, "NS"),
        "TXT": q(domain, "TXT"),
        "CAA": q(domain, "CAA"),
        "SOA": q(domain, "SOA"),
        "DMARC": q(f"_dmarc.{domain}", "TXT"),
        "MTA_STS": q(f"_mta-sts.{domain}", "TXT"),
    }
    dkim_found = []
    for sel in DKIM_SELECTORS:
        res = q(f"{sel}._domainkey.{domain}", "TXT")
        if any("v=dkim1" in r.lower() or "p=" in r.lower() for r in res):
            dkim_found.append(sel)
    records["DKIM_SELECTORS"] = dkim_found
    return records


def grade_email_security(records: Dict[str, Any]) -> Dict[str, Any]:
    """Deterministically grade SPF, DMARC, DKIM, CAA, and MTA-STS (A–F)."""
    score = 100
    issues: List[Dict[str, str]] = []

    spf_records = [t for t in records.get("TXT", []) if t.lower().startswith("v=spf1")]
    if not spf_records:
        score -= 30
        issues.append({"severity": "high", "issue": "Missing SPF record (spoofing & phishing risk)."})
    elif len(spf_records) > 1:
        score -= 20
        issues.append({"severity": "medium", "issue": "Multiple SPF records detected (RFC 7208 PermError)."})
    else:
        spf = spf_records[0].lower()
        if "+all" in spf:
            score -= 35
            issues.append({"severity": "critical", "issue": "SPF uses '+all' (authorizes any host on the internet to spoof this domain!)."})
        elif "?all" in spf:
            score -= 15
            issues.append({"severity": "medium", "issue": "SPF uses neutral '?all' instead of '-all' or '~all'."})

    dmarc_records = [t for t in records.get("DMARC", []) if "v=dmarc1" in t.lower()]
    if not dmarc_records:
        score -= 35
        issues.append({"severity": "high", "issue": "Missing DMARC policy (_dmarc TXT) — domain vulnerable to CEO/brand spoofing."})
    else:
        dm = dmarc_records[0].lower()
        if "p=none" in dm:
            score -= 20
            issues.append({"severity": "medium", "issue": "DMARC is in monitoring-only mode (p=none); upgrade to p=quarantine or p=reject."})
        elif "p=quarantine" in dm:
            score -= 5

    if not records.get("DKIM_SELECTORS"):
        score -= 10
        issues.append({"severity": "low", "issue": "No common DKIM selectors detected (verify custom selector rotation)."})

    if not records.get("CAA"):
        score -= 10
        issues.append({"severity": "low", "issue": "Missing CAA record restricting authorized Certificate Authorities."})

    if not records.get("MTA_STS"):
        score -= 5
        issues.append({"severity": "info", "issue": "No MTA-STS policy (_mta-sts) enforcing TLS for inbound mail."})

    score = max(0, score)
    grade = (
        "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "F"
    )
    return {
        "grade": grade,
        "score": score,
        "spf": spf_records,
        "dmarc": dmarc_records,
        "dkim_selectors": records.get("DKIM_SELECTORS", []),
        "caa": records.get("CAA", []),
        "issues": issues,
    }


class DomainOSINTCollector:
    """Passive + non-intrusive Organization Domain, Attack Surface, and Historical OSINT."""

    def __init__(
        self,
        cache: Optional[SingleFlightCache] = None,
        circuits: Optional[CircuitBreakerRegistry] = None,
    ):
        self.cache = cache or SingleFlightCache(default_ttl=600)
        self.circuits = circuits or CircuitBreakerRegistry()
        self.timeout = float(config.get("resilience.http_timeout_seconds", 12))
        self.github_token = config.get("github.token", "")
        self.urlscan_key = config.get("urlscan.api_key", "")

    async def dns_and_email_posture(self, domain: str) -> Dict[str, Any]:
        clean = validate_domain(domain)
        cache_key = f"dns:{clean}"

        async def _load() -> Dict[str, Any]:
            records = await asyncio.to_thread(_resolve_dns_sync, clean, 4.0)
            posture = grade_email_security(records)
            return {"domain": clean, "records": records, "email_security": posture}

        data, hit = await self.cache.get_or_load(cache_key, _load, ttl=300)
        out = dict(data)
        out["cache_hit"] = hit
        return out

    async def rdap_lookup(self, domain: str) -> Dict[str, Any]:
        clean = validate_domain(domain)
        cache_key = f"rdap_dom:{clean}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("rdap")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True) as client:
                    resp = await client.get(
                        f"https://rdap.org/domain/{quote(clean)}",
                        headers={"User-Agent": "OmniScraper/1.0", "Accept": "application/rdap+json"},
                    )
                    if resp.status_code == 404:
                        return {"status": "not_found"}
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"status": "degraded", "http_status": resp.status_code}
                    raw = resp.json()
                    events = {ev.get("eventAction"): ev.get("eventDate") for ev in raw.get("events", [])}
                    registrar = None
                    for ent in raw.get("entities", []):
                        if "registrar" in (ent.get("roles") or []):
                            vcard = (ent.get("vcardArray") or [None, []])[1]
                            for entry in vcard:
                                if isinstance(entry, list) and entry and entry[0] == "fn":
                                    registrar = entry[3]
                                    break
                    created = events.get("registration")
                    age_days = None
                    if created:
                        try:
                            dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
                            age_days = (datetime.now(timezone.utc) - dt).days
                        except Exception:
                            pass
                    return {
                        "status": "ok",
                        "registrar": registrar,
                        "registered_at": created,
                        "expires_at": events.get("expiration"),
                        "last_changed": events.get("last changed"),
                        "domain_age_days": age_days,
                        "statuses": raw.get("status", []),
                        "dnssec_signed": bool((raw.get("secureDNS") or {}).get("delegationSigned")),
                        "source_url": f"https://rdap.org/domain/{clean}",
                    }

            return await cb.call(
                lambda: async_retry(
                    _req,
                    max_retries=1,
                    retry_if=lambda e: isinstance(e, (httpx.HTTPError, httpx.TimeoutException)),
                )
            )

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=1800)
            return dict(data)
        except Exception as exc:
            return {"status": "unavailable", "error": str(exc)}

    async def crtsh_subdomains(self, domain: str, limit: int = 100) -> Dict[str, Any]:
        clean = validate_domain(domain)
        cache_key = f"crtsh:{clean}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("crtsh")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=max(self.timeout, 15.0)) as client:
                    resp = await client.get(
                        "https://crt.sh/",
                        params={"q": f"%.{clean}", "output": "json"},
                        headers={"User-Agent": "OmniScraper/1.0"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"status": "degraded", "subdomains": [], "sensitive_subdomains": []}
                    rows = resp.json() or []
                    subs = set()
                    issuers = set()
                    wildcards = set()
                    for row in rows[:500]:
                        if row.get("issuer_name"):
                            issuers.add(str(row["issuer_name"])[:120])
                        for name in str(row.get("name_value", "")).splitlines():
                            n = name.strip().lower().rstrip(".")
                            if not n:
                                continue
                            if n.startswith("*."):
                                wildcards.add(n)
                                n = n[2:]
                            if n == clean or n.endswith(f".{clean}"):
                                subs.add(n)
                    ordered = sorted(subs)
                    sensitive = [
                        s
                        for s in ordered
                        if any(
                            kw in s[: -len(clean)].lower().split(".")
                            or any(kw in part for part in s[: -len(clean)].lower().split("."))
                            for kw in SENSITIVE_SUBDOMAIN_KEYWORDS
                        )
                    ]
                    return {
                        "status": "ok",
                        "total_subdomains": len(ordered),
                        "subdomains": ordered[:limit],
                        "sensitive_subdomains": sensitive[:40],
                        "wildcards": sorted(wildcards)[:20],
                        "ca_issuers": sorted(issuers)[:10],
                        "source_url": f"https://crt.sh/?q=%25.{clean}",
                    }

            return await cb.call(
                lambda: async_retry(
                    _req,
                    max_retries=1,
                    retry_if=lambda e: isinstance(e, (httpx.HTTPError, httpx.TimeoutException)),
                )
            )

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=1200)
            return dict(data)
        except Exception as exc:
            return {"status": "unavailable", "subdomains": [], "sensitive_subdomains": [], "error": str(exc)}

    async def wayback_history(self, domain: str, limit: int = 40) -> Dict[str, Any]:
        clean = validate_domain(domain)
        cache_key = f"wayback:{clean}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("wayback")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        "https://web.archive.org/cdx/search/cdx",
                        params={
                            "url": f"*.{clean}/*",
                            "output": "json",
                            "fl": "timestamp,original,statuscode,mimetype",
                            "collapse": "urlkey",
                            "limit": str(limit),
                        },
                        headers={"User-Agent": "OmniScraper/1.0"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"status": "degraded", "urls": [], "sensitive_urls": []}
                    rows = resp.json() or []
                    urls = []
                    sensitive = []
                    for row in rows[1:]:
                        if len(row) < 2:
                            continue
                        ts, orig = row[0], row[1]
                        entry = {
                            "timestamp": ts,
                            "url": orig,
                            "archive_url": f"https://web.archive.org/web/{ts}/{orig}",
                        }
                        urls.append(entry)
                        if SENSITIVE_WAYBACK_RE.search(orig):
                            sensitive.append(entry)
                    return {
                        "status": "ok",
                        "urls": urls[:limit],
                        "sensitive_urls": sensitive[:20],
                        "source_url": f"https://web.archive.org/web/*/{clean}/*",
                    }

            return await cb.call(
                lambda: async_retry(
                    _req,
                    max_retries=1,
                    retry_if=lambda e: isinstance(e, (httpx.HTTPError, httpx.TimeoutException)),
                )
            )

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=1800)
            return dict(data)
        except Exception as exc:
            return {"status": "unavailable", "urls": [], "sensitive_urls": [], "error": str(exc)}

    async def urlscan_passive(self, domain: str) -> Dict[str, Any]:
        clean = validate_domain(domain)
        cache_key = f"urlscan:{clean}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("urlscan")

            async def _req() -> Dict[str, Any]:
                headers = {"User-Agent": "OmniScraper/1.0"}
                if self.urlscan_key:
                    headers["API-Key"] = self.urlscan_key
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        "https://urlscan.io/api/v1/search/",
                        params={"q": f"domain:{clean}", "size": "10"},
                        headers=headers,
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"status": "degraded", "results": []}
                    raw = resp.json() or {}
                    hits = []
                    for item in raw.get("results", [])[:10]:
                        page = item.get("page") or {}
                        task = item.get("task") or {}
                        hits.append(
                            {
                                "url": page.get("url") or task.get("url"),
                                "ip": page.get("ip"),
                                "asn": page.get("asnname"),
                                "tls_issuer": page.get("tlsIssuer"),
                                "time": task.get("time"),
                                "result_url": f"https://urlscan.io/result/{item.get('_id')}/",
                            }
                        )
                    return {
                        "status": "ok",
                        "total": raw.get("total", len(hits)),
                        "results": hits,
                        "source_url": f"https://urlscan.io/search/#domain:{clean}",
                    }

            return await cb.call(
                lambda: async_retry(
                    _req,
                    max_retries=1,
                    retry_if=lambda e: isinstance(e, (httpx.HTTPError, httpx.TimeoutException)),
                )
            )

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=900)
            return dict(data)
        except Exception as exc:
            return {"status": "unavailable", "results": [], "error": str(exc)}

    async def http_security_posture(self, domain: str) -> Dict[str, Any]:
        clean = validate_domain(domain)
        url = validate_public_url(f"https://{clean}", allow_onion=False, resolve_dns=True)
        cache_key = f"http_sec:{clean}"

        async def _load() -> Dict[str, Any]:
            required = [
                "strict-transport-security",
                "content-security-policy",
                "x-content-type-options",
                "x-frame-options",
                "referrer-policy",
            ]
            async with httpx.AsyncClient(timeout=8.0, follow_redirects=True) as client:
                resp = await client.get(url, headers={"User-Agent": "OmniScraper/1.0"})
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                present = {h: hdrs[h] for h in required if h in hdrs}
                missing = [h for h in required if h not in hdrs]
                sec_txt_found = False
                try:
                    st = await client.get(
                        f"https://{clean}/.well-known/security.txt",
                        headers={"User-Agent": "OmniScraper/1.0"},
                    )
                    sec_txt_found = st.status_code == 200 and "contact:" in st.text.lower()
                except Exception:
                    pass
                return {
                    "status": "ok",
                    "http_status": resp.status_code,
                    "server": hdrs.get("server"),
                    "powered_by": hdrs.get("x-powered-by"),
                    "present_headers": present,
                    "missing_headers": missing,
                    "security_txt_present": sec_txt_found,
                    "source_url": str(resp.url),
                }

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=600)
            return dict(data)
        except Exception as exc:
            return {"status": "unavailable", "missing_headers": [], "error": str(exc)}

    async def github_public_code_leaks(self, domain: str) -> Dict[str, Any]:
        if not self.github_token:
            return {
                "status": "not_configured",
                "items": [],
                "pivot_url": f"https://github.com/search?q=%22{quote(domain)}%22+password+OR+secret+OR+AKIA&type=code",
            }
        clean = validate_domain(domain)
        cache_key = f"gh_code:{clean}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("github")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        "https://api.github.com/search/code",
                        params={"q": f'"{clean}" (password OR secret OR AKIA OR api_key)', "per_page": 10},
                        headers={
                            "Authorization": f"Bearer {self.github_token}",
                            "Accept": "application/vnd.github+json",
                            "User-Agent": "OmniScraper/1.0",
                        },
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"status": "degraded", "items": [], "http_status": resp.status_code}
                    raw = resp.json() or {}
                    items = [
                        {
                            "repo": (it.get("repository") or {}).get("full_name"),
                            "path": it.get("path"),
                            "html_url": it.get("html_url"),
                        }
                        for it in raw.get("items", [])[:10]
                    ]
                    return {
                        "status": "ok",
                        "total_count": raw.get("total_count", len(items)),
                        "items": items,
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=900)
            return dict(data)
        except Exception as exc:
            return {"status": "unavailable", "items": [], "error": str(exc)}

    async def full_domain_osint(self, domain: str) -> Dict[str, Any]:
        """Run full parallel passive attack-surface & email-security OSINT on an external domain."""
        clean = validate_domain(domain)
        dns_res, rdap_res, crt_res, wb_res, us_res, http_res, gh_res = await asyncio.gather(
            self.dns_and_email_posture(clean),
            self.rdap_lookup(clean),
            self.crtsh_subdomains(clean),
            self.wayback_history(clean),
            self.urlscan_passive(clean),
            self.http_security_posture(clean),
            self.github_public_code_leaks(clean),
        )

        findings: List[Dict[str, Any]] = []
        email_sec = dns_res.get("email_security", {})
        for iss in email_sec.get("issues", []):
            findings.append(
                {
                    "collector": "dns_email_grader",
                    "category": "email_security",
                    "severity": iss["severity"],
                    "title": iss["issue"],
                    "entity_type": "domain",
                    "normalized_value": clean,
                    "source_url": f"https://mxtoolbox.com/SuperTool.aspx?action=dmarc:{clean}",
                    "confidence": "verified",
                    "evidence": {
                        "grade": email_sec.get("grade"),
                        "spf": email_sec.get("spf"),
                        "dmarc": email_sec.get("dmarc"),
                    },
                }
            )

        if rdap_res.get("domain_age_days") is not None and rdap_res["domain_age_days"] < 30:
            findings.append(
                {
                    "collector": "rdap",
                    "category": "domain_intel",
                    "severity": "high",
                    "title": f"Newly Registered Domain ({rdap_res['domain_age_days']} days old)",
                    "entity_type": "domain",
                    "normalized_value": clean,
                    "source_url": rdap_res.get("source_url"),
                    "confidence": "verified",
                    "evidence": rdap_res,
                }
            )

        sens_subs = crt_res.get("sensitive_subdomains", [])
        if sens_subs:
            findings.append(
                {
                    "collector": "crtsh",
                    "category": "attack_surface",
                    "severity": "medium",
                    "title": f"Certificate Transparency Exposed {len(sens_subs)} Sensitive/Dev/Admin Subdomain(s)",
                    "entity_type": "domain",
                    "normalized_value": clean,
                    "source_url": crt_res.get("source_url"),
                    "confidence": "verified",
                    "evidence": {
                        "sensitive_subdomains": sens_subs[:20],
                        "total_subdomains": crt_res.get("total_subdomains", 0),
                    },
                }
            )

        sens_wb = wb_res.get("sensitive_urls", [])
        if sens_wb:
            findings.append(
                {
                    "collector": "wayback_cdx",
                    "category": "historical_leak",
                    "severity": "high",
                    "title": f"Wayback Machine Archived {len(sens_wb)} Potentially Sensitive Path(s)",
                    "entity_type": "domain",
                    "normalized_value": clean,
                    "source_url": wb_res.get("source_url"),
                    "confidence": "possible",
                    "evidence": {"urls": sens_wb[:10]},
                }
            )

        missing_hdrs = http_res.get("missing_headers", [])
        if missing_hdrs:
            findings.append(
                {
                    "collector": "http_security_posture",
                    "category": "web_hardening",
                    "severity": "medium" if "strict-transport-security" in missing_hdrs else "low",
                    "title": f"Missing {len(missing_hdrs)} HTTP Security Header(s) on {clean}",
                    "entity_type": "domain",
                    "normalized_value": clean,
                    "source_url": http_res.get("source_url"),
                    "confidence": "verified",
                    "evidence": {
                        "missing_headers": missing_hdrs,
                        "server": http_res.get("server"),
                        "security_txt_present": http_res.get("security_txt_present"),
                    },
                }
            )

        if gh_res.get("items"):
            findings.append(
                {
                    "collector": "github_code_search",
                    "category": "code_leak",
                    "severity": "critical",
                    "title": f"Public GitHub Code References with Secret Keywords ({gh_res.get('total_count', 0)} hits)",
                    "entity_type": "domain",
                    "normalized_value": clean,
                    "source_url": gh_res["items"][0].get("html_url"),
                    "confidence": "possible",
                    "evidence": {"items": gh_res["items"][:10]},
                }
            )

        return {
            "domain": clean,
            "dns": dns_res,
            "rdap": rdap_res,
            "certificate_transparency": crt_res,
            "wayback": wb_res,
            "urlscan": us_res,
            "http_security": http_res,
            "github_leaks": gh_res,
            "resolved_ips": dns_res.get("records", {}).get("A", []),
            "findings": findings,
        }
