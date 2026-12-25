"""External Infrastructure & CVE OSINT: Shodan InternetDB/API + CISA KEV + RDAP + PTR + Multi-Feed IP Threat Intel."""

from __future__ import annotations

import asyncio
import socket
from typing import Any, Dict, List, Optional

import httpx

from ..config.settings import config
from ..core.resilience import CircuitBreakerRegistry, SingleFlightCache, async_retry
from ..core.security import validate_public_ip
from ..utils.logger import setup_logger
from .shodan_lookup import ShodanLookup
from .threat_feeds import ThreatFeedsEngine

logger = setup_logger(__name__)

HIGH_RISK_PORTS = {
    21: ("FTP", "high"),
    22: ("SSH", "medium"),
    23: ("Telnet", "critical"),
    445: ("SMB", "critical"),
    1433: ("MSSQL", "critical"),
    2375: ("Unauthenticated Docker API", "critical"),
    3306: ("MySQL", "high"),
    3389: ("RDP", "high"),
    5432: ("PostgreSQL", "high"),
    5900: ("VNC", "high"),
    6379: ("Redis", "critical"),
    9200: ("Elasticsearch", "critical"),
    27017: ("MongoDB", "critical"),
}


def _reverse_ptr_sync(ip: str) -> Optional[str]:
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except Exception:
        return None


class InfraOSINTCollector:
    """Passive external IP intelligence with strict RFC1918/private IP SSRF blocking & CISA KEV escalation."""

    def __init__(
        self,
        cache: Optional[SingleFlightCache] = None,
        circuits: Optional[CircuitBreakerRegistry] = None,
        threat_feeds: Optional[ThreatFeedsEngine] = None,
    ):
        self.cache = cache or SingleFlightCache(default_ttl=900)
        self.circuits = circuits or CircuitBreakerRegistry()
        self.threat_feeds = threat_feeds or ThreatFeedsEngine(cache=self.cache, circuits=self.circuits)
        self.timeout = float(config.get("resilience.http_timeout_seconds", 12))
        self.internetdb_url = (
            config.get("shodan.internetdb_url") or "https://internetdb.shodan.io"
        ).rstrip("/")
        self.shodan_api_key = config.get("shodan.api_key", "")

    async def query_internetdb(self, ip: str) -> Dict[str, Any]:
        clean_ip = validate_public_ip(ip)
        cache_key = f"internetdb:{clean_ip}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("shodan_internetdb")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"{self.internetdb_url}/{clean_ip}",
                        headers={"User-Agent": "OmniScraper/1.1"},
                    )
                    if resp.status_code == 404:
                        return {
                            "status": "no_data",
                            "ip": clean_ip,
                            "ports": [],
                            "cpes": [],
                            "hostnames": [],
                            "tags": [],
                            "vulns": [],
                        }
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"status": "degraded", "ip": clean_ip, "ports": [], "vulns": []}
                    raw = resp.json() or {}
                    return {
                        "status": "ok",
                        "ip": clean_ip,
                        "ports": sorted(raw.get("ports", [])),
                        "cpes": raw.get("cpes", []),
                        "hostnames": raw.get("hostnames", []),
                        "tags": raw.get("tags", []),
                        "vulns": sorted(raw.get("vulns", [])),
                        "source_url": f"https://www.shodan.io/host/{clean_ip}",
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
            return {"status": "unavailable", "ip": clean_ip, "ports": [], "vulns": [], "error": str(exc)}

    async def query_ip_rdap(self, ip: str) -> Dict[str, Any]:
        clean_ip = validate_public_ip(ip)
        cache_key = f"rdap_ip:{clean_ip}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("rdap")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True) as client:
                    resp = await client.get(
                        f"https://rdap.org/ip/{clean_ip}",
                        headers={"User-Agent": "OmniScraper/1.1", "Accept": "application/rdap+json"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"status": "degraded"}
                    raw = resp.json() or {}
                    cidrs = [
                        f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}"
                        for c in raw.get("cidr0_cidrs", [])
                    ]
                    return {
                        "status": "ok",
                        "name": raw.get("name"),
                        "handle": raw.get("handle"),
                        "country": raw.get("country"),
                        "cidrs": cidrs,
                        "source_url": f"https://rdap.org/ip/{clean_ip}",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=1800)
            return dict(data)
        except Exception as exc:
            return {"status": "unavailable", "error": str(exc)}

    async def inspect_ip(self, ip: str, *, include_threat_feeds: bool = True) -> Dict[str, Any]:
        clean_ip = validate_public_ip(ip)
        tasks = [
            self.query_internetdb(clean_ip),
            self.query_ip_rdap(clean_ip),
            asyncio.to_thread(_reverse_ptr_sync, clean_ip),
        ]
        if include_threat_feeds:
            tasks.append(self.threat_feeds.enrich_indicator(clean_ip, kind="ip"))

        gathered = await asyncio.gather(*tasks)
        idb_res, rdap_res, ptr = gathered[0], gathered[1], gathered[2]
        feed_res = gathered[3] if include_threat_feeds else {"feeds": {}, "findings": []}

        # Optional upgrade to full Shodan API if SHODAN_API_KEY is configured
        shodan_full: Optional[Dict[str, Any]] = None
        if self.shodan_api_key:
            try:
                lookup = ShodanLookup(api_key=self.shodan_api_key)
                raw = await asyncio.to_thread(lookup.host_lookup, clean_ip)
                shodan_full = {
                    "org": raw.get("org"),
                    "isp": raw.get("isp"),
                    "asn": raw.get("asn"),
                    "os": raw.get("os"),
                    "ports": sorted(raw.get("ports", [])),
                    "vulns": sorted((raw.get("vulns") or [])),
                }
            except Exception as exc:
                logger.warning(f"Full Shodan enrichment skipped for {clean_ip}: {exc}")

        ports = sorted(set(idb_res.get("ports", [])) | set((shodan_full or {}).get("ports", [])))
        vulns = sorted(set(idb_res.get("vulns", [])) | set((shodan_full or {}).get("vulns", [])))

        # Cross-reference discovered CVEs against CISA Known Exploited Vulnerabilities (KEV)
        kev_res = await self.threat_feeds.check_cisa_kev(vulns) if vulns else {
            "provider": "cisa_kev", "status": "clean", "matched_count": 0, "matches": []
        }

        findings: List[Dict[str, Any]] = []
        if kev_res.get("matches"):
            kev_ids = ", ".join(m["cve_id"] for m in kev_res["matches"][:8])
            findings.append(
                {
                    "collector": "cisa_kev",
                    "category": "cisa_kev",
                    "severity": "critical",
                    "title": f"CISA KEV Actively Exploited CVE(s) on {clean_ip}: {kev_ids}",
                    "entity_type": "ip",
                    "normalized_value": clean_ip,
                    "source_url": kev_res.get("source_url"),
                    "confidence": "verified",
                    "evidence": {"kev_matches": kev_res["matches"][:10], "ports": ports},
                }
            )
        elif vulns:
            findings.append(
                {
                    "collector": "shodan_internetdb",
                    "category": "vulnerability",
                    "severity": "critical" if len(vulns) >= 3 else "high",
                    "title": f"External Host {clean_ip} Associated with {len(vulns)} Known CVE(s)",
                    "entity_type": "ip",
                    "normalized_value": clean_ip,
                    "source_url": f"https://www.shodan.io/host/{clean_ip}",
                    "confidence": "verified",
                    "evidence": {
                        "vulns": vulns[:25],
                        "ports": ports,
                        "cpes": idb_res.get("cpes", [])[:15],
                    },
                }
            )

        risky_open = [
            {"port": p, "service": HIGH_RISK_PORTS[p][0], "severity": HIGH_RISK_PORTS[p][1]}
            for p in ports
            if p in HIGH_RISK_PORTS
        ]
        if risky_open:
            top_sev = (
                "critical"
                if any(r["severity"] == "critical" for r in risky_open)
                else "high"
                if any(r["severity"] == "high" for r in risky_open)
                else "medium"
            )
            findings.append(
                {
                    "collector": "shodan_internetdb",
                    "category": "exposed_service",
                    "severity": top_sev,
                    "title": f"High-Risk Internet-Exposed Port(s) on {clean_ip}: {', '.join(str(r['port']) for r in risky_open)}",
                    "entity_type": "ip",
                    "normalized_value": clean_ip,
                    "source_url": f"https://www.shodan.io/host/{clean_ip}",
                    "confidence": "verified",
                    "evidence": {"risky_ports": risky_open, "all_ports": ports, "ptr": ptr},
                }
            )
        elif ports:
            findings.append(
                {
                    "collector": "shodan_internetdb",
                    "category": "attack_surface",
                    "severity": "info",
                    "title": f"Observed Open Ports on {clean_ip}: {', '.join(str(p) for p in ports[:12])}",
                    "entity_type": "ip",
                    "normalized_value": clean_ip,
                    "source_url": f"https://www.shodan.io/host/{clean_ip}",
                    "confidence": "verified",
                    "evidence": {"ports": ports, "hostnames": idb_res.get("hostnames", []), "ptr": ptr},
                }
            )

        findings.extend(feed_res.get("findings", []))

        return {
            "ip": clean_ip,
            "ptr": ptr,
            "ports": ports,
            "vulns": vulns,
            "cisa_kev": kev_res,
            "cpes": idb_res.get("cpes", []),
            "hostnames": idb_res.get("hostnames", []),
            "tags": idb_res.get("tags", []),
            "rdap": rdap_res,
            "shodan_full": shodan_full,
            "threat_feeds": feed_res.get("feeds", {}),
            "findings": findings,
        }
