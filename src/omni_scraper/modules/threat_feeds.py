"""
Unified External Threat Intelligence & Additional OSINT Feeds Engine.

Zero-Key Free Feeds (active out of the box):
  1. Hudson Rock Cavalier (Infostealer malware exposure for emails, domains, usernames)
  2. CISA KEV Catalog (actively exploited CVE & ransomware escalation)
  3. Ransomware.live (ransomware extortion / victim leak-site monitoring)
  4. AlienVault OTX (threat pulses, malware families, MITRE ATT&CK tags)
  5. abuse.ch URLhaus & ThreatFox (malware distribution, C2 & botnet IOCs)
  6. GreyNoise Community (RIOT benign scanner vs. opportunistic noise vs. malicious IP)
  7. RIPEstat BGP/ASN + Passive DNSBL Reputation (Spamhaus / SpamCop / Barracuda)

Optional Keyed Enterprise Integrations (auto-activate when key is set in .env):
  8. VirusTotal v3 (IP, domain & SHA-256 multi-engine verdicts)
  9. AbuseIPDB v2 (crowdsourced IP abuse confidence score & Tor exit flag)
 10. Censys Search v2 (independent external host/service/TLS exposure)
 11. SecurityTrails (passive DNS & comprehensive subdomain inventory)
 12. LeakCheck & DeHashed (extended historical breach & stealer enrichment, redacted)
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
from typing import Any, Dict, List, Optional
from urllib.parse import quote

import dns.resolver
import httpx

from ..config.settings import config
from ..core.resilience import CircuitBreakerRegistry, SingleFlightCache, async_retry
from ..core.security import validate_domain, validate_public_ip
from ..utils.logger import setup_logger
from .pii_secret_scanner import mask_sensitive

logger = setup_logger(__name__)

SHA256_RE = re.compile(r"^[A-Fa-f0-9]{64}$")
EMAIL_RE = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]{2,}$")

DNSBL_ZONES = (
    ("Spamhaus ZEN", "zen.spamhaus.org"),
    ("SpamCop", "bl.spamcop.net"),
    ("Barracuda", "b.barracudacentral.org"),
)


def detect_indicator_type(indicator: str) -> str:
    """Auto-classify an OSINT indicator as ip, email, sha256, domain, or username."""
    raw = (indicator or "").strip()
    if not raw:
        raise ValueError("Indicator is required.")
    if SHA256_RE.match(raw):
        return "sha256"
    if EMAIL_RE.match(raw):
        return "email"
    try:
        ipaddress.ip_address(raw)
        return "ip"
    except ValueError:
        pass
    if "." in raw and " " not in raw:
        return "domain"
    return "username"


def _query_dnsbl_sync(ip: str, timeout: float = 2.5) -> Dict[str, Any]:
    """Check whether a public IPv4 address appears on major passive DNSBL reputation zones."""
    ip_obj = ipaddress.ip_address(ip)
    if ip_obj.version != 4:
        return {"status": "skipped_ipv6", "listed_zones": []}
    reversed_octets = ".".join(reversed(ip.split(".")))
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    listed: List[Dict[str, str]] = []
    for label, zone in DNSBL_ZONES:
        try:
            ans = resolver.resolve(f"{reversed_octets}.{zone}", "A")
            codes = [str(r) for r in ans]
            # Ignore Spamhaus public-resolver policy error codes (127.255.255.x)
            real_codes = [c for c in codes if not c.startswith("127.255.255.")]
            if real_codes:
                listed.append({"zone": label, "fqdn": zone, "codes": ", ".join(real_codes)})
        except Exception:
            continue
    return {
        "status": "listed" if listed else "clean",
        "zones_checked": len(DNSBL_ZONES),
        "listed_zones": listed,
    }


class ThreatFeedsEngine:
    """Resilient, single-flight-cached multi-feed OSINT & Threat Intelligence engine."""

    def __init__(
        self,
        cache: Optional[SingleFlightCache] = None,
        circuits: Optional[CircuitBreakerRegistry] = None,
    ):
        self.cache = cache or SingleFlightCache(default_ttl=900)
        self.circuits = circuits or CircuitBreakerRegistry()
        self.timeout = float(config.get("resilience.http_timeout_seconds", 12))

        self.vt_key = config.get("feeds.virustotal_api_key", "")
        self.abuseipdb_key = config.get("feeds.abuseipdb_api_key", "")
        self.otx_key = config.get("feeds.otx_api_key", "")
        self.greynoise_key = config.get("feeds.greynoise_api_key", "")
        self.censys_id = config.get("feeds.censys_api_id", "")
        self.censys_secret = config.get("feeds.censys_api_secret", "")
        self.securitytrails_key = config.get("feeds.securitytrails_api_key", "")
        self.leakcheck_key = config.get("feeds.leakcheck_api_key", "")
        self.dehashed_email = config.get("feeds.dehashed_email", "")
        self.dehashed_key = config.get("feeds.dehashed_api_key", "")
        self.abusech_key = config.get("feeds.abusech_auth_key", "")
        self.kev_url = (
            config.get("feeds.cisa_kev_url")
            or "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        )
        self.hudsonrock_base = (
            config.get("feeds.hudsonrock_base_url")
            or "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"
        ).rstrip("/")
        self.ransomware_base = (
            config.get("feeds.ransomware_live_url") or "https://api.ransomware.live/v2"
        ).rstrip("/")

    # --- 1. Hudson Rock Cavalier (FREE Infostealer Malware Intelligence) ---

    async def query_hudson_rock(self, indicator: str, kind: str = "email") -> Dict[str, Any]:
        """Query Hudson Rock Cavalier free OSINT API for infostealer compromises (email/domain/username)."""
        clean = (indicator or "").strip().lower()
        endpoint_map = {
            "email": ("search-by-email", "email"),
            "domain": ("search-by-domain", "domain"),
            "username": ("search-by-username", "username"),
        }
        if kind not in endpoint_map:
            return {"provider": "hudson_rock", "status": "unsupported"}

        ep, param = endpoint_map[kind]
        cache_key = f"hudsonrock:{kind}:{clean}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("hudson_rock")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"{self.hudsonrock_base}/{ep}",
                        params={param: clean},
                        headers={"User-Agent": "OmniScraper/1.1"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "hudson_rock", "status": "degraded", "http_status": resp.status_code}
                    raw = resp.json() or {}
                    stealers = raw.get("stealers") or []
                    employees = int(raw.get("employees", 0) or 0)
                    users = int(raw.get("users", 0) or 0)
                    third_parties = int(raw.get("third_parties", 0) or 0)
                    compromised = bool(stealers or employees > 0 or users > 0)
                    safe_stealers = [
                        {
                            "date_compromised": s.get("date_compromised"),
                            "malware_path": str(s.get("malware_path", ""))[:120],
                            "operating_system": s.get("operating_system"),
                            "computer_name": s.get("computer_name"),
                            "antiviruses": s.get("antiviruses", [])[:5],
                            "top_logins": s.get("top_logins", [])[:8],
                        }
                        for s in stealers[:10]
                    ]
                    return {
                        "provider": "hudson_rock",
                        "status": "compromised" if compromised else "clean",
                        "compromised": compromised,
                        "stealer_records": len(stealers),
                        "employees_compromised": employees,
                        "users_compromised": users,
                        "third_party_employees": third_parties,
                        "stealers": safe_stealers,
                        "message": raw.get("message", ""),
                        "source_url": "https://www.hudsonrock.com/threat-intelligence-cybersecurity-tools",
                    }

            return await cb.call(
                lambda: async_retry(
                    _req,
                    max_retries=1,
                    retry_if=lambda e: isinstance(e, (httpx.HTTPError, httpx.TimeoutException)),
                )
            )

        try:
            data, hit = await self.cache.get_or_load(cache_key, _load, ttl=1200)
            out = dict(data)
            out["cache_hit"] = hit
            return out
        except Exception as exc:
            logger.warning(f"Hudson Rock lookup degraded: {exc}")
            return {"provider": "hudson_rock", "status": "unavailable", "compromised": False, "error": str(exc)}

    # --- 2. CISA KEV Catalog (FREE Actively Exploited CVE Cross-Reference) ---

    async def get_cisa_kev_index(self) -> Dict[str, Dict[str, Any]]:
        """Download and cache CISA Known Exploited Vulnerabilities catalog (6-hour TTL)."""
        cache_key = "cisa_kev:catalog"

        async def _load() -> Dict[str, Dict[str, Any]]:
            cb = self.circuits.get("cisa_kev")

            async def _req() -> Dict[str, Dict[str, Any]]:
                async with httpx.AsyncClient(timeout=max(self.timeout, 15.0)) as client:
                    resp = await client.get(self.kev_url, headers={"User-Agent": "OmniScraper/1.1"})
                    resp.raise_for_status()
                    raw = resp.json() or {}
                    idx: Dict[str, Dict[str, Any]] = {}
                    for v in raw.get("vulnerabilities", []):
                        cve_id = str(v.get("cveID", "")).upper()
                        if cve_id:
                            idx[cve_id] = {
                                "cve_id": cve_id,
                                "vendor": v.get("vendorProject"),
                                "product": v.get("product"),
                                "name": v.get("vulnerabilityName"),
                                "date_added": v.get("dateAdded"),
                                "due_date": v.get("dueDate"),
                                "ransomware_use": v.get("knownRansomwareCampaignUse"),
                                "required_action": v.get("requiredAction"),
                            }
                    return idx

            return await cb.call(_req)

        try:
            idx, _ = await self.cache.get_or_load(cache_key, _load, ttl=21600)
            return idx
        except Exception as exc:
            logger.warning(f"CISA KEV fetch degraded: {exc}")
            return {}

    async def check_cisa_kev(self, cves: List[str]) -> Dict[str, Any]:
        """Match a list of CVE IDs against CISA's Known Exploited Vulnerabilities catalog."""
        clean_cves = sorted({str(c).strip().upper() for c in (cves or []) if str(c).strip()})
        if not clean_cves:
            return {"provider": "cisa_kev", "status": "clean", "matched_count": 0, "matches": []}
        index = await self.get_cisa_kev_index()
        if not index:
            return {"provider": "cisa_kev", "status": "unavailable", "matched_count": 0, "matches": []}
        matches = [index[c] for c in clean_cves if c in index]
        return {
            "provider": "cisa_kev",
            "status": "actively_exploited" if matches else "clean",
            "matched_count": len(matches),
            "matches": matches,
            "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        }

    # --- 3. Ransomware.live Victim Leak-Site Monitor (FREE) ---

    async def query_ransomware_live(self, keyword: str) -> Dict[str, Any]:
        """Check whether an organization name or brand domain appears on ransomware extortion leak sites."""
        term = (keyword or "").strip().lower()
        if "." in term:
            term = term.split(".")[0]
        if len(term) < 3:
            return {"provider": "ransomware_live", "status": "skipped", "victims": []}

        cache_key = f"ransomware_live:{term}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("ransomware_live")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"{self.ransomware_base}/searchvictims/{quote(term)}",
                        headers={"User-Agent": "OmniScraper/1.1", "Accept": "application/json"},
                    )
                    if resp.status_code == 404:
                        return {"provider": "ransomware_live", "status": "clean", "victims": []}
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "ransomware_live", "status": "degraded", "victims": []}
                    raw = resp.json()
                    items = raw if isinstance(raw, list) else (raw.get("victims") or [])
                    victims = [
                        {
                            "victim": v.get("victim") or v.get("post_title"),
                            "group": v.get("group") or v.get("group_name"),
                            "discovered": v.get("discovered") or v.get("attackdate"),
                            "website": v.get("website"),
                            "country": v.get("country"),
                        }
                        for v in items[:15]
                    ]
                    return {
                        "provider": "ransomware_live",
                        "status": "matched" if victims else "clean",
                        "victims_count": len(victims),
                        "victims": victims,
                        "source_url": f"https://www.ransomware.live/?q={quote(term)}",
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
            return {"provider": "ransomware_live", "status": "unavailable", "victims": [], "error": str(exc)}

    # --- 4. AlienVault OTX (FREE public pulses + optional OTX_API_KEY) ---

    async def query_alienvault_otx(self, indicator: str, kind: str) -> Dict[str, Any]:
        section_map = {"ip": "IPv4", "domain": "domain", "sha256": "file"}
        if kind not in section_map:
            return {"provider": "alienvault_otx", "status": "unsupported"}
        sec = section_map[kind]
        cache_key = f"otx:{sec}:{indicator}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("alienvault_otx")

            async def _req() -> Dict[str, Any]:
                headers = {"User-Agent": "OmniScraper/1.1"}
                if self.otx_key:
                    headers["X-OTX-API-KEY"] = self.otx_key
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"https://otx.alienvault.com/api/v1/indicators/{sec}/{quote(indicator)}/general",
                        headers=headers,
                    )
                    if resp.status_code == 404:
                        return {"provider": "alienvault_otx", "status": "clean", "pulse_count": 0, "pulses": []}
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "alienvault_otx", "status": "degraded", "pulse_count": 0}
                    raw = resp.json() or {}
                    pinfo = raw.get("pulse_info") or {}
                    pulses = pinfo.get("pulses") or []
                    count = int(pinfo.get("count", len(pulses)) or 0)
                    tags = sorted(
                        {t for p in pulses[:10] for t in (p.get("tags") or [])}
                    )[:15]
                    return {
                        "provider": "alienvault_otx",
                        "status": "flagged" if count > 0 else "clean",
                        "pulse_count": count,
                        "reputation": raw.get("reputation", 0),
                        "tags": tags,
                        "pulses": [
                            {"name": p.get("name"), "created": p.get("created"), "adversary": p.get("adversary")}
                            for p in pulses[:8]
                        ],
                        "source_url": f"https://otx.alienvault.com/indicator/{sec.lower()}/{indicator}",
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
            return {"provider": "alienvault_otx", "status": "unavailable", "pulse_count": 0, "error": str(exc)}

    # --- 5. abuse.ch URLhaus & ThreatFox (Malware, Botnet & C2 IOCs) ---

    async def query_abusech_urlhaus(self, indicator: str, kind: str) -> Dict[str, Any]:
        cache_key = f"urlhaus:{kind}:{indicator}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("abusech_urlhaus")

            async def _req() -> Dict[str, Any]:
                headers = {"User-Agent": "OmniScraper/1.1"}
                if self.abusech_key:
                    headers["Auth-Key"] = self.abusech_key
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    if kind == "sha256":
                        resp = await client.post(
                            "https://urlhaus-api.abuse.ch/v1/payload/",
                            data={"sha256_hash": indicator},
                            headers=headers,
                        )
                    else:
                        resp = await client.post(
                            "https://urlhaus-api.abuse.ch/v1/host/",
                            data={"host": indicator},
                            headers=headers,
                        )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "abusech_urlhaus", "status": "degraded", "matches": 0}
                    raw = resp.json() or {}
                    qstatus = raw.get("query_status")
                    if qstatus != "ok":
                        return {"provider": "abusech_urlhaus", "status": "clean", "matches": 0}
                    urls = raw.get("urls") or []
                    return {
                        "provider": "abusech_urlhaus",
                        "status": "malicious",
                        "matches": len(urls) or 1,
                        "signature": raw.get("signature"),
                        "blacklists": raw.get("blacklists", {}),
                        "sample_urls": [u.get("url") for u in urls[:8]],
                        "source_url": raw.get("urlhaus_reference") or f"https://urlhaus.abuse.ch/browse.php?search={quote(indicator)}",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=900)
            return dict(data)
        except Exception as exc:
            return {"provider": "abusech_urlhaus", "status": "unavailable", "matches": 0, "error": str(exc)}

    async def query_abusech_threatfox(self, indicator: str) -> Dict[str, Any]:
        cache_key = f"threatfox:{indicator}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("abusech_threatfox")

            async def _req() -> Dict[str, Any]:
                headers = {"User-Agent": "OmniScraper/1.1"}
                if self.abusech_key:
                    headers["Auth-Key"] = self.abusech_key
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.post(
                        "https://threatfox-api.abuse.ch/api/v1/",
                        json={"query": "search_ioc", "search_term": indicator},
                        headers=headers,
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "abusech_threatfox", "status": "degraded", "iocs": []}
                    raw = resp.json() or {}
                    if raw.get("query_status") != "ok":
                        return {"provider": "abusech_threatfox", "status": "clean", "iocs": []}
                    items = raw.get("data") or []
                    return {
                        "provider": "abusech_threatfox",
                        "status": "malicious" if items else "clean",
                        "matches": len(items),
                        "iocs": [
                            {
                                "ioc": i.get("ioc"),
                                "threat_type": i.get("threat_type"),
                                "malware": i.get("malware_printable"),
                                "confidence": i.get("confidence_level"),
                                "first_seen": i.get("first_seen"),
                            }
                            for i in items[:10]
                        ],
                        "source_url": f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{quote(indicator)}",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=900)
            return dict(data)
        except Exception as exc:
            return {"provider": "abusech_threatfox", "status": "unavailable", "iocs": [], "error": str(exc)}

    # --- 6. GreyNoise Community API (FREE IP Scanner / Noise / Malicious Classifier) ---

    async def query_greynoise_community(self, ip: str) -> Dict[str, Any]:
        clean_ip = validate_public_ip(ip)
        cache_key = f"greynoise:{clean_ip}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("greynoise")

            async def _req() -> Dict[str, Any]:
                headers = {"User-Agent": "OmniScraper/1.1", "Accept": "application/json"}
                if self.greynoise_key:
                    headers["key"] = self.greynoise_key
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"https://api.greynoise.io/v3/community/{clean_ip}",
                        headers=headers,
                    )
                    if resp.status_code == 404:
                        return {"provider": "greynoise", "status": "not_observed", "noise": False, "riot": False}
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "greynoise", "status": "degraded"}
                    raw = resp.json() or {}
                    return {
                        "provider": "greynoise",
                        "status": raw.get("classification", "observed"),
                        "noise": bool(raw.get("noise")),
                        "riot": bool(raw.get("riot")),
                        "classification": raw.get("classification"),
                        "name": raw.get("name"),
                        "last_seen": raw.get("last_seen"),
                        "source_url": raw.get("link") or f"https://viz.greynoise.io/ip/{clean_ip}",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=900)
            return dict(data)
        except Exception as exc:
            return {"provider": "greynoise", "status": "unavailable", "error": str(exc)}

    # --- 7. RIPEstat BGP/ASN + Passive DNSBL Blacklist Check (FREE) ---

    async def query_ripestat_bgp(self, ip: str) -> Dict[str, Any]:
        clean_ip = validate_public_ip(ip)
        cache_key = f"ripestat:{clean_ip}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("ripestat")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        "https://stat.ripe.net/data/network-info/data.json",
                        params={"resource": clean_ip},
                        headers={"User-Agent": "OmniScraper/1.1"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "ripestat", "status": "degraded"}
                    data = (resp.json() or {}).get("data") or {}
                    return {
                        "provider": "ripestat",
                        "status": "ok",
                        "asns": data.get("asns", []),
                        "prefix": data.get("prefix"),
                        "source_url": f"https://stat.ripe.net/{clean_ip}",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=3600)
            return dict(data)
        except Exception as exc:
            return {"provider": "ripestat", "status": "unavailable", "error": str(exc)}

    async def query_dnsbl(self, ip: str) -> Dict[str, Any]:
        clean_ip = validate_public_ip(ip)
        cache_key = f"dnsbl:{clean_ip}"
        data, _ = await self.cache.get_or_load(
            cache_key, lambda: asyncio.to_thread(_query_dnsbl_sync, clean_ip, 2.5), ttl=600
        )
        return {"provider": "dnsbl", **data}

    # --- 8. VirusTotal v3 (Optional VIRUSTOTAL_API_KEY) ---

    async def query_virustotal(self, indicator: str, kind: str) -> Dict[str, Any]:
        if not self.vt_key:
            return {"provider": "virustotal", "status": "not_configured"}
        ep_map = {"ip": "ip_addresses", "domain": "domains", "sha256": "files"}
        if kind not in ep_map:
            return {"provider": "virustotal", "status": "unsupported"}
        ep = ep_map[kind]
        cache_key = f"vt3:{ep}:{indicator}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("virustotal")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"https://www.virustotal.com/api/v3/{ep}/{quote(indicator)}",
                        headers={"x-apikey": self.vt_key, "User-Agent": "OmniScraper/1.1"},
                    )
                    if resp.status_code == 404:
                        return {"provider": "virustotal", "status": "not_found", "malicious": 0}
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "virustotal", "status": "degraded", "http_status": resp.status_code}
                    attrs = ((resp.json() or {}).get("data") or {}).get("attributes") or {}
                    stats = attrs.get("last_analysis_stats") or {}
                    mal = int(stats.get("malicious", 0) or 0)
                    susp = int(stats.get("suspicious", 0) or 0)
                    gui_map = {"ip": "ip-address", "domain": "domain", "sha256": "file"}
                    return {
                        "provider": "virustotal",
                        "status": "malicious" if mal > 0 else "suspicious" if susp > 0 else "clean",
                        "malicious": mal,
                        "suspicious": susp,
                        "harmless": int(stats.get("harmless", 0) or 0),
                        "reputation": attrs.get("reputation", 0),
                        "source_url": f"https://www.virustotal.com/gui/{gui_map[kind]}/{indicator}",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=900)
            return dict(data)
        except Exception as exc:
            return {"provider": "virustotal", "status": "unavailable", "error": str(exc)}

    # --- 9. AbuseIPDB v2 (Optional ABUSEIPDB_API_KEY) ---

    async def query_abuseipdb(self, ip: str) -> Dict[str, Any]:
        if not self.abuseipdb_key:
            return {"provider": "abuseipdb", "status": "not_configured"}
        clean_ip = validate_public_ip(ip)
        cache_key = f"abuseipdb:{clean_ip}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("abuseipdb")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        "https://api.abuseipdb.com/api/v2/check",
                        params={"ipAddress": clean_ip, "maxAgeInDays": "90"},
                        headers={"Key": self.abuseipdb_key, "Accept": "application/json"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "abuseipdb", "status": "degraded"}
                    d = (resp.json() or {}).get("data") or {}
                    score = int(d.get("abuseConfidenceScore", 0) or 0)
                    return {
                        "provider": "abuseipdb",
                        "status": "malicious" if score >= 50 else "suspicious" if score > 0 else "clean",
                        "abuse_confidence_score": score,
                        "total_reports": int(d.get("totalReports", 0) or 0),
                        "isp": d.get("isp"),
                        "usage_type": d.get("usageType"),
                        "is_tor": bool(d.get("isTor")),
                        "source_url": f"https://www.abuseipdb.com/check/{clean_ip}",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=900)
            return dict(data)
        except Exception as exc:
            return {"provider": "abuseipdb", "status": "unavailable", "error": str(exc)}

    # --- 10. Censys Search v2 (Optional CENSYS_API_ID + CENSYS_API_SECRET) ---

    async def query_censys_host(self, ip: str) -> Dict[str, Any]:
        if not (self.censys_id and self.censys_secret):
            return {"provider": "censys", "status": "not_configured"}
        clean_ip = validate_public_ip(ip)
        cache_key = f"censys:{clean_ip}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("censys")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"https://search.censys.io/api/v2/hosts/{clean_ip}",
                        auth=(self.censys_id, self.censys_secret),
                        headers={"Accept": "application/json"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "censys", "status": "degraded"}
                    res = (resp.json() or {}).get("result") or {}
                    services = [
                        {"port": s.get("port"), "service_name": s.get("service_name")}
                        for s in (res.get("services") or [])[:25]
                    ]
                    return {
                        "provider": "censys",
                        "status": "ok",
                        "services_count": len(services),
                        "services": services,
                        "autonomous_system": res.get("autonomous_system"),
                        "source_url": f"https://search.censys.io/hosts/{clean_ip}",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=1200)
            return dict(data)
        except Exception as exc:
            return {"provider": "censys", "status": "unavailable", "error": str(exc)}

    # --- 11. SecurityTrails Passive DNS & Subdomains (Optional SECURITYTRAILS_API_KEY) ---

    async def query_securitytrails(self, domain: str) -> Dict[str, Any]:
        if not self.securitytrails_key:
            return {"provider": "securitytrails", "status": "not_configured"}
        clean = validate_domain(domain)
        cache_key = f"sectrails:{clean}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("securitytrails")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"https://api.securitytrails.com/v1/domain/{clean}/subdomains",
                        headers={"APIKEY": self.securitytrails_key, "Accept": "application/json"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "securitytrails", "status": "degraded"}
                    raw = resp.json() or {}
                    subs = [f"{s}.{clean}" for s in (raw.get("subdomains") or [])[:80]]
                    return {
                        "provider": "securitytrails",
                        "status": "ok",
                        "subdomain_count": int(raw.get("subdomain_count", len(subs)) or len(subs)),
                        "subdomains": subs,
                        "source_url": f"https://securitytrails.com/domain/{clean}/dns",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=1800)
            return dict(data)
        except Exception as exc:
            return {"provider": "securitytrails", "status": "unavailable", "error": str(exc)}

    # --- 12. LeakCheck & DeHashed (Optional Keyed Credential Leak Enrichment — Always Redacted!) ---

    async def query_leakcheck(self, indicator: str, kind: str = "email") -> Dict[str, Any]:
        if not self.leakcheck_key:
            return {"provider": "leakcheck", "status": "not_configured", "sources": []}
        cache_key = f"leakcheck:{kind}:{indicator.lower()}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("leakcheck")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"https://leakcheck.io/api/v2/query/{quote(indicator)}",
                        params={"type": kind},
                        headers={"X-API-Key": self.leakcheck_key, "Accept": "application/json"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "leakcheck", "status": "degraded", "sources": []}
                    raw = resp.json() or {}
                    results = raw.get("result") or []
                    sources = sorted(
                        {
                            (r.get("source") or {}).get("name", "Unknown")
                            for r in results
                            if isinstance(r, dict)
                        }
                    )
                    fields = sorted(
                        {
                            fld
                            for r in results
                            if isinstance(r, dict)
                            for fld in (r.get("fields") or [])
                        }
                    )
                    return {
                        "provider": "leakcheck",
                        "status": "exposed" if results else "clean",
                        "found": int(raw.get("found", len(results)) or 0),
                        "sources": sources[:25],
                        "exposed_fields": fields[:15],
                        "source_url": "https://leakcheck.io/",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=900)
            return dict(data)
        except Exception as exc:
            return {"provider": "leakcheck", "status": "unavailable", "sources": [], "error": str(exc)}

    async def query_dehashed(self, indicator: str, kind: str = "email") -> Dict[str, Any]:
        if not (self.dehashed_email and self.dehashed_key):
            return {"provider": "dehashed", "status": "not_configured", "databases": []}
        cache_key = f"dehashed:{kind}:{indicator.lower()}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("dehashed")

            async def _req() -> Dict[str, Any]:
                query_prefix = "email" if kind == "email" else "domain" if kind == "domain" else "username"
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        "https://api.dehashed.com/search",
                        params={"query": f"{query_prefix}:{indicator}", "size": 50},
                        auth=(self.dehashed_email, self.dehashed_key),
                        headers={"Accept": "application/json"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "dehashed", "status": "degraded", "databases": []}
                    raw = resp.json() or {}
                    entries = raw.get("entries") or []
                    dbs = sorted({str(e.get("database_name") or "Unknown") for e in entries})
                    has_password_exposure = any(e.get("password") or e.get("hashed_password") for e in entries)
                    # NEVER return plaintext passwords — strictly aggregate counts & database names!
                    return {
                        "provider": "dehashed",
                        "status": "exposed" if entries else "clean",
                        "total": int(raw.get("total", len(entries)) or 0),
                        "databases": dbs[:25],
                        "password_material_exposed": has_password_exposure,
                        "source_url": "https://dehashed.com/",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=900)
            return dict(data)
        except Exception as exc:
            return {"provider": "dehashed", "status": "unavailable", "databases": [], "error": str(exc)}

    # --- Unified Multi-Feed Enrichment Entrypoint ---

    async def enrich_indicator(
        self, indicator: str, *, kind: Optional[str] = None, redact: bool = True
    ) -> Dict[str, Any]:
        """Fan out across all applicable OSINT & threat-intel feeds for an IP, domain, email, SHA-256, or username."""
        detected = kind or detect_indicator_type(indicator)
        if detected == "ip":
            clean = validate_public_ip(indicator)
        elif detected == "domain":
            clean = validate_domain(indicator)
        else:
            clean = (indicator or "").strip()

        display = mask_sensitive(clean, detected) if (redact and detected == "email") else clean
        feeds: Dict[str, Any] = {}
        findings: List[Dict[str, Any]] = []

        if detected == "ip":
            otx, urlh, tf, gn, ripe, dnsbl, vt, aip, cen = await asyncio.gather(
                self.query_alienvault_otx(clean, "ip"),
                self.query_abusech_urlhaus(clean, "host"),
                self.query_abusech_threatfox(clean),
                self.query_greynoise_community(clean),
                self.query_ripestat_bgp(clean),
                self.query_dnsbl(clean),
                self.query_virustotal(clean, "ip"),
                self.query_abuseipdb(clean),
                self.query_censys_host(clean),
            )
            feeds = {
                "alienvault_otx": otx,
                "abusech_urlhaus": urlh,
                "abusech_threatfox": tf,
                "greynoise": gn,
                "ripestat_bgp": ripe,
                "dnsbl": dnsbl,
                "virustotal": vt,
                "abuseipdb": aip,
                "censys": cen,
            }
        elif detected == "domain":
            hr, rl, otx, urlh, tf, vt, st = await asyncio.gather(
                self.query_hudson_rock(clean, "domain"),
                self.query_ransomware_live(clean),
                self.query_alienvault_otx(clean, "domain"),
                self.query_abusech_urlhaus(clean, "host"),
                self.query_abusech_threatfox(clean),
                self.query_virustotal(clean, "domain"),
                self.query_securitytrails(clean),
            )
            feeds = {
                "hudson_rock": hr,
                "ransomware_live": rl,
                "alienvault_otx": otx,
                "abusech_urlhaus": urlh,
                "abusech_threatfox": tf,
                "virustotal": vt,
                "securitytrails": st,
            }
        elif detected == "email":
            hr, lc, dh = await asyncio.gather(
                self.query_hudson_rock(clean, "email"),
                self.query_leakcheck(clean, "email"),
                self.query_dehashed(clean, "email"),
            )
            feeds = {"hudson_rock": hr, "leakcheck": lc, "dehashed": dh}
        elif detected == "sha256":
            otx, urlh, tf, vt = await asyncio.gather(
                self.query_alienvault_otx(clean, "sha256"),
                self.query_abusech_urlhaus(clean, "sha256"),
                self.query_abusech_threatfox(clean),
                self.query_virustotal(clean, "sha256"),
            )
            feeds = {
                "alienvault_otx": otx,
                "abusech_urlhaus": urlh,
                "abusech_threatfox": tf,
                "virustotal": vt,
            }
        else:  # username
            hr, lc, dh = await asyncio.gather(
                self.query_hudson_rock(clean, "username"),
                self.query_leakcheck(clean, "username"),
                self.query_dehashed(clean, "username"),
            )
            feeds = {"hudson_rock": hr, "leakcheck": lc, "dehashed": dh}

        # Normalize high-signal findings from all returned feeds
        hr_data = feeds.get("hudson_rock") or {}
        if hr_data.get("compromised"):
            findings.append(
                {
                    "collector": "hudson_rock",
                    "category": "infostealer",
                    "severity": "critical",
                    "title": (
                        f"Infostealer Malware Compromise Telemetry Detected via Hudson Rock "
                        f"(stealers={hr_data.get('stealer_records', 0)}, employees={hr_data.get('employees_compromised', 0)}, users={hr_data.get('users_compromised', 0)})"
                    ),
                    "entity_type": detected,
                    "normalized_value": display,
                    "source_url": hr_data.get("source_url"),
                    "confidence": "verified",
                    "evidence": hr_data,
                }
            )

        rl_data = feeds.get("ransomware_live") or {}
        if rl_data.get("victims"):
            findings.append(
                {
                    "collector": "ransomware_live",
                    "category": "ransomware_leak",
                    "severity": "critical",
                    "title": f"Potential Ransomware Extortion Leak-Site Mention ({len(rl_data['victims'])} match(es))",
                    "entity_type": detected,
                    "normalized_value": display,
                    "source_url": rl_data.get("source_url"),
                    "confidence": "possible",
                    "evidence": {"victims": rl_data["victims"][:10]},
                }
            )

        otx_data = feeds.get("alienvault_otx") or {}
        if otx_data.get("pulse_count", 0) > 0:
            cnt = otx_data["pulse_count"]
            findings.append(
                {
                    "collector": "alienvault_otx",
                    "category": "threat_intel",
                    "severity": "high" if cnt >= 5 else "medium",
                    "title": f"Indicator Referenced in {cnt} AlienVault OTX Threat Pulse(s)",
                    "entity_type": detected,
                    "normalized_value": display,
                    "source_url": otx_data.get("source_url"),
                    "confidence": "verified",
                    "evidence": {"pulse_count": cnt, "tags": otx_data.get("tags", []), "pulses": otx_data.get("pulses", [])[:5]},
                }
            )

        urlh_data = feeds.get("abusech_urlhaus") or {}
        if urlh_data.get("status") == "malicious":
            findings.append(
                {
                    "collector": "abusech_urlhaus",
                    "category": "malware_ioc",
                    "severity": "critical",
                    "title": f"Listed on abuse.ch URLhaus for Malware Distribution ({urlh_data.get('matches', 1)} hit(s))",
                    "entity_type": detected,
                    "normalized_value": display,
                    "source_url": urlh_data.get("source_url"),
                    "confidence": "verified",
                    "evidence": urlh_data,
                }
            )

        tf_data = feeds.get("abusech_threatfox") or {}
        if tf_data.get("status") == "malicious":
            findings.append(
                {
                    "collector": "abusech_threatfox",
                    "category": "malware_ioc",
                    "severity": "critical",
                    "title": f"Matched {tf_data.get('matches', 1)} Botnet/C2 IOC(s) on abuse.ch ThreatFox",
                    "entity_type": detected,
                    "normalized_value": display,
                    "source_url": tf_data.get("source_url"),
                    "confidence": "verified",
                    "evidence": tf_data,
                }
            )

        gn_data = feeds.get("greynoise") or {}
        if gn_data.get("classification") == "malicious":
            findings.append(
                {
                    "collector": "greynoise",
                    "category": "threat_intel",
                    "severity": "high",
                    "title": f"GreyNoise Classified IP {display} as Malicious Internet Scanner",
                    "entity_type": "ip",
                    "normalized_value": display,
                    "source_url": gn_data.get("source_url"),
                    "confidence": "verified",
                    "evidence": gn_data,
                }
            )

        dnsbl_data = feeds.get("dnsbl") or {}
        if dnsbl_data.get("listed_zones"):
            zones = ", ".join(z["zone"] for z in dnsbl_data["listed_zones"])
            findings.append(
                {
                    "collector": "dnsbl",
                    "category": "ip_reputation",
                    "severity": "high",
                    "title": f"IP {display} Listed on DNSBL Blacklist(s): {zones}",
                    "entity_type": "ip",
                    "normalized_value": display,
                    "confidence": "verified",
                    "evidence": dnsbl_data,
                }
            )

        vt_data = feeds.get("virustotal") or {}
        if vt_data.get("malicious", 0) > 0:
            findings.append(
                {
                    "collector": "virustotal",
                    "category": "malware_ioc",
                    "severity": "critical" if vt_data["malicious"] >= 3 else "high",
                    "title": f"VirusTotal Flagged {display} ({vt_data['malicious']} malicious / {vt_data.get('suspicious', 0)} suspicious engines)",
                    "entity_type": detected,
                    "normalized_value": display,
                    "source_url": vt_data.get("source_url"),
                    "confidence": "verified",
                    "evidence": vt_data,
                }
            )

        aip_data = feeds.get("abuseipdb") or {}
        if aip_data.get("abuse_confidence_score", 0) >= 25:
            score = aip_data["abuse_confidence_score"]
            findings.append(
                {
                    "collector": "abuseipdb",
                    "category": "ip_reputation",
                    "severity": "high" if score >= 50 else "medium",
                    "title": f"AbuseIPDB Confidence Score {score}% ({aip_data.get('total_reports', 0)} reports)",
                    "entity_type": "ip",
                    "normalized_value": display,
                    "source_url": aip_data.get("source_url"),
                    "confidence": "verified",
                    "evidence": aip_data,
                }
            )

        lc_data = feeds.get("leakcheck") or {}
        if lc_data.get("status") == "exposed":
            findings.append(
                {
                    "collector": "leakcheck",
                    "category": "breach",
                    "severity": "high",
                    "title": f"LeakCheck Matched {lc_data.get('found', 0)} Record(s) across {len(lc_data.get('sources', []))} Source(s)",
                    "entity_type": detected,
                    "normalized_value": display,
                    "source_url": lc_data.get("source_url"),
                    "confidence": "verified",
                    "evidence": lc_data,
                }
            )

        dh_data = feeds.get("dehashed") or {}
        if dh_data.get("status") == "exposed":
            findings.append(
                {
                    "collector": "dehashed",
                    "category": "breach",
                    "severity": "critical" if dh_data.get("password_material_exposed") else "high",
                    "title": f"DeHashed Matched {dh_data.get('total', 0)} Breach Record(s) across {len(dh_data.get('databases', []))} Database(s)",
                    "entity_type": detected,
                    "normalized_value": display,
                    "source_url": dh_data.get("source_url"),
                    "confidence": "verified",
                    "evidence": dh_data,
                }
            )

        return {
            "indicator": display,
            "indicator_type": detected,
            "feeds_queried": list(feeds.keys()),
            "feeds": feeds,
            "findings_count": len(findings),
            "findings": findings,
        }
