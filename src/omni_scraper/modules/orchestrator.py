"""Fixed Deterministic OSINT DAG Orchestrator: coordinates collectors, 12+ threat feeds, webhooks, SSE streaming, storage & AI."""

from __future__ import annotations

import asyncio
from typing import Any, Dict, List

from ..ai.analyst import AIExposureAnalyst, compute_deterministic_risk
from ..ai.hybrid_rag import HybridRAGRetriever
from ..core.job_queue import SSEEventBus
from ..core.resilience import CircuitBreakerRegistry, SingleFlightCache
from ..core.security import validate_domain, validate_public_ip, validate_public_url
from ..core.storage import Storage
from ..core.telemetry import RequestTrace
from ..utils.logger import setup_logger
from .alert_webhooks import AlertWebhookDispatcher
from .async_web_crawler import AsyncWebCrawler
from .brand_radar import BrandRadar
from .domain_osint import DomainOSINTCollector
from .identity_osint import UsernameFootprintCollector, analyze_phone_offline
from .infra_osint import InfraOSINTCollector
from .leak_intelligence import LeakIntelligenceEngine, validate_email
from .pii_secret_scanner import scan_text_for_exposure
from .threat_feeds import ThreatFeedsEngine

logger = setup_logger(__name__)


class OSINTOrchestrator:
    """
    AI 3/5 — Fixed Workflow First:
    Deterministic async collector DAG -> Threat Feeds enrichment -> deduplicate & store findings
    -> Hybrid RAG + Grounded AI Analyst -> Alert Webhook dispatch -> live SSE events at every stage.
    """

    def __init__(
        self,
        *,
        storage: Storage,
        cache: SingleFlightCache,
        circuits: CircuitBreakerRegistry,
        event_bus: SSEEventBus,
    ):
        self.storage = storage
        self.cache = cache
        self.circuits = circuits
        self.event_bus = event_bus
        self.threat_feeds = ThreatFeedsEngine(cache=cache, circuits=circuits)
        self.webhooks = AlertWebhookDispatcher(circuits=circuits)
        self.leak_engine = LeakIntelligenceEngine(storage=storage, cache=cache, circuits=circuits)
        self.domain_osint = DomainOSINTCollector(cache=cache, circuits=circuits)
        self.brand_radar = BrandRadar(cache=cache)
        self.infra_osint = InfraOSINTCollector(
            cache=cache, circuits=circuits, threat_feeds=self.threat_feeds
        )
        self.username_osint = UsernameFootprintCollector(cache=cache)
        self.rag = HybridRAGRetriever(storage=storage)
        self.analyst = AIExposureAnalyst(rag=self.rag, circuits=circuits)

    def _emit(self, job_id: str, event: str, payload: Dict[str, Any]) -> None:
        self.event_bus.publish(job_id, event, {"job_id": job_id, **payload})

    async def execute_job(self, job_payload: Dict[str, Any]) -> Dict[str, Any]:
        job_id = job_payload["job_id"]
        org_id = job_payload["org_id"]
        scan_type = job_payload["scan_type"]
        target = job_payload["target"]
        options = job_payload.get("options") or {}
        redact = bool(options.get("redact", True))

        trace = RequestTrace(trace_id=job_id)
        self.storage.update_scan_job(
            job_id, status="running", attempts=job_payload.get("attempts", 1)
        )
        self._emit(job_id, "scan_started", {"scan_type": scan_type, "target": target})

        summary: Dict[str, Any] = {"scan_type": scan_type, "target": target}
        raw_findings: List[Dict[str, Any]] = []

        try:
            with trace.span("collectors_ms"):
                if scan_type == "individual":
                    summary, raw_findings = await self._run_individual(job_id, target, options, redact)
                elif scan_type == "organization":
                    summary, raw_findings = await self._run_organization(job_id, target, options, redact)
                elif scan_type == "brand":
                    summary, raw_findings = await self._run_brand(job_id, target, options)
                elif scan_type == "staff_audit":
                    summary, raw_findings = await self._run_staff_audit(job_id, options, redact)
                elif scan_type == "infrastructure":
                    summary, raw_findings = await self._run_infrastructure(job_id, target)
                elif scan_type == "threat_intel":
                    summary, raw_findings = await self._run_threat_intel(job_id, target, options, redact)
                elif scan_type == "pii_scan":
                    summary, raw_findings = await self._run_pii_scan(job_id, target, options, redact)
                elif scan_type == "darkweb_crawl":
                    summary, raw_findings = await self._run_darkweb_crawl(job_id, org_id, target, options, redact)
                else:
                    raise ValueError(f"Unsupported scan_type: {scan_type}")

            with trace.span("db_ms"):
                stored_findings = self.storage.add_findings(job_id, org_id, raw_findings)

            for f in stored_findings[:30]:
                self._emit(
                    job_id,
                    "finding_discovered",
                    {
                        "finding_id": f["id"],
                        "severity": f["severity"],
                        "category": f["category"],
                        "title": f["title"],
                        "collector": f["collector"],
                    },
                )

            self._emit(job_id, "collector_completed", {"stage": "ai_analyst", "status": "synthesizing"})
            with trace.span("ai_rag_llm_ms"):
                ai_analysis = await self.analyst.analyze_scan(
                    scan_type=scan_type,
                    target=target,
                    findings=stored_findings,
                )

            risk_score = ai_analysis["risk_score"]
            severity = ai_analysis["severity"]
            if not stored_findings:
                risk_score, severity = compute_deterministic_risk(stored_findings)

            summary["findings_count"] = len(stored_findings)
            summary["severity_breakdown"] = {
                s: sum(1 for f in stored_findings if f["severity"] == s)
                for s in ("critical", "high", "medium", "low", "info")
            }

            with trace.span("db_ms"):
                updated = self.storage.update_scan_job(
                    job_id,
                    status="completed",
                    risk_score=risk_score,
                    severity=severity,
                    summary=summary,
                    ai_analysis=ai_analysis,
                    trace=trace.to_dict(),
                    completed=True,
                )

            if options.get("monitored_asset_id"):
                self.storage.update_monitored_asset_scan(
                    options["monitored_asset_id"], job_id, risk_score, len(stored_findings)
                )

            if updated:
                webhook_res = await self.webhooks.notify_if_threshold(updated, stored_findings)
                if webhook_res.get("dispatched"):
                    self._emit(job_id, "webhook_dispatched", webhook_res)

            self._emit(
                job_id,
                "scan_completed",
                {
                    "status": "completed",
                    "risk_score": risk_score,
                    "severity": severity,
                    "findings_count": len(stored_findings),
                    "executive_summary": ai_analysis.get("executive_summary"),
                    "trace": trace.to_dict(),
                },
            )
            return updated or {}
        except Exception as exc:
            logger.exception(f"Scan {job_id} ({scan_type}) failed: {exc}")
            self.storage.update_scan_job(
                job_id,
                status="failed",
                error_message=str(exc),
                trace=trace.to_dict(),
                completed=True,
            )
            self._emit(job_id, "scan_failed", {"status": "failed", "error": str(exc)})
            raise

    async def _run_individual(
        self, job_id: str, target: str, options: Dict[str, Any], redact: bool
    ) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
        summary: Dict[str, Any] = {"mode": "individual", "target": target}
        findings: List[Dict[str, Any]] = []
        tasks = []

        email = options.get("email") or (target if "@" in target else None)
        phone = options.get("phone") or (target if target.strip().startswith("+") else None)
        username = options.get("username") or (target if not email and not phone else None)

        if email:
            clean_email = validate_email(email)
            self._emit(job_id, "collector_started", {"collector": "leak_intelligence"})
            self._emit(job_id, "collector_started", {"collector": "hudson_rock_and_feeds"})
            tasks.append(("email", self.leak_engine.check_email_exposure(clean_email, redact=redact)))
            tasks.append(("email_feeds", self.threat_feeds.enrich_indicator(clean_email, kind="email", redact=redact)))
            dom = clean_email.split("@", 1)[1]
            tasks.append(("email_domain_dns", self.domain_osint.dns_and_email_posture(dom)))

        if username:
            self._emit(job_id, "collector_started", {"collector": "username_footprint"})
            tasks.append(("username", self.username_osint.discover(username)))
            tasks.append(("username_feeds", self.threat_feeds.enrich_indicator(username, kind="username", redact=redact)))

        if phone:
            self._emit(job_id, "collector_started", {"collector": "phone_osint_offline"})
            phone_res = analyze_phone_offline(phone, default_region=options.get("region", "NG"))
            summary["phone_intel"] = {k: v for k, v in phone_res.items() if k != "findings"}
            findings.extend(phone_res["findings"])
            self._emit(job_id, "collector_completed", {"collector": "phone_osint_offline"})

        if tasks:
            results = await asyncio.gather(*(t[1] for t in tasks), return_exceptions=True)
            for (name, _), res in zip(tasks, results):
                if isinstance(res, Exception):
                    summary[f"{name}_error"] = str(res)
                    continue
                if name == "email":
                    summary["email_exposure"] = {k: v for k, v in res.items() if k != "findings"}
                    findings.extend(res.get("findings", []))
                elif name in ("email_feeds", "username_feeds"):
                    summary[name] = {k: v for k, v in res.items() if k != "findings"}
                    findings.extend(res.get("findings", []))
                elif name == "email_domain_dns":
                    summary["email_domain_posture"] = res.get("email_security")
                elif name == "username":
                    summary["username_footprint"] = {k: v for k, v in res.items() if k != "findings"}
                    findings.extend(res.get("findings", []))
                self._emit(job_id, "collector_completed", {"collector": name})

        return summary, findings

    async def _run_organization(
        self, job_id: str, target: str, options: Dict[str, Any], redact: bool
    ) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
        clean = validate_domain(target)
        self._emit(job_id, "collector_started", {"collector": "domain_osint"})
        self._emit(job_id, "collector_started", {"collector": "threat_feeds_domain"})
        if options.get("include_brand_radar", True):
            self._emit(job_id, "collector_started", {"collector": "brand_radar"})

        include_brand = bool(options.get("include_brand_radar", True))
        dom_task = self.domain_osint.full_domain_osint(clean)
        feeds_task = self.threat_feeds.enrich_indicator(clean, kind="domain", redact=redact)
        brand_task = (
            self.brand_radar.scan_brand(clean, max_candidates=int(options.get("max_lookalikes", 25)))
            if include_brand
            else asyncio.sleep(0, result=None)
        )
        dom_res, feeds_res, brand_res = await asyncio.gather(dom_task, feeds_task, brand_task)
        self._emit(job_id, "collector_completed", {"collector": "domain_osint"})
        self._emit(job_id, "collector_completed", {"collector": "threat_feeds_domain"})

        findings: List[Dict[str, Any]] = list(dom_res.get("findings", []))
        findings.extend(feeds_res.get("findings", []))

        summary: Dict[str, Any] = {
            "domain": clean,
            "email_security": dom_res.get("dns", {}).get("email_security"),
            "dns_records": dom_res.get("dns", {}).get("records"),
            "rdap": dom_res.get("rdap"),
            "certificate_transparency": dom_res.get("certificate_transparency"),
            "wayback_sensitive_count": len(dom_res.get("wayback", {}).get("sensitive_urls", [])),
            "urlscan_total": dom_res.get("urlscan", {}).get("total", 0),
            "http_security": dom_res.get("http_security"),
            "github_leaks": dom_res.get("github_leaks"),
            "threat_feeds": feeds_res.get("feeds", {}),
        }

        if brand_res:
            self._emit(job_id, "collector_completed", {"collector": "brand_radar"})
            summary["brand_radar"] = {k: v for k, v in brand_res.items() if k != "findings"}
            findings.extend(brand_res.get("findings", []))

        # Correlate resolved public IPs via Shodan InternetDB + CISA KEV + Threat Feeds
        resolved_ips = dom_res.get("resolved_ips", [])[:3]
        if resolved_ips:
            self._emit(job_id, "collector_started", {"collector": "infra_osint"})
            ip_results = await asyncio.gather(
                *[self.infra_osint.inspect_ip(ip) for ip in resolved_ips],
                return_exceptions=True,
            )
            infra_summaries = []
            for r in ip_results:
                if isinstance(r, Exception):
                    continue
                infra_summaries.append({k: v for k, v in r.items() if k != "findings"})
                findings.extend(r.get("findings", []))
            summary["infrastructure"] = infra_summaries
            self._emit(job_id, "collector_completed", {"collector": "infra_osint"})

        # Correlate against locally crawled dark-web/paste leaks
        local_leaks = self.storage.search_crawled_leaks(clean, limit=25)
        summary["local_crawled_leaks_count"] = len(local_leaks)
        if local_leaks:
            findings.append(
                {
                    "collector": "crawled_leak_index",
                    "category": "darkweb_leak",
                    "severity": "critical",
                    "title": f"Domain '{clean}' Matched {len(local_leaks)} Crawled Paste/Dark-Web Leak(s)",
                    "entity_type": "domain",
                    "normalized_value": clean,
                    "source_url": local_leaks[0].get("url"),
                    "confidence": "verified",
                    "evidence": {"matches": local_leaks[:10]},
                }
            )

        return summary, findings

    async def _run_brand(
        self, job_id: str, target: str, options: Dict[str, Any]
    ) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
        clean = validate_domain(target)
        self._emit(job_id, "collector_started", {"collector": "brand_radar"})
        self._emit(job_id, "collector_started", {"collector": "ransomware_and_stealer_feeds"})
        res, rl, hr = await asyncio.gather(
            self.brand_radar.scan_brand(clean, max_candidates=int(options.get("max_lookalikes", 40))),
            self.threat_feeds.query_ransomware_live(clean),
            self.threat_feeds.query_hudson_rock(clean, "domain"),
        )
        self._emit(job_id, "collector_completed", {"collector": "brand_radar"})
        self._emit(job_id, "collector_completed", {"collector": "ransomware_and_stealer_feeds"})

        findings = list(res.get("findings", []))
        if rl.get("victims"):
            findings.append(
                {
                    "collector": "ransomware_live",
                    "category": "ransomware_leak",
                    "severity": "critical",
                    "title": f"Ransomware Leak-Site Mention for Brand '{clean}' ({len(rl['victims'])} hit(s))",
                    "entity_type": "domain",
                    "normalized_value": clean,
                    "source_url": rl.get("source_url"),
                    "confidence": "possible",
                    "evidence": rl,
                }
            )
        if hr.get("compromised"):
            findings.append(
                {
                    "collector": "hudson_rock",
                    "category": "infostealer",
                    "severity": "critical",
                    "title": f"Brand '{clean}' Credentials Found in Infostealer Logs (Hudson Rock)",
                    "entity_type": "domain",
                    "normalized_value": clean,
                    "source_url": hr.get("source_url"),
                    "confidence": "verified",
                    "evidence": hr,
                }
            )

        summary = {k: v for k, v in res.items() if k != "findings"}
        summary["ransomware_live"] = rl
        summary["hudson_rock"] = hr
        return summary, findings

    async def _run_staff_audit(
        self, job_id: str, options: Dict[str, Any], redact: bool
    ) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
        emails = options.get("emails") or []
        self._emit(job_id, "collector_started", {"collector": "staff_leak_audit", "count": len(emails)})
        res = await self.leak_engine.audit_staff_emails(emails, redact=redact)
        self._emit(job_id, "collector_completed", {"collector": "staff_leak_audit"})
        return {k: v for k, v in res.items() if k != "findings"}, res.get("findings", [])

    async def _run_infrastructure(
        self, job_id: str, target: str
    ) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
        clean_ip = validate_public_ip(target)
        self._emit(job_id, "collector_started", {"collector": "infra_osint"})
        res = await self.infra_osint.inspect_ip(clean_ip, include_threat_feeds=True)
        self._emit(job_id, "collector_completed", {"collector": "infra_osint"})
        return {k: v for k, v in res.items() if k != "findings"}, res.get("findings", [])

    async def _run_threat_intel(
        self, job_id: str, target: str, options: Dict[str, Any], redact: bool
    ) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
        self._emit(job_id, "collector_started", {"collector": "threat_feeds"})
        res = await self.threat_feeds.enrich_indicator(
            target, kind=options.get("indicator_type"), redact=redact
        )
        self._emit(job_id, "collector_completed", {"collector": "threat_feeds"})
        return {k: v for k, v in res.items() if k != "findings"}, res.get("findings", [])

    async def _run_pii_scan(
        self, job_id: str, target: str, options: Dict[str, Any], redact: bool
    ) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
        content = options.get("content") or target
        self._emit(job_id, "collector_started", {"collector": "pii_secret_scanner"})
        res = scan_text_for_exposure(content, redact=redact)
        self._emit(job_id, "collector_completed", {"collector": "pii_secret_scanner"})
        return {k: v for k, v in res.items() if k != "findings"}, res.get("findings", [])

    async def _run_darkweb_crawl(
        self,
        job_id: str,
        org_id: str,
        target: str,
        options: Dict[str, Any],
        redact: bool,
    ) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
        use_tor = bool(options.get("use_tor", True))
        validate_public_url(target, allow_onion=use_tor, resolve_dns=not use_tor)
        self._emit(job_id, "collector_started", {"collector": "async_web_crawler", "use_tor": use_tor})
        crawler = AsyncWebCrawler(
            seeds=[target],
            concurrency=int(options.get("concurrency", 2)),
            max_depth=int(options.get("max_depth", 1)),
            max_pages=int(options.get("max_pages", 10)),
            use_tor=use_tor,
            redact_pii=redact,
            storage=self.storage,
            org_id=org_id,
        )
        pages = await crawler.run()
        self._emit(job_id, "collector_completed", {"collector": "async_web_crawler", "pages": len(pages)})

        findings: List[Dict[str, Any]] = []
        for page in pages:
            for kind, vals in (page.get("leak_indicators") or {}).items():
                findings.append(
                    {
                        "collector": "async_web_crawler",
                        "category": "darkweb_leak" if use_tor else "secret",
                        "severity": "critical",
                        "title": f"Crawled Leak Indicator ({kind}) on {page['url']}",
                        "entity_type": kind,
                        "normalized_value": vals[0] if vals else page["url"],
                        "source_url": page["url"],
                        "confidence": "verified",
                        "evidence": {"samples": vals[:10], "sha256": page["content_sha256"]},
                    }
                )
        return {"pages_indexed": len(pages), "use_tor": use_tor, "pages": pages[:20]}, findings
