"""SSRF-guarded Outbound Alerting Webhook Dispatcher (Slack, Discord, Microsoft Teams, Generic JSON)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import httpx

from ..config.settings import config
from ..core.resilience import CircuitBreakerRegistry, async_retry
from ..core.security import validate_public_url
from ..utils.logger import setup_logger

logger = setup_logger(__name__)


def detect_webhook_format(url: str, configured_format: str = "auto") -> str:
    if configured_format and configured_format != "auto":
        return configured_format.lower()
    lower = (url or "").lower()
    if "hooks.slack.com" in lower:
        return "slack"
    if "discord.com/api/webhooks" in lower or "discordapp.com/api/webhooks" in lower:
        return "discord"
    if "webhook.office.com" in lower or "logic.azure.com" in lower:
        return "teams"
    return "generic"


def build_webhook_payload(
    *,
    fmt: str,
    job: Dict[str, Any],
    findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    sev = str(job.get("severity", "info")).upper()
    score = int(job.get("risk_score", 0))
    target = str(job.get("target", ""))[:120]
    scan_type = str(job.get("scan_type", "scan"))
    ai = job.get("ai_analysis") or {}
    summary = str(ai.get("executive_summary") or f"Completed {scan_type} scan on {target}.")[:500]
    top_titles = [f"[{f.get('severity', 'info').upper()}] {f.get('title')}" for f in findings[:5]]

    if fmt == "slack":
        bullet_block = "\n".join(f"• {t}" for t in top_titles) or "• No high-risk findings."
        return {
            "text": f"[Omni-Scraper] {sev} Exposure ({score}/100) on {target}",
            "blocks": [
                {
                    "type": "header",
                    "text": {"type": "plain_text", "text": f"Omni-Scraper Alert — {sev} ({score}/100)"},
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Scan Type:*\n`{scan_type}`"},
                        {"type": "mrkdwn", "text": f"*Target:*\n`{target}`"},
                        {"type": "mrkdwn", "text": f"*Scan ID:*\n`{job.get('id')}`"},
                        {"type": "mrkdwn", "text": f"*Findings:*\n{len(findings)}"},
                    ],
                },
                {"type": "section", "text": {"type": "mrkdwn", "text": f"*Executive Summary:*\n{summary}"}},
                {"type": "section", "text": {"type": "mrkdwn", "text": f"*Top Findings:*\n{bullet_block}"}},
            ],
        }

    if fmt == "discord":
        color_map = {"CRITICAL": 0xEF4444, "HIGH": 0xF97316, "MEDIUM": 0xEAB308, "LOW": 0x38BDF8}
        return {
            "embeds": [
                {
                    "title": f"Omni-Scraper Alert: {sev} ({score}/100) — {target}",
                    "description": summary,
                    "color": color_map.get(sev, 0x38BDF8),
                    "fields": [
                        {"name": "Scan Type", "value": scan_type, "inline": True},
                        {"name": "Findings", "value": str(len(findings)), "inline": True},
                        {"name": "Top Indicators", "value": "\n".join(top_titles) or "None", "inline": False},
                    ],
                }
            ]
        }

    if fmt == "teams":
        return {
            "@type": "MessageCard",
            "@context": "https://schema.org/extensions",
            "summary": f"Omni-Scraper Alert ({sev} {score}/100) on {target}",
            "themeColor": "EF4444" if sev == "CRITICAL" else "F97316",
            "title": f"Omni-Scraper Exposure Alert — {sev} ({score}/100)",
            "text": summary,
            "sections": [{"facts": [{"name": "Target", "value": target}, {"name": "Findings", "value": str(len(findings))}]}],
        }

    return {
        "event": "omni_scraper.exposure_alert",
        "job_id": job.get("id"),
        "scan_type": scan_type,
        "target": target,
        "risk_score": score,
        "severity": sev.lower(),
        "findings_count": len(findings),
        "executive_summary": summary,
        "top_findings": top_titles,
    }


class AlertWebhookDispatcher:
    """Delivers high-severity exposure alerts to Slack, Discord, Teams, or SIEM webhooks safely."""

    def __init__(self, circuits: Optional[CircuitBreakerRegistry] = None):
        self.circuits = circuits or CircuitBreakerRegistry()
        self.webhook_url = config.get("webhooks.url", "")
        self.webhook_format = config.get("webhooks.format", "auto")
        self.min_risk_score = int(config.get("webhooks.min_risk_score", 70))

    async def notify_if_threshold(
        self,
        job: Dict[str, Any],
        findings: List[Dict[str, Any]],
        *,
        override_url: Optional[str] = None,
        force: bool = False,
    ) -> Dict[str, Any]:
        url = (override_url or self.webhook_url or "").strip()
        if not url:
            return {"dispatched": False, "reason": "not_configured"}
        score = int(job.get("risk_score", 0))
        if not force and score < self.min_risk_score:
            return {"dispatched": False, "reason": f"below_threshold_{self.min_risk_score}"}

        validate_public_url(url, allow_onion=False, resolve_dns=True)
        fmt = detect_webhook_format(url, self.webhook_format)
        payload = build_webhook_payload(fmt=fmt, job=job, findings=findings)

        cb = self.circuits.get("alert_webhook")

        async def _post() -> int:
            async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
                resp = await client.post(url, json=payload, headers={"User-Agent": "OmniScraper/1.1"})
                if resp.status_code >= 500 or resp.status_code == 429:
                    resp.raise_for_status()
                return resp.status_code

        try:
            status_code = await cb.call(
                lambda: async_retry(
                    _post,
                    max_retries=2,
                    retry_if=lambda e: isinstance(e, (httpx.HTTPError, httpx.TimeoutException)),
                )
            )
            return {"dispatched": 200 <= status_code < 300, "format": fmt, "http_status": status_code}
        except Exception as exc:
            logger.warning(f"Alert webhook delivery failed: {exc}")
            return {"dispatched": False, "format": fmt, "error": str(exc)}
