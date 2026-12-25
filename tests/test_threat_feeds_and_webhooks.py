import asyncio
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from omni_scraper.api.app import create_app
from omni_scraper.modules.alert_webhooks import (
    AlertWebhookDispatcher,
    build_webhook_payload,
    detect_webhook_format,
)
from omni_scraper.modules.infra_osint import InfraOSINTCollector
from omni_scraper.modules.threat_feeds import ThreatFeedsEngine, detect_indicator_type


def test_detect_indicator_type():
    assert detect_indicator_type("1.1.1.1") == "ip"
    assert detect_indicator_type("example.com") == "domain"
    assert detect_indicator_type("secops@example.com") == "email"
    assert detect_indicator_type("a" * 64) == "sha256"
    assert detect_indicator_type("lawaleladipo") == "username"


def test_threat_feeds_domain_enrichment_normalizes_all_findings():
    engine = ThreatFeedsEngine()
    with (
        patch.object(
            engine,
            "query_hudson_rock",
            new=AsyncMock(
                return_value={
                    "provider": "hudson_rock",
                    "status": "compromised",
                    "compromised": True,
                    "stealer_records": 4,
                    "employees_compromised": 3,
                    "users_compromised": 12,
                    "source_url": "https://www.hudsonrock.com/",
                }
            ),
        ),
        patch.object(
            engine,
            "query_ransomware_live",
            new=AsyncMock(
                return_value={
                    "provider": "ransomware_live",
                    "status": "matched",
                    "victims": [{"victim": "Example Corp", "group": "lockbit3"}],
                    "source_url": "https://www.ransomware.live/",
                }
            ),
        ),
        patch.object(
            engine,
            "query_alienvault_otx",
            new=AsyncMock(
                return_value={
                    "provider": "alienvault_otx",
                    "status": "flagged",
                    "pulse_count": 7,
                    "tags": ["phishing"],
                    "pulses": [{"name": "Campaign X"}],
                    "source_url": "https://otx.alienvault.com/",
                }
            ),
        ),
        patch.object(
            engine,
            "query_abusech_urlhaus",
            new=AsyncMock(
                return_value={
                    "provider": "abusech_urlhaus",
                    "status": "malicious",
                    "matches": 2,
                    "source_url": "https://urlhaus.abuse.ch/",
                }
            ),
        ),
        patch.object(
            engine,
            "query_abusech_threatfox",
            new=AsyncMock(return_value={"provider": "abusech_threatfox", "status": "clean", "iocs": []}),
        ),
        patch.object(
            engine,
            "query_virustotal",
            new=AsyncMock(
                return_value={
                    "provider": "virustotal",
                    "status": "malicious",
                    "malicious": 5,
                    "suspicious": 1,
                    "source_url": "https://www.virustotal.com/",
                }
            ),
        ),
        patch.object(
            engine,
            "query_securitytrails",
            new=AsyncMock(return_value={"provider": "securitytrails", "status": "not_configured"}),
        ),
    ):
        res = asyncio.run(engine.enrich_indicator("example.com", kind="domain"))
        collectors = {f["collector"] for f in res["findings"]}
        assert "hudson_rock" in collectors
        assert "ransomware_live" in collectors
        assert "alienvault_otx" in collectors
        assert "abusech_urlhaus" in collectors
        assert "virustotal" in collectors
        assert any(f["category"] == "infostealer" and f["severity"] == "critical" for f in res["findings"])


def test_infra_osint_escalates_shodan_cve_via_cisa_kev():
    feeds = ThreatFeedsEngine()
    infra = InfraOSINTCollector(threat_feeds=feeds)

    with (
        patch.object(
            infra,
            "query_internetdb",
            new=AsyncMock(
                return_value={
                    "status": "ok",
                    "ip": "93.184.216.34",
                    "ports": [443, 6379],
                    "vulns": ["CVE-2024-3400", "CVE-2020-9999"],
                    "cpes": [],
                    "hostnames": ["edge.example.com"],
                    "tags": [],
                }
            ),
        ),
        patch.object(
            infra,
            "query_ip_rdap",
            new=AsyncMock(return_value={"status": "ok", "name": "EXAMPLE-NET"}),
        ),
        patch.object(
            feeds,
            "get_cisa_kev_index",
            new=AsyncMock(
                return_value={
                    "CVE-2024-3400": {
                        "cve_id": "CVE-2024-3400",
                        "vendor": "Palo Alto Networks",
                        "product": "PAN-OS",
                        "name": "Command Injection",
                        "due_date": "2024-04-19",
                        "ransomware_use": "Known",
                    }
                }
            ),
        ),
        patch.object(
            feeds,
            "enrich_indicator",
            new=AsyncMock(return_value={"feeds": {}, "findings": []}),
        ),
    ):
        res = asyncio.run(infra.inspect_ip("93.184.216.34"))
        assert res["cisa_kev"]["status"] == "actively_exploited"
        assert res["cisa_kev"]["matched_count"] == 1
        assert any(f["collector"] == "cisa_kev" and f["severity"] == "critical" for f in res["findings"])
        assert any("6379" in f["title"] for f in res["findings"])


def test_webhook_format_detection_payloads_and_threshold():
    assert detect_webhook_format("https://hooks.slack.com/services/T1/B1/abc") == "slack"
    assert detect_webhook_format("https://discord.com/api/webhooks/123/xyz") == "discord"
    assert detect_webhook_format("https://org.webhook.office.com/webhookb2/123") == "teams"
    assert detect_webhook_format("https://siem.example.com/ingest") == "generic"

    job = {
        "id": "scan_1",
        "scan_type": "organization",
        "target": "example.com",
        "risk_score": 90,
        "severity": "critical",
        "ai_analysis": {"executive_summary": "Critical infostealer & KEV findings."},
    }
    findings = [{"severity": "critical", "title": "CISA KEV CVE-2024-3400"}]
    assert "blocks" in build_webhook_payload(fmt="slack", job=job, findings=findings)
    assert "embeds" in build_webhook_payload(fmt="discord", job=job, findings=findings)
    assert build_webhook_payload(fmt="teams", job=job, findings=findings)["@type"] == "MessageCard"
    assert build_webhook_payload(fmt="generic", job=job, findings=findings)["risk_score"] == 90

    dispatcher = AlertWebhookDispatcher()
    dispatcher.webhook_url = "https://siem.example.com/hook"
    dispatcher.min_risk_score = 70
    skipped = asyncio.run(dispatcher.notify_if_threshold({**job, "risk_score": 20}, []))
    assert skipped["dispatched"] is False
    assert "below_threshold" in skipped["reason"]


def test_api_v1_feeds_status_cisa_kev_threat_feeds_and_webhook_ssrf_guard():
    app = create_app(db_path=":memory:")
    with TestClient(app) as client:
        st = client.get("/api/v1/feeds/status")
        assert st.status_code == 200
        d = st.json()["data"]
        assert d["total_integrations"] == 28
        assert d["free_zero_key_feeds"]["hudson_rock_infostealer_free"] is True
        assert d["free_zero_key_feeds"]["cisa_kev_catalog_free"] is True
        assert d["free_zero_key_feeds"]["ransomware_live_free"] is True

        # SSRF blocked on private IP in /api/v1/tools/threat-feeds
        bad_ip = client.post("/api/v1/tools/threat-feeds", json={"indicator": "10.0.0.5", "kind": "ip"})
        assert bad_ip.status_code == 400
        assert bad_ip.json()["error"]["code"] == "SSRF_BLOCKED"

        # Unauthenticated webhook test rejected (401)
        unauth_wh = client.post("/api/v1/webhooks/test", json={"webhook_url": "http://169.254.169.254/latest/meta-data/"})
        assert unauth_wh.status_code == 401

        # Authenticated org_admin still blocked by SSRF guard on internal webhook URL
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "email": "admin@example.org",
                "full_name": "Wale Oladipo",
                "password": "AdminStrongPassword!2026",
            },
        )
        token = reg.json()["data"]["access_token"]
        bad_wh = client.post(
            "/api/v1/webhooks/test",
            headers={"Authorization": f"Bearer {token}"},
            json={"webhook_url": "http://169.254.169.254/latest/meta-data/"},
        )
        assert bad_wh.status_code == 400
        assert bad_wh.json()["error"]["code"] == "SSRF_BLOCKED"

        # Mocked CISA KEV tool endpoint
        with patch.object(
            client.app.state.runtime.orchestrator.threat_feeds,
            "get_cisa_kev_index",
            new=AsyncMock(
                return_value={
                    "CVE-2021-44228": {
                        "cve_id": "CVE-2021-44228",
                        "vendor": "Apache",
                        "product": "Log4j",
                        "name": "Log4Shell",
                        "due_date": "2021-12-24",
                        "ransomware_use": "Known",
                    }
                }
            ),
        ):
            kev = client.post("/api/v1/tools/cisa-kev", json={"cves": ["CVE-2021-44228", "CVE-2099-0001"]})
            assert kev.status_code == 200
            assert kev.json()["data"]["matched_count"] == 1
            assert kev.json()["data"]["matches"][0]["cve_id"] == "CVE-2021-44228"
