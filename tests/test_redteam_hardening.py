"""Adversarial red-team regression tests proving all 5 hardened attack vectors are blocked."""

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.testclient import TestClient
import pytest

from omni_scraper.api.app import create_app
from omni_scraper.config.settings import config
from omni_scraper.core.security import (
    SSRFError,
    create_anon_workspace_cookie,
    safe_httpx_get,
    verify_anon_workspace_cookie,
)


def test_redteam_cross_user_anonymous_session_isolation():
    """Visitor B MUST NOT be able to list, inspect, stream, or export Visitor A's scans."""
    app = create_app(db_path=":memory:")
    with TestClient(app) as client:
        # Visitor A creates a scan -> gets signed HttpOnly omni_ws cookie
        res_a = client.post(
            "/api/v1/scans",
            json={"scan_type": "pii_scan", "target": "AWS=AKIAIOSFODNN7EXAMPLE"},
        )
        assert res_a.status_code == 202
        assert "omni_ws" in res_a.cookies
        job_a = res_a.json()["data"]["job"]["id"]

        # Visitor A can see their own scan
        assert client.get(f"/api/v1/scans/{job_a}").status_code == 200
        assert len(client.get("/api/v1/scans").json()["data"]) == 1

        # Simulate Visitor B (brand-new browser with no cookies!)
        client.cookies.clear()
        assert client.get("/api/v1/scans").json()["data"] == []
        assert client.get(f"/api/v1/scans/{job_a}").status_code == 404
        assert client.get(f"/api/v1/scans/{job_a}/stream").status_code == 404
        assert client.get(f"/api/v1/scans/{job_a}/export?format=json").status_code == 404

        # Tampered cookie fails HMAC verification and cannot read Visitor A's scan
        ws_id, cookie_val = create_anon_workspace_cookie()
        assert verify_anon_workspace_cookie(cookie_val) == ws_id
        assert verify_anon_workspace_cookie(cookie_val + "tampered") is None
        client.cookies.set("omni_ws", cookie_val + "tampered")
        assert client.get(f"/api/v1/scans/{job_a}").status_code == 404


def test_redteam_ssrf_blocks_302_redirect_to_cloud_metadata_and_loopback():
    """An attacker domain returning 302 -> 169.254.169.254 or 127.0.0.1 MUST be blocked."""
    redirect_to_metadata = MagicMock(
        status_code=302,
        headers={"location": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"},
    )
    with patch("httpx.AsyncClient.get", new=AsyncMock(return_value=redirect_to_metadata)):
        with pytest.raises(SSRFError):
            asyncio.run(safe_httpx_get("https://93.184.216.34/start", resolve_dns=False))

    redirect_to_loopback = MagicMock(
        status_code=301,
        headers={"location": "http://127.0.0.1:8000/api/v1/metrics"},
    )
    with patch("httpx.AsyncClient.get", new=AsyncMock(return_value=redirect_to_loopback)):
        with pytest.raises(SSRFError):
            asyncio.run(safe_httpx_get("https://93.184.216.34/start", resolve_dns=False))

    # Exceeding max redirect hops also raises SSRFError
    loop_redirect = MagicMock(status_code=302, headers={"location": "https://93.184.216.34/loop"})
    with patch("httpx.AsyncClient.get", new=AsyncMock(return_value=loop_redirect)):
        with pytest.raises(SSRFError):
            asyncio.run(safe_httpx_get("https://93.184.216.34/start", max_redirects=2, resolve_dns=False))


def test_redteam_auth_gates_crawler_webhooks_audit_logs_and_prod_metrics(monkeypatch):
    monkeypatch.setitem(config.config["platform"], "env", "production")
    app = create_app(db_path=":memory:")
    with TestClient(app) as client:
        # Anonymous darkweb/multi-page crawl blocked
        crawl = client.post(
            "/api/v1/scans",
            json={"scan_type": "darkweb_crawl", "target": "https://example.com", "options": {"use_tor": False}},
        )
        assert crawl.status_code == 401
        assert crawl.json()["error"]["code"] == "AUTH_REQUIRED"

        # Anonymous audit logs, webhooks/test, and production metrics blocked
        assert client.get("/api/v1/audit-logs").status_code == 401
        assert client.post("/api/v1/webhooks/test", json={}).status_code == 401
        assert client.get("/api/v1/metrics").status_code == 401

        # Production /api/health hides internal queue/database/tor diagnostics
        health = client.get("/api/health").json()["data"]
        assert health["status"] == "healthy"
        assert "queue" not in health
        assert "tor_socks_reachable" not in health

        # Authenticated org_admin can access metrics and audit logs; org_analyst cannot override webhook_url
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "email": "secadmin@example.org",
                "full_name": "Wale Oladipo",
                "password": "VeryStrongPassword!2026",
            },
        )
        admin_hdr = {"Authorization": f"Bearer {reg.json()['data']['access_token']}"}
        assert client.get("/api/v1/metrics", headers=admin_hdr).status_code == 200
        assert client.get("/api/v1/audit-logs", headers=admin_hdr).status_code == 200

        key_resp = client.post(
            "/api/v1/auth/api-keys",
            headers=admin_hdr,
            json={"name": "Analyst Key", "role": "org_analyst"},
        )
        analyst_hdr = {"X-API-Key": key_resp.json()["data"]["api_key"]}
        custom_wh = client.post(
            "/api/v1/webhooks/test",
            headers=analyst_hdr,
            json={"webhook_url": "https://hooks.slack.com/services/T1/B1/abc"},
        )
        assert custom_wh.status_code == 403


def test_redteam_payload_size_cap_413_and_login_brute_force_lockout():
    app = create_app(db_path=":memory:")
    with TestClient(app) as client:
        # 1. Oversized JSON payload rejected with HTTP 413 before handler parsing
        oversized = client.post(
            "/api/v1/tools/pii-scan",
            content=b"x" * (600 * 1024),
            headers={"Content-Type": "application/json"},
        )
        assert oversized.status_code == 413
        assert oversized.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"

        # 2. Brute-force login lockout after 5 failed attempts
        client.post(
            "/api/v1/auth/register",
            json={
                "email": "victim@example.org",
                "full_name": "Wale Oladipo",
                "password": "RealValidPassword!2026",
            },
        )
        for _ in range(5):
            r = client.post(
                "/api/v1/auth/login",
                json={"email": "victim@example.org", "password": "WrongPassword!1"},
            )
            assert r.status_code == 401

        # 6th attempt is locked out with HTTP 429 + Retry-After even with correct password
        locked = client.post(
            "/api/v1/auth/login",
            json={"email": "victim@example.org", "password": "RealValidPassword!2026"},
        )
        assert locked.status_code == 429
        assert locked.json()["error"]["code"] == "ACCOUNT_LOCKED"
        assert int(locked.headers["Retry-After"]) >= 1
