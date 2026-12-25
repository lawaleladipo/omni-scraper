from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.testclient import TestClient

from omni_scraper.api.app import create_app
from omni_scraper.config.settings import config
from omni_scraper.core.turnstile import get_expected_hostnames, verify_turnstile_token


def test_turnstile_production_strips_localhost_from_hostnames(monkeypatch):
    monkeypatch.setitem(config.config["platform"], "env", "production")
    monkeypatch.setitem(
        config.config["turnstile"],
        "hostnames",
        ["localhost", "127.0.0.1", "omni-scraper.vercel.app"],
    )
    hosts = get_expected_hostnames()
    assert "omni-scraper.vercel.app" in hosts
    assert "localhost" not in hosts
    assert "127.0.0.1" not in hosts


def test_turnstile_siteverify_enforces_action_hostname_and_fails_closed(monkeypatch):
    monkeypatch.setitem(config.config["platform"], "env", "production")
    monkeypatch.setitem(config.config["turnstile"], "secret", "test_secret_value")
    monkeypatch.setitem(config.config["turnstile"], "site_key", "0x4AAAAA_TEST")
    monkeypatch.setitem(config.config["turnstile"], "hostnames", ["omni-scraper.vercel.app"])

    app = create_app(db_path=":memory:")
    with TestClient(app) as client:
        # Public config exposes sitekey + enabled, never secret
        cfg = client.get("/api/v1/config/public").json()["data"]
        assert cfg["turnstile_enabled"] is True
        assert cfg["turnstile_site_key"] == "0x4AAAAA_TEST"
        assert "secret" not in cfg

        # Missing token -> 403 fail closed
        missing = client.post(
            "/api/v1/scans",
            json={"scan_type": "pii_scan", "target": "hello"},
        )
        assert missing.status_code == 403
        assert missing.json()["error"]["code"] == "TURNSTILE_FAILED"

        # Mismatched action -> 403
        bad_action_resp = MagicMock(status_code=200)
        bad_action_resp.json.return_value = {
            "success": True,
            "action": "wrong_action",
            "hostname": "omni-scraper.vercel.app",
        }
        with patch("httpx.AsyncClient.post", new=AsyncMock(return_value=bad_action_resp)):
            bad = client.post(
                "/api/v1/scans",
                headers={"X-Turnstile-Token": "valid-looking-token"},
                json={"scan_type": "pii_scan", "target": "hello"},
            )
            assert bad.status_code == 403

        # Valid success + action + hostname -> passes through!
        good_resp = MagicMock(status_code=200)
        good_resp.json.return_value = {
            "success": True,
            "action": "run_scan",
            "hostname": "omni-scraper.vercel.app",
        }
        with patch("httpx.AsyncClient.post", new=AsyncMock(return_value=good_resp)):
            ok = client.post(
                "/api/v1/scans",
                headers={"X-Turnstile-Token": "fresh-real-token"},
                json={"scan_type": "pii_scan", "target": "AKIAIOSFODNN7EXAMPLE"},
            )
            assert ok.status_code == 202

        # Network error during siteverify -> fails closed (403)
        with patch("httpx.AsyncClient.post", new=AsyncMock(side_effect=RuntimeError("timeout"))):
            err = client.post(
                "/api/v1/scans",
                headers={"X-Turnstile-Token": "token"},
                json={"scan_type": "pii_scan", "target": "hello"},
            )
            assert err.status_code == 403


def test_serverless_mode_completes_scan_inline_for_vercel(monkeypatch):
    monkeypatch.setitem(config.config["platform"], "serverless", True)
    monkeypatch.setitem(config.config["turnstile"], "secret", "")
    app = create_app(db_path=":memory:")
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/scans",
            json={"scan_type": "pii_scan", "target": "AWS=AKIAIOSFODNN7EXAMPLE"},
        )
        assert resp.status_code == 202
        data = resp.json()["data"]
        assert data["job"]["status"] == "completed"
        assert data["job"]["risk_score"] >= 30
        assert len(data["findings"]) >= 1
        assert verify_turnstile_token is not None
