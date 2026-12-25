import time
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from omni_scraper.api.app import create_app


def _make_client():
    app = create_app(db_path=":memory:")
    return TestClient(app)


def test_preflight_security_headers_health_seo_and_error_pages():
    with _make_client() as client:
        # Home page & SEO metadata
        home = client.get("/")
        assert home.status_code == 200
        assert '<html lang="en">' in home.text
        assert 'property="og:title"' in home.text
        assert 'application/ld+json' in home.text
        assert home.headers["Strict-Transport-Security"].startswith("max-age=")
        assert "default-src 'self'" in home.headers["Content-Security-Policy"]
        assert home.headers["X-Content-Type-Options"] == "nosniff"
        assert home.headers["X-Frame-Options"] == "DENY"
        assert "Referrer-Policy" in home.headers
        assert "X-Request-Id" in home.headers

        # Health & Golden Signals Metrics
        health = client.get("/api/health")
        assert health.status_code == 200
        hdata = health.json()
        assert hdata["ok"] is True
        assert hdata["data"]["status"] == "healthy"
        assert hdata["data"]["providers"]["pwned_passwords_k_anonymity"] is True

        metrics = client.get("/api/v1/metrics")
        assert metrics.status_code == 200
        mdata = metrics.json()["data"]
        assert "p95" in mdata["golden_signals"]["latency_ms"]
        assert "rps_60s" in mdata["golden_signals"]["traffic"]

        # Preflight Discovery & Legal Routes
        assert client.get("/robots.txt").status_code == 200
        assert "Sitemap:" in client.get("/robots.txt").text
        assert client.get("/sitemap.xml").status_code == 200
        assert "Omni-Scraper" in client.get("/llms.txt").text
        assert client.get("/privacy").status_code == 200
        assert client.get("/terms").status_code == 200
        assert client.get("/favicon.svg").status_code == 200
        assert client.get("/manifest.webmanifest").status_code == 200

        # Custom 404 HTML & JSON
        nf_html = client.get("/nonexistent-page-xyz")
        assert nf_html.status_code == 404
        assert "404" in nf_html.text

        nf_api = client.get("/api/v1/scans/scan_does_not_exist")
        assert nf_api.status_code == 404
        assert nf_api.json()["ok"] is False


def test_auth_lifecycle_api_keys_and_domain_verification_gate():
    with _make_client() as client:
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "email": "lead@example.org",
                "full_name": "Wale Oladipo",
                "password": "SuperSecurePassword!2026",
                "org_name": "CSIRT Demo Org",
            },
        )
        assert reg.status_code == 201
        token = reg.json()["data"]["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        me = client.get("/api/v1/auth/me", headers=headers)
        assert me.status_code == 200
        assert me.json()["data"]["authenticated"] is True

        # Issue API key & authenticate with X-API-Key
        key_resp = client.post(
            "/api/v1/auth/api-keys",
            json={"name": "CI Pipeline", "role": "org_analyst"},
            headers=headers,
        )
        assert key_resp.status_code == 201
        api_key = key_resp.json()["data"]["api_key"]
        me_key = client.get("/api/v1/auth/me", headers={"X-API-Key": api_key})
        assert me_key.status_code == 200
        assert me_key.json()["data"]["auth_type"] == "api_key"

        # Bulk staff audit (>3 emails) blocked until domain TXT verified
        blocked = client.post(
            "/api/v1/scans",
            headers=headers,
            json={
                "scan_type": "staff_audit",
                "target": "bulk staff",
                "options": {
                    "emails": [
                        "a@example.org",
                        "b@example.org",
                        "c@example.org",
                        "d@example.org",
                    ]
                },
            },
        )
        assert blocked.status_code == 403
        assert blocked.json()["error"]["code"] == "DOMAIN_VERIFICATION_REQUIRED"

        # Challenge & mocked DNS TXT verify unlocks the domain
        chal = client.post(
            "/api/v1/domains/challenge",
            headers=headers,
            json={"domain": "example.org"},
        )
        assert chal.status_code == 201
        assert chal.json()["data"]["verification_token"].startswith("omni-scraper-verify=")

        with patch("omni_scraper.api.app.verify_domain_txt", return_value=(True, "Verified TXT")):
            ver = client.post(
                "/api/v1/domains/verify",
                headers=headers,
                json={"domain": "example.org"},
            )
            assert ver.status_code == 200
            assert ver.json()["data"]["verified"] is True

        # Logout revokes JWT server-side immediately
        assert client.post("/api/v1/auth/logout", headers=headers).status_code == 200
        assert client.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_async_scan_idempotency_sse_export_feedback_and_tools():
    with _make_client() as client:
        # 1. SSRF rejection on private IP scan
        ssrf = client.post(
            "/api/v1/scans",
            json={"scan_type": "infrastructure", "target": "169.254.169.254"},
        )
        assert ssrf.status_code == 400
        assert ssrf.json()["error"]["code"] == "SSRF_BLOCKED"

        # 2. Enqueue async PII scan with Idempotency-Key
        payload = {
            "scan_type": "pii_scan",
            "target": "AWS=AKIAIOSFODNN7EXAMPLE Card=4532-0151-1283-0366 Email=ceo@example.com",
            "options": {"redact": True},
        }
        r1 = client.post("/api/v1/scans", json=payload, headers={"Idempotency-Key": "idem-pii-1"})
        assert r1.status_code == 202
        job_id = r1.json()["data"]["job"]["id"]

        # Replaying same Idempotency-Key returns same job ID
        r2 = client.post("/api/v1/scans", json=payload, headers={"Idempotency-Key": "idem-pii-1"})
        assert r2.status_code == 202
        assert r2.json()["data"]["job"]["id"] == job_id
        assert r2.json()["meta"]["idempotent_replay"] is True

        # Wait briefly for background async worker to finish
        for _ in range(30):
            detail = client.get(f"/api/v1/scans/{job_id}").json()["data"]
            if detail["job"]["status"] == "completed":
                break
            time.sleep(0.05)

        assert detail["job"]["status"] == "completed"
        assert detail["job"]["risk_score"] >= 50
        assert detail["job"]["ai_analysis"] is not None
        assert len(detail["findings"]) >= 3

        # 3. SSE Stream replays completed scan history cleanly
        sse = client.get(f"/api/v1/scans/{job_id}/stream")
        assert sse.status_code == 200
        assert "text/event-stream" in sse.headers["content-type"]
        assert "event: scan_completed" in sse.text

        # 4. Export Markdown & CSV
        md = client.get(f"/api/v1/scans/{job_id}/export?format=markdown")
        assert md.status_code == 200
        assert "# Omni-Scraper Exposure & OSINT Intelligence Report" in md.text

        csv_out = client.get(f"/api/v1/scans/{job_id}/export?format=csv")
        assert csv_out.status_code == 200
        assert "severity,category,collector" in csv_out.text

        # 5. Submit AI Eval Feedback (👍/👎)
        fb = client.post(
            "/api/v1/feedback",
            json={"job_id": job_id, "rating": "up", "correction": "Accurate remediation citations"},
        )
        assert fb.status_code == 201

        # 6. Instant tools: browser k-anonymity prefix, offline phone, RAG search, file metadata
        with patch.object(
            client.app.state.runtime.password_checker,
            "fetch_range_prefix",
            new=AsyncMock(return_value={"00000000000000000000000000000000000": 7}),
        ):
            pw = client.post("/api/v1/tools/password-check", json={"sha1_prefix": "5BAA6"})
            assert pw.status_code == 200
            assert pw.json()["data"]["mode"] == "browser_zero_knowledge_k_anonymity"

        ph = client.post("/api/v1/tools/phone-intel", json={"phone_number": "+2348031234567"})
        assert ph.status_code == 200
        assert ph.json()["data"]["region"] == "NG"

        rag = client.post("/api/v1/tools/rag-search", json={"query": "DMARC p=none spoofing", "top_k": 3})
        assert rag.status_code == 200
        assert len(rag.json()["data"]["results"]) == 3

        fm = client.post(
            "/api/v1/tools/file-metadata",
            files={"file": ("leak.txt", b"TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD", "text/plain")},
        )
        assert fm.status_code == 200
        assert "github_token" in fm.json()["data"]["exposure"]["leak_indicators"]

        # 7. Watchlist CRUD
        wl = client.post(
            "/api/v1/watchlists",
            json={"asset_type": "domain", "value": "example.com", "label": "Primary Domain"},
        )
        assert wl.status_code == 201
        asset_id = wl.json()["data"]["id"]
        assert len(client.get("/api/v1/watchlists").json()["data"]) == 1
        assert client.delete(f"/api/v1/watchlists/{asset_id}").status_code == 200
