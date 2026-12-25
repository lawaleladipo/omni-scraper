import asyncio
import io
import struct
import zipfile
from unittest.mock import AsyncMock, patch

from omni_scraper.core.storage import Storage
from omni_scraper.modules.brand_radar import generate_lookalike_candidates
from omni_scraper.modules.domain_osint import grade_email_security
from omni_scraper.modules.identity_osint import analyze_file_metadata, analyze_phone_offline
from omni_scraper.modules.leak_intelligence import LeakIntelligenceEngine
from omni_scraper.modules.password_exposure import (
    PasswordExposureChecker,
    analyze_password_strength,
    sha1_hex_upper,
)
from omni_scraper.modules.pii_secret_scanner import luhn_valid, scan_text_for_exposure


def test_k_anonymity_password_checker_only_queries_5_char_prefix():
    pw = "CorrectHorseBatteryStaple!99"
    full_sha1 = sha1_hex_upper(pw)
    prefix, suffix = full_sha1[:5], full_sha1[5:]

    checker = PasswordExposureChecker()
    with patch.object(checker, "fetch_range_prefix", new=AsyncMock(return_value={suffix: 42})) as mock_fetch:
        res = asyncio.run(checker.check_password(pw))
        mock_fetch.assert_awaited_once_with(prefix)
        assert res["sha1_prefix_sent"] == prefix
        assert res["plaintext_transmitted"] is False
        assert res["pwned"] is True
        assert res["breach_count"] == 42
        assert res["severity"] == "high"

    weak = analyze_password_strength("password123")
    assert weak["rating"] == "weak"
    assert len(weak["warnings"]) >= 2


def test_pii_secret_scanner_luhn_and_redaction():
    assert luhn_valid("4532015112830366") is True
    assert luhn_valid("4532015112830367") is False

    sample = (
        "AWS=AKIAIOSFODNN7EXAMPLE "
        "STRIPE=sk_live_51AbCdEfGhIjKlMnOpQrStUvWx "
        "DB=postgresql://svc:UltraSecret99@db.example.com:5432/prod "
        "Card: 4532-0151-1283-0366 BadRef: 4532-0151-1283-0367 "
        "NIN: 98765432109 Phone: +2348012345678 Email: ops@example.com"
    )
    report = scan_text_for_exposure(sample, redact=True)
    assert report["risk_score"] >= 80
    assert report["severity"] == "critical"
    assert "aws_access_key" in report["leak_indicators"]
    assert "stripe_live_key" in report["leak_indicators"]
    assert "database_uri_with_creds" in report["leak_indicators"]
    assert len(report["pii_indicators"]["payment_card"]) == 1
    assert "gov_id_nin_bvn" in report["pii_indicators"]
    assert "UltraSecret99" not in str(report)
    assert "4532015112830366" not in str(report)


def test_email_security_grader_catches_spoofing_risks():
    weak_records = {
        "TXT": ["v=spf1 +all"],
        "DMARC": [],
        "DKIM_SELECTORS": [],
        "CAA": [],
        "MTA_STS": [],
    }
    weak_grade = grade_email_security(weak_records)
    assert weak_grade["grade"] == "F"
    assert any(i["severity"] == "critical" for i in weak_grade["issues"])

    strong_records = {
        "TXT": ["v=spf1 include:_spf.google.com -all"],
        "DMARC": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        "DKIM_SELECTORS": ["google"],
        "CAA": ['0 issue "letsencrypt.org"'],
        "MTA_STS": ["v=STSv1; id=20261225"],
    }
    strong_grade = grade_email_security(strong_records)
    assert strong_grade["grade"] == "A"
    assert strong_grade["score"] == 100


def test_brand_radar_generates_combosquat_homoglyph_and_tld_variants():
    cands = generate_lookalike_candidates("moniepoint.com", max_candidates=40)
    domains = [d for d, _ in cands]
    techniques = {t for _, t in cands}
    assert "moniepoint-login.com" in domains
    assert "moniepoint.net" in domains
    assert "combosquatting" in techniques
    assert "tld_swap" in techniques
    assert "homoglyph" in techniques


def test_offline_phone_intelligence():
    res = analyze_phone_offline("+2348031234567")
    assert res["mode"] == "100_percent_offline_zero_leakage"
    assert res["valid"] is True
    assert res["region"] == "NG"
    assert res["line_type"] == "MOBILE"
    assert res["e164"] == "+2348031234567"


def test_pure_python_docx_and_png_metadata_forensics():
    # Build an in-memory DOCX with leaked author + AWS key
    docx_buf = io.BytesIO()
    with zipfile.ZipFile(docx_buf, "w") as zf:
        zf.writestr(
            "docProps/core.xml",
            '<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Wale Oladipo</dc:creator></cp:coreProperties>',
        )
        zf.writestr(
            "word/document.xml",
            "<w:document><w:body><w:p>Leak AKIAIOSFODNN7EXAMPLE staff@example.com</w:p></w:body></w:document>",
        )
    docx_report = analyze_file_metadata("secret_report.docx", docx_buf.getvalue(), redact=True)
    assert docx_report["metadata"].get("creator") == "Wale Oladipo"
    assert "aws_access_key" in docx_report["exposure"]["leak_indicators"]
    assert any(f["category"] == "metadata_leak" for f in docx_report["findings"])

    # Build an in-memory PNG with tEXt Author chunk
    text_chunk = b"Author\x00Internal Analyst"
    png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        + struct.pack(">I4s", len(text_chunk), b"tEXt")
        + text_chunk
        + struct.pack(">I", 0)
        + struct.pack(">I4s", 0, b"IEND")
        + struct.pack(">I", 0)
    )
    png_report = analyze_file_metadata("screenshot.png", png_bytes)
    assert png_report["mime_type"] == "image/png"
    assert png_report["metadata"].get("Author") == "Internal Analyst"


def test_leak_engine_correlates_locally_crawled_darkweb_leaks():
    storage = Storage(db_path=":memory:")
    storage.index_crawled_leak(
        org_id="org_public",
        url="http://leakpaste123456.onion/dump99",
        content_sha256="abc123",
        indicator_type="email",
        indicator_value="cfo@example.com",
        domain_hint="example.com",
        snippet="cfo@example.com combo leak",
    )
    engine = LeakIntelligenceEngine(storage=storage)
    with (
        patch.object(engine, "_query_xposedornot", new=AsyncMock(return_value={"provider": "xposedornot", "status": "clean", "breaches": []})),
        patch.object(engine, "_query_hibp_v3", new=AsyncMock(return_value={"provider": "hibp_v3", "status": "not_configured", "breaches": []})),
        patch.object(engine, "_query_intelx", new=AsyncMock(return_value={"provider": "intelx", "status": "not_configured", "records": []})),
        patch.object(engine, "_query_gravatar", new=AsyncMock(return_value={"provider": "gravatar", "exists": False})),
    ):
        res = asyncio.run(engine.check_email_exposure("cfo@example.com", redact=True))
        assert res["exposed"] is True
        assert res["providers"]["crawled_leak_index"] == "1_hits"
        assert any(f["collector"] == "crawled_leak_index" for f in res["findings"])
