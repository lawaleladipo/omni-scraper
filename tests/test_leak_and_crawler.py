import asyncio
from unittest.mock import patch
import pytest

from omni_scraper.core.tor_manager import TorConnectionError, TorManager
from omni_scraper.modules.async_web_crawler import AsyncWebCrawler
from omni_scraper.utils.helpers import (
    extract_emails,
    extract_leaks,
    is_onion,
    normalize_url,
    same_origin_or_onion,
)


def test_secret_and_leak_detection_with_redaction():
    sample_paste = """
    Contact admin@example.org
    AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
    GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD
    -----BEGIN OPENSSH PRIVATE KEY-----
    combo: victim.user@example.org:SuperSecretPass123!
    """
    leaks_redacted = extract_leaks(sample_paste, redact=True)
    assert "aws_access_key" in leaks_redacted
    assert leaks_redacted["aws_access_key"][0].startswith("AKIA...")
    assert "github_token" in leaks_redacted
    assert "private_key_header" in leaks_redacted
    assert "credential_combo" in leaks_redacted
    assert "[REDACTED]" in leaks_redacted["credential_combo"][0]

    emails_masked = extract_emails(sample_paste, redact=True)
    assert any("***@example.org" in e for e in emails_masked)


def test_socks5h_dns_leak_prevention():
    tm = TorManager()
    assert tm.get_socks_url().startswith("socks5h://")
    assert tm.get_proxies()["https"].startswith("socks5h://")


def test_fail_closed_when_tor_unreachable():
    tm = TorManager()
    with patch.object(tm, "is_socks_reachable", return_value=False):
        with pytest.raises(TorConnectionError):
            tm.ensure_tor_ready()


def test_url_scoping_clearnet_vs_onion():
    assert is_onion("http://abcdefg123456789.onion/login")
    assert not is_onion("https://example.com/login")
    assert normalize_url("https://example.com/a/", "../b#frag") == "https://example.com/b"
    assert same_origin_or_onion("https://example.com", "https://example.com/docs", use_tor=False)
    assert not same_origin_or_onion("https://example.com", "https://evil.org/docs", use_tor=False)


def test_crawler_deduplicates_mirror_pages():
    crawler = AsyncWebCrawler(
        seeds=["https://example.com"],
        concurrency=2,
        max_depth=1,
        max_pages=5,
        use_tor=False,
        redact_pii=True,
    )
    crawler.delay = 0.0

    html_page = (
        "<html><head><title>Paste</title></head><body>"
        "ops@example.com AKIAIOSFODNN7EXAMPLE "
        "<a href='/mirror'>Mirror</a></body></html>"
    )

    async def fake_fetch(session, url):
        return html_page

    crawler._fetch = fake_fetch  # type: ignore[assignment]
    results = asyncio.run(crawler.run())
    # Both '/' and '/mirror' serve identical content -> SHA-256 dedup keeps 1 record
    assert len(results) == 1
    assert "aws_access_key" in results[0]["leak_indicators"]
