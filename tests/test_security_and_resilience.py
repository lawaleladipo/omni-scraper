import asyncio
import pytest

from omni_scraper.core.resilience import (
    CircuitBreaker,
    CircuitOpenError,
    SingleFlightCache,
    TokenBucketRateLimiter,
)
from omni_scraper.core.security import (
    SSRFError,
    create_access_token,
    generate_api_key,
    hash_api_key,
    hash_password,
    scrub_sensitive_text,
    validate_domain,
    validate_public_ip,
    validate_public_url,
    verify_access_token,
    verify_password,
)
from omni_scraper.core.storage import Storage


def test_ssrf_blocks_private_loopback_and_cloud_metadata():
    for bad_ip in ("127.0.0.1", "10.0.0.1", "192.168.1.10", "172.16.0.5", "169.254.169.254", "::1"):
        with pytest.raises(SSRFError):
            validate_public_ip(bad_ip)
    assert validate_public_ip("1.1.1.1") == "1.1.1.1"

    for bad_url in (
        "http://127.0.0.1/secret",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://internal.corp/admin",
        "ftp://example.com/file",
    ):
        with pytest.raises(SSRFError):
            validate_public_url(bad_url, allow_onion=False, resolve_dns=False)

    # .onion blocked unless Tor mode enabled
    with pytest.raises(SSRFError):
        validate_public_url("http://abcdef1234567890.onion/", allow_onion=False)
    assert validate_public_url("http://abcdef1234567890.onion/", allow_onion=True).endswith(".onion/")
    assert validate_domain("https://Example.COM/") == "example.com"


def test_scrypt_password_hashing_and_signed_tokens():
    h = hash_password("StrongPassphrase!2026")
    assert h.startswith("scrypt$")
    assert verify_password("StrongPassphrase!2026", h)
    assert not verify_password("WrongPassword123", h)

    token, jti, exp = create_access_token(
        user_id="usr_1", email="analyst@example.com", org_id="org_1", role="org_admin", ttl_seconds=60
    )
    claims = verify_access_token(token)
    assert claims is not None
    assert claims["sub"] == "usr_1"
    assert claims["jti"] == jti
    assert claims["exp"] == exp
    assert verify_access_token(token + "tampered") is None

    raw, prefix, digest = generate_api_key()
    assert raw.startswith("omni_live_")
    assert prefix == raw[:16]
    assert hash_api_key(raw) == digest


def test_log_secret_scrubbing():
    raw = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk12345 key=AKIAIOSFODNN7EXAMPLE"
    cleaned = scrub_sensitive_text(raw)
    assert "AKIAIOSFODNN7EXAMPLE" not in cleaned
    assert "abcdefghijk12345" not in cleaned
    assert "[REDACTED" in cleaned


def test_single_flight_cache_coalesces_concurrent_misses():
    cache = SingleFlightCache(max_entries=32, default_ttl=60, jitter_ratio=0.1)
    calls = {"count": 0}

    async def slow_loader():
        calls["count"] += 1
        await asyncio.sleep(0.05)
        return {"ok": True}

    async def run():
        results = await asyncio.gather(
            *[cache.get_or_load("same_key", slow_loader) for _ in range(8)]
        )
        return results

    res = asyncio.run(run())
    assert calls["count"] == 1
    assert all(val == {"ok": True} for val, _ in res)
    assert cache.stats()["coalesced"] >= 1
    assert cache.delete("same_key") is True
    assert cache.get("same_key") == (False, None)


def test_token_bucket_rate_limiter_emits_retry_after():
    limiter = TokenBucketRateLimiter(rps=1.0, burst=2)
    assert limiter.allow("client1")[0] is True
    assert limiter.allow("client1")[0] is True
    allowed, retry_after, remaining = limiter.allow("client1")
    assert allowed is False
    assert retry_after > 0
    assert remaining == 0


def test_circuit_breaker_opens_and_recovers():
    cb = CircuitBreaker("test_provider", failure_threshold=2, recovery_seconds=0.05)

    async def fail_fn():
        raise RuntimeError("upstream 503")

    async def ok_fn():
        return "ok"

    async def scenario():
        for _ in range(2):
            with pytest.raises(RuntimeError):
                await cb.call(fail_fn)
        assert cb.state == "OPEN"
        with pytest.raises(CircuitOpenError):
            await cb.call(ok_fn)
        await asyncio.sleep(0.06)
        assert await cb.call(ok_fn) == "ok"
        assert cb.state == "CLOSED"

    asyncio.run(scenario())


def test_sqlite_keyset_cursor_pagination_and_idempotency():
    storage = Storage(db_path=":memory:")
    created_ids = []
    for i in range(5):
        job = storage.create_scan_job(
            org_id="org_public",
            user_id=None,
            scan_type="pii_scan",
            target=f"sample-{i}",
            scope_attestation="Authorized test scan",
        )
        created_ids.append(job["id"])

    page1, cursor1 = storage.list_scan_jobs_cursor("org_public", limit=2)
    assert len(page1) == 2
    assert cursor1 is not None
    page2, cursor2 = storage.list_scan_jobs_cursor("org_public", after=cursor1, limit=2)
    assert len(page2) == 2
    page3, cursor3 = storage.list_scan_jobs_cursor("org_public", after=cursor2, limit=2)
    assert len(page3) == 1
    assert cursor3 is None

    seen = [j["id"] for j in page1 + page2 + page3]
    assert len(set(seen)) == 5

    storage.save_idempotency("org_public", "idem-1", created_ids[0], {"job_id": created_ids[0]})
    replay = storage.get_idempotency("org_public", "idem-1")
    assert replay is not None and replay["resource_id"] == created_ids[0]
