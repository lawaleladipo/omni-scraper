"""Resilience primitives: Single-flight LRU+TTL+Jitter cache, Token-Bucket limiter, Circuit Breakers, Async backoff."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from dataclasses import dataclass
import random
import time
from typing import Any, Awaitable, Callable, Dict, Optional, Tuple, TypeVar

T = TypeVar("T")


@dataclass
class _CacheEntry:
    value: Any
    expires_at: float
    created_at: float


class SingleFlightCache:
    """
    Cache-aside store with:
    - LRU eviction (bounded memory)
    - TTL + random jitter (prevents synchronized stampede expiry)
    - Per-key single-flight mutex (coalesces concurrent misses)
    - Delete-on-write invalidation
    - Hit/miss telemetry for Golden Signals
    """

    def __init__(
        self,
        max_entries: int = 2048,
        default_ttl: float = 300.0,
        jitter_ratio: float = 0.15,
    ):
        self.max_entries = max(16, int(max_entries))
        self.default_ttl = float(default_ttl)
        self.jitter_ratio = max(0.0, min(0.5, float(jitter_ratio)))
        self._store: OrderedDict[str, _CacheEntry] = OrderedDict()
        self._locks: Dict[str, asyncio.Lock] = {}
        self.hits = 0
        self.misses = 0
        self.evictions = 0
        self.coalesced = 0

    def _effective_ttl(self, ttl: Optional[float]) -> float:
        base = self.default_ttl if ttl is None else float(ttl)
        if base <= 0:
            return 0.0
        jitter = base * self.jitter_ratio
        return max(1.0, base + random.uniform(-jitter, jitter))

    def get(self, key: str) -> Tuple[bool, Any]:
        entry = self._store.get(key)
        now = time.monotonic()
        if entry is None:
            return False, None
        if entry.expires_at <= now:
            self._store.pop(key, None)
            return False, None
        self._store.move_to_end(key)
        self.hits += 1
        return True, entry.value

    def set(self, key: str, value: Any, ttl: Optional[float] = None) -> None:
        eff_ttl = self._effective_ttl(ttl)
        if eff_ttl <= 0:
            return
        now = time.monotonic()
        self._store[key] = _CacheEntry(value=value, expires_at=now + eff_ttl, created_at=now)
        self._store.move_to_end(key)
        while len(self._store) > self.max_entries:
            self._store.popitem(last=False)
            self.evictions += 1

    def delete(self, key: str) -> bool:
        """Delete-on-write invalidation (never mutate cached objects in place)."""
        return self._store.pop(key, None) is not None

    def invalidate_prefix(self, prefix: str) -> int:
        keys = [k for k in list(self._store.keys()) if k.startswith(prefix)]
        for k in keys:
            self._store.pop(k, None)
        return len(keys)

    async def get_or_load(
        self,
        key: str,
        loader: Callable[[], Awaitable[T]],
        ttl: Optional[float] = None,
    ) -> Tuple[T, bool]:
        """Return (value, cache_hit) with single-flight coalescing on cache miss."""
        hit, value = self.get(key)
        if hit:
            return value, True

        lock = self._locks.setdefault(key, asyncio.Lock())
        was_locked = lock.locked()
        async with lock:
            hit, value = self.get(key)
            if hit:
                if was_locked:
                    self.coalesced += 1
                return value, True
            self.misses += 1
            value = await loader()
            self.set(key, value, ttl=ttl)
            return value, False

    def stats(self) -> Dict[str, Any]:
        total = self.hits + self.misses
        return {
            "entries": len(self._store),
            "max_entries": self.max_entries,
            "hits": self.hits,
            "misses": self.misses,
            "coalesced": self.coalesced,
            "evictions": self.evictions,
            "hit_rate": round(self.hits / total, 4) if total else 0.0,
        }


class TokenBucketRateLimiter:
    """In-memory per-key Token Bucket rate limiter emitting Retry-After on HTTP 429."""

    def __init__(self, rps: float = 5.0, burst: int = 25):
        self.rps = max(0.1, float(rps))
        self.burst = max(1, int(burst))
        self._buckets: Dict[str, Tuple[float, float]] = {}

    def allow(self, key: str, cost: float = 1.0) -> Tuple[bool, float, int]:
        """Return (allowed, retry_after_seconds, remaining_tokens)."""
        now = time.monotonic()
        tokens, last = self._buckets.get(key, (float(self.burst), now))
        elapsed = max(0.0, now - last)
        tokens = min(float(self.burst), tokens + elapsed * self.rps)

        if tokens >= cost:
            tokens -= cost
            self._buckets[key] = (tokens, now)
            return True, 0.0, int(tokens)

        needed = cost - tokens
        retry_after = max(0.1, needed / self.rps)
        self._buckets[key] = (tokens, now)
        # Bound bucket cardinality
        if len(self._buckets) > 10000:
            oldest = next(iter(self._buckets))
            self._buckets.pop(oldest, None)
        return False, round(retry_after, 2), 0


class LoginBruteForceGuard:
    """Per-account + IP failed-login tracker with exponential cooldown lockout."""

    def __init__(self, max_failures: int = 5, base_lockout_seconds: float = 30.0):
        self.max_failures = max(2, int(max_failures))
        self.base_lockout_seconds = max(1.0, float(base_lockout_seconds))
        self._state: Dict[str, Tuple[int, float]] = {}

    def check_locked(self, key: str) -> Tuple[bool, float]:
        """Return (is_locked, retry_after_seconds)."""
        rec = self._state.get(key)
        if not rec:
            return False, 0.0
        _, locked_until = rec
        now = time.monotonic()
        if locked_until > now:
            return True, round(locked_until - now, 1)
        return False, 0.0

    def record_failure(self, key: str) -> Tuple[bool, float]:
        now = time.monotonic()
        count, _ = self._state.get(key, (0, 0.0))
        count += 1
        locked_until = 0.0
        if count >= self.max_failures:
            exponent = min(4, count - self.max_failures)
            locked_until = now + (self.base_lockout_seconds * (2 ** exponent))
        self._state[key] = (count, locked_until)
        if len(self._state) > 10000:
            oldest = next(iter(self._state))
            self._state.pop(oldest, None)
        return locked_until > now, round(max(0.0, locked_until - now), 1)

    def record_success(self, key: str) -> None:
        self._state.pop(key, None)


class CircuitOpenError(RuntimeError):
    """Raised when an upstream provider circuit breaker is open."""


class CircuitBreaker:
    """Three-state circuit breaker (CLOSED -> OPEN -> HALF_OPEN) for external OSINT providers."""

    def __init__(
        self,
        name: str,
        failure_threshold: int = 4,
        recovery_seconds: float = 45.0,
    ):
        self.name = name
        self.failure_threshold = max(1, int(failure_threshold))
        self.recovery_seconds = max(0.01, float(recovery_seconds))
        self.state = "CLOSED"
        self.failure_count = 0
        self.opened_at: Optional[float] = None
        self.total_trips = 0

    def allow_request(self) -> bool:
        if self.state == "CLOSED":
            return True
        if self.state == "OPEN":
            assert self.opened_at is not None
            if (time.monotonic() - self.opened_at) >= self.recovery_seconds:
                self.state = "HALF_OPEN"
                return True
            return False
        # HALF_OPEN allows probe
        return True

    def record_success(self) -> None:
        self.failure_count = 0
        self.opened_at = None
        self.state = "CLOSED"

    def record_failure(self) -> None:
        self.failure_count += 1
        if self.state == "HALF_OPEN" or self.failure_count >= self.failure_threshold:
            self.state = "OPEN"
            self.opened_at = time.monotonic()
            self.total_trips += 1

    async def call(self, fn: Callable[[], Awaitable[T]]) -> T:
        if not self.allow_request():
            raise CircuitOpenError(
                f"Circuit breaker '{self.name}' is OPEN; skipping call until cooldown expires."
            )
        try:
            result = await fn()
        except Exception:
            self.record_failure()
            raise
        else:
            self.record_success()
            return result

    def snapshot(self) -> Dict[str, Any]:
        return {
            "provider": self.name,
            "state": self.state,
            "failures": self.failure_count,
            "total_trips": self.total_trips,
        }


class CircuitBreakerRegistry:
    def __init__(self, failure_threshold: int = 4, recovery_seconds: float = 45.0):
        self.failure_threshold = failure_threshold
        self.recovery_seconds = recovery_seconds
        self._breakers: Dict[str, CircuitBreaker] = {}

    def get(self, provider: str) -> CircuitBreaker:
        if provider not in self._breakers:
            self._breakers[provider] = CircuitBreaker(
                provider,
                failure_threshold=self.failure_threshold,
                recovery_seconds=self.recovery_seconds,
            )
        return self._breakers[provider]

    def snapshot(self) -> Dict[str, Dict[str, Any]]:
        return {name: cb.snapshot() for name, cb in sorted(self._breakers.items())}


async def async_retry(
    fn: Callable[[], Awaitable[T]],
    *,
    max_retries: int = 2,
    base_delay: float = 0.4,
    retry_if: Optional[Callable[[Exception], bool]] = None,
) -> T:
    """Retry transient async failures with exponential backoff + jitter (never retry 4xx)."""
    last_exc: Optional[Exception] = None
    for attempt in range(max_retries + 1):
        try:
            return await fn()
        except Exception as exc:
            last_exc = exc
            should_retry = retry_if(exc) if retry_if else True
            if not should_retry or attempt >= max_retries:
                raise
            delay = base_delay * (2 ** attempt) + random.uniform(0.0, 0.25)
            await asyncio.sleep(delay)
    assert last_exc is not None
    raise last_exc
