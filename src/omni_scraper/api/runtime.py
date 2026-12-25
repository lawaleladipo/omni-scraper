"""Shared modular-monolith runtime container (Storage, Cache, Rate Limiter, Circuits, Queue, Orchestrator)."""

from __future__ import annotations

from typing import Optional

from ..config.settings import config
from ..core.job_queue import AsyncJobQueue, SSEEventBus
from ..core.resilience import (
    CircuitBreakerRegistry,
    LoginBruteForceGuard,
    SingleFlightCache,
    TokenBucketRateLimiter,
)
from ..core.storage import Storage
from ..modules.orchestrator import OSINTOrchestrator
from ..modules.password_exposure import PasswordExposureChecker


class PlatformRuntime:
    def __init__(self, db_path: Optional[str] = None):
        self.storage = Storage(db_path=db_path)
        self.cache = SingleFlightCache(
            max_entries=int(config.get("resilience.cache_max_entries", 2048)),
            default_ttl=float(config.get("resilience.cache_default_ttl_seconds", 300)),
            jitter_ratio=float(config.get("resilience.cache_jitter_ratio", 0.15)),
        )
        self.rate_limiter = TokenBucketRateLimiter(
            rps=float(config.get("resilience.rate_limit_rps", 5.0)),
            burst=int(config.get("resilience.rate_limit_burst", 25)),
        )
        self.login_guard = LoginBruteForceGuard(max_failures=5, base_lockout_seconds=30.0)
        self.circuits = CircuitBreakerRegistry(
            failure_threshold=int(config.get("resilience.circuit_failure_threshold", 4)),
            recovery_seconds=float(config.get("resilience.circuit_recovery_seconds", 45)),
        )
        self.event_bus = SSEEventBus()
        self.orchestrator = OSINTOrchestrator(
            storage=self.storage,
            cache=self.cache,
            circuits=self.circuits,
            event_bus=self.event_bus,
        )
        self.password_checker = PasswordExposureChecker(
            cache=self.cache,
            circuits=self.circuits,
        )
        self.job_queue = AsyncJobQueue(
            worker_count=int(config.get("resilience.job_workers", 4)),
            max_retries=int(config.get("resilience.job_max_retries", 2)),
            event_bus=self.event_bus,
        )
        self.job_queue.set_handler(self._handle_job)

    async def _handle_job(self, payload: dict) -> None:
        await self.orchestrator.execute_job(payload)

    async def start(self) -> None:
        await self.job_queue.start()

    async def stop(self) -> None:
        await self.job_queue.stop()
