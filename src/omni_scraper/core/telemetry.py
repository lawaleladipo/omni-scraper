"""Structured JSON logging, Request Trace spans, and Google's Four Golden Signals telemetry."""

from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
import json
import logging
import math
import time
from typing import Any, Deque, Dict, Iterator, List, Optional

from .security import scrub_sensitive_text

request_id_var: ContextVar[str] = ContextVar("request_id", default="-")
trace_id_var: ContextVar[str] = ContextVar("trace_id", default="-")


class StructuredJsonFormatter(logging.Formatter):
    """Emit structured JSON logs with request/trace correlation and automatic secret scrubbing."""

    def format(self, record: logging.LogRecord) -> str:
        payload: Dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "request_id": request_id_var.get("-"),
            "trace_id": trace_id_var.get("-"),
            "msg": scrub_sensitive_text(record.getMessage()),
        }
        if record.exc_info:
            payload["exc"] = scrub_sensitive_text(self.formatException(record.exc_info))
        return json.dumps(payload, ensure_ascii=False)


class RequestTrace:
    """Collect per-stage span timings (auth_ms, cache_ms, collectors_ms, rag_ms, llm_ms, db_ms)."""

    def __init__(self, trace_id: Optional[str] = None):
        self.trace_id = trace_id or trace_id_var.get("-")
        self.started_at = time.perf_counter()
        self.spans_ms: Dict[str, float] = {}

    @contextmanager
    def span(self, name: str) -> Iterator[None]:
        t0 = time.perf_counter()
        try:
            yield
        finally:
            elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
            self.spans_ms[name] = round(self.spans_ms.get(name, 0.0) + elapsed, 2)

    def total_ms(self) -> float:
        return round((time.perf_counter() - self.started_at) * 1000.0, 2)

    def to_header(self) -> str:
        parts = [f"{k};dur={v}" for k, v in self.spans_ms.items()]
        parts.append(f"total;dur={self.total_ms()}")
        return ", ".join(parts)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "total_ms": self.total_ms(),
            "spans_ms": dict(self.spans_ms),
        }


def _percentile(values: List[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((p / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 2)


class GoldenSignals:
    """
    Tracks Google's Four Golden Signals + AI Inference Telemetry:
    - Latency: p50, p95, p99 (never just average)
    - Traffic: total requests + rolling 60s RPS
    - Errors: 5xx / failed count & rate
    - Saturation: in-flight requests, queue depth, active workers
    - AI Calls: provider, model, latency_ms, tokens, guardrail_flags
    """

    def __init__(self, window_size: int = 1000):
        self.started_at = time.time()
        self.total_requests = 0
        self.error_requests = 0
        self.rate_limited_requests = 0
        self.in_flight = 0
        self._latencies_ms: Deque[float] = deque(maxlen=window_size)
        self._timestamps: Deque[float] = deque(maxlen=5000)
        self._ai_calls: Deque[Dict[str, Any]] = deque(maxlen=200)

    def record_request(self, status_code: int, latency_ms: float) -> None:
        now = time.time()
        self.total_requests += 1
        self._latencies_ms.append(latency_ms)
        self._timestamps.append(now)
        if status_code >= 500:
            self.error_requests += 1
        elif status_code == 429:
            self.rate_limited_requests += 1

    def record_ai_call(
        self,
        *,
        provider: str,
        model: str,
        latency_ms: float,
        tokens_in: int = 0,
        tokens_out: int = 0,
        guardrail_flags: Optional[List[str]] = None,
    ) -> None:
        self._ai_calls.append(
            {
                "ts": datetime.now(timezone.utc).isoformat(),
                "provider": provider,
                "model": model,
                "latency_ms": round(latency_ms, 2),
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "guardrail_flags": list(guardrail_flags or []),
            }
        )

    def snapshot(
        self,
        *,
        cache_stats: Optional[Dict[str, Any]] = None,
        queue_stats: Optional[Dict[str, Any]] = None,
        circuits: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        now = time.time()
        cutoff = now - 60.0
        while self._timestamps and self._timestamps[0] < cutoff:
            self._timestamps.popleft()
        rps_60s = round(len(self._timestamps) / 60.0, 3)
        lat_list = list(self._latencies_ms)
        error_rate = (
            round(self.error_requests / self.total_requests, 4)
            if self.total_requests
            else 0.0
        )
        return {
            "uptime_seconds": round(now - self.started_at, 1),
            "golden_signals": {
                "latency_ms": {
                    "p50": _percentile(lat_list, 50),
                    "p95": _percentile(lat_list, 95),
                    "p99": _percentile(lat_list, 99),
                    "samples": len(lat_list),
                },
                "traffic": {
                    "total_requests": self.total_requests,
                    "rps_60s": rps_60s,
                    "rate_limited_429": self.rate_limited_requests,
                },
                "errors": {
                    "count_5xx": self.error_requests,
                    "error_rate": error_rate,
                },
                "saturation": {
                    "in_flight_requests": self.in_flight,
                    "queue": queue_stats or {},
                },
            },
            "cache": cache_stats or {},
            "circuit_breakers": circuits or {},
            "ai_telemetry": {
                "recent_calls": list(self._ai_calls)[-10:],
                "total_recorded": len(self._ai_calls),
            },
        }


golden_signals = GoldenSignals()
