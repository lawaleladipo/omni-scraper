"""Bounded async job queue with retry, Dead-Letter Queue (DLQ), and SSE Pub/Sub event bus."""

from __future__ import annotations

import asyncio
from collections import defaultdict, deque
from datetime import datetime, timezone
import json
from typing import Any, AsyncIterator, Awaitable, Callable, Deque, Dict, List, Optional

from ..utils.logger import setup_logger

logger = setup_logger(__name__)


class SSEEventBus:
    """In-process Pub/Sub event bus with per-job history replay for live Server-Sent Events."""

    def __init__(self, max_history_per_job: int = 200):
        self.max_history_per_job = max_history_per_job
        self._history: Dict[str, Deque[Dict[str, Any]]] = defaultdict(
            lambda: deque(maxlen=self.max_history_per_job)
        )
        self._subscribers: Dict[str, List[asyncio.Queue]] = defaultdict(list)
        self._closed: set[str] = set()

    def publish(self, job_id: str, event_type: str, data: Dict[str, Any]) -> None:
        envelope = {
            "event": event_type,
            "ts": datetime.now(timezone.utc).isoformat(),
            "data": data,
        }
        self._history[job_id].append(envelope)
        for q in list(self._subscribers.get(job_id, [])):
            try:
                q.put_nowait(envelope)
            except asyncio.QueueFull:
                pass
        if event_type in ("scan_completed", "scan_failed"):
            self._closed.add(job_id)

    async def subscribe(self, job_id: str, heartbeat_seconds: float = 15.0) -> AsyncIterator[str]:
        """Yield formatted SSE frames, replaying prior events and closing cleanly on terminal state."""
        q: asyncio.Queue = asyncio.Queue(maxsize=256)
        self._subscribers[job_id].append(q)
        try:
            # Replay buffered history first so fast jobs still stream full timeline
            sent_terminal = False
            for item in list(self._history.get(job_id, [])):
                yield self._format_sse(item)
                if item["event"] in ("scan_completed", "scan_failed"):
                    sent_terminal = True
            if sent_terminal or job_id in self._closed:
                return

            while True:
                try:
                    item = await asyncio.wait_for(q.get(), timeout=heartbeat_seconds)
                    yield self._format_sse(item)
                    if item["event"] in ("scan_completed", "scan_failed"):
                        return
                except asyncio.TimeoutError:
                    yield ": heartbeat\n\n"
        finally:
            subs = self._subscribers.get(job_id)
            if subs and q in subs:
                subs.remove(q)

    @staticmethod
    def _format_sse(item: Dict[str, Any]) -> str:
        payload = json.dumps(item["data"], ensure_ascii=False)
        return f"event: {item['event']}\ndata: {payload}\n\n"


class AsyncJobQueue:
    """Decouples API accept (`202 Accepted`) from async OSINT fan-out with worker pool and DLQ."""

    def __init__(
        self,
        worker_count: int = 4,
        max_retries: int = 2,
        event_bus: Optional[SSEEventBus] = None,
    ):
        self.worker_count = max(1, int(worker_count))
        self.max_retries = max(0, int(max_retries))
        self.event_bus = event_bus or SSEEventBus()
        self._queue: asyncio.Queue = asyncio.Queue(maxsize=500)
        self._workers: List[asyncio.Task] = []
        self._active_workers = 0
        self._running = False
        self.completed_count = 0
        self.failed_count = 0
        self.dlq: Deque[Dict[str, Any]] = deque(maxlen=200)
        self._handler: Optional[Callable[[Dict[str, Any]], Awaitable[None]]] = None

    def set_handler(self, handler: Callable[[Dict[str, Any]], Awaitable[None]]) -> None:
        self._handler = handler

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._workers = [
            asyncio.create_task(self._worker_loop(idx), name=f"omni-worker-{idx}")
            for idx in range(self.worker_count)
        ]
        logger.info(f"Started AsyncJobQueue with {self.worker_count} workers")

    async def stop(self, drain_timeout: float = 8.0) -> None:
        """Graceful SIGTERM shutdown: drain in-flight jobs before cancelling workers."""
        if not self._running:
            return
        self._running = False
        try:
            await asyncio.wait_for(self._queue.join(), timeout=drain_timeout)
        except asyncio.TimeoutError:
            logger.warning("AsyncJobQueue drain timed out; cancelling remaining workers")
        for w in self._workers:
            w.cancel()
        await asyncio.gather(*self._workers, return_exceptions=True)
        self._workers.clear()

    async def enqueue(self, job_payload: Dict[str, Any]) -> None:
        job_payload.setdefault("attempts", 0)
        await self._queue.put(job_payload)
        job_id = job_payload.get("job_id", "")
        if job_id:
            self.event_bus.publish(
                job_id,
                "scan_queued",
                {
                    "job_id": job_id,
                    "queue_depth": self._queue.qsize(),
                    "status": "queued",
                },
            )

    async def _worker_loop(self, worker_idx: int) -> None:
        while True:
            try:
                item = await self._queue.get()
            except asyncio.CancelledError:
                break

            self._active_workers += 1
            job_id = item.get("job_id", "unknown")
            try:
                if self._handler is None:
                    raise RuntimeError("No job handler registered on AsyncJobQueue")
                item["attempts"] = int(item.get("attempts", 0)) + 1
                await self._handler(item)
                self.completed_count += 1
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.exception(f"Worker {worker_idx} error on job {job_id}: {exc}")
                if item["attempts"] <= self.max_retries:
                    backoff = 0.5 * (2 ** (item["attempts"] - 1))
                    await asyncio.sleep(backoff)
                    await self._queue.put(item)
                else:
                    self.failed_count += 1
                    self.dlq.append(
                        {
                            "job_id": job_id,
                            "attempts": item["attempts"],
                            "error": str(exc),
                            "failed_at": datetime.now(timezone.utc).isoformat(),
                        }
                    )
                    self.event_bus.publish(
                        job_id,
                        "scan_failed",
                        {"job_id": job_id, "error": str(exc), "dlq": True},
                    )
            finally:
                self._active_workers -= 1
                self._queue.task_done()

    def stats(self) -> Dict[str, Any]:
        return {
            "running": self._running,
            "workers_total": self.worker_count,
            "workers_active": self._active_workers,
            "queue_depth": self._queue.qsize(),
            "completed": self.completed_count,
            "failed": self.failed_count,
            "dlq_depth": len(self.dlq),
        }
