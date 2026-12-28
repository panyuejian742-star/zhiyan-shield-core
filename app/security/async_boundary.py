"""Bounded offloading of durable checks; cancellation never frees running work."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
import math
import threading
import time
import uuid
from typing import Any, Callable

from app.security.models import ToolCallUnavailable


class SecurityBoundaryUnavailable(ToolCallUnavailable):
    def __init__(self, reason: str, phase: str, *, tool_may_have_run: bool = False):
        self.reason = reason
        self.phase = phase
        self.tool_may_have_run = tool_may_have_run
        self.rejection_id = uuid.uuid4().hex
        super().__init__(f'Security boundary unavailable: {reason}')


class AsyncSecurityBoundary:
    """Keep fsync off the event loop with a finite number of outstanding jobs.

    A timed-out/cancelled caller does not kill a running OS write. Its slot stays
    occupied until the real concurrent future ends. No tool callback is ever
    submitted to this pool. Check completion is required by the calling gateway.
    """
    def __init__(self, *, workers: int = 4, capacity: int = 16, timeout_seconds: float = .75):
        if type(workers) is not int or type(capacity) is not int or not 1 <= workers <= capacity <= 256:
            raise ValueError('Require 1 <= workers <= capacity <= 256')
        if isinstance(timeout_seconds, bool) or not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise ValueError('timeout_seconds must be positive and finite')
        self.workers, self.capacity, self.timeout_seconds = workers, capacity, float(timeout_seconds)
        self._slots = threading.BoundedSemaphore(capacity)
        self._lock = threading.Lock()
        self._pool: ThreadPoolExecutor | None = None
        self._outstanding = self._rejections = self._timeouts = 0

    async def run(self, operation: Callable[..., Any], *args, phase: str, tool_may_have_run: bool = False):
        if not self._slots.acquire(blocking=False):
            with self._lock:
                self._rejections += 1
            raise SecurityBoundaryUnavailable('security_capacity', phase, tool_may_have_run=tool_may_have_run)
        try:
            context = copy_context()
            abandoned = threading.Event()
            worker_due = time.monotonic() + self.timeout_seconds
            def work():
                if abandoned.is_set():
                    return None
                if time.monotonic() >= worker_due:
                    raise SecurityBoundaryUnavailable('security_deadline', phase, tool_may_have_run=tool_may_have_run)
                return context.run(operation, *args)
            with self._lock:
                if self._pool is None:
                    self._pool = ThreadPoolExecutor(max_workers=self.workers, thread_name_prefix='shield-check')
                self._outstanding += 1
                try:
                    future = self._pool.submit(work)
                except BaseException:
                    self._outstanding -= 1
                    raise
        except BaseException:
            self._slots.release()
            raise

        def completed(_):
            with self._lock:
                self._outstanding -= 1
            self._slots.release()

        # A cancelled queued Future leaves a WorkItem in ThreadPoolExecutor's
        # queue. Shield the actual job and keep its slot until it is dequeued;
        # abandoned jobs then skip the operation instead of accumulating freely.
        future.add_done_callback(completed)
        loop = asyncio.get_running_loop()
        due = loop.time() + self.timeout_seconds
        deadline = asyncio.timeout_at(due)
        wrapped = asyncio.wrap_future(future)
        def consume_completion(done):
            if not done.cancelled():
                done.exception()
        wrapped.add_done_callback(consume_completion)
        try:
            async with deadline:
                result = await asyncio.shield(wrapped)
        except asyncio.CancelledError:
            abandoned.set()
            raise
        except TimeoutError as exc:
            if not deadline.expired():
                raise
            abandoned.set()
            with self._lock:
                self._timeouts += 1
            raise SecurityBoundaryUnavailable('security_deadline', phase, tool_may_have_run=tool_may_have_run) from exc
        except SecurityBoundaryUnavailable as exc:
            if exc.reason == 'security_deadline':
                with self._lock:
                    self._timeouts += 1
            raise
        finally:
            future = wrapped = deadline = None
        if loop.time() >= due:
            # A descheduled event loop can resume a completed future before its
            # timeout callback. Never turn that late completion into permission.
            with self._lock:
                self._timeouts += 1
            abandoned.set()
            raise SecurityBoundaryUnavailable('security_deadline', phase, tool_may_have_run=tool_may_have_run)
        return result

    def status(self) -> dict:
        with self._lock:
            return {'workers': self.workers, 'capacity': self.capacity, 'outstanding': self._outstanding,
                    'capacity_rejections': self._rejections, 'deadline_rejections': self._timeouts,
                    'check_timeout_seconds': self.timeout_seconds, 'durability': 'fsync_per_record',
                    'running_write_cancelled_by_timeout': False}
