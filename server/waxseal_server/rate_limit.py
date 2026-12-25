"""Dependency-free sliding-window per-IP rate limiter for POST /v1/register."""

from __future__ import annotations

import time
from collections import deque


class SlidingWindowRateLimiter:
    """In-memory per-key sliding-window rate limiter."""

    def __init__(self, max_requests: int, window_sec: int) -> None:
        self._max_requests = max_requests
        self._window_sec = window_sec
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str, *, now: float | None = None) -> bool:
        if self._max_requests <= 0:
            return False
        ts = time.monotonic() if now is None else now
        cutoff = ts - self._window_sec

        bucket = self._hits.get(key)
        if bucket is not None:
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if not bucket:
                del self._hits[key]
                bucket = None

        if bucket is None:
            bucket = deque()
            self._hits[key] = bucket

        if len(bucket) >= self._max_requests:
            return False

        bucket.append(ts)
        return True
