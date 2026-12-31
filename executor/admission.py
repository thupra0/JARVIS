"""Bounded process-local admission controls for Executor requests."""
from __future__ import annotations

import math
import threading
import time
from typing import Callable


class TokenBucket:
    """Thread-safe bounded token bucket with fail-closed clock handling.

    This limits request admission within one dispatcher instance only. It is not a
    process-wide/per-user quota, cross-process rate limit, denial-of-service boundary, or
    substitute for OS resource controls.
    """

    def __init__(
        self,
        *,
        rate_per_second: float = 5.0,
        burst_capacity: int = 10,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if (
            type(rate_per_second) not in (int, float)
            or isinstance(rate_per_second, bool)
            or not 0 < rate_per_second <= 10_000
            or not math.isfinite(rate_per_second)
        ):
            raise ValueError("rate_per_second must be finite and in (0, 10000]")
        if type(burst_capacity) is not int or not 1 <= burst_capacity <= 4096:
            raise ValueError("burst_capacity must be an exact integer in [1, 4096]")
        if not callable(clock):
            raise TypeError("clock must be callable")
        self._rate = float(rate_per_second)
        self._capacity = burst_capacity
        self._clock = clock
        try:
            initial = clock()
        except Exception as exc:
            raise ValueError("clock must return a finite non-negative number") from exc
        if (
            type(initial) not in (int, float)
            or isinstance(initial, bool)
            or initial < 0
            or initial > 1_000_000_000_000_000
            or not math.isfinite(initial)
        ):
            raise ValueError("clock must return a finite non-negative number")
        self._last = float(initial)
        self._tokens = float(burst_capacity)
        self._lock = threading.Lock()

    def try_acquire(self) -> bool:
        """Consume one token, or fail closed when empty/clock is unhealthy."""
        # The clock is read under the lock. Reading it outside lets a thread with
        # an older timestamp run after a newer one and be refused as if the
        # clock had moved backwards, even with tokens available.
        with self._lock:
            try:
                now = self._clock()
            except Exception:
                return False
            if (
                type(now) not in (int, float)
                or isinstance(now, bool)
                or now < 0
                or now > 1_000_000_000_000_000
                or not math.isfinite(now)
            ):
                return False
            now = float(now)
            if now < self._last:
                return False
            elapsed = now - self._last
            self._tokens = min(
                float(self._capacity), self._tokens + elapsed * self._rate
            )
            self._last = now
            if self._tokens < 1.0:
                return False
            self._tokens -= 1.0
            return True
