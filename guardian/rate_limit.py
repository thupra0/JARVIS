"""Small bounded token bucket for limiting repeated Guardian IPC sessions."""
from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable


class TokenBucket:
    """Thread-safe token bucket with a bounded burst and deterministic clock hook.

    A token is consumed for each connection attempt, including failed peer
    authentication. Exhaustion must reject the attempt immediately rather than
    queueing it or sleeping inside the Guardian service.
    """

    def __init__(
        self,
        *,
        capacity: int,
        refill_interval_seconds: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if type(capacity) is not int or not 1 <= capacity <= 1024:
            raise ValueError("capacity must be an exact integer from 1 to 1024")
        if (
            type(refill_interval_seconds) not in (int, float)
            or not math.isfinite(refill_interval_seconds)
            or not 0 < refill_interval_seconds <= 3600
        ):
            raise ValueError("refill_interval_seconds must be finite and in (0, 3600]")
        if not callable(clock):
            raise TypeError("clock must be callable")
        initial_time = clock()
        if type(initial_time) not in (int, float) or not math.isfinite(initial_time):
            raise ValueError("clock must return a finite number")
        self._capacity = capacity
        self._refill_interval = float(refill_interval_seconds)
        self._clock = clock
        self._tokens = float(capacity)
        self._last_refill = float(initial_time)
        self._lock = threading.Lock()

    def try_acquire(self) -> bool:
        """Consume one token without waiting; return False when rate-limited."""
        now = self._clock()
        if type(now) not in (int, float) or not math.isfinite(now):
            raise RuntimeError("RATE_LIMIT_CLOCK_INVALID")
        with self._lock:
            # A clock anomaly must never create tokens. Monotonic clocks should
            # not move backwards, but clamping also makes injected clocks safe.
            effective_now = max(float(now), self._last_refill)
            elapsed = effective_now - self._last_refill
            self._tokens = min(
                float(self._capacity),
                self._tokens + elapsed / self._refill_interval,
            )
            self._last_refill = effective_now
            if self._tokens + 1e-12 < 1.0:
                return False
            self._tokens = max(0.0, self._tokens - 1.0)
            return True
