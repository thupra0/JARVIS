"""Bounded byte capture for future Executor adapters.

This module owns no streams, processes, files, or sockets. An adapter may feed
chunks from its already-isolated output source into this buffer. Overflow is
latched and rejected; output is never silently truncated.
"""

from __future__ import annotations

import threading


class OutputLimitExceeded(ValueError):
    """Raised when an adapter exceeds its declared combined output budget."""


class BoundedOutputBuffer:
    """Small append-only byte buffer with a strict aggregate limit."""

    def __init__(self, limit_bytes: int) -> None:
        if type(limit_bytes) is not int or not 0 <= limit_bytes <= 67_108_864:
            raise ValueError("limit_bytes must be an exact integer from 0 to 67,108,864")
        self._limit = limit_bytes
        # A single bounded bytearray avoids unbounded per-chunk Python-object
        # overhead when a producer emits many tiny output fragments.
        self._data = bytearray()
        self._size = 0
        self._exceeded = False
        self._lock = threading.Lock()

    @property
    def size_bytes(self) -> int:
        with self._lock:
            return self._size

    @property
    def limit_bytes(self) -> int:
        return self._limit

    @property
    def exceeded(self) -> bool:
        with self._lock:
            return self._exceeded

    def append(self, chunk: bytes) -> None:
        if type(chunk) is not bytes:
            raise TypeError("output chunks must be exact bytes")
        with self._lock:
            if self._exceeded:
                raise OutputLimitExceeded("output limit was already exceeded")
            if len(chunk) > self._limit - self._size:
                self._exceeded = True
                raise OutputLimitExceeded("combined output limit exceeded")
            if chunk:
                self._data.extend(chunk)
                self._size += len(chunk)

    def snapshot(self) -> bytes:
        """Return an immutable copy of all accepted output bytes."""
        with self._lock:
            return bytes(self._data)
