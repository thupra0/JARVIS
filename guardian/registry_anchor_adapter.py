"""Fail-closed adapter from a byte-oriented CAS store to Guardian's anchor protocol.

The backend must provide an atomic compare-and-swap across processes and must
make a successful replacement durable before returning True. This module does
not provision Windows registry keys, inspect ACLs, or claim rollback resistance.
"""
from __future__ import annotations

from typing import Protocol

from guardian.authenticated_sqlite import AnchorCheckpoint


_MAGIC = b"JARVIS-GUARDIAN-ANCHOR\x00\x01"
_COUNTER_MAX = 0x7FFFFFFFFFFFFFFF
_RECORD_SIZE = len(_MAGIC) + 8 + 32


class RegistryAnchorAdapterError(RuntimeError):
    """The backing anchor could not be read or updated safely."""


class ByteAnchorBackend(Protocol):
    """Minimal backend contract required by the adapter."""

    def read_anchor(self) -> bytes | None:
        ...

    def compare_and_swap(
        self, expected: bytes | None, replacement: bytes
    ) -> bool:
        ...


def _validate_checkpoint(counter: int, digest: str) -> AnchorCheckpoint:
    if type(counter) is not int or not 0 <= counter <= _COUNTER_MAX:
        raise ValueError("anchor counter must be a non-negative signed 64-bit integer")
    if (
        type(digest) is not str
        or len(digest) != 64
        or any(char not in "0123456789abcdef" for char in digest)
    ):
        raise ValueError("anchor digest must be a lowercase SHA-256 hex digest")
    return AnchorCheckpoint(counter=counter, digest=digest)


def _encode_checkpoint(counter: int, digest: str) -> bytes:
    checkpoint = _validate_checkpoint(counter, digest)
    return (
        _MAGIC
        + checkpoint.counter.to_bytes(8, "big", signed=False)
        + bytes.fromhex(checkpoint.digest)
    )


def _decode_checkpoint(record: bytes) -> AnchorCheckpoint:
    if type(record) is not bytes or len(record) != _RECORD_SIZE:
        raise RegistryAnchorAdapterError("ANCHOR_RECORD_FORMAT_INVALID")
    if not record.startswith(_MAGIC):
        raise RegistryAnchorAdapterError("ANCHOR_RECORD_MAGIC_INVALID")
    offset = len(_MAGIC)
    counter = int.from_bytes(record[offset : offset + 8], "big", signed=False)
    if counter > _COUNTER_MAX:
        raise RegistryAnchorAdapterError("ANCHOR_COUNTER_INVALID")
    digest = record[offset + 8 :].hex()
    try:
        return _validate_checkpoint(counter, digest)
    except ValueError as exc:
        raise RegistryAnchorAdapterError("ANCHOR_RECORD_FORMAT_INVALID") from exc


class RegistryAnchorProtocolAdapter:
    """Implement GuardianMonotonicAnchor over an atomic byte-CAS backend.

    The record is a fixed-width, versioned binary encoding. A write advances
    exactly one counter. Reads never synthesize a missing checkpoint, and a
    stale compare-and-swap never overwrites a concurrent writer.
    """

    def __init__(self, backend: ByteAnchorBackend) -> None:
        if not callable(getattr(backend, "read_anchor", None)):
            raise TypeError("backend must expose read_anchor()")
        if not callable(getattr(backend, "compare_and_swap", None)):
            raise TypeError("backend must expose compare_and_swap()")
        self._backend = backend

    def read(self) -> AnchorCheckpoint | None:
        try:
            record = self._backend.read_anchor()
        except Exception as exc:
            raise RegistryAnchorAdapterError("ANCHOR_BACKEND_READ_FAILED") from exc
        if record is None:
            return None
        return _decode_checkpoint(record)

    def initialize_if_empty(self, *, counter: int, digest: str) -> bool:
        replacement = _encode_checkpoint(counter, digest)
        try:
            result = self._backend.compare_and_swap(None, replacement)
        except Exception as exc:
            raise RegistryAnchorAdapterError("ANCHOR_BACKEND_WRITE_FAILED") from exc
        if type(result) is not bool:
            raise RegistryAnchorAdapterError("ANCHOR_BACKEND_RESULT_INVALID")
        return result

    def advance(
        self,
        *,
        expected_counter: int,
        new_counter: int,
        digest: str,
    ) -> bool:
        if type(expected_counter) is not int or not 0 <= expected_counter < _COUNTER_MAX:
            raise ValueError("expected_counter must be a non-negative signed 64-bit integer")
        if type(new_counter) is not int or new_counter != expected_counter + 1:
            raise ValueError("new_counter must advance exactly one step")
        replacement = _encode_checkpoint(new_counter, digest)

        try:
            current_record = self._backend.read_anchor()
        except Exception as exc:
            raise RegistryAnchorAdapterError("ANCHOR_BACKEND_READ_FAILED") from exc
        if current_record is None:
            return False
        current = _decode_checkpoint(current_record)
        if current.counter != expected_counter:
            return False

        # The backend must compare the exact bytes under its cross-process lock.
        # If another writer advanced after read_anchor(), this CAS returns False.
        try:
            result = self._backend.compare_and_swap(current_record, replacement)
        except Exception as exc:
            raise RegistryAnchorAdapterError("ANCHOR_BACKEND_WRITE_FAILED") from exc
        if type(result) is not bool:
            raise RegistryAnchorAdapterError("ANCHOR_BACKEND_RESULT_INVALID")
        return result
