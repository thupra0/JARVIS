"""Deterministic, versioned action canonicalization for Guardian binding.

This creates a stable digest input; it is not an authorization decision, IPC
identity proof, filesystem canonicalizer, or substitute for Guardian's own
independent validation and digest recomputation.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
import struct

from .registry import (
    OperationProposal,
    OperationRegistry,
    OperationRejected,
    ValidatedOperationProposal,
)


_IDENTIFIER = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_MAGIC = b"JARVIS-ACTION\x00\x01"


class CanonicalizationRejected(ValueError):
    """Stable failure while producing an authorization-bound action digest."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class ActionEnvelope:
    request_id: str
    runtime_id: str
    state_epoch: int
    proposal: OperationProposal


def _field(value: bytes) -> bytes:
    if len(value) > 1_048_576:
        raise CanonicalizationRejected("FIELD_TOO_LARGE")
    return struct.pack(">I", len(value)) + value


def canonical_action_bytes(
    registry: OperationRegistry,
    envelope: ActionEnvelope,
) -> bytes:
    """Return deterministic bytes for the exact action, request and epoch."""
    if not isinstance(registry, OperationRegistry):
        raise CanonicalizationRejected("INVALID_REGISTRY")
    if type(envelope) is not ActionEnvelope:
        raise CanonicalizationRejected("INVALID_ENVELOPE")
    if (
        type(envelope.request_id) is not str
        or not _IDENTIFIER.fullmatch(envelope.request_id)
    ):
        raise CanonicalizationRejected("INVALID_REQUEST_ID")
    if (
        type(envelope.runtime_id) is not str
        or not _IDENTIFIER.fullmatch(envelope.runtime_id)
    ):
        raise CanonicalizationRejected("INVALID_RUNTIME_ID")
    if (
        type(envelope.state_epoch) is not int
        or not 0 <= envelope.state_epoch <= 0x7FFFFFFFFFFFFFFF
    ):
        raise CanonicalizationRejected("INVALID_STATE_EPOCH")
    if type(envelope.proposal) is not OperationProposal:
        raise CanonicalizationRejected("INVALID_PROPOSAL")

    try:
        validated = registry.validate(envelope.proposal)
    except OperationRejected as exc:
        raise CanonicalizationRejected(exc.code) from None
    except Exception:
        raise CanonicalizationRejected("PROPOSAL_VALIDATION_FAILED") from None

    try:
        parts = [
            _MAGIC,
            _field(envelope.request_id.encode("ascii")),
            _field(envelope.runtime_id.encode("ascii")),
            struct.pack(">Q", envelope.state_epoch),
            _field(validated.operation_id.encode("ascii")),
            struct.pack(">HII", validated.schema_version,
                        validated.timeout_ms, validated.max_output_bytes),
            _field(validated.risk.value.encode("ascii")),
            _field(validated.retry_policy.value.encode("ascii")),
            b"\x01" if validated.requires_human_approval else b"\x00",
            struct.pack(">H", len(validated.parameters)),
        ]
        for name, value in validated.parameters:
            name_bytes = name.encode("ascii")
            if type(value) is str:
                tag = b"S"
                value_bytes = value.encode("utf-8", "strict")
            elif type(value) is int:
                tag = b"I"
                value_bytes = struct.pack(">q", value)
            elif type(value) is bool:
                tag = b"B"
                value_bytes = b"\x01" if value else b"\x00"
            else:
                raise CanonicalizationRejected("UNSUPPORTED_PARAMETER_TYPE")
            parts.extend((struct.pack(">H", len(name_bytes)), name_bytes,
                          tag, _field(value_bytes)))
        result = b"".join(parts)
    except CanonicalizationRejected:
        raise
    except (UnicodeError, struct.error, OverflowError, TypeError, ValueError):
        raise CanonicalizationRejected("CANONICAL_ENCODING_FAILED") from None

    if len(result) > 1_048_576:
        raise CanonicalizationRejected("CANONICAL_ACTION_TOO_LARGE")
    return result


def canonical_action_digest(
    registry: OperationRegistry,
    envelope: ActionEnvelope,
) -> str:
    """Return lowercase SHA-256 hex suitable for Guardian ActionRequest."""
    return hashlib.sha256(canonical_action_bytes(registry, envelope)).hexdigest()
