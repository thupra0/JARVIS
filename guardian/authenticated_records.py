"""Canonical signed-record codec and fail-closed snapshot verifier.

This module implements the pure record-format and verification layer from
GUARDIAN_AUTHENTICATED_PERSISTENCE_DESIGN.md. It does NOT provision or protect
a signing key, implement CNG/KSP, protect the HKLM anchor DACL, or integrate
with SQLite. Do not treat it as authoritative production persistence until
those independent Windows adapters and acceptance tests exist.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import re
import struct
from typing import Protocol, Sequence

from guardian.contracts import (
    AuditEvent,
    AuditEventType,
    PersistedGuardianState,
)
from guardian.state import GuardianState


_SCHEMA_VERSION = 1
_MAX_I64 = 0x7FFFFFFFFFFFFFFF
_MAX_U64 = 0xFFFFFFFFFFFFFFFF
_MAX_AUDIT_EVENTS = 1_000_000
_MAX_TEXT_BYTES = 128
_MAX_SIGNATURE_BYTES = 512
_ZERO_DIGEST = bytes(32)
ZERO_DIGEST = _ZERO_DIGEST

_STATE_TO_CODE = {
    GuardianState.RUNNING: 1,
    GuardianState.FROZEN: 2,
    GuardianState.DISENGAGING: 3,
    GuardianState.DISENGAGED: 4,
}
_CODE_TO_STATE = {value: key for key, value in _STATE_TO_CODE.items()}

_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")

_STATE_DOMAIN = b"JARVIS-GUARDIAN-STATE\x00"
_AUDIT_DOMAIN = b"JARVIS-GUARDIAN-AUDIT\x00"
_ANCHOR_DOMAIN = b"JARVIS-GUARDIAN-ANCHOR\x00"


class AuthenticatedPersistenceError(RuntimeError):
    """Stable fail-closed error for malformed or unauthenticated records."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class GuardianRecordSigner(Protocol):
    """Signing interface; production implementation must be Windows CNG/KSP."""

    def sign(self, key_id: str, digest: bytes) -> bytes:
        """Sign one SHA-256 digest using the key identified by key_id."""

    def verify(self, key_id: str, digest: bytes, signature: bytes) -> bool:
        """Verify one signature using the public key identified by key_id."""


@dataclass(frozen=True, slots=True)
class AuthenticatedAuditEvent:
    sequence: int
    event: AuditEvent
    committed_at_unix_ns: int
    previous_digest: bytes
    key_id: str
    digest: bytes
    signature: bytes

    def __post_init__(self) -> None:
        if type(self.sequence) is not int or not 1 <= self.sequence <= _MAX_I64:
            raise ValueError("audit sequence must be a positive signed 64-bit integer")
        if type(self.event) is not AuditEvent:
            raise TypeError("event must be an exact AuditEvent")
        _require_u64(self.committed_at_unix_ns, "committed_at_unix_ns")
        _require_digest(self.previous_digest, "previous_digest")
        _require_identifier(self.key_id, "key_id", _KEY_ID_RE)
        _require_digest(self.digest, "digest")
        _require_signature(self.signature)


@dataclass(frozen=True, slots=True)
class AuthenticatedStateRecord:
    record: PersistedGuardianState
    committed_at_unix_ns: int
    audit_sequence: int
    previous_audit_digest: bytes
    audit_head_digest: bytes
    key_id: str
    digest: bytes
    signature: bytes

    def __post_init__(self) -> None:
        if type(self.record) is not PersistedGuardianState:
            raise TypeError("record must be an exact PersistedGuardianState")
        _require_u64(self.committed_at_unix_ns, "committed_at_unix_ns")
        if type(self.audit_sequence) is not int or not 0 <= self.audit_sequence <= _MAX_I64:
            raise ValueError("audit_sequence must be a non-negative signed 64-bit integer")
        _require_digest(self.previous_audit_digest, "previous_audit_digest")
        _require_digest(self.audit_head_digest, "audit_head_digest")
        _require_identifier(self.key_id, "key_id", _KEY_ID_RE)
        _require_digest(self.digest, "digest")
        _require_signature(self.signature)
        if self.audit_sequence == 0 and (
            self.previous_audit_digest != _ZERO_DIGEST
            or self.audit_head_digest != _ZERO_DIGEST
        ):
            raise ValueError("empty audit history must use zero digests")


@dataclass(frozen=True, slots=True)
class GuardianMonotonicAnchor:
    schema_version: int
    revision: int
    runtime_id: str
    state_digest: bytes
    audit_sequence: int
    audit_head_digest: bytes
    key_id: str

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != _SCHEMA_VERSION:
            raise ValueError("unsupported monotonic anchor schema version")
        if type(self.revision) is not int or not 0 <= self.revision <= _MAX_I64:
            raise ValueError("anchor revision must be a non-negative signed 64-bit integer")
        _require_identifier(self.runtime_id, "runtime_id", _IDENTIFIER_RE)
        _require_digest(self.state_digest, "state_digest")
        if type(self.audit_sequence) is not int or not 0 <= self.audit_sequence <= _MAX_I64:
            raise ValueError("anchor audit_sequence must be a non-negative signed 64-bit integer")
        _require_digest(self.audit_head_digest, "audit_head_digest")
        _require_identifier(self.key_id, "key_id", _KEY_ID_RE)


@dataclass(frozen=True, slots=True)
class AuditChainSummary:
    sequence: int
    head_digest: bytes
    key_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class VerifiedGuardianSnapshot:
    state_record: AuthenticatedStateRecord
    audit_chain: AuditChainSummary
    state_digest: bytes


def _require_u64(value: object, label: str) -> None:
    if type(value) is not int or not 0 <= value <= _MAX_U64:
        raise ValueError(f"{label} must be an unsigned 64-bit integer")


def _require_digest(value: object, label: str) -> None:
    if type(value) is not bytes or len(value) != 32:
        raise ValueError(f"{label} must be exactly 32 bytes")


def _require_signature(value: object) -> None:
    if (
        type(value) is not bytes
        or not 1 <= len(value) <= _MAX_SIGNATURE_BYTES
    ):
        raise ValueError("signature must be 1 to 512 bytes")


def _require_identifier(value: object, label: str, pattern: re.Pattern[str]) -> None:
    if type(value) is not str or pattern.fullmatch(value) is None:
        raise ValueError(f"{label} must be a bounded ASCII identifier")


def _pack_text(value: str, label: str) -> bytes:
    _require_identifier(value, label, _IDENTIFIER_RE if label != "key_id" else _KEY_ID_RE)
    encoded = value.encode("ascii", errors="strict")
    if len(encoded) > _MAX_TEXT_BYTES:
        raise ValueError(f"{label} exceeds the canonical text bound")
    return struct.pack(">H", len(encoded)) + encoded


def _pack_optional_text(value: str | None, label: str) -> bytes:
    if value is None:
        return b"\x00"
    return b"\x01" + _pack_text(value, label)


def _pack_optional_u64(value: int | None, label: str) -> bytes:
    if value is None:
        return b"\x00"
    _require_u64(value, label)
    return b"\x01" + struct.pack(">Q", value)


def _state_code(state: GuardianState) -> int:
    try:
        return _STATE_TO_CODE[state]
    except (KeyError, TypeError) as exc:
        raise ValueError("unknown Guardian state") from exc


def _state_from_code(code: int) -> GuardianState:
    try:
        return _CODE_TO_STATE[code]
    except KeyError as exc:
        raise AuthenticatedPersistenceError("UNKNOWN_STATE_CODE") from exc


def canonical_audit_event_payload(record: AuthenticatedAuditEvent) -> bytes:
    if type(record) is not AuthenticatedAuditEvent:
        raise TypeError("record must be an exact AuthenticatedAuditEvent")
    event = record.event
    event_type = event.event_type.value
    if type(event_type) is not str:
        raise ValueError("audit event type is invalid")
    return b"".join(
        (
            _AUDIT_DOMAIN,
            struct.pack(">HQ", _SCHEMA_VERSION, record.sequence),
            _pack_text(event_type, "event_type"),
            struct.pack(">QB", event.epoch, _state_code(event.state)),
            _pack_optional_u64(event.action_epoch, "action_epoch"),
            _pack_optional_text(event.request_id, "request_id"),
            _pack_optional_text(event.operation_id, "operation_id"),
            _pack_optional_text(event.reason_code, "reason_code"),
            struct.pack(">Q", record.committed_at_unix_ns),
            record.previous_digest,
            _pack_text(record.key_id, "key_id"),
        )
    )


def canonical_state_record_payload(record: AuthenticatedStateRecord) -> bytes:
    if type(record) is not AuthenticatedStateRecord:
        raise TypeError("record must be an exact AuthenticatedStateRecord")
    persisted = record.record
    return b"".join(
        (
            _STATE_DOMAIN,
            struct.pack(
                ">HQQBQ",
                persisted.schema_version,
                persisted.revision,
                persisted.epoch,
                _state_code(persisted.state),
                record.committed_at_unix_ns,
            ),
            _pack_text(persisted.runtime_id, "runtime_id"),
            struct.pack(">Q", record.audit_sequence),
            record.previous_audit_digest,
            record.audit_head_digest,
            _pack_text(record.key_id, "key_id"),
        )
    )


def canonical_anchor_bytes(anchor: GuardianMonotonicAnchor) -> bytes:
    if type(anchor) is not GuardianMonotonicAnchor:
        raise TypeError("anchor must be an exact GuardianMonotonicAnchor")
    return b"".join(
        (
            _ANCHOR_DOMAIN,
            struct.pack(">HQ", anchor.schema_version, anchor.revision),
            _pack_text(anchor.runtime_id, "runtime_id"),
            anchor.state_digest,
            struct.pack(">Q", anchor.audit_sequence),
            anchor.audit_head_digest,
            _pack_text(anchor.key_id, "key_id"),
        )
    )


def audit_event_digest(record: AuthenticatedAuditEvent) -> bytes:
    return hashlib.sha256(canonical_audit_event_payload(record)).digest()


def state_record_digest(record: AuthenticatedStateRecord) -> bytes:
    return hashlib.sha256(canonical_state_record_payload(record)).digest()


def create_authenticated_audit_event(
    event: AuditEvent,
    *,
    sequence: int,
    committed_at_unix_ns: int,
    previous_digest: bytes,
    key_id: str,
    signer: GuardianRecordSigner,
) -> AuthenticatedAuditEvent:
    provisional = AuthenticatedAuditEvent(
        sequence=sequence,
        event=event,
        committed_at_unix_ns=committed_at_unix_ns,
        previous_digest=previous_digest,
        key_id=key_id,
        digest=_ZERO_DIGEST,
        signature=b"\x00",
    )
    digest = audit_event_digest(provisional)
    signature = signer.sign(key_id, digest)
    return AuthenticatedAuditEvent(
        sequence=sequence,
        event=event,
        committed_at_unix_ns=committed_at_unix_ns,
        previous_digest=previous_digest,
        key_id=key_id,
        digest=digest,
        signature=signature,
    )


def create_authenticated_state_record(
    record: PersistedGuardianState,
    *,
    committed_at_unix_ns: int,
    audit_sequence: int,
    previous_audit_digest: bytes,
    audit_head_digest: bytes,
    key_id: str,
    signer: GuardianRecordSigner,
) -> AuthenticatedStateRecord:
    provisional = AuthenticatedStateRecord(
        record=record,
        committed_at_unix_ns=committed_at_unix_ns,
        audit_sequence=audit_sequence,
        previous_audit_digest=previous_audit_digest,
        audit_head_digest=audit_head_digest,
        key_id=key_id,
        digest=_ZERO_DIGEST,
        signature=b"\x00",
    )
    digest = state_record_digest(provisional)
    signature = signer.sign(key_id, digest)
    return AuthenticatedStateRecord(
        record=record,
        committed_at_unix_ns=committed_at_unix_ns,
        audit_sequence=audit_sequence,
        previous_audit_digest=previous_audit_digest,
        audit_head_digest=audit_head_digest,
        key_id=key_id,
        digest=digest,
        signature=signature,
    )


def create_monotonic_anchor(
    state_record: AuthenticatedStateRecord,
) -> GuardianMonotonicAnchor:
    """Create the expected anchor value; never writes or rolls back an anchor."""
    return GuardianMonotonicAnchor(
        schema_version=_SCHEMA_VERSION,
        revision=state_record.record.revision,
        runtime_id=state_record.record.runtime_id,
        state_digest=state_record.digest,
        audit_sequence=state_record.audit_sequence,
        audit_head_digest=state_record.audit_head_digest,
        key_id=state_record.key_id,
    )


def _verify_signature(
    signer: GuardianRecordSigner,
    key_id: str,
    digest: bytes,
    signature: bytes,
    failure_code: str,
) -> None:
    try:
        result = signer.verify(key_id, digest, signature)
    except Exception as exc:
        raise AuthenticatedPersistenceError("SIGNATURE_VERIFIER_UNAVAILABLE") from exc
    if type(result) is not bool or result is not True:
        raise AuthenticatedPersistenceError(failure_code)


def verify_audit_chain(
    events: Sequence[AuthenticatedAuditEvent],
    signer: GuardianRecordSigner,
) -> AuditChainSummary:
    if type(events) not in (tuple, list):
        raise AuthenticatedPersistenceError("AUDIT_COLLECTION_INVALID")
    if len(events) > _MAX_AUDIT_EVENTS:
        raise AuthenticatedPersistenceError("AUDIT_COLLECTION_TOO_LARGE")

    expected_sequence = 1
    previous = _ZERO_DIGEST
    key_ids: set[str] = set()
    for record in events:
        if type(record) is not AuthenticatedAuditEvent:
            raise AuthenticatedPersistenceError("AUDIT_RECORD_INVALID")
        if record.sequence != expected_sequence:
            raise AuthenticatedPersistenceError("AUDIT_SEQUENCE_INVALID")
        if not hmac.compare_digest(record.previous_digest, previous):
            raise AuthenticatedPersistenceError("AUDIT_CHAIN_LINK_MISMATCH")
        computed = audit_event_digest(record)
        if not hmac.compare_digest(computed, record.digest):
            raise AuthenticatedPersistenceError("AUDIT_DIGEST_MISMATCH")
        _verify_signature(
            signer,
            record.key_id,
            computed,
            record.signature,
            "AUDIT_SIGNATURE_INVALID",
        )
        previous = record.digest
        key_ids.add(record.key_id)
        expected_sequence += 1

    return AuditChainSummary(
        sequence=expected_sequence - 1,
        head_digest=previous,
        key_ids=tuple(sorted(key_ids)),
    )


def verify_state_record(
    record: AuthenticatedStateRecord,
    signer: GuardianRecordSigner,
) -> bytes:
    if type(record) is not AuthenticatedStateRecord:
        raise AuthenticatedPersistenceError("STATE_RECORD_INVALID")
    computed = state_record_digest(record)
    if not hmac.compare_digest(computed, record.digest):
        raise AuthenticatedPersistenceError("STATE_DIGEST_MISMATCH")
    _verify_signature(
        signer,
        record.key_id,
        computed,
        record.signature,
        "STATE_SIGNATURE_INVALID",
    )
    return computed


def verify_guardian_snapshot(
    state_record: AuthenticatedStateRecord,
    events: Sequence[AuthenticatedAuditEvent],
    anchor: GuardianMonotonicAnchor | None,
    signer: GuardianRecordSigner,
) -> VerifiedGuardianSnapshot:
    """Verify signatures, complete audit chain and exact monotonic-anchor match.

    This function never repairs the database or lowers/rewrites the anchor.
    Any mismatch is an integrity failure for the caller to handle by remaining
    unavailable/FROZEN.
    """
    if anchor is None:
        raise AuthenticatedPersistenceError("ANCHOR_MISSING")
    if type(anchor) is not GuardianMonotonicAnchor:
        raise AuthenticatedPersistenceError("ANCHOR_INVALID")

    chain = verify_audit_chain(events, signer)
    digest = verify_state_record(state_record, signer)

    if state_record.audit_sequence != chain.sequence:
        raise AuthenticatedPersistenceError("STATE_AUDIT_SEQUENCE_MISMATCH")
    if not hmac.compare_digest(state_record.audit_head_digest, chain.head_digest):
        raise AuthenticatedPersistenceError("STATE_AUDIT_HEAD_MISMATCH")
    expected_previous = events[-2].digest if len(events) >= 2 else _ZERO_DIGEST
    if not hmac.compare_digest(state_record.previous_audit_digest, expected_previous):
        raise AuthenticatedPersistenceError("STATE_PREVIOUS_AUDIT_DIGEST_MISMATCH")

    if anchor.revision != state_record.record.revision:
        raise AuthenticatedPersistenceError("ANCHOR_REVISION_MISMATCH")
    if anchor.runtime_id != state_record.record.runtime_id:
        raise AuthenticatedPersistenceError("ANCHOR_RUNTIME_MISMATCH")
    if not hmac.compare_digest(anchor.state_digest, digest):
        raise AuthenticatedPersistenceError("ANCHOR_STATE_DIGEST_MISMATCH")
    if anchor.audit_sequence != state_record.audit_sequence:
        raise AuthenticatedPersistenceError("ANCHOR_AUDIT_SEQUENCE_MISMATCH")
    if not hmac.compare_digest(anchor.audit_head_digest, state_record.audit_head_digest):
        raise AuthenticatedPersistenceError("ANCHOR_AUDIT_HEAD_MISMATCH")
    if anchor.key_id != state_record.key_id:
        raise AuthenticatedPersistenceError("ANCHOR_KEY_ID_MISMATCH")

    return VerifiedGuardianSnapshot(
        state_record=state_record,
        audit_chain=chain,
        state_digest=digest,
    )


class _Reader:
    def __init__(self, payload: bytes):
        if type(payload) is not bytes or len(payload) > 4096:
            raise AuthenticatedPersistenceError("RECORD_BYTES_INVALID")
        self._payload = payload
        self._offset = 0

    def take(self, length: int) -> bytes:
        if type(length) is not int or length < 0:
            raise AuthenticatedPersistenceError("RECORD_LENGTH_INVALID")
        end = self._offset + length
        if end > len(self._payload):
            raise AuthenticatedPersistenceError("RECORD_TRUNCATED")
        value = self._payload[self._offset:end]
        self._offset = end
        return value

    def u8(self) -> int:
        return struct.unpack(">B", self.take(1))[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def digest(self) -> bytes:
        return self.take(32)

    def text(self, label: str, pattern: re.Pattern[str] = _IDENTIFIER_RE) -> str:
        length = self.u16()
        if not 1 <= length <= _MAX_TEXT_BYTES:
            raise AuthenticatedPersistenceError("RECORD_TEXT_LENGTH_INVALID")
        try:
            value = self.take(length).decode("ascii", errors="strict")
        except UnicodeDecodeError as exc:
            raise AuthenticatedPersistenceError("RECORD_TEXT_ENCODING_INVALID") from exc
        try:
            _require_identifier(value, label, pattern)
        except ValueError as exc:
            raise AuthenticatedPersistenceError("RECORD_TEXT_VALUE_INVALID") from exc
        return value

    def optional_text(self, label: str, pattern: re.Pattern[str] = _IDENTIFIER_RE) -> str | None:
        present = self.u8()
        if present == 0:
            return None
        if present != 1:
            raise AuthenticatedPersistenceError("RECORD_OPTIONAL_FLAG_INVALID")
        return self.text(label, pattern)

    def optional_u64(self) -> int | None:
        present = self.u8()
        if present == 0:
            return None
        if present != 1:
            raise AuthenticatedPersistenceError("RECORD_OPTIONAL_FLAG_INVALID")
        return self.u64()

    def finish(self) -> None:
        if self._offset != len(self._payload):
            raise AuthenticatedPersistenceError("RECORD_TRAILING_BYTES")


def decode_authenticated_audit_event(
    payload: bytes,
    *,
    digest: bytes,
    signature: bytes,
) -> AuthenticatedAuditEvent:
    reader = _Reader(payload)
    if reader.take(len(_AUDIT_DOMAIN)) != _AUDIT_DOMAIN:
        raise AuthenticatedPersistenceError("AUDIT_DOMAIN_INVALID")
    schema_version = reader.u16()
    if schema_version != _SCHEMA_VERSION:
        raise AuthenticatedPersistenceError("AUDIT_SCHEMA_UNSUPPORTED")
    sequence = reader.u64()
    event_type_text = reader.text("event_type")
    try:
        event_type = AuditEventType(event_type_text)
    except ValueError as exc:
        raise AuthenticatedPersistenceError("AUDIT_EVENT_TYPE_UNKNOWN") from exc
    epoch = reader.u64()
    state = _state_from_code(reader.u8())
    action_epoch = reader.optional_u64()
    request_id = reader.optional_text("request_id")
    operation_id = reader.optional_text(
        "operation_id", re.compile(r"^[a-z][a-z0-9_.:-]{0,63}$")
    )
    reason_code = reader.optional_text(
        "reason_code", re.compile(r"^[A-Z][A-Z0-9_.:-]{0,127}$")
    )
    committed_at = reader.u64()
    previous_digest = reader.digest()
    key_id = reader.text("key_id", _KEY_ID_RE)
    reader.finish()
    try:
        event = AuditEvent(
            event_type=event_type,
            epoch=epoch,
            state=state,
            request_id=request_id,
            operation_id=operation_id,
            reason_code=reason_code,
            action_epoch=action_epoch,
        )
        record = AuthenticatedAuditEvent(
            sequence=sequence,
            event=event,
            committed_at_unix_ns=committed_at,
            previous_digest=previous_digest,
            key_id=key_id,
            digest=digest,
            signature=signature,
        )
    except (TypeError, ValueError) as exc:
        raise AuthenticatedPersistenceError("AUDIT_RECORD_INVALID") from exc
    if canonical_audit_event_payload(record) != payload:
        raise AuthenticatedPersistenceError("AUDIT_RECORD_NON_CANONICAL")
    return record


def decode_authenticated_state_record(
    payload: bytes,
    *,
    digest: bytes,
    signature: bytes,
) -> AuthenticatedStateRecord:
    reader = _Reader(payload)
    if reader.take(len(_STATE_DOMAIN)) != _STATE_DOMAIN:
        raise AuthenticatedPersistenceError("STATE_DOMAIN_INVALID")
    schema_version = reader.u16()
    if schema_version != _SCHEMA_VERSION:
        raise AuthenticatedPersistenceError("STATE_SCHEMA_UNSUPPORTED")
    revision = reader.u64()
    epoch = reader.u64()
    state = _state_from_code(reader.u8())
    committed_at = reader.u64()
    runtime_id = reader.text("runtime_id")
    audit_sequence = reader.u64()
    previous_digest = reader.digest()
    head_digest = reader.digest()
    key_id = reader.text("key_id", _KEY_ID_RE)
    reader.finish()
    try:
        persisted = PersistedGuardianState(
            state=state,
            epoch=epoch,
            revision=revision,
            runtime_id=runtime_id,
            schema_version=schema_version,
        )
        record = AuthenticatedStateRecord(
            record=persisted,
            committed_at_unix_ns=committed_at,
            audit_sequence=audit_sequence,
            previous_audit_digest=previous_digest,
            audit_head_digest=head_digest,
            key_id=key_id,
            digest=digest,
            signature=signature,
        )
    except (TypeError, ValueError) as exc:
        raise AuthenticatedPersistenceError("STATE_RECORD_INVALID") from exc
    if canonical_state_record_payload(record) != payload:
        raise AuthenticatedPersistenceError("STATE_RECORD_NON_CANONICAL")
    return record


def decode_monotonic_anchor(payload: bytes) -> GuardianMonotonicAnchor:
    reader = _Reader(payload)
    if reader.take(len(_ANCHOR_DOMAIN)) != _ANCHOR_DOMAIN:
        raise AuthenticatedPersistenceError("ANCHOR_DOMAIN_INVALID")
    schema_version = reader.u16()
    revision = reader.u64()
    runtime_id = reader.text("runtime_id")
    state_digest_value = reader.digest()
    audit_sequence = reader.u64()
    audit_head_digest = reader.digest()
    key_id = reader.text("key_id", _KEY_ID_RE)
    reader.finish()
    try:
        anchor = GuardianMonotonicAnchor(
            schema_version=schema_version,
            revision=revision,
            runtime_id=runtime_id,
            state_digest=state_digest_value,
            audit_sequence=audit_sequence,
            audit_head_digest=audit_head_digest,
            key_id=key_id,
        )
    except (TypeError, ValueError) as exc:
        raise AuthenticatedPersistenceError("ANCHOR_INVALID") from exc
    if canonical_anchor_bytes(anchor) != payload:
        raise AuthenticatedPersistenceError("ANCHOR_NON_CANONICAL")
    return anchor


def verify_encoded_snapshot(
    state_payload: bytes,
    state_digest_value: bytes,
    state_signature: bytes,
    audit_payloads: Sequence[tuple[bytes, bytes, bytes]],
    anchor_payload: bytes | None,
    signer: GuardianRecordSigner,
) -> VerifiedGuardianSnapshot:
    """Decode and verify an on-disk snapshot without any repair/rollback path."""
    if anchor_payload is None:
        raise AuthenticatedPersistenceError("ANCHOR_MISSING")
    state_record = decode_authenticated_state_record(
        state_payload,
        digest=state_digest_value,
        signature=state_signature,
    )
    if type(audit_payloads) not in (tuple, list) or len(audit_payloads) > _MAX_AUDIT_EVENTS:
        raise AuthenticatedPersistenceError("AUDIT_COLLECTION_INVALID")
    decoded_events = []
    for item in audit_payloads:
        if type(item) is not tuple or len(item) != 3:
            raise AuthenticatedPersistenceError("AUDIT_RECORD_ENVELOPE_INVALID")
        payload, digest, signature = item
        decoded_events.append(
            decode_authenticated_audit_event(
                payload, digest=digest, signature=signature
            )
        )
    events = tuple(decoded_events)
    anchor = decode_monotonic_anchor(anchor_payload)
    return verify_guardian_snapshot(state_record, events, anchor, signer)
