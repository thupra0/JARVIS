from __future__ import annotations

from dataclasses import replace
import hashlib
import hmac
import unittest

from guardian.authenticated_records import (
    AuthenticatedPersistenceError,
    GuardianMonotonicAnchor,
    ZERO_DIGEST,
    audit_event_digest,
    canonical_anchor_bytes,
    canonical_audit_event_payload,
    canonical_state_record_payload,
    create_authenticated_audit_event,
    create_authenticated_state_record,
    create_monotonic_anchor,
    decode_authenticated_audit_event,
    decode_authenticated_state_record,
    decode_monotonic_anchor,
    state_record_digest,
    verify_audit_chain,
    verify_encoded_snapshot,
    verify_guardian_snapshot,
)
from guardian.contracts import AuditEvent, AuditEventType, PersistedGuardianState
from guardian.state import GuardianState


class FakeRecordSigner:
    """Test-only HMAC signer; never a production Guardian key provider."""

    def __init__(self):
        self._keys = {
            "test-key-old": b"old-test-only-key-material",
            "test-key-new": b"new-test-only-key-material",
        }

    def sign(self, key_id: str, digest: bytes) -> bytes:
        return hmac.new(self._keys[key_id], digest, hashlib.sha256).digest()

    def verify(self, key_id: str, digest: bytes, signature: bytes) -> bool:
        key = self._keys.get(key_id)
        if key is None:
            return False
        expected = hmac.new(key, digest, hashlib.sha256).digest()
        return hmac.compare_digest(expected, signature)


class BrokenVerifier:
    def sign(self, key_id: str, digest: bytes) -> bytes:
        return b"x" * 32

    def verify(self, key_id: str, digest: bytes, signature: bytes) -> bool:
        raise OSError("synthetic verifier unavailable")


class GuardianAuthenticatedRecordTests(unittest.TestCase):
    def setUp(self):
        self.signer = FakeRecordSigner()
        self.events = []
        previous = ZERO_DIGEST
        source_events = (
            AuditEvent(
                AuditEventType.STARTUP_FAIL_CLOSED,
                epoch=0,
                state=GuardianState.FROZEN,
                reason_code="STARTUP",
            ),
            AuditEvent(
                AuditEventType.FREEZE_ACTIVATED,
                epoch=1,
                state=GuardianState.FROZEN,
                reason_code="OWNER_REQUESTED",
            ),
        )
        for sequence, event in enumerate(source_events, start=1):
            record = create_authenticated_audit_event(
                event,
                sequence=sequence,
                committed_at_unix_ns=1_700_000_000_000_000_000 + sequence,
                previous_digest=previous,
                key_id="test-key-old" if sequence == 1 else "test-key-new",
                signer=self.signer,
            )
            self.events.append(record)
            previous = record.digest

        self.persisted = PersistedGuardianState(
            state=GuardianState.FROZEN,
            epoch=1,
            revision=2,
            runtime_id="runtime-123",
        )
        self.state_record = create_authenticated_state_record(
            self.persisted,
            committed_at_unix_ns=1_700_000_000_000_000_100,
            audit_sequence=len(self.events),
            previous_audit_digest=self.events[-2].digest,
            audit_head_digest=self.events[-1].digest,
            key_id="test-key-new",
            signer=self.signer,
        )
        self.anchor = create_monotonic_anchor(self.state_record)

    def assert_integrity_error(self, code, callback):
        with self.assertRaises(AuthenticatedPersistenceError) as caught:
            callback()
        self.assertEqual(caught.exception.code, code)

    def test_valid_signed_chain_state_and_anchor_verify(self):
        verified = verify_guardian_snapshot(
            self.state_record, tuple(self.events), self.anchor, self.signer
        )
        self.assertEqual(verified.state_record, self.state_record)
        self.assertEqual(verified.audit_chain.sequence, 2)
        self.assertEqual(verified.audit_chain.head_digest, self.events[-1].digest)
        self.assertEqual(
            verified.audit_chain.key_ids, ("test-key-new", "test-key-old")
        )

    def test_encoded_snapshot_round_trips_and_verifies(self):
        state_payload = canonical_state_record_payload(self.state_record)
        decoded_state = decode_authenticated_state_record(
            state_payload,
            digest=self.state_record.digest,
            signature=self.state_record.signature,
        )
        self.assertEqual(decoded_state, self.state_record)

        decoded_events = []
        for event in self.events:
            payload = canonical_audit_event_payload(event)
            decoded_events.append(
                decode_authenticated_audit_event(
                    payload, digest=event.digest, signature=event.signature
                )
            )
        self.assertEqual(tuple(decoded_events), tuple(self.events))

        anchor_payload = canonical_anchor_bytes(self.anchor)
        self.assertEqual(decode_monotonic_anchor(anchor_payload), self.anchor)
        verified = verify_encoded_snapshot(
            state_payload,
            self.state_record.digest,
            self.state_record.signature,
            tuple(
                (
                    canonical_audit_event_payload(event),
                    event.digest,
                    event.signature,
                )
                for event in self.events
            ),
            anchor_payload,
            self.signer,
        )
        self.assertEqual(verified.state_digest, self.state_record.digest)

    def test_canonical_payloads_are_deterministic(self):
        self.assertEqual(
            canonical_state_record_payload(self.state_record),
            canonical_state_record_payload(self.state_record),
        )
        self.assertEqual(
            canonical_audit_event_payload(self.events[0]),
            canonical_audit_event_payload(self.events[0]),
        )
        self.assertEqual(
            hashlib.sha256(canonical_state_record_payload(self.state_record)).digest(),
            self.state_record.digest,
        )
        self.assertEqual(
            hashlib.sha256(canonical_audit_event_payload(self.events[0])).digest(),
            self.events[0].digest,
        )

    def test_tampered_audit_field_is_rejected(self):
        changed_event = replace(
            self.events[0].event,
            reason_code="ALTERED",
        )
        tampered = replace(self.events[0], event=changed_event)
        self.assert_integrity_error(
            "AUDIT_DIGEST_MISMATCH",
            lambda: verify_audit_chain((tampered, self.events[1]), self.signer),
        )

    def test_tampered_audit_signature_is_rejected(self):
        tampered = replace(self.events[0], signature=b"Z" * 32)
        self.assert_integrity_error(
            "AUDIT_SIGNATURE_INVALID",
            lambda: verify_audit_chain((tampered, self.events[1]), self.signer),
        )

    def test_audit_sequence_gap_duplicate_and_reordering_are_rejected(self):
        self.assert_integrity_error(
            "AUDIT_SEQUENCE_INVALID",
            lambda: verify_audit_chain((self.events[1],), self.signer),
        )
        self.assert_integrity_error(
            "AUDIT_SEQUENCE_INVALID",
            lambda: verify_audit_chain((self.events[0], self.events[0]), self.signer),
        )
        self.assert_integrity_error(
            "AUDIT_SEQUENCE_INVALID",
            lambda: verify_audit_chain(tuple(reversed(self.events)), self.signer),
        )

    def test_audit_previous_digest_link_is_verified(self):
        tampered = replace(self.events[1], previous_digest=ZERO_DIGEST)
        self.assert_integrity_error(
            "AUDIT_CHAIN_LINK_MISMATCH",
            lambda: verify_audit_chain((self.events[0], tampered), self.signer),
        )

    def test_state_record_fields_are_signed(self):
        altered_state = PersistedGuardianState(
            state=GuardianState.RUNNING,
            epoch=self.persisted.epoch,
            revision=self.persisted.revision,
            runtime_id=self.persisted.runtime_id,
        )
        tampered = replace(self.state_record, record=altered_state)
        self.assert_integrity_error(
            "STATE_DIGEST_MISMATCH",
            lambda: verify_guardian_snapshot(
                tampered, tuple(self.events), self.anchor, self.signer
            ),
        )

    def test_state_previous_audit_digest_is_bound_to_chain(self):
        correctly_signed_wrong_link = create_authenticated_state_record(
            self.persisted,
            committed_at_unix_ns=self.state_record.committed_at_unix_ns,
            audit_sequence=2,
            previous_audit_digest=ZERO_DIGEST,
            audit_head_digest=self.events[-1].digest,
            key_id="test-key-new",
            signer=self.signer,
        )
        anchor = create_monotonic_anchor(correctly_signed_wrong_link)
        self.assert_integrity_error(
            "STATE_PREVIOUS_AUDIT_DIGEST_MISMATCH",
            lambda: verify_guardian_snapshot(
                correctly_signed_wrong_link, tuple(self.events), anchor, self.signer
            ),
        )

    def test_anchor_is_mandatory(self):
        self.assert_integrity_error(
            "ANCHOR_MISSING",
            lambda: verify_guardian_snapshot(
                self.state_record, tuple(self.events), None, self.signer
            ),
        )

    def test_anchor_revision_rollback_or_advance_is_rejected(self):
        older = replace(self.anchor, revision=self.anchor.revision - 1)
        newer = replace(self.anchor, revision=self.anchor.revision + 1)
        for anchor in (older, newer):
            self.assert_integrity_error(
                "ANCHOR_REVISION_MISMATCH",
                lambda anchor=anchor: verify_guardian_snapshot(
                    self.state_record, tuple(self.events), anchor, self.signer
                ),
            )

    def test_anchor_runtime_state_digest_and_audit_head_are_bound(self):
        cases = (
            (replace(self.anchor, runtime_id="runtime-other"), "ANCHOR_RUNTIME_MISMATCH"),
            (replace(self.anchor, state_digest=ZERO_DIGEST), "ANCHOR_STATE_DIGEST_MISMATCH"),
            (replace(self.anchor, audit_sequence=1), "ANCHOR_AUDIT_SEQUENCE_MISMATCH"),
            (replace(self.anchor, audit_head_digest=ZERO_DIGEST), "ANCHOR_AUDIT_HEAD_MISMATCH"),
            (replace(self.anchor, key_id="test-key-old"), "ANCHOR_KEY_ID_MISMATCH"),
        )
        for anchor, code in cases:
            self.assert_integrity_error(
                code,
                lambda anchor=anchor: verify_guardian_snapshot(
                    self.state_record, tuple(self.events), anchor, self.signer
                ),
            )

    def test_state_audit_sequence_and_head_are_bound(self):
        wrong_sequence = create_authenticated_state_record(
            self.persisted,
            committed_at_unix_ns=self.state_record.committed_at_unix_ns,
            audit_sequence=1,
            previous_audit_digest=ZERO_DIGEST,
            audit_head_digest=self.events[-1].digest,
            key_id="test-key-new",
            signer=self.signer,
        )
        wrong_sequence_anchor = create_monotonic_anchor(wrong_sequence)
        self.assert_integrity_error(
            "STATE_AUDIT_SEQUENCE_MISMATCH",
            lambda: verify_guardian_snapshot(
                wrong_sequence, tuple(self.events), wrong_sequence_anchor, self.signer
            ),
        )

        wrong_head = create_authenticated_state_record(
            self.persisted,
            committed_at_unix_ns=self.state_record.committed_at_unix_ns,
            audit_sequence=2,
            previous_audit_digest=self.events[-2].digest,
            audit_head_digest=ZERO_DIGEST,
            key_id="test-key-new",
            signer=self.signer,
        )
        wrong_head_anchor = create_monotonic_anchor(wrong_head)
        self.assert_integrity_error(
            "STATE_AUDIT_HEAD_MISMATCH",
            lambda: verify_guardian_snapshot(
                wrong_head, tuple(self.events), wrong_head_anchor, self.signer
            ),
        )

    def test_missing_or_unavailable_signer_fails_closed(self):
        self.assert_integrity_error(
            "SIGNATURE_VERIFIER_UNAVAILABLE",
            lambda: verify_guardian_snapshot(
                self.state_record, tuple(self.events), self.anchor, BrokenVerifier()
            ),
        )

    def test_unknown_key_id_fails_closed(self):
        provisional = replace(self.state_record, key_id="missing-key")
        digest = state_record_digest(provisional)
        tampered = replace(provisional, digest=digest, signature=b"X" * 32)
        self.assert_integrity_error(
            "STATE_SIGNATURE_INVALID",
            lambda: verify_guardian_snapshot(
                tampered, tuple(self.events), self.anchor, self.signer
            ),
        )

    def test_decode_rejects_trailing_bytes(self):
        self.assert_integrity_error(
            "RECORD_TRAILING_BYTES",
            lambda: decode_authenticated_state_record(
                canonical_state_record_payload(self.state_record) + b"\x00",
                digest=self.state_record.digest,
                signature=self.state_record.signature,
            ),
        )
        self.assert_integrity_error(
            "RECORD_TRAILING_BYTES",
            lambda: decode_monotonic_anchor(canonical_anchor_bytes(self.anchor) + b"\x00"),
        )

    def test_decode_rejects_unknown_state_code(self):
        payload = bytearray(canonical_state_record_payload(self.state_record))
        offset = len(b"JARVIS-GUARDIAN-STATE\x00") + 2 + 8 + 8
        payload[offset] = 99
        self.assert_integrity_error(
            "UNKNOWN_STATE_CODE",
            lambda: decode_authenticated_state_record(
                bytes(payload),
                digest=self.state_record.digest,
                signature=self.state_record.signature,
            ),
        )

    def test_decode_rejects_unknown_event_type(self):
        payload = bytearray(canonical_audit_event_payload(self.events[0]))
        offset = len(b"JARVIS-GUARDIAN-AUDIT\x00") + 2 + 8
        length = int.from_bytes(payload[offset:offset + 2], "big")
        start = offset + 2
        payload[start:start + length] = b"X" * length
        self.assert_integrity_error(
            "AUDIT_EVENT_TYPE_UNKNOWN",
            lambda: decode_authenticated_audit_event(
                bytes(payload),
                digest=self.events[0].digest,
                signature=self.events[0].signature,
            ),
        )

    def test_decode_rejects_invalid_optional_flag(self):
        payload = bytearray(canonical_audit_event_payload(self.events[0]))
        offset = len(b"JARVIS-GUARDIAN-AUDIT\x00") + 2 + 8
        event_type_length = int.from_bytes(payload[offset:offset + 2], "big")
        offset += 2 + event_type_length + 8 + 1
        payload[offset] = 2
        self.assert_integrity_error(
            "RECORD_OPTIONAL_FLAG_INVALID",
            lambda: decode_authenticated_audit_event(
                bytes(payload),
                digest=self.events[0].digest,
                signature=self.events[0].signature,
            ),
        )

    def test_decode_rejects_non_ascii_text(self):
        payload = bytearray(canonical_audit_event_payload(self.events[0]))
        offset = len(b"JARVIS-GUARDIAN-AUDIT\x00") + 2 + 8 + 2
        payload[offset] = 0xFF
        self.assert_integrity_error(
            "RECORD_TEXT_ENCODING_INVALID",
            lambda: decode_authenticated_audit_event(
                bytes(payload),
                digest=self.events[0].digest,
                signature=self.events[0].signature,
            ),
        )

    def test_empty_audit_chain_requires_zero_heads(self):
        empty_state = PersistedGuardianState(
            state=GuardianState.FROZEN,
            epoch=0,
            revision=0,
            runtime_id="first-install",
        )
        record = create_authenticated_state_record(
            empty_state,
            committed_at_unix_ns=1,
            audit_sequence=0,
            previous_audit_digest=ZERO_DIGEST,
            audit_head_digest=ZERO_DIGEST,
            key_id="test-key-new",
            signer=self.signer,
        )
        anchor = create_monotonic_anchor(record)
        verified = verify_guardian_snapshot(record, (), anchor, self.signer)
        self.assertEqual(verified.audit_chain.sequence, 0)
        self.assertEqual(verified.audit_chain.head_digest, ZERO_DIGEST)

    def test_malformed_encoded_audit_collection_fails_closed(self):
        payload = canonical_state_record_payload(self.state_record)
        self.assert_integrity_error(
            "AUDIT_RECORD_ENVELOPE_INVALID",
            lambda: verify_encoded_snapshot(
                payload,
                self.state_record.digest,
                self.state_record.signature,
                ((b"bad", b"bad"),),
                canonical_anchor_bytes(self.anchor),
                self.signer,
            ),
        )


if __name__ == "__main__":
    unittest.main()
