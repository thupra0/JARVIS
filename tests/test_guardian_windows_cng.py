from __future__ import annotations

import hashlib
import os
import re
import unittest
import uuid

from guardian.authenticated_records import (
    ZERO_DIGEST,
    create_authenticated_audit_event,
    create_authenticated_state_record,
    create_monotonic_anchor,
    verify_guardian_snapshot,
)
from guardian.contracts import AuditEvent, AuditEventType, PersistedGuardianState
from guardian.state import GuardianState
from guardian.windows_cng import (
    CngEcdsaP256KeyRing,
    CngEcdsaP256Signer,
    CngKeyPolicyError,
)
from tools.windows_identity_harness.cng_test_key import (
    create_software_ksp_test_key,
    delete_software_ksp_test_key,
)


@unittest.skipUnless(os.name == "nt", "Windows CNG is Windows-only")
class GuardianWindowsCngTests(unittest.TestCase):
    PROVIDER = "Microsoft Software Key Storage Provider"

    def setUp(self):
        self.key_names = []

    def tearDown(self):
        for key_name in self.key_names:
            try:
                delete_software_ksp_test_key(key_name)
            except Exception:
                pass

    def create_key(self):
        key_name = "JARVIS-CI-" + uuid.uuid4().hex
        create_software_ksp_test_key(key_name)
        self.key_names.append(key_name)
        return key_name

    def test_nonexportable_software_ksp_key_signs_and_verifies(self):
        key_name = self.create_key()
        with CngEcdsaP256Signer(
            self.PROVIDER, key_name, require_hardware=False
        ) as signer:
            self.assertRegex(signer.key_id, r"^p256-[0-9a-f]{32}$")
            self.assertEqual(signer.info.algorithm, "ECDSA_P256")
            self.assertEqual(signer.info.key_length_bits, 256)
            self.assertEqual(signer.info.export_policy, 0)
            self.assertEqual(signer.info.key_usage, 0x2)
            self.assertTrue(signer.info.implementation_type & 0x2)

            digest = hashlib.sha256(b"JARVIS CNG disposable test record").digest()
            signature = signer.sign(signer.key_id, digest)
            self.assertEqual(len(signature), 64)
            self.assertTrue(signer.verify(signer.key_id, digest, signature))
            self.assertFalse(
                signer.verify(
                    signer.key_id,
                    hashlib.sha256(b"different record").digest(),
                    signature,
                )
            )
            self.assertFalse(
                signer.verify(signer.key_id, digest, b"\x00" * 64)
            )
            self.assertFalse(signer.verify("p256-unknown", digest, signature))
            with self.assertRaises(KeyError):
                signer.sign("p256-unknown", digest)

    def test_hardware_requirement_rejects_software_ksp(self):
        key_name = self.create_key()
        with self.assertRaises(CngKeyPolicyError) as caught:
            CngEcdsaP256Signer(
                self.PROVIDER,
                key_name,
                require_hardware=True,
                guardian_service_sid="S-1-5-80-1-2-3-4-5",
                maintenance_sid="S-1-5-21-10-20-30-1001",
            )
        self.assertEqual(caught.exception.code, "CNG_PROVIDER_NOT_HARDWARE_BACKED")

    def test_hardware_mode_requires_guardian_service_sid(self):
        with self.assertRaises(CngKeyPolicyError) as caught:
            CngEcdsaP256Signer(
                self.PROVIDER, "JARVIS-MISSING-SERVICE-SID"
            )
        self.assertEqual(
            caught.exception.code, "CNG_GUARDIAN_SERVICE_SID_REQUIRED"
        )

    def test_hardware_mode_requires_explicit_maintenance_sid(self):
        with self.assertRaises(CngKeyPolicyError) as caught:
            CngEcdsaP256Signer(
                self.PROVIDER,
                "JARVIS-MISSING-MAINTENANCE-SID",
                guardian_service_sid="S-1-5-80-1-2-3-4-5",
            )
        self.assertEqual(
            caught.exception.code, "CNG_MAINTENANCE_SID_REQUIRED"
        )

    def test_hardware_mode_cannot_disable_key_acl_verification(self):
        with self.assertRaises(CngKeyPolicyError) as caught:
            CngEcdsaP256Signer(
                self.PROVIDER,
                "JARVIS-ACL-BYPASS",
                guardian_service_sid="S-1-5-80-1-2-3-4-5",
                require_acl=False,
            )
        self.assertEqual(
            caught.exception.code, "CNG_KEY_ACL_REQUIRED_FOR_HARDWARE_MODE"
        )

    def test_closed_signer_fails_closed(self):
        key_name = self.create_key()
        signer = CngEcdsaP256Signer(
            self.PROVIDER, key_name, require_hardware=False
        )
        key_id = signer.key_id
        signer.close()
        signer.close()
        with self.assertRaises(RuntimeError):
            signer.sign(key_id, hashlib.sha256(b"closed").digest())

    def test_cng_signatures_verify_authenticated_guardian_snapshot(self):
        key_name = self.create_key()
        with CngEcdsaP256Signer(
            self.PROVIDER, key_name, require_hardware=False
        ) as signer:
            event = AuditEvent(
                AuditEventType.STARTUP_FAIL_CLOSED,
                epoch=0,
                state=GuardianState.FROZEN,
                reason_code="CNG_CI_TEST",
            )
            audit = create_authenticated_audit_event(
                event,
                sequence=1,
                committed_at_unix_ns=1_700_000_000_000_000_000,
                previous_digest=ZERO_DIGEST,
                key_id=signer.key_id,
                signer=signer,
            )
            persisted = PersistedGuardianState(
                state=GuardianState.FROZEN,
                epoch=0,
                revision=1,
                runtime_id="cng-ci-runtime",
            )
            state_record = create_authenticated_state_record(
                persisted,
                committed_at_unix_ns=1_700_000_000_000_000_100,
                audit_sequence=1,
                previous_audit_digest=ZERO_DIGEST,
                audit_head_digest=audit.digest,
                key_id=signer.key_id,
                signer=signer,
            )
            anchor = create_monotonic_anchor(state_record)
            verified = verify_guardian_snapshot(
                state_record, (audit,), anchor, signer
            )
            self.assertEqual(verified.state_digest, state_record.digest)

    def test_cng_key_ring_verifies_old_and_current_keys_but_signs_only_current(self):
        old_name = self.create_key()
        new_name = self.create_key()
        old_signer = CngEcdsaP256Signer(
            self.PROVIDER, old_name, require_hardware=False
        )
        new_signer = CngEcdsaP256Signer(
            self.PROVIDER, new_name, require_hardware=False
        )
        ring = CngEcdsaP256KeyRing(
            {
                old_signer.key_id: old_signer,
                new_signer.key_id: new_signer,
            },
            current_key_id=new_signer.key_id,
        )
        try:
            old_event = create_authenticated_audit_event(
                AuditEvent(
                    AuditEventType.STARTUP_FAIL_CLOSED,
                    epoch=0,
                    state=GuardianState.FROZEN,
                    reason_code="OLD_KEY",
                ),
                sequence=1,
                committed_at_unix_ns=1,
                previous_digest=ZERO_DIGEST,
                key_id=old_signer.key_id,
                signer=old_signer,
            )
            new_event = create_authenticated_audit_event(
                AuditEvent(
                    AuditEventType.FREEZE_ACTIVATED,
                    epoch=1,
                    state=GuardianState.FROZEN,
                    reason_code="NEW_KEY",
                ),
                sequence=2,
                committed_at_unix_ns=2,
                previous_digest=old_event.digest,
                key_id=new_signer.key_id,
                signer=ring,
            )
            persisted = PersistedGuardianState(
                state=GuardianState.FROZEN,
                epoch=1,
                revision=2,
                runtime_id="cng-rotation-runtime",
            )
            state_record = create_authenticated_state_record(
                persisted,
                committed_at_unix_ns=3,
                audit_sequence=2,
                previous_audit_digest=old_event.digest,
                audit_head_digest=new_event.digest,
                key_id=new_signer.key_id,
                signer=ring,
            )
            anchor = create_monotonic_anchor(state_record)
            verified = verify_guardian_snapshot(
                state_record, (old_event, new_event), anchor, ring
            )
            self.assertEqual(
                verified.audit_chain.key_ids,
                tuple(sorted((old_signer.key_id, new_signer.key_id))),
            )
            with self.assertRaises(KeyError):
                ring.sign(old_signer.key_id, hashlib.sha256(b"new").digest())
        finally:
            ring.close()


if __name__ == "__main__":
    unittest.main()
