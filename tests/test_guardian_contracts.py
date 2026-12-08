import unittest

from guardian.contracts import (
    ActionRequest,
    AuditEvent,
    AuditEventType,
    PersistedGuardianState,
)
from guardian.state import GuardianState


class GuardianContractValidationTests(unittest.TestCase):
    def test_valid_action_request_identifiers_are_accepted(self):
        request = ActionRequest(
            request_id="request-01:v2",
            operation_id="files.read",
            canonical_action_digest="a" * 64,
        )
        self.assertEqual(request.operation_id, "files.read")

    def test_action_request_rejects_log_injection_and_ambiguous_identifiers(self):
        for request_id in ("", "contains spaces", "line\nbreak", "x" * 129):
            with self.subTest(request_id=request_id):
                with self.assertRaises(ValueError):
                    ActionRequest(request_id, "files.read", "a" * 64)

        for operation_id in ("Files.Read", "files read", "files.read\nADMIN", "x" * 65):
            with self.subTest(operation_id=operation_id):
                with self.assertRaises(ValueError):
                    ActionRequest("request-1", operation_id, "a" * 64)

    def test_action_request_rejects_noncanonical_digest(self):
        for digest in ("A" * 64, "a" * 63, "g" * 64, "a" * 64 + "0"):
            with self.subTest(digest=digest):
                with self.assertRaises(ValueError):
                    ActionRequest("request-1", "files.read", digest)

    def test_audit_event_rejects_control_characters_in_identifiers(self):
        invalid_values = ("has space", "second\nline", "tab\tvalue")
        for value in invalid_values:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    AuditEvent(
                        event_type=AuditEventType.ACTION_QUEUED,
                        epoch=1,
                        state=GuardianState.RUNNING,
                        request_id=value,
                    )
                with self.assertRaises(ValueError):
                    AuditEvent(
                        event_type=AuditEventType.ACTION_QUEUED,
                        epoch=1,
                        state=GuardianState.RUNNING,
                        operation_id=value,
                    )

    def test_audit_event_reason_code_is_a_safe_uppercase_code(self):
        AuditEvent(
            event_type=AuditEventType.FREEZE_ACTIVATED,
            epoch=2,
            state=GuardianState.FROZEN,
            reason_code="EMERGENCY_BRAKE_V2",
        )
        for reason_code in ("lowercase", "two words", "BAD\nENTRY", "x" * 129):
            with self.subTest(reason_code=reason_code):
                with self.assertRaises(ValueError):
                    AuditEvent(
                        event_type=AuditEventType.FREEZE_ACTIVATED,
                        epoch=2,
                        state=GuardianState.FROZEN,
                        reason_code=reason_code,
                    )

    def test_runtime_id_is_validated_as_a_safe_identifier(self):
        PersistedGuardianState(
            state=GuardianState.FROZEN,
            epoch=0,
            revision=0,
            runtime_id="runtime:local-01",
        )
        for runtime_id in ("", "two words", "runtime\nsecond", "x" * 129):
            with self.subTest(runtime_id=runtime_id):
                with self.assertRaises(ValueError):
                    PersistedGuardianState(
                        state=GuardianState.FROZEN,
                        epoch=0,
                        revision=0,
                        runtime_id=runtime_id,
                    )


if __name__ == "__main__":
    unittest.main()
