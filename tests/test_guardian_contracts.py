import unittest

from guardian.contracts import (
    ActionRequest,
    AuditEvent,
    AuditEventType,
    PersistedGuardianState,
    GuardianSnapshot,
    ProcessIdentity,
    ShutdownEvidence,
    AuthenticatedExecutorConnection,
)
from guardian.state import GuardianState


class HostileQueueID(str):
    def __eq__(self, other):
        raise AssertionError("overridden queue ID equality executed")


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

    def test_contracts_reject_string_subclasses_at_trust_boundaries(self):
        class HostileString(str):
            def __eq__(self, other):
                raise AssertionError("overridden string equality executed")
        hostile = HostileString("request-1")
        with self.assertRaises(ValueError):
            ActionRequest(hostile, "files.read", "a" * 64)
        with self.assertRaises(ValueError):
            PersistedGuardianState(
                state=GuardianState.FROZEN, epoch=0, revision=0,
                runtime_id=HostileString("runtime-1"),
            )
        with self.assertRaises(ValueError):
            AuthenticatedExecutorConnection(
                principal_id=HostileString("executor-1"),
                connection_id="connection-1",
            )

    def test_guardian_snapshot_validates_all_fields_and_queue(self):
        valid = GuardianSnapshot(
            state=GuardianState.RUNNING, epoch=1, revision=2,
            runtime_id="runtime-1", action_gate_open=True,
            startup_recovery_required=False, interrupted_shutdown=False,
            queued_request_ids=("request-1",),
        )
        self.assertEqual(valid.queued_request_ids, ("request-1",))
        invalid = (
            {"epoch": True},
            {"revision": True},
            {"runtime_id": ""},
            {"action_gate_open": 1},
            {"queued_request_ids": ["request-1"]},
            {"queued_request_ids": ("request-1", "request-1")},
            {"queued_request_ids": (HostileQueueID("request-1"),)},
        )
        for overrides in invalid:
            with self.subTest(overrides=overrides):
                fields = dict(
                    state=GuardianState.RUNNING, epoch=1, revision=2,
                    runtime_id="runtime-1", action_gate_open=True,
                    startup_recovery_required=False, interrupted_shutdown=False,
                    queued_request_ids=(),
                )
                fields.update(overrides)
                with self.assertRaises((TypeError, ValueError)):
                    GuardianSnapshot(**fields)

    def test_shutdown_evidence_requires_exact_immutable_collections(self):
        class HostileProcessIdentity(ProcessIdentity):
            def __eq__(self, other):
                raise AssertionError("overridden process equality executed")
        with self.assertRaises(TypeError):
            ShutdownEvidence(
                captured_epoch=1,
                expected_processes=frozenset({HostileProcessIdentity(1, 1, "a" * 64)}),
                terminated_processes=frozenset(),
                unresolved_processes=frozenset(),
                required_resources=frozenset(),
                released_resources=frozenset(),
                unresolved_launch_ids=frozenset(),
                unresolved_action_ids=frozenset(),
                launch_gate_closed=True,
                accepted_launches_reconciled=True,
                process_creation_coverage_complete=True,
            )

    def test_shutdown_evidence_rejects_two_process_identities_for_one_pid(self):
        first = ProcessIdentity(42, 100, "a" * 64)
        reused = ProcessIdentity(42, 200, "b" * 64)
        with self.assertRaises(ValueError):
            ShutdownEvidence(
                captured_epoch=1,
                expected_processes=frozenset({first, reused}),
                terminated_processes=frozenset({first, reused}),
                unresolved_processes=frozenset(),
                required_resources=frozenset(),
                released_resources=frozenset(),
                unresolved_launch_ids=frozenset(),
                unresolved_action_ids=frozenset(),
                launch_gate_closed=True,
                accepted_launches_reconciled=True,
                process_creation_coverage_complete=True,
            )

    def test_shutdown_evidence_rejects_unsafe_resource_and_action_ids(self):
        for field, value in (
            ("required_resources", frozenset({"resource\\nforged"})),
            ("unresolved_action_ids", frozenset({"bad id"})),
        ):
            with self.subTest(field=field):
                fields = dict(
                    captured_epoch=1,
                    expected_processes=frozenset(),
                    terminated_processes=frozenset(),
                    unresolved_processes=frozenset(),
                    required_resources=frozenset(),
                    released_resources=frozenset(),
                    unresolved_launch_ids=frozenset(),
                    unresolved_action_ids=frozenset(),
                    launch_gate_closed=True,
                    accepted_launches_reconciled=True,
                    process_creation_coverage_complete=True,
                )
                fields[field] = value
                with self.assertRaises(TypeError):
                    ShutdownEvidence(**fields)

    def test_snapshot_and_evidence_integer_and_collection_bounds(self):
        base = dict(
            state=GuardianState.RUNNING, epoch=1, revision=2,
            runtime_id="runtime-1", action_gate_open=True,
            startup_recovery_required=False, interrupted_shutdown=False,
            queued_request_ids=(),
        )
        with self.assertRaises(ValueError):
            GuardianSnapshot(**{**base, "epoch": 0x8000000000000000})
        with self.assertRaises(ValueError):
            PersistedGuardianState(
                state=GuardianState.RUNNING,
                epoch=0x8000000000000000,
                revision=1,
                runtime_id="runtime-1",
            )
        with self.assertRaises(ValueError):
            ProcessIdentity(0x1_0000_0000, 1, "a" * 64)
        with self.assertRaises(ValueError):
            ShutdownEvidence(
                captured_epoch=1,
                expected_processes=frozenset(),
                terminated_processes=frozenset(),
                unresolved_processes=frozenset(),
                required_resources=frozenset(f"resource-{i}" for i in range(4097)),
                released_resources=frozenset(),
                unresolved_launch_ids=frozenset(),
                unresolved_action_ids=frozenset(),
                launch_gate_closed=True,
                accepted_launches_reconciled=True,
                process_creation_coverage_complete=True,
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


class AuditActionIdentityContractTests(unittest.TestCase):
    def event(self, **overrides):
        values = dict(
            event_type=AuditEventType.ACTION_START_REQUESTED,
            epoch=1,
            state=GuardianState.RUNNING,
            request_id="request-1",
            operation_id="files.read",
            action_epoch=1,
            runtime_id="runtime-1",
            canonical_action_digest="a" * 64,
        )
        values.update(overrides)
        return AuditEvent(**values)

    def test_accepts_complete_identity_on_action_start(self):
        self.assertEqual(self.event().runtime_id, "runtime-1")

    def test_accepts_complete_identity_on_terminal_action_event(self):
        event = self.event(event_type=AuditEventType.ACTION_COMPLETED)
        self.assertEqual(event.canonical_action_digest, "a" * 64)

    def test_rejects_partial_malformed_or_misplaced_identity(self):
        for overrides in (
            {"runtime_id": None},
            {"canonical_action_digest": None},
            {"runtime_id": "has space"},
            {"canonical_action_digest": "A" * 64},
            {"canonical_action_digest": "a" * 63},
            {"request_id": None},
            {"operation_id": None},
            {"action_epoch": None},
            {"event_type": AuditEventType.FREEZE_ACTIVATED},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(ValueError):
                    self.event(**overrides)


if __name__ == "__main__":
    unittest.main()
