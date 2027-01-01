import tempfile
import unittest
from pathlib import Path

from guardian.action_canonical import GuardianActionDescription, guardian_action_digest
from guardian.contracts import (
    ActionRequest,
    AuditEvent,
    PersistedGuardianState,
    AuthenticatedExecutorConnection,
    CapabilityConsumeDecision,
    CapabilityIssueDecision,
    AuditEventType,
    AuthorizationDecision,
    ProcessIdentity,
    ShutdownDecision,
    ShutdownEvidence,
    ShutdownStartDecision,
    FreezeNotificationDecision,
    ResumeNotificationDecision,
)
from guardian.controller import GuardianController
from guardian.runtime import InMemoryActionRuntimeRegistry
from guardian.sqlite_repository import SQLiteGuardianRepository
from guardian.state import GuardianState


class ApprovedAuthorization:
    def verify_resume(self, snapshot, *, recovery_required):
        return AuthorizationDecision.APPROVED

    def confirm_disengage(self, snapshot, *, request_id):
        return AuthorizationDecision.APPROVED



class ApprovedActionPolicy:
    def authorize_action(self, snapshot, executor, request):
        return AuthorizationDecision.APPROVED
class EmptyActionRegistry:
    def in_flight_action_ids(self):
        return frozenset()


class AcceptingFreezeCoordinator:
    def __init__(self):
        self.calls = []

    def notify_frozen(self, snapshot):
        self.calls.append(snapshot)
        return FreezeNotificationDecision.DELIVERED

class AcceptingResumeCoordinator:
    def __init__(self):
        self.calls = []

    def notify_resumed(self, snapshot):
        self.calls.append(snapshot)
        return ResumeNotificationDecision.DELIVERED


class AcceptingShutdownCoordinator:
    def __init__(self):
        self.calls = []

    def begin_graceful_shutdown(self, snapshot, *, request_id):
        self.calls.append((snapshot, request_id))
        return ShutdownStartDecision.REQUESTED


class CompleteEmptyShutdownEvidence:
    def collect_evidence(self, snapshot, *, in_flight_action_ids):
        return ShutdownEvidence(
            captured_epoch=snapshot.epoch,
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


class SQLiteGuardianControllerIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        path = Path(self.temp_dir.name) / "guardian.sqlite3"
        self.repository = SQLiteGuardianRepository(path)
        self.repository.initialize_frozen(runtime_id="runtime-integration-1")
        self.coordinator = AcceptingShutdownCoordinator()
        self.freeze_coordinator = AcceptingFreezeCoordinator()
        self.resume_coordinator = AcceptingResumeCoordinator()
        self.action_registry = InMemoryActionRuntimeRegistry()
        self.executor = AuthenticatedExecutorConnection(
            principal_id="executor-sqlite-role",
            connection_id="executor-sqlite-connection",
        )
        self.action_policy = ApprovedActionPolicy()
        self.controller = GuardianController(
            repository=self.repository,
            authorization=ApprovedAuthorization(),
            action_registry=self.action_registry,
            shutdown_evidence=CompleteEmptyShutdownEvidence(),
            shutdown_coordinator=self.coordinator,
            freeze_coordinator=self.freeze_coordinator,
            resume_coordinator=self.resume_coordinator,
            max_queued_actions=4,
            action_authorization_policy=self.action_policy,
        )

    def test_real_sqlite_repository_fails_closed_then_resumes_after_verifier(self):
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertFalse(self.controller.action_gate_open)
        self.assertTrue(self.controller.snapshot().startup_recovery_required)

        resumed = self.controller.resume()
        self.assertTrue(resumed.applied)
        self.assertEqual(self.controller.state, GuardianState.RUNNING)
        self.assertTrue(self.controller.action_gate_open)

        loaded = self.repository.load_state()
        self.assertEqual(loaded.state, GuardianState.RUNNING)
        self.assertEqual(loaded.epoch, self.controller.snapshot().epoch)

    def test_freeze_and_disengage_are_atomically_persisted_with_audit(self):
        self.assertTrue(self.controller.resume().applied)
        frozen = self.controller.freeze()
        self.assertTrue(frozen.applied)
        self.assertEqual(self.repository.load_state().state, GuardianState.FROZEN)

        disengaging = self.controller.request_disengage(
            request_id="sqlite-shutdown-1"
        )
        self.assertTrue(disengaging.applied)
        self.assertEqual(self.controller.state, GuardianState.DISENGAGING)
        self.assertEqual(self.coordinator.calls[0][1], "sqlite-shutdown-1")

        final = self.controller.verify_shutdown()
        self.assertEqual(final.decision, ShutdownDecision.DISENGAGED)
        self.assertEqual(self.repository.load_state().state, GuardianState.DISENGAGED)

        event_types = [event.event_type for event in self.repository.read_audit_events()]
        self.assertIn(AuditEventType.RESUME_AUTHORIZED, event_types)
        self.assertIn(AuditEventType.FREEZE_ACTIVATED, event_types)
        self.assertIn(AuditEventType.DISENGAGE_STARTED, event_types)
        self.assertIn(AuditEventType.SHUTDOWN_COORDINATOR_ACCEPTED, event_types)
        self.assertIn(AuditEventType.DISENGAGED_VERIFIED, event_types)

    def test_fresh_database_without_explicit_initialization_stays_unavailable(self):
        path = Path(self.temp_dir.name) / "fresh.sqlite3"
        repository = SQLiteGuardianRepository(path)
        self.assertIsNone(repository.load_state())

        controller = GuardianController(
            repository=repository,
            authorization=ApprovedAuthorization(),
            action_registry=EmptyActionRegistry(),
            shutdown_evidence=CompleteEmptyShutdownEvidence(),
            shutdown_coordinator=AcceptingShutdownCoordinator(),
            freeze_coordinator=AcceptingFreezeCoordinator(),
            resume_coordinator=AcceptingResumeCoordinator(),
            max_queued_actions=0,
        )
        self.assertEqual(controller.state, GuardianState.FROZEN)
        self.assertFalse(controller.storage_healthy)
        self.assertFalse(controller.action_gate_open)
        self.assertFalse(controller.resume().applied)


    def test_restart_with_unresolved_persisted_action_blocks_resume_and_shutdown(self):
        path = Path(self.temp_dir.name) / "recovery-unresolved.sqlite3"
        repository = SQLiteGuardianRepository(path)
        initial = repository.initialize_frozen(runtime_id="runtime-recovery-unresolved")
        unresolved = PersistedGuardianState(
            state=GuardianState.FROZEN, epoch=0, revision=1,
            runtime_id=initial.runtime_id,
        )
        repository.commit(
            expected_revision=0,
            new_state=unresolved,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                epoch=0,
                state=GuardianState.FROZEN,
                request_id="crashed-action-001",
                operation_id="files.read",
            ),
        )

        controller = GuardianController(
            repository=repository,
            authorization=ApprovedAuthorization(),
            action_registry=InMemoryActionRuntimeRegistry(),
            shutdown_evidence=CompleteEmptyShutdownEvidence(),
            shutdown_coordinator=AcceptingShutdownCoordinator(),
            freeze_coordinator=AcceptingFreezeCoordinator(),
            resume_coordinator=AcceptingResumeCoordinator(),
            max_queued_actions=4,
        )
        self.assertEqual(
            controller.recovery_pending_action_ids,
            frozenset({"0:crashed-action-001"}),
        )
        resume = controller.resume()
        self.assertFalse(resume.applied)
        self.assertEqual(
            resume.reason_code,
            "UNRESOLVED_ACTIONS_REQUIRE_EXTERNAL_RECONCILIATION",
        )

        disengage = controller.request_disengage(
            request_id="shutdown-after-crash-recovery"
        )
        self.assertTrue(disengage.applied)
        shutdown = controller.verify_shutdown()
        self.assertEqual(shutdown.decision, ShutdownDecision.INCOMPLETE)
        self.assertEqual(shutdown.reason_code, "PERSISTED_ACTIONS_UNRESOLVED")

    def test_missing_action_reservation_is_durably_closed_as_not_started(self):
        self.assertTrue(self.controller.resume().applied)
        snapshot = self.controller.snapshot()
        action = GuardianActionDescription(
            request_id="missing-reservation-1",
            runtime_id=snapshot.runtime_id,
            state_epoch=snapshot.epoch,
            operation_id="files.read",
            schema_version=1,
            timeout_ms=1000,
            max_output_bytes=512,
            risk="READ_ONLY",
            retry_policy="IDEMPOTENT",
            requires_human_approval=False,
            parameters=(),
        )
        request = ActionRequest(
            request_id=action.request_id,
            operation_id=action.operation_id,
            canonical_action_digest=guardian_action_digest(action),
            canonical_action=action,
        )
        result = self.controller.start_authorized_action(
            executor=self.executor, request=request, state_epoch=snapshot.epoch
        )
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "ACTION_RESERVATION_NOT_FOUND")
        self.assertEqual(self.repository.unresolved_action_ids(), frozenset())

    def test_sqlite_shutdown_waits_for_capability_reserved_action_completion(self):
        self.assertTrue(self.controller.resume().applied)
        snapshot = self.controller.snapshot()
        action = GuardianActionDescription(
            request_id="sqlite-inflight-1",
            runtime_id=snapshot.runtime_id,
            state_epoch=snapshot.epoch,
            operation_id="files.read",
            schema_version=1,
            timeout_ms=1000,
            max_output_bytes=512,
            risk="READ_ONLY",
            retry_policy="IDEMPOTENT",
            requires_human_approval=False,
            parameters=(),
        )
        request = ActionRequest(
            request_id="sqlite-inflight-1",
            operation_id="files.read",
            canonical_action_digest=guardian_action_digest(action),
            canonical_action=action,
        )
        issued = self.controller.issue_action_capability(
            executor=self.executor, request=request
        )
        self.assertEqual(issued.decision, CapabilityIssueDecision.ISSUED)
        consumed = self.controller.consume_action_capability(
            executor=self.executor,
            opaque_token=issued.opaque_token,
            request=request,
        )
        self.assertEqual(consumed.decision, CapabilityConsumeDecision.CONSUMED)
        self.assertEqual(
            self.action_registry.in_flight_action_ids(),
            frozenset({request.request_id}),
        )
        action_started = self.controller.start_authorized_action(
            executor=self.executor,
            request=request,
            state_epoch=consumed.state_epoch,
        )
        self.assertTrue(action_started.applied)

        started = self.controller.request_disengage(
            request_id="sqlite-inflight-disengage"
        )
        self.assertTrue(started.applied)
        blocked = self.controller.verify_shutdown()
        self.assertEqual(blocked.decision, ShutdownDecision.INCOMPLETE)
        self.assertEqual(blocked.reason_code, "IN_FLIGHT_ACTIONS_REMAIN")
        self.assertEqual(self.controller.state, GuardianState.DISENGAGING)

        # Completion is accepted only from the trusted adapter, and is still
        # allowed after DISENGAGING because it closes an existing reservation.
        completed = self.controller.complete_authorized_action(
            executor=self.executor,
            request=request,
            state_epoch=consumed.state_epoch,
            runtime_id=consumed.runtime_id,
        )
        self.assertTrue(completed.applied)
        self.assertEqual(completed.reason_code, "ACTION_COMPLETED")
        self.assertEqual(self.action_registry.in_flight_action_ids(), frozenset())
        # The completion is committed in the DISENGAGING state epoch, but
        # must close the durable start recorded in the original RUNNING epoch.
        self.assertEqual(self.repository.unresolved_action_ids(), frozenset())
        audit = self.repository.read_audit_events()
        started_event = next(
            event for event in audit
            if event.event_type is AuditEventType.ACTION_START_REQUESTED
        )
        completed_event = next(
            event for event in audit
            if event.event_type is AuditEventType.ACTION_COMPLETED
        )
        self.assertEqual(completed_event.runtime_id, started_event.runtime_id)
        self.assertEqual(
            completed_event.canonical_action_digest,
            started_event.canonical_action_digest,
        )
        self.assertEqual(completed_event.operation_id, started_event.operation_id)
        self.assertEqual(completed_event.action_epoch, started_event.action_epoch)

        final = self.controller.verify_shutdown()
        self.assertEqual(final.decision, ShutdownDecision.DISENGAGED)
        self.assertEqual(self.repository.load_state().state, GuardianState.DISENGAGED)
        audit = self.repository.read_audit_events()
        self.assertIn(AuditEventType.ACTION_COMPLETED, [event.event_type for event in audit])

if __name__ == "__main__":
    unittest.main()
