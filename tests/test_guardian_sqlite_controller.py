import tempfile
import unittest
from pathlib import Path

from guardian.contracts import (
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
from guardian.sqlite_repository import SQLiteGuardianRepository
from guardian.state import GuardianState


class ApprovedAuthorization:
    def verify_resume(self, snapshot, *, recovery_required):
        return AuthorizationDecision.APPROVED

    def confirm_disengage(self, snapshot, *, request_id):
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
        self.controller = GuardianController(
            repository=self.repository,
            authorization=ApprovedAuthorization(),
            action_registry=EmptyActionRegistry(),
            shutdown_evidence=CompleteEmptyShutdownEvidence(),
            shutdown_coordinator=self.coordinator,
            freeze_coordinator=self.freeze_coordinator,
            resume_coordinator=self.resume_coordinator,
            max_queued_actions=4,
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


if __name__ == "__main__":
    unittest.main()
