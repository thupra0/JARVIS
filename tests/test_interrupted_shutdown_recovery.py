import tempfile
import threading
import unittest
from pathlib import Path

from guardian.contracts import (
    AuthorizationDecision,
    AuditEvent,
    AuditEventType,
    InterruptedShutdownRecoveryEvidence,
    AuditEvent,
    AuditEventType,
    PersistedGuardianState,
)
from guardian.controller import GuardianController
from guardian.sqlite_repository import SQLiteGuardianRepository
from guardian.state import GuardianState
from tests.test_guardian_controller import (
    FakeActionRegistry,
    FakeFreezeCoordinator,
    FakeResumeCoordinator,
    FakeShutdownCoordinator,
    FakeShutdownEvidenceProvider,
    MemoryRepository,
    make_record,
)


def complete_evidence(snapshot, next_runtime_id, **overrides):
    values = {
        "captured_runtime_id": snapshot.runtime_id,
        "captured_epoch": snapshot.epoch,
        "captured_revision": snapshot.revision,
        "recovered_runtime_id": next_runtime_id,
        "recovery_only_mode_verified": True,
        "all_workers_stopped": True,
        "all_descendants_accounted": True,
        "all_process_handles_released": True,
        "launch_gate_closed": True,
        "actions_reconciled": True,
        "no_unresolved_actions": True,
        "storage_integrity_verified": True,
        "anti_rollback_verified": True,
        "old_capabilities_invalidated": True,
        "old_sessions_invalidated": True,
        "core_identity_reestablished": True,
        "executor_identity_reestablished": True,
        "peers_reauthenticated": True,
    }
    values.update(overrides)
    return InterruptedShutdownRecoveryEvidence(**values)


class RecoveryAuthorizer:
    def __init__(self, decision=AuthorizationDecision.APPROVED, started=None, release=None):
        self.decision = decision
        self.started = started
        self.release = release
        self.calls = 0

    def verify_interrupted_shutdown_recovery(self, snapshot):
        self.calls += 1
        if self.started is not None:
            self.started.set()
        if self.release is not None:
            self.release.wait(timeout=5)
        return self.decision


class RecoveryCoordinator:
    def __init__(self, evidence_factory=complete_evidence, fail=False):
        self.evidence_factory = evidence_factory
        self.fail = fail
        self.calls = 0
        self.last_next_runtime_id = None
        self.last_unresolved = None

    def collect_evidence(self, snapshot, *, next_runtime_id, unresolved_action_ids):
        self.calls += 1
        self.last_next_runtime_id = next_runtime_id
        self.last_unresolved = unresolved_action_ids
        if self.fail:
            raise OSError("simulated interrupted recovery evidence failure")
        return self.evidence_factory(snapshot, next_runtime_id)


class InterruptedShutdownRecoveryTests(unittest.TestCase):
    def make_controller(
        self,
        *,
        authorizer=None,
        coordinator=None,
        repository=None,
        action_registry=None,
    ):
        self.repository = repository or MemoryRepository(
            make_record(GuardianState.DISENGAGING, epoch=30)
        )
        self.authorizer = authorizer or RecoveryAuthorizer()
        self.coordinator = coordinator or RecoveryCoordinator()
        return GuardianController(
            repository=self.repository,
            authorization=object(),
            action_registry=action_registry or FakeActionRegistry(),
            shutdown_evidence=FakeShutdownEvidenceProvider(),
            shutdown_coordinator=FakeShutdownCoordinator(),
            freeze_coordinator=FakeFreezeCoordinator(),
            resume_coordinator=FakeResumeCoordinator(),
            max_queued_actions=4,
            interrupted_shutdown_recovery=self.coordinator,
            interrupted_shutdown_authorizer=self.authorizer,
        )

    def test_complete_evidence_recovers_to_new_frozen_runtime_only(self):
        controller = self.make_controller()
        before = controller.snapshot()

        result = controller.recover_interrupted_shutdown()

        self.assertTrue(result.applied, result.reason_code)
        self.assertEqual(result.reason_code, "RECOVERED_TO_NEW_FROZEN_RUNTIME_REAUTH_REQUIRED")
        self.assertEqual(result.snapshot.state, GuardianState.FROZEN)
        self.assertEqual(result.snapshot.epoch, before.epoch + 1)
        self.assertNotEqual(result.snapshot.runtime_id, before.runtime_id)
        self.assertTrue(result.snapshot.startup_recovery_required)
        self.assertFalse(controller.action_gate_open)
        self.assertFalse(controller.resume_notification_ready)
        self.assertEqual(self.repository.record.runtime_id, result.snapshot.runtime_id)
        self.assertEqual(
            self.repository.events[-2].event_type,
            AuditEventType.INTERRUPTED_SHUTDOWN_RECOVERY_AUTHORIZED,
        )
        self.assertEqual(
            self.repository.events[-1].event_type,
            AuditEventType.INTERRUPTED_SHUTDOWN_RECOVERY_COMPLETED,
        )
        self.assertEqual(self.coordinator.last_next_runtime_id, result.snapshot.runtime_id)
        self.assertEqual(self.coordinator.last_unresolved, frozenset())

    def test_freeze_while_disengaging_does_not_poison_interrupted_recovery(self):
        controller = self.make_controller()

        freeze_result = controller.freeze()
        self.assertFalse(freeze_result.applied)
        self.assertEqual(freeze_result.reason_code, "SHUTDOWN_ALREADY_IN_PROGRESS")
        self.assertFalse(controller._emergency_freeze_latch.is_set())

        recovered = controller.recover_interrupted_shutdown()
        self.assertTrue(recovered.applied, recovered.reason_code)
        self.assertEqual(controller.state, GuardianState.FROZEN)
        self.assertFalse(controller._emergency_freeze_latch.is_set())

    def test_sqlite_repository_commits_new_runtime_only_after_recovery_evidence(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        repository = SQLiteGuardianRepository(Path(temp.name) / "guardian.sqlite")
        initial = repository.initialize_frozen(runtime_id="interrupted-runtime")
        disengaging = PersistedGuardianState(
            state=GuardianState.DISENGAGING,
            epoch=1,
            revision=1,
            runtime_id=initial.runtime_id,
        )
        repository.commit(
            expected_revision=0,
            new_state=disengaging,
            event=AuditEvent(
                event_type=AuditEventType.DISENGAGE_STARTED,
                epoch=1,
                state=GuardianState.DISENGAGING,
                reason_code="OWNER_CONFIRMED_DISENGAGE",
            ),
        )
        controller = self.make_controller(repository=repository)

        result = controller.recover_interrupted_shutdown()

        self.assertTrue(result.applied, result.reason_code)
        self.assertEqual(result.snapshot.state, GuardianState.FROZEN)
        self.assertNotEqual(result.snapshot.runtime_id, initial.runtime_id)
        self.assertEqual(repository.load_state().runtime_id, result.snapshot.runtime_id)
        self.assertEqual(
            repository.read_audit_events(limit=4)[-1].event_type,
            AuditEventType.INTERRUPTED_SHUTDOWN_RECOVERY_COMPLETED,
        )

    def test_recovery_does_not_run_without_authorizer_or_coordinator(self):
        controller = self.make_controller(coordinator=None)
        controller._interrupted_shutdown_recovery = None
        result = controller.recover_interrupted_shutdown()
        self.assertFalse(result.applied)
        self.assertEqual(
            result.reason_code, "INTERRUPTED_SHUTDOWN_RECOVERY_COORDINATOR_UNAVAILABLE"
        )
        self.assertEqual(controller.state, GuardianState.DISENGAGING)

        controller = self.make_controller()
        controller._interrupted_shutdown_authorizer = None
        result = controller.recover_interrupted_shutdown()
        self.assertFalse(result.applied)
        self.assertEqual(
            result.reason_code, "INTERRUPTED_SHUTDOWN_RECOVERY_AUTHENTICATOR_UNAVAILABLE"
        )
        self.assertEqual(controller.state, GuardianState.DISENGAGING)

    def test_denied_human_authorization_never_collects_recovery_evidence(self):
        authorizer = RecoveryAuthorizer(AuthorizationDecision.DENIED)
        controller = self.make_controller(authorizer=authorizer)
        result = controller.recover_interrupted_shutdown()
        self.assertFalse(result.applied)
        self.assertEqual(
            result.reason_code, "INTERRUPTED_SHUTDOWN_RECOVERY_AUTHENTICATION_DENIED"
        )
        self.assertEqual(self.coordinator.calls, 0)
        self.assertEqual(controller.state, GuardianState.DISENGAGING)
        self.assertEqual(
            self.repository.events[-1].event_type,
            AuditEventType.INTERRUPTED_SHUTDOWN_RECOVERY_DENIED,
        )

    def test_incomplete_descendant_or_storage_evidence_keeps_disengaging(self):
        for field, value in (
            ("all_descendants_accounted", False),
            ("all_process_handles_released", False),
            ("storage_integrity_verified", False),
            ("anti_rollback_verified", False),
            ("old_sessions_invalidated", False),
            ("recovery_only_mode_verified", False),
        ):
            with self.subTest(field=field):
                controller = self.make_controller(
                    coordinator=RecoveryCoordinator(
                        lambda snapshot, runtime_id, field=field, value=value:
                            complete_evidence(snapshot, runtime_id, **{field: value})
                    )
                )
                result = controller.recover_interrupted_shutdown()
                self.assertFalse(result.applied)
                self.assertEqual(
                    result.reason_code,
                    "INTERRUPTED_SHUTDOWN_RECOVERY_EVIDENCE_INCOMPLETE",
                )
                self.assertEqual(controller.state, GuardianState.DISENGAGING)
                self.assertFalse(controller.action_gate_open)

    def test_stale_revision_or_wrong_new_runtime_binding_rejects_evidence(self):
        for field, value_factory in (
            ("captured_revision", lambda snapshot, runtime_id: snapshot.revision + 1),
            ("recovered_runtime_id", lambda snapshot, runtime_id: "wrong-runtime"),
        ):
            with self.subTest(field=field):
                controller = self.make_controller(
                    coordinator=RecoveryCoordinator(
                        lambda snapshot, runtime_id, field=field, value_factory=value_factory:
                            complete_evidence(
                                snapshot, runtime_id,
                                **{field: value_factory(snapshot, runtime_id)},
                            )
                    )
                )
                result = controller.recover_interrupted_shutdown()
                self.assertFalse(result.applied)
                self.assertEqual(
                    result.reason_code,
                    "INTERRUPTED_SHUTDOWN_RECOVERY_EVIDENCE_INCOMPLETE",
                )
                self.assertEqual(controller.state, GuardianState.DISENGAGING)

    def test_unresolved_actions_block_recovery_before_authentication(self):
        repository = MemoryRepository(make_record(GuardianState.DISENGAGING, epoch=30))
        repository.events.append(
            AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                epoch=29,
                state=GuardianState.DISENGAGING,
                request_id="uncertain-action",
                operation_id="files.write",
                action_epoch=29,
            )
        )
        authorizer = RecoveryAuthorizer()
        coordinator = RecoveryCoordinator()
        controller = self.make_controller(
            repository=repository, authorizer=authorizer, coordinator=coordinator
        )

        result = controller.recover_interrupted_shutdown()

        self.assertFalse(result.applied)
        self.assertEqual(
            result.reason_code, "UNRESOLVED_ACTIONS_REQUIRE_EXTERNAL_RECONCILIATION"
        )
        self.assertEqual(authorizer.calls, 0)
        self.assertEqual(coordinator.calls, 0)
        self.assertEqual(controller.state, GuardianState.DISENGAGING)

    def test_in_flight_actions_or_registry_failure_block_recovery(self):
        registry = FakeActionRegistry()
        registry.in_flight = frozenset({"active-action"})
        controller = self.make_controller(action_registry=registry)
        result = controller.recover_interrupted_shutdown()
        self.assertFalse(result.applied)
        self.assertEqual(
            result.reason_code, "IN_FLIGHT_ACTIONS_REQUIRE_EXTERNAL_RECONCILIATION"
        )
        self.assertEqual(self.authorizer.calls, 0)
        self.assertEqual(self.coordinator.calls, 0)

        registry = FakeActionRegistry()
        registry.fail = True
        controller = self.make_controller(action_registry=registry)
        result = controller.recover_interrupted_shutdown()
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "ACTION_REGISTRY_UNAVAILABLE")
        self.assertEqual(controller.state, GuardianState.DISENGAGING)

    def test_evidence_provider_failure_keeps_disengaging(self):
        controller = self.make_controller(coordinator=RecoveryCoordinator(fail=True))
        result = controller.recover_interrupted_shutdown()
        self.assertFalse(result.applied)
        self.assertEqual(
            result.reason_code, "INTERRUPTED_SHUTDOWN_RECOVERY_EVIDENCE_UNAVAILABLE"
        )
        self.assertEqual(controller.state, GuardianState.DISENGAGING)
        self.assertFalse(controller.action_gate_open)

    def test_recovery_is_serialized(self):
        started = threading.Event()
        release = threading.Event()
        authorizer = RecoveryAuthorizer(started=started, release=release)
        controller = self.make_controller(authorizer=authorizer)
        results = []
        worker = threading.Thread(
            target=lambda: results.append(controller.recover_interrupted_shutdown())
        )
        worker.start()
        self.assertTrue(started.wait(timeout=2))
        second = controller.recover_interrupted_shutdown()
        self.assertFalse(second.applied)
        self.assertEqual(
            second.reason_code, "INTERRUPTED_SHUTDOWN_RECOVERY_ALREADY_IN_PROGRESS"
        )
        release.set()
        worker.join(timeout=5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0].applied, results[0].reason_code)

    def test_verify_shutdown_requires_recovery_path_after_restart(self):
        controller = self.make_controller()
        result = controller.verify_shutdown()
        self.assertEqual(result.reason_code, "INTERRUPTED_SHUTDOWN_RECOVERY_REQUIRED")
        self.assertEqual(controller.state, GuardianState.DISENGAGING)


if __name__ == "__main__":
    unittest.main()
