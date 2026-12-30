import threading
import unittest

from guardian.contracts import (
    AuthorizationDecision,
    AuditEvent,
    AuditEventType,
    DisengagedRecoveryEvidence,
)
from guardian.controller import GuardianController
from guardian.state import GuardianState
from tests.test_guardian_controller import (
    FakeActionRegistry,
    FakeFreezeCoordinator,
    FakeResumeCoordinator,
    FakeShutdownCoordinator,
    FakeShutdownEvidenceProvider,
    FakeAuthorization,
    MemoryRepository,
    make_record,
)


def complete_evidence(epoch, **overrides):
    values = {
        "captured_epoch": epoch,
        "all_workers_stopped": True,
        "launch_gate_closed": True,
        "actions_reconciled": True,
        "no_unresolved_actions": True,
        "storage_integrity_verified": True,
        "anti_rollback_verified": True,
        "old_capabilities_invalidated": True,
        "core_identity_reestablished": True,
        "executor_identity_reestablished": True,
        "peers_reauthenticated": True,
    }
    values.update(overrides)
    return DisengagedRecoveryEvidence(**values)


class RecoveryAuthorization(FakeAuthorization):
    def __init__(self):
        super().__init__()
        self.recovery_decision = AuthorizationDecision.APPROVED
        self.passwords_seen = []

    def verify_disengaged_recovery(self, snapshot, *, master_password):
        self.passwords_seen.append(master_password)
        return self.recovery_decision


class RecoveryCoordinator:
    def __init__(self, evidence=None):
        self.evidence = evidence
        self.calls = 0
        self.fail = False

    def collect_evidence(self, snapshot, *, unresolved_action_ids):
        self.calls += 1
        if self.fail:
            raise OSError("simulated recovery evidence failure")
        if callable(self.evidence):
            return self.evidence(snapshot, unresolved_action_ids)
        return self.evidence


class DisengagedRecoveryTests(unittest.TestCase):
    def make_controller(self, *, evidence=None, authorization=None, repository=None):
        self.repository = repository or MemoryRepository(
            make_record(GuardianState.DISENGAGED, epoch=30)
        )
        self.authorization = authorization or RecoveryAuthorization()
        self.coordinator = RecoveryCoordinator(evidence)
        return GuardianController(
            repository=self.repository,
            authorization=self.authorization,
            action_registry=FakeActionRegistry(),
            shutdown_evidence=FakeShutdownEvidenceProvider(),
            shutdown_coordinator=FakeShutdownCoordinator(),
            freeze_coordinator=FakeFreezeCoordinator(),
            resume_coordinator=FakeResumeCoordinator(),
            max_queued_actions=4,
            disengaged_recovery=self.coordinator,
        )

    def test_master_password_recovers_only_to_frozen_and_advances_epoch(self):
        controller = self.make_controller(evidence=lambda s, u: complete_evidence(s.epoch))
        before = controller.snapshot()
        result = controller.recover_disengaged(master_password="test-master-secret")
        self.assertTrue(result.applied, result.reason_code)
        self.assertEqual(controller.state, GuardianState.FROZEN)
        self.assertFalse(controller.action_gate_open)
        self.assertEqual(result.snapshot.epoch, before.epoch + 1)
        self.assertTrue(result.snapshot.startup_recovery_required)
        self.assertFalse(controller.resume_notification_ready)
        self.assertEqual(self.repository.record.state, GuardianState.FROZEN)
        self.assertEqual(self.repository.events[-2].event_type.value, "DISENGAGED_RECOVERY_AUTHORIZED")
        self.assertEqual(self.repository.events[-1].event_type.value, "DISENGAGED_RECOVERY_COMPLETED")
        self.assertEqual(self.authorization.passwords_seen, ["test-master-secret"])

    def test_freeze_while_disengaged_does_not_poison_resume_after_recovery(self):
        controller = self.make_controller(
            evidence=lambda snapshot, unresolved: complete_evidence(snapshot.epoch)
        )

        freeze_result = controller.freeze()
        self.assertFalse(freeze_result.applied)
        self.assertEqual(freeze_result.reason_code, "ALREADY_DISENGAGED")
        self.assertFalse(controller._emergency_freeze_latch.is_set())

        recovered = controller.recover_disengaged(master_password="secret")
        self.assertTrue(recovered.applied, recovered.reason_code)
        self.assertEqual(controller.state, GuardianState.FROZEN)

        resumed = controller.resume()
        self.assertTrue(resumed.applied, resumed.reason_code)
        self.assertEqual(controller.state, GuardianState.RUNNING)
        self.assertTrue(controller.action_gate_open)

    def test_wrong_master_password_does_not_call_recovery_coordinator(self):
        auth = RecoveryAuthorization()
        auth.recovery_decision = AuthorizationDecision.DENIED
        controller = self.make_controller(evidence=complete_evidence(30), authorization=auth)
        result = controller.recover_disengaged(master_password="wrong")
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "MASTER_RECOVERY_AUTHENTICATION_DENIED")
        self.assertEqual(controller.state, GuardianState.DISENGAGED)
        self.assertEqual(self.coordinator.calls, 0)
        self.assertEqual(self.repository.events[-1].event_type.value, "DISENGAGED_RECOVERY_DENIED")

    def test_incomplete_evidence_keeps_disengaged(self):
        controller = self.make_controller(evidence=lambda s, u: complete_evidence(s.epoch, anti_rollback_verified=False))
        result = controller.recover_disengaged(master_password="secret")
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "DISENGAGED_RECOVERY_EVIDENCE_INCOMPLETE")
        self.assertEqual(controller.state, GuardianState.DISENGAGED)
        self.assertFalse(controller.action_gate_open)

    def test_unresolved_actions_block_recovery_even_if_provider_claims_clear(self):
        repository = MemoryRepository(make_record(GuardianState.DISENGAGED, epoch=30))
        repository.events.append(
            AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                epoch=29,
                state=GuardianState.DISENGAGED,
                request_id="unfinished-action",
                operation_id="files.read",
                action_epoch=29,
            )
        )
        controller = self.make_controller(
            evidence=lambda s, u: complete_evidence(s.epoch),
            repository=repository,
        )
        result = controller.recover_disengaged(master_password="secret")
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "DISENGAGED_RECOVERY_EVIDENCE_INCOMPLETE")
        self.assertEqual(controller.state, GuardianState.DISENGAGED)

    def test_in_flight_registry_blocks_recovery_even_without_unresolved_marker(self):
        controller = self.make_controller(
            evidence=lambda s, u: complete_evidence(s.epoch)
        )
        controller._action_registry.in_flight = frozenset({"stranded-action"})
        result = controller.recover_disengaged(master_password="secret")
        self.assertFalse(result.applied)
        self.assertEqual(
            result.reason_code,
            "IN_FLIGHT_ACTIONS_REQUIRE_EXTERNAL_RECONCILIATION",
        )
        self.assertEqual(self.coordinator.calls, 0)
        self.assertEqual(controller.state, GuardianState.DISENGAGED)

    def test_action_registry_failure_blocks_disengaged_recovery(self):
        controller = self.make_controller(
            evidence=lambda s, u: complete_evidence(s.epoch)
        )
        controller._action_registry.fail = True
        result = controller.recover_disengaged(master_password="secret")
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "ACTION_REGISTRY_UNAVAILABLE")
        self.assertEqual(self.coordinator.calls, 0)
        self.assertEqual(controller.state, GuardianState.DISENGAGED)

    def test_in_flight_action_appearing_during_evidence_collection_blocks_commit(self):
        def evidence(snapshot, unresolved):
            controller._action_registry.in_flight = frozenset({"late-action"})
            return complete_evidence(snapshot.epoch)

        controller = self.make_controller(evidence=evidence)
        result = controller.recover_disengaged(master_password="secret")
        self.assertFalse(result.applied)
        self.assertEqual(
            result.reason_code,
            "IN_FLIGHT_ACTIONS_REQUIRE_EXTERNAL_RECONCILIATION",
        )
        self.assertEqual(controller.state, GuardianState.DISENGAGED)
        self.assertFalse(controller.action_gate_open)
        self.assertEqual(self.repository.record.state, GuardianState.DISENGAGED)

    def test_provider_failure_fails_closed(self):
        controller = self.make_controller(evidence=complete_evidence(30))
        self.coordinator.fail = True
        result = controller.recover_disengaged(master_password="secret")
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "DISENGAGED_RECOVERY_EVIDENCE_UNAVAILABLE")
        self.assertEqual(controller.state, GuardianState.DISENGAGED)

    def test_recovery_cannot_be_invoked_from_frozen_or_running(self):
        controller = self.make_controller(evidence=complete_evidence(30))
        controller._state = GuardianState.FROZEN
        result = controller.recover_disengaged(master_password="secret")
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "DISENGAGED_RECOVERY_REQUIRES_TERMINAL_STATE")
        self.assertEqual(self.coordinator.calls, 0)

    def test_missing_recovery_coordinator_fails_closed(self):
        controller = GuardianController(
            repository=MemoryRepository(make_record(GuardianState.DISENGAGED, epoch=30)),
            authorization=RecoveryAuthorization(),
            action_registry=FakeActionRegistry(),
            shutdown_evidence=FakeShutdownEvidenceProvider(),
            shutdown_coordinator=FakeShutdownCoordinator(),
            freeze_coordinator=FakeFreezeCoordinator(),
            resume_coordinator=FakeResumeCoordinator(),
            max_queued_actions=4,
        )
        result = controller.recover_disengaged(master_password="secret")
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "DISENGAGED_RECOVERY_COORDINATOR_UNAVAILABLE")
        self.assertEqual(controller.state, GuardianState.DISENGAGED)
        self.assertFalse(controller.action_gate_open)

    def test_recovery_commit_failure_never_leaves_disengaged(self):
        controller = self.make_controller(evidence=lambda s, u: (setattr(self.repository, "fail_commit", True) or complete_evidence(s.epoch)))
        result = controller.recover_disengaged(master_password="secret")
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "PERSISTENCE_FAILURE_COMMITTING_RECOVERY")
        self.assertEqual(controller.state, GuardianState.DISENGAGED)
        self.assertFalse(controller.action_gate_open)
        self.assertFalse(controller.storage_healthy)

    def test_concurrent_recovery_attempt_is_rejected_while_first_is_active(self):
        entered = threading.Event()
        release = threading.Event()

        class BlockingCoordinator(RecoveryCoordinator):
            def collect_evidence(self, snapshot, *, unresolved_action_ids):
                self.calls += 1
                entered.set()
                if not release.wait(timeout=3):
                    raise TimeoutError("test release timed out")
                return complete_evidence(snapshot.epoch)

        controller = self.make_controller(evidence=complete_evidence(30))
        controller._disengaged_recovery = BlockingCoordinator()
        results = []
        worker = threading.Thread(
            target=lambda: results.append(
                controller.recover_disengaged(master_password="secret")
            )
        )
        worker.start()
        self.assertTrue(entered.wait(timeout=2))
        second = controller.recover_disengaged(master_password="secret")
        self.assertFalse(second.applied)
        self.assertEqual(second.reason_code, "DISENGAGED_RECOVERY_ALREADY_IN_PROGRESS")
        release.set()
        worker.join(timeout=3)
        self.assertFalse(worker.is_alive())
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0].applied, results[0].reason_code)
        self.assertEqual(controller.state, GuardianState.FROZEN)

    def test_wrong_epoch_evidence_is_rejected(self):
        controller = self.make_controller(evidence=lambda s, u: complete_evidence(s.epoch - 1))
        result = controller.recover_disengaged(master_password="secret")
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "DISENGAGED_RECOVERY_EVIDENCE_INCOMPLETE")
        self.assertEqual(controller.state, GuardianState.DISENGAGED)

    def test_evidence_rejects_integer_truth_values(self):
        with self.assertRaises(TypeError):
            complete_evidence(30, all_workers_stopped=1)

    def test_invalid_credential_shape_rejected_before_authentication(self):
        controller = self.make_controller(evidence=complete_evidence(30))
        result = controller.recover_disengaged(master_password="")
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "MASTER_RECOVERY_CREDENTIAL_INVALID")
        self.assertEqual(self.authorization.passwords_seen, [])


if __name__ == "__main__":
    unittest.main()
