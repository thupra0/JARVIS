import unittest

from guardian.state import GuardianState
from guardian.unavailable import create_disabled_guardian_controller
from guardian.contracts import (
    ActionRequest, ActionAbortDecision, ActionStartDecision,
    AuthenticatedExecutorConnection, GuardianSnapshot, QueueDecision, ShutdownDecision,
)
from guardian.unavailable import UnavailableActionRuntimeRegistry


class GuardianUnavailableAssemblyTests(unittest.TestCase):
    def test_default_assembly_is_frozen_and_has_no_action_gate(self):
        controller = create_disabled_guardian_controller()
        self.assertEqual(controller.state, GuardianState.FROZEN)
        self.assertFalse(controller.action_gate_open)
        self.assertFalse(controller.storage_healthy)

    def test_default_assembly_cannot_resume(self):
        controller = create_disabled_guardian_controller()
        result = controller.resume()
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "PERSISTENCE_UNAVAILABLE")
        self.assertEqual(controller.state, GuardianState.FROZEN)

    def test_default_assembly_cannot_accept_action_requests(self):
        controller = create_disabled_guardian_controller()
        request = ActionRequest("disabled-1", "files.read", "a" * 64)
        self.assertEqual(
            controller.enqueue_action(request),
            QueueDecision.ACTION_GATE_CLOSED,
        )
        self.assertEqual(controller.queued_actions(), ())

    def test_default_assembly_cannot_fake_disengage_or_shutdown_evidence(self):
        controller = create_disabled_guardian_controller()
        result = controller.request_disengage(request_id="disabled-shutdown")
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "PERSISTENCE_UNAVAILABLE")
        self.assertEqual(controller.state, GuardianState.FROZEN)

        shutdown = controller.verify_shutdown()
        self.assertEqual(shutdown.decision, ShutdownDecision.INCOMPLETE)
        self.assertEqual(shutdown.reason_code, "NOT_DISENGAGING")



    def test_unavailable_action_registry_returns_typed_fail_closed_decisions(self):
        registry = UnavailableActionRuntimeRegistry()
        executor = AuthenticatedExecutorConnection("executor", "connection")
        request = ActionRequest("disabled-action", "files.read", "a" * 64)
        snapshot = GuardianSnapshot(
            state=GuardianState.FROZEN, epoch=0, revision=0,
            runtime_id="runtime-disabled", action_gate_open=False,
            startup_recovery_required=True, interrupted_shutdown=False,
            queued_request_ids=(),
        )
        self.assertEqual(
            registry.start_authorized_action(
                executor=executor, request=request, state_epoch=0, snapshot=snapshot
            ),
            ActionStartDecision.ACTION_GATE_CLOSED,
        )
        self.assertEqual(
            registry.abort_unstarted_action(
                executor=executor, request=request, state_epoch=0,
                runtime_id="runtime-disabled",
            ),
            ActionAbortDecision.NOT_FOUND,
        )

    def test_default_assembly_cannot_claim_freeze_peer_notification(self):
        controller = create_disabled_guardian_controller()
        result = controller.freeze()
        self.assertTrue(result.applied)
        self.assertEqual(result.reason_code, "FROZEN_RUNTIME_ID_UNAVAILABLE")
        self.assertEqual(controller.state, GuardianState.FROZEN)
        self.assertFalse(controller.freeze_notification_ready)
        retry = controller.retry_freeze_notification()
        self.assertFalse(retry.applied)
        self.assertEqual(retry.reason_code, "RUNTIME_ID_UNAVAILABLE")
if __name__ == "__main__":
    unittest.main()
