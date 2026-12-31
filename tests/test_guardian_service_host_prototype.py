from __future__ import annotations

import unittest
import threading

from guardian.controller import GuardianController
from guardian.contracts import FreezeNotificationDecision
from guardian.runtime import InMemoryActionRuntimeRegistry
from guardian.service_host_prototype import (
    GuardianServiceControl,
    GuardianServiceControlBridge,
    GuardianServiceWorkerRetryPolicy,
    ServiceControlDisposition,
)
from guardian.state import GuardianState
from tests.test_guardian_capability_controller import (
    AcceptedShutdown,
    AllowHumanAuth,
    CompleteEvidence,
    DeliveredFreeze,
    DeliveredResume,
    MemoryRepository,
)


def make_running_controller():
    controller = GuardianController(
        repository=MemoryRepository(),
        authorization=AllowHumanAuth(),
        action_registry=InMemoryActionRuntimeRegistry(),
        shutdown_evidence=CompleteEvidence(),
        shutdown_coordinator=AcceptedShutdown(),
        freeze_coordinator=DeliveredFreeze(),
        resume_coordinator=DeliveredResume(),
        max_queued_actions=4,
    )
    resumed = controller.resume()
    if not resumed.applied:
        raise AssertionError(resumed.reason_code)
    return controller


class GuardianServiceControlBridgeTests(unittest.TestCase):
    def setUp(self):
        self.controller = make_running_controller()
        self.bridge = GuardianServiceControlBridge(controller=self.controller)
        self.assertIs(self.controller.snapshot().state, GuardianState.RUNNING)

    def test_stop_callback_signals_only_and_worker_persists_freeze(self):
        callback = self.bridge.handle_control(GuardianServiceControl.STOP)

        self.assertIs(callback.disposition, ServiceControlDisposition.ACCEPTED)
        self.assertTrue(callback.worker_woken)
        self.assertTrue(callback.stop_requested)
        self.assertFalse(callback.shutdown_requested)
        snapshot = self.controller.snapshot()
        self.assertIs(snapshot.state, GuardianState.RUNNING)
        self.assertFalse(snapshot.action_gate_open)

        worker = self.bridge.process_pending()
        self.assertIsNotNone(worker.freeze_result)
        self.assertTrue(worker.freeze_result.applied)
        self.assertTrue(worker.stop_requested)
        self.assertIs(self.controller.snapshot().state, GuardianState.FROZEN)

    def test_stop_callback_does_not_wait_for_controller_state_lock(self):
        results = []
        self.controller._lock.acquire()
        try:
            callback = threading.Thread(
                target=lambda: results.append(
                    self.bridge.handle_control(GuardianServiceControl.STOP)
                )
            )
            callback.start()
            callback.join(timeout=1.0)
            self.assertFalse(callback.is_alive())
        finally:
            self.controller._lock.release()

        self.assertEqual(len(results), 1)
        self.assertIs(results[0].disposition, ServiceControlDisposition.ACCEPTED)
        self.assertFalse(self.controller.snapshot().action_gate_open)
        self.bridge.process_pending()
        self.assertIs(self.controller.snapshot().state, GuardianState.FROZEN)

    def test_shutdown_freezes_but_never_enters_disengaging(self):
        callback = self.bridge.handle_control(GuardianServiceControl.SHUTDOWN)
        self.assertTrue(callback.shutdown_requested)
        self.assertFalse(callback.stop_requested)

        worker = self.bridge.process_pending()
        self.assertTrue(worker.shutdown_requested)
        self.assertIsNotNone(worker.freeze_result)
        self.assertIs(self.controller.snapshot().state, GuardianState.FROZEN)

    def test_suspend_and_resume_both_require_frozen_state(self):
        suspended = self.bridge.handle_control(GuardianServiceControl.POWER_SUSPEND)
        self.assertTrue(suspended.worker_woken)
        self.bridge.process_pending()
        self.assertIs(self.controller.snapshot().state, GuardianState.FROZEN)

        # Simulate a fresh authorized RUNNING state only in a new fixture.
        controller = make_running_controller()
        bridge = GuardianServiceControlBridge(controller=controller)
        resumed = bridge.handle_control(GuardianServiceControl.POWER_RESUME)
        self.assertTrue(resumed.worker_woken)
        self.assertFalse(controller.snapshot().action_gate_open)
        bridge.process_pending()
        self.assertIs(controller.snapshot().state, GuardianState.FROZEN)

    def test_lock_logoff_and_disconnect_signal_freeze(self):
        for control in (
            GuardianServiceControl.SESSION_LOCK,
            GuardianServiceControl.SESSION_LOGOFF,
            GuardianServiceControl.SESSION_DISCONNECT,
        ):
            controller = make_running_controller()
            bridge = GuardianServiceControlBridge(controller=controller)
            result = bridge.handle_control(control)
            self.assertIs(result.disposition, ServiceControlDisposition.ACCEPTED)
            self.assertFalse(controller.snapshot().action_gate_open)
            bridge.process_pending()
            self.assertIs(controller.snapshot().state, GuardianState.FROZEN)

    def test_unlock_and_logon_reassert_freeze_without_auto_resume(self):
        for control in (
            GuardianServiceControl.SESSION_UNLOCK,
            GuardianServiceControl.SESSION_LOGON,
        ):
            controller = make_running_controller()
            bridge = GuardianServiceControlBridge(controller=controller)
            result = bridge.handle_control(control)
            self.assertIs(result.disposition, ServiceControlDisposition.ACCEPTED)
            self.assertTrue(result.worker_woken)
            self.assertFalse(controller.snapshot().action_gate_open)
            bridge.process_pending()
            self.assertIs(controller.snapshot().state, GuardianState.FROZEN)

    def test_interrogate_is_read_only_and_preshutdown_is_not_advertised(self):
        interrogate = self.bridge.handle_control(GuardianServiceControl.INTERROGATE)
        self.assertIs(interrogate.disposition, ServiceControlDisposition.ACCEPTED)
        self.assertEqual(interrogate.reason_code, "STATUS_ONLY")
        self.assertFalse(interrogate.worker_woken)
        self.assertTrue(self.controller.snapshot().action_gate_open)

        preshutdown = self.bridge.handle_control(GuardianServiceControl.PRESHUTDOWN)
        self.assertIs(preshutdown.disposition, ServiceControlDisposition.NOT_ACCEPTED)
        self.assertEqual(preshutdown.reason_code, "PRESHUTDOWN_NOT_ADVERTISED")
        self.assertTrue(self.controller.snapshot().action_gate_open)

    def test_repeated_freeze_controls_coalesce_without_reopening_gate(self):
        first = self.bridge.handle_control(GuardianServiceControl.POWER_SUSPEND)
        second = self.bridge.handle_control(GuardianServiceControl.SESSION_LOCK)
        self.assertTrue(first.worker_woken)
        self.assertTrue(second.worker_woken)
        result = self.bridge.process_pending()
        self.assertTrue(result.freeze_result.applied)
        self.assertIs(self.controller.snapshot().state, GuardianState.FROZEN)
        freeze_events = [
            event for event in self.controller._repository.events
            if event.event_type.value == "FREEZE_ACTIVATED"
        ]
        self.assertEqual(len(freeze_events), 1)

    def test_invalid_control_is_rejected_without_waking_worker(self):
        result = self.bridge.handle_control("STOP")
        self.assertIs(result.disposition, ServiceControlDisposition.INVALID_CONTROL)
        self.assertFalse(result.worker_woken)
        self.assertTrue(self.controller.snapshot().action_gate_open)

    def test_preshutdown_does_not_set_emergency_latch(self):
        result = self.bridge.handle_control(GuardianServiceControl.PRESHUTDOWN)
        self.assertIs(result.disposition, ServiceControlDisposition.NOT_ACCEPTED)
        self.assertTrue(self.controller.snapshot().action_gate_open)

    def test_wait_for_work_is_only_a_worker_side_wait(self):
        self.assertFalse(self.bridge.wait_for_work(timeout=0))
        self.bridge.handle_control(GuardianServiceControl.SESSION_LOCK)
        self.assertTrue(self.bridge.wait_for_work(timeout=0))
        self.bridge.process_pending()
        self.assertFalse(self.bridge.wait_for_work(timeout=0))

    def test_worker_retry_policy_uses_capped_exponential_backoff_and_resets(self):
        policy = GuardianServiceWorkerRetryPolicy()

        self.assertEqual(
            [policy.record_failure() for _ in range(8)],
            [1.0, 2.0, 4.0, 8.0, 16.0, 30.0, 30.0, 30.0],
        )
        self.assertEqual(policy.consecutive_failures, 8)

        policy.record_durable_success()
        self.assertEqual(policy.consecutive_failures, 0)
        self.assertEqual(policy.record_failure(), 1.0)

    def test_worker_exception_keeps_freeze_pending_for_bounded_retry(self):
        original_freeze = self.controller.freeze

        def fail_freeze():
            raise RuntimeError("simulated worker failure")

        self.controller.freeze = fail_freeze
        callback = self.bridge.handle_control(GuardianServiceControl.STOP)
        self.assertTrue(callback.worker_woken)

        with self.assertRaisesRegex(RuntimeError, "simulated worker failure"):
            self.bridge.process_pending()
        self.assertTrue(self.bridge.freeze_pending)
        self.assertFalse(self.bridge.wait_for_work(timeout=0))

        # A scheduled retry can consume the retained request after recovery.
        self.controller.freeze = original_freeze
        retry = self.bridge.process_pending()
        self.assertTrue(retry.freeze_result.applied)
        self.assertTrue(self.controller.closed_state_is_durable())
        self.assertFalse(self.bridge.freeze_pending)

    def test_failed_freeze_persistence_keeps_worker_request_pending(self):
        original_commit = self.controller._repository.commit

        def fail_commit(**kwargs):
            raise OSError("simulated persistence failure")

        self.controller._repository.commit = fail_commit
        callback = self.bridge.handle_control(GuardianServiceControl.STOP)
        self.assertTrue(callback.worker_woken)

        worker = self.bridge.process_pending()
        self.assertTrue(worker.freeze_result.applied)
        self.assertFalse(self.controller.closed_state_is_durable())
        self.assertTrue(self.bridge.freeze_pending)
        self.assertFalse(self.bridge.wait_for_work(timeout=0))

        # The pending flag survives without leaving the event permanently set,
        # which would make a naive worker loop spin while storage is unhealthy.
        retry = self.bridge.process_pending()
        self.assertIsNotNone(retry.freeze_result)
        self.assertFalse(self.controller.closed_state_is_durable())
        self.assertFalse(self.bridge.wait_for_work(timeout=0))

        # Restore the adapter method for fixture cleanup; the controller itself
        # remains storage-unhealthy and must continue to fail closed.
        self.controller._repository.commit = original_commit


    def test_peer_freeze_notification_pending_keeps_request_for_retry(self):
        attempts = []
        original_notify = self.controller._freeze_coordinator.notify_frozen

        def pending_then_delivered(snapshot):
            attempts.append(snapshot)
            if len(attempts) == 1:
                return FreezeNotificationDecision.PENDING
            return FreezeNotificationDecision.DELIVERED

        self.controller._freeze_coordinator.notify_frozen = pending_then_delivered
        self.bridge.handle_control(GuardianServiceControl.STOP)

        first = self.bridge.process_pending()
        self.assertTrue(first.freeze_result.applied)
        self.assertEqual(first.freeze_result.reason_code, "FROZEN_COORDINATOR_PENDING")
        self.assertTrue(self.controller.closed_state_is_durable())
        self.assertTrue(self.bridge.freeze_pending)
        self.assertFalse(self.bridge.wait_for_work(timeout=0))

        retry = self.bridge.process_pending()
        self.assertEqual(retry.freeze_result.reason_code, "FROZEN_NOTIFICATION_DELIVERED")
        self.assertTrue(self.controller.closed_state_is_durable())
        self.assertFalse(self.bridge.freeze_pending)
        self.assertEqual(len(attempts), 2)
        self.controller._freeze_coordinator.notify_frozen = original_notify

    def test_durable_state_check_exception_keeps_freeze_request_pending(self):
        original_check = self.controller.closed_state_is_durable

        def fail_check():
            raise OSError("simulated durable-state verification failure")

        self.controller.closed_state_is_durable = fail_check
        self.bridge.handle_control(GuardianServiceControl.STOP)
        with self.assertRaisesRegex(OSError, "durable-state verification failure"):
            self.bridge.process_pending()
        self.assertTrue(self.bridge.freeze_pending)
        self.assertFalse(self.bridge.wait_for_work(timeout=0))

        self.controller.closed_state_is_durable = original_check
        retry = self.bridge.process_pending()
        self.assertEqual(retry.freeze_result.reason_code, "ALREADY_FROZEN")
        self.assertTrue(self.controller.closed_state_is_durable())
        self.assertFalse(self.bridge.freeze_pending)


    def test_scm_stop_blocks_resume_after_worker_freeze(self):
        self.bridge.handle_control(GuardianServiceControl.STOP)
        self.bridge.process_pending()
        self.assertTrue(self.controller.service_stop_requested)

        result = self.controller.resume()
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "SERVICE_STOP_PENDING")
        self.assertIs(self.controller.snapshot().state, GuardianState.FROZEN)
        self.assertFalse(self.controller.action_gate_open)

    def test_scm_shutdown_blocks_resume_after_worker_freeze(self):
        self.bridge.handle_control(GuardianServiceControl.SHUTDOWN)
        self.bridge.process_pending()
        self.assertTrue(self.controller.service_stop_requested)

        result = self.controller.resume()
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "SERVICE_STOP_PENDING")
        self.assertIs(self.controller.snapshot().state, GuardianState.FROZEN)
        self.assertFalse(self.controller.action_gate_open)

    def test_scm_stop_during_resume_authentication_supersedes_resume(self):
        self.controller.freeze()
        auth_started = threading.Event()
        release_auth = threading.Event()
        original_verify = self.controller._authorization.verify_resume

        def blocked_verify(challenge, recovery_required=False):
            auth_started.set()
            release_auth.wait(2)
            return original_verify(
                challenge, recovery_required=recovery_required
            )

        self.controller._authorization.verify_resume = blocked_verify
        results = []
        worker = threading.Thread(target=lambda: results.append(self.controller.resume()))
        worker.start()
        self.assertTrue(auth_started.wait(2))

        self.bridge.handle_control(GuardianServiceControl.STOP)
        release_auth.set()
        worker.join(2)
        self.controller._authorization.verify_resume = original_verify

        self.assertFalse(worker.is_alive())
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0].applied)
        self.assertEqual(results[0].reason_code, "SERVICE_STOP_PENDING")
        self.assertTrue(self.controller.service_stop_requested)
        self.assertFalse(self.controller.action_gate_open)

    def test_power_freeze_does_not_set_service_stop_latch(self):
        self.bridge.handle_control(GuardianServiceControl.POWER_SUSPEND)
        self.bridge.process_pending()
        self.assertFalse(self.controller.service_stop_requested)
        resumed = self.controller.resume()
        self.assertTrue(resumed.applied)


if __name__ == "__main__":
    unittest.main()
