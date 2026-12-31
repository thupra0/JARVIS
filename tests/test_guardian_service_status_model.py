from __future__ import annotations

import unittest

from guardian.controller import ControllerOperationResult
from guardian.contracts import FreezeNotificationDecision
from guardian.service_host_prototype import (
    GuardianServiceControl,
    ServiceControlDisposition,
)
from guardian.state import GuardianState
from guardian.service_status_model import (
    GuardianScmLifecycleModel,
    ScmServiceState,
)
from tests.test_guardian_service_host_prototype import make_running_controller


class GuardianScmLifecycleModelTests(unittest.TestCase):
    def setUp(self):
        self.controller = make_running_controller()
        from guardian.service_host_prototype import GuardianServiceControlBridge
        self.bridge = GuardianServiceControlBridge(controller=self.controller)
        self.model = GuardianScmLifecycleModel(bridge=self.bridge)

    def start_running(self):
        first = self.model.service_main_enter()
        self.assertIs(first.state, ScmServiceState.START_PENDING)
        self.assertEqual(first.controls_accepted, frozenset())
        running = self.model.complete_startup(success=True)
        self.assertIs(running.state, ScmServiceState.RUNNING)
        return running

    def test_service_main_registers_handler_before_first_status_report(self):
        self.controller.freeze()
        self.assertIsNone(self.model.handler_registered_at_first_report)
        status = self.model.service_main_enter()
        self.assertTrue(self.model.handler_registered)
        self.assertTrue(self.model.handler_registered_at_first_report)
        self.assertIs(status.state, ScmServiceState.START_PENDING)
        self.assertEqual(status.checkpoint, 1)
        self.assertEqual(status.controls_accepted, frozenset())
        running = self.model.complete_startup(success=True)
        self.assertIs(running.state, ScmServiceState.RUNNING)
        self.assertIs(self.controller.snapshot().state, GuardianState.FROZEN)

    def test_startup_progress_advances_checkpoint_only_while_pending(self):
        self.model.service_main_enter()
        progress = self.model.report_startup_progress()
        self.assertEqual(progress.checkpoint, 2)
        next_progress = self.model.report_startup_progress()
        self.assertEqual(next_progress.checkpoint, 3)
        self.model.complete_startup(success=True)
        with self.assertRaisesRegex(RuntimeError, "START_PENDING"):
            self.model.report_startup_progress()

    def test_startup_failure_stops_without_accepting_controls(self):
        self.controller.freeze()
        self.model.service_main_enter()
        status = self.model.complete_startup(success=False, error_code=123, cleanup_verified=True)
        self.assertIs(status.state, ScmServiceState.STOPPED)
        self.assertEqual(status.win32_exit_code, 123)
        self.assertEqual(status.controls_accepted, frozenset())

    def test_failed_startup_stays_stop_pending_until_cleanup_is_verified(self):
        self.model.service_main_enter()
        pending = self.model.complete_startup(
            success=False, error_code=123, cleanup_verified=False
        )
        self.assertIs(pending.state, ScmServiceState.STOP_PENDING)
        self.assertEqual(pending.controls_accepted, frozenset())

        still_pending = self.model.complete_failed_startup_cleanup(
            cleanup_verified=False
        )
        self.assertIs(still_pending.state, ScmServiceState.STOP_PENDING)
        self.assertEqual(still_pending.checkpoint, pending.checkpoint + 1)

        # Cleanup alone is insufficient while Guardian's current closed state
        # is not durably recorded.
        closure_pending = self.model.complete_failed_startup_cleanup(
            cleanup_verified=True
        )
        self.assertIs(closure_pending.state, ScmServiceState.STOP_PENDING)
        self.assertEqual(closure_pending.checkpoint, still_pending.checkpoint + 1)

        self.controller.freeze()
        stopped = self.model.complete_failed_startup_cleanup(
            cleanup_verified=True
        )
        self.assertIs(stopped.state, ScmServiceState.STOPPED)
        self.assertEqual(stopped.win32_exit_code, 123)

    def test_failed_startup_with_verified_cleanup_still_requires_durable_closure(self):
        self.model.service_main_enter()
        pending = self.model.complete_startup(
            success=False, error_code=123, cleanup_verified=True
        )
        self.assertIs(pending.state, ScmServiceState.STOP_PENDING)
        self.assertEqual(pending.checkpoint, 1)
        self.assertEqual(pending.controls_accepted, frozenset())

        self.controller.freeze()
        stopped = self.model.complete_failed_startup_cleanup(
            cleanup_verified=True
        )
        self.assertIs(stopped.state, ScmServiceState.STOPPED)
        self.assertEqual(stopped.win32_exit_code, 123)

    def test_failed_startup_closure_check_exception_fails_closed(self):
        self.model.service_main_enter()
        original_check = self.bridge.closed_state_is_durable

        def fail_check():
            raise OSError("simulated Guardian durability check failure")

        self.bridge.closed_state_is_durable = fail_check
        pending = self.model.complete_startup(
            success=False, error_code=123, cleanup_verified=True
        )
        self.assertIs(pending.state, ScmServiceState.STOP_PENDING)

        self.bridge.closed_state_is_durable = original_check
        self.controller.freeze()
        stopped = self.model.complete_failed_startup_cleanup(
            cleanup_verified=True
        )
        self.assertIs(stopped.state, ScmServiceState.STOPPED)

    def test_failed_startup_cannot_use_generic_stop_completion(self):
        self.model.service_main_enter()
        pending = self.model.complete_startup(
            success=False, error_code=123, cleanup_verified=False
        )
        self.assertIs(pending.state, ScmServiceState.STOP_PENDING)

        # Make the Guardian state durable/closed so generic completion would
        # otherwise be able to report STOPPED.
        self.controller.freeze()
        with self.assertRaisesRegex(
            RuntimeError, "complete_failed_startup_cleanup"
        ):
            self.model.complete_stop(cleanup_verified=True)

        self.assertIs(self.model.status, pending)
        stopped = self.model.complete_failed_startup_cleanup(
            cleanup_verified=True
        )
        self.assertIs(stopped.state, ScmServiceState.STOPPED)
        self.assertEqual(stopped.win32_exit_code, 123)

    def test_controls_are_not_accepted_during_start_pending(self):
        self.model.service_main_enter()
        result = self.model.handle_control(GuardianServiceControl.STOP)
        self.assertEqual(result.reason_code, "SERVICE_NOT_RUNNING")
        self.assertFalse(result.worker_woken)

    def test_stop_callback_reports_stop_pending_before_worker_cleanup(self):
        self.start_running()
        callback = self.model.handle_control(GuardianServiceControl.STOP)
        self.assertTrue(callback.stop_requested)
        self.assertIs(self.model.status.state, ScmServiceState.STOP_PENDING)
        self.assertEqual(self.model.status.checkpoint, 1)
        self.assertEqual(self.model.status.controls_accepted, frozenset())
        self.assertFalse(self.controller.snapshot().action_gate_open)
        # The callback closes the local action gate and reports the SCM state,
        # but durable Guardian FREEZE remains worker-thread work.
        self.assertIs(self.controller.snapshot().state, GuardianState.RUNNING)

        worker = self.model.process_worker_controls()
        self.assertIsNotNone(worker.freeze_result)
        self.assertTrue(worker.freeze_result.applied)
        self.assertIs(self.model.status.state, ScmServiceState.STOP_PENDING)
        self.assertIs(self.controller.snapshot().state, GuardianState.FROZEN)

    def test_worker_exception_does_not_leave_accepted_stop_reported_running(self):
        self.start_running()
        original_freeze = self.controller.freeze

        def fail_freeze():
            raise RuntimeError("simulated SCM worker failure")

        self.controller.freeze = fail_freeze
        self.model.handle_control(GuardianServiceControl.STOP)
        with self.assertRaisesRegex(RuntimeError, "simulated SCM worker failure"):
            self.model.process_worker_controls()

        self.assertIs(self.model.status.state, ScmServiceState.STOP_PENDING)
        self.assertEqual(self.model.status.checkpoint, 1)
        self.assertFalse(self.controller.snapshot().action_gate_open)

        # A later bounded worker retry can finish persistence without
        # reverting the SCM status to RUNNING.
        self.controller.freeze = original_freeze
        worker = self.model.process_worker_controls()
        self.assertIsNotNone(worker.freeze_result)
        self.assertTrue(self.controller.closed_state_is_durable())
        self.assertIs(self.model.status.state, ScmServiceState.STOP_PENDING)

    def test_stop_callback_racing_successful_worker_is_reported_stop_pending(self):
        self.start_running()
        original_process = self.bridge.process_pending

        def process_then_accept_stop():
            result = original_process()
            callback = self.model.handle_control(GuardianServiceControl.STOP)
            self.assertIs(callback.disposition, ServiceControlDisposition.ACCEPTED)
            return result

        self.bridge.process_pending = process_then_accept_stop
        worker = self.model.process_worker_controls()

        # The worker result predates the accepted STOP, but the post-worker
        # bridge re-check must still move SCM status out of RUNNING.
        self.assertFalse(worker.stop_requested)
        self.assertIs(self.model.status.state, ScmServiceState.STOP_PENDING)
        self.assertFalse(self.controller.snapshot().action_gate_open)

        self.bridge.process_pending = original_process
        retry = self.model.process_worker_controls()
        self.assertTrue(retry.stop_requested)
        self.assertIs(self.model.status.state, ScmServiceState.STOP_PENDING)
        self.assertTrue(self.controller.closed_state_is_durable())

    def test_repeated_worker_poll_does_not_reset_stop_checkpoint(self):
        self.start_running()
        self.model.handle_control(GuardianServiceControl.STOP)
        self.model.process_worker_controls()
        first = self.model.status
        self.model.report_stop_progress()
        advanced = self.model.status
        self.assertEqual(advanced.checkpoint, first.checkpoint + 1)
        self.model.process_worker_controls()
        self.assertIs(self.model.status, advanced)

    def test_stop_cannot_report_stopped_without_persisted_freeze(self):
        self.start_running()
        self.model.handle_control(GuardianServiceControl.STOP)
        snapshot = self.controller.snapshot()
        self.controller.freeze = lambda: ControllerOperationResult(
            False, "PERSISTENCE_UNAVAILABLE", snapshot
        )
        worker = self.model.process_worker_controls()
        self.assertFalse(worker.freeze_result.applied)
        status = self.model.complete_stop(cleanup_verified=True)
        self.assertIs(status.state, ScmServiceState.STOP_PENDING)
        self.assertNotEqual(status.win32_exit_code, 0)

    def _fail_storage(self):
        def fail(*args, **kwargs):
            raise OSError("test storage failure")

        self.controller._repository.commit = fail

    def _stop(self):
        self.model.handle_control(GuardianServiceControl.STOP)
        self.model.process_worker_controls()
        return self.model.complete_stop(cleanup_verified=True)

    def test_real_persistence_failure_keeps_stop_pending(self):
        self.start_running()
        self._fail_storage()
        status = self._stop()
        self.assertIs(status.state, ScmServiceState.STOP_PENDING)
        self.assertNotEqual(status.win32_exit_code, 0)

    def test_earlier_persisted_freeze_does_not_satisfy_a_later_stop(self):
        self.start_running()
        self.model.handle_control(GuardianServiceControl.SESSION_LOCK)
        self.model.process_worker_controls()
        self.assertTrue(self.controller.resume().applied)
        self._fail_storage()
        self.assertIs(self._stop().state, ScmServiceState.STOP_PENDING)

    def test_stop_while_already_disengaged_can_complete(self):
        self.start_running()
        self.controller.request_disengage(request_id="disengage-before-stop")
        self.controller.verify_shutdown()
        self.assertIs(self.controller.snapshot().state, GuardianState.DISENGAGED)
        self.assertIs(self._stop().state, ScmServiceState.STOPPED)

    def test_stop_cannot_report_stopped_while_peer_freeze_notification_pending(self):
        self.start_running()
        attempts = []
        original_notify = self.controller._freeze_coordinator.notify_frozen

        def pending_then_delivered(snapshot):
            attempts.append(snapshot)
            if len(attempts) == 1:
                return FreezeNotificationDecision.PENDING
            return FreezeNotificationDecision.DELIVERED

        self.controller._freeze_coordinator.notify_frozen = pending_then_delivered
        self.model.handle_control(GuardianServiceControl.STOP)
        first = self.model.process_worker_controls()
        self.assertEqual(first.freeze_result.reason_code, "FROZEN_COORDINATOR_PENDING")
        self.assertTrue(self.controller.closed_state_is_durable())
        self.assertTrue(self.bridge.freeze_pending)

        pending = self.model.complete_stop(cleanup_verified=True)
        self.assertIs(pending.state, ScmServiceState.STOP_PENDING)
        self.assertNotEqual(pending.win32_exit_code, 0)

        retry = self.model.process_worker_controls()
        self.assertEqual(retry.freeze_result.reason_code, "FROZEN_NOTIFICATION_DELIVERED")
        self.assertFalse(self.bridge.freeze_pending)
        stopped = self.model.complete_stop(cleanup_verified=True)
        self.assertIs(stopped.state, ScmServiceState.STOPPED)
        self.assertEqual(len(attempts), 2)
        self.controller._freeze_coordinator.notify_frozen = original_notify

    def test_stop_cannot_report_stopped_without_cleanup_evidence(self):
        self.start_running()
        self.model.handle_control(GuardianServiceControl.STOP)
        self.model.process_worker_controls()
        status = self.model.complete_stop(cleanup_verified=False)
        self.assertIs(status.state, ScmServiceState.STOP_PENDING)
        self.assertNotEqual(status.win32_exit_code, 0)

    def test_verified_fake_cleanup_reports_scm_stopped_not_guardian_disengaged(self):
        self.start_running()
        self.model.handle_control(GuardianServiceControl.STOP)
        self.model.process_worker_controls()
        status = self.model.complete_stop(cleanup_verified=True)
        self.assertIs(status.state, ScmServiceState.STOPPED)
        self.assertIs(self.controller.snapshot().state, GuardianState.FROZEN)
        self.assertFalse(self.controller.snapshot().action_gate_open)

    def test_shutdown_control_uses_same_freeze_then_stop_path(self):
        self.start_running()
        callback = self.model.handle_control(GuardianServiceControl.SHUTDOWN)
        self.assertTrue(callback.shutdown_requested)
        self.assertIs(self.model.status.state, ScmServiceState.STOP_PENDING)
        self.assertFalse(self.controller.snapshot().action_gate_open)
        worker = self.model.process_worker_controls()
        self.assertTrue(worker.freeze_result.applied)
        self.assertIs(self.model.status.state, ScmServiceState.STOP_PENDING)

    def test_invalid_lifecycle_calls_fail_closed(self):
        with self.assertRaises(RuntimeError):
            self.model.complete_startup(success=True)
        self.model.service_main_enter()
        with self.assertRaises(ValueError):
            self.model.complete_startup(success=False, error_code=0)
        with self.assertRaises(RuntimeError):
            self.model.complete_stop(cleanup_verified=True)


if __name__ == "__main__":
    unittest.main()
