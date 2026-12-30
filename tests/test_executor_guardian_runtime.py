from __future__ import annotations

import hashlib
import queue
import threading
import time
import unittest
from unittest.mock import Mock, patch

from executor.dispatcher import DispatchStatus
from guardian.ipc_control import (
    GuardianControlType,
    make_freeze_message,
    make_resume_message,
    make_shutdown_message,
    parse_guardian_control_message,
)
from executor.guardian_runtime import GuardianBoundExecutor
from executor.registry import (
    CancellationContract,
    CancellationEscalation,
    CancellationMode,
    OperationProposal,
    OperationRegistry,
    OperationRisk,
    OperationSpec,
    ParameterKind,
    ParameterRule,
    RetryPolicy,
)
from executor.windows_client import (
    ExecutorGuardianAbort,
    ExecutorGuardianClient,
    ExecutorGuardianClientError,
    ExecutorGuardianCompletion,
    ExecutorGuardianDenial,
    ExecutorGuardianGrant,
    ExecutorGuardianStart,
)
from guardian.windows_identity import (
    WindowsPipeServerIdentity,
    WindowsServicePeerIdentity,
    WindowsServicePeerExpectation,
)
from guardian.windows_ipc import GuardianExecutorChannel
from ipc.authenticated_protocol import AuthenticatedSession


EXPECTED = WindowsServicePeerExpectation(service_sid="S-1-5-80-5-4-3-2-1")
PIPE = r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor"
KEY = b"R" * 32
SESSION = b"T" * 16


def make_registry():
    return OperationRegistry((
        OperationSpec(
            operation_id="files.read",
            schema_version=1,
            description="Read a bounded in-memory fixture",
            risk=OperationRisk.READ_ONLY,
            retry_policy=RetryPolicy.IDEMPOTENT,
            requires_human_approval=False,
            max_timeout_ms=1000,
            max_output_bytes=512,
            cancellation=CancellationContract(
                CancellationMode.COOPERATIVE, 1000, CancellationEscalation.NONE, ("fixture_boundary",)
            ),
            parameters=(
                ParameterRule("path", ParameterKind.STRING, min_length=1, max_length=128),
            ),
        ),
    ))


def make_proposal():
    return OperationProposal(
        "files.read", 1, {"path": r"C:\safe\readme.txt"}, 500, 512
    )


class GuardianBoundExecutorTests(unittest.TestCase):
    def setUp(self):
        server_identity = WindowsPipeServerIdentity(
            process_id=333,
            service_identity=WindowsServicePeerIdentity(
                user_sid=EXPECTED.service_sid,
                group_sids=frozenset({EXPECTED.service_sid}),
                restricted_sids=frozenset({EXPECTED.service_sid}),
            ),
        )
        self.channel = GuardianExecutorChannel(
            pipe_handle=456,
            session=AuthenticatedSession(
                key=KEY, session_id=SESSION, local_id="executor", peer_id="guardian"
            ),
            peer_identity=server_identity,
        )
        self.incoming = queue.Queue()
        stop = object()
        def receive_message(*, timeout_ms):
            try:
                item = self.incoming.get(timeout=timeout_ms / 1000)
            except queue.Empty:
                raise TimeoutError("test channel idle")
            if item is stop:
                raise OSError("test channel closed")
            return item
        def close_channel():
            self.incoming.put(stop)
        self.channel.receive_message = receive_message
        self.channel.send_message = Mock()
        self.channel.close = Mock(side_effect=close_channel)
        with patch(
            "executor.windows_client.connect_executor_to_guardian",
            return_value=self.channel,
        ):
            self.client = ExecutorGuardianClient(
                pipe_name=PIPE, expected_guardian=EXPECTED
            )
            self.client.connect()
        self.events = []
        self.handlers_called = []

    def tearDown(self):
        self.client.close()

    def runtime(self, handler=None, *, runtime_id="runtime-4", frozen_epoch=3):
        def default_handler(context, parameters):
            self.events.append("HANDLER")
            self.handlers_called.append(parameters["path"])
            context.checkpoint()
            return b"bounded-read-result"

        selected_handler = handler or default_handler
        runtime = GuardianBoundExecutor(
            registry=make_registry(),
            handlers={"files.read": selected_handler},
            guardian_client=self.client,
        )
        # Establish the Executor's control epoch through the actual duplex
        # receive pump. Wait for each ACK before sending the next transition.
        sent = self.channel.send_message.call_count
        self.incoming.put(make_freeze_message(
            request_id=f"test-freeze-{runtime_id}",
            runtime_id=runtime_id,
            epoch=frozen_epoch,
        ).to_wire())
        deadline = time.monotonic() + 1
        while self.channel.send_message.call_count < sent + 1 and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertGreaterEqual(self.channel.send_message.call_count, sent + 1)
        sent = self.channel.send_message.call_count
        self.incoming.put(make_resume_message(
            request_id=f"test-resume-{runtime_id}",
            runtime_id=runtime_id,
            epoch=frozen_epoch + 1,
            prior_frozen_epoch=frozen_epoch,
        ).to_wire())
        deadline = time.monotonic() + 1
        while (
            runtime._control_state != "RUNNING"
            or self.channel.send_message.call_count < sent + 1
        ) and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertEqual(runtime._control_state, "RUNNING")
        self.assertGreaterEqual(self.channel.send_message.call_count, sent + 1)
        return runtime

    def deliver_control(self, message):
        before = self.channel.send_message.call_count
        self.incoming.put(message.to_wire())
        deadline = time.monotonic() + 1
        while self.channel.send_message.call_count <= before and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertGreater(self.channel.send_message.call_count, before)
        response = self.channel.send_message.call_args.args[0]
        return parse_guardian_control_message(response)

    def install_successful_guardian_exchange(self, *, cancel_during_authorize=None):
        def authorize(**kwargs):
            self.events.append("AUTHORIZE")
            if cancel_during_authorize is not None:
                cancel_during_authorize.set()
            return ExecutorGuardianGrant(
                request_id=kwargs["request_id"],
                operation_id=kwargs["operation_id"],
                capability="A" * 48,
                state_epoch=4,
                runtime_id="runtime-4",
            )

        def start(grant):
            self.events.append("START_ACK")
            return ExecutorGuardianStart(
                grant.request_id, grant.operation_id,
                grant.state_epoch, grant.runtime_id,
            )

        def complete(grant, *, status, output):
            self.events.append("COMPLETE")
            return ExecutorGuardianCompletion(
                grant.request_id, grant.operation_id, status,
                len(output), hashlib.sha256(output).hexdigest(),
            )

        self.client.authorize_read_only = authorize
        self.client.start_authorized = start
        self.client.complete_action = complete
        self.client.abort_action = Mock(
            side_effect=lambda grant: self.events.append("ABORT")
            or ExecutorGuardianAbort(grant.request_id, grant.operation_id)
        )

    def test_freeze_closes_executor_gate_before_new_dispatch(self):
        self.install_successful_guardian_exchange()
        runtime = self.runtime()
        ack = self.deliver_control(make_freeze_message(
            request_id="freeze-new-epoch", runtime_id="runtime-4", epoch=5
        ))
        self.assertIs(ack.message_type, GuardianControlType.FREEZE_ACK)
        self.assertTrue(ack.body["accepted"])
        result = runtime.dispatch(make_proposal())
        self.assertEqual(result.status, DispatchStatus.DENIED)
        self.assertEqual(result.rejection_code, "EXECUTOR_CONTROL_GATE_CLOSED")
        self.assertEqual(self.handlers_called, [])

    def test_resume_requires_exact_prior_epoch_and_disengage_is_terminal(self):
        self.install_successful_guardian_exchange()
        runtime = self.runtime()
        self.deliver_control(make_freeze_message(
            request_id="freeze-terminal", runtime_id="runtime-4", epoch=5
        ))
        bad_resume = self.deliver_control(make_resume_message(
            request_id="resume-skip", runtime_id="runtime-4",
            epoch=7, prior_frozen_epoch=6,
        ))
        self.assertFalse(bad_resume.body["accepted"])
        good_resume = self.deliver_control(make_resume_message(
            request_id="resume-exact", runtime_id="runtime-4",
            epoch=6, prior_frozen_epoch=5,
        ))
        self.assertTrue(good_resume.body["accepted"])
        shutdown = self.deliver_control(make_shutdown_message(
            request_id="shutdown-terminal", runtime_id="runtime-4", epoch=7
        ))
        self.assertTrue(shutdown.body["accepted"])
        late_resume = self.deliver_control(make_resume_message(
            request_id="resume-after-shutdown", runtime_id="runtime-4",
            epoch=8, prior_frozen_epoch=7,
        ))
        self.assertFalse(late_resume.body["accepted"])
        self.assertEqual(runtime._control_state, "DISENGAGED")
        result = runtime.dispatch(make_proposal())
        self.assertEqual(result.rejection_code, "EXECUTOR_CONTROL_GATE_CLOSED")
        self.assertEqual(self.handlers_called, [])

    def test_freeze_closes_queued_dispatch_and_signals_inflight_handler_cancellation(self):
        self.install_successful_guardian_exchange()
        handler_entered = threading.Event()
        release_handler = threading.Event()

        def blocking_handler(context, parameters):
            handler_entered.set()
            release_handler.wait(2)
            # Every operation must checkpoint before its next side effect.
            context.checkpoint()
            self.handlers_called.append(parameters["path"])
            return b"in-flight-result"

        runtime = self.runtime(blocking_handler)
        first_results = []
        first = threading.Thread(target=lambda: first_results.append(runtime.dispatch(make_proposal())))
        first.start()
        self.assertTrue(handler_entered.wait(1))
        ack = self.deliver_control(make_freeze_message(
            request_id="freeze-during-handler", runtime_id="runtime-4", epoch=5
        ))
        self.assertTrue(ack.body["accepted"])
        second_results = []
        second = threading.Thread(target=lambda: second_results.append(runtime.dispatch(make_proposal())))
        second.start()
        release_handler.set()
        first.join(1)
        second.join(1)
        self.assertFalse(first.is_alive())
        self.assertFalse(second.is_alive())
        self.assertEqual(first_results[0].status, DispatchStatus.AUTHORITY_UNRESOLVED)
        self.assertEqual(
            first_results[0].rejection_code,
            "EXECUTOR_TERMINAL_CANCELLED_OUTCOME_UNKNOWN",
        )
        self.assertEqual(second_results[0].status, DispatchStatus.DENIED)
        self.assertIn(
            second_results[0].rejection_code,
            {"EXECUTOR_CONTROL_GATE_CLOSED", "GUARDIAN_NOT_CONNECTED"},
        )
        self.assertNotIn("COMPLETE", self.events)
        self.assertEqual(self.handlers_called, [])
        self.assertEqual(runtime._active_cancel_events, set())

    def test_disconnect_closes_executor_admission_gate(self):
        runtime = self.runtime()
        self.client.close()
        result = runtime.dispatch(make_proposal())
        self.assertEqual(result.status, DispatchStatus.DENIED)
        self.assertEqual(result.rejection_code, "GUARDIAN_NOT_CONNECTED")
        self.assertEqual(self.handlers_called, [])

    def test_guardian_disconnect_signals_inflight_handler_cancellation(self):
        self.install_successful_guardian_exchange()
        handler_entered = threading.Event()
        release_handler = threading.Event()

        def blocking_handler(context, parameters):
            handler_entered.set()
            release_handler.wait(2)
            context.checkpoint()
            self.handlers_called.append(parameters["path"])
            return b"in-flight-result"

        runtime = self.runtime(blocking_handler)
        first_results = []
        first = threading.Thread(
            target=lambda: first_results.append(runtime.dispatch(make_proposal()))
        )
        first.start()
        self.assertTrue(handler_entered.wait(1))

        self.client.close()
        try:
            deadline = time.monotonic() + 1
            cancelled = False
            while time.monotonic() < deadline:
                with runtime._control_lock:
                    gate_closed = not runtime._control_running.is_set()
                    active_events = tuple(runtime._active_cancel_events)
                    cancelled = bool(active_events) and all(
                        event.is_set() for event in active_events
                    )
                if gate_closed and cancelled:
                    break
                time.sleep(0.005)
            self.assertFalse(runtime._control_running.is_set())
            self.assertTrue(cancelled)
        finally:
            release_handler.set()

        first.join(1)
        self.assertFalse(first.is_alive())
        self.assertEqual(len(first_results), 1)
        self.assertEqual(first_results[0].status, DispatchStatus.AUTHORITY_UNRESOLVED)
        self.assertEqual(
            first_results[0].rejection_code,
            "EXECUTOR_TERMINAL_CANCELLED_OUTCOME_UNKNOWN",
        )
        self.assertNotIn("COMPLETE", self.events)
        self.assertEqual(self.handlers_called, [])
        self.assertEqual(runtime._active_cancel_events, set())

    def test_control_request_id_cannot_be_reused_for_another_control(self):
        runtime = self.runtime()
        self.deliver_control(make_freeze_message(
            request_id="reused-control-id", runtime_id="runtime-4", epoch=5
        ))
        resume = self.deliver_control(make_resume_message(
            request_id="resume-to-running", runtime_id="runtime-4",
            epoch=6, prior_frozen_epoch=5,
        ))
        self.assertTrue(resume.body["accepted"])
        self.assertTrue(runtime._control_running.is_set())
        ack = self.deliver_control(make_freeze_message(
            request_id="reused-control-id", runtime_id="runtime-4", epoch=7
        ))
        self.assertFalse(ack.body["accepted"])
        self.assertEqual(ack.body["reason_code"], "CONTROL_REQUEST_ID_REUSED")
        self.assertEqual(runtime._control_state, "FROZEN")
        self.assertFalse(runtime._control_running.is_set())
        # runtime() performs one initial FREEZE/RESUME synchronization pair.
        # The three messages above add only two unique request IDs.
        self.assertEqual(len(runtime._control_seen), 4)
        original_fingerprint, original_accepted, _ = runtime._control_seen["reused-control-id"]
        self.assertEqual(original_fingerprint[0], GuardianControlType.FREEZE.value)
        self.assertTrue(original_accepted)

    def test_control_deduplication_budget_exhaustion_closes_executor_gate(self):
        runtime = self.runtime()
        runtime._control_state = "RUNNING"
        runtime._control_runtime_id = "runtime-4"
        runtime._control_epoch = 4
        runtime._control_running.set()
        runtime._control_seen = {
            f"prior-{index}": (("CONTROL_FREEZE", "runtime-4", 4, ()), True, "ACKNOWLEDGED")
            for index in range(512)
        }
        ack = self.deliver_control(make_freeze_message(
            request_id="budget-exhausted-freeze", runtime_id="runtime-4", epoch=5
        ))
        self.assertFalse(ack.body["accepted"])
        self.assertEqual(ack.body["reason_code"], "CONTROL_REQUEST_BUDGET_EXHAUSTED")
        self.assertEqual(runtime._control_state, "FROZEN")
        self.assertFalse(runtime._control_running.is_set())
        self.assertEqual(len(runtime._control_seen), 512)
        second = self.deliver_control(make_freeze_message(
            request_id="budget-exhausted-freeze-again", runtime_id="runtime-4", epoch=5
        ))
        self.assertFalse(second.body["accepted"])
        self.assertEqual(len(runtime._control_seen), 512)
        result = runtime.dispatch(make_proposal())
        self.assertEqual(result.status, DispatchStatus.DENIED)
        self.assertEqual(result.rejection_code, "EXECUTOR_CONTROL_GATE_CLOSED")
        self.assertEqual(self.handlers_called, [])

    def test_shutdown_at_control_budget_exhaustion_is_terminal_and_closed(self):
        runtime = self.runtime()
        runtime._control_state = "RUNNING"
        runtime._control_runtime_id = "runtime-4"
        runtime._control_epoch = 4
        runtime._control_running.set()
        runtime._control_seen = {
            f"prior-{index}": (("CONTROL_FREEZE", "runtime-4", 4, ()), True, "ACKNOWLEDGED")
            for index in range(512)
        }
        ack = self.deliver_control(make_shutdown_message(
            request_id="budget-exhausted-shutdown", runtime_id="runtime-4", epoch=5
        ))
        self.assertFalse(ack.body["accepted"])
        self.assertEqual(ack.body["reason_code"], "CONTROL_REQUEST_BUDGET_EXHAUSTED")
        self.assertEqual(runtime._control_state, "DISENGAGED")
        self.assertFalse(runtime._control_running.is_set())
        self.assertEqual(len(runtime._control_seen), 512)
        second_shutdown = self.deliver_control(make_shutdown_message(
            request_id="budget-exhausted-shutdown-again", runtime_id="runtime-4", epoch=5
        ))
        self.assertFalse(second_shutdown.body["accepted"])
        self.assertEqual(len(runtime._control_seen), 512)
        resume = self.deliver_control(make_resume_message(
            request_id="after-budget-shutdown", runtime_id="runtime-4",
            epoch=6, prior_frozen_epoch=5,
        ))
        self.assertFalse(resume.body["accepted"])
        self.assertEqual(runtime._control_state, "DISENGAGED")

    def test_stale_freeze_and_wrong_runtime_cannot_change_current_gate(self):
        runtime = self.runtime()
        stale = self.deliver_control(make_freeze_message(
            request_id="stale-freeze", runtime_id="runtime-4", epoch=3
        ))
        wrong_runtime = self.deliver_control(make_freeze_message(
            request_id="wrong-runtime", runtime_id="runtime-other", epoch=5
        ))
        self.assertFalse(stale.body["accepted"])
        self.assertFalse(wrong_runtime.body["accepted"])
        self.assertEqual(runtime._control_state, "RUNNING")
        self.assertTrue(runtime._control_running.is_set())

    def test_local_handler_is_called_only_after_guardian_start_ack(self):
        self.install_successful_guardian_exchange()
        runtime = self.runtime()
        result = runtime.dispatch(make_proposal())
        self.assertEqual(result.status, DispatchStatus.SUCCEEDED)
        self.assertEqual(result.output, b"bounded-read-result")
        self.assertEqual(self.events, ["AUTHORIZE", "START_ACK", "HANDLER", "COMPLETE"])
        self.assertEqual(len(self.handlers_called), 1)

    def test_guardian_authorization_denial_prevents_local_handler(self):
        self.client.authorize_read_only = Mock(
            return_value=ExecutorGuardianDenial("denied-001", "UNKNOWN_OPERATION")
        )
        result = self.runtime().dispatch(make_proposal())
        self.assertEqual(result.status, DispatchStatus.DENIED)
        self.assertEqual(result.rejection_code, "UNKNOWN_OPERATION")
        self.assertEqual(self.handlers_called, [])

    def test_guardian_start_denial_prevents_local_handler(self):
        self.client.authorize_read_only = Mock(
            side_effect=lambda **kwargs: ExecutorGuardianGrant(
                kwargs["request_id"], kwargs["operation_id"], "B" * 48, 5, "runtime-5"
            )
        )
        self.client.start_authorized = Mock(
            return_value=ExecutorGuardianDenial("denied-002", "ACTION_GATE_CLOSED")
        )
        result = self.runtime(runtime_id="runtime-5", frozen_epoch=4).dispatch(make_proposal())
        self.assertEqual(result.status, DispatchStatus.DENIED)
        self.assertEqual(result.rejection_code, "ACTION_GATE_CLOSED")
        self.assertEqual(self.handlers_called, [])

    def test_lost_started_ack_never_runs_handler_or_retries(self):
        self.client.authorize_read_only = Mock(
            side_effect=lambda **kwargs: ExecutorGuardianGrant(
                kwargs["request_id"], kwargs["operation_id"], "C" * 48, 5, "runtime-5"
            )
        )
        self.client.start_authorized = Mock(
            side_effect=ExecutorGuardianClientError("GUARDIAN_TRANSPORT_FAILED")
        )
        result = self.runtime(runtime_id="runtime-5", frozen_epoch=4).dispatch(make_proposal())
        self.assertEqual(result.status, DispatchStatus.AUTHORITY_UNRESOLVED)
        self.assertEqual(result.rejection_code, "GUARDIAN_START_ACKNOWLEDGEMENT_LOST")
        self.assertEqual(self.handlers_called, [])
        self.client.start_authorized.assert_called_once()
        self.channel.close.assert_called_once()

    def test_cancel_after_grant_but_before_start_aborts_unused_capability(self):
        cancel = threading.Event()
        self.install_successful_guardian_exchange(cancel_during_authorize=cancel)
        result = self.runtime().dispatch(make_proposal(), cancel_event=cancel)
        self.assertEqual(result.status, DispatchStatus.CANCELLED)
        self.assertEqual(self.handlers_called, [])
        self.client.abort_action.assert_called_once()
        self.assertIn("ABORT", self.events)
        self.assertNotIn("START_ACK", self.events)

    def test_lost_completion_ack_returns_authority_unresolved_without_retry(self):
        self.install_successful_guardian_exchange()
        self.client.complete_action = Mock(
            side_effect=ExecutorGuardianClientError("GUARDIAN_TRANSPORT_FAILED")
        )
        result = self.runtime().dispatch(make_proposal())
        self.assertEqual(result.status, DispatchStatus.AUTHORITY_UNRESOLVED)
        self.assertEqual(self.handlers_called, [r"C:\safe\readme.txt"])
        self.client.complete_action.assert_called_once()
        self.channel.close.assert_called_once()

    def test_handler_failure_after_started_remains_outcome_unknown(self):
        self.install_successful_guardian_exchange()
        def failing_handler(context, parameters):
            self.events.append("HANDLER")
            raise RuntimeError("private handler detail")
        result = self.runtime(failing_handler).dispatch(make_proposal())
        self.assertEqual(result.status, DispatchStatus.AUTHORITY_UNRESOLVED)
        self.assertEqual(
            result.rejection_code,
            "EXECUTOR_TERMINAL_HANDLER_FAILED_OUTCOME_UNKNOWN",
        )
        self.assertEqual(self.events, ["AUTHORIZE", "START_ACK", "HANDLER"])
        self.assertNotIn("COMPLETE", self.events)
        self.channel.close.assert_called_once()

    def test_timeout_after_started_remains_outcome_unknown_without_completion(self):
        self.install_successful_guardian_exchange()

        def slow_handler(context, parameters):
            self.events.append("HANDLER")
            context.checkpoint()
            time.sleep(0.55)
            return b"late-result"

        short_proposal = OperationProposal(
            "files.read", 1, {"path": r"C:\safe\readme.txt"}, 500, 512
        )
        result = self.runtime(slow_handler).dispatch(short_proposal)
        self.assertEqual(result.status, DispatchStatus.AUTHORITY_UNRESOLVED)
        self.assertEqual(
            result.rejection_code,
            "EXECUTOR_TERMINAL_TIMED_OUT_OUTCOME_UNKNOWN",
        )
        self.assertEqual(self.events, ["AUTHORIZE", "START_ACK", "HANDLER"])
        self.assertNotIn("COMPLETE", self.events)
        self.channel.close.assert_called_once()

    def test_completion_denial_does_not_report_local_success(self):
        self.install_successful_guardian_exchange()
        self.client.complete_action = Mock(
            return_value=ExecutorGuardianDenial("complete-001", "ACTION_COMPLETION_UNVERIFIED")
        )
        result = self.runtime().dispatch(make_proposal())
        self.assertEqual(result.status, DispatchStatus.AUTHORITY_UNRESOLVED)
        self.assertEqual(result.rejection_code, "ACTION_COMPLETION_UNVERIFIED")
        self.assertEqual(self.handlers_called, [r"C:\safe\readme.txt"])
        self.channel.close.assert_called_once()

    def test_executor_runtime_rejects_mutating_registry(self):
        registry = OperationRegistry((
            OperationSpec(
                operation_id="files.write",
                schema_version=1,
                description="Write fixture",
                risk=OperationRisk.MUTATING,
                retry_policy=RetryPolicy.NEVER,
                requires_human_approval=True,
                max_timeout_ms=100,
                max_output_bytes=10,
                cancellation=CancellationContract(
                    CancellationMode.COOPERATIVE, 100, CancellationEscalation.NONE, ("fixture_boundary",)
                ),
                parameters=(),
            ),
        ))
        with self.assertRaisesRegex(ValueError, "READ_ONLY"):
            GuardianBoundExecutor(
                registry=registry,
                handlers={"files.write": lambda context, params: b""},
                guardian_client=self.client,
            )


if __name__ == "__main__":
    unittest.main()
