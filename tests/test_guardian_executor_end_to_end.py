from __future__ import annotations

import threading
import unittest
from unittest.mock import Mock, patch

from executor.dispatcher import DispatchStatus
from executor.guardian_runtime import GuardianBoundExecutor
from executor.registry import (
    OperationProposal,
    OperationRegistry,
    OperationRisk,
    OperationSpec,
    ParameterKind,
    ParameterRule,
    RetryPolicy,
)
from executor.windows_client import (
    ExecutorGuardianClient,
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
from tests.test_guardian_action_gateway import GuardianActionGatewayTests, KEY, SESSION, request_message


EXPECTED_GUARDIAN = WindowsServicePeerExpectation(service_sid="S-1-5-80-5-4-3-2-1")
PIPE = r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor"


class GuardianExecutorEndToEndTests(GuardianActionGatewayTests):
    """Join Executor client, directional HMAC sessions, Guardian gate and local handler."""

    def setUp(self):
        super().setUp()
        self.client_session = AuthenticatedSession(
            key=KEY, session_id=SESSION, local_id="executor", peer_id="guardian"
        )
        service_identity = WindowsPipeServerIdentity(
            process_id=777,
            service_identity=WindowsServicePeerIdentity(
                user_sid=EXPECTED_GUARDIAN.service_sid,
                group_sids=frozenset({EXPECTED_GUARDIAN.service_sid}),
                restricted_sids=frozenset({EXPECTED_GUARDIAN.service_sid}),
            ),
        )
        self._pending_response = None
        self._last_message_type = None
        self._lose_response_for = None
        self._sent_message_types = []
        self.client_channel = GuardianExecutorChannel(
            pipe_handle=456,
            session=self.client_session,
            peer_identity=service_identity,
        )

        def send_from_executor(message, *, timeout_ms=5000):
            kind = message["message_type"]
            self._last_message_type = kind
            self._sent_message_types.append(kind)
            decoded = self.channel.session.decode(self.client_session.encode(message))
            response = self.gateway.handle_message(self.channel, decoded)
            self._pending_response = self.client_session.decode(
                self.channel.session.encode(response)
            )

        def receive_for_executor(*, timeout_ms=5000):
            if self._pending_response is None:
                raise RuntimeError("no Guardian response is available")
            response = self._pending_response
            self._pending_response = None
            if self._last_message_type == self._lose_response_for:
                raise TimeoutError("injected lost Guardian response")
            return response

        def close_client_channel():
            self.gateway.drop_connection(self.connection)

        self.client_channel.send_message = send_from_executor
        self.client_channel.receive_message = receive_for_executor
        self.client_channel.close = Mock(side_effect=close_client_channel)
        self.client = ExecutorGuardianClient(
            pipe_name=PIPE,
            expected_guardian=EXPECTED_GUARDIAN,
        )
        with patch(
            "executor.windows_client.connect_executor_to_guardian",
            return_value=self.client_channel,
        ) as connect:
            self.client.connect()
        connect.assert_called_once_with(
            PIPE, expected_guardian=EXPECTED_GUARDIAN, timeout_ms=5000
        )

        self.handler_calls = []
        executor_registry = OperationRegistry((
            OperationSpec(
                operation_id="files.read",
                schema_version=1,
                description="Read a bounded text fixture",
                risk=OperationRisk.READ_ONLY,
                retry_policy=RetryPolicy.IDEMPOTENT,
                requires_human_approval=False,
                max_timeout_ms=1000,
                max_output_bytes=512,
                parameters=(
                    ParameterRule("path", ParameterKind.STRING, min_length=1, max_length=128),
                ),
            ),
        ))

        def read_handler(context, parameters):
            context.checkpoint()
            self.handler_calls.append(parameters["path"])
            return ("read:" + parameters["path"]).encode("utf-8")

        self.runtime = GuardianBoundExecutor(
            registry=executor_registry,
            handlers={"files.read": read_handler},
            guardian_client=self.client,
        )

    def tearDown(self):
        self.client.close()
        super().tearDown()

    def proposal(self, request_id="ignored"):
        return OperationProposal(
            "files.read",
            1,
            {"path": r"C:\safe\readme.txt"},
            500,
            512,
        )

    def test_authenticated_executor_runs_local_handler_only_after_guardian_started(self):
        result = self.runtime.dispatch(self.proposal())
        self.assertEqual(result.status, DispatchStatus.SUCCEEDED)
        self.assertEqual(result.output, b"read:C:\\safe\\readme.txt")
        self.assertEqual(self.handler_calls, [r"C:\safe\readme.txt"])
        self.assertIn("ACTION_EXECUTE", self._sent_message_types)
        self.assertIn("ACTION_COMPLETE", self._sent_message_types)
        self.assertEqual(self.gateway.in_flight_request_ids, frozenset())
        self.assertEqual(self.controller._action_registry.in_flight_action_ids(), frozenset())

    def test_freeze_after_authorize_denies_start_before_handler(self):
        grant = self.client.authorize_read_only(
            request_id="e2e-freeze",
            operation_id="files.read",
            schema_version=1,
            timeout_ms=500,
            max_output_bytes=512,
            parameters={"path": r"C:\safe\readme.txt"},
        )
        self.assertIsInstance(grant, ExecutorGuardianGrant)
        self.controller.freeze()
        start = self.client.start_authorized(grant)
        self.assertEqual(start, ExecutorGuardianDenial("e2e-freeze", "ACTION_GATE_CLOSED"))
        self.assertEqual(self.handler_calls, [])
        self.assertEqual(self.controller._action_registry.in_flight_action_ids(), frozenset())

    def test_freeze_racing_consumed_capability_before_started_denies_without_handler(self):
        """A freeze between capability consumption and STARTED must be side-effect free."""
        entered_start = threading.Event()
        release_start = threading.Event()
        original_start = self.controller.start_authorized_action
        results = []

        def pause_before_start_commit(**kwargs):
            entered_start.set()
            if not release_start.wait(timeout=3):
                raise TimeoutError("test did not release the start barrier")
            return original_start(**kwargs)

        self.controller.start_authorized_action = pause_before_start_commit
        worker = threading.Thread(
            target=lambda: results.append(self.runtime.dispatch(self.proposal())),
            daemon=True,
        )
        worker.start()
        self.assertTrue(
            entered_start.wait(timeout=3),
            "Executor never reached Guardian's serialized STARTED boundary",
        )
        frozen = self.controller.freeze()
        self.assertTrue(frozen.applied, frozen.reason_code)
        release_start.set()
        worker.join(timeout=3)

        self.assertFalse(worker.is_alive(), "dispatch remained blocked after release")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].status, DispatchStatus.DENIED)
        self.assertEqual(self.handler_calls, [])
        self.assertEqual(self.gateway.in_flight_request_ids, frozenset())
        self.assertEqual(self.gateway.unresolved_request_ids, frozenset())
        self.assertEqual(self.controller._action_registry.in_flight_action_ids(), frozenset())
        self.assertEqual(self.controller.snapshot().state.value, "FROZEN")

    def test_unknown_operation_is_denied_over_authenticated_channel(self):
        denied = self.client.authorize_read_only(
            request_id="e2e-unknown",
            operation_id="process.launch",
            schema_version=1,
            timeout_ms=500,
            max_output_bytes=512,
            parameters={},
        )
        self.assertEqual(denied, ExecutorGuardianDenial("e2e-unknown", "UNKNOWN_OPERATION"))
        self.assertEqual(self.handler_calls, [])

    def test_lost_started_response_never_runs_handler_and_keeps_action_inflight(self):
        self._lose_response_for = "ACTION_EXECUTE"
        result = self.runtime.dispatch(self.proposal())
        self.assertEqual(result.status, DispatchStatus.AUTHORITY_UNRESOLVED)
        self.assertEqual(self.handler_calls, [])
        self.assertEqual(len(self.gateway.in_flight_request_ids), 1)
        self.assertEqual(len(self.controller._action_registry.in_flight_action_ids()), 1)
        self.assertFalse(self.client.connected)

    def test_lost_completion_response_is_not_retried(self):
        self._lose_response_for = "ACTION_COMPLETE"
        result = self.runtime.dispatch(self.proposal())
        self.assertEqual(result.status, DispatchStatus.AUTHORITY_UNRESOLVED)
        self.assertEqual(self.handler_calls, [r"C:\safe\readme.txt"])
        self.assertEqual(self._sent_message_types.count("ACTION_COMPLETE"), 1)
        # Guardian processed the completion before its response was dropped.
        self.assertEqual(self.gateway.in_flight_request_ids, frozenset())
        self.assertEqual(self.controller._action_registry.in_flight_action_ids(), frozenset())
        self.assertFalse(self.client.connected)


if __name__ == "__main__":
    unittest.main()
