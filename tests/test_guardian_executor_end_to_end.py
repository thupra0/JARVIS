from __future__ import annotations

import unittest
from unittest.mock import Mock, patch

from executor.windows_client import (
    ExecutorGuardianClient,
    ExecutorGuardianDenial,
    ExecutorGuardianGrant,
    ExecutorGuardianResult,
)
from guardian.windows_identity import (
    WindowsPipeServerIdentity,
    WindowsServicePeerIdentity,
    WindowsServicePeerExpectation,
)
from guardian.windows_ipc import GuardianExecutorChannel
from ipc.authenticated_protocol import AuthenticatedSession
from tests.test_guardian_action_gateway import (
    GuardianActionGatewayTests,
    KEY,
    SESSION,
)


EXPECTED_GUARDIAN = WindowsServicePeerExpectation(
    service_sid="S-1-5-80-5-4-3-2-1"
)


class GuardianExecutorEndToEndTests(GuardianActionGatewayTests):
    """Join Executor client, directional HMAC sessions, Gateway and Controller."""

    def setUp(self):
        super().setUp()
        self.client_session = AuthenticatedSession(
            key=KEY,
            session_id=SESSION,
            local_id="executor",
            peer_id="guardian",
        )
        service_identity = WindowsPipeServerIdentity(
            process_id=777,
            service_identity=WindowsServicePeerIdentity(
                user_sid=EXPECTED_GUARDIAN.service_sid,
                group_sids=frozenset({EXPECTED_GUARDIAN.service_sid}),
                restricted_sids=frozenset({EXPECTED_GUARDIAN.service_sid}),
            ),
        )
        self.client_channel = GuardianExecutorChannel(
            pipe_handle=456,
            session=self.client_session,
            peer_identity=service_identity,
        )
        self.client_channel.close = Mock()
        self._pending_response = None

        def send_from_executor(message, *, timeout_ms=5000):
            # Encode/decode using the real directional HMAC framing. The
            # in-memory bridge substitutes only for the Windows pipe bytes.
            decoded = self.channel.session.decode(
                self.client_session.encode(message)
            )
            response = self.gateway.handle_message(self.channel, decoded)
            self._pending_response = self.client_session.decode(
                self.channel.session.encode(response)
            )

        def receive_for_executor(*, timeout_ms=5000):
            if self._pending_response is None:
                raise RuntimeError("no Guardian response is available")
            response = self._pending_response
            self._pending_response = None
            return response

        self.client_channel.send_message = send_from_executor
        self.client_channel.receive_message = receive_for_executor

        self.client = ExecutorGuardianClient(
            pipe_name=r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
            expected_guardian=EXPECTED_GUARDIAN,
        )
        with patch(
            "executor.windows_client.connect_executor_to_guardian",
            return_value=self.client_channel,
        ) as connect:
            self.client.connect()
        connect.assert_called_once_with(
            r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
            expected_guardian=EXPECTED_GUARDIAN,
            timeout_ms=5000,
        )

    def tearDown(self):
        self.client.close()
        super().tearDown()

    def authorize_remote(self, request_id="e2e-001"):
        return self.client.authorize_read_only(
            request_id=request_id,
            operation_id="files.read",
            schema_version=1,
            timeout_ms=500,
            max_output_bytes=512,
            parameters={"path": r"C:\safe\readme.txt"},
        )

    def test_authenticated_executor_request_crosses_guardian_before_handler(self):
        grant = self.authorize_remote()
        self.assertIsInstance(grant, ExecutorGuardianGrant)
        self.assertEqual(self.calls, [])

        result = self.client.execute_authorized(grant)

        self.assertIsInstance(result, ExecutorGuardianResult)
        self.assertEqual(result.status, "SUCCEEDED")
        self.assertEqual(result.operation_id, "files.read")
        self.assertEqual(result.result["characters"], len(r"C:\safe\readme.txt"))
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(
            self.controller._action_registry.in_flight_action_ids(),
            frozenset(),
        )

    def test_freeze_between_authorize_and_execute_has_zero_handler_calls(self):
        grant = self.authorize_remote("e2e-freeze")
        self.assertIsInstance(grant, ExecutorGuardianGrant)
        self.controller.freeze()

        denied = self.client.execute_authorized(grant)

        self.assertEqual(denied, ExecutorGuardianDenial(
            "e2e-freeze", "ACTION_GATE_CLOSED"
        ))
        self.assertEqual(self.calls, [])
        self.assertEqual(
            self.controller._action_registry.in_flight_action_ids(),
            frozenset(),
        )

    def test_unknown_operation_is_denied_over_authenticated_channel(self):
        denied = self.client.authorize_read_only(
            request_id="e2e-unknown",
            operation_id="process.launch",
            schema_version=1,
            timeout_ms=500,
            max_output_bytes=512,
            parameters={},
        )
        self.assertEqual(denied, ExecutorGuardianDenial(
            "e2e-unknown", "UNKNOWN_OPERATION"
        ))
        self.assertEqual(self.calls, [])

    def test_client_replay_is_rejected_without_second_gateway_call(self):
        grant = self.authorize_remote("e2e-once")
        self.assertIsInstance(grant, ExecutorGuardianGrant)
        first = self.client.execute_authorized(grant)
        self.assertIsInstance(first, ExecutorGuardianResult)
        with self.assertRaisesRegex(Exception, "GRANT_NOT_ISSUED_BY_THIS_CLIENT"):
            self.client.execute_authorized(grant)
        self.assertEqual(len(self.calls), 1)


if __name__ == "__main__":
    unittest.main()
