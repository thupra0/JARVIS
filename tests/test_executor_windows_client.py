from __future__ import annotations

import unittest
from unittest.mock import Mock, patch
from types import MappingProxyType

from executor.windows_client import (
    ExecutorGuardianClient,
    ExecutorGuardianClientError,
    ExecutorGuardianDenial,
    ExecutorGuardianGrant,
    ExecutorGuardianResult,
)
from guardian.windows_identity import (
    WindowsPipeServerIdentity,
    WindowsServicePeerExpectation,
    WindowsServicePeerIdentity,
)
from guardian.windows_ipc import GuardianExecutorChannel
from ipc.authenticated_protocol import AuthenticatedSession


EXPECTED = WindowsServicePeerExpectation(
    service_sid="S-1-5-80-1-2-3-4-5"
)
PIPE = r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor"


def envelope(kind, request_id, body):
    return MappingProxyType({
        "schema_version": 1,
        "message_type": kind,
        "request_id": request_id,
        "body": MappingProxyType(body),
    })


def make_channel(responses):
    server_identity = WindowsPipeServerIdentity(
        process_id=321,
        service_identity=WindowsServicePeerIdentity(
            user_sid=EXPECTED.service_sid,
            group_sids=frozenset({EXPECTED.service_sid}),
            restricted_sids=frozenset({EXPECTED.service_sid}),
        ),
    )
    channel = GuardianExecutorChannel(
        pipe_handle=123,
        session=AuthenticatedSession(
            key=b"K" * 32, session_id=b"S" * 16,
            local_id="executor", peer_id="guardian",
        ),
        peer_identity=server_identity,
    )
    channel.send_message = Mock()
    channel.receive_message = Mock(side_effect=list(responses))
    channel.close = Mock()
    return channel


class ExecutorGuardianClientTests(unittest.TestCase):
    def test_client_connects_only_to_verified_service_identity(self):
        channel = make_channel([])
        with patch(
            "executor.windows_client.connect_executor_to_guardian",
            return_value=channel,
        ) as connect:
            client = ExecutorGuardianClient(
                pipe_name=PIPE, expected_guardian=EXPECTED
            )
            client.connect()
        self.assertTrue(client.connected)
        connect.assert_called_once_with(
            PIPE, expected_guardian=EXPECTED, timeout_ms=5000
        )
        client.close()
        channel.close.assert_called_once()

    def test_client_sends_strict_proposal_and_parses_guardian_grant(self):
        response = envelope("ACTION_AUTHORIZED", "req-001", {
            "operation_id": "files.read",
            "capability": "C" * 48,
            "state_epoch": 7,
            "runtime_id": "runtime-1",
        })
        channel = make_channel([response])
        with patch(
            "executor.windows_client.connect_executor_to_guardian",
            return_value=channel,
        ):
            client = ExecutorGuardianClient(
                pipe_name=PIPE, expected_guardian=EXPECTED
            )
            client.connect()
            grant = client.authorize_read_only(
                request_id="req-001",
                operation_id="files.read",
                schema_version=1,
                timeout_ms=300,
                max_output_bytes=512,
                parameters={"path": r"C:\safe\report.txt"},
            )
        self.assertEqual(grant, ExecutorGuardianGrant(
            "req-001", "files.read", "C" * 48, 7, "runtime-1"
        ))
        sent = channel.send_message.call_args.args[0]
        self.assertEqual(sent["message_type"], "ACTION_AUTHORIZE")
        self.assertEqual(sent["body"]["parameters"]["path"], r"C:\safe\report.txt")

    def test_client_rejects_request_id_reuse_before_transport_send(self):
        channel = make_channel([
            envelope("ACTION_DENIED", "req-001", {"reason_code":"UNKNOWN_OPERATION"})
        ])
        with patch("executor.windows_client.connect_executor_to_guardian", return_value=channel):
            client = ExecutorGuardianClient(pipe_name=PIPE, expected_guardian=EXPECTED)
            client.connect()
            client.authorize_read_only(
                request_id="req-001", operation_id="files.read",
                schema_version=1, timeout_ms=300, max_output_bytes=512,
                parameters={},
            )
            with self.assertRaisesRegex(ExecutorGuardianClientError, "REQUEST_ID_REUSED"):
                client.authorize_read_only(
                    request_id="req-001", operation_id="files.read",
                    schema_version=1, timeout_ms=300, max_output_bytes=512,
                    parameters={},
                )
        self.assertEqual(channel.send_message.call_count, 1)

    def test_client_sends_only_the_capability_for_execution(self):
        denied = envelope("ACTION_DENIED", "req-002", {"reason_code":"ACTION_GATE_CLOSED"})
        channel = make_channel([
            envelope("ACTION_AUTHORIZED", "req-002", {
                "operation_id":"files.read", "capability":"D"*48,
                "state_epoch":9, "runtime_id":"runtime-2",
            }),
            denied,
        ])
        with patch("executor.windows_client.connect_executor_to_guardian", return_value=channel):
            client = ExecutorGuardianClient(pipe_name=PIPE, expected_guardian=EXPECTED)
            client.connect()
            grant = client.authorize_read_only(
                request_id="req-002", operation_id="files.read",
                schema_version=1, timeout_ms=300, max_output_bytes=512,
                parameters={"path":"C:\\report.txt"},
            )
            result = client.execute_authorized(grant)
        self.assertEqual(result, ExecutorGuardianDenial("req-002","ACTION_GATE_CLOSED"))
        sent = channel.send_message.call_args.args[0]
        self.assertEqual(sent["message_type"], "ACTION_EXECUTE")
        self.assertEqual(set(sent["body"]), {"capability"})

    def test_client_parses_guardian_read_only_result(self):
        grant_response = envelope("ACTION_AUTHORIZED", "req-003", {
            "operation_id":"files.read","capability":"E"*48,
            "state_epoch":10,"runtime_id":"runtime-3",
        })
        result_response = envelope("ACTION_RESULT", "req-003", {
            "status":"SUCCEEDED","operation_id":"files.read",
            "completion_proof":"SYNCHRONOUS_TERMINAL_HANDLER",
            "result":{"bytes":12},
        })
        channel = make_channel([grant_response,result_response])
        with patch("executor.windows_client.connect_executor_to_guardian", return_value=channel):
            client = ExecutorGuardianClient(pipe_name=PIPE, expected_guardian=EXPECTED)
            client.connect()
            grant = client.authorize_read_only(
                request_id="req-003", operation_id="files.read",
                schema_version=1, timeout_ms=300, max_output_bytes=512,
                parameters={},
            )
            result = client.execute_authorized(grant)
        self.assertEqual(result.status, "SUCCEEDED")
        self.assertEqual(result.result["bytes"], 12)

    def test_client_rejects_modified_capability_for_known_request(self):
        grant_response = envelope("ACTION_AUTHORIZED", "req-bound", {
            "operation_id":"files.read","capability":"G"*48,
            "state_epoch":2,"runtime_id":"runtime-1",
        })
        channel = make_channel([grant_response])
        with patch("executor.windows_client.connect_executor_to_guardian", return_value=channel):
            client = ExecutorGuardianClient(pipe_name=PIPE, expected_guardian=EXPECTED)
            client.connect()
            grant = client.authorize_read_only(
                request_id="req-bound",operation_id="files.read",
                schema_version=1,timeout_ms=300,max_output_bytes=512,
                parameters={},
            )
            forged = ExecutorGuardianGrant(
                grant.request_id,grant.operation_id,"H"*48,
                grant.state_epoch,grant.runtime_id,
            )
            with self.assertRaisesRegex(
                ExecutorGuardianClientError,"GRANT_BINDING_MISMATCH"
            ):
                client.execute_authorized(forged)
        channel.send_message.assert_called_once()

    def test_client_never_retries_a_one_use_grant_after_a_response(self):
        grant_response = envelope("ACTION_AUTHORIZED", "req-once", {
            "operation_id":"files.read","capability":"I"*48,
            "state_epoch":3,"runtime_id":"runtime-1",
        })
        denied = envelope("ACTION_DENIED","req-once",{"reason_code":"ACTION_GATE_CLOSED"})
        channel = make_channel([grant_response,denied])
        with patch("executor.windows_client.connect_executor_to_guardian", return_value=channel):
            client = ExecutorGuardianClient(pipe_name=PIPE, expected_guardian=EXPECTED)
            client.connect()
            grant = client.authorize_read_only(
                request_id="req-once",operation_id="files.read",
                schema_version=1,timeout_ms=300,max_output_bytes=512,
                parameters={},
            )
            client.execute_authorized(grant)
            with self.assertRaisesRegex(
                ExecutorGuardianClientError,"GRANT_NOT_ISSUED_BY_THIS_CLIENT"
            ):
                client.execute_authorized(grant)
        self.assertEqual(channel.send_message.call_count,2)

    def test_client_rejects_capability_from_another_connection(self):
        channel = make_channel([])
        with patch("executor.windows_client.connect_executor_to_guardian", return_value=channel):
            client = ExecutorGuardianClient(pipe_name=PIPE, expected_guardian=EXPECTED)
            client.connect()
            foreign = ExecutorGuardianGrant(
                "req-foreign","files.read","F"*48,1,"runtime-foreign"
            )
            with self.assertRaisesRegex(
                ExecutorGuardianClientError, "GRANT_NOT_ISSUED_BY_THIS_CLIENT"
            ):
                client.execute_authorized(foreign)
        channel.send_message.assert_not_called()

    def test_invalid_proposal_types_are_rejected_before_transport(self):
        channel = make_channel([])
        with patch("executor.windows_client.connect_executor_to_guardian", return_value=channel):
            client = ExecutorGuardianClient(pipe_name=PIPE, expected_guardian=EXPECTED)
            client.connect()
            invalid = (
                {"path": 1.0},
                {"Path": "C:\\secret"},
                {1: "C:\\secret"},
            )
            for parameters in invalid:
                with self.subTest(parameters=parameters):
                    with self.assertRaises(ValueError):
                        client.authorize_read_only(
                            request_id="req-"+str(len(invalid)),
                            operation_id="files.read", schema_version=1,
                            timeout_ms=300,max_output_bytes=512,
                            parameters=parameters,
                        )
        channel.send_message.assert_not_called()

    def test_transport_failure_closes_the_session_and_fails_closed(self):
        channel = make_channel([])
        channel.send_message.side_effect = OSError("broken pipe")
        with patch("executor.windows_client.connect_executor_to_guardian", return_value=channel):
            client = ExecutorGuardianClient(pipe_name=PIPE, expected_guardian=EXPECTED)
            client.connect()
            with self.assertRaisesRegex(ExecutorGuardianClientError, "GUARDIAN_TRANSPORT_FAILED"):
                client.authorize_read_only(
                    request_id="req-err",operation_id="files.read",
                    schema_version=1,timeout_ms=300,max_output_bytes=512,
                    parameters={},
                )
        channel.close.assert_called_once()
        self.assertFalse(client.connected)

    def test_denial_reason_is_checked(self):
        with self.assertRaises(ValueError):
            ExecutorGuardianDenial("req-1", "bad reason !")


if __name__ == "__main__":
    unittest.main()
