from __future__ import annotations

import hashlib
import queue
import threading
import time
import unittest
from unittest.mock import Mock, patch

from guardian.ipc_control import make_freeze_message, make_guardian_control_ack, parse_guardian_control_message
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
from ipc.multiplexer import DEFAULT_MAX_CONNECTION_LIFETIME_SECONDS


EXPECTED = WindowsServicePeerExpectation(service_sid="S-1-5-80-5-4-3-2-1")
PIPE = r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor"
KEY = b"K" * 32
SESSION = b"S" * 16


def envelope(kind, request_id, body):
    return {
        "schema_version": 1,
        "message_type": kind,
        "request_id": request_id,
        "body": body,
    }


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
            key=KEY, session_id=SESSION, local_id="executor", peer_id="guardian"
        ),
        peer_identity=server_identity,
    )
    channel.send_message = Mock()
    channel.receive_message = Mock(side_effect=list(responses))
    channel.close = Mock()
    return channel


def grant_response(request_id="req-001", capability="C" * 48):
    return envelope("ACTION_AUTHORIZED", request_id, {
        "operation_id": "files.read",
        "capability": capability,
        "state_epoch": 7,
        "runtime_id": "runtime-1",
    })


def start_response(request_id="req-001"):
    return envelope("ACTION_STARTED", request_id, {
        "operation_id": "files.read",
        "state_epoch": 7,
        "runtime_id": "runtime-1",
    })


def completed_response(request_id="req-001", output=b"hello"):
    return envelope("ACTION_COMPLETED", request_id, {
        "operation_id": "files.read",
        "status": "SUCCEEDED",
        "output_bytes": len(output),
        "output_sha256": hashlib.sha256(output).hexdigest(),
    })


class CompletionBindingTests(unittest.TestCase):
    def test_acknowledgement_for_a_different_receipt_is_rejected(self):
        sent = b"hello"
        for field, value in (
            ("status", "HANDLER_FAILED"),
            ("output_bytes", 999),
            ("output_sha256", "0" * 64),
        ):
            response = completed_response(output=sent)
            response["body"][field] = value
            channel = make_channel([grant_response(), start_response(), response])
            with patch(
                "executor.windows_client.connect_executor_to_guardian",
                return_value=channel,
            ):
                client = ExecutorGuardianClient(pipe_name=PIPE, expected_guardian=EXPECTED)
                client.connect()
            grant = client.authorize_read_only(
                request_id="req-001", operation_id="files.read", schema_version=1,
                timeout_ms=300, max_output_bytes=512, parameters={},
            )
            client.start_authorized(grant)
            with self.subTest(field=field):
                with self.assertRaises(ExecutorGuardianClientError) as caught:
                    client.complete_action(grant, status="SUCCEEDED", output=sent)
                self.assertEqual(
                    caught.exception.code, "GUARDIAN_COMPLETION_BINDING_MISMATCH"
                )
                self.assertFalse(client.connected)


def make_multiplexed_channel():
    channel = make_channel([])
    incoming = queue.Queue()
    outgoing = queue.Queue()
    stop = object()

    def receive_message(*, timeout_ms):
        try:
            item = incoming.get(timeout=timeout_ms / 1000)
        except queue.Empty:
            raise TimeoutError("test receive timeout")
        if item is stop:
            raise OSError("test channel closed")
        return item

    def send_message(message, *, timeout_ms):
        outgoing.put(dict(message))

    def close_channel():
        incoming.put(stop)

    channel.receive_message = receive_message
    channel.send_message = Mock(side_effect=send_message)
    channel.close = Mock(side_effect=close_channel)
    return channel, incoming, outgoing


class ExecutorGuardianClientTests(unittest.TestCase):
    def new_client(self, channel):
        with patch("executor.windows_client.connect_executor_to_guardian", return_value=channel):
            client = ExecutorGuardianClient(pipe_name=PIPE, expected_guardian=EXPECTED)
            client.connect()
        return client

    def authorize(self, client, request_id="req-001"):
        return client.authorize_read_only(
            request_id=request_id,
            operation_id="files.read",
            schema_version=1,
            timeout_ms=300,
            max_output_bytes=512,
            parameters={"path": r"C:\safe\report.txt"},
        )

    def test_duplex_multiplexer_dispatches_control_and_correlates_action_phases(self):
        channel, incoming, outgoing = make_multiplexed_channel()
        client = self.new_client(channel)
        handled = []
        def control_handler(message):
            request = parse_guardian_control_message(message)
            handled.append(request.message_type.value)
            return make_guardian_control_ack(
                request, accepted=True, reason_code="ACKNOWLEDGED"
            ).to_wire()
        client.set_control_handler(control_handler)
        self.assertEqual(
            client._multiplexer._max_connection_lifetime,
            DEFAULT_MAX_CONNECTION_LIFETIME_SECONDS,
        )
        incoming.put(make_freeze_message(
            request_id="freeze-client-test", runtime_id="runtime-1", epoch=7
        ).to_wire())
        deadline = time.monotonic() + 1
        while not handled and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertEqual(handled, ["CONTROL_FREEZE"])
        ack = outgoing.get(timeout=1)
        self.assertEqual(ack["message_type"], "CONTROL_FREEZE_ACK")

        def guardian_responder():
            authorize = outgoing.get(timeout=1)
            self.assertEqual(authorize["message_type"], "ACTION_AUTHORIZE")
            incoming.put(grant_response(authorize["request_id"]))
            execute = outgoing.get(timeout=1)
            self.assertEqual(execute["message_type"], "ACTION_EXECUTE")
            self.assertEqual(execute["request_id"], authorize["request_id"])
            incoming.put(start_response(execute["request_id"]))

        responder = threading.Thread(target=guardian_responder, daemon=True)
        responder.start()
        grant = self.authorize(client, request_id="duplex-action-1")
        started = client.start_authorized(grant)
        responder.join(1)
        self.assertFalse(responder.is_alive())
        self.assertEqual(started, ExecutorGuardianStart(
            "duplex-action-1", "files.read", 7, "runtime-1"
        ))
        client.close()
        channel.close.assert_called_once()

    def test_client_connects_only_to_verified_service_identity(self):
        channel = make_channel([])
        with patch(
            "executor.windows_client.connect_executor_to_guardian",
            return_value=channel,
        ) as connect:
            client = ExecutorGuardianClient(pipe_name=PIPE, expected_guardian=EXPECTED)
            client.connect()
        self.assertTrue(client.connected)
        connect.assert_called_once_with(
            PIPE, expected_guardian=EXPECTED, timeout_ms=5000,
            stop_event=client._stop_event,
        )
        client.close()
        channel.close.assert_called_once()

    def test_client_sends_strict_proposal_and_parses_guardian_grant(self):
        channel = make_channel([grant_response()])
        client = self.new_client(channel)
        grant = self.authorize(client)
        self.assertEqual(grant, ExecutorGuardianGrant(
            "req-001", "files.read", "C" * 48, 7, "runtime-1"
        ))
        sent = channel.send_message.call_args.args[0]
        self.assertEqual(sent["message_type"], "ACTION_AUTHORIZE")
        self.assertEqual(sent["body"]["parameters"]["path"], r"C:\safe\report.txt")

    def test_client_rejects_request_id_reuse_before_transport_send(self):
        channel = make_channel([
            envelope("ACTION_DENIED", "req-001", {"reason_code": "UNKNOWN_OPERATION"})
        ])
        client = self.new_client(channel)
        self.authorize(client)
        with self.assertRaisesRegex(ExecutorGuardianClientError, "REQUEST_ID_REUSED"):
            self.authorize(client)
        self.assertEqual(channel.send_message.call_count, 1)

    def test_start_sends_only_capability_and_waits_for_started_ack(self):
        channel = make_channel([grant_response(), start_response()])
        client = self.new_client(channel)
        grant = self.authorize(client)
        started = client.start_authorized(grant)
        self.assertEqual(started, ExecutorGuardianStart(
            "req-001", "files.read", 7, "runtime-1"
        ))
        sent = channel.send_message.call_args.args[0]
        self.assertEqual(sent["message_type"], "ACTION_EXECUTE")
        self.assertEqual(set(sent["body"]), {"capability"})
        self.assertEqual(sent["body"]["capability"], grant.capability)

    def test_start_grant_is_one_use(self):
        channel = make_channel([grant_response(), start_response()])
        client = self.new_client(channel)
        grant = self.authorize(client)
        client.start_authorized(grant)
        with self.assertRaisesRegex(ExecutorGuardianClientError, "GRANT_NOT_ISSUED_BY_THIS_CLIENT"):
            client.start_authorized(grant)
        self.assertEqual(channel.send_message.call_count, 2)

    def test_complete_sends_terminal_receipt_and_parses_ack(self):
        output = b"read-only output"
        channel = make_channel([grant_response(), start_response(), completed_response(output=output)])
        client = self.new_client(channel)
        grant = self.authorize(client)
        client.start_authorized(grant)
        completion = client.complete_action(grant, status="SUCCEEDED", output=output)
        self.assertEqual(completion, ExecutorGuardianCompletion(
            "req-001", "files.read", "SUCCEEDED", len(output),
            hashlib.sha256(output).hexdigest(),
        ))
        sent = channel.send_message.call_args.args[0]
        self.assertEqual(sent["message_type"], "ACTION_COMPLETE")
        self.assertEqual(sent["body"]["output_sha256"], hashlib.sha256(output).hexdigest())
        self.assertEqual(sent["body"]["output_bytes"], len(output))

    def test_completion_receipt_is_not_retried_after_ack(self):
        output = b"one-time"
        channel = make_channel([
            grant_response(), start_response(), completed_response(output=output)
        ])
        client = self.new_client(channel)
        grant = self.authorize(client)
        client.start_authorized(grant)
        client.complete_action(grant, status="SUCCEEDED", output=output)
        with self.assertRaisesRegex(ExecutorGuardianClientError, "GRANT_NOT_STARTED_BY_THIS_CLIENT"):
            client.complete_action(grant, status="SUCCEEDED", output=output)
        self.assertEqual(channel.send_message.call_count, 3)

    def test_abort_sends_only_unused_capability(self):
        channel = make_channel([
            grant_response(),
            envelope("ACTION_ABORTED", "req-001", {"operation_id": "files.read"}),
        ])
        client = self.new_client(channel)
        grant = self.authorize(client)
        aborted = client.abort_action(grant)
        self.assertEqual(aborted, ExecutorGuardianAbort("req-001", "files.read"))
        sent = channel.send_message.call_args.args[0]
        self.assertEqual(sent["message_type"], "ACTION_ABORT")
        self.assertEqual(set(sent["body"]), {"capability"})

    def test_lost_started_ack_closes_channel_and_does_not_retry(self):
        channel = make_channel([grant_response()])
        channel.receive_message.side_effect = [
            grant_response(),
            TimeoutError("lost ACTION_STARTED"),
        ]
        client = self.new_client(channel)
        grant = self.authorize(client)
        with self.assertRaisesRegex(ExecutorGuardianClientError, "GUARDIAN_TRANSPORT_FAILED"):
            client.start_authorized(grant)
        self.assertFalse(client.connected)
        channel.close.assert_called_once()
        self.assertEqual(channel.send_message.call_count, 2)

    def test_lost_completion_ack_closes_channel_and_does_not_retry(self):
        channel = make_channel([grant_response(), start_response()])
        channel.receive_message.side_effect = [
            grant_response(),
            start_response(),
            TimeoutError("lost ACTION_COMPLETED"),
        ]
        client = self.new_client(channel)
        grant = self.authorize(client)
        client.start_authorized(grant)
        with self.assertRaisesRegex(ExecutorGuardianClientError, "GUARDIAN_TRANSPORT_FAILED"):
            client.complete_action(grant, status="SUCCEEDED", output=b"x")
        self.assertFalse(client.connected)
        channel.close.assert_called_once()
        self.assertEqual(channel.send_message.call_count, 3)

    def test_client_rejects_foreign_grant(self):
        channel = make_channel([])
        client = self.new_client(channel)
        foreign = ExecutorGuardianGrant(
            "foreign-001", "files.read", "F" * 48, 1, "runtime-foreign"
        )
        with self.assertRaisesRegex(
            ExecutorGuardianClientError, "GRANT_NOT_ISSUED_BY_THIS_CLIENT"
        ):
            client.start_authorized(foreign)
        channel.send_message.assert_not_called()

    def test_invalid_proposal_types_are_rejected_before_transport(self):
        channel = make_channel([])
        client = self.new_client(channel)
        invalid = ({"path": 1.0}, {"Path": "C:\secret"}, {1: "C:\secret"})
        for parameters in invalid:
            with self.subTest(parameters=parameters):
                with self.assertRaises(ValueError):
                    client.authorize_read_only(
                        request_id="req-invalid",
                        operation_id="files.read",
                        schema_version=1,
                        timeout_ms=300,
                        max_output_bytes=512,
                        parameters=parameters,
                    )
        channel.send_message.assert_not_called()

    def test_completion_rejects_non_bytes_and_unknown_status_before_transport(self):
        channel = make_channel([grant_response(), start_response()])
        client = self.new_client(channel)
        grant = self.authorize(client)
        client.start_authorized(grant)
        with self.assertRaises(TypeError):
            client.complete_action(grant, status="SUCCEEDED", output="not bytes")
        with self.assertRaises(ValueError):
            client.complete_action(grant, status="UNKNOWN", output=b"x")
        self.assertEqual(channel.send_message.call_count, 2)

    def test_abort_cannot_be_replayed(self):
        channel = make_channel([
            grant_response(),
            envelope("ACTION_ABORTED", "req-001", {"operation_id": "files.read"}),
        ])
        client = self.new_client(channel)
        grant = self.authorize(client)
        client.abort_action(grant)
        with self.assertRaisesRegex(ExecutorGuardianClientError, "GRANT_NOT_ISSUED_BY_THIS_CLIENT"):
            client.abort_action(grant)
        self.assertEqual(channel.send_message.call_count, 2)

    def test_transport_failure_closes_session(self):
        channel = make_channel([])
        channel.send_message.side_effect = OSError("broken pipe")
        client = self.new_client(channel)
        with self.assertRaisesRegex(ExecutorGuardianClientError, "GUARDIAN_TRANSPORT_FAILED"):
            self.authorize(client)
        channel.close.assert_called_once()
        self.assertFalse(client.connected)
        self.assertTrue(client._stop_event.is_set())

    def test_client_close_signals_its_channel_stop_event(self):
        channel = make_channel([])
        with patch(
            "executor.windows_client.connect_executor_to_guardian",
            return_value=channel,
        ) as connect:
            client = ExecutorGuardianClient(
                pipe_name=PIPE, expected_guardian=EXPECTED
            )
            client.connect()
        self.assertIs(connect.call_args.kwargs["stop_event"], client._stop_event)
        self.assertFalse(client._stop_event.is_set())
        client.close()
        self.assertTrue(client._stop_event.is_set())
        channel.close.assert_called_once()

    def test_close_interrupts_client_connection_setup(self):
        entered = threading.Event()
        results = []
        client = ExecutorGuardianClient(
            pipe_name=PIPE, expected_guardian=EXPECTED
        )

        def blocked_connect(_pipe_name, *, stop_event, **_kwargs):
            entered.set()
            self.assertTrue(stop_event.wait(1))
            raise OSError("connection setup cancelled")

        def connect():
            try:
                client.connect()
            except ExecutorGuardianClientError as exc:
                results.append(str(exc))

        with patch(
            "executor.windows_client.connect_executor_to_guardian",
            side_effect=blocked_connect,
        ):
            worker = threading.Thread(target=connect)
            worker.start()
            self.assertTrue(entered.wait(1))
            client.close()
            worker.join(2)

        self.assertFalse(worker.is_alive())
        self.assertTrue(client._stop_event.is_set())
        self.assertEqual(results, ["CLIENT_CLOSED"])
        self.assertFalse(client.connected)

    def test_denial_reason_is_checked(self):
        with self.assertRaises(ValueError):
            ExecutorGuardianDenial("req-1", "bad reason !")


if __name__ == "__main__":
    unittest.main()
