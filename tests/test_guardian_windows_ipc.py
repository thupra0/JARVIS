from __future__ import annotations

import time
import threading
import unittest
from dataclasses import replace
from unittest.mock import patch

from guardian.contracts import AuthenticatedExecutorConnection
from guardian.windows_identity import (
    PIPE_HELLO,
    WindowsPipePeerIdentity,
    WindowsPipePeerExpectation,
    WindowsPipeServerIdentity,
    WindowsServicePeerIdentity,
    WindowsServicePeerExpectation,
)
from guardian.windows_ipc import (
    GuardianExecutorChannel,
    GuardianIpcHandshakeRejected,
    accept_guardian_executor_channel,
    connect_executor_to_guardian,
    _executor_principal_id,
)
from ipc.authenticated_protocol import AuthenticatedFrameRejected, AuthenticatedSession
from ipc.protocol import decode_frame


KEY = b"K" * 32
SESSION = b"S" * 16
CONNECTION = "0123456789abcdef0123456789abcdef"
EXECUTOR_EXPECTATION = WindowsPipePeerExpectation(
    user_sid="S-1-5-80-1-2-3-4-5",
    appcontainer_sid="S-1-15-2-10-20-30",
    process_id=567,
    process_creation_time_100ns=123456789,
)
EXECUTOR_IDENTITY = WindowsPipePeerIdentity(
    user_sid=EXECUTOR_EXPECTATION.user_sid,
    appcontainer_sid=EXECUTOR_EXPECTATION.appcontainer_sid,
    integrity_rid=0x1000,
    is_appcontainer=True,
    process_id=567,
    process_creation_time_100ns=123456789,
)
GUARDIAN_EXPECTATION = WindowsServicePeerExpectation(
    service_sid="S-1-5-80-5-4-3-2-1"
)
GUARDIAN_IDENTITY = WindowsPipeServerIdentity(
    process_id=321,
    service_identity=WindowsServicePeerIdentity(
        user_sid=GUARDIAN_EXPECTATION.service_sid,
        group_sids=frozenset({GUARDIAN_EXPECTATION.service_sid}),
        restricted_sids=frozenset({GUARDIAN_EXPECTATION.service_sid}),
    ),
)


def message(session, message_type, request_id, body):
    return session.encode({
        "schema_version": 1,
        "message_type": message_type,
        "request_id": request_id,
        "body": body,
    })


class GuardianWindowsIpcTests(unittest.TestCase):
    def test_server_creates_executor_connection_only_after_os_auth_and_hmac_proof(self):
        client = AuthenticatedSession(
            key=KEY, session_id=SESSION, local_id="executor", peer_id="guardian"
        )
        ready = message(
            client, "SESSION_READY", "session-ready",
            {"protocol_version": 1, "connection_id": CONNECTION},
        )
        writes = []

        with (
            patch("guardian.windows_ipc.connect_guardian_named_pipe") as connect,
            patch(
                "guardian.windows_ipc.receive_guardian_hello_and_verify",
                return_value=EXECUTOR_IDENTITY,
            ) as authenticate,
            patch("guardian.windows_ipc.secrets.token_hex", return_value=CONNECTION),
            patch("guardian.windows_ipc.secrets.token_bytes", side_effect=[KEY, SESSION]),
            patch("guardian.windows_ipc.read_guardian_pipe_message", return_value=ready),
            patch(
                "guardian.windows_ipc.write_guardian_pipe_message",
                side_effect=lambda handle, frame, timeout_ms: writes.append(frame),
            ),
            patch("guardian.windows_ipc.close_guardian_named_pipe") as close,
        ):
            channel = accept_guardian_executor_channel(
                123, expected_executor=EXECUTOR_EXPECTATION
            )

        self.assertIsInstance(channel.executor_connection, AuthenticatedExecutorConnection)
        self.assertEqual(channel.executor_connection.principal_id, _executor_principal_id(EXECUTOR_IDENTITY))
        self.assertEqual(channel.executor_connection.connection_id, CONNECTION)
        self.assertGreater(
            channel.executor_connection.expires_at_monotonic, time.monotonic()
        )
        self.assertLessEqual(
            channel.executor_connection.expires_at_monotonic,
            time.monotonic() + 3600,
        )
        self.assertEqual(channel.peer_identity, EXECUTOR_IDENTITY)
        connect.assert_called_once()
        authenticate.assert_called_once_with(
            123, EXECUTOR_EXPECTATION, timeout_ms=5000
        )
        self.assertEqual(len(writes), 2)
        bootstrap = decode_frame(writes[0])
        self.assertEqual(bootstrap["message_type"], "SESSION_BOOTSTRAP")
        self.assertEqual(bootstrap["body"]["key_hex"], KEY.hex())
        client_session = AuthenticatedSession(
            key=KEY, session_id=SESSION, local_id="executor", peer_id="guardian"
        )
        accepted = client_session.decode(writes[1])
        self.assertEqual(accepted["message_type"], "SESSION_ACCEPTED")
        close.assert_not_called()
        with patch("guardian.windows_ipc.close_guardian_named_pipe") as close:
            channel.close()
            close.assert_called_once_with(123)

    def test_executor_principal_binds_role_sids_integrity_and_process_instance(self):
        baseline = _executor_principal_id(EXECUTOR_IDENTITY)
        self.assertTrue(baseline.startswith("executor:v1:"))
        self.assertEqual(len(baseline), len("executor:v1:") + 64)
        self.assertEqual(_executor_principal_id(EXECUTOR_IDENTITY), baseline)

        altered_identities = (
            replace(EXECUTOR_IDENTITY, user_sid="S-1-5-80-9-8-7-6-5"),
            replace(EXECUTOR_IDENTITY, appcontainer_sid="S-1-15-2-90-80-70"),
            replace(EXECUTOR_IDENTITY, integrity_rid=0x2000),
            replace(EXECUTOR_IDENTITY, is_appcontainer=False),
            replace(EXECUTOR_IDENTITY, process_id=568),
            replace(EXECUTOR_IDENTITY, process_creation_time_100ns=123456790),
            replace(EXECUTOR_IDENTITY, session_id=4),
        )
        for identity in altered_identities:
            with self.subTest(identity=identity):
                self.assertNotEqual(_executor_principal_id(identity), baseline)

        missing_process_instance = replace(
            EXECUTOR_IDENTITY,
            process_id=None,
            process_creation_time_100ns=None,
        )
        with self.assertRaisesRegex(
            GuardianIpcHandshakeRejected, "PROCESS_INSTANCE_IDENTITY_MISSING"
        ):
            _executor_principal_id(missing_process_instance)

    def test_server_forwards_os_process_admission_hook_before_bootstrap(self):
        admission = object()
        ready = message(
            AuthenticatedSession(
                key=KEY, session_id=SESSION,
                local_id="executor", peer_id="guardian"
            ),
            "SESSION_READY",
            "session-ready",
            {"protocol_version": 1, "connection_id": CONNECTION},
        )
        with (
            patch("guardian.windows_ipc.connect_guardian_named_pipe"),
            patch(
                "guardian.windows_ipc.receive_guardian_hello_and_verify",
                return_value=EXECUTOR_IDENTITY,
            ) as authenticate,
            patch("guardian.windows_ipc.secrets.token_hex", return_value=CONNECTION),
            patch("guardian.windows_ipc.secrets.token_bytes", side_effect=[KEY, SESSION]),
            patch("guardian.windows_ipc.read_guardian_pipe_message", return_value=ready),
            patch("guardian.windows_ipc.write_guardian_pipe_message"),
            patch("guardian.windows_ipc.close_guardian_named_pipe"),
        ):
            accept_guardian_executor_channel(
                123,
                expected_executor=EXECUTOR_EXPECTATION,
                preflight_admission=admission,
            )
        authenticate.assert_called_once_with(
            123,
            EXECUTOR_EXPECTATION,
            timeout_ms=5000,
            preflight_admission=admission,
        )

    def test_server_does_not_bootstrap_or_construct_identity_when_os_auth_fails(self):
        with (
            patch("guardian.windows_ipc.connect_guardian_named_pipe"),
            patch(
                "guardian.windows_ipc.receive_guardian_hello_and_verify",
                side_effect=RuntimeError("peer rejected"),
            ),
            patch("guardian.windows_ipc.write_guardian_pipe_message") as write,
            patch("guardian.windows_ipc.close_guardian_named_pipe") as close,
        ):
            with self.assertRaisesRegex(RuntimeError, "peer rejected"):
                accept_guardian_executor_channel(
                    123, expected_executor=EXECUTOR_EXPECTATION
                )
        write.assert_not_called()
        close.assert_called_once_with(123)

    def test_server_rejects_wrong_connection_proof_and_closes_pipe(self):
        wrong_client = AuthenticatedSession(
            key=b"Z" * 32, session_id=SESSION,
            local_id="executor", peer_id="guardian"
        )
        wrong_ready = message(
            wrong_client, "SESSION_READY", "session-ready",
            {"protocol_version": 1, "connection_id": CONNECTION},
        )
        with (
            patch("guardian.windows_ipc.connect_guardian_named_pipe"),
            patch(
                "guardian.windows_ipc.receive_guardian_hello_and_verify",
                return_value=EXECUTOR_IDENTITY,
            ),
            patch("guardian.windows_ipc.secrets.token_hex", return_value=CONNECTION),
            patch("guardian.windows_ipc.secrets.token_bytes", side_effect=[KEY, SESSION]),
            patch("guardian.windows_ipc.read_guardian_pipe_message", return_value=wrong_ready),
            patch("guardian.windows_ipc.write_guardian_pipe_message") as write,
            patch("guardian.windows_ipc.close_guardian_named_pipe") as close,
        ):
            with self.assertRaises(AuthenticatedFrameRejected):
                accept_guardian_executor_channel(
                    123, expected_executor=EXECUTOR_EXPECTATION
                )
        self.assertEqual(write.call_count, 1)  # bootstrap only; no SESSION_ACCEPTED
        close.assert_called_once_with(123)

    def test_client_authenticates_server_before_sending_hello(self):
        with (
            patch(
                "guardian.windows_ipc.open_verified_guardian_named_pipe_client",
                side_effect=RuntimeError("server identity mismatch"),
            ) as open_client,
            patch("guardian.windows_ipc.write_guardian_pipe_message") as write,
        ):
            with self.assertRaisesRegex(RuntimeError, "server identity mismatch"):
                connect_executor_to_guardian(
                    r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
                    expected_guardian=GUARDIAN_EXPECTATION,
                )
        open_client.assert_called_once()
        write.assert_not_called()

    def test_client_bootstraps_only_after_server_verification_and_hmac_acceptance(self):
        server = AuthenticatedSession(
            key=KEY, session_id=SESSION, local_id="guardian", peer_id="executor"
        )
        bootstrap = {
            "schema_version": 1,
            "message_type": "SESSION_BOOTSTRAP",
            "request_id": "session-bootstrap",
            "body": {
                "protocol_version": 1,
                "connection_id": CONNECTION,
                "key_hex": KEY.hex(),
                "session_id_hex": SESSION.hex(),
            },
        }
        accepted = message(
            server, "SESSION_ACCEPTED", "session-accepted",
            {"protocol_version": 1, "connection_id": CONNECTION},
        )
        writes = []
        stop_event = threading.Event()

        with (
            patch(
                "guardian.windows_ipc.open_verified_guardian_named_pipe_client",
                return_value=(456, GUARDIAN_IDENTITY),
            ) as open_client,
            patch("guardian.windows_ipc.set_guardian_pipe_message_mode") as set_mode,
            patch("guardian.windows_ipc.write_guardian_pipe_message",
                  side_effect=lambda handle, frame, **kwargs: writes.append((frame, kwargs))),
            patch("guardian.windows_ipc.read_guardian_pipe_message",
                  side_effect=[__import__("ipc.protocol", fromlist=["encode_frame"]).encode_frame(bootstrap), accepted]) as read,
            patch("guardian.windows_ipc.close_guardian_named_pipe") as close,
        ):
            channel = connect_executor_to_guardian(
                r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
                expected_guardian=GUARDIAN_EXPECTATION,
                stop_event=stop_event,
            )

        open_client.assert_called_once_with(
            r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
            expected_server=GUARDIAN_EXPECTATION, timeout_ms=5000,
            stop_event=stop_event,
        )
        self.assertEqual(len(read.call_args_list), 2)
        self.assertTrue(all(
            call.kwargs["disconnect_on_error"] is False
            and call.kwargs["stop_event"] is stop_event
            for call in read.call_args_list
        ))
        set_mode.assert_called_once_with(456)
        self.assertEqual(writes[0][0], PIPE_HELLO)
        client_ready = server.decode(writes[1][0])
        self.assertEqual(client_ready["message_type"], "SESSION_READY")
        self.assertIsNone(channel.executor_connection)
        self.assertIs(channel.stop_event, stop_event)
        self.assertEqual(channel.peer_identity, GUARDIAN_IDENTITY)
        self.assertTrue(all(
            call[1]["disconnect_on_error"] is False
            and call[1]["stop_event"] is stop_event
            for call in writes
        ))
        self.assertIs(channel.stop_event, stop_event)

        close.assert_not_called()
        with patch("guardian.windows_ipc.close_guardian_named_pipe") as close:
            channel.close()
            close.assert_called_once_with(456)


    def test_server_handshake_propagates_service_stop_event(self):
        stop_event = threading.Event()
        client = AuthenticatedSession(
            key=KEY, session_id=SESSION, local_id="executor", peer_id="guardian"
        )
        ready = message(
            client, "SESSION_READY", "session-ready",
            {"protocol_version": 1, "connection_id": CONNECTION},
        )
        with (
            patch("guardian.windows_ipc.connect_guardian_named_pipe") as connect,
            patch(
                "guardian.windows_ipc.receive_guardian_hello_and_verify",
                return_value=EXECUTOR_IDENTITY,
            ) as authenticate,
            patch("guardian.windows_ipc.secrets.token_hex", return_value=CONNECTION),
            patch("guardian.windows_ipc.secrets.token_bytes", side_effect=[KEY, SESSION]),
            patch("guardian.windows_ipc.read_guardian_pipe_message", return_value=ready) as read,
            patch("guardian.windows_ipc.write_guardian_pipe_message") as write,
            patch("guardian.windows_ipc.close_guardian_named_pipe"),
        ):
            channel = accept_guardian_executor_channel(
                123, expected_executor=EXECUTOR_EXPECTATION,
                stop_event=stop_event,
            )

        connect.assert_called_once_with(
            123, timeout_ms=5000, stop_event=stop_event
        )
        authenticate.assert_called_once_with(
            123, EXECUTOR_EXPECTATION, timeout_ms=5000,
            stop_event=stop_event,
        )
        read.assert_called_once_with(
            123, timeout_ms=5000, stop_event=stop_event
        )
        self.assertEqual(write.call_count, 2)
        for call in write.call_args_list:
            self.assertIs(call.kwargs["stop_event"], stop_event)
        channel.close()

    def test_server_channel_propagates_stop_event_to_active_reads_and_writes(self):
        stop_event = threading.Event()
        session = AuthenticatedSession(
            key=KEY, session_id=SESSION, local_id="guardian", peer_id="executor"
        )
        channel = GuardianExecutorChannel(
            123, session, EXECUTOR_IDENTITY,
            executor_connection=AuthenticatedExecutorConnection(
                "principal-1", "connection-1"
            ),
            stop_event=stop_event,
        )
        response = AuthenticatedSession(
            key=KEY, session_id=SESSION, local_id="executor", peer_id="guardian"
        ).encode({
            "schema_version": 1,
            "message_type": "NOTICE",
            "request_id": "notice-1",
            "body": {},
        })
        with (
            patch("guardian.windows_ipc.write_guardian_pipe_message") as write,
            patch(
                "guardian.windows_ipc.read_guardian_pipe_message",
                return_value=response,
            ) as read,
        ):
            channel.send_message({
                "schema_version": 1,
                "message_type": "NOTICE_ACK",
                "request_id": "notice-1",
                "body": {},
            })
            self.assertEqual(channel.receive_message()["message_type"], "NOTICE")
        write.assert_called_once()
        read.assert_called_once()
        self.assertIn(stop_event, write.call_args.kwargs["stop_event"])
        self.assertIn(stop_event, read.call_args.kwargs["stop_event"])
        self.assertTrue(write.call_args.kwargs["disconnect_on_error"])
        self.assertTrue(read.call_args.kwargs["disconnect_on_error"])
        with patch("guardian.windows_ipc.close_guardian_named_pipe"):
            channel.close()

    def test_channel_close_waits_for_pending_receive_to_drain(self):
        stop_event = threading.Event()
        read_started = threading.Event()
        read_finished = threading.Event()
        close_observations = []
        channel = GuardianExecutorChannel(
            123,
            AuthenticatedSession(
                key=KEY, session_id=SESSION, local_id="guardian", peer_id="executor"
            ),
            EXECUTOR_IDENTITY,
            stop_event=stop_event,
        )

        def blocked_read(_handle, **kwargs):
            self.assertIn(stop_event, kwargs["stop_event"])
            read_started.set()
            self.assertTrue(channel._io_stop_event.wait(1))
            read_finished.set()
            raise OSError("simulated cancelled and drained read")

        def receive():
            try:
                channel.receive_message(timeout_ms=120000)
            except OSError:
                pass

        def close_handle(handle):
            close_observations.append((handle, read_finished.is_set()))

        with (
            patch(
                "guardian.windows_ipc.read_guardian_pipe_message",
                side_effect=blocked_read,
            ),
            patch(
                "guardian.windows_ipc.close_guardian_named_pipe",
                side_effect=close_handle,
            ),
        ):
            reader = threading.Thread(target=receive)
            reader.start()
            self.assertTrue(read_started.wait(1))
            closer = threading.Thread(target=channel.close)
            closer.start()
            reader.join(2)
            closer.join(2)
            self.assertFalse(reader.is_alive())
            self.assertFalse(closer.is_alive())

        self.assertEqual(close_observations, [(123, True)])
        self.assertTrue(channel._closed)
        self.assertFalse(stop_event.is_set())

    def test_channel_close_waits_for_pending_send_to_drain(self):
        stop_event = threading.Event()
        write_started = threading.Event()
        write_finished = threading.Event()
        close_observations = []
        channel = GuardianExecutorChannel(
            124,
            AuthenticatedSession(
                key=KEY, session_id=SESSION, local_id="guardian", peer_id="executor"
            ),
            EXECUTOR_IDENTITY,
            stop_event=stop_event,
        )
        message = {
            "schema_version": 1,
            "message_type": "NOTICE",
            "request_id": "notice-2",
            "body": {},
        }

        def blocked_write(_handle, _frame, **kwargs):
            self.assertIn(stop_event, kwargs["stop_event"])
            write_started.set()
            self.assertTrue(channel._io_stop_event.wait(1))
            write_finished.set()
            raise OSError("simulated cancelled and drained write")

        def send():
            try:
                channel.send_message(message, timeout_ms=120000)
            except OSError:
                pass

        def close_handle(handle):
            close_observations.append((handle, write_finished.is_set()))

        with (
            patch(
                "guardian.windows_ipc.write_guardian_pipe_message",
                side_effect=blocked_write,
            ),
            patch(
                "guardian.windows_ipc.close_guardian_named_pipe",
                side_effect=close_handle,
            ),
        ):
            sender = threading.Thread(target=send)
            sender.start()
            self.assertTrue(write_started.wait(1))
            closer = threading.Thread(target=channel.close)
            closer.start()
            sender.join(2)
            closer.join(2)
            self.assertFalse(sender.is_alive())
            self.assertFalse(closer.is_alive())

        self.assertEqual(close_observations, [(124, True)])
        self.assertTrue(channel._closed)
        self.assertFalse(stop_event.is_set())

if __name__ == "__main__":
    unittest.main()
