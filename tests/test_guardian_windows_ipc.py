from __future__ import annotations

import threading
import unittest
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
    GuardianIpcHandshakeRejected,
    GuardianExecutorChannel,
    accept_guardian_executor_channel,
    connect_executor_to_guardian,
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
        self.assertEqual(channel.executor_connection.principal_id, "executor")
        self.assertEqual(channel.executor_connection.connection_id, CONNECTION)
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

        with (
            patch(
                "guardian.windows_ipc.open_verified_guardian_named_pipe_client",
                return_value=(456, GUARDIAN_IDENTITY),
            ) as open_client,
            patch("guardian.windows_ipc.set_guardian_pipe_message_mode") as set_mode,
            patch("guardian.windows_ipc.write_guardian_pipe_message",
                  side_effect=lambda handle, frame, timeout_ms: writes.append(frame)),
            patch("guardian.windows_ipc.read_guardian_pipe_message",
                  side_effect=[__import__("ipc.protocol", fromlist=["encode_frame"]).encode_frame(bootstrap), accepted]),
            patch("guardian.windows_ipc.close_guardian_named_pipe") as close,
        ):
            channel = connect_executor_to_guardian(
                r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
                expected_guardian=GUARDIAN_EXPECTATION,
            )

        open_client.assert_called_once()
        set_mode.assert_called_once_with(456)
        self.assertEqual(writes[0], PIPE_HELLO)
        client_ready = server.decode(writes[1])
        self.assertEqual(client_ready["message_type"], "SESSION_READY")
        self.assertIsNone(channel.executor_connection)
        self.assertEqual(channel.peer_identity, GUARDIAN_IDENTITY)
        close.assert_not_called()
        with patch("guardian.windows_ipc.close_guardian_named_pipe") as close:
            channel.close()
            close.assert_called_once_with(456)


    def test_close_waits_for_full_duplex_io_before_closing_owned_handle(self):
        server_session = AuthenticatedSession(
            key=KEY, session_id=SESSION, local_id="guardian", peer_id="executor"
        )
        client_session = AuthenticatedSession(
            key=KEY, session_id=SESSION, local_id="executor", peer_id="guardian"
        )
        incoming_frame = message(
            client_session, "TEST_MESSAGE", "close-race", {"safe": True}
        )
        channel = GuardianExecutorChannel(
            pipe_handle=789,
            session=server_session,
            peer_identity=EXECUTOR_IDENTITY,
            executor_connection=AuthenticatedExecutorConnection(
                "executor", CONNECTION
            ),
        )
        send_started = threading.Event()
        receive_started = threading.Event()
        release_io = threading.Event()
        close_called = threading.Event()
        close_finished = [threading.Event(), threading.Event()]
        errors = []

        def blocked_write(_handle, _frame, *, timeout_ms):
            send_started.set()
            if not release_io.wait(2):
                raise TimeoutError("test write was not released")

        def blocked_read(_handle, *, timeout_ms):
            receive_started.set()
            if not release_io.wait(2):
                raise TimeoutError("test read was not released")
            return incoming_frame

        def capture_error(callback):
            try:
                callback()
            except BaseException as error:
                errors.append(error)

        def close_channel(index):
            try:
                channel.close()
            except BaseException as error:
                errors.append(error)
            finally:
                close_finished[index].set()

        with (
            patch(
                "guardian.windows_ipc.write_guardian_pipe_message",
                side_effect=blocked_write,
            ),
            patch(
                "guardian.windows_ipc.read_guardian_pipe_message",
                side_effect=blocked_read,
            ),
            patch(
                "guardian.windows_ipc.close_guardian_named_pipe",
                side_effect=lambda _handle: close_called.set(),
            ) as close_pipe,
        ):
            sender = threading.Thread(
                target=capture_error,
                args=(
                    lambda: channel.send_message(
                        {
                            "schema_version": 1,
                            "message_type": "TEST_MESSAGE",
                            "request_id": "close-race",
                            "body": {"safe": True},
                        }
                    ),
                ),
            )
            receiver = threading.Thread(
                target=capture_error,
                args=(lambda: channel.receive_message(),),
            )
            sender.start()
            receiver.start()
            self.assertTrue(send_started.wait(1))
            self.assertTrue(receive_started.wait(1))

            closer = threading.Thread(target=close_channel, args=(0,))
            second_closer = threading.Thread(target=close_channel, args=(1,))
            closer.start()
            with channel._state_condition:
                self.assertTrue(
                    channel._state_condition.wait_for(
                        lambda: channel._closed, timeout=1
                    )
                )
            second_closer.start()
            self.assertFalse(close_called.is_set())
            with self.assertRaisesRegex(
                GuardianIpcHandshakeRejected, "CHANNEL_CLOSED"
            ):
                channel._begin_io()

            release_io.set()
            sender.join(2)
            receiver.join(2)
            closer.join(2)
            second_closer.join(2)
            self.assertFalse(sender.is_alive())
            self.assertFalse(receiver.is_alive())
            self.assertFalse(closer.is_alive())
            self.assertFalse(second_closer.is_alive())
            self.assertTrue(all(event.is_set() for event in close_finished))
            self.assertTrue(close_called.is_set())
            close_pipe.assert_called_once_with(789)
            channel.close()
            close_pipe.assert_called_once_with(789)
        self.assertEqual(errors, [])

    def test_native_close_failure_is_sticky_and_not_retried(self):
        channel = GuardianExecutorChannel(
            pipe_handle=790,
            session=AuthenticatedSession(
                key=KEY, session_id=SESSION,
                local_id="guardian", peer_id="executor"
            ),
            peer_identity=EXECUTOR_IDENTITY,
            executor_connection=AuthenticatedExecutorConnection(
                "executor", CONNECTION
            ),
        )
        with patch(
            "guardian.windows_ipc.close_guardian_named_pipe",
            side_effect=OSError("native close failed"),
        ) as close_pipe:
            with self.assertRaisesRegex(OSError, "native close failed"):
                channel.close()
            with self.assertRaisesRegex(OSError, "native close failed"):
                channel.close()
            close_pipe.assert_called_once_with(790)

if __name__ == "__main__":
    unittest.main()
