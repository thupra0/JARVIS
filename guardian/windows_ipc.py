"""Authenticated Guardian <-> Executor sessions over protected local named pipes.

This module deliberately separates OS peer authentication from cryptographic
message integrity. The client validates the Guardian service token before it
sends HELLO. The server validates the AppContainer token after HELLO and before
it releases a fresh per-connection HMAC key. A GuardianExecutorConnection is
created only after both OS identity checks and the authenticated SESSION_READY
proof complete.

This is a transport/session boundary only. It does not itself authorize or run
actions; the Guardian request router must call GuardianController and any
side-effect broker must remain inside the Guardian service trust boundary.
"""
from __future__ import annotations

import re
import secrets
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from ipc.authenticated_protocol import AuthenticatedFrameRejected, AuthenticatedSession
from ipc.protocol import decode_frame, encode_frame
from guardian.contracts import AuthenticatedExecutorConnection
from guardian.session_policy import require_interactive_session_id
from guardian.windows_identity import (
    PIPE_HELLO,
    WindowsPipePeerExpectation,
    WindowsPipePeerIdentity,
    WindowsPipeServerIdentity,
    WindowsServicePeerExpectation,
    close_guardian_named_pipe,
    connect_guardian_named_pipe,
    create_guardian_named_pipe,
    open_verified_guardian_named_pipe_client,
    read_guardian_pipe_message,
    receive_guardian_hello_and_verify,
    set_guardian_pipe_message_mode,
    write_guardian_pipe_message,
)


_BOOTSTRAP_REQUEST = "session-bootstrap"
_READY_REQUEST = "session-ready"
_ACCEPTED_REQUEST = "session-accepted"
_CONNECTION_ID = re.compile(r"^[0-9a-f]{32}$")
_HEX_KEY = re.compile(r"^[0-9a-f]{64}$")
_HEX_SESSION = re.compile(r"^[0-9a-f]{32}$")
_MAX_HANDSHAKE_TIMEOUT_MS = 120000


class GuardianIpcHandshakeRejected(RuntimeError):
    """Stable fail-closed handshake error code."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _envelope(message_type: str, request_id: str, body: dict[str, Any]) -> dict:
    return {
        "schema_version": 1,
        "message_type": message_type,
        "request_id": request_id,
        "body": body,
    }


def _require_message(
    message: Mapping[str, Any],
    *,
    message_type: str,
    request_id: str,
    body_fields: frozenset[str],
) -> Mapping[str, Any]:
    if not isinstance(message, Mapping):
        raise GuardianIpcHandshakeRejected("HANDSHAKE_MESSAGE_NOT_OBJECT")
    if (
        set(message.keys()) != {"schema_version", "message_type", "request_id", "body"}
        or type(message.get("schema_version")) is not int
        or message.get("schema_version") != 1
        or message.get("message_type") != message_type
        or message.get("request_id") != request_id
    ):
        raise GuardianIpcHandshakeRejected("HANDSHAKE_ENVELOPE_MISMATCH")
    body = message.get("body")
    if not isinstance(body, Mapping) or set(body.keys()) != set(body_fields):
        raise GuardianIpcHandshakeRejected("HANDSHAKE_BODY_MISMATCH")
    return body


@dataclass
class GuardianExecutorChannel:
    """Authenticated, bounded, full-duplex message channel.

    On the Guardian endpoint, executor_connection is created only after server
    authentication and the client's HMAC proof. The Executor endpoint leaves
    executor_connection unset; it is a server-side Guardian identity contract.
    """
    pipe_handle: int
    session: AuthenticatedSession
    peer_identity: WindowsPipePeerIdentity | WindowsPipeServerIdentity
    executor_connection: AuthenticatedExecutorConnection | None = None

    def __post_init__(self) -> None:
        if type(self.pipe_handle) is not int or self.pipe_handle <= 0:
            raise ValueError("pipe_handle must be a positive native handle")
        if type(self.session) is not AuthenticatedSession:
            raise TypeError("session must be an exact AuthenticatedSession")
        if type(self.peer_identity) not in (
            WindowsPipePeerIdentity, WindowsPipeServerIdentity
        ):
            raise TypeError("peer_identity must be a verified Windows pipe identity")
        if self.executor_connection is not None and type(
            self.executor_connection
        ) is not AuthenticatedExecutorConnection:
            raise TypeError("executor_connection must be an exact authenticated connection")
        self._send_lock = threading.Lock()
        self._receive_lock = threading.Lock()
        self._state_condition = threading.Condition()
        self._closed = False
        self._closing = False
        self._native_handle_closed = False
        self._close_error: BaseException | None = None
        self._active_io = 0

    def send_message(self, message: dict, *, timeout_ms: int = 5000) -> None:
        if type(timeout_ms) is not int or not 1 <= timeout_ms <= _MAX_HANDSHAKE_TIMEOUT_MS:
            raise ValueError("timeout_ms is out of range")
        with self._send_lock:
            handle = self._begin_io()
            failed = False
            try:
                frame = self.session.encode(message)
                write_guardian_pipe_message(handle, frame, timeout_ms=timeout_ms)
            except BaseException:
                failed = True
                raise
            finally:
                self._end_io()
                if failed:
                    self._close_after_io_failure()

    def receive_message(self, *, timeout_ms: int = 5000) -> Mapping[str, Any]:
        if type(timeout_ms) is not int or not 1 <= timeout_ms <= _MAX_HANDSHAKE_TIMEOUT_MS:
            raise ValueError("timeout_ms is out of range")
        with self._receive_lock:
            handle = self._begin_io()
            failed = False
            try:
                frame = read_guardian_pipe_message(
                    handle, timeout_ms=timeout_ms
                )
                return self.session.decode(frame)
            except BaseException:
                failed = True
                raise
            finally:
                self._end_io()
                if failed:
                    self._close_after_io_failure()

    def _begin_io(self) -> int:
        """Pin the owned handle until one bounded overlapped I/O call finishes."""
        with self._state_condition:
            if self._closed:
                raise GuardianIpcHandshakeRejected("CHANNEL_CLOSED")
            self._active_io += 1
            return self.pipe_handle

    def _end_io(self) -> None:
        with self._state_condition:
            if self._active_io <= 0:
                raise RuntimeError("channel I/O reference count underflow")
            self._active_io -= 1
            if self._active_io == 0:
                self._state_condition.notify_all()

    def _close_after_io_failure(self) -> None:
        # Preserve the transport/protocol exception that caused cleanup. A
        # close failure must not make the failed request look successful.
        try:
            self.close()
        except BaseException:
            pass

    def close(self) -> None:
        owns_close = False
        try:
            with self._state_condition:
                while self._closing:
                    self._state_condition.wait()
                if self._native_handle_closed:
                    return
                if self._close_error is not None:
                    raise self._close_error
                self._closed = True
                self._closing = True
                owns_close = True
                handle = self.pipe_handle
                # read_guardian_pipe_message and write_guardian_pipe_message
                # own OVERLAPPED/event state until they return. Never close the
                # native handle underneath either helper. They apply an I/O
                # deadline and fail-stop if cancellation cannot be drained.
                self._state_condition.notify_all()
                while self._active_io:
                    self._state_condition.wait()
        except BaseException:
            if owns_close:
                with self._state_condition:
                    self._closing = False
                    self._state_condition.notify_all()
            raise
        try:
            close_guardian_named_pipe(handle)
        except BaseException as error:
            with self._state_condition:
                self._close_error = error
                self._closing = False
                self._state_condition.notify_all()
            raise
        with self._state_condition:
            self._native_handle_closed = True
            self._closing = False
            self._state_condition.notify_all()


def create_guardian_executor_pipe(
    pipe_name: str,
    *,
    guardian_service_sid: str,
    executor_user_sid: str,
    executor_appcontainer_sid: str,
    client_session_id: int,
    input_buffer_bytes: int = 65536,
    output_buffer_bytes: int = 65536,
) -> int:
    """Create one role-specific Guardian pipe for a verified interactive session."""
    require_interactive_session_id(client_session_id)
    return create_guardian_named_pipe(
        pipe_name,
        service_sid=guardian_service_sid,
        client_user_sid=executor_user_sid,
        client_role_sid=executor_appcontainer_sid,
        client_session_id=client_session_id,
        input_buffer_bytes=input_buffer_bytes,
        output_buffer_bytes=output_buffer_bytes,
    )


def accept_guardian_executor_channel(
    pipe_handle: int,
    *,
    expected_executor: WindowsPipePeerExpectation,
    timeout_ms: int = 5000,
) -> GuardianExecutorChannel:
    """Authenticate one Executor and complete a fresh per-connection HMAC handshake.

    Ownership of pipe_handle transfers to this function. It is closed on every
    failure. The expected user/package SID pair must come from Guardian's
    protected provisioning, never from the connecting process or HELLO.
    """
    if type(expected_executor) is not WindowsPipePeerExpectation:
        raise TypeError("expected_executor must be WindowsPipePeerExpectation")
    if expected_executor.process_id is None:
        raise ValueError("production Executor IPC requires an exact provisioned process instance")
    if type(timeout_ms) is not int or not 1 <= timeout_ms <= _MAX_HANDSHAKE_TIMEOUT_MS:
        raise ValueError("timeout_ms is out of range")
    try:
        connect_guardian_named_pipe(pipe_handle, timeout_ms=timeout_ms)
        identity = receive_guardian_hello_and_verify(
            pipe_handle, expected_executor, timeout_ms=timeout_ms
        )
        connection_id = secrets.token_hex(16)
        key = secrets.token_bytes(32)
        session_id = secrets.token_bytes(16)
        session = AuthenticatedSession(
            key=key,
            session_id=session_id,
            local_id="guardian",
            peer_id="executor",
        )
        bootstrap = _envelope(
            "SESSION_BOOTSTRAP",
            _BOOTSTRAP_REQUEST,
            {
                "protocol_version": 1,
                "connection_id": connection_id,
                "key_hex": key.hex(),
                "session_id_hex": session_id.hex(),
            },
        )
        write_guardian_pipe_message(
            pipe_handle, encode_frame(bootstrap), timeout_ms=timeout_ms
        )

        ready = session.decode(
            read_guardian_pipe_message(pipe_handle, timeout_ms=timeout_ms)
        )
        ready_body = _require_message(
            ready,
            message_type="SESSION_READY",
            request_id=_READY_REQUEST,
            body_fields=frozenset({"protocol_version", "connection_id"}),
        )
        if (
            type(ready_body.get("protocol_version")) is not int
            or ready_body.get("protocol_version") != 1
            or ready_body.get("connection_id") != connection_id
        ):
            raise GuardianIpcHandshakeRejected("SESSION_READY_MISMATCH")

        accepted = session.encode(
            _envelope(
                "SESSION_ACCEPTED",
                _ACCEPTED_REQUEST,
                {"protocol_version": 1, "connection_id": connection_id},
            )
        )
        write_guardian_pipe_message(
            pipe_handle, accepted, timeout_ms=timeout_ms
        )
        connection = AuthenticatedExecutorConnection(
            principal_id="executor", connection_id=connection_id
        )
        return GuardianExecutorChannel(
            pipe_handle=pipe_handle,
            session=session,
            peer_identity=identity,
            executor_connection=connection,
        )
    except BaseException:
        try:
            close_guardian_named_pipe(pipe_handle)
        except BaseException:
            pass
        raise


def connect_executor_to_guardian(
    pipe_name: str,
    *,
    expected_guardian: WindowsServicePeerExpectation,
    timeout_ms: int = 5000,
) -> GuardianExecutorChannel:
    """Connect only to the expected restricted Guardian service identity."""
    if type(expected_guardian) is not WindowsServicePeerExpectation:
        raise TypeError("expected_guardian must be WindowsServicePeerExpectation")
    if type(timeout_ms) is not int or not 1 <= timeout_ms <= _MAX_HANDSHAKE_TIMEOUT_MS:
        raise ValueError("timeout_ms is out of range")
    pipe_handle, server_identity = open_verified_guardian_named_pipe_client(
        pipe_name, expected_server=expected_guardian, timeout_ms=timeout_ms
    )
    try:
        set_guardian_pipe_message_mode(pipe_handle)
        write_guardian_pipe_message(
            pipe_handle, PIPE_HELLO, timeout_ms=timeout_ms
        )
        bootstrap = decode_frame(
            read_guardian_pipe_message(pipe_handle, timeout_ms=timeout_ms)
        )
        body = _require_message(
            bootstrap,
            message_type="SESSION_BOOTSTRAP",
            request_id=_BOOTSTRAP_REQUEST,
            body_fields=frozenset({
                "protocol_version", "connection_id", "key_hex", "session_id_hex"
            }),
        )
        key_hex = body.get("key_hex")
        session_hex = body.get("session_id_hex")
        connection_id = body.get("connection_id")
        if (
            body.get("protocol_version") != 1
            or type(connection_id) is not str
            or not _CONNECTION_ID.fullmatch(connection_id)
            or type(key_hex) is not str
            or not _HEX_KEY.fullmatch(key_hex)
            or type(session_hex) is not str
            or not _HEX_SESSION.fullmatch(session_hex)
        ):
            raise GuardianIpcHandshakeRejected("SESSION_BOOTSTRAP_INVALID")
        session = AuthenticatedSession(
            key=bytes.fromhex(key_hex),
            session_id=bytes.fromhex(session_hex),
            local_id="executor",
            peer_id="guardian",
        )
        ready = session.encode(
            _envelope(
                "SESSION_READY",
                _READY_REQUEST,
                {"protocol_version": 1, "connection_id": connection_id},
            )
        )
        write_guardian_pipe_message(pipe_handle, ready, timeout_ms=timeout_ms)
        accepted = session.decode(
            read_guardian_pipe_message(pipe_handle, timeout_ms=timeout_ms)
        )
        accepted_body = _require_message(
            accepted,
            message_type="SESSION_ACCEPTED",
            request_id=_ACCEPTED_REQUEST,
            body_fields=frozenset({"protocol_version", "connection_id"}),
        )
        if (
            type(accepted_body.get("protocol_version")) is not int
            or accepted_body.get("protocol_version") != 1
            or accepted_body.get("connection_id") != connection_id
        ):
            raise GuardianIpcHandshakeRejected("SESSION_ACCEPTED_MISMATCH")
        return GuardianExecutorChannel(
            pipe_handle=pipe_handle,
            session=session,
            peer_identity=server_identity,
        )
    except BaseException:
        try:
            close_guardian_named_pipe(pipe_handle)
        except BaseException:
            pass
        raise
