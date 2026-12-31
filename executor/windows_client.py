"""Executor client for the authenticated Guardian named-pipe channel.

The client separates authorization from the protected execution boundary:
ACTION_AUTHORIZE obtains a one-use grant; ACTION_EXECUTE must receive
ACTION_STARTED before the local Executor runtime may call a handler; and
ACTION_COMPLETE reports that the local read-only handler returned. A lost
response is ambiguous and the client never retries a consumed grant.
"""
from __future__ import annotations

import hashlib
import re
import threading
from dataclasses import dataclass
from typing import Any, Mapping
from guardian.windows_identity import WindowsServicePeerExpectation
from guardian.windows_ipc import GuardianExecutorChannel, connect_executor_to_guardian
from ipc.multiplexer import (
    DEFAULT_MAX_CONNECTION_LIFETIME_SECONDS,
    AuthenticatedMessageMultiplexer,
)


_IDENTIFIER = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_OPERATION_ID = re.compile(r"^[a-z][a-z0-9_.:-]{0,63}$")
_PARAMETER_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MAX_REQUESTS_PER_CONNECTION = 4096
_MAX_PARAMETERS = 64
_COMPLETION_PROOF = "EXECUTOR_READ_ONLY_HANDLER_RETURNED"
_TERMINAL_STATUSES = frozenset({
    "SUCCEEDED",
    "HANDLER_FAILED",
    "CANCELLED",
    "TIMED_OUT",
    "OUTPUT_LIMIT_EXCEEDED",
})


class ExecutorGuardianClientError(RuntimeError):
    """Stable fail-closed client error."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class ExecutorGuardianGrant:
    request_id: str
    operation_id: str
    capability: str
    state_epoch: int
    runtime_id: str

    def __post_init__(self) -> None:
        if type(self.request_id) is not str or not _IDENTIFIER.fullmatch(self.request_id):
            raise ValueError("request_id is invalid")
        if type(self.operation_id) is not str or not _OPERATION_ID.fullmatch(self.operation_id):
            raise ValueError("operation_id is invalid")
        if type(self.capability) is not str or not 32 <= len(self.capability) <= 256:
            raise ValueError("capability is invalid")
        if type(self.state_epoch) is not int or not 0 <= self.state_epoch <= 0x7FFFFFFFFFFFFFFF:
            raise ValueError("state_epoch is invalid")
        if type(self.runtime_id) is not str or not _IDENTIFIER.fullmatch(self.runtime_id):
            raise ValueError("runtime_id is invalid")


@dataclass(frozen=True, slots=True)
class ExecutorGuardianStart:
    request_id: str
    operation_id: str
    state_epoch: int
    runtime_id: str

    def __post_init__(self) -> None:
        if type(self.request_id) is not str or not _IDENTIFIER.fullmatch(self.request_id):
            raise ValueError("request_id is invalid")
        if type(self.operation_id) is not str or not _OPERATION_ID.fullmatch(self.operation_id):
            raise ValueError("operation_id is invalid")
        if type(self.state_epoch) is not int or self.state_epoch < 0:
            raise ValueError("state_epoch is invalid")
        if type(self.runtime_id) is not str or not _IDENTIFIER.fullmatch(self.runtime_id):
            raise ValueError("runtime_id is invalid")


@dataclass(frozen=True, slots=True)
class ExecutorGuardianCompletion:
    request_id: str
    operation_id: str
    status: str
    output_bytes: int
    output_sha256: str

    def __post_init__(self) -> None:
        if type(self.request_id) is not str or not _IDENTIFIER.fullmatch(self.request_id):
            raise ValueError("request_id is invalid")
        if type(self.operation_id) is not str or not _OPERATION_ID.fullmatch(self.operation_id):
            raise ValueError("operation_id is invalid")
        if type(self.status) is not str or self.status not in _TERMINAL_STATUSES:
            raise ValueError("status is invalid")
        if type(self.output_bytes) is not int or self.output_bytes < 0:
            raise ValueError("output_bytes is invalid")
        if type(self.output_sha256) is not str or not _SHA256.fullmatch(self.output_sha256):
            raise ValueError("output_sha256 is invalid")


@dataclass(frozen=True, slots=True)
class ExecutorGuardianAbort:
    request_id: str
    operation_id: str

    def __post_init__(self) -> None:
        if type(self.request_id) is not str or not _IDENTIFIER.fullmatch(self.request_id):
            raise ValueError("request_id is invalid")
        if type(self.operation_id) is not str or not _OPERATION_ID.fullmatch(self.operation_id):
            raise ValueError("operation_id is invalid")


@dataclass(frozen=True, slots=True)
class ExecutorGuardianDenial:
    request_id: str
    reason_code: str

    def __post_init__(self) -> None:
        if type(self.request_id) is not str or not _IDENTIFIER.fullmatch(self.request_id):
            raise ValueError("request_id is invalid")
        if type(self.reason_code) is not str or not re.fullmatch(
            r"[A-Z][A-Z0-9_.:-]{0,127}", self.reason_code
        ):
            raise ValueError("reason_code is invalid")


class ExecutorGuardianClient:
    """One connected Executor endpoint with bounded, non-reused request IDs."""

    def __init__(
        self,
        *,
        pipe_name: str,
        expected_guardian: WindowsServicePeerExpectation,
        timeout_ms: int = 5000,
    ) -> None:
        if type(expected_guardian) is not WindowsServicePeerExpectation:
            raise TypeError("expected_guardian must be an exact WindowsServicePeerExpectation")
        if type(timeout_ms) is not int or not 1 <= timeout_ms <= 120000:
            raise ValueError("timeout_ms is out of range")
        self._pipe_name = pipe_name
        self._expected_guardian = expected_guardian
        self._timeout_ms = timeout_ms
        self._channel: GuardianExecutorChannel | None = None
        self._multiplexer: AuthenticatedMessageMultiplexer | None = None
        self._control_handler = None
        self._used_request_ids: set[str] = set()
        self._issued_grants: dict[str, ExecutorGuardianGrant] = {}
        self._started_grants: dict[str, ExecutorGuardianGrant] = {}
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._connecting = False
        self._closed = False

    @property
    def connected(self) -> bool:
        with self._lock:
            return self._channel is not None and not self._closed and (self._multiplexer is None or not self._multiplexer.closed)

    def wait_closed(self, timeout: float | None = None) -> bool:
        """Wait for the authenticated transport to close.

        The receive multiplexer signals this event on peer disconnect and on
        every local fail-closed transport path. Callers must not interpret a
        timeout as proof that the peer is healthy.
        """
        if timeout is not None and (
            type(timeout) not in (int, float) or timeout < 0
        ):
            raise ValueError("timeout must be a non-negative number or None")
        with self._lock:
            if self._closed:
                return True
            multiplexer = self._multiplexer
        if multiplexer is None:
            return False
        return multiplexer.wait_closed(timeout)

    def set_control_handler(self, handler) -> None:
        """Enable the duplex channel before any action request is issued."""
        if not callable(handler):
            raise TypeError("control handler must be callable")
        with self._lock:
            if self._control_handler is not None:
                raise ExecutorGuardianClientError("CONTROL_HANDLER_ALREADY_SET")
            if self._used_request_ids or self._issued_grants or self._started_grants:
                raise ExecutorGuardianClientError("CONTROL_HANDLER_MUST_PRECEDE_ACTIONS")
            self._control_handler = handler
            if self._channel is not None:
                self._start_multiplexer_locked()

    def _start_multiplexer_locked(self) -> None:
        channel = self._require_channel()
        if self._multiplexer is not None:
            raise ExecutorGuardianClientError("MULTIPLEXER_ALREADY_STARTED")
        try:
            self._multiplexer = AuthenticatedMessageMultiplexer(
                channel,
                inbound_handler=self._control_handler,
                response_types={
                    "ACTION_AUTHORIZE": {"ACTION_AUTHORIZED", "ACTION_DENIED"},
                    "ACTION_EXECUTE": {"ACTION_STARTED", "ACTION_DENIED"},
                    "ACTION_ABORT": {"ACTION_ABORTED", "ACTION_DENIED"},
                    "ACTION_COMPLETE": {"ACTION_COMPLETED", "ACTION_DENIED"},
                },
                inbound_request_types={
                    "CONTROL_FREEZE": "CONTROL_FREEZE_ACK",
                    "CONTROL_RESUME": "CONTROL_RESUME_ACK",
                    "CONTROL_SHUTDOWN": "CONTROL_SHUTDOWN_ACK",
                },
                max_requests_per_connection=_MAX_REQUESTS_PER_CONNECTION,
                max_messages_per_connection=512,
                default_timeout_ms=self._timeout_ms,
                receive_timeout_ms=120000,
                max_connection_lifetime_seconds=DEFAULT_MAX_CONNECTION_LIFETIME_SECONDS,
            )
        except Exception as exc:
            self._close_after_transport_failure()
            raise ExecutorGuardianClientError("MULTIPLEXER_START_FAILED") from exc

    def _exchange(
        self,
        channel: GuardianExecutorChannel,
        message: Mapping[str, Any],
        expected_response_types: str | set[str] | frozenset[str],
    ) -> Mapping[str, Any]:
        multiplexer = self._multiplexer
        if multiplexer is not None:
            return multiplexer.request(
                message,
                expected_response_type=expected_response_types,
                timeout_ms=self._timeout_ms,
            )
        channel.send_message(message, timeout_ms=self._timeout_ms)
        return channel.receive_message(timeout_ms=self._timeout_ms)

    def connect(self) -> None:
        with self._lock:
            if self._closed:
                raise ExecutorGuardianClientError("CLIENT_CLOSED")
            if self._channel is not None:
                raise ExecutorGuardianClientError("CLIENT_ALREADY_CONNECTED")
            if self._connecting:
                raise ExecutorGuardianClientError("CLIENT_CONNECT_ALREADY_IN_PROGRESS")
            self._connecting = True

        try:
            channel = connect_executor_to_guardian(
                self._pipe_name,
                expected_guardian=self._expected_guardian,
                timeout_ms=self._timeout_ms,
                stop_event=self._stop_event,
            )
        except Exception as exc:
            with self._lock:
                was_closed = self._closed
                self._connecting = False
                self._stop_event.set()
                self._closed = True
            if was_closed:
                raise ExecutorGuardianClientError("CLIENT_CLOSED") from exc
            raise ExecutorGuardianClientError("GUARDIAN_CONNECTION_FAILED") from exc

        close_channel = False
        error_code = None
        with self._lock:
            self._connecting = False
            if self._closed or self._stop_event.is_set():
                close_channel = True
                error_code = "CLIENT_CLOSED"
            elif type(channel) is not GuardianExecutorChannel:
                self._stop_event.set()
                self._closed = True
                close_channel = True
                error_code = "INVALID_GUARDIAN_CHANNEL"
            elif (
                channel.session.local_id != "executor"
                or channel.session.peer_id != "guardian"
                or channel.executor_connection is not None
            ):
                self._stop_event.set()
                self._closed = True
                close_channel = True
                error_code = "UNEXPECTED_CHANNEL_ROLE"
            else:
                self._channel = channel
                if self._control_handler is not None:
                    self._start_multiplexer_locked()
                return

        if close_channel and type(channel) is GuardianExecutorChannel:
            try:
                channel.close()
            except Exception:
                pass
        raise ExecutorGuardianClientError(error_code or "GUARDIAN_CONNECTION_FAILED")

    def authorize_read_only(
        self,
        *,
        request_id: str,
        operation_id: str,
        schema_version: int,
        timeout_ms: int,
        max_output_bytes: int,
        parameters: dict[str, str | int | bool],
    ) -> ExecutorGuardianGrant | ExecutorGuardianDenial:
        """Ask Guardian to authorize an exact proposal; no local decision grants authority."""
        self._validate_request_id(request_id)
        if type(operation_id) is not str or not _OPERATION_ID.fullmatch(operation_id):
            raise ValueError("operation_id is invalid")
        if type(schema_version) is not int or not 1 <= schema_version <= 65535:
            raise ValueError("schema_version is invalid")
        if type(timeout_ms) is not int or not 1 <= timeout_ms <= 3_600_000:
            raise ValueError("timeout_ms is invalid")
        if type(max_output_bytes) is not int or not 0 <= max_output_bytes <= 67_108_864:
            raise ValueError("max_output_bytes is invalid")
        if type(parameters) is not dict or len(parameters) > _MAX_PARAMETERS:
            raise ValueError("parameters must be an exact bounded dict")

        snapshot: dict[str, str | int | bool] = {}
        for name, value in tuple(parameters.items()):
            if type(name) is not str or not _PARAMETER_NAME.fullmatch(name):
                raise ValueError("parameter name is invalid")
            if type(value) not in (str, int, bool):
                raise ValueError("parameters must contain exact primitive values")
            snapshot[name] = value

        with self._lock:
            channel = self._require_channel()
            self._reserve_request_id(request_id)
            message = {
                "schema_version": 1,
                "message_type": "ACTION_AUTHORIZE",
                "request_id": request_id,
                "body": {
                    "operation_id": operation_id,
                    "schema_version": schema_version,
                    "timeout_ms": timeout_ms,
                    "max_output_bytes": max_output_bytes,
                    "parameters": snapshot,
                },
            }
            try:
                response = self._exchange(channel, message, {"ACTION_AUTHORIZED", "ACTION_DENIED"})
                parsed = self._parse_authorization_response(
                    response, request_id=request_id, operation_id=operation_id
                )
            except Exception as exc:
                self._close_after_transport_failure()
                if isinstance(exc, ExecutorGuardianClientError):
                    raise
                raise ExecutorGuardianClientError("GUARDIAN_TRANSPORT_FAILED") from exc
            if type(parsed) is ExecutorGuardianGrant:
                self._issued_grants[request_id] = parsed
            return parsed

    def start_authorized(
        self,
        grant: ExecutorGuardianGrant,
    ) -> ExecutorGuardianStart | ExecutorGuardianDenial:
        """Redeem a grant and return only after Guardian confirms STARTED."""
        if type(grant) is not ExecutorGuardianGrant:
            raise TypeError("grant must be an exact ExecutorGuardianGrant")
        with self._lock:
            channel = self._require_channel()
            issued = self._issued_grants.get(grant.request_id)
            if issued is None:
                raise ExecutorGuardianClientError("GRANT_NOT_ISSUED_BY_THIS_CLIENT")
            if issued != grant:
                raise ExecutorGuardianClientError("GRANT_BINDING_MISMATCH")

            # Consume client copy before sending. No retry is possible after a
            # lost response because Guardian may already have crossed STARTED.
            del self._issued_grants[grant.request_id]
            try:
                response = self._exchange(
                    channel,
                    {
                        "schema_version": 1,
                        "message_type": "ACTION_EXECUTE",
                        "request_id": grant.request_id,
                        "body": {"capability": grant.capability},
                    },
                    {"ACTION_STARTED", "ACTION_DENIED"},
                )
                parsed = self._parse_start_response(
                    response, request_id=grant.request_id,
                    operation_id=grant.operation_id,
                )
            except Exception as exc:
                self._close_after_transport_failure()
                if isinstance(exc, ExecutorGuardianClientError):
                    raise
                raise ExecutorGuardianClientError("GUARDIAN_TRANSPORT_FAILED") from exc

            if type(parsed) is ExecutorGuardianStart:
                if (
                    parsed.state_epoch != grant.state_epoch
                    or parsed.runtime_id != grant.runtime_id
                ):
                    self._close_after_transport_failure()
                    raise ExecutorGuardianClientError("GUARDIAN_START_BINDING_MISMATCH")
                self._started_grants[grant.request_id] = grant
            return parsed

    def abort_action(
        self,
        grant: ExecutorGuardianGrant,
    ) -> ExecutorGuardianAbort | ExecutorGuardianDenial:
        """Revoke an unused grant when Executor knows it never requested STARTED."""
        if type(grant) is not ExecutorGuardianGrant:
            raise TypeError("grant must be an exact ExecutorGuardianGrant")
        with self._lock:
            channel = self._require_channel()
            issued = self._issued_grants.get(grant.request_id)
            if issued is None:
                raise ExecutorGuardianClientError("GRANT_NOT_ISSUED_BY_THIS_CLIENT")
            if issued != grant:
                raise ExecutorGuardianClientError("GRANT_BINDING_MISMATCH")
            del self._issued_grants[grant.request_id]
            try:
                response = self._exchange(
                    channel,
                    {
                        "schema_version": 1,
                        "message_type": "ACTION_ABORT",
                        "request_id": grant.request_id,
                        "body": {"capability": grant.capability},
                    },
                    {"ACTION_ABORTED", "ACTION_DENIED"},
                )
                return self._parse_abort_response(
                    response, request_id=grant.request_id,
                    operation_id=grant.operation_id,
                )
            except Exception as exc:
                self._close_after_transport_failure()
                if isinstance(exc, ExecutorGuardianClientError):
                    raise
                raise ExecutorGuardianClientError("GUARDIAN_TRANSPORT_FAILED") from exc

    def complete_action(
        self,
        grant: ExecutorGuardianGrant,
        *,
        status: str,
        output: bytes,
    ) -> ExecutorGuardianCompletion | ExecutorGuardianDenial:
        """Send a one-time bounded receipt after the local handler has returned.

        The receipt is an Executor attestation, not an OS-enforced proof that
        arbitrary child processes or external side effects stopped. That is why
        the initial Guardian registry is limited to READ_ONLY/IDEMPOTENT work.
        """
        if type(grant) is not ExecutorGuardianGrant:
            raise TypeError("grant must be an exact ExecutorGuardianGrant")
        if type(status) is not str or status not in _TERMINAL_STATUSES:
            raise ValueError("status is invalid")
        if type(output) is not bytes:
            raise TypeError("output must be exact bytes")
        digest = hashlib.sha256(output).hexdigest()

        with self._lock:
            channel = self._require_channel()
            started = self._started_grants.get(grant.request_id)
            if started is None:
                raise ExecutorGuardianClientError("GRANT_NOT_STARTED_BY_THIS_CLIENT")
            if started != grant:
                raise ExecutorGuardianClientError("GRANT_BINDING_MISMATCH")
            # Remove before I/O. A lost completion response must never be retried.
            del self._started_grants[grant.request_id]
            try:
                response = self._exchange(
                    channel,
                    {
                        "schema_version": 1,
                        "message_type": "ACTION_COMPLETE",
                        "request_id": grant.request_id,
                        "body": {
                            "operation_id": grant.operation_id,
                            "status": status,
                            "completion_proof": _COMPLETION_PROOF,
                            "output_bytes": len(output),
                            "output_sha256": digest,
                        },
                    },
                    {"ACTION_COMPLETED", "ACTION_DENIED"},
                )
                parsed = self._parse_completion_response(
                    response, request_id=grant.request_id,
                    operation_id=grant.operation_id, expected_type="ACTION_COMPLETED",
                )
                # The acknowledgement must be for the receipt actually sent,
                # as STARTED must match the grant's epoch and runtime.
                if type(parsed) is ExecutorGuardianCompletion and (
                    parsed.status != status
                    or parsed.output_bytes != len(output)
                    or parsed.output_sha256 != digest
                ):
                    raise ExecutorGuardianClientError(
                        "GUARDIAN_COMPLETION_BINDING_MISMATCH"
                    )
                return parsed
            except Exception as exc:
                self._close_after_transport_failure()
                if isinstance(exc, ExecutorGuardianClientError):
                    raise
                raise ExecutorGuardianClientError("GUARDIAN_TRANSPORT_FAILED") from exc

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._stop_event.set()
            channel = self._channel
            multiplexer = self._multiplexer
            self._channel = None
            self._multiplexer = None
            self._issued_grants.clear()
            self._started_grants.clear()
        if multiplexer is not None:
            multiplexer.close()
        elif channel is not None:
            channel.close()

    def _validate_request_id(self, request_id: str) -> None:
        if type(request_id) is not str or not _IDENTIFIER.fullmatch(request_id):
            raise ValueError("request_id is invalid")

    def _reserve_request_id(self, request_id: str) -> None:
        if request_id in self._used_request_ids:
            raise ExecutorGuardianClientError("REQUEST_ID_REUSED")
        if len(self._used_request_ids) >= _MAX_REQUESTS_PER_CONNECTION:
            self._close_after_transport_failure()
            raise ExecutorGuardianClientError("REQUEST_BUDGET_EXHAUSTED")
        self._used_request_ids.add(request_id)

    def _require_channel(self) -> GuardianExecutorChannel:
        if (
            self._closed
            or type(self._channel) is not GuardianExecutorChannel
            or (self._multiplexer is not None and self._multiplexer.closed)
        ):
            raise ExecutorGuardianClientError("CLIENT_NOT_CONNECTED")
        return self._channel

    def _close_after_transport_failure(self) -> None:
        self._stop_event.set()
        channel = self._channel
        multiplexer = self._multiplexer
        self._channel = None
        self._multiplexer = None
        self._closed = True
        self._issued_grants.clear()
        self._started_grants.clear()
        if multiplexer is not None:
            try:
                multiplexer.close()
            except Exception:
                pass
        elif channel is not None:
            try:
                channel.close()
            except Exception:
                pass

    @staticmethod
    def _parse_envelope(response, *, request_id: str) -> tuple[str, Mapping[str, Any]]:
        if not isinstance(response, Mapping):
            raise ExecutorGuardianClientError("MALFORMED_GUARDIAN_RESPONSE")
        if (
            set(response.keys()) != {"schema_version", "message_type", "request_id", "body"}
            or response.get("request_id") != request_id
            or type(response.get("schema_version")) is not int
            or response.get("schema_version") != 1
            or type(response.get("message_type")) is not str
        ):
            raise ExecutorGuardianClientError("GUARDIAN_RESPONSE_BINDING_MISMATCH")
        body = response.get("body")
        if not isinstance(body, Mapping):
            raise ExecutorGuardianClientError("MALFORMED_GUARDIAN_RESPONSE")
        return response["message_type"], body

    @classmethod
    def _parse_denial_or_kind(
        cls,
        response,
        *,
        request_id: str,
        operation_id: str,
        expected_type: str,
    ) -> ExecutorGuardianCompletion | ExecutorGuardianDenial:
        kind, body = cls._parse_envelope(response, request_id=request_id)
        if kind == "ACTION_DENIED" and set(body.keys()) == {"reason_code"}:
            return ExecutorGuardianDenial(request_id, body["reason_code"])
        if kind != expected_type or set(body.keys()) != {"operation_id"}:
            raise ExecutorGuardianClientError("UNEXPECTED_GUARDIAN_RESPONSE")
        if body.get("operation_id") != operation_id:
            raise ExecutorGuardianClientError("GUARDIAN_OPERATION_MISMATCH")
        return ExecutorGuardianCompletion(
            request_id=request_id,
            operation_id=operation_id,
            status="SUCCEEDED",
            output_bytes=0,
            output_sha256="0" * 64,
        )

    @classmethod
    def _parse_authorization_response(
        cls,
        response,
        *,
        request_id: str,
        operation_id: str,
    ) -> ExecutorGuardianGrant | ExecutorGuardianDenial:
        kind, body = cls._parse_envelope(response, request_id=request_id)
        if kind == "ACTION_DENIED" and set(body.keys()) == {"reason_code"}:
            return ExecutorGuardianDenial(request_id, body["reason_code"])
        if kind != "ACTION_AUTHORIZED" or set(body.keys()) != {
            "operation_id", "capability", "state_epoch", "runtime_id"
        }:
            raise ExecutorGuardianClientError("UNEXPECTED_GUARDIAN_RESPONSE")
        if body.get("operation_id") != operation_id:
            raise ExecutorGuardianClientError("GUARDIAN_OPERATION_MISMATCH")
        try:
            return ExecutorGuardianGrant(
                request_id=request_id,
                operation_id=operation_id,
                capability=body["capability"],
                state_epoch=body["state_epoch"],
                runtime_id=body["runtime_id"],
            )
        except (TypeError, ValueError) as exc:
            raise ExecutorGuardianClientError("INVALID_GUARDIAN_GRANT") from exc

    @classmethod
    def _parse_start_response(
        cls,
        response,
        *,
        request_id: str,
        operation_id: str,
    ) -> ExecutorGuardianStart | ExecutorGuardianDenial:
        kind, body = cls._parse_envelope(response, request_id=request_id)
        if kind == "ACTION_DENIED" and set(body.keys()) == {"reason_code"}:
            return ExecutorGuardianDenial(request_id, body["reason_code"])
        if kind != "ACTION_STARTED" or set(body.keys()) != {
            "operation_id", "state_epoch", "runtime_id"
        }:
            raise ExecutorGuardianClientError("UNEXPECTED_GUARDIAN_RESPONSE")
        if body.get("operation_id") != operation_id:
            raise ExecutorGuardianClientError("GUARDIAN_OPERATION_MISMATCH")
        try:
            return ExecutorGuardianStart(
                request_id=request_id,
                operation_id=operation_id,
                state_epoch=body["state_epoch"],
                runtime_id=body["runtime_id"],
            )
        except (TypeError, ValueError) as exc:
            raise ExecutorGuardianClientError("INVALID_GUARDIAN_START") from exc

    @classmethod
    def _parse_abort_response(
        cls,
        response,
        *,
        request_id: str,
        operation_id: str,
    ) -> ExecutorGuardianAbort | ExecutorGuardianDenial:
        kind, body = cls._parse_envelope(response, request_id=request_id)
        if kind == "ACTION_DENIED" and set(body.keys()) == {"reason_code"}:
            return ExecutorGuardianDenial(request_id, body["reason_code"])
        if kind != "ACTION_ABORTED" or set(body.keys()) != {"operation_id"}:
            raise ExecutorGuardianClientError("UNEXPECTED_GUARDIAN_RESPONSE")
        if body.get("operation_id") != operation_id:
            raise ExecutorGuardianClientError("GUARDIAN_OPERATION_MISMATCH")
        return ExecutorGuardianAbort(request_id, operation_id)

    @classmethod
    def _parse_completion_response(
        cls,
        response,
        *,
        request_id: str,
        operation_id: str,
        expected_type: str,
    ) -> ExecutorGuardianCompletion | ExecutorGuardianDenial:
        kind, body = cls._parse_envelope(response, request_id=request_id)
        if kind == "ACTION_DENIED" and set(body.keys()) == {"reason_code"}:
            return ExecutorGuardianDenial(request_id, body["reason_code"])
        if kind != expected_type or set(body.keys()) != {
            "operation_id", "status", "output_bytes", "output_sha256"
        }:
            raise ExecutorGuardianClientError("UNEXPECTED_GUARDIAN_RESPONSE")
        if body.get("operation_id") != operation_id:
            raise ExecutorGuardianClientError("GUARDIAN_OPERATION_MISMATCH")
        try:
            return ExecutorGuardianCompletion(
                request_id=request_id,
                operation_id=operation_id,
                status=body["status"],
                output_bytes=body["output_bytes"],
                output_sha256=body["output_sha256"],
            )
        except (TypeError, ValueError) as exc:
            raise ExecutorGuardianClientError("INVALID_GUARDIAN_COMPLETION") from exc
