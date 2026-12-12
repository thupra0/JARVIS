"""Executor-side client for the authenticated Guardian named-pipe channel.

This module contains no process launcher, shell handler, dynamic import or
side-effect adapter. It can submit only strict typed proposal metadata through
the OS-authenticated, HMAC-protected channel. Guardian independently applies
its own empty-by-default operation allowlist and capability/start gates.

The initial Guardian gateway executes only its own registered read-only
handlers. This client is transport glue, not a general-purpose Executor runtime.
"""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping

from guardian.windows_identity import WindowsServicePeerExpectation
from guardian.windows_ipc import (
    GuardianExecutorChannel,
    connect_executor_to_guardian,
)


_IDENTIFIER = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_OPERATION_ID = re.compile(r"^[a-z][a-z0-9_.:-]{0,63}$")
_PARAMETER_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_MAX_REQUESTS_PER_CONNECTION = 4096
_MAX_PARAMETERS = 64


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
class ExecutorGuardianResult:
    request_id: str
    operation_id: str
    status: str
    completion_proof: str
    result: Mapping[str, Any]

    def __post_init__(self) -> None:
        if type(self.request_id) is not str or not _IDENTIFIER.fullmatch(self.request_id):
            raise ValueError("request_id is invalid")
        if type(self.operation_id) is not str or not _OPERATION_ID.fullmatch(self.operation_id):
            raise ValueError("operation_id is invalid")
        if self.status != "SUCCEEDED":
            raise ValueError("status must be SUCCEEDED")
        if type(self.completion_proof) is not str or not _IDENTIFIER.fullmatch(self.completion_proof):
            raise ValueError("completion_proof is invalid")
        if not isinstance(self.result, Mapping):
            raise TypeError("result must be a mapping")
        object.__setattr__(self, "result", MappingProxyType(dict(self.result)))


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
        self._used_request_ids: set[str] = set()
        self._issued_grants: dict[str, ExecutorGuardianGrant] = {}
        self._lock = threading.RLock()
        self._closed = False

    @property
    def connected(self) -> bool:
        with self._lock:
            return self._channel is not None and not self._closed

    def connect(self) -> None:
        with self._lock:
            if self._closed:
                raise ExecutorGuardianClientError("CLIENT_CLOSED")
            if self._channel is not None:
                raise ExecutorGuardianClientError("CLIENT_ALREADY_CONNECTED")
            try:
                channel = connect_executor_to_guardian(
                    self._pipe_name,
                    expected_guardian=self._expected_guardian,
                    timeout_ms=self._timeout_ms,
                )
            except Exception as exc:
                self._closed = True
                raise ExecutorGuardianClientError("GUARDIAN_CONNECTION_FAILED") from exc
            if type(channel) is not GuardianExecutorChannel:
                self._closed = True
                raise ExecutorGuardianClientError("INVALID_GUARDIAN_CHANNEL")
            if (
                channel.session.local_id != "executor"
                or channel.session.peer_id != "guardian"
                or channel.executor_connection is not None
            ):
                try:
                    channel.close()
                finally:
                    self._closed = True
                raise ExecutorGuardianClientError("UNEXPECTED_CHANNEL_ROLE")
            self._channel = channel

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
        """Ask Guardian to authorize an exact operation proposal.

        The client does not decide risk, retry semantics, required approval,
        canonical digest, runtime ID or state epoch. Guardian supplies those
        from its own policy and current state.
        """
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
                channel.send_message(message, timeout_ms=self._timeout_ms)
                response = channel.receive_message(timeout_ms=self._timeout_ms)
            except Exception as exc:
                self._close_after_transport_failure()
                raise ExecutorGuardianClientError("GUARDIAN_TRANSPORT_FAILED") from exc
            parsed = self._parse_authorization_response(
                response, request_id=request_id, operation_id=operation_id
            )
            if type(parsed) is ExecutorGuardianGrant:
                self._issued_grants[request_id] = parsed
            return parsed

    def execute_authorized(
        self,
        grant: ExecutorGuardianGrant,
    ) -> ExecutorGuardianResult | ExecutorGuardianDenial:
        """Redeem one grant once; the channel session binds the response to Guardian."""
        if type(grant) is not ExecutorGuardianGrant:
            raise TypeError("grant must be an exact ExecutorGuardianGrant")
        with self._lock:
            channel = self._require_channel()
            issued = self._issued_grants.get(grant.request_id)
            if issued is None:
                raise ExecutorGuardianClientError("GRANT_NOT_ISSUED_BY_THIS_CLIENT")
            if issued != grant:
                raise ExecutorGuardianClientError("GRANT_BINDING_MISMATCH")
            # Consume the client-side copy before writing. A lost response is
            # ambiguous, so this client will never retry the same one-use grant.
            del self._issued_grants[grant.request_id]
            try:
                channel.send_message(
                    {
                        "schema_version": 1,
                        "message_type": "ACTION_EXECUTE",
                        "request_id": grant.request_id,
                        "body": {"capability": grant.capability},
                    },
                    timeout_ms=self._timeout_ms,
                )
                response = channel.receive_message(timeout_ms=self._timeout_ms)
            except Exception as exc:
                self._close_after_transport_failure()
                raise ExecutorGuardianClientError("GUARDIAN_TRANSPORT_FAILED") from exc
            return self._parse_execution_response(
                response, request_id=grant.request_id,
                operation_id=grant.operation_id,
            )

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            channel = self._channel
            self._channel = None
        if channel is not None:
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
        if self._closed or type(self._channel) is not GuardianExecutorChannel:
            raise ExecutorGuardianClientError("CLIENT_NOT_CONNECTED")
        return self._channel

    def _close_after_transport_failure(self) -> None:
        channel = self._channel
        self._channel = None
        self._closed = True
        if channel is not None:
            try:
                channel.close()
            except Exception:
                pass

    @staticmethod
    def _parse_authorization_response(
        response,
        *,
        request_id: str,
        operation_id: str,
    ) -> ExecutorGuardianGrant | ExecutorGuardianDenial:
        if not isinstance(response, Mapping):
            raise ExecutorGuardianClientError("MALFORMED_GUARDIAN_RESPONSE")
        if (
            response.get("request_id") != request_id
            or response.get("schema_version") != 1
            or type(response.get("schema_version")) is not int
        ):
            raise ExecutorGuardianClientError("GUARDIAN_RESPONSE_BINDING_MISMATCH")
        body = response.get("body")
        if not isinstance(body, Mapping):
            raise ExecutorGuardianClientError("MALFORMED_GUARDIAN_RESPONSE")
        kind = response.get("message_type")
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

    @staticmethod
    def _parse_execution_response(
        response,
        *,
        request_id: str,
        operation_id: str,
    ) -> ExecutorGuardianResult | ExecutorGuardianDenial:
        if not isinstance(response, Mapping):
            raise ExecutorGuardianClientError("MALFORMED_GUARDIAN_RESPONSE")
        if (
            response.get("request_id") != request_id
            or type(response.get("schema_version")) is not int
            or response.get("schema_version") != 1
        ):
            raise ExecutorGuardianClientError("GUARDIAN_RESPONSE_BINDING_MISMATCH")
        body = response.get("body")
        if not isinstance(body, Mapping):
            raise ExecutorGuardianClientError("MALFORMED_GUARDIAN_RESPONSE")
        kind = response.get("message_type")
        if kind == "ACTION_DENIED" and set(body.keys()) == {"reason_code"}:
            return ExecutorGuardianDenial(request_id, body["reason_code"])
        if kind != "ACTION_RESULT" or set(body.keys()) != {
            "status", "operation_id", "completion_proof", "result"
        }:
            raise ExecutorGuardianClientError("UNEXPECTED_GUARDIAN_RESPONSE")
        if body.get("operation_id") != operation_id:
            raise ExecutorGuardianClientError("GUARDIAN_OPERATION_MISMATCH")
        if not isinstance(body.get("result"), Mapping):
            raise ExecutorGuardianClientError("INVALID_GUARDIAN_RESULT")
        try:
            return ExecutorGuardianResult(
                request_id=request_id,
                operation_id=operation_id,
                status=body["status"],
                completion_proof=body["completion_proof"],
                result=body["result"],
            )
        except (TypeError, ValueError) as exc:
            raise ExecutorGuardianClientError("INVALID_GUARDIAN_RESULT") from exc
