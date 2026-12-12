"""Guardian-side complete-mediation gateway for authenticated Executor requests.

Only explicitly registered Guardian-owned read-only handlers are enabled by
this initial broker. Mutating and external-side-effect operations are rejected
until owner-approved human authentication, operation-specific terminal-state
verification, and lost-response reconciliation are integrated.

Executor code supplies an untrusted proposal, never a handler or authorization
callback. The gateway rebuilds the canonical action from Guardian-owned
operation metadata, issues and consumes the one-use capability, crosses the
GuardianController start boundary, then calls a handler held inside Guardian.
"""
from __future__ import annotations

import hmac
import json
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from guardian.action_canonical import GuardianActionDescription, guardian_action_digest
from guardian.action_policy import GuardianActionPolicy, GuardianOperationRegistry
from guardian.contracts import (
    ActionRequest,
    AuthenticatedExecutorConnection,
    CapabilityConsumeDecision,
    CapabilityIssueDecision,
)
from guardian.controller import GuardianController
from guardian.windows_identity import WindowsPipePeerIdentity
from ipc.protocol import encode_frame


_IDENTIFIER = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_MAX_PENDING_ACTIONS = 128
_MAX_PARAMETERS = 64
_TERMINAL_PROOFS = frozenset({
    "SYNCHRONOUS_TERMINAL_HANDLER",
    "NATIVE_HANDLE_WAIT_CONFIRMED",
    "OPERATION_STATUS_VERIFIED",
})


class GuardianActionGatewayRejected(RuntimeError):
    """Stable fail-closed action gateway error."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class GuardianActionTimeout(TimeoutError):
    pass


@dataclass(frozen=True, slots=True)
class GuardianActionExecutionContext:
    """Cooperative deadline/output contract for a trusted Guardian handler."""

    deadline_monotonic: float
    max_output_bytes: int

    def __post_init__(self) -> None:
        if type(self.deadline_monotonic) not in (int, float):
            raise TypeError("deadline_monotonic must be numeric")
        if type(self.max_output_bytes) is not int or not 0 <= self.max_output_bytes <= 1_048_576:
            raise ValueError("max_output_bytes is out of range")

    def checkpoint(self) -> None:
        """Trusted handlers call before/after blocking work; this is cooperative."""
        if time.monotonic() >= self.deadline_monotonic:
            raise GuardianActionTimeout("GUARDIAN_ACTION_DEADLINE_EXCEEDED")


@dataclass(frozen=True, slots=True)
class GuardianActionExecutionResult:
    """Handler result with an explicit operation-terminal assertion."""

    output: dict[str, Any]
    terminal_confirmed: bool
    completion_proof: str

    def __post_init__(self) -> None:
        if type(self.output) is not dict:
            raise TypeError("output must be an exact dict")
        if type(self.terminal_confirmed) is not bool:
            raise TypeError("terminal_confirmed must be an exact bool")
        if type(self.completion_proof) is not str or self.completion_proof not in _TERMINAL_PROOFS:
            raise ValueError("completion_proof is not an approved terminal-proof code")
        # Validate the complete result against the actual wire codec, and take
        # an owned JSON snapshot so a handler cannot mutate the result later.
        encoded = encode_frame({
            "schema_version": 1,
            "message_type": "HANDLER_RESULT",
            "request_id": "handler-result",
            "body": {"output": self.output},
        })
        payload = json.loads(encoded[10:].decode("utf-8"))
        copied = payload["body"]["output"]
        object.__setattr__(self, "output", copied)


@dataclass(frozen=True, slots=True)
class _PendingGuardianAction:
    executor: AuthenticatedExecutorConnection
    request: ActionRequest
    opaque_token: str
    runtime_id: str
    state_epoch: int
    expires_at_monotonic: float
    timeout_ms: int
    max_output_bytes: int


GuardianActionHandler = Callable[
    [GuardianActionExecutionContext, Mapping[str, Any]],
    GuardianActionExecutionResult,
]


def _message(
    message_type: str,
    request_id: str,
    body: dict[str, Any],
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "message_type": message_type,
        "request_id": request_id,
        "body": body,
    }


def _deny(request_id: str, reason: str) -> dict[str, Any]:
    safe_reason = reason if _IDENTIFIER.fullmatch(reason) else "REQUEST_REJECTED"
    return _message("ACTION_DENIED", request_id, {"reason_code": safe_reason})


class GuardianActionGateway:
    """One-use, Guardian-controlled request gateway for authenticated channels.

    The same GuardianOperationRegistry instance must be supplied to the
    GuardianActionPolicy used when constructing GuardianController. The gateway
    requires a one-to-one mapping between those operations and handlers.
    """

    def __init__(
        self,
        *,
        controller: GuardianController,
        operation_registry: GuardianOperationRegistry,
        handlers: dict[str, GuardianActionHandler],
        max_pending_actions: int = _MAX_PENDING_ACTIONS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if type(controller) is not GuardianController:
            raise TypeError("controller must be an exact GuardianController")
        if type(operation_registry) is not GuardianOperationRegistry:
            raise TypeError("operation_registry must be an exact GuardianOperationRegistry")
        policy = controller.action_authorization_policy
        if (
            type(policy) is not GuardianActionPolicy
            or policy.registry is not operation_registry
        ):
            raise ValueError(
                "Guardian gateway and controller must share the exact GuardianActionPolicy registry"
            )
        if type(handlers) is not dict:
            raise TypeError("handlers must be an exact dict")
        if type(max_pending_actions) is not int or not 1 <= max_pending_actions <= _MAX_PENDING_ACTIONS:
            raise ValueError("max_pending_actions must be between 1 and 128")
        if not callable(clock):
            raise TypeError("clock must be callable")
        if set(handlers) != set(operation_registry.operation_ids):
            raise ValueError("Guardian handlers must exactly match the Guardian operation allowlist")
        for operation_id, spec in ((item, operation_registry.get(item)) for item in operation_registry.operation_ids):
            if spec is None or spec.risk != "READ_ONLY" or spec.retry_policy != "IDEMPOTENT":
                raise ValueError(
                    "initial IPC broker permits only Guardian-allowlisted READ_ONLY/IDEMPOTENT operations"
                )
            if not callable(handlers[operation_id]):
                raise TypeError("every Guardian operation handler must be callable")

        self._controller = controller
        self._registry = operation_registry
        self._handlers = MappingProxyType(dict(handlers))
        self._max_pending = max_pending_actions
        self._clock = clock
        self._lock = threading.RLock()
        self._pending: dict[tuple[str, str], _PendingGuardianAction] = {}

    def handle_message(
        self,
        channel: Any,
        message: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Handle one authenticated message; unsupported/malformed requests deny."""
        request_id = "invalid-request"
        try:
            from guardian.windows_ipc import GuardianExecutorChannel

            if type(channel) is not GuardianExecutorChannel:
                raise GuardianActionGatewayRejected("UNAUTHENTICATED_CHANNEL")
            connection = channel.executor_connection
            if type(connection) is not AuthenticatedExecutorConnection:
                raise GuardianActionGatewayRejected("UNAUTHENTICATED_CHANNEL")
            if (
                channel.session.local_id != "guardian"
                or channel.session.peer_id != "executor"
                or type(channel.peer_identity) is not WindowsPipePeerIdentity
            ):
                raise GuardianActionGatewayRejected("UNAUTHENTICATED_CHANNEL")
            if not isinstance(message, Mapping):
                raise GuardianActionGatewayRejected("MALFORMED_MESSAGE")
            if (
                set(message.keys()) != {"schema_version", "message_type", "request_id", "body"}
                or type(message.get("schema_version")) is not int
                or message.get("schema_version") != 1
                or type(message.get("request_id")) is not str
                or not _IDENTIFIER.fullmatch(message.get("request_id"))
                or type(message.get("message_type")) is not str
            ):
                raise GuardianActionGatewayRejected("MALFORMED_ENVELOPE")
            request_id = message["request_id"]
            body = message.get("body")
            if not isinstance(body, Mapping):
                raise GuardianActionGatewayRejected("MALFORMED_BODY")
            message_type = message["message_type"]
            if message_type == "ACTION_AUTHORIZE":
                return self._authorize(connection, request_id, body)
            if message_type == "ACTION_EXECUTE":
                return self._execute(connection, request_id, body)
            raise GuardianActionGatewayRejected("UNSUPPORTED_MESSAGE_TYPE")
        except GuardianActionGatewayRejected as exc:
            return _deny(request_id, exc.code)
        except Exception:
            # Exceptions from parsing, storage, or policy are not permission.
            return _deny(request_id, "GUARDIAN_ACTION_GATE_UNAVAILABLE")

    def serve_once(self, channel: Any, *, timeout_ms: int = 5000) -> dict[str, Any]:
        """Receive, authorize/execute, and send exactly one framed request."""
        try:
            incoming = channel.receive_message(timeout_ms=timeout_ms)
            response = self.handle_message(channel, incoming)
            channel.send_message(response, timeout_ms=timeout_ms)
            return response
        except Exception:
            connection = getattr(channel, "executor_connection", None)
            if type(connection) is AuthenticatedExecutorConnection:
                self.drop_connection(connection)
            raise

    def drop_connection(self, executor: AuthenticatedExecutorConnection) -> int:
        """Forget pending requests and revoke this connection's unused grants."""
        if type(executor) is not AuthenticatedExecutorConnection:
            raise TypeError("executor must be an authenticated connection identity")
        with self._lock:
            keys = [
                key for key, pending in self._pending.items()
                if pending.executor == executor
            ]
            for key in keys:
                del self._pending[key]
        return self._controller.revoke_executor_connection(executor=executor)

    def _authorize(
        self,
        executor: AuthenticatedExecutorConnection,
        request_id: str,
        body: Mapping[str, Any],
    ) -> dict[str, Any]:
        expected_fields = {
            "operation_id", "schema_version", "timeout_ms",
            "max_output_bytes", "parameters",
        }
        if set(body.keys()) != expected_fields:
            raise GuardianActionGatewayRejected("ACTION_PROPOSAL_SCHEMA_MISMATCH")
        operation_id = body.get("operation_id")
        if type(operation_id) is not str or not _IDENTIFIER.fullmatch(operation_id):
            raise GuardianActionGatewayRejected("INVALID_OPERATION_ID")
        spec = self._registry.get(operation_id)
        if spec is None:
            raise GuardianActionGatewayRejected("UNKNOWN_OPERATION")
        schema_version = body.get("schema_version")
        timeout_ms = body.get("timeout_ms")
        max_output_bytes = body.get("max_output_bytes")
        if type(schema_version) is not int or schema_version != spec.schema_version:
            raise GuardianActionGatewayRejected("SCHEMA_VERSION_MISMATCH")
        if (
            type(timeout_ms) is not int or not 1 <= timeout_ms <= spec.max_timeout_ms
            or type(max_output_bytes) is not int
            or not 0 <= max_output_bytes <= spec.max_output_bytes
        ):
            raise GuardianActionGatewayRejected("ACTION_LIMIT_EXCEEDED")
        supplied = body.get("parameters")
        if not isinstance(supplied, Mapping) or len(supplied) > _MAX_PARAMETERS:
            raise GuardianActionGatewayRejected("INVALID_PARAMETERS")
        parameters: list[tuple[str, Any]] = []
        for name, value in supplied.items():
            if type(name) is not str or not name:
                raise GuardianActionGatewayRejected("INVALID_PARAMETER_NAME")
            if type(value) not in (str, int, bool):
                raise GuardianActionGatewayRejected("INVALID_PARAMETER_TYPE")
            parameters.append((name, value))
        parameters.sort(key=lambda pair: pair[0])

        snapshot = self._controller.snapshot()
        if (
            type(snapshot.runtime_id) is not str
            or not snapshot.action_gate_open
            or snapshot.epoch < 0
        ):
            raise GuardianActionGatewayRejected("ACTION_GATE_CLOSED")
        action = GuardianActionDescription(
            request_id=request_id,
            runtime_id=snapshot.runtime_id,
            state_epoch=snapshot.epoch,
            operation_id=operation_id,
            schema_version=spec.schema_version,
            timeout_ms=timeout_ms,
            max_output_bytes=max_output_bytes,
            risk=spec.risk,
            retry_policy=spec.retry_policy,
            requires_human_approval=spec.requires_human_approval,
            parameters=tuple(parameters),
        )
        request = ActionRequest(
            request_id=request_id,
            operation_id=operation_id,
            canonical_action_digest=guardian_action_digest(action),
            canonical_action=action,
        )
        key = (executor.connection_id, request_id)
        with self._lock:
            self._prune_expired_locked()
            if key in self._pending:
                raise GuardianActionGatewayRejected("DUPLICATE_REQUEST")
            if len(self._pending) >= self._max_pending:
                raise GuardianActionGatewayRejected("GATEWAY_CAPACITY_EXCEEDED")
            issued = self._controller.issue_action_capability(
                executor=executor,
                request=request,
            )
            if (
                issued.decision is not CapabilityIssueDecision.ISSUED
                or type(issued.opaque_token) is not str
                or type(issued.expires_at_monotonic) not in (int, float)
            ):
                raise GuardianActionGatewayRejected(issued.decision.value)
            pending = _PendingGuardianAction(
                executor=executor,
                request=request,
                opaque_token=issued.opaque_token,
                runtime_id=snapshot.runtime_id,
                state_epoch=snapshot.epoch,
                expires_at_monotonic=float(issued.expires_at_monotonic),
                timeout_ms=timeout_ms,
                max_output_bytes=max_output_bytes,
            )
            self._pending[key] = pending
        return _message(
            "ACTION_AUTHORIZED",
            request_id,
            {
                "operation_id": operation_id,
                "capability": issued.opaque_token,
                "state_epoch": snapshot.epoch,
                "runtime_id": snapshot.runtime_id,
            },
        )

    def _execute(
        self,
        executor: AuthenticatedExecutorConnection,
        request_id: str,
        body: Mapping[str, Any],
    ) -> dict[str, Any]:
        if set(body.keys()) != {"capability"}:
            raise GuardianActionGatewayRejected("ACTION_EXECUTE_SCHEMA_MISMATCH")
        token = body.get("capability")
        if type(token) is not str or not 32 <= len(token) <= 256:
            raise GuardianActionGatewayRejected("INVALID_CAPABILITY")
        key = (executor.connection_id, request_id)
        with self._lock:
            self._prune_expired_locked()
            pending = self._pending.get(key)
            if pending is None:
                raise GuardianActionGatewayRejected("UNKNOWN_OR_REPLAYED_REQUEST")
            if (
                pending.executor != executor
                or not hmac.compare_digest(pending.opaque_token, token)
            ):
                raise GuardianActionGatewayRejected("CAPABILITY_MISMATCH")
            # Remove before consumption. A concurrent duplicate Execute cannot
            # race the same token into two handler calls, even before the ledger.
            del self._pending[key]

        consumed = self._controller.consume_action_capability(
            executor=executor,
            opaque_token=token,
            request=pending.request,
        )
        if consumed.decision is not CapabilityConsumeDecision.CONSUMED:
            raise GuardianActionGatewayRejected(consumed.decision.value)
        if (
            consumed.state_epoch != pending.state_epoch
            or consumed.runtime_id != pending.runtime_id
            or consumed.request_id != request_id
            or consumed.operation_id != pending.request.operation_id
        ):
            # Capability was consumed, but its exact binding is not what we
            # expected. Do not invoke a handler; leave reconciliation to Guardian.
            raise GuardianActionGatewayRejected("CONSUMED_CAPABILITY_BINDING_MISMATCH")

        started = self._controller.start_authorized_action(
            executor=executor,
            request=pending.request,
            state_epoch=pending.state_epoch,
        )
        if not started.applied:
            self._controller.abort_unstarted_action(
                executor=executor,
                request=pending.request,
                state_epoch=pending.state_epoch,
            )
            raise GuardianActionGatewayRejected(started.reason_code)

        handler = self._handlers[pending.request.operation_id]
        context = GuardianActionExecutionContext(
            deadline_monotonic=self._clock() + (pending.timeout_ms / 1000.0),
            max_output_bytes=pending.max_output_bytes,
        )
        try:
            action_parameters = MappingProxyType(
                dict(pending.request.canonical_action.parameters)
            )
            result = handler(context, action_parameters)
            if type(result) is not GuardianActionExecutionResult or not result.terminal_confirmed:
                raise GuardianActionGatewayRejected("HANDLER_TERMINAL_STATE_UNVERIFIED")
            result_message = _message(
                "ACTION_RESULT",
                request_id,
                {
                    "status": "SUCCEEDED",
                    "operation_id": pending.request.operation_id,
                    "completion_proof": result.completion_proof,
                    "result": result.output,
                },
            )
            encoded_result = json.dumps(
                result.output, ensure_ascii=False, separators=(",", ":"), allow_nan=False
            ).encode("utf-8", "strict")
            if len(encoded_result) > pending.max_output_bytes:
                raise GuardianActionGatewayRejected("ACTION_OUTPUT_LIMIT_EXCEEDED")
        except Exception:
            # A handler exception, timeout, unverified terminal state, or
            # oversized output does not prove the operation has stopped. Keep
            # the STARTED reservation in-flight for explicit reconciliation.
            raise GuardianActionGatewayRejected("ACTION_OUTCOME_UNKNOWN")

        completed = self._controller.complete_authorized_action(
            executor=executor,
            request=pending.request,
            state_epoch=pending.state_epoch,
            runtime_id=pending.runtime_id,
        )
        if not completed.applied:
            raise GuardianActionGatewayRejected("ACTION_COMPLETION_UNVERIFIED")
        return result_message

    def _prune_expired_locked(self) -> None:
        now = self._clock()
        expired = [
            key for key, pending in self._pending.items()
            if now >= pending.expires_at_monotonic
        ]
        for key in expired:
            del self._pending[key]
