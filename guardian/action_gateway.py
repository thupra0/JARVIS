"""Guardian-side capability and lifecycle gate for authenticated Executor requests.

Guardian validates proposals and owns the action state machine. It never owns or
calls an Executor operation handler. The Executor must wait for ACTION_STARTED
before invoking its local read-only handler, then send a single completion
attestation. Only SUCCEEDED is accepted as a terminal completion; every
non-success status leaves the STARTED action unresolved. Completion claims are
not a cryptographic proof of arbitrary side-effect termination; the initial
registry therefore admits READ_ONLY and IDEMPOTENT operations only. Unresolved
STARTED actions remain visible to Guardian shutdown/recovery.
"""
from __future__ import annotations

import hmac
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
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


_IDENTIFIER = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MAX_PENDING_ACTIONS = 128
_MAX_PARAMETERS = 64
_MAX_OUTPUT_BYTES = 1_048_576
_COMPLETION_PROOF = "EXECUTOR_READ_ONLY_HANDLER_RETURNED"
_TERMINAL_STATUSES = frozenset({
    "SUCCEEDED",
    "HANDLER_FAILED",
    "CANCELLED",
    "TIMED_OUT",
    "OUTPUT_LIMIT_EXCEEDED",
})


class GuardianActionGatewayRejected(RuntimeError):
    """Stable fail-closed action gateway error."""

    def __init__(self, code: str) -> None:
        if type(code) is not str or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", code):
            raise ValueError("invalid gateway rejection code")
        self.code = code
        super().__init__(code)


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
    """One-use Guardian authorization and lifecycle gate.

    The operation registry must be the exact same object as the registry held
    by the controller's GuardianActionPolicy. No Executor handler, callback,
    process launcher or side-effect adapter is accepted by this class.
    """

    def __init__(
        self,
        *,
        controller: GuardianController,
        operation_registry: GuardianOperationRegistry,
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
        if type(max_pending_actions) is not int or not 1 <= max_pending_actions <= _MAX_PENDING_ACTIONS:
            raise ValueError("max_pending_actions must be between 1 and 128")
        if not callable(clock):
            raise TypeError("clock must be callable")
        for operation_id in operation_registry.operation_ids:
            spec = operation_registry.get(operation_id)
            if (
                spec is None
                or spec.risk != "READ_ONLY"
                or spec.retry_policy != "IDEMPOTENT"
            ):
                raise ValueError(
                    "initial IPC broker permits only Guardian-allowlisted READ_ONLY/IDEMPOTENT operations"
                )

        self._controller = controller
        self._registry = operation_registry
        self._max_pending = max_pending_actions
        self._clock = clock
        self._lock = threading.RLock()
        self._pending: dict[tuple[str, str], _PendingGuardianAction] = {}
        self._in_flight: dict[tuple[str, str], _PendingGuardianAction] = {}
        # Consumed grants for which Guardian could not prove the start/abort
        # outcome remain tracked for owner/recovery reconciliation.
        self._unresolved: dict[tuple[str, str], _PendingGuardianAction] = {}

    @property
    def in_flight_request_ids(self) -> frozenset[str]:
        with self._lock:
            return frozenset(item.request.request_id for item in self._in_flight.values())

    @property
    def unresolved_request_ids(self) -> frozenset[str]:
        with self._lock:
            return frozenset(item.request.request_id for item in self._unresolved.values())

    @property
    def pending_count(self) -> int:
        with self._lock:
            self._prune_expired_locked()
            return len(self._pending)

    def uses_control_coordinator(self, candidate: object) -> bool:
        """Confirm the service adapter is the controller's exact three-port owner."""
        return self._controller.uses_control_coordinator(candidate)

    @property
    def snapshot(self):
        """Expose the authoritative controller snapshot to the service host."""
        return self._controller.snapshot()

    def freeze_for_new_executor_session(self):
        """Fail closed when a fresh Executor session replaces the old peer."""
        return self._controller.freeze()

    def deny_peer_not_ready(
        self, channel: Any, message: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Audit and deny an authenticated action until its peer gate is ready."""
        request_id = "invalid-request"
        try:
            from guardian.windows_ipc import GuardianExecutorChannel

            if type(channel) is not GuardianExecutorChannel:
                raise GuardianActionGatewayRejected("UNAUTHENTICATED_CHANNEL")
            connection = channel.executor_connection
            if (
                type(connection) is not AuthenticatedExecutorConnection
                or channel.session.local_id != "guardian"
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
                or message.get("message_type") not in {
                    "ACTION_AUTHORIZE", "ACTION_EXECUTE", "ACTION_ABORT", "ACTION_COMPLETE"
                }
                or not isinstance(message.get("body"), Mapping)
            ):
                raise GuardianActionGatewayRejected("MALFORMED_ENVELOPE")
            request_id = message["request_id"]
            result = self._controller.record_action_denial(
                request_id=request_id,
                reason_code="PEER_CONTROL_NOT_READY",
            )
            if not result.applied:
                return _deny(request_id, "PERSISTENCE_UNAVAILABLE")
            return _deny(request_id, "PEER_CONTROL_NOT_READY")
        except GuardianActionGatewayRejected as exc:
            return _deny(request_id, exc.code)
        except Exception:
            return _deny(request_id, "GUARDIAN_ACTION_GATE_UNAVAILABLE")

    def handle_message(
        self,
        channel: Any,
        message: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Handle one authenticated message; malformed requests always deny."""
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

            kind = message["message_type"]
            if kind == "ACTION_AUTHORIZE":
                return self._authorize(connection, request_id, body)
            if kind == "ACTION_EXECUTE":
                return self._execute(connection, request_id, body)
            if kind == "ACTION_ABORT":
                return self._abort(connection, request_id, body)
            if kind == "ACTION_COMPLETE":
                return self._complete(connection, request_id, body)
            raise GuardianActionGatewayRejected("UNSUPPORTED_MESSAGE_TYPE")
        except GuardianActionGatewayRejected as exc:
            return _deny(request_id, exc.code)
        except Exception:
            return _deny(request_id, "GUARDIAN_ACTION_GATE_UNAVAILABLE")

    def serve_once(self, channel: Any, *, timeout_ms: int = 5000) -> dict[str, Any]:
        """Receive, gate, and send exactly one authenticated request."""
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
        """Revoke unused grants but preserve STARTED work for reconciliation."""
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
            or not 0 <= max_output_bytes <= min(spec.max_output_bytes, _MAX_OUTPUT_BYTES)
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
            if any(
                k[0] == executor.connection_id
                for mapping in (self._pending, self._in_flight, self._unresolved)
                for k in mapping
            ):
                raise GuardianActionGatewayRejected("CONNECTION_ACTION_ALREADY_ACTIVE")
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
            del self._pending[key]

            try:
                consumed = self._controller.consume_action_capability(
                    executor=executor,
                    opaque_token=token,
                    request=pending.request,
                )
            except Exception:
                self._unresolved[key] = pending
                raise GuardianActionGatewayRejected("CAPABILITY_CONSUMPTION_UNRESOLVED")

            if consumed.decision is not CapabilityConsumeDecision.CONSUMED:
                raise GuardianActionGatewayRejected(consumed.decision.value)
            if (
                consumed.state_epoch != pending.state_epoch
                or consumed.runtime_id != pending.runtime_id
                or consumed.request_id != request_id
                or consumed.operation_id != pending.request.operation_id
            ):
                self._unresolved[key] = pending
                raise GuardianActionGatewayRejected("CONSUMED_CAPABILITY_BINDING_MISMATCH")

            try:
                started = self._controller.start_authorized_action(
                    executor=executor,
                    request=pending.request,
                    state_epoch=pending.state_epoch,
                )
            except Exception:
                self._unresolved[key] = pending
                raise GuardianActionGatewayRejected("ACTION_START_UNRESOLVED")

            if not started.applied:
                aborted = self._controller.abort_unstarted_action(
                    executor=executor,
                    request=pending.request,
                    state_epoch=pending.state_epoch,
                )
                if not aborted.applied:
                    self._unresolved[key] = pending
                    raise GuardianActionGatewayRejected("ACTION_ABORT_UNVERIFIED")
                raise GuardianActionGatewayRejected(started.reason_code)

            self._in_flight[key] = pending

        return _message(
            "ACTION_STARTED",
            request_id,
            {
                "operation_id": pending.request.operation_id,
                "state_epoch": pending.state_epoch,
                "runtime_id": pending.runtime_id,
            },
        )

    def _abort(
        self,
        executor: AuthenticatedExecutorConnection,
        request_id: str,
        body: Mapping[str, Any],
    ) -> dict[str, Any]:
        if set(body.keys()) != {"capability"}:
            raise GuardianActionGatewayRejected("ACTION_ABORT_SCHEMA_MISMATCH")
        token = body.get("capability")
        if type(token) is not str or not 32 <= len(token) <= 256:
            raise GuardianActionGatewayRejected("INVALID_CAPABILITY")
        key = (executor.connection_id, request_id)
        with self._lock:
            pending = self._pending.get(key)
            if pending is None:
                raise GuardianActionGatewayRejected("UNKNOWN_OR_ALREADY_CONSUMED_REQUEST")
            if pending.executor != executor or not hmac.compare_digest(
                pending.opaque_token, token
            ):
                raise GuardianActionGatewayRejected("CAPABILITY_MISMATCH")
            del self._pending[key]
            self._controller.revoke_executor_connection(executor=executor)
        return _message("ACTION_ABORTED", request_id, {
            "operation_id": pending.request.operation_id,
        })

    def _complete(
        self,
        executor: AuthenticatedExecutorConnection,
        request_id: str,
        body: Mapping[str, Any],
    ) -> dict[str, Any]:
        expected = {
            "operation_id", "status", "completion_proof",
            "output_bytes", "output_sha256",
        }
        if set(body.keys()) != expected:
            raise GuardianActionGatewayRejected("ACTION_COMPLETE_SCHEMA_MISMATCH")
        key = (executor.connection_id, request_id)
        with self._lock:
            pending = self._in_flight.get(key)
            if pending is None or pending.executor != executor:
                raise GuardianActionGatewayRejected("UNKNOWN_OR_NOT_STARTED_REQUEST")
            if body.get("operation_id") != pending.request.operation_id:
                raise GuardianActionGatewayRejected("COMPLETION_OPERATION_MISMATCH")
            status = body.get("status")
            proof = body.get("completion_proof")
            output_bytes = body.get("output_bytes")
            output_sha256 = body.get("output_sha256")
            if type(status) is not str or status not in _TERMINAL_STATUSES:
                raise GuardianActionGatewayRejected("INVALID_TERMINAL_STATUS")
            if status != "SUCCEEDED":
                # A non-success status cannot prove that a started operation
                # had no external effect. Keep it in-flight for reconciliation.
                raise GuardianActionGatewayRejected("ACTION_COMPLETION_OUTCOME_UNKNOWN")
            if proof != _COMPLETION_PROOF:
                raise GuardianActionGatewayRejected("INVALID_EXECUTOR_COMPLETION_PROOF")
            if (
                type(output_bytes) is not int
                or not 0 <= output_bytes <= pending.max_output_bytes
                or type(output_sha256) is not str
                or not _SHA256.fullmatch(output_sha256)
            ):
                raise GuardianActionGatewayRejected("INVALID_COMPLETION_RECEIPT")

            completed = self._controller.complete_authorized_action(
                executor=executor,
                request=pending.request,
                state_epoch=pending.state_epoch,
                runtime_id=pending.runtime_id,
            )
            if (
                not completed.applied
                or completed.reason_code != "ACTION_COMPLETED"
            ):
                # Registry completion without a durable Guardian audit commit
                # is not an acknowledged completion. Preserve this gateway
                # record so shutdown/recovery cannot mistake it for resolved.
                raise GuardianActionGatewayRejected("ACTION_COMPLETION_UNVERIFIED")
            del self._in_flight[key]

        return _message(
            "ACTION_COMPLETED",
            request_id,
            {
                "operation_id": pending.request.operation_id,
                "status": status,
                "output_bytes": output_bytes,
                "output_sha256": output_sha256,
            },
        )

    def _prune_expired_locked(self) -> None:
        now = self._clock()
        expired = [
            key for key, pending in self._pending.items()
            if now >= pending.expires_at_monotonic
        ]
        for key in expired:
            del self._pending[key]
