"""Local Executor dispatch that cannot enter a handler before Guardian says STARTED.

The dispatcher remains a trusted, in-process reference runtime, not an OS
isolation boundary. This adapter makes the protocol ordering explicit:
authorize -> Guardian STARTED acknowledgement -> local handler -> one-time
completion attestation. A lost STARTED/COMPLETED response is never retried.
"""
from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass
from typing import Mapping

from executor.dispatcher import DispatchResult, DispatchStatus, InProcessDispatcher
from guardian.ipc_control import (
    GuardianControlMessage,
    GuardianControlType,
    make_guardian_control_ack,
    parse_guardian_control_message,
)
from executor.registry import (
    OperationRegistry,
    OperationRisk,
    OperationSpec,
    OperationProposal,
    RetryPolicy,
    ValidatedOperationProposal,
)
from executor.windows_client import (
    ExecutorGuardianAbort,
    ExecutorGuardianClient,
    ExecutorGuardianClientError,
    ExecutorGuardianCompletion,
    ExecutorGuardianDenial,
    ExecutorGuardianGrant,
    ExecutorGuardianStart,
)


@dataclass(slots=True)
class _DispatchExchange:
    request_id: str
    grant: ExecutorGuardianGrant | None = None
    authorization_denial: str | None = None
    authorization_error: str | None = None
    start_attempted: bool = False
    started: bool = False
    start_denial: str | None = None
    start_outcome_unknown: bool = False


class GuardianBoundExecutor:
    """Execute registered local handlers only after Guardian confirms STARTED.

    Only READ_ONLY/IDEMPOTENT operations are admitted. FREEZE and SHUTDOWN
    signal every active dispatch cancellation token; handlers must checkpoint
    before and after side effects because Python cannot safely preempt arbitrary
    in-flight code. The completion message is an Executor attestation that its
    handler call returned; it is not proof that a compromised process did not
    create child work.
    """

    def __init__(
        self,
        *,
        registry: OperationRegistry,
        handlers: dict[str, object],
        guardian_client: ExecutorGuardianClient,
        rate_per_second: float = 5.0,
        burst_capacity: int = 10,
    ) -> None:
        if type(registry) is not OperationRegistry:
            raise TypeError("registry must be an exact OperationRegistry")
        if type(handlers) is not dict:
            raise TypeError("handlers must be an exact dict")
        if type(guardian_client) is not ExecutorGuardianClient:
            raise TypeError("guardian_client must be an exact ExecutorGuardianClient")
        if any(type(key) is not str or not callable(value) for key, value in handlers.items()):
            raise TypeError("handlers must map exact operation IDs to callables")
        if set(handlers) != set(registry.operation_ids):
            raise ValueError("handler IDs must exactly match the Executor operation registry")
        for operation_id in registry.operation_ids:
            spec = registry.get_spec(operation_id)
            if (
                type(spec) is not OperationSpec
                or spec.risk is not OperationRisk.READ_ONLY
                or spec.retry_policy is not RetryPolicy.IDEMPOTENT
                or spec.requires_human_approval
            ):
                raise ValueError(
                    "initial Guardian-bound Executor permits only READ_ONLY/IDEMPOTENT operations"
                )

        self._client = guardian_client
        self._lock = threading.Lock()
        self._control_lock = threading.RLock()
        self._control_running = threading.Event()
        self._active_cancel_events: set[threading.Event] = set()
        self._control_state = "FROZEN"
        self._control_runtime_id: str | None = None
        self._control_epoch: int | None = None
        self._control_seen: dict[str, tuple[tuple[object, ...], bool, str]] = {}
        self._current: _DispatchExchange | None = None
        self._connection_watch_stop = threading.Event()
        self._connection_watch_thread: threading.Thread | None = None
        guarded_handlers = {
            operation_id: self._guard_handler(handler)
            for operation_id, handler in handlers.items()
        }
        self._dispatcher = InProcessDispatcher(
            registry,
            guarded_handlers,
            authorizer=self._authorize,
            start_callback=self._start,
            rate_per_second=rate_per_second,
            burst_capacity=burst_capacity,
        )
        self._client.set_control_handler(self._handle_guardian_control)
        self._start_connection_watch_if_connected()

    @property
    def connected(self) -> bool:
        return self._client.connected

    def connect(self) -> None:
        self._client.connect()
        self._start_connection_watch_if_connected()

    def close(self) -> None:
        self._connection_watch_stop.set()
        with self._control_lock:
            self._cancel_active_dispatches_locked()
        self._client.close()
        watcher = self._connection_watch_thread
        if watcher is not None and watcher is not threading.current_thread():
            watcher.join(timeout=1.0)

    def _start_connection_watch_if_connected(self) -> None:
        if not self._client.connected:
            return
        with self._control_lock:
            if self._connection_watch_stop.is_set():
                return
            watcher = self._connection_watch_thread
            if watcher is not None and watcher.is_alive():
                return
            watcher = threading.Thread(
                target=self._watch_guardian_connection,
                name="JARVIS-Executor-Guardian-ConnectionWatch",
                daemon=True,
            )
            self._connection_watch_thread = watcher
            try:
                watcher.start()
            except Exception as exc:
                self._connection_watch_thread = None
                self._connection_watch_stop.set()
                self._cancel_active_dispatches_locked()
                self._client.close()
                raise RuntimeError("GUARDIAN_CONNECTION_WATCH_START_FAILED") from exc

    def _watch_guardian_connection(self) -> None:
        while not self._connection_watch_stop.is_set():
            try:
                if self._client.wait_closed(timeout=0.1):
                    if not self._connection_watch_stop.is_set():
                        with self._control_lock:
                            if self._control_state != "DISENGAGED":
                                self._control_state = "FROZEN"
                            self._cancel_active_dispatches_locked()
                    return
            except Exception:
                if not self._connection_watch_stop.is_set():
                    with self._control_lock:
                        if self._control_state != "DISENGAGED":
                            self._control_state = "FROZEN"
                        self._cancel_active_dispatches_locked()
                    self._client.close()
                return

    def dispatch(
        self,
        proposal: OperationProposal,
        *,
        cancel_event: threading.Event | None = None,
    ) -> DispatchResult:
        """Run one request; the local handler is unreachable before ACTION_STARTED."""
        self._start_connection_watch_if_connected()
        with self._lock:
            if not self._client.connected:
                return self._denied_result(proposal, "GUARDIAN_NOT_CONNECTED")
            if cancel_event is not None and type(cancel_event) is not threading.Event:
                return self._denied_result(proposal, "INVALID_CANCELLATION_TOKEN")
            active_cancel_event = cancel_event or threading.Event()
            with self._control_lock:
                if not self._control_running.is_set():
                    return self._denied_result(proposal, "EXECUTOR_CONTROL_GATE_CLOSED")
                self._active_cancel_events.add(active_cancel_event)
            exchange = _DispatchExchange(request_id=secrets.token_hex(16))
            self._current = exchange
            try:
                result = self._dispatcher.dispatch(
                    proposal,
                    cancel_event=active_cancel_event,
                )
            except Exception:
                # If a start was acknowledged, but the dispatcher itself fails
                # before the handler's terminal return is known, leave Guardian
                # in-flight. Do not fabricate completion or retry.
                if exchange.started:
                    self._client.close()
                    return self._unresolved_result(proposal, "EXECUTOR_DISPATCH_OUTCOME_UNKNOWN")
                if exchange.grant is not None and not exchange.start_attempted:
                    self._abort_unused_grant(exchange)
                return self._denied_result(proposal, "EXECUTOR_DISPATCH_FAILED")
            finally:
                self._current = None
                with self._control_lock:
                    self._active_cancel_events.discard(active_cancel_event)

            if exchange.authorization_denial is not None:
                return self._denied_result(proposal, exchange.authorization_denial)
            if exchange.authorization_error is not None:
                if exchange.grant is not None and not exchange.start_attempted:
                    self._abort_unused_grant(exchange)
                return self._denied_result(proposal, exchange.authorization_error)
            if exchange.grant is None:
                # Registry rejection or local admission/cancellation happened
                # before a Guardian grant was issued.
                return result

            if not exchange.start_attempted:
                # Guardian issued permission, but Dispatcher never reached the
                # start boundary (for example timeout/cancellation while queued).
                self._abort_unused_grant(exchange)
                return result

            if exchange.start_outcome_unknown:
                # The request may have crossed STARTED and only the response was
                # lost. Never run the handler and never send an abort/retry.
                self._client.close()
                return self._unresolved_result(proposal, "GUARDIAN_START_ACKNOWLEDGEMENT_LOST")

            if exchange.start_denial is not None:
                return self._denied_result(proposal, exchange.start_denial)

            if not exchange.started:
                self._client.close()
                return self._unresolved_result(proposal, "GUARDIAN_START_STATE_UNKNOWN")

            if result.status is not DispatchStatus.SUCCEEDED:
                # Once Guardian has acknowledged STARTED, every non-success
                # terminal result may follow partial side effects. Do not turn
                # timeout/cancellation/failure into a resolved completion.
                # Closing the session leaves the STARTED action unresolved for
                # trusted reconciliation; no retry or rollback is claimed.
                self._client.close()
                return self._unresolved_result(
                    proposal,
                    f"EXECUTOR_TERMINAL_{result.status.value}_OUTCOME_UNKNOWN",
                )

            try:
                receipt = self._client.complete_action(
                    exchange.grant,
                    status=result.status.value,
                    output=result.output,
                )
            except Exception:
                self._client.close()
                return self._unresolved_result(proposal, "GUARDIAN_COMPLETION_ACKNOWLEDGEMENT_LOST")

            if type(receipt) is ExecutorGuardianDenial:
                self._client.close()
                return self._unresolved_result(proposal, receipt.reason_code)
            if type(receipt) is not ExecutorGuardianCompletion:
                self._client.close()
                return self._unresolved_result(proposal, "INVALID_GUARDIAN_COMPLETION_ACK")

            return result

    def _guard_handler(self, handler):
        def guarded(context, parameters):
            # FREEZE sets the dispatch's cancellation event. Check it around
            # the control-state gate so an in-flight handler receives the
            # dispatcher's normal cooperative-cancellation path.
            context.checkpoint()
            if not self._control_running.is_set():
                context.checkpoint()
                raise RuntimeError("EXECUTOR_CONTROL_GATE_CLOSED")
            context.checkpoint()
            if not self._control_running.is_set():
                context.checkpoint()
                raise RuntimeError("EXECUTOR_CONTROL_GATE_CLOSED")
            # Operation handlers must checkpoint before each side effect. A
            # FREEZE racing this call is observed at that operation safe point.
            return handler(context, parameters)
        return guarded

    def _cancel_active_dispatches_locked(self) -> None:
        """Close admission and signal every operation's cooperative cancel token.

        Caller must hold _control_lock. This never claims to preempt a handler;
        operation handlers must checkpoint before/after side effects.
        """
        self._control_running.clear()
        for cancel_event in tuple(self._active_cancel_events):
            cancel_event.set()

    def _handle_guardian_control(self, value):
        request = parse_guardian_control_message(value)
        accepted = False
        reason = "CONTROL_REJECTED"
        remember_request = True
        fingerprint = (
            request.message_type.value,
            request.runtime_id,
            request.epoch,
            tuple(sorted(request.body.items())),
        )
        with self._control_lock:
            prior = self._control_seen.get(request.request_id)
            if prior is not None:
                prior_fingerprint, prior_accepted, prior_reason = prior
                if prior_fingerprint == fingerprint:
                    accepted, reason = prior_accepted, prior_reason
                else:
                    reason = "CONTROL_REQUEST_ID_REUSED"
                    if request.message_type is GuardianControlType.SHUTDOWN:
                        self._control_state = "DISENGAGED"
                    elif self._control_state != "DISENGAGED":
                        self._control_state = "FROZEN"
                    self._cancel_active_dispatches_locked()
                    remember_request = False
            elif len(self._control_seen) >= 512:
                # Never let exhausted deduplication state leave the Executor
                # admission gate open. A negative ACK keeps Guardian fail-closed;
                # a later reconnect must construct a fresh runtime/session.
                if request.message_type is GuardianControlType.SHUTDOWN:
                    self._control_state = "DISENGAGED"
                elif self._control_state != "DISENGAGED":
                    self._control_state = "FROZEN"
                self._cancel_active_dispatches_locked()
                reason = "CONTROL_REQUEST_BUDGET_EXHAUSTED"
                remember_request = False
            elif self._control_runtime_id is not None and request.runtime_id != self._control_runtime_id:
                reason = "CONTROL_RUNTIME_ID_MISMATCH"
            elif request.message_type is GuardianControlType.FREEZE:
                if self._control_state == "DISENGAGED":
                    reason = "EXECUTOR_DISENGAGED"
                elif self._control_epoch is not None and request.epoch < self._control_epoch:
                    reason = "STALE_CONTROL_EPOCH"
                else:
                    self._control_runtime_id = request.runtime_id
                    self._control_epoch = request.epoch
                    self._control_state = "FROZEN"
                    self._cancel_active_dispatches_locked()
                    accepted, reason = True, "ACKNOWLEDGED"
            elif request.message_type is GuardianControlType.RESUME:
                prior_epoch = request.body["prior_frozen_epoch"]
                if self._control_runtime_id is None:
                    reason = "RESUME_REQUIRES_PRIOR_FREEZE"
                elif self._control_state == "RUNNING" and self._control_epoch == request.epoch:
                    accepted, reason = True, "ACKNOWLEDGED"
                elif self._control_state != "FROZEN":
                    reason = "RESUME_REQUIRES_FROZEN"
                elif self._control_epoch != prior_epoch or request.epoch != prior_epoch + 1:
                    reason = "RESUME_EPOCH_MISMATCH"
                else:
                    self._control_epoch = request.epoch
                    self._control_state = "RUNNING"
                    self._control_running.set()
                    accepted, reason = True, "ACKNOWLEDGED"
            elif request.message_type is GuardianControlType.SHUTDOWN:
                if self._control_epoch is not None and request.epoch < self._control_epoch:
                    reason = "STALE_CONTROL_EPOCH"
                elif self._control_state == "DISENGAGED":
                    accepted, reason = True, "ACKNOWLEDGED"
                else:
                    self._control_runtime_id = request.runtime_id
                    self._control_epoch = request.epoch
                    self._control_state = "DISENGAGED"
                    self._cancel_active_dispatches_locked()
                    accepted, reason = True, "ACKNOWLEDGED"
            else:
                reason = "CONTROL_REQUEST_TYPE_INVALID"
            if remember_request:
                self._control_seen[request.request_id] = (fingerprint, accepted, reason)
        return make_guardian_control_ack(
            request, accepted=accepted, reason_code=reason
        ).to_wire()

    def _authorize(self, proposal: ValidatedOperationProposal) -> bool:
        exchange = self._current
        if exchange is None or type(proposal) is not ValidatedOperationProposal:
            return False
        if not self._control_running.is_set():
            exchange.authorization_error = "EXECUTOR_CONTROL_GATE_CLOSED"
            return False
        try:
            result = self._client.authorize_read_only(
                request_id=exchange.request_id,
                operation_id=proposal.operation_id,
                schema_version=proposal.schema_version,
                timeout_ms=proposal.timeout_ms,
                max_output_bytes=proposal.max_output_bytes,
                parameters=dict(proposal.parameters),
            )
        except ExecutorGuardianClientError as exc:
            exchange.authorization_error = exc.code
            return False
        except Exception:
            exchange.authorization_error = "GUARDIAN_AUTHORIZATION_FAILED"
            return False

        if type(result) is ExecutorGuardianDenial:
            exchange.authorization_denial = result.reason_code
            return False
        if type(result) is not ExecutorGuardianGrant:
            exchange.authorization_error = "INVALID_GUARDIAN_GRANT"
            return False
        exchange.grant = result
        if result.operation_id != proposal.operation_id:
            exchange.authorization_error = "GUARDIAN_OPERATION_MISMATCH"
            return False
        with self._control_lock:
            if (
                not self._control_running.is_set()
                or result.runtime_id != self._control_runtime_id
                or result.state_epoch != self._control_epoch
            ):
                exchange.authorization_error = "GUARDIAN_GRANT_CONTROL_EPOCH_MISMATCH"
                return False
        return True

    def _start(self, proposal: ValidatedOperationProposal) -> bool:
        exchange = self._current
        if (
            exchange is None
            or exchange.grant is None
            or type(proposal) is not ValidatedOperationProposal
            or proposal.operation_id != exchange.grant.operation_id
        ):
            return False

        with self._control_lock:
            if (
                not self._control_running.is_set()
                or exchange.grant.runtime_id != self._control_runtime_id
                or exchange.grant.state_epoch != self._control_epoch
            ):
                exchange.start_denial = "EXECUTOR_CONTROL_GATE_CLOSED"
                return False

        # Set before the transport call. If the reply is lost, Guardian may
        # already have started the reservation, so the runtime must not abort.
        exchange.start_attempted = True
        try:
            result = self._client.start_authorized(exchange.grant)
        except ExecutorGuardianClientError:
            exchange.start_outcome_unknown = True
            return False
        except Exception:
            exchange.start_outcome_unknown = True
            return False

        if type(result) is ExecutorGuardianDenial:
            exchange.start_denial = result.reason_code
            return False
        if type(result) is not ExecutorGuardianStart:
            exchange.start_outcome_unknown = True
            return False
        exchange.started = True
        return True

    def _abort_unused_grant(self, exchange: _DispatchExchange) -> None:
        grant = exchange.grant
        if grant is None:
            return
        try:
            result = self._client.abort_action(grant)
        except Exception:
            # Closing the pipe causes Guardian to revoke unused grants on its
            # disconnect path. No handler was entered because START was not tried.
            self._client.close()
            return
        if type(result) is not ExecutorGuardianAbort:
            # The grant was not confirmed aborted. Close to trigger server-side
            # connection cleanup; this path still has zero handler invocations.
            self._client.close()

    @staticmethod
    def _denied_result(proposal, reason: str) -> DispatchResult:
        operation_id = (
            proposal.operation_id
            if type(proposal) is OperationProposal and type(proposal.operation_id) is str
            else ""
        )
        return DispatchResult(
            DispatchStatus.DENIED,
            operation_id,
            rejection_code=reason,
        )

    @staticmethod
    def _unresolved_result(proposal, reason: str) -> DispatchResult:
        operation_id = (
            proposal.operation_id
            if type(proposal) is OperationProposal and type(proposal.operation_id) is str
            else ""
        )
        return DispatchResult(
            DispatchStatus.AUTHORITY_UNRESOLVED,
            operation_id,
            rejection_code=reason,
        )
