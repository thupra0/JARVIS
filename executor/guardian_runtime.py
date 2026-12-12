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

    Only READ_ONLY/IDEMPOTENT operations are admitted. The completion message
    is an Executor attestation that its handler call returned; it is not a
    cryptographic proof that a compromised process did not create child work.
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
        self._current: _DispatchExchange | None = None
        self._dispatcher = InProcessDispatcher(
            registry,
            handlers,
            authorizer=self._authorize,
            start_callback=self._start,
            rate_per_second=rate_per_second,
            burst_capacity=burst_capacity,
        )

    @property
    def connected(self) -> bool:
        return self._client.connected

    def connect(self) -> None:
        self._client.connect()

    def close(self) -> None:
        self._client.close()

    def dispatch(
        self,
        proposal: OperationProposal,
        *,
        cancel_event: threading.Event | None = None,
    ) -> DispatchResult:
        """Run one request; the local handler is unreachable before ACTION_STARTED."""
        with self._lock:
            exchange = _DispatchExchange(request_id=secrets.token_hex(16))
            self._current = exchange
            try:
                result = self._dispatcher.dispatch(
                    proposal,
                    cancel_event=cancel_event,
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

            if exchange.authorization_denial is not None:
                return self._denied_result(proposal, exchange.authorization_denial)
            if exchange.authorization_error is not None:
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

    def _authorize(self, proposal: ValidatedOperationProposal) -> bool:
        exchange = self._current
        if exchange is None or type(proposal) is not ValidatedOperationProposal:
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
        if result.operation_id != proposal.operation_id:
            exchange.authorization_error = "GUARDIAN_OPERATION_MISMATCH"
            return False
        exchange.grant = result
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
