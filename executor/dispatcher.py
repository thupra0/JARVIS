"""Fail-closed in-process Executor reference dispatcher.

This is a testable orchestration boundary for trusted, explicitly registered
Python handlers. It is NOT an OS isolation boundary and does not provide hard
preemption: handlers must cooperate with ExecutionContext checkpoints. Never
register untrusted planner code or side-effecting adapters here. Production
side effects still require Guardian-owned authorization and isolated workers.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import threading
import time
from types import MappingProxyType
from typing import Callable, Mapping

from .admission import TokenBucket
from .output import BoundedOutputBuffer, OutputLimitExceeded
from .registry import (
    OperationProposal,
    OperationRegistry,
    OperationRejected,
    ValidatedOperationProposal,
    CancellationMode,
    CancellationContract,
)


class DispatchStatus(Enum):
    SUCCEEDED = "SUCCEEDED"
    DENIED = "DENIED"
    CANCELLED = "CANCELLED"
    TIMED_OUT = "TIMED_OUT"
    OUTPUT_LIMIT_EXCEEDED = "OUTPUT_LIMIT_EXCEEDED"
    HANDLER_FAILED = "HANDLER_FAILED"
    AUTHORITY_UNRESOLVED = "AUTHORITY_UNRESOLVED"


class ExecutionCancelled(Exception):
    """Raised by a cooperative handler at a cancellation checkpoint."""


class ExecutionTimedOut(Exception):
    """Raised by a cooperative handler after its deadline or safe-point interval."""


class ExecutionSafePointViolation(Exception):
    """Raised when a SAFE_POINT handler violates its declared checkpoint contract."""


@dataclass(frozen=True, slots=True)
class DispatchResult:
    status: DispatchStatus
    operation_id: str
    output: bytes = b""
    rejection_code: str | None = None
    error_type: str | None = None


class ExecutionContext:
    """Cooperative deadline/cancellation checkpoints exposed to trusted code."""

    __slots__ = (
        "_deadline", "_cancel_event", "_output", "_cancellation",
        "_last_safe_point_at", "_safe_point_seen_ids", "_safe_point_violation",
    )

    def __init__(
        self,
        deadline: float,
        cancel_event: threading.Event,
        output: BoundedOutputBuffer,
        cancellation: CancellationContract | None = None,
    ) -> None:
        if cancellation is not None and type(cancellation) is not CancellationContract:
            raise TypeError("cancellation must be a CancellationContract or None")
        self._deadline = deadline
        self._cancel_event = cancel_event
        self._output = output
        self._cancellation = cancellation
        self._last_safe_point_at = time.monotonic()
        self._safe_point_seen_ids: set[str] = set()
        self._safe_point_violation = False

    def checkpoint(self) -> None:
        if self._cancel_event.is_set():
            raise ExecutionCancelled()
        if time.monotonic() >= self._deadline:
            raise ExecutionTimedOut()

    def _begin_handler(self) -> None:
        """Start measuring the operation's safe-point interval at handler entry."""
        self._last_safe_point_at = time.monotonic()
        self._safe_point_seen_ids.clear()
        self._safe_point_violation = False

    def safe_point(self, checkpoint_id: str) -> None:
        """Run a declared SAFE_POINT checkpoint cooperatively.

        This detects missed/late checkpoints when trusted handler code calls
        into the context. It cannot preempt a blocked or malicious handler.
        """
        contract = self._cancellation
        if (
            contract is None
            or contract.mode is not CancellationMode.SAFE_POINT
            or type(checkpoint_id) is not str
            or checkpoint_id not in contract.safe_point_ids
        ):
            self._safe_point_violation = True
            raise ExecutionSafePointViolation()
        self.checkpoint()
        now = time.monotonic()
        elapsed_ms = (now - self._last_safe_point_at) * 1000
        if elapsed_ms > contract.max_safe_point_ms:
            self._safe_point_violation = True
            raise ExecutionTimedOut()
        self._last_safe_point_at = now
        self._safe_point_seen_ids.add(checkpoint_id)
        self.checkpoint()

    def _verify_safe_point_contract(self) -> None:
        contract = self._cancellation
        if contract is None or contract.mode is not CancellationMode.SAFE_POINT:
            return
        self.checkpoint()
        if self._safe_point_violation or self._safe_point_seen_ids != set(contract.safe_point_ids):
            raise ExecutionSafePointViolation()
        if (time.monotonic() - self._last_safe_point_at) * 1000 > contract.max_safe_point_ms:
            self._safe_point_violation = True
            raise ExecutionTimedOut()

    def write(self, chunk: bytes) -> None:
        self.checkpoint()
        self._output.append(chunk)
        self.checkpoint()


Handler = Callable[[ExecutionContext, Mapping[str, str | int | bool]], bytes]
Authorizer = Callable[[ValidatedOperationProposal], bool]
TerminalObserver = Callable[[ValidatedOperationProposal], None]
StartCallback = Callable[[ValidatedOperationProposal], bool]


class InProcessDispatcher:
    """Serial, explicit-handler dispatcher with mandatory fail-closed authorizer.

    The authorizer is a seam for a future authenticated Guardian bridge. A
    callback supplied by this process is NOT proof of Guardian identity,
    approval, or IPC security. It must not be treated as a production gate.
    """

    def __init__(
        self,
        registry: OperationRegistry,
        handlers: Mapping[str, Handler],
        *,
        authorizer: Authorizer,
        rate_per_second: float = 5.0,
        burst_capacity: int = 10,
        admission_clock=time.monotonic,
        terminal_observer: TerminalObserver | None = None,
        start_callback: StartCallback | None = None,
    ) -> None:
        if type(registry) is not OperationRegistry:
            raise TypeError("registry must be an OperationRegistry")
        if type(handlers) is not dict:
            raise ValueError("handlers must be an exact dict")
        if not callable(authorizer):
            raise TypeError("authorizer must be callable")
        if terminal_observer is not None and not callable(terminal_observer):
            raise TypeError("terminal_observer must be callable when provided")
        if start_callback is not None and not callable(start_callback):
            raise TypeError("start_callback must be callable when provided")
        if terminal_observer is not None and start_callback is None:
            raise ValueError(
                "terminal_observer requires an explicit start_callback boundary"
            )
        if any(type(key) is not str or not callable(value)
               for key, value in handlers.items()):
            raise TypeError("every handler must be callable and have an exact string ID")
        if set(handlers) != set(registry.operation_ids):
            raise ValueError("handler IDs must exactly match registered operation IDs")
        self._registry = registry
        self._handlers = MappingProxyType(dict(handlers))
        self._authorizer = authorizer
        self._terminal_observer = terminal_observer
        self._start_callback = start_callback
        self._admission = TokenBucket(
            rate_per_second=rate_per_second,
            burst_capacity=burst_capacity,
            clock=admission_clock,
        )
        self._lock = threading.Lock()

    def dispatch(
        self,
        proposal: OperationProposal,
        *,
        cancel_event: threading.Event | None = None,
    ) -> DispatchResult:
        operation_id = (
            proposal.operation_id
            if type(proposal) is OperationProposal
            and type(proposal.operation_id) is str
            else ""
        )
        if not self._admission.try_acquire():
            return DispatchResult(
                DispatchStatus.DENIED, operation_id,
                rejection_code="RATE_LIMITED",
            )

        try:
            validated = self._registry.validate(proposal)
        except OperationRejected as exc:
            return DispatchResult(
                DispatchStatus.DENIED, operation_id, rejection_code=exc.code
            )
        except Exception:
            return DispatchResult(
                DispatchStatus.DENIED, operation_id,
                rejection_code="PROPOSAL_VALIDATION_FAILED",
            )

        if cancel_event is None:
            cancel_event = threading.Event()
        if type(cancel_event) is not threading.Event:
            return DispatchResult(
                DispatchStatus.DENIED, validated.operation_id,
                rejection_code="INVALID_CANCELLATION_TOKEN",
            )

        # The budget begins before the authorizer and includes queue wait and
        # handler work. A synchronous authorizer cannot be forcibly preempted;
        # an over-budget return is rejected before any handler can run.
        deadline = time.monotonic() + validated.timeout_ms / 1000
        # Reserve the serial execution slot BEFORE asking Guardian to consume
        # an authorization capability. Otherwise a request could be approved,
        # then time out while queued, leaving a consumed/in-flight capability
        # for an operation whose handler never starts.
        while True:
            if cancel_event.is_set():
                return DispatchResult(
                    DispatchStatus.CANCELLED, validated.operation_id
                )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return DispatchResult(
                    DispatchStatus.TIMED_OUT, validated.operation_id
                )
            if self._lock.acquire(timeout=min(remaining, 0.05)):
                break

        authorization_attempted = False
        try:
            if cancel_event.is_set():
                return DispatchResult(
                    DispatchStatus.CANCELLED, validated.operation_id
                )
            try:
                authorization_attempted = True
                authorized = self._authorizer(validated)
            except Exception:
                if cancel_event.is_set():
                    return DispatchResult(
                        DispatchStatus.CANCELLED, validated.operation_id
                    )
                if time.monotonic() >= deadline:
                    return DispatchResult(
                        DispatchStatus.TIMED_OUT, validated.operation_id
                    )
                return DispatchResult(
                    DispatchStatus.DENIED, validated.operation_id,
                    rejection_code="AUTHORIZATION_CHECK_FAILED",
                )
            if cancel_event.is_set():
                return DispatchResult(
                    DispatchStatus.CANCELLED, validated.operation_id
                )
            if time.monotonic() >= deadline:
                return DispatchResult(
                    DispatchStatus.TIMED_OUT, validated.operation_id
                )
            if authorized is not True:
                return DispatchResult(
                    DispatchStatus.DENIED, validated.operation_id,
                    rejection_code="AUTHORIZATION_REQUIRED",
                )

            output = BoundedOutputBuffer(validated.max_output_bytes)
            context = ExecutionContext(
                deadline, cancel_event, output, validated.cancellation
            )
            parameters = MappingProxyType(dict(validated.parameters))
            try:
                # Perform the final pre-start checkpoint before Guardian crosses
                # RESERVED -> STARTED. After the start callback returns, invoke
                # the handler directly: a post-start checkpoint here would
                # falsely finalize STARTED work even though the handler never
                # entered. Trusted handlers must checkpoint before side effects.
                context.checkpoint()
                if self._start_callback is not None:
                    try:
                        started = self._start_callback(validated)
                    except Exception:
                        return DispatchResult(
                            DispatchStatus.DENIED, validated.operation_id,
                            rejection_code="ACTION_START_FAILED",
                        )
                    if started is not True:
                        return DispatchResult(
                            DispatchStatus.DENIED, validated.operation_id,
                            rejection_code="ACTION_START_REQUIRED",
                        )
                context._begin_handler()
                returned = self._handlers[validated.operation_id](context, parameters)
                context._verify_safe_point_contract()
                context.checkpoint()
                if type(returned) is not bytes:
                    raise TypeError("handler must return exact bytes")
                output.append(returned)
                context.checkpoint()
            except ExecutionSafePointViolation:
                return DispatchResult(
                    DispatchStatus.HANDLER_FAILED, validated.operation_id,
                    error_type="ExecutionSafePointViolation",
                )
            except ExecutionCancelled:
                return DispatchResult(
                    DispatchStatus.CANCELLED, validated.operation_id
                )
            except ExecutionTimedOut:
                return DispatchResult(
                    DispatchStatus.TIMED_OUT, validated.operation_id
                )
            except OutputLimitExceeded:
                return DispatchResult(
                    DispatchStatus.OUTPUT_LIMIT_EXCEEDED, validated.operation_id
                )
            except Exception as exc:
                return DispatchResult(
                    DispatchStatus.HANDLER_FAILED, validated.operation_id,
                    error_type=type(exc).__name__,
                )
            return DispatchResult(
                DispatchStatus.SUCCEEDED, validated.operation_id,
                output=output.snapshot(),
            )
        finally:
            try:
                # The observer runs for every path after the authorization
                # callback is entered, including callback exceptions and
                # rejected/expired execution. A Guardian bridge must inspect
                # its reservation state: abort RESERVED work, complete STARTED
                # work only after the handler has returned/stopped, and raise
                # if it cannot establish truthful terminal evidence.
                if authorization_attempted and self._terminal_observer is not None:
                    self._terminal_observer(validated)
            finally:
                self._lock.release()
