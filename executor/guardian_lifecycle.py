"""One-shot adapter wiring an Executor dispatch to Guardian action lifecycle.

This remains an in-process reference adapter. The caller must issue the
capability through Guardian first and provide the exact ActionRequest/token.
It does not authenticate a process or provide hard worker termination.
"""
from __future__ import annotations

import threading

from guardian.contracts import (
    ActionRequest,
    AuthenticatedExecutorConnection,
    CapabilityConsumeDecision,
)
from guardian.controller import GuardianController

from .registry import ValidatedOperationProposal


class GuardianLifecycleError(RuntimeError):
    """Guardian could not confirm a truthful terminal action transition."""


class GuardianDispatchLifecycle:
    """Callable authorizer plus terminal observer for exactly one dispatch.

    Pass this instance as authorizer and terminal_observer, and pass its
    start method as start_callback. It consumes/reserves first, crosses the
    STARTED boundary immediately before handler entry, then aborts RESERVED
    or completes STARTED work after dispatch terminates.
    """

    def __init__(
        self,
        *,
        controller: GuardianController,
        executor: AuthenticatedExecutorConnection,
        opaque_token: str,
        request: ActionRequest,
    ) -> None:
        if type(controller) is not GuardianController:
            raise TypeError("controller must be an exact GuardianController")
        if type(executor) is not AuthenticatedExecutorConnection:
            raise TypeError("executor must be an authenticated connection identity")
        if type(opaque_token) is not str or not 32 <= len(opaque_token) <= 256:
            raise ValueError("opaque_token must be a bounded capability token")
        if type(request) is not ActionRequest or request.canonical_action is None:
            raise TypeError("request must contain an exact canonical ActionRequest")
        self._controller = controller
        self._executor = executor
        self._opaque_token = opaque_token
        self._request = request
        self._lock = threading.Lock()
        self._consumed = False
        self._started = False
        self._terminal = False
        self._state_epoch: int | None = None
        self._runtime_id: str | None = None
        self._validated_proposal: ValidatedOperationProposal | None = None

    def __call__(self, proposal: ValidatedOperationProposal) -> bool:
        if type(proposal) is not ValidatedOperationProposal:
            return False
        action = self._request.canonical_action
        expected_parameters = tuple(sorted(proposal.parameters, key=lambda pair: pair[0]))
        if (
            proposal.operation_id != self._request.operation_id
            or action.request_id != self._request.request_id
            or action.operation_id != proposal.operation_id
            or action.schema_version != proposal.schema_version
            or action.timeout_ms != proposal.timeout_ms
            or action.max_output_bytes != proposal.max_output_bytes
            or action.risk != proposal.risk.value
            or action.retry_policy != proposal.retry_policy.value
            or action.requires_human_approval is not proposal.requires_human_approval
            or tuple(sorted(action.parameters, key=lambda pair: pair[0])) != expected_parameters
        ):
            return False

        with self._lock:
            if self._consumed or self._terminal:
                return False
            consumed = self._controller.consume_action_capability(
                executor=self._executor,
                opaque_token=self._opaque_token,
                request=self._request,
            )
            if consumed.decision is not CapabilityConsumeDecision.CONSUMED:
                return False
            self._consumed = True
            self._validated_proposal = proposal
            self._state_epoch = consumed.state_epoch
            self._runtime_id = consumed.runtime_id
            return True

    def start(self, proposal: ValidatedOperationProposal) -> bool:
        """Cross RESERVED -> STARTED immediately before the dispatcher handler."""
        if type(proposal) is not ValidatedOperationProposal:
            return False
        with self._lock:
            if (
                not self._consumed
                or self._terminal
                or self._started
                or proposal != self._validated_proposal
            ):
                return False
            if self._state_epoch is None:
                raise GuardianLifecycleError("reserved action has no recorded epoch")
            started = self._controller.start_authorized_action(
                executor=self._executor,
                request=self._request,
                state_epoch=self._state_epoch,
            )
            self._started = started.applied
            if not started.applied and started.reason_code == "ACTION_RESERVATION_NOT_FOUND":
                # Controller durably closed the start record as never-started.
                self._terminal = True
            return started.applied

    def finalize(self, proposal: ValidatedOperationProposal) -> None:
        """Resolve this dispatch's reservation or raise on uncertain evidence."""
        if type(proposal) is not ValidatedOperationProposal:
            raise TypeError("proposal must be an exact ValidatedOperationProposal")
        with self._lock:
            if self._terminal or not self._consumed:
                return
            if proposal != self._validated_proposal:
                raise GuardianLifecycleError("terminal proposal differs from authorized proposal")
            if self._state_epoch is None:
                raise GuardianLifecycleError("consumed action has no recorded epoch")

            if self._started:
                if self._runtime_id is None:
                    raise GuardianLifecycleError("started action has no runtime identity")
                result = self._controller.complete_authorized_action(
                    executor=self._executor,
                    request=self._request,
                    state_epoch=self._state_epoch,
                    runtime_id=self._runtime_id,
                )
            else:
                result = self._controller.abort_unstarted_action(
                    executor=self._executor,
                    request=self._request,
                    state_epoch=self._state_epoch,
                )
            if not result.applied:
                raise GuardianLifecycleError(
                    "Guardian refused terminal action transition: " + result.reason_code
                )
            self._terminal = True
