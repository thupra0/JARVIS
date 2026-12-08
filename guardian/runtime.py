"""Bounded in-memory registry for Guardian-authorized in-flight actions.

This is a reference adapter, not an IPC endpoint or OS process identity
mechanism. A production caller must obtain AuthenticatedExecutorConnection
from the selected, reviewed Windows identity boundary. Reservation is performed
inside GuardianController.run_if_current(), before the one-use capability is
consumed. Completion must be reported only by a trusted local Executor adapter
after the protected operation has actually stopped.
"""

from __future__ import annotations

import hmac
import threading
from dataclasses import dataclass

from guardian.contracts import (
    ActionCompletionDecision,
    ActionRequest,
    ActionReservationDecision,
    AuthenticatedExecutorConnection,
    GuardianSnapshot,
)
from guardian.state import GuardianState
from guardian.contracts import ActionReservationPhase, ActionStartDecision, ActionAbortDecision


@dataclass(frozen=True, slots=True)
class _ActionReservation:
    request_id: str
    operation_id: str
    action_digest: str
    executor_principal_id: str
    executor_connection_id: str
    runtime_id: str
    state_epoch: int

    phase: ActionReservationPhase = ActionReservationPhase.RESERVED

class InMemoryActionRuntimeRegistry:
    """Bounded registry that keeps authorized work visible until completion.

    A reservation is created at the same Guardian state-lock linearization
    point as capability consumption. FREEZE/DISENGAGE therefore either wins
    first and blocks the reservation, or the reservation is already present
    when the emergency transition begins. It never reports a reserved action
    as cancelled just because the state changed.

    Completed request IDs remain seen for the lifetime of this registry to
    prevent same-runtime replay. The registry fails closed when its seen-ID
    budget is exhausted. It does not infer completion from worker markers or
    process snapshots. Reconciliation after process/Guardian restart requires
    the separately reviewed process-supervision design.
    """

    def __init__(
        self,
        *,
        max_in_flight: int = 128,
        max_seen_per_runtime: int = 4096,
    ) -> None:
        if type(max_in_flight) is not int or not 1 <= max_in_flight <= 4096:
            raise ValueError("max_in_flight must be between 1 and 4096")
        if (
            type(max_seen_per_runtime) is not int
            or not max_in_flight <= max_seen_per_runtime <= 1_000_000
        ):
            raise ValueError(
                "max_seen_per_runtime must be >= max_in_flight and <= 1,000,000"
            )
        self._max_in_flight = max_in_flight
        self._max_seen = max_seen_per_runtime
        self._lock = threading.RLock()
        self._runtime_id: str | None = None
        self._active: dict[str, _ActionReservation] = {}
        self._seen_request_ids: set[str] = set()

    def reserve_authorized_action(
        self,
        *,
        executor: AuthenticatedExecutorConnection,
        request: ActionRequest,
        snapshot: GuardianSnapshot,
    ) -> ActionReservationDecision:
        if not isinstance(executor, AuthenticatedExecutorConnection):
            raise TypeError("executor must be an AuthenticatedExecutorConnection")
        if not isinstance(request, ActionRequest):
            raise TypeError("request must be an ActionRequest")
        if not isinstance(snapshot, GuardianSnapshot):
            raise TypeError("snapshot must be a GuardianSnapshot")
        if (
            snapshot.state is not GuardianState.RUNNING
            or snapshot.action_gate_open is not True
            or snapshot.startup_recovery_required is not False
            or snapshot.interrupted_shutdown is not False
            or not isinstance(snapshot.runtime_id, str)
            or not snapshot.runtime_id
        ):
            return ActionReservationDecision.ACTION_GATE_CLOSED

        reservation = _ActionReservation(
            request_id=request.request_id,
            operation_id=request.operation_id,
            action_digest=request.canonical_action_digest,
            executor_principal_id=executor.principal_id,
            executor_connection_id=executor.connection_id,
            runtime_id=snapshot.runtime_id,
            state_epoch=snapshot.epoch,
        )

        with self._lock:
            if self._runtime_id is None:
                self._runtime_id = snapshot.runtime_id
            elif self._runtime_id != snapshot.runtime_id:
                # Do not discard reservations from a previous runtime without
                # handle-backed reconciliation. A fresh runtime gets a fresh
                # registry instance after startup recovery has been reviewed.
                if self._active:
                    return ActionReservationDecision.UNAVAILABLE
                self._runtime_id = snapshot.runtime_id
                self._seen_request_ids.clear()

            if request.request_id in self._seen_request_ids:
                return ActionReservationDecision.DUPLICATE_REQUEST
            if len(self._active) >= self._max_in_flight:
                return ActionReservationDecision.CAPACITY_EXCEEDED
            if len(self._seen_request_ids) >= self._max_seen:
                return ActionReservationDecision.CAPACITY_EXCEEDED

            self._active[request.request_id] = reservation
            self._seen_request_ids.add(request.request_id)
            return ActionReservationDecision.RESERVED

    def start_authorized_action(
        self,
        *,
        executor: AuthenticatedExecutorConnection,
        request: ActionRequest,
        state_epoch: int,
        snapshot: GuardianSnapshot,
    ) -> ActionStartDecision:
        """Move exactly one RESERVED action to STARTED before side-effect execution."""
        if not isinstance(executor, AuthenticatedExecutorConnection):
            raise TypeError("executor must be an AuthenticatedExecutorConnection")
        if not isinstance(request, ActionRequest):
            raise TypeError("request must be an ActionRequest")
        if type(state_epoch) is not int or state_epoch < 0:
            raise ValueError("state_epoch must be a non-negative integer")
        if not isinstance(snapshot, GuardianSnapshot):
            raise TypeError("snapshot must be a GuardianSnapshot")
        if (
            snapshot.state is not GuardianState.RUNNING
            or snapshot.action_gate_open is not True
            or snapshot.startup_recovery_required is not False
            or snapshot.interrupted_shutdown is not False
            or snapshot.epoch != state_epoch
            or not isinstance(snapshot.runtime_id, str)
            or not snapshot.runtime_id
        ):
            return ActionStartDecision.ACTION_GATE_CLOSED

        with self._lock:
            reservation = self._active.get(request.request_id)
            if reservation is None:
                return ActionStartDecision.NOT_FOUND
            if (
                reservation.executor_principal_id != executor.principal_id
                or reservation.executor_connection_id != executor.connection_id
            ):
                return ActionStartDecision.IDENTITY_MISMATCH
            if (
                reservation.operation_id != request.operation_id
                or reservation.runtime_id != snapshot.runtime_id
                or reservation.state_epoch != state_epoch
                or not hmac.compare_digest(
                    reservation.action_digest, request.canonical_action_digest
                )
            ):
                return ActionStartDecision.ACTION_MISMATCH
            if reservation.phase is ActionReservationPhase.STARTED:
                return ActionStartDecision.ALREADY_STARTED

            self._active[request.request_id] = _ActionReservation(
                request_id=reservation.request_id,
                operation_id=reservation.operation_id,
                action_digest=reservation.action_digest,
                executor_principal_id=reservation.executor_principal_id,
                executor_connection_id=reservation.executor_connection_id,
                runtime_id=reservation.runtime_id,
                state_epoch=reservation.state_epoch,
                phase=ActionReservationPhase.STARTED,
            )
            return ActionStartDecision.STARTED

    def abort_unstarted_action(
        self,
        *,
        executor: AuthenticatedExecutorConnection,
        request: ActionRequest,
        state_epoch: int,
        runtime_id: str,
    ) -> ActionAbortDecision:
        """Remove a RESERVED action that was never allowed to begin."""
        if not isinstance(executor, AuthenticatedExecutorConnection):
            raise TypeError("executor must be an AuthenticatedExecutorConnection")
        if not isinstance(request, ActionRequest):
            raise TypeError("request must be an ActionRequest")
        if type(state_epoch) is not int or state_epoch < 0:
            raise ValueError("state_epoch must be a non-negative integer")
        if not isinstance(runtime_id, str) or not runtime_id:
            raise ValueError("runtime_id must be a non-empty string")

        with self._lock:
            reservation = self._active.get(request.request_id)
            if reservation is None:
                return ActionAbortDecision.NOT_FOUND
            if (
                reservation.executor_principal_id != executor.principal_id
                or reservation.executor_connection_id != executor.connection_id
            ):
                return ActionAbortDecision.IDENTITY_MISMATCH
            if (
                reservation.operation_id != request.operation_id
                or reservation.runtime_id != runtime_id
                or reservation.state_epoch != state_epoch
                or not hmac.compare_digest(
                    reservation.action_digest, request.canonical_action_digest
                )
            ):
                return ActionAbortDecision.ACTION_MISMATCH
            if reservation.phase is ActionReservationPhase.STARTED:
                return ActionAbortDecision.ALREADY_STARTED

            del self._active[request.request_id]
            return ActionAbortDecision.ABORTED

    def complete_authorized_action(
        self,
        *,
        executor: AuthenticatedExecutorConnection,
        request: ActionRequest,
        state_epoch: int,
        runtime_id: str,
    ) -> ActionCompletionDecision:
        """Remove a reservation only after trusted adapter confirms termination."""
        if not isinstance(executor, AuthenticatedExecutorConnection):
            raise TypeError("executor must be an AuthenticatedExecutorConnection")
        if not isinstance(request, ActionRequest):
            raise TypeError("request must be an ActionRequest")
        if type(state_epoch) is not int or state_epoch < 0:
            raise ValueError("state_epoch must be a non-negative integer")
        if not isinstance(runtime_id, str) or not runtime_id:
            raise ValueError("runtime_id must be a non-empty string")

        with self._lock:
            reservation = self._active.get(request.request_id)
            if reservation is None:
                return ActionCompletionDecision.NOT_FOUND

            if (
                reservation.executor_principal_id != executor.principal_id
                or reservation.executor_connection_id != executor.connection_id
            ):
                return ActionCompletionDecision.IDENTITY_MISMATCH
            if reservation.phase is not ActionReservationPhase.STARTED:
                return ActionCompletionDecision.NOT_STARTED

            same_action = (
                reservation.operation_id == request.operation_id
                and reservation.runtime_id == runtime_id
                and self._runtime_id == runtime_id
                and reservation.state_epoch == state_epoch
                and hmac.compare_digest(
                    reservation.action_digest, request.canonical_action_digest
                )
            )
            if not same_action:
                return ActionCompletionDecision.ACTION_MISMATCH

            del self._active[request.request_id]
            return ActionCompletionDecision.COMPLETED

    def in_flight_action_ids(self) -> frozenset[str]:
        """Return a bounded, immutable snapshot of active reservation IDs."""
        with self._lock:
            return frozenset(self._active)
