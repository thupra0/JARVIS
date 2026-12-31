"""In-memory, epoch-bound Guardian one-use Executor capabilities.

This is a reference primitive, not an IPC transport, OS identity mechanism,
durable replay database or action canonicalizer. It requires a Guardian state
provider with a run_if_current() linearization boundary and a trusted,
Guardian-owned action runtime registry.

A capability is consumed only in the same state-lock critical section that
registers the action as in-flight. Therefore FREEZE/DISENGAGE either wins
first and prevents consumption, or the action reservation is already visible
to shutdown verification before the capability is returned as consumed.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
import threading
import time
from dataclasses import dataclass

from guardian.action_canonical import guardian_action_digest
from guardian.contracts import (
    ActionAuthorizationPolicy,
    ActionRequest,
    ActionReservationDecision,
    ActionRuntimeRegistry,
    AuthenticatedExecutorConnection,
    AuthorizationDecision,
    CapabilityConsumeDecision,
    CapabilityConsumeResult,
    CapabilityIssueDecision,
    CapabilityIssueResult,
    GuardianSnapshot,
    GuardianSnapshotProvider,
)
from guardian.state import GuardianState


@dataclass(frozen=True, slots=True)
class _IssuedCapability:
    request_id: str
    operation_id: str
    action_digest: str
    executor_principal_id: str
    executor_connection_id: str
    runtime_id: str
    state_epoch: int
    expires_at: float


class ActionCapabilityLedger:
    """Bounded issuer/consumer for exact, short-lived, one-use action grants.

    A consumed capability also creates an in-flight reservation in the shared
    Guardian ActionRuntimeRegistry before returning to the caller. The
    reservation must be completed only by a trusted local Executor adapter
    after the operation has actually stopped. Until then shutdown verification
    remains blocked.

    AuthenticatedExecutorConnection is a typed identity assertion, not proof.
    A reviewed IPC adapter must establish the role-specific OS identity before
    constructing it. The canonical action digest must be created by a
    separately reviewed canonicalizer. Neither is implemented by this class.
    """

    def __init__(
        self,
        *,
        snapshot_provider: GuardianSnapshotProvider,
        authorization_policy: ActionAuthorizationPolicy,
        action_registry: ActionRuntimeRegistry,
        max_active: int = 128,
        max_seen_requests_per_epoch: int = 4096,
        ttl_seconds: float = 5.0,
        maximum_ttl_seconds: float = 30.0,
        clock=time.monotonic,
        token_factory=None,
    ) -> None:
        if type(max_active) is not int or not 1 <= max_active <= 4096:
            raise ValueError("max_active must be between 1 and 4096")
        if (
            type(max_seen_requests_per_epoch) is not int
            or not max_active <= max_seen_requests_per_epoch <= 1_000_000
        ):
            raise ValueError(
                "max_seen_requests_per_epoch must be >= max_active and <= 1,000,000"
            )
        if (
            type(ttl_seconds) not in (int, float)
            or not 0 < ttl_seconds <= 30
        ):
            raise ValueError("ttl_seconds must be greater than 0 and at most 30")
        if (
            type(maximum_ttl_seconds) not in (int, float)
            or not 0 < maximum_ttl_seconds <= 60
        ):
            raise ValueError("maximum_ttl_seconds must be greater than 0 and at most 60")
        if ttl_seconds > maximum_ttl_seconds:
            raise ValueError("ttl_seconds cannot exceed maximum_ttl_seconds")
        if not callable(clock):
            raise TypeError("clock must be callable")
        if token_factory is not None and not callable(token_factory):
            raise TypeError("token_factory must be callable")

        self._snapshot_provider = snapshot_provider
        self._authorization_policy = authorization_policy
        self._action_registry = action_registry
        self._max_active = max_active
        self._max_seen_requests = max_seen_requests_per_epoch
        self._ttl = float(ttl_seconds)
        self._clock = clock
        self._token_factory = token_factory or (lambda: secrets.token_urlsafe(32))
        self._lock = threading.RLock()
        self._epoch: int | None = None
        self._runtime_id: str | None = None
        self._active: dict[str, _IssuedCapability] = {}
        # Request IDs and token hashes remain reserved for the whole runtime
        # epoch, even after expiry, consumption or explicit capability revoke.
        self._seen_request_ids: set[str] = set()
        self._seen_token_hashes: set[str] = set()

    @property
    def active_count(self) -> int:
        # Never acquire the controller lock while holding the ledger lock:
        # run_if_current() uses the opposite (controller -> ledger) order.
        try:
            snapshot = self._safe_snapshot()
        except Exception:
            with self._lock:
                self._active.clear()
                return 0
        now = self._read_clock()
        if now is None:
            with self._lock:
                self._active.clear()
                return 0
        with self._lock:
            self._sync_epoch_locked(snapshot)
            self._purge_expired_locked(now)
            return len(self._active)

    def issue(
        self,
        *,
        executor: AuthenticatedExecutorConnection,
        request: ActionRequest,
    ) -> CapabilityIssueResult:
        """Evaluate policy and atomically issue one exact action grant."""
        if type(executor) is not AuthenticatedExecutorConnection:
            raise TypeError("executor must be an authenticated connection identity")
        if type(request) is not ActionRequest:
            raise TypeError("request must be an exact ActionRequest")
        action = request.canonical_action
        if action is None:
            return CapabilityIssueResult(CapabilityIssueDecision.DENIED)
        try:
            computed_digest = guardian_action_digest(action)
        except Exception:
            return CapabilityIssueResult(CapabilityIssueDecision.DENIED)
        if not hmac.compare_digest(
            computed_digest, request.canonical_action_digest
        ):
            return CapabilityIssueResult(CapabilityIssueDecision.DENIED)

        try:
            snapshot = self._safe_snapshot()
        except Exception:
            return CapabilityIssueResult(CapabilityIssueDecision.DENIED)

        with self._lock:
            self._sync_epoch_locked(snapshot)
            session_now = self._read_clock()
            if session_now is None:
                self._active.clear()
                return CapabilityIssueResult(CapabilityIssueDecision.DENIED)
            if (
                executor.expires_at_monotonic is not None
                and session_now >= executor.expires_at_monotonic
            ):
                return CapabilityIssueResult(CapabilityIssueDecision.DENIED)
            if not self._snapshot_allows_actions(snapshot):
                return CapabilityIssueResult(CapabilityIssueDecision.ACTION_GATE_CLOSED)
            if (
                action.state_epoch != snapshot.epoch
                or action.runtime_id != (snapshot.runtime_id or "")
            ):
                return CapabilityIssueResult(CapabilityIssueDecision.STALE_STATE)
            self._purge_expired_locked(session_now)
            if request.request_id in self._seen_request_ids:
                return CapabilityIssueResult(CapabilityIssueDecision.DUPLICATE_REQUEST)
            if len(self._active) >= self._max_active:
                return CapabilityIssueResult(CapabilityIssueDecision.CAPACITY_EXCEEDED)
            if len(self._seen_request_ids) >= self._max_seen_requests:
                return CapabilityIssueResult(CapabilityIssueDecision.CAPACITY_EXCEEDED)

        try:
            decision = self._authorization_policy.authorize_action(
                snapshot, executor, request
            )
        except Exception:
            decision = AuthorizationDecision.DENIED
        if decision is not AuthorizationDecision.APPROVED:
            return CapabilityIssueResult(CapabilityIssueDecision.DENIED)

        try:
            token = self._token_factory()
        except Exception:
            return CapabilityIssueResult(CapabilityIssueDecision.DENIED)
        if type(token) is not str or not 32 <= len(token) <= 256:
            return CapabilityIssueResult(CapabilityIssueDecision.DENIED)

        try:
            token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        except Exception:
            return CapabilityIssueResult(CapabilityIssueDecision.DENIED)
        now = self._read_clock()
        if now is None:
            with self._lock:
                self._active.clear()
            return CapabilityIssueResult(CapabilityIssueDecision.DENIED)

        capability_expires_at = now + self._ttl
        if not math.isfinite(capability_expires_at):
            with self._lock:
                self._active.clear()
            return CapabilityIssueResult(CapabilityIssueDecision.DENIED)
        if executor.expires_at_monotonic is not None:
            capability_expires_at = min(
                capability_expires_at, executor.expires_at_monotonic
            )
        grant = _IssuedCapability(
            request_id=request.request_id,
            operation_id=request.operation_id,
            action_digest=request.canonical_action_digest,
            executor_principal_id=executor.principal_id,
            executor_connection_id=executor.connection_id,
            runtime_id=snapshot.runtime_id or "",
            state_epoch=snapshot.epoch,
            expires_at=capability_expires_at,
        )

        def commit_if_current(current: GuardianSnapshot) -> CapabilityIssueResult:
            # This callback runs while the Guardian state-transition lock is
            # held. A concurrent FREEZE/DISENGAGE cannot interleave with the
            # final freshness check and insertion.
            with self._lock:
                self._sync_epoch_locked(current)
                session_now = self._read_clock()
                if session_now is None:
                    self._active.clear()
                    return CapabilityIssueResult(CapabilityIssueDecision.DENIED)
                if (
                    executor.expires_at_monotonic is not None
                    and session_now >= executor.expires_at_monotonic
                ):
                    return CapabilityIssueResult(CapabilityIssueDecision.DENIED)
                if not self._snapshot_allows_actions(current):
                    return CapabilityIssueResult(
                        CapabilityIssueDecision.ACTION_GATE_CLOSED
                    )
                self._purge_expired_locked(session_now)
                if request.request_id in self._seen_request_ids:
                    return CapabilityIssueResult(
                        CapabilityIssueDecision.DUPLICATE_REQUEST
                    )
                if token_hash in self._seen_token_hashes:
                    return CapabilityIssueResult(CapabilityIssueDecision.DENIED)
                if len(self._active) >= self._max_active:
                    return CapabilityIssueResult(
                        CapabilityIssueDecision.CAPACITY_EXCEEDED
                    )
                if len(self._seen_request_ids) >= self._max_seen_requests:
                    return CapabilityIssueResult(
                        CapabilityIssueDecision.CAPACITY_EXCEEDED
                    )
                self._active[token_hash] = grant
                self._seen_request_ids.add(request.request_id)
                self._seen_token_hashes.add(token_hash)
                return CapabilityIssueResult(
                    CapabilityIssueDecision.ISSUED,
                    opaque_token=token,
                    expires_at_monotonic=grant.expires_at,
                )

        try:
            unchanged, result = self._snapshot_provider.run_if_current(
                snapshot, commit_if_current
            )
        except Exception:
            return CapabilityIssueResult(CapabilityIssueDecision.DENIED)
        if not unchanged:
            return CapabilityIssueResult(CapabilityIssueDecision.STALE_STATE)
        if type(result) is not CapabilityIssueResult:
            return CapabilityIssueResult(CapabilityIssueDecision.DENIED)
        return result

    def consume(
        self,
        *,
        executor: AuthenticatedExecutorConnection,
        opaque_token: str,
        request: ActionRequest,
    ) -> CapabilityConsumeResult:
        """Consume a grant and reserve the action in-flight atomically.

        The reservation is visible to Guardian shutdown verification before
        this method returns CONSUMED. The method does not execute the side
        effect. A trusted Executor adapter must begin the operation immediately
        and later complete the reservation only after the operation has
        actually stopped.
        """
        if type(executor) is not AuthenticatedExecutorConnection:
            raise TypeError("executor must be an authenticated connection identity")
        if type(request) is not ActionRequest:
            raise TypeError("request must be an exact ActionRequest")
        action = request.canonical_action
        if action is None:
            return CapabilityConsumeResult(CapabilityConsumeDecision.ACTION_MISMATCH)
        try:
            computed_digest = guardian_action_digest(action)
        except Exception:
            return CapabilityConsumeResult(CapabilityConsumeDecision.ACTION_MISMATCH)
        if not hmac.compare_digest(
            computed_digest, request.canonical_action_digest
        ):
            return CapabilityConsumeResult(CapabilityConsumeDecision.ACTION_MISMATCH)
        if type(opaque_token) is not str or not 32 <= len(opaque_token) <= 256:
            return CapabilityConsumeResult(CapabilityConsumeDecision.UNKNOWN_OR_REPLAYED)

        try:
            snapshot = self._safe_snapshot()
            token_hash = hashlib.sha256(opaque_token.encode("utf-8")).hexdigest()
        except Exception:
            return CapabilityConsumeResult(CapabilityConsumeDecision.ACTION_GATE_CLOSED)

        def consume_if_current(current: GuardianSnapshot) -> CapabilityConsumeResult:
            # Lock ordering is controller -> ledger -> action registry. The
            # registry must remain a short, in-memory Guardian-owned operation.
            with self._lock:
                self._sync_epoch_locked(current)
                session_now = self._read_clock()
                if session_now is None:
                    self._active.clear()
                    return CapabilityConsumeResult(
                        CapabilityConsumeDecision.UNKNOWN_OR_REPLAYED
                    )
                if (
                    executor.expires_at_monotonic is not None
                    and session_now >= executor.expires_at_monotonic
                ):
                    return CapabilityConsumeResult(
                        CapabilityConsumeDecision.EXPIRED
                    )
                if not self._snapshot_allows_actions(current):
                    return CapabilityConsumeResult(
                        CapabilityConsumeDecision.ACTION_GATE_CLOSED
                    )

                grant = self._active.get(token_hash)
                if grant is None:
                    return CapabilityConsumeResult(
                        CapabilityConsumeDecision.UNKNOWN_OR_REPLAYED
                    )

                now = self._read_clock()
                if now is None:
                    self._active.clear()
                    return CapabilityConsumeResult(
                        CapabilityConsumeDecision.UNKNOWN_OR_REPLAYED
                    )
                if now >= grant.expires_at:
                    del self._active[token_hash]
                    return CapabilityConsumeResult(
                        CapabilityConsumeDecision.EXPIRED,
                        request_id=grant.request_id,
                        operation_id=grant.operation_id,
                        state_epoch=grant.state_epoch,
                    )

                if (
                    grant.executor_principal_id != executor.principal_id
                    or grant.executor_connection_id != executor.connection_id
                ):
                    return CapabilityConsumeResult(
                        CapabilityConsumeDecision.IDENTITY_MISMATCH
                    )

                same_action = (
                    grant.request_id == request.request_id
                    and grant.operation_id == request.operation_id
                    and hmac.compare_digest(
                        grant.action_digest, request.canonical_action_digest
                    )
                    and grant.runtime_id == (current.runtime_id or "")
                    and grant.state_epoch == current.epoch
                    and action.runtime_id == (current.runtime_id or "")
                    and action.state_epoch == current.epoch
                )
                if not same_action:
                    return CapabilityConsumeResult(
                        CapabilityConsumeDecision.ACTION_MISMATCH
                    )

                # Re-check immediately before the in-flight reservation.
                # The controller checks again at RESERVED -> STARTED.
                session_now = self._read_clock()
                if session_now is None:
                    self._active.clear()
                    return CapabilityConsumeResult(
                        CapabilityConsumeDecision.UNKNOWN_OR_REPLAYED
                    )
                if (
                    executor.expires_at_monotonic is not None
                    and session_now >= executor.expires_at_monotonic
                ):
                    return CapabilityConsumeResult(
                        CapabilityConsumeDecision.EXPIRED,
                        request_id=grant.request_id,
                        operation_id=grant.operation_id,
                        state_epoch=grant.state_epoch,
                    )
                try:
                    reservation = self._action_registry.reserve_authorized_action(
                        executor=executor,
                        request=request,
                        snapshot=current,
                    )
                except Exception:
                    reservation = ActionReservationDecision.UNAVAILABLE

                if reservation is not ActionReservationDecision.RESERVED:
                    return CapabilityConsumeResult(
                        CapabilityConsumeDecision.RESERVATION_REJECTED,
                        request_id=grant.request_id,
                        operation_id=grant.operation_id,
                        state_epoch=grant.state_epoch,
                    )

                # Reservation succeeds first; only then is the bearer token
                # irreversibly consumed. A failed reservation leaves the
                # capability intact for a bounded retry until its expiry.
                del self._active[token_hash]
                return CapabilityConsumeResult(
                    CapabilityConsumeDecision.CONSUMED,
                    request_id=grant.request_id,
                    operation_id=grant.operation_id,
                    action_digest=grant.action_digest,
                    state_epoch=grant.state_epoch,
                    runtime_id=grant.runtime_id,
                )

        try:
            unchanged, result = self._snapshot_provider.run_if_current(
                snapshot, consume_if_current
            )
        except Exception:
            return CapabilityConsumeResult(
                CapabilityConsumeDecision.ACTION_GATE_CLOSED
            )
        if not unchanged:
            return CapabilityConsumeResult(CapabilityConsumeDecision.STALE_STATE)
        if type(result) is not CapabilityConsumeResult:
            return CapabilityConsumeResult(CapabilityConsumeDecision.UNKNOWN_OR_REPLAYED)
        return result

    def revoke_all(self) -> None:
        """Revoke every unconsumed grant without reopening request-ID replay."""
        with self._lock:
            self._active.clear()

    def revoke_connection(
        self,
        executor: AuthenticatedExecutorConnection,
    ) -> int:
        """Revoke unconsumed grants for one authenticated pipe connection.

        Seen request IDs and token hashes are deliberately retained, so a
        disconnected Executor cannot reuse a request ID or token after reconnect.
        Already-consumed/in-flight reservations are not modified.
        """
        if type(executor) is not AuthenticatedExecutorConnection:
            raise TypeError("executor must be an AuthenticatedExecutorConnection")
        with self._lock:
            revoked = [
                token_hash
                for token_hash, grant in self._active.items()
                if (
                    grant.executor_principal_id == executor.principal_id
                    and grant.executor_connection_id == executor.connection_id
                )
            ]
            for token_hash in revoked:
                del self._active[token_hash]
            return len(revoked)


    def _safe_snapshot(self) -> GuardianSnapshot:
        snapshot = self._snapshot_provider.snapshot()
        if type(snapshot) is not GuardianSnapshot:
            raise TypeError("snapshot provider returned an invalid GuardianSnapshot")
        return snapshot

    @staticmethod
    def _snapshot_allows_actions(snapshot: GuardianSnapshot) -> bool:
        return (
            snapshot.state is GuardianState.RUNNING
            and snapshot.action_gate_open is True
            and snapshot.startup_recovery_required is False
            and snapshot.interrupted_shutdown is False
            and type(snapshot.runtime_id) is str
            and bool(snapshot.runtime_id)
        )

    def _sync_epoch_locked(self, snapshot: GuardianSnapshot) -> None:
        identity = (snapshot.runtime_id, snapshot.epoch)
        previous = (self._runtime_id, self._epoch)
        if identity != previous:
            self._active.clear()
            self._seen_request_ids.clear()
            self._seen_token_hashes.clear()
            self._runtime_id, self._epoch = identity

    def _read_clock(self) -> float | None:
        """Return a finite, non-negative monotonic timestamp or fail closed."""
        try:
            raw_now = self._clock()
        except Exception:
            return None
        if type(raw_now) not in (int, float):
            return None
        try:
            now = float(raw_now)
        except (OverflowError, ValueError):
            return None
        if not math.isfinite(now) or now < 0:
            return None
        return now

    def _purge_expired_locked(self, now: float) -> None:
        expired = [
            token_hash
            for token_hash, grant in self._active.items()
            if now >= grant.expires_at
        ]
        for token_hash in expired:
            del self._active[token_hash]
