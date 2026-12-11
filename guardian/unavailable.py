"""Explicit fail-closed adapters for an unconfigured Guardian installation.

This module makes the safe default executable: with no approved persistence,
authentication, IPC/action registry or process verifier, the Guardian remains
FROZEN and cannot authorize work. It is a disabled shell, not a production
runtime configuration.
"""

from __future__ import annotations

from guardian.contracts import (
    AuditEvent,
    AuthorizationDecision,
    ActionAbortDecision,
    ActionCompletionDecision,
    ActionRequest,
    ActionReservationDecision,
    ActionStartDecision,
    AuthenticatedExecutorConnection,
    GuardianSnapshot,
    PersistedGuardianState,
    ShutdownEvidence,
    ShutdownStartDecision,
    FreezeNotificationDecision,
    ResumeNotificationDecision,
)
from guardian.controller import GuardianController


class UnavailableGuardianRepository:
    """No storage configured. Missing state must never default to RUNNING."""

    def load_state(self) -> PersistedGuardianState | None:
        return None

    def unresolved_action_ids(self) -> frozenset[str]:
        return frozenset()

    def commit(
        self,
        *,
        expected_revision: int,
        new_state: PersistedGuardianState,
        event: AuditEvent,
    ) -> PersistedGuardianState:
        raise OSError("Guardian durable repository is not configured")


class DenyAllHumanAuthorizationVerifier:
    """No human-authentication/confirmation UI is configured."""

    def verify_resume(
        self, snapshot: GuardianSnapshot, *, recovery_required: bool
    ) -> AuthorizationDecision:
        return AuthorizationDecision.DENIED

    def confirm_disengage(
        self, snapshot: GuardianSnapshot, *, request_id: str
    ) -> AuthorizationDecision:
        return AuthorizationDecision.DENIED


class UnavailableActionRuntimeRegistry:
    """No authenticated Executor action registry is configured."""

    def reserve_authorized_action(
        self,
        *,
        executor: AuthenticatedExecutorConnection,
        request: ActionRequest,
        snapshot: GuardianSnapshot,
    ) -> ActionReservationDecision:
        return ActionReservationDecision.UNAVAILABLE

    def start_authorized_action(
        self,
        *,
        executor: AuthenticatedExecutorConnection,
        request: ActionRequest,
        state_epoch: int,
        snapshot: GuardianSnapshot,
    ) -> ActionStartDecision:
        return ActionStartDecision.ACTION_GATE_CLOSED

    def abort_unstarted_action(
        self,
        *,
        executor: AuthenticatedExecutorConnection,
        request: ActionRequest,
        state_epoch: int,
        runtime_id: str,
    ) -> ActionAbortDecision:
        return ActionAbortDecision.NOT_FOUND

    def complete_authorized_action(
        self,
        *,
        executor: AuthenticatedExecutorConnection,
        request: ActionRequest,
        state_epoch: int,
        runtime_id: str,
    ) -> ActionCompletionDecision:
        return ActionCompletionDecision.NOT_FOUND

    def in_flight_action_ids(self) -> frozenset[str]:
        raise OSError("Guardian action runtime registry is not configured")


class UnavailableShutdownEvidenceProvider:
    """No Windows process/resource evidence provider is configured."""

    def collect_evidence(
        self,
        snapshot: GuardianSnapshot,
        *,
        in_flight_action_ids: frozenset[str],
    ) -> ShutdownEvidence:
        raise OSError("Guardian shutdown evidence provider is not configured")



class UnavailableFreezeCoordinator:
    """No authenticated Core/Executor FREEZE notification channel is configured."""

    def notify_frozen(self, snapshot: GuardianSnapshot) -> FreezeNotificationDecision:
        return FreezeNotificationDecision.UNAVAILABLE

class UnavailableResumeCoordinator:
    """No authenticated Core/Executor resume notification channel is configured."""

    def notify_resumed(self, snapshot: GuardianSnapshot) -> ResumeNotificationDecision:
        return ResumeNotificationDecision.UNAVAILABLE


class UnavailableShutdownCoordinator:
    """No graceful component-stop signal transport is configured."""

    def begin_graceful_shutdown(
        self, snapshot: GuardianSnapshot, *, request_id: str
    ) -> ShutdownStartDecision:
        return ShutdownStartDecision.UNAVAILABLE


def create_disabled_guardian_controller() -> GuardianController:
    """Create a safe, non-operational Guardian shell.

    The returned controller is FROZEN, has no persistent state, has a zero-size
    action queue, rejects resume/DISENGAGE authorization, and cannot verify
    shutdown. Replace these adapters only with individually reviewed
    production implementations.
    """
    return GuardianController(
        repository=UnavailableGuardianRepository(),
        authorization=DenyAllHumanAuthorizationVerifier(),
        action_registry=UnavailableActionRuntimeRegistry(),
        shutdown_evidence=UnavailableShutdownEvidenceProvider(),
        shutdown_coordinator=UnavailableShutdownCoordinator(),
        freeze_coordinator=UnavailableFreezeCoordinator(),
        resume_coordinator=UnavailableResumeCoordinator(),
        max_queued_actions=0,
    )
