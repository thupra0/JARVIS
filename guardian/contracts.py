"""Typed contracts for the JARVIS Guardian core.

These are interfaces and immutable records, not Windows security primitives.
A production adapter must satisfy the documented trust and durability contracts.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import math
import re
from typing import Protocol, FrozenSet, Callable

from guardian.state import GuardianState
from guardian.action_canonical import GuardianActionDescription


_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_OPERATION_ID_RE = re.compile(r"^[a-z][a-z0-9_.:-]{0,63}$")
_REASON_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_.:-]{0,127}$")
_MAX_EPOCH = 0x7FFFFFFFFFFFFFFF
_MAX_EVIDENCE_ITEMS = 4096


class AuthorizationDecision(Enum):
    APPROVED = "APPROVED"
    DENIED = "DENIED"


class QueueDecision(Enum):
    ACCEPTED = "ACCEPTED"
    ALREADY_QUEUED = "ALREADY_QUEUED"
    FULL = "FULL"
    ACTION_GATE_CLOSED = "ACTION_GATE_CLOSED"
    STORAGE_UNAVAILABLE = "STORAGE_UNAVAILABLE"


class ShutdownDecision(Enum):
    DISENGAGED = "DISENGAGED"
    INCOMPLETE = "INCOMPLETE"
    UNAVAILABLE = "UNAVAILABLE"


class ShutdownStartDecision(Enum):
    REQUESTED = "REQUESTED"
    UNAVAILABLE = "UNAVAILABLE"


class FreezeNotificationDecision(Enum):
    DELIVERED = "DELIVERED"
    PENDING = "PENDING"
    UNAVAILABLE = "UNAVAILABLE"


class ResumeNotificationDecision(Enum):
    DELIVERED = "DELIVERED"
    UNAVAILABLE = "UNAVAILABLE"


class ActionReconciliationOutcome(Enum):
    OBSERVED_SUCCEEDED = "OBSERVED_SUCCEEDED"
    OBSERVED_FAILED = "OBSERVED_FAILED"
    OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"


class AuditEventType(Enum):
    STARTUP_FAIL_CLOSED = "STARTUP_FAIL_CLOSED"
    STARTUP_STATE_UNAVAILABLE = "STARTUP_STATE_UNAVAILABLE"
    ACTION_QUEUED = "ACTION_QUEUED"
    ACTION_QUEUE_REJECTED = "ACTION_QUEUE_REJECTED"
    ACTION_AUTHORIZATION_REQUESTED = "ACTION_AUTHORIZATION_REQUESTED"
    ACTION_AUTHORIZATION_DENIED = "ACTION_AUTHORIZATION_DENIED"
    ACTION_START_REQUESTED = "ACTION_START_REQUESTED"
    ACTION_ABORT_REQUESTED = "ACTION_ABORT_REQUESTED"
    ACTION_ABORTED = "ACTION_ABORTED"
    ACTION_COMPLETED = "ACTION_COMPLETED"
    ACTION_RECONCILIATION_AUTHORIZATION_DENIED = "ACTION_RECONCILIATION_AUTHORIZATION_DENIED"
    ACTION_RECONCILED = "ACTION_RECONCILED"
    FREEZE_ACTIVATED = "FREEZE_ACTIVATED"
    FREEZE_COORDINATOR_DELIVERED = "FREEZE_COORDINATOR_DELIVERED"
    FREEZE_COORDINATOR_FAILED = "FREEZE_COORDINATOR_FAILED"
    RESUME_DENIED = "RESUME_DENIED"
    RESUME_AUTHORIZED = "RESUME_AUTHORIZED"
    RESUME_COORDINATOR_DELIVERED = "RESUME_COORDINATOR_DELIVERED"
    RESUME_COORDINATOR_FAILED = "RESUME_COORDINATOR_FAILED"
    DISENGAGE_CONFIRMATION_DENIED = "DISENGAGE_CONFIRMATION_DENIED"
    DISENGAGE_STARTED = "DISENGAGE_STARTED"
    SHUTDOWN_COORDINATOR_ACCEPTED = "SHUTDOWN_COORDINATOR_ACCEPTED"
    SHUTDOWN_COORDINATOR_FAILED = "SHUTDOWN_COORDINATOR_FAILED"
    SHUTDOWN_VERIFICATION_INCOMPLETE = "SHUTDOWN_VERIFICATION_INCOMPLETE"
    DISENGAGED_VERIFIED = "DISENGAGED_VERIFIED"
    DISENGAGED_RECOVERY_AUTHORIZED = "DISENGAGED_RECOVERY_AUTHORIZED"
    DISENGAGED_RECOVERY_DENIED = "DISENGAGED_RECOVERY_DENIED"
    DISENGAGED_RECOVERY_EVIDENCE_REJECTED = "DISENGAGED_RECOVERY_EVIDENCE_REJECTED"
    DISENGAGED_RECOVERY_COMPLETED = "DISENGAGED_RECOVERY_COMPLETED"
    INTERRUPTED_SHUTDOWN_RECOVERY_AUTHORIZED = "INTERRUPTED_SHUTDOWN_RECOVERY_AUTHORIZED"
    INTERRUPTED_SHUTDOWN_RECOVERY_DENIED = "INTERRUPTED_SHUTDOWN_RECOVERY_DENIED"
    INTERRUPTED_SHUTDOWN_RECOVERY_EVIDENCE_REJECTED = "INTERRUPTED_SHUTDOWN_RECOVERY_EVIDENCE_REJECTED"
    INTERRUPTED_SHUTDOWN_RECOVERY_COMPLETED = "INTERRUPTED_SHUTDOWN_RECOVERY_COMPLETED"
    PERSISTENCE_FAILURE = "PERSISTENCE_FAILURE"


@dataclass(frozen=True, slots=True)
class PersistedGuardianState:
    """Versioned state record; storage format remains an adapter decision."""

    state: GuardianState
    epoch: int
    revision: int
    runtime_id: str
    schema_version: int = 1

    def __post_init__(self) -> None:
        if type(self.state) is not GuardianState:
            raise TypeError("state must be a GuardianState")
        if type(self.epoch) is not int or not 0 <= self.epoch <= _MAX_EPOCH:
            raise ValueError("epoch must be a non-negative signed 64-bit integer")
        if type(self.revision) is not int or not 0 <= self.revision <= _MAX_EPOCH:
            raise ValueError("revision must be a non-negative signed 64-bit integer")
        if type(self.schema_version) is not int or self.schema_version != 1:
            raise ValueError("unsupported Guardian state schema version")
        if type(self.runtime_id) is not str or not _IDENTIFIER_RE.fullmatch(self.runtime_id):
            raise ValueError("runtime_id must be a safe identifier of 1 to 128 characters")


@dataclass(frozen=True, slots=True)
class AuditEvent:
    """Secret-free event metadata committed atomically with state."""

    event_type: AuditEventType
    epoch: int
    state: GuardianState
    request_id: str | None = None
    operation_id: str | None = None
    reason_code: str | None = None
    # Original action epoch survives a later FREEZE/DISENGAGE epoch change.
    # The event's own epoch always remains the committed Guardian state epoch.
    action_epoch: int | None = None
    # Identity of the exact action at its start boundary, kept so that a later
    # human reconciliation can name it. Both are None on rows that predate it.
    runtime_id: str | None = None
    canonical_action_digest: str | None = None
    reconciliation_outcome: ActionReconciliationOutcome | None = None
    authorization_id: str | None = None

    def __post_init__(self) -> None:
        if type(self.event_type) is not AuditEventType:
            raise TypeError("event_type must be an AuditEventType")
        if type(self.epoch) is not int or not 0 <= self.epoch <= _MAX_EPOCH:
            raise ValueError("epoch must be a non-negative signed 64-bit integer")
        if type(self.state) is not GuardianState:
            raise TypeError("state must be a GuardianState")
        if self.request_id is not None and (
            type(self.request_id) is not str
            or not _IDENTIFIER_RE.fullmatch(self.request_id)
        ):
            raise ValueError("request_id must be a safe identifier of 1 to 128 characters")
        if self.operation_id is not None and (
            type(self.operation_id) is not str
            or not _OPERATION_ID_RE.fullmatch(self.operation_id)
        ):
            raise ValueError("operation_id must be a lowercase operation identifier")
        if self.reason_code is not None and (
            type(self.reason_code) is not str
            or not _REASON_CODE_RE.fullmatch(self.reason_code)
        ):
            raise ValueError("reason_code must be an uppercase safe code of 1 to 128 characters")
        if self.action_epoch is not None and (
            type(self.action_epoch) is not int
            or not 0 <= self.action_epoch <= _MAX_EPOCH
        ):
            raise ValueError("action_epoch must be None or a non-negative signed 64-bit integer")
        if (self.runtime_id is None) != (self.canonical_action_digest is None):
            raise ValueError("runtime_id and canonical_action_digest must be recorded together")
        if self.runtime_id is not None:
            if self.event_type not in (
                AuditEventType.ACTION_START_REQUESTED,
                AuditEventType.ACTION_RECONCILIATION_AUTHORIZATION_DENIED,
                AuditEventType.ACTION_RECONCILED,
            ):
                raise ValueError("action identity belongs only to action start/reconciliation events")
            if type(self.runtime_id) is not str or not _IDENTIFIER_RE.fullmatch(self.runtime_id):
                raise ValueError("runtime_id must be a safe identifier of 1 to 128 characters")
            digest = self.canonical_action_digest
            if (
                type(digest) is not str
                or len(digest) != 64
                or any(character not in "0123456789abcdef" for character in digest)
            ):
                raise ValueError("canonical_action_digest must be a lowercase SHA-256 hex digest")
        if self.action_epoch is not None and self.event_type not in (
            AuditEventType.ACTION_START_REQUESTED,
            AuditEventType.ACTION_ABORT_REQUESTED,
            AuditEventType.ACTION_ABORTED,
            AuditEventType.ACTION_COMPLETED,
            AuditEventType.ACTION_RECONCILIATION_AUTHORIZATION_DENIED,
            AuditEventType.ACTION_RECONCILED,
        ):
            raise ValueError("action_epoch is only valid on action lifecycle/reconciliation events")
        if (
            self.event_type is AuditEventType.ACTION_START_REQUESTED
            and self.action_epoch is not None
            and self.action_epoch != self.epoch
        ):
            raise ValueError("action start epoch must match the audit event epoch")
        reconciliation_event = self.event_type in (
            AuditEventType.ACTION_RECONCILIATION_AUTHORIZATION_DENIED,
            AuditEventType.ACTION_RECONCILED,
        )
        if reconciliation_event:
            if (
                self.request_id is None or self.operation_id is None
                or self.reason_code is None or self.action_epoch is None
                or self.runtime_id is None or self.canonical_action_digest is None
                or type(self.reconciliation_outcome) is not ActionReconciliationOutcome
            ):
                raise ValueError("reconciliation events require complete action identity and outcome")
            if self.event_type is AuditEventType.ACTION_RECONCILIATION_AUTHORIZATION_DENIED:
                if self.authorization_id is not None:
                    raise ValueError("denied reconciliation cannot carry authorization_id")
            elif type(self.authorization_id) is not str or not _IDENTIFIER_RE.fullmatch(self.authorization_id):
                raise ValueError("approved reconciliation requires a safe authorization_id")
        elif self.reconciliation_outcome is not None or self.authorization_id is not None:
            raise ValueError("reconciliation fields are only valid on reconciliation events")


@dataclass(frozen=True, slots=True)
class ActionRequest:
    """Typed action description plus digest; never an authorization by itself."""

    request_id: str
    operation_id: str
    canonical_action_digest: str
    canonical_action: GuardianActionDescription | None = None

    def __post_init__(self) -> None:
        if type(self.request_id) is not str or not _IDENTIFIER_RE.fullmatch(self.request_id):
            raise ValueError("request_id must be a safe identifier of 1 to 128 characters")
        if type(self.operation_id) is not str or not _OPERATION_ID_RE.fullmatch(self.operation_id):
            raise ValueError("operation_id must be a lowercase operation identifier of 1 to 64 characters")
        digest = self.canonical_action_digest
        if (
            type(digest) is not str
            or len(digest) != 64
            or any(character not in "0123456789abcdef" for character in digest)
        ):
            raise ValueError("canonical_action_digest must be a lowercase SHA-256 hex digest")

        if self.canonical_action is not None:
            if type(self.canonical_action) is not GuardianActionDescription:
                raise TypeError("canonical_action must be an exact GuardianActionDescription")
            if (
                self.canonical_action.request_id != self.request_id
                or self.canonical_action.operation_id != self.operation_id
            ):
                raise ValueError("canonical_action request/operation must match ActionRequest")


@dataclass(frozen=True, slots=True)
class UnresolvedActionRecord:
    """Exact durable identity of an action whose terminal outcome is unknown."""

    runtime_id: str
    request_id: str
    operation_id: str
    action_epoch: int
    canonical_action_digest: str

    def __post_init__(self) -> None:
        if type(self.runtime_id) is not str or not _IDENTIFIER_RE.fullmatch(self.runtime_id):
            raise ValueError("runtime_id must be a safe identifier")
        if type(self.request_id) is not str or not _IDENTIFIER_RE.fullmatch(self.request_id):
            raise ValueError("request_id must be a safe identifier")
        if type(self.operation_id) is not str or not _OPERATION_ID_RE.fullmatch(self.operation_id):
            raise ValueError("operation_id must be a safe operation identifier")
        if type(self.action_epoch) is not int or not 0 <= self.action_epoch <= _MAX_EPOCH:
            raise ValueError("action_epoch must be a non-negative signed 64-bit integer")
        digest = self.canonical_action_digest
        if type(digest) is not str or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("canonical_action_digest must be a lowercase SHA-256 digest")


@dataclass(frozen=True, slots=True)
class ActionReconciliationEvidence:
    """Independent operation-specific proof that one action reached a terminal state.

    Evidence providers must not trust Core, the Executor's completion claim, or
    caller-supplied status. OUTCOME_UNKNOWN is deliberately not representable.
    """

    action: UnresolvedActionRecord
    outcome: ActionReconciliationOutcome
    evidence_id: str
    reason_code: str
    captured_runtime_id: str
    captured_revision: int
    expires_at_monotonic: float

    def __post_init__(self) -> None:
        if type(self.action) is not UnresolvedActionRecord:
            raise TypeError("action must be an exact UnresolvedActionRecord")
        if type(self.outcome) is not ActionReconciliationOutcome or self.outcome not in (
            ActionReconciliationOutcome.OBSERVED_SUCCEEDED,
            ActionReconciliationOutcome.OBSERVED_FAILED,
        ):
            raise ValueError("terminal evidence must establish success or failure")
        if type(self.evidence_id) is not str or not _IDENTIFIER_RE.fullmatch(self.evidence_id):
            raise ValueError("evidence_id must be a safe opaque identifier")
        if type(self.reason_code) is not str or not _REASON_CODE_RE.fullmatch(self.reason_code):
            raise ValueError("reason_code must be a safe uppercase code")
        if type(self.captured_runtime_id) is not str or not _IDENTIFIER_RE.fullmatch(self.captured_runtime_id):
            raise ValueError("captured_runtime_id must be a safe identifier")
        if type(self.captured_revision) is not int or not 0 <= self.captured_revision <= _MAX_EPOCH:
            raise ValueError("captured_revision must be a non-negative signed 64-bit integer")
        if type(self.expires_at_monotonic) not in (int, float) or not math.isfinite(self.expires_at_monotonic):
            raise ValueError("expires_at_monotonic must be finite")


@dataclass(frozen=True, slots=True)
class ActionReconciliationAuthorization:
    """Short-lived human approval bound to one evidence-backed disposition."""

    authorization_id: str
    captured_runtime_id: str
    captured_revision: int
    action: UnresolvedActionRecord
    outcome: ActionReconciliationOutcome
    evidence_id: str
    expires_at_monotonic: float

    def __post_init__(self) -> None:
        if type(self.authorization_id) is not str or not _IDENTIFIER_RE.fullmatch(self.authorization_id):
            raise ValueError("authorization_id must be a safe opaque identifier")
        if type(self.captured_runtime_id) is not str or not _IDENTIFIER_RE.fullmatch(self.captured_runtime_id):
            raise ValueError("captured_runtime_id must be a safe identifier")
        if type(self.captured_revision) is not int or not 0 <= self.captured_revision <= _MAX_EPOCH:
            raise ValueError("captured_revision must be a non-negative signed 64-bit integer")
        if type(self.action) is not UnresolvedActionRecord:
            raise TypeError("action must be an exact UnresolvedActionRecord")
        if type(self.outcome) is not ActionReconciliationOutcome or self.outcome not in (
            ActionReconciliationOutcome.OBSERVED_SUCCEEDED,
            ActionReconciliationOutcome.OBSERVED_FAILED,
        ):
            raise ValueError("authorization must bind an observed terminal outcome")
        if type(self.evidence_id) is not str or not _IDENTIFIER_RE.fullmatch(self.evidence_id):
            raise ValueError("evidence_id must be a safe opaque identifier")
        if type(self.expires_at_monotonic) not in (int, float) or not math.isfinite(self.expires_at_monotonic):
            raise ValueError("expires_at_monotonic must be finite")


@dataclass(frozen=True, slots=True)
class ProcessIdentity:
    """Identity captured by a trusted process supervisor from a retained handle."""

    pid: int
    creation_time_ns: int
    image_identity_digest: str

    def __post_init__(self) -> None:
        if type(self.pid) is not int or not 1 <= self.pid <= 0xFFFFFFFF:
            raise ValueError("pid must be a positive unsigned 32-bit integer")
        if type(self.creation_time_ns) is not int or not 1 <= self.creation_time_ns <= _MAX_EPOCH:
            raise ValueError("creation_time_ns must be a positive signed 64-bit integer")
        digest = self.image_identity_digest
        if (
            type(digest) is not str
            or len(digest) != 64
            or any(character not in "0123456789abcdef" for character in digest)
        ):
            raise ValueError("image_identity_digest must be a lowercase SHA-256 hex digest")


@dataclass(frozen=True, slots=True)
class GuardianSnapshot:
    state: GuardianState
    epoch: int
    revision: int | None
    runtime_id: str | None
    action_gate_open: bool
    startup_recovery_required: bool
    interrupted_shutdown: bool
    queued_request_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        if type(self.state) is not GuardianState:
            raise TypeError("state must be an exact GuardianState")
        if type(self.epoch) is not int or not 0 <= self.epoch <= _MAX_EPOCH:
            raise ValueError("epoch must be a non-negative signed 64-bit integer")
        if self.revision is not None and (
            type(self.revision) is not int or not 0 <= self.revision <= _MAX_EPOCH
        ):
            raise ValueError("revision must be None or a non-negative signed 64-bit integer")
        if self.runtime_id is not None and (
            type(self.runtime_id) is not str
            or not _IDENTIFIER_RE.fullmatch(self.runtime_id)
        ):
            raise ValueError("runtime_id must be None or a safe identifier")
        for name in (
            "action_gate_open",
            "startup_recovery_required",
            "interrupted_shutdown",
        ):
            if type(getattr(self, name)) is not bool:
                raise TypeError(f"{name} must be an exact bool")
        if type(self.queued_request_ids) is not tuple or len(self.queued_request_ids) > 4096:
            raise TypeError("queued_request_ids must be a tuple of at most 4096 IDs")
        if any(
            type(item) is not str or not _IDENTIFIER_RE.fullmatch(item)
            for item in self.queued_request_ids
        ):
            raise ValueError("queued_request_ids must contain safe exact string IDs")
        if len(set(self.queued_request_ids)) != len(self.queued_request_ids):
            raise ValueError("queued_request_ids must be unique")


@dataclass(frozen=True, slots=True)
class ShutdownEvidence:
    """Structured evidence, supplied only by a trusted Guardian-owned verifier.

    A process/provider must base identities on retained handles, not PID-only
    rediscovery. The flags are evidence claims, not proof when supplied by an
    untrusted worker or IPC client.
    """

    captured_epoch: int
    expected_processes: FrozenSet[ProcessIdentity]
    terminated_processes: FrozenSet[ProcessIdentity]
    unresolved_processes: FrozenSet[ProcessIdentity]
    required_resources: FrozenSet[str]
    released_resources: FrozenSet[str]
    unresolved_launch_ids: FrozenSet[str]
    unresolved_action_ids: FrozenSet[str]
    launch_gate_closed: bool
    accepted_launches_reconciled: bool
    process_creation_coverage_complete: bool

    def __post_init__(self) -> None:
        if type(self.captured_epoch) is not int or not 0 <= self.captured_epoch <= _MAX_EPOCH:
            raise ValueError("captured_epoch must be a non-negative signed 64-bit integer")
        for name in (
            "launch_gate_closed",
            "accepted_launches_reconciled",
            "process_creation_coverage_complete",
        ):
            if type(getattr(self, name)) is not bool:
                raise TypeError(f"{name} must be an exact bool")
        process_sets = (
            "expected_processes",
            "terminated_processes",
            "unresolved_processes",
        )
        for name in process_sets:
            value = getattr(self, name)
            if type(value) is not frozenset:
                raise TypeError(f"{name} must be a frozenset")
            if len(value) > _MAX_EVIDENCE_ITEMS:
                raise ValueError(f"{name} exceeds the evidence item limit")
            if any(type(item) is not ProcessIdentity for item in value):
                raise TypeError(f"{name} must contain only ProcessIdentity values")
            process_ids = [item.pid for item in value]
            if len(set(process_ids)) != len(process_ids):
                raise ValueError(f"{name} must not contain multiple identities for one PID")

        string_sets = (
            "required_resources",
            "released_resources",
            "unresolved_launch_ids",
            "unresolved_action_ids",
        )
        for name in string_sets:
            value = getattr(self, name)
            if type(value) is not frozenset:
                raise TypeError(f"{name} must be a frozenset")
            if len(value) > _MAX_EVIDENCE_ITEMS:
                raise ValueError(f"{name} exceeds the evidence item limit")
            if any(
                type(item) is not str or not _IDENTIFIER_RE.fullmatch(item)
                for item in value
            ):
                raise TypeError(f"{name} must contain only safe identifier strings")

    def is_complete_for(self, epoch: int) -> bool:
        """Return False unless every required shutdown predicate is proven."""
        if type(epoch) is not int or not 0 <= epoch <= _MAX_EPOCH:
            return False
        return (
            self.captured_epoch == epoch
            and self.launch_gate_closed is True
            and self.accepted_launches_reconciled is True
            and self.process_creation_coverage_complete is True
            and self.expected_processes == self.terminated_processes
            and not self.unresolved_processes
            and self.required_resources == self.released_resources
            and not self.unresolved_launch_ids
            and not self.unresolved_action_ids
        )


class ActionReconciliationEvidenceProvider(Protocol):
    """Trusted, independent source of operation-specific terminal evidence."""

    def collect_terminal_evidence(
        self, snapshot: GuardianSnapshot, action: UnresolvedActionRecord
    ) -> ActionReconciliationEvidence | None:
        ...


class ActionReconciliationAuthorizer(Protocol):
    """Guardian-owned human authorization path; never implemented by Core."""

    def authorize_action_reconciliation(
        self,
        snapshot: GuardianSnapshot,
        evidence: ActionReconciliationEvidence,
    ) -> ActionReconciliationAuthorization | None:
        ...


class GuardianRepository(Protocol):
    """Trusted persistence adapter.

    commit() MUST atomically compare expected_revision, write the complete
    state record, and append its audit event. It must raise on conflict,
    corruption, I/O failure, or uncertain durability. No filesystem adapter
    is supplied until the owner selects the persistence/recovery design.
    """

    def load_state(self) -> PersistedGuardianState | None:
        ...

    def unresolved_action_ids(self) -> FrozenSet[str]:
        """Return durable action starts without a terminal audit event."""
        ...

    def unresolved_action_records(self) -> tuple[UnresolvedActionRecord, ...]:
        """Return exact original identities for every unresolved action."""
        ...

    def commit(
        self,
        *,
        expected_revision: int,
        new_state: PersistedGuardianState,
        event: AuditEvent,
    ) -> PersistedGuardianState:
        ...


@dataclass(frozen=True, slots=True)
class DisengagedRecoveryEvidence:
    """Trusted evidence required to recover DISENGAGED to FROZEN only."""
    captured_epoch: int
    all_workers_stopped: bool
    launch_gate_closed: bool
    actions_reconciled: bool
    no_unresolved_actions: bool
    storage_integrity_verified: bool
    anti_rollback_verified: bool
    old_capabilities_invalidated: bool
    core_identity_reestablished: bool
    executor_identity_reestablished: bool
    peers_reauthenticated: bool

    def __post_init__(self) -> None:
        if type(self.captured_epoch) is not int or not 0 <= self.captured_epoch <= _MAX_EPOCH:
            raise ValueError("captured_epoch must be a non-negative signed 64-bit integer")
        for name in (
            "all_workers_stopped", "launch_gate_closed", "actions_reconciled",
            "no_unresolved_actions", "storage_integrity_verified",
            "anti_rollback_verified", "old_capabilities_invalidated",
            "core_identity_reestablished", "executor_identity_reestablished",
            "peers_reauthenticated",
        ):
            if type(getattr(self, name)) is not bool:
                raise TypeError(f"{name} must be an exact bool")

    def is_complete_for(self, snapshot: GuardianSnapshot) -> bool:
        return (
            type(snapshot) is GuardianSnapshot
            and snapshot.state is GuardianState.DISENGAGED
            and self.captured_epoch == snapshot.epoch
            and all((
                self.all_workers_stopped, self.launch_gate_closed,
                self.actions_reconciled, self.no_unresolved_actions,
                self.storage_integrity_verified, self.anti_rollback_verified,
                self.old_capabilities_invalidated, self.core_identity_reestablished,
                self.executor_identity_reestablished, self.peers_reauthenticated,
            ))
        )


class DisengagedRecoveryCoordinator(Protocol):
    """Trusted coordinator for shutdown, reconciliation and identity renewal."""
    def collect_evidence(
        self, snapshot: GuardianSnapshot, *, unresolved_action_ids: FrozenSet[str]
    ) -> DisengagedRecoveryEvidence:
        ...


@dataclass(frozen=True, slots=True)
class InterruptedShutdownRecoveryEvidence:
    """Evidence required to recover an interrupted DISENGAGING runtime to FROZEN."""

    captured_runtime_id: str
    captured_epoch: int
    captured_revision: int
    recovered_runtime_id: str
    recovery_only_mode_verified: bool
    all_workers_stopped: bool
    all_descendants_accounted: bool
    all_process_handles_released: bool
    launch_gate_closed: bool
    actions_reconciled: bool
    no_unresolved_actions: bool
    storage_integrity_verified: bool
    anti_rollback_verified: bool
    old_capabilities_invalidated: bool
    old_sessions_invalidated: bool
    core_identity_reestablished: bool
    executor_identity_reestablished: bool
    peers_reauthenticated: bool

    def __post_init__(self) -> None:
        for name in ("captured_runtime_id", "recovered_runtime_id"):
            value = getattr(self, name)
            if type(value) is not str or not _IDENTIFIER_RE.fullmatch(value):
                raise ValueError(f"{name} must be a safe identifier of 1 to 128 characters")
        if type(self.captured_epoch) is not int or not 0 <= self.captured_epoch <= _MAX_EPOCH:
            raise ValueError("captured_epoch must be a non-negative signed 64-bit integer")
        if type(self.captured_revision) is not int or not 0 <= self.captured_revision <= _MAX_EPOCH:
            raise ValueError("captured_revision must be a non-negative signed 64-bit integer")
        for name in (
            "recovery_only_mode_verified", "all_workers_stopped",
            "all_descendants_accounted", "all_process_handles_released",
            "launch_gate_closed", "actions_reconciled", "no_unresolved_actions",
            "storage_integrity_verified", "anti_rollback_verified",
            "old_capabilities_invalidated", "old_sessions_invalidated",
            "core_identity_reestablished", "executor_identity_reestablished",
            "peers_reauthenticated",
        ):
            if type(getattr(self, name)) is not bool:
                raise TypeError(f"{name} must be an exact bool")

    def is_complete_for(
        self, snapshot: GuardianSnapshot, *, next_runtime_id: str
    ) -> bool:
        return (
            type(snapshot) is GuardianSnapshot
            and snapshot.state is GuardianState.DISENGAGING
            and self.captured_runtime_id == snapshot.runtime_id
            and self.captured_epoch == snapshot.epoch
            and self.captured_revision == snapshot.revision
            and type(next_runtime_id) is str
            and self.recovered_runtime_id == next_runtime_id
            and all((
                self.recovery_only_mode_verified,
                self.all_workers_stopped,
                self.all_descendants_accounted,
                self.all_process_handles_released,
                self.launch_gate_closed,
                self.actions_reconciled,
                self.no_unresolved_actions,
                self.storage_integrity_verified,
                self.anti_rollback_verified,
                self.old_capabilities_invalidated,
                self.old_sessions_invalidated,
                self.core_identity_reestablished,
                self.executor_identity_reestablished,
                self.peers_reauthenticated,
            ))
        )


class InterruptedShutdownRecoveryCoordinator(Protocol):
    """Trusted recovery-only coordinator; it must not open the action gate."""

    def collect_evidence(
        self,
        snapshot: GuardianSnapshot,
        *,
        next_runtime_id: str,
        unresolved_action_ids: FrozenSet[str],
    ) -> InterruptedShutdownRecoveryEvidence:
        ...


class InterruptedShutdownRecoveryAuthorizer(Protocol):
    """Guardian-owned human authenticator for interrupted-shutdown recovery."""

    def verify_interrupted_shutdown_recovery(
        self, snapshot: GuardianSnapshot
    ) -> AuthorizationDecision:
        ...


class HumanAuthorizationVerifier(Protocol):
    """Guardian-owned UI/authentication adapter; caller-provided booleans are forbidden."""

    def verify_resume(
        self, snapshot: GuardianSnapshot, *, recovery_required: bool
    ) -> AuthorizationDecision:
        ...

    def confirm_disengage(
        self, snapshot: GuardianSnapshot, *, request_id: str
    ) -> AuthorizationDecision:
        ...

    def verify_disengaged_recovery(
        self, snapshot: GuardianSnapshot, *, master_password: str
    ) -> AuthorizationDecision:
        """Verify the dedicated master credential; never log or persist plaintext."""
        ...


class ActionReservationDecision(Enum):
    RESERVED = "RESERVED"
    DUPLICATE_REQUEST = "DUPLICATE_REQUEST"
    CAPACITY_EXCEEDED = "CAPACITY_EXCEEDED"
    ACTION_GATE_CLOSED = "ACTION_GATE_CLOSED"
    UNAVAILABLE = "UNAVAILABLE"


class ActionStartDecision(Enum):
    STARTED = "STARTED"
    NOT_FOUND = "NOT_FOUND"
    ACTION_GATE_CLOSED = "ACTION_GATE_CLOSED"
    STALE_STATE = "STALE_STATE"
    IDENTITY_MISMATCH = "IDENTITY_MISMATCH"
    ACTION_MISMATCH = "ACTION_MISMATCH"
    ALREADY_STARTED = "ALREADY_STARTED"


class ActionAbortDecision(Enum):
    ABORTED = "ABORTED"
    NOT_FOUND = "NOT_FOUND"
    IDENTITY_MISMATCH = "IDENTITY_MISMATCH"
    ACTION_MISMATCH = "ACTION_MISMATCH"
    ALREADY_STARTED = "ALREADY_STARTED"


class ActionReservationPhase(Enum):
    RESERVED = "RESERVED"
    STARTED = "STARTED"


class ActionCompletionDecision(Enum):
    COMPLETED = "COMPLETED"
    NOT_FOUND = "NOT_FOUND"
    NOT_STARTED = "NOT_STARTED"
    IDENTITY_MISMATCH = "IDENTITY_MISMATCH"
    ACTION_MISMATCH = "ACTION_MISMATCH"


class ActionRuntimeRegistry(Protocol):
    """Guardian-owned, bounded registry of authorized in-flight actions.

    reserve_authorized_action() is called inside Guardian's run_if_current()
    linearization boundary, before a capability is consumed or a protected
    operation may begin. The reservation therefore exists before FREEZE or
    DISENGAGE can win the state lock. Completion is only for a trusted local
    Executor adapter after the operation has actually reached a terminal state.
    Worker-reported markers, PID-only rediscovery and Core claims are not proof.
    """

    def reserve_authorized_action(
        self,
        *,
        executor: AuthenticatedExecutorConnection,
        request: ActionRequest,
        snapshot: GuardianSnapshot,
    ) -> ActionReservationDecision:
        ...

    def start_authorized_action(
        self,
        *,
        executor: AuthenticatedExecutorConnection,
        request: ActionRequest,
        state_epoch: int,
        snapshot: GuardianSnapshot,
    ) -> ActionStartDecision:
        """Atomically cross RESERVED -> STARTED before a side effect begins."""
        ...

    def abort_unstarted_action(
        self,
        *,
        executor: AuthenticatedExecutorConnection,
        request: ActionRequest,
        state_epoch: int,
        runtime_id: str,
    ) -> ActionAbortDecision:
        """Remove only a RESERVED action; STARTED work cannot use this path."""
        ...

    def complete_authorized_action(
        self,
        *,
        executor: AuthenticatedExecutorConnection,
        request: ActionRequest,
        state_epoch: int,
        runtime_id: str,
    ) -> ActionCompletionDecision:
        ...

    def in_flight_action_ids(self) -> FrozenSet[str]:
        ...


class ShutdownEvidenceProvider(Protocol):
    """Trusted process/resource verifier; must use retained process identities."""

    def collect_evidence(
        self,
        snapshot: GuardianSnapshot,
        *,
        in_flight_action_ids: FrozenSet[str],
    ) -> ShutdownEvidence:
        ...


class ShutdownCoordinator(Protocol):
    """Guardian-owned, nonblocking graceful-shutdown notification port.

    begin_graceful_shutdown() must be nonblocking and idempotent for the tuple
    (runtime_id, epoch, request_id). REQUESTED means only that the stop request
    was accepted by the component coordinator. It does not prove that any
    process terminated or resource was released.

    This port must not choose timeouts/escalation, force-terminate processes,
    or invent cancellation/rollback semantics for an already-started user
    action. Those remain separate owner-approved contracts.
    """

    def begin_graceful_shutdown(
        self,
        snapshot: GuardianSnapshot,
        *,
        request_id: str,
    ) -> ShutdownStartDecision:
        ...


class FreezeCoordinator(Protocol):
    """Guardian-owned emergency gate-closure notification port.

    notify_frozen() must be nonblocking and idempotent for (runtime_id, epoch).
    PENDING means delivery was queued but no peer acknowledgement has arrived;
    Guardian must keep peer readiness false and retry/confirm before RESUME.
    DELIVERED means the configured Core/Executor components accepted the gate
    closure and must reject new automation/unused capabilities and clear their
    own queued work. It does NOT mean an already-started user action was
    cancelled, rolled back or terminated.

    The notifier must preserve the conversational Core and microphone path.
    It must not force-terminate processes or choose the unresolved in-flight
    cancellation policy. Those remain separate owner-approved contracts.
    """

    def notify_frozen(
        self,
        snapshot: GuardianSnapshot,
    ) -> FreezeNotificationDecision:
        ...

class ResumeCoordinator(Protocol):
    """Guardian-owned notification that an authenticated resume was approved.

    notify_resumed() must be nonblocking and idempotent for (runtime_id, epoch).
    DELIVERED means the peer gate handoff was accepted. Guardian keeps its own
    action gate closed until the acknowledgement is received. This notification
    alone never authorizes an operation: every action still needs a fresh,
    exact, one-use Guardian capability. This is a port contract, not IPC.
    """

    def notify_resumed(
        self,
        snapshot: GuardianSnapshot,
    ) -> ResumeNotificationDecision:
        ...


class CapabilityIssueDecision(Enum):
    ISSUED = "ISSUED"
    DENIED = "DENIED"
    ACTION_GATE_CLOSED = "ACTION_GATE_CLOSED"
    STALE_STATE = "STALE_STATE"
    DUPLICATE_REQUEST = "DUPLICATE_REQUEST"
    CAPACITY_EXCEEDED = "CAPACITY_EXCEEDED"


class CapabilityConsumeDecision(Enum):
    CONSUMED = "CONSUMED"
    UNKNOWN_OR_REPLAYED = "UNKNOWN_OR_REPLAYED"
    EXPIRED = "EXPIRED"
    IDENTITY_MISMATCH = "IDENTITY_MISMATCH"
    ACTION_MISMATCH = "ACTION_MISMATCH"
    ACTION_GATE_CLOSED = "ACTION_GATE_CLOSED"
    STALE_STATE = "STALE_STATE"
    RESERVATION_REJECTED = "RESERVATION_REJECTED"


@dataclass(frozen=True, slots=True)
class AuthenticatedExecutorConnection:
    """Identity assertion created only by a trusted Guardian IPC adapter.

    This is a typed data contract, not self-authenticating proof. Callers must
    never populate it from Core-supplied fields, PID/path claims or user SID
    alone. The selected IPC/OS boundary must establish these identifiers.
    """

    principal_id: str
    connection_id: str
    expires_at_monotonic: float | None = None

    def __post_init__(self) -> None:
        if type(self.principal_id) is not str or not _IDENTIFIER_RE.fullmatch(self.principal_id):
            raise ValueError("principal_id must be a safe authenticated principal identifier")
        if type(self.connection_id) is not str or not _IDENTIFIER_RE.fullmatch(self.connection_id):
            raise ValueError("connection_id must be a safe connection identifier")
        if self.expires_at_monotonic is not None and (
            type(self.expires_at_monotonic) not in (int, float)
            or not math.isfinite(self.expires_at_monotonic)
            or self.expires_at_monotonic <= 0
        ):
            raise ValueError("expires_at_monotonic must be a finite positive monotonic deadline")


@dataclass(frozen=True, slots=True)
class CapabilityIssueResult:
    decision: CapabilityIssueDecision
    opaque_token: str | None = None
    expires_at_monotonic: float | None = None


@dataclass(frozen=True, slots=True)
class CapabilityConsumeResult:
    decision: CapabilityConsumeDecision
    request_id: str | None = None
    operation_id: str | None = None
    action_digest: str | None = None
    state_epoch: int | None = None
    runtime_id: str | None = None


class GuardianSnapshotProvider(Protocol):
    """Trusted in-process read/linearization boundary for Guardian state."""

    def snapshot(self) -> GuardianSnapshot:
        ...

    def run_if_current(
        self,
        expected: GuardianSnapshot,
        operation: Callable[[GuardianSnapshot], object],
    ) -> tuple[bool, object | None]:
        """Run operation while state transitions are serialized, iff unchanged.

        The callback must be a short Guardian-owned, nonblocking operation.
        It must not execute external side effects or call back into the
        controller through another thread.
        """
        ...


class ActionAuthorizationPolicy(Protocol):
    """Guardian-owned policy for an exact proposed Executor action."""

    def authorize_action(
        self,
        snapshot: GuardianSnapshot,
        executor: AuthenticatedExecutorConnection,
        request: ActionRequest,
    ) -> AuthorizationDecision:
        ...