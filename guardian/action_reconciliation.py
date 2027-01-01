"""Fail-closed reference policy for human-authorized action reconciliation.

Standalone reference only: not wired into GuardianController or durable storage.
"""
from __future__ import annotations
from dataclasses import dataclass
from enum import Enum
import hashlib, json, re, threading
from typing import Protocol

from guardian.contracts import AuditEvent, AuditEventType, PersistedGuardianState

_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_OP = re.compile(r"^[a-z][a-z0-9_.:-]{0,63}$")
_REASON = re.compile(r"^[A-Z][A-Z0-9_.:-]{0,127}$")
_SHA = re.compile(r"^[0-9a-f]{64}$")

class ActionOutcome(Enum):
    OBSERVED_SUCCEEDED = "OBSERVED_SUCCEEDED"
    OBSERVED_FAILED = "OBSERVED_FAILED"
    OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"

class AuthorizationDecision(Enum):
    APPROVED = "APPROVED"
    DENIED = "DENIED"

class JournalEventType(Enum):
    ACTION_STARTED = "ACTION_STARTED"
    RECONCILIATION_AUTHORIZATION_DENIED = "RECONCILIATION_AUTHORIZATION_DENIED"
    ACTION_RECONCILED = "ACTION_RECONCILED"

class ReconciliationResultCode(Enum):
    RECONCILED = "RECONCILED"
    AUTHORIZATION_DENIED = "AUTHORIZATION_DENIED"
    NOT_PENDING = "NOT_PENDING"
    ALREADY_DISPOSITIONED = "ALREADY_DISPOSITIONED"
    STALE_SNAPSHOT = "STALE_SNAPSHOT"
    UNAVAILABLE = "UNAVAILABLE"

@dataclass(frozen=True, slots=True)
class StartedAction:
    runtime_id: str
    request_id: str
    operation_id: str
    action_epoch: int
    canonical_action_digest: str
    def __post_init__(self):
        for name in ("runtime_id", "request_id"):
            if type(getattr(self, name)) is not str or not _ID.fullmatch(getattr(self, name)):
                raise ValueError(f"{name} must be a safe identifier")
        if type(self.operation_id) is not str or not _OP.fullmatch(self.operation_id):
            raise ValueError("invalid operation_id")
        if type(self.action_epoch) is not int or not 0 <= self.action_epoch <= 0x7FFFFFFFFFFFFFFF:
            raise ValueError("invalid action_epoch")
        if type(self.canonical_action_digest) is not str or not _SHA.fullmatch(self.canonical_action_digest):
            raise ValueError("invalid canonical action digest")
    @property
    def key(self):
        # Hash a canonical tuple so delimiter characters inside identifiers
        # cannot make two distinct actions share the same journal key.
        payload = json.dumps(
            [self.runtime_id, self.action_epoch, self.request_id],
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("ascii")
        return hashlib.sha256(b"JARVIS-ACTION-KEY-v1\0" + payload).hexdigest()

@dataclass(frozen=True, slots=True)
class ReconciliationChallenge:
    action: StartedAction
    outcome: ActionOutcome
    reason_code: str
    journal_revision: int
    def __post_init__(self):
        if type(self.action) is not StartedAction or type(self.outcome) is not ActionOutcome:
            raise TypeError("challenge requires exact action and outcome types")
        if type(self.reason_code) is not str or not _REASON.fullmatch(self.reason_code):
            raise ValueError("invalid reason_code")
        if type(self.journal_revision) is not int or self.journal_revision < 0:
            raise ValueError("invalid journal_revision")
    @property
    def digest(self):
        payload = {"runtime_id": self.action.runtime_id, "request_id": self.action.request_id,
          "operation_id": self.action.operation_id, "action_epoch": self.action.action_epoch,
          "canonical_action_digest": self.action.canonical_action_digest,
          "outcome": self.outcome.value, "reason_code": self.reason_code,
          "journal_revision": self.journal_revision}
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("ascii")
        return hashlib.sha256(b"JARVIS-ACTION-RECONCILIATION-v1\0" + raw).hexdigest()

@dataclass(frozen=True, slots=True)
class HumanAuthorizationResult:
    decision: AuthorizationDecision
    challenge_digest: str | None = None
    authorization_id: str | None = None
    def __post_init__(self):
        if type(self.decision) is not AuthorizationDecision:
            raise TypeError("decision must be exact AuthorizationDecision")
        if self.decision is AuthorizationDecision.APPROVED:
            if type(self.challenge_digest) is not str or not _SHA.fullmatch(self.challenge_digest):
                raise ValueError("approval must bind challenge digest")
            if type(self.authorization_id) is not str or not _ID.fullmatch(self.authorization_id):
                raise ValueError("approval must include safe authorization ID")
        elif self.challenge_digest is not None or self.authorization_id is not None:
            raise ValueError("denial cannot carry an authorization grant")

@dataclass(frozen=True, slots=True)
class JournalEvent:
    sequence: int
    event_type: JournalEventType
    action: StartedAction
    outcome: ActionOutcome | None
    reason_code: str
    authorization_id: str | None = None
    challenge_digest: str | None = None
    def __post_init__(self):
        if type(self.sequence) is not int or self.sequence < 1:
            raise ValueError("invalid event sequence")
        if type(self.event_type) is not JournalEventType or type(self.action) is not StartedAction:
            raise TypeError("invalid event types")
        if type(self.reason_code) is not str or not _REASON.fullmatch(self.reason_code):
            raise ValueError("invalid reason_code")
        if self.event_type is JournalEventType.ACTION_STARTED:
            if self.outcome is not None or self.authorization_id is not None or self.challenge_digest is not None:
                raise ValueError("start event cannot carry reconciliation data")
        elif self.event_type is JournalEventType.RECONCILIATION_AUTHORIZATION_DENIED:
            if type(self.outcome) is not ActionOutcome or self.authorization_id is not None:
                raise ValueError("invalid denial event")
            if type(self.challenge_digest) is not str or not _SHA.fullmatch(self.challenge_digest):
                raise ValueError("denial event must bind the exact challenge digest")
        elif self.event_type is JournalEventType.ACTION_RECONCILED:
            if type(self.outcome) is not ActionOutcome or type(self.authorization_id) is not str or not _ID.fullmatch(self.authorization_id):
                raise ValueError("invalid reconciliation event")
            if type(self.challenge_digest) is not str or not _SHA.fullmatch(self.challenge_digest):
                raise ValueError("approved event must bind the exact challenge digest")

@dataclass(frozen=True, slots=True)
class JournalSnapshot:
    revision: int
    events: tuple[JournalEvent, ...]
    # Actions still awaiting an administrative human disposition.
    pending_actions: tuple[StartedAction, ...]
    # Every start lacking independent trusted termination evidence. Human
    # disposition events never clear this operational recovery blocker.
    operational_blockers: tuple[StartedAction, ...]

@dataclass(frozen=True, slots=True)
class ReconciliationResult:
    code: ReconciliationResultCode
    action_key: str
    journal_revision: int

class HumanReconciliationAuthorizer(Protocol):
    def authorize(self, challenge: ReconciliationChallenge) -> HumanAuthorizationResult: ...

class ActionReconciliationJournal(Protocol):
    def snapshot(self) -> JournalSnapshot: ...
    def append(self, *, expected_revision: int, event: JournalEvent) -> int: ...



class AuthenticatedSQLiteActionReconciliationJournal:
    """Durable administrative journal over the authenticated Guardian audit repository.

    Every append advances the repository revision and authenticated audit chain
    atomically. This adapter is not controller-wired: callers must serialize it
    with GuardianController or the controller's cached revision will become stale.
    """
    def __init__(self, *, repository):
        if getattr(repository, "_supports_authenticated_schema", False) is not True:
            raise TypeError("repository must be an authenticated Guardian SQLite adapter")
        for name in ("load_state", "read_action_reconciliation_events", "commit"):
            if not callable(getattr(repository, name, None)):
                raise TypeError(f"repository must expose {name}()")
        self._repository = repository
        self._lock = threading.RLock()

    @staticmethod
    def _started(event):
        if (
            event.request_id is None or event.operation_id is None
            or event.action_epoch is None or event.runtime_id is None
            or event.canonical_action_digest is None
        ):
            raise ValueError("legacy action start lacks complete identity; recovery remains unavailable")
        return StartedAction(
            runtime_id=event.runtime_id,
            request_id=event.request_id,
            operation_id=event.operation_id,
            action_epoch=event.action_epoch,
            canonical_action_digest=event.canonical_action_digest,
        )

    def snapshot(self):
        with self._lock:
            record = self._repository.load_state()
            if type(record) is not PersistedGuardianState:
                raise ValueError("authenticated Guardian state is unavailable")
            audit = self._repository.read_action_reconciliation_events(limit=8192)
            events = []
            starts = {}
            pending = {}
            for item in audit:
                if item.event_type is AuditEventType.ACTION_START_REQUESTED:
                    action = self._started(item)
                    if action.key in starts:
                        raise ValueError("duplicate immutable action start identity")
                    starts[action.key] = action
                    pending[action.key] = action
                    events.append(JournalEvent(
                        len(events) + 1, JournalEventType.ACTION_STARTED,
                        action, None, "ACTION_START_DURABLY_RECORDED"
                    ))
                elif item.event_type in (
                    AuditEventType.ACTION_RECONCILIATION_APPROVED,
                    AuditEventType.ACTION_RECONCILIATION_DENIED,
                ):
                    action = self._started(item)
                    if starts.get(action.key) != action:
                        raise ValueError("reconciliation record does not match an exact prior action start")
                    outcome = ActionOutcome(item.reconciliation_outcome)
                    if item.event_type is AuditEventType.ACTION_RECONCILIATION_APPROVED:
                        event = JournalEvent(
                            len(events) + 1, JournalEventType.ACTION_RECONCILED,
                            action, outcome, item.reason_code or "HUMAN_DISPOSITION",
                            item.authorization_id, item.challenge_digest
                        )
                        if outcome is not ActionOutcome.OUTCOME_UNKNOWN:
                            pending.pop(action.key, None)
                    else:
                        event = JournalEvent(
                            len(events) + 1, JournalEventType.RECONCILIATION_AUTHORIZATION_DENIED,
                            action, outcome, item.reason_code or "HUMAN_AUTHORIZATION_DENIED",
                            None, item.challenge_digest
                        )
                    events.append(event)
            # Administrative dispositions never clear operational blockers.
            return JournalSnapshot(
                record.revision, tuple(events),
                tuple(pending[key] for key in sorted(pending)),
                tuple(starts[key] for key in sorted(starts)),
            )

    def append(self, *, expected_revision, event):
        if type(expected_revision) is not int or type(event) is not JournalEvent:
            raise TypeError("invalid durable journal append arguments")
        if event.sequence != expected_revision + 1:
            raise RuntimeError("journal revision conflict")
        if event.event_type not in (
            JournalEventType.ACTION_RECONCILED,
            JournalEventType.RECONCILIATION_AUTHORIZATION_DENIED,
        ):
            raise ValueError("Guardian action starts are recorded only by the controller")
        expected_challenge = ReconciliationChallenge(
            event.action, event.outcome, event.reason_code, expected_revision
        )
        if event.challenge_digest != expected_challenge.digest:
            raise ValueError("reconciliation event challenge digest does not match the exact current challenge")
        with self._lock:
            current = self._repository.load_state()
            if type(current) is not PersistedGuardianState or current.revision != expected_revision:
                raise RuntimeError("Guardian repository revision conflict")
            snapshot = self.snapshot()
            if snapshot.revision != expected_revision:
                raise RuntimeError("Guardian journal revision changed")
            action = next((item for item in snapshot.pending_actions if item.key == event.action.key), None)
            if action != event.action:
                raise RuntimeError("action is not awaiting administrative disposition")
            if event.event_type is JournalEventType.ACTION_RECONCILED and any(
                prior.event_type is JournalEventType.ACTION_RECONCILED
                and prior.action.key == event.action.key for prior in snapshot.events
            ):
                raise RuntimeError("action already has a human disposition")
            audit_type = (
                AuditEventType.ACTION_RECONCILIATION_APPROVED
                if event.event_type is JournalEventType.ACTION_RECONCILED
                else AuditEventType.ACTION_RECONCILIATION_DENIED
            )
            audit_event = AuditEvent(
                event_type=audit_type,
                epoch=current.epoch,
                state=current.state,
                request_id=event.action.request_id,
                operation_id=event.action.operation_id,
                reason_code=event.reason_code,
                action_epoch=event.action.action_epoch,
                runtime_id=event.action.runtime_id,
                canonical_action_digest=event.action.canonical_action_digest,
                challenge_digest=event.challenge_digest,
                reconciliation_outcome=event.outcome.value,
                authorization_id=event.authorization_id,
            )
            updated = PersistedGuardianState(
                state=current.state, epoch=current.epoch,
                revision=current.revision + 1, runtime_id=current.runtime_id,
            )
            saved = self._repository.commit(
                expected_revision=current.revision,
                new_state=updated,
                event=audit_event,
            )
            if saved != updated:
                raise RuntimeError("Guardian repository returned a mismatched revision")
            return saved.revision

class ReferenceActionReconciliationJournal:
    """In-memory test journal; intentionally not a durable production adapter."""
    def __init__(self):
        self._events = []
        self._revision = 0
        self._lock = threading.RLock()
    def snapshot(self):
        with self._lock:
            pending = {}
            for event in self._events:
                if event.event_type is JournalEventType.ACTION_STARTED:
                    pending[event.action.key] = event.action
                elif event.event_type is JournalEventType.ACTION_RECONCILED:
                    # OUTCOME_UNKNOWN is an administrative acknowledgment only.
                    # It must remain an unresolved operational blocker.
                    if event.outcome is not ActionOutcome.OUTCOME_UNKNOWN:
                        pending.pop(event.action.key, None)
            # This reference journal has no event type capable of proving that
            # an operation and its descendants have stopped. Therefore every
            # ACTION_STARTED record remains an operational blocker forever in
            # this adapter, even after an OBSERVED_SUCCEEDED/FAILED disposition.
            # Human acknowledgment is administrative metadata, not termination
            # evidence and must never make recovery appear safe.
            started = {
                event.action.key: event.action
                for event in self._events
                if event.event_type is JournalEventType.ACTION_STARTED
            }
            return JournalSnapshot(
                self._revision,
                tuple(self._events),
                tuple(pending[k] for k in sorted(pending)),
                tuple(started[k] for k in sorted(started)),
            )
    def record_started(self, action):
        if type(action) is not StartedAction:
            raise TypeError("action must be StartedAction")
        with self._lock:
            snap = self.snapshot()
            if any(a.key == action.key for a in snap.pending_actions):
                raise ValueError("action already pending")
            if any(prior.action.key == action.key for prior in snap.events):
                raise ValueError("action key has already appeared in immutable history")
            return self.append(
                expected_revision=snap.revision,
                event=JournalEvent(
                    snap.revision + 1,
                    JournalEventType.ACTION_STARTED,
                    action,
                    None,
                    "ACTION_START_DURABLY_RECORDED",
                ),
            )
    def append(self, *, expected_revision, event):
        if type(event) is not JournalEvent or type(expected_revision) is not int:
            raise TypeError("invalid append arguments")
        with self._lock:
            if expected_revision != self._revision or event.sequence != self._revision + 1:
                raise RuntimeError("journal revision conflict")
            pending = {a.key: a for a in self.snapshot().pending_actions}
            if event.event_type is JournalEventType.ACTION_STARTED:
                if any(
                    prior.event_type is JournalEventType.ACTION_STARTED
                    and prior.action.key == event.action.key
                    for prior in self._events
                ):
                    raise RuntimeError("action key has already appeared in immutable history")
            elif pending.get(event.action.key) != event.action:
                raise RuntimeError("action is no longer pending")
            elif event.event_type is JournalEventType.ACTION_RECONCILED and any(
                prior.event_type is JournalEventType.ACTION_RECONCILED
                and prior.action.key == event.action.key
                for prior in self._events
            ):
                raise RuntimeError("action already has a reconciliation disposition")
            self._events.append(event)
            self._revision += 1
            return self._revision

class GuardianActionReconciler:
    """Append a human-authorized disposition. There is deliberately no retry API."""
    def __init__(self, *, journal: ActionReconciliationJournal, authorizer: HumanReconciliationAuthorizer):
        if not callable(getattr(journal, "snapshot", None)) or not callable(getattr(journal, "append", None)):
            raise TypeError("journal must expose snapshot/append")
        if not callable(getattr(authorizer, "authorize", None)):
            raise TypeError("authorizer must expose authorize")
        self._journal, self._authorizer = journal, authorizer
    def reconcile(self, *, action_key, outcome, reason_code):
        if type(action_key) is not str or not action_key:
            raise ValueError("action_key is required")
        if type(outcome) is not ActionOutcome:
            raise TypeError("outcome must be exact ActionOutcome")
        if type(reason_code) is not str or not _REASON.fullmatch(reason_code):
            raise ValueError("invalid reason_code")
        try:
            snap = self._journal.snapshot()
            if type(snap) is not JournalSnapshot:
                raise TypeError("invalid journal snapshot")
            action = next((a for a in snap.pending_actions if a.key == action_key), None)
            if action is None:
                return ReconciliationResult(ReconciliationResultCode.NOT_PENDING, action_key, snap.revision)
            if any(
                event.event_type is JournalEventType.ACTION_RECONCILED
                and event.action.key == action_key
                for event in snap.events
            ):
                return ReconciliationResult(ReconciliationResultCode.ALREADY_DISPOSITIONED, action_key, snap.revision)
            challenge = ReconciliationChallenge(action, outcome, reason_code, snap.revision)
            try:
                auth = self._authorizer.authorize(challenge)
            except Exception:
                # A verifier failure is not a journal conflict.
                return ReconciliationResult(ReconciliationResultCode.UNAVAILABLE, action_key, snap.revision)
            if type(auth) is not HumanAuthorizationResult:
                return ReconciliationResult(ReconciliationResultCode.UNAVAILABLE, action_key, snap.revision)
            current = self._journal.snapshot()
            if type(current) is not JournalSnapshot or current.revision != snap.revision:
                return ReconciliationResult(ReconciliationResultCode.STALE_SNAPSHOT, action_key, current.revision if type(current) is JournalSnapshot else snap.revision)
            if auth.decision is AuthorizationDecision.DENIED:
                event = JournalEvent(snap.revision + 1, JournalEventType.RECONCILIATION_AUTHORIZATION_DENIED,
                    action, outcome, reason_code, challenge_digest=challenge.digest)
                revision = self._journal.append(expected_revision=snap.revision, event=event)
                return ReconciliationResult(ReconciliationResultCode.AUTHORIZATION_DENIED, action_key, revision)
            if auth.challenge_digest != challenge.digest:
                return ReconciliationResult(ReconciliationResultCode.UNAVAILABLE, action_key, snap.revision)
            event = JournalEvent(snap.revision + 1, JournalEventType.ACTION_RECONCILED,
                action, outcome, reason_code, auth.authorization_id, challenge.digest)
            revision = self._journal.append(expected_revision=snap.revision, event=event)
            return ReconciliationResult(ReconciliationResultCode.RECONCILED, action_key, revision)
        except RuntimeError:
            return self._failure(ReconciliationResultCode.STALE_SNAPSHOT, action_key)
        except Exception:
            return self._failure(ReconciliationResultCode.UNAVAILABLE, action_key)

    def _failure(self, code, action_key):
        """Report a failure even when the journal itself cannot be read."""
        try:
            latest = self._journal.snapshot()
        except Exception:
            latest = None
        if type(latest) is not JournalSnapshot:
            return ReconciliationResult(ReconciliationResultCode.UNAVAILABLE, action_key, 0)
        return ReconciliationResult(code, action_key, latest.revision)
