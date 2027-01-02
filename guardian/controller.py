"""Fail-closed Guardian state controller.

This is the in-process policy/lifecycle core. It deliberately does not provide
Windows IPC, human-authentication UI, durable storage, process launching,
Job Object control, or browser/desktop execution. Those are injected ports and
remain unavailable until their platform-specific designs are implemented and
reviewed.

The controller never treats caller-supplied booleans as authorization or
shutdown evidence. All privileged decisions come from its configured
Guardian-owned adapters.
"""

from __future__ import annotations

import re
import secrets
import threading
import time
from dataclasses import dataclass

from guardian.contracts import (
    ActionRequest,
    ActionReconciliationOutcome,
    ActionReconciliationEvidence,
    ActionReconciliationEvidenceProvider,
    ActionReconciliationAuthorization,
    ActionReconciliationAuthorizer,
    UnresolvedActionRecord,
    ActionAuthorizationPolicy,
    ActionCompletionDecision,
    ActionStartDecision,
    ActionAbortDecision,
    AuthenticatedExecutorConnection,
    CapabilityConsumeDecision,
    CapabilityConsumeResult,
    CapabilityIssueDecision,
    CapabilityIssueResult,
    AuditEvent,
    AuditEventType,
    AuthorizationDecision,
    GuardianRepository,
    GuardianSnapshot,
    HumanAuthorizationVerifier,
    PersistedGuardianState,
    QueueDecision,
    ShutdownDecision,
    ShutdownEvidence,
    ShutdownEvidenceProvider,
    ShutdownCoordinator,
    ShutdownStartDecision,
    FreezeCoordinator,
    FreezeNotificationDecision,
    ResumeCoordinator,
    ResumeNotificationDecision,
    ActionRuntimeRegistry,
    DisengagedRecoveryCoordinator,
    DisengagedRecoveryEvidence,
    InterruptedShutdownRecoveryCoordinator,
    InterruptedShutdownRecoveryEvidence,
    InterruptedShutdownRecoveryAuthorizer,
)
from guardian.state import GuardianState
from guardian.transitions import is_transition_allowed
from guardian.capabilities import ActionCapabilityLedger


_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


@dataclass(frozen=True, slots=True)
class ControllerOperationResult:
    applied: bool
    reason_code: str
    snapshot: GuardianSnapshot
    cancelled_request_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ShutdownVerificationResult:
    decision: ShutdownDecision
    reason_code: str
    snapshot: GuardianSnapshot


class GuardianController:
    """Single serialized owner of Guardian's live state and action gate.

    Startup is fail-closed:
    - Missing/unreadable state leaves the controller FROZEN and unavailable.
    - A previously RUNNING/FROZEN record is persisted as FROZEN with a new
      epoch before any resume can be considered.
    - A persisted DISENGAGING record remains action-disabled in recovery-only
      mode until recover_interrupted_shutdown() verifies human authorization,
      complete independent recovery evidence and commits a new FROZEN runtime.
    - A persisted DISENGAGED record remains terminal for ordinary resume;
      only recover_disengaged() may move it to FROZEN after master auth and
      complete independent recovery evidence.

    A repository implementation must provide atomic compare-and-swap state
    commits, durable audit append and unresolved-action recovery history. The
    repository contract is implemented by the SQLite reference adapter, but
    its local database is not tamper-evident or anti-rollback protected and
    does not establish production Windows ACLs or key custody. Those storage
    guarantees remain deployment/security work, not properties of this
    controller.
    """

    def __init__(
        self,
        *,
        repository: GuardianRepository,
        authorization: HumanAuthorizationVerifier,
        action_registry: ActionRuntimeRegistry,
        shutdown_evidence: ShutdownEvidenceProvider,
        shutdown_coordinator: ShutdownCoordinator,
        freeze_coordinator: FreezeCoordinator,
        resume_coordinator: ResumeCoordinator,
        max_queued_actions: int,
        action_authorization_policy: ActionAuthorizationPolicy | None = None,
        disengaged_recovery: DisengagedRecoveryCoordinator | None = None,
        interrupted_shutdown_recovery: InterruptedShutdownRecoveryCoordinator | None = None,
        interrupted_shutdown_authorizer: InterruptedShutdownRecoveryAuthorizer | None = None,
        reconciliation_evidence: ActionReconciliationEvidenceProvider | None = None,
        reconciliation_authorizer: ActionReconciliationAuthorizer | None = None,
    ) -> None:
        if type(max_queued_actions) is not int or not 0 <= max_queued_actions <= 4096:
            raise ValueError("max_queued_actions must be between 0 and 4096")

        # Fast Python reference latches. The Event/Lock implementation is not
        # a native lock-free HandlerEx primitive; native integration is separate.
        self._emergency_freeze_latch = threading.Event()
        self._service_stop_latch = threading.Event()
        self._emergency_signal_lock = threading.Lock()
        self._freeze_generation = 0
        self._lock = threading.RLock()
        self._repository = repository
        self._authorization = authorization
        self._action_authorization_policy = action_authorization_policy
        self._disengaged_recovery = disengaged_recovery
        self._disengaged_recovery_lock = threading.Lock()
        self._interrupted_shutdown_recovery = interrupted_shutdown_recovery
        self._interrupted_shutdown_authorizer = interrupted_shutdown_authorizer
        self._interrupted_shutdown_recovery_lock = threading.Lock()
        self._reconciliation_evidence = reconciliation_evidence
        self._reconciliation_authorizer = reconciliation_authorizer
        self._reconciliation_lock = threading.Lock()
        self._action_registry = action_registry
        self._shutdown_evidence = shutdown_evidence
        self._shutdown_coordinator = shutdown_coordinator
        self._freeze_coordinator = freeze_coordinator
        self._resume_coordinator = resume_coordinator
        self._capability_ledger = (
            ActionCapabilityLedger(
                snapshot_provider=self,
                authorization_policy=action_authorization_policy,
                action_registry=self._action_registry,
            )
            if action_authorization_policy is not None
            else None
        )
        self._freeze_notification_ready = False
        self._resume_notification_ready = False
        self._shutdown_start_ready = False
        self._disengage_request_id: str | None = None
        self._max_queued_actions = max_queued_actions
        self._queued: list[ActionRequest] = []
        # Durable ACTION_START_REQUESTED records survive a Guardian crash. They
        # must not disappear merely because the in-memory registry restarted.
        self._unresolved_action_ids: set[str] = set()

        self._record: PersistedGuardianState | None = None
        self._state = GuardianState.FROZEN
        self._epoch = 0
        self._runtime_id: str | None = None
        self._storage_healthy = False
        self._startup_recovery_required = True
        self._interrupted_shutdown = False
        self._startup_reason = "STATE_NOT_LOADED"

        try:
            record = repository.load_state()
            if type(record) is not PersistedGuardianState:
                raise ValueError("missing or invalid persisted Guardian state")
            unresolved_reader = getattr(repository, "unresolved_action_ids", None)
            if not callable(unresolved_reader):
                raise ValueError("repository must expose durable unresolved-action history")
            if callable(unresolved_reader):
                unresolved = unresolved_reader()
                if (
                    type(unresolved) is not frozenset
                    or len(unresolved) > 4096
                    or any(not self._valid_recovery_action_key(item) for item in unresolved)
                ):
                    raise ValueError("repository returned invalid unresolved action history")
                self._unresolved_action_ids = set(unresolved)
            self._record = record
            self._runtime_id = record.runtime_id

            if record.state in (GuardianState.RUNNING, GuardianState.FROZEN):
                # Never restore an active action gate automatically after a
                # process restart. Close it durably and invalidate old leases.
                self._state = GuardianState.FROZEN
                self._epoch = record.epoch + 1
                self._startup_recovery_required = True
                self._storage_healthy = True
                committed = self._commit_record(
                    next_state=GuardianState.FROZEN,
                    next_epoch=self._epoch,
                    event_type=AuditEventType.STARTUP_FAIL_CLOSED,
                    reason_code="MANUAL_RECOVERY_AUTH_REQUIRED",
                    fail_closed_state=GuardianState.FROZEN,
                )
                if committed:
                    self._startup_reason = "MANUAL_RECOVERY_AUTH_REQUIRED"
                else:
                    self._startup_reason = "PERSISTENCE_FAILURE"
            elif record.state is GuardianState.DISENGAGING:
                # The original process handles/launch registry cannot be
                # reconstructed safely from this record alone.
                self._state = GuardianState.DISENGAGING
                self._epoch = record.epoch
                self._storage_healthy = True
                self._interrupted_shutdown = True
                self._startup_recovery_required = True
                self._startup_reason = "INTERRUPTED_SHUTDOWN_RECOVERY_REQUIRED"
            elif record.state is GuardianState.DISENGAGED:
                self._state = GuardianState.DISENGAGED
                self._epoch = record.epoch
                self._storage_healthy = True
                self._startup_recovery_required = True
                self._startup_reason = "PREVIOUS_RUNTIME_TERMINAL"
            else:
                raise ValueError("unsupported persisted Guardian state")
        except Exception:
            # No absent/corrupt/ambiguous state is converted into RUNNING.
            self._record = None
            self._unresolved_action_ids.clear()
            self._runtime_id = None
            self._state = GuardianState.FROZEN
            self._epoch = 0
            self._storage_healthy = False
            self._startup_recovery_required = True
            self._startup_reason = "STATE_UNAVAILABLE_FAIL_CLOSED"

    @property
    def action_authorization_policy(self) -> ActionAuthorizationPolicy | None:
        """Guardian-owned policy used by the capability ledger, if configured."""
        return self._action_authorization_policy

    @property
    def state(self) -> GuardianState:
        with self._lock:
            return self._state

    @property
    def action_gate_open(self) -> bool:
        # Never wait behind repository I/O to report an emergency gate closure.
        if (
            self._emergency_freeze_latch.is_set()
            or self._service_stop_latch.is_set()
            or self._state is not GuardianState.RUNNING
        ):
            return False
        with self._lock:
            # FREEZE sets the latch before waiting for this lock. Recheck it
            # inside the critical section: it may have been raised after the
            # lock-free fast-path check above but before this lock was acquired.
            return self._action_gate_open_locked()

    @property
    def storage_healthy(self) -> bool:
        with self._lock:
            return self._storage_healthy

    @property
    def startup_reason(self) -> str:
        with self._lock:
            return self._startup_reason

    def uses_control_coordinator(self, candidate: object) -> bool:
        """Require one exact adapter instance for all three peer-control ports."""
        return (
            self._freeze_coordinator is candidate
            and self._resume_coordinator is candidate
            and self._shutdown_coordinator is candidate
        )

    def snapshot(self) -> GuardianSnapshot:
        with self._lock:
            return self._snapshot_locked()

    def run_if_current(self, expected, operation):
        """Run a short Guardian-owned callback under the state-transition lock.

        This is used by the capability ledger to ensure a FREEZE/DISENGAGE
        transition cannot win between checking a state epoch and atomically
        consuming a one-use grant. The callback must be trusted, short and
        nonblocking; it must not perform the protected side effect itself.
        """
        if not callable(operation):
            raise TypeError("operation must be callable")
        with self._lock:
            # Serialize the final capability/reservation boundary with the
            # lock-independent FREEZE signal. FREEZE never holds this signal
            # lock while waiting for the controller lock, so lock order stays
            # controller -> emergency-signal -> capability-ledger/registry.
            with self._emergency_signal_lock:
                if self._emergency_freeze_latch.is_set():
                    return False, None
                current = self._snapshot_locked()
                if current != expected:
                    return False, None
                return True, operation(current)

    def queued_actions(self) -> tuple[ActionRequest, ...]:
        """Return metadata-only queued requests; this does not authorize dispatch."""
        with self._lock:
            return tuple(self._queued)

    @staticmethod
    def _valid_recovery_action_key(value: object) -> bool:
        if type(value) is not str:
            return False
        epoch_text, separator, request_id = value.partition(":")
        if not separator or not epoch_text.isascii() or not epoch_text.isdigit():
            return False
        try:
            epoch = int(epoch_text)
        except ValueError:
            return False
        return (
            0 <= epoch <= 0x7FFFFFFFFFFFFFFF
            and _REQUEST_ID_PATTERN.fullmatch(request_id) is not None
        )

    @property
    def recovery_pending_action_ids(self) -> frozenset[str]:
        """Persisted actions whose terminal outcome is not durably recorded."""
        with self._lock:
            return frozenset(self._unresolved_action_ids)

    def record_action_denial(
        self, *, request_id: str, reason_code: str
    ) -> ControllerOperationResult:
        """Persist an authenticated action denial without issuing a capability."""
        if (
            type(request_id) is not str
            or not _REQUEST_ID_PATTERN.fullmatch(request_id)
            or type(reason_code) is not str
            or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", reason_code)
        ):
            return ControllerOperationResult(
                False, "INVALID_ACTION_DENIAL_RECORD", self.snapshot()
            )
        with self._lock:
            if not self._append_event_locked(
                event_type=AuditEventType.ACTION_AUTHORIZATION_DENIED,
                request_id=request_id,
                reason_code=reason_code,
            ):
                return ControllerOperationResult(
                    False, "PERSISTENCE_UNAVAILABLE", self._snapshot_locked()
                )
            return ControllerOperationResult(
                True, "ACTION_DENIAL_RECORDED", self._snapshot_locked()
            )

    def issue_action_capability(
        self,
        *,
        executor: AuthenticatedExecutorConnection,
        request: ActionRequest,
    ) -> CapabilityIssueResult:
        """Issue a short-lived one-use grant only when a Guardian policy exists.

        The caller must provide an identity assertion created by the trusted
        authenticated IPC adapter. This controller does not authenticate a
        PID, path, SID or Core-supplied role label. The grant is not permission
        to execute an action until the transport/action runtime consumes it.
        """
        if self._capability_ledger is None:
            return CapabilityIssueResult(CapabilityIssueDecision.DENIED)
        if type(executor) is not AuthenticatedExecutorConnection:
            raise TypeError("executor must be an authenticated connection identity")
        if type(request) is not ActionRequest:
            raise TypeError("request must be an ActionRequest")
        # Record the authorization attempt before handing a grant to the
        # transport. A stale state after this point is a denied attempt, not
        # an unlogged authorization.
        with self._lock:
            if not self._action_gate_open_locked():
                return CapabilityIssueResult(CapabilityIssueDecision.ACTION_GATE_CLOSED)
            if not self._append_event_locked(
                event_type=AuditEventType.ACTION_AUTHORIZATION_REQUESTED,
                request_id=request.request_id,
                operation_id=request.operation_id,
                reason_code="EXECUTOR_CAPABILITY_REQUESTED",
            ):
                return CapabilityIssueResult(CapabilityIssueDecision.DENIED)
        return self._capability_ledger.issue(executor=executor, request=request)

    def revoke_executor_connection(
        self,
        *,
        executor: AuthenticatedExecutorConnection,
    ) -> int:
        """Revoke all unconsumed grants bound to a disconnected IPC connection.

        This method never clears or completes actions that already crossed the
        RESERVED -> STARTED boundary. Those remain in-flight for trusted
        operation-specific reconciliation, including after FREEZE.
        """
        if type(executor) is not AuthenticatedExecutorConnection:
            raise TypeError("executor must be an authenticated connection identity")
        if self._capability_ledger is None:
            return 0
        with self._lock:
            return self._capability_ledger.revoke_connection(executor)

    def consume_action_capability(
        self,
        *,
        executor: AuthenticatedExecutorConnection,
        opaque_token: str,
        request: ActionRequest,
    ) -> CapabilityConsumeResult:
        """Atomically consume an exact grant before a separately tracked action."""
        if self._capability_ledger is None:
            return CapabilityConsumeResult(
                CapabilityConsumeDecision.UNKNOWN_OR_REPLAYED
            )
        if type(executor) is not AuthenticatedExecutorConnection:
            raise TypeError("executor must be an authenticated connection identity")
        if type(request) is not ActionRequest:
            raise TypeError("request must be an ActionRequest")
        # Hold the controller state lock across audit + one-use consumption +
        # in-flight reservation. This is the single linearization boundary:
        # FREEZE/DISENGAGE either wins first or sees the reservation already
        # recorded when it closes the gate.
        with self._lock:
            if (
                executor.expires_at_monotonic is not None
                and time.monotonic() >= executor.expires_at_monotonic
            ):
                return CapabilityConsumeResult(
                    CapabilityConsumeDecision.EXPIRED
                )
            if not self._action_gate_open_locked():
                return CapabilityConsumeResult(
                    CapabilityConsumeDecision.ACTION_GATE_CLOSED
                )
            if not self._append_event_locked(
                event_type=AuditEventType.ACTION_AUTHORIZATION_REQUESTED,
                request_id=request.request_id,
                operation_id=request.operation_id,
                reason_code="EXECUTOR_CAPABILITY_CONSUMPTION_REQUESTED",
            ):
                return CapabilityConsumeResult(
                    CapabilityConsumeDecision.ACTION_GATE_CLOSED
                )
            return self._capability_ledger.consume(
                executor=executor,
                opaque_token=opaque_token,
                request=request,
            )

    def start_authorized_action(
        self,
        *,
        executor: AuthenticatedExecutorConnection,
        request: ActionRequest,
        state_epoch: int,
    ) -> ControllerOperationResult:
        """Cross RESERVED -> STARTED while serialized against emergency controls.

        The Executor must call this immediately before beginning its protected
        side effect. If FREEZE/DISENGAGE wins first, the gate is closed and the
        side effect must not begin. A STARTED reservation remains visible to
        shutdown until complete_authorized_action() records trusted completion.
        """
        if type(executor) is not AuthenticatedExecutorConnection:
            raise TypeError("executor must be an AuthenticatedExecutorConnection")
        if type(request) is not ActionRequest:
            raise TypeError("request must be an ActionRequest")
        if type(state_epoch) is not int or state_epoch < 0:
            raise ValueError("state_epoch must be a non-negative integer")

        with self._lock:
            snapshot = self._snapshot_locked()
            if (
                executor.expires_at_monotonic is not None
                and time.monotonic() >= executor.expires_at_monotonic
            ):
                return ControllerOperationResult(
                    False, "EXECUTOR_SESSION_EXPIRED", snapshot
                )
            if not snapshot.action_gate_open:
                return ControllerOperationResult(
                    False, "ACTION_GATE_CLOSED", snapshot
                )
            if state_epoch != snapshot.epoch:
                return ControllerOperationResult(
                    False, "STALE_ACTION_EPOCH", snapshot
                )
            if self._runtime_id is None:
                return ControllerOperationResult(
                    False, "RUNTIME_ID_UNAVAILABLE", snapshot
                )
            if not self._append_event_locked(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                request_id=request.request_id,
                operation_id=request.operation_id,
                reason_code="EXECUTOR_REQUESTED_ACTION_START",
                action_epoch=state_epoch,
                runtime_id=self._runtime_id,
                canonical_action_digest=request.canonical_action_digest,
            ):
                return ControllerOperationResult(
                    False, "PERSISTENCE_UNAVAILABLE", self._snapshot_locked()
                )
            self._unresolved_action_ids.add(request.request_id)

            try:
                # The emergency signal lock makes this final RESERVED -> STARTED
                # transition atomic with respect to the lock-independent FREEZE
                # latch. A FREEZE that wins the signal lock first prevents the
                # start; a start that wins first is ordered before FREEZE.
                with self._emergency_signal_lock:
                    # Persistence/audit work above can take time. Re-check the
                    # authenticated session deadline at the actual STARTED
                    # linearization boundary, immediately before registry start.
                    if (
                        executor.expires_at_monotonic is not None
                        and time.monotonic() >= executor.expires_at_monotonic
                    ):
                        return ControllerOperationResult(
                            False, "EXECUTOR_SESSION_EXPIRED", self._snapshot_locked()
                        )
                    if self._emergency_freeze_latch.is_set():
                        return ControllerOperationResult(
                            False, "ACTION_GATE_CLOSED", self._snapshot_locked()
                        )
                    decision = self._action_registry.start_authorized_action(
                        executor=executor,
                        request=request,
                        state_epoch=state_epoch,
                        snapshot=snapshot,
                    )
            except Exception:
                # A failed start authorization must not be translated into
                # permission to execute. The reservation remains visible for
                # a later safe abort or shutdown reconciliation.
                return ControllerOperationResult(
                    False, "ACTION_START_UNAVAILABLE", self._snapshot_locked()
                )
            if type(decision) is not ActionStartDecision:
                return ControllerOperationResult(
                    False, "ACTION_START_UNAVAILABLE", self._snapshot_locked()
                )
            if decision is ActionStartDecision.NOT_FOUND:
                aborted = self._append_event_locked(
                    event_type=AuditEventType.ACTION_ABORTED,
                    request_id=request.request_id,
                    operation_id=request.operation_id,
                    reason_code="NO_RESERVATION_EXISTED_AT_START_BOUNDARY",
                    action_epoch=state_epoch,
                )
                if aborted:
                    self._unresolved_action_ids.discard(request.request_id)
                return ControllerOperationResult(
                    False,
                    "ACTION_RESERVATION_NOT_FOUND" if aborted else "PERSISTENCE_UNAVAILABLE",
                    self._snapshot_locked(),
                )
            if decision is ActionStartDecision.STARTED:
                return ControllerOperationResult(
                    True, "ACTION_STARTED", self._snapshot_locked()
                )
            return ControllerOperationResult(
                False, decision.value, self._snapshot_locked()
            )

    def abort_unstarted_action(
        self,
        *,
        executor: AuthenticatedExecutorConnection,
        request: ActionRequest,
        state_epoch: int,
    ) -> ControllerOperationResult:
        """Release a RESERVED action only; STARTED work cannot be aborted here.

        This is safe after FREEZE/DISENGAGE because the registry refuses to
        remove a reservation whose side-effect start boundary was crossed.
        """
        if type(executor) is not AuthenticatedExecutorConnection:
            raise TypeError("executor must be an AuthenticatedExecutorConnection")
        if type(request) is not ActionRequest:
            raise TypeError("request must be an ActionRequest")
        if type(state_epoch) is not int or state_epoch < 0:
            raise ValueError("state_epoch must be a non-negative integer")

        with self._lock:
            if self._runtime_id is None:
                return ControllerOperationResult(
                    False, "RUNTIME_ID_UNAVAILABLE", self._snapshot_locked()
                )
            if not self._append_event_locked(
                event_type=AuditEventType.ACTION_ABORT_REQUESTED,
                request_id=request.request_id,
                operation_id=request.operation_id,
                reason_code="EXECUTOR_REQUESTED_ABORT_BEFORE_START",
                action_epoch=state_epoch,
            ):
                return ControllerOperationResult(
                    False, "PERSISTENCE_UNAVAILABLE", self._snapshot_locked()
                )
            decision = self._action_registry.abort_unstarted_action(
                executor=executor,
                request=request,
                state_epoch=state_epoch,
                runtime_id=self._runtime_id,
            )
            if decision is not ActionAbortDecision.ABORTED:
                return ControllerOperationResult(
                    False, decision.value, self._snapshot_locked()
                )
            audited = self._append_event_locked(
                event_type=AuditEventType.ACTION_ABORTED,
                request_id=request.request_id,
                operation_id=request.operation_id,
                reason_code="RESERVED_ACTION_ABORTED_BEFORE_START",
                action_epoch=state_epoch,
            )
            if audited:
                self._unresolved_action_ids.discard(request.request_id)
            return ControllerOperationResult(
                True,
                "ACTION_ABORTED" if audited else "ACTION_ABORTED_AUDIT_FAILED",
                self._snapshot_locked(),
            )

    def complete_authorized_action(
        self,
        *,
        executor: AuthenticatedExecutorConnection,
        request: ActionRequest,
        state_epoch: int,
        runtime_id: str,
    ) -> ControllerOperationResult:
        """Close a reservation after a trusted adapter verifies the operation stopped.

        This reports a lifecycle fact only. It does not kill a process, infer
        completion from a worker marker, or implement operation cancellation.
        The Executor must call it only after its own operation-specific stop
        condition is satisfied. The consumed capability's original epoch is
        supplied so a completion after FREEZE is still attributable correctly.
        """
        if type(executor) is not AuthenticatedExecutorConnection:
            raise TypeError("executor must be an authenticated connection identity")
        if type(request) is not ActionRequest:
            raise TypeError("request must be an ActionRequest")
        if type(state_epoch) is not int or state_epoch < 0:
            raise ValueError("state_epoch must be a non-negative integer")
        if type(runtime_id) is not str or not runtime_id:
            raise ValueError("runtime_id must be a non-empty string")

        with self._lock:
            if (
                executor.expires_at_monotonic is not None
                and time.monotonic() >= executor.expires_at_monotonic
            ):
                return ControllerOperationResult(
                    False, "EXECUTOR_SESSION_EXPIRED", self._snapshot_locked()
                )
            if runtime_id != self._runtime_id:
                return ControllerOperationResult(
                    False, "ACTION_COMPLETION_WRONG_RUNTIME", self._snapshot_locked()
                )
            try:
                decision = self._action_registry.complete_authorized_action(
                    executor=executor,
                    request=request,
                    state_epoch=state_epoch,
                    runtime_id=runtime_id,
                )
            except Exception:
                decision = ActionCompletionDecision.NOT_FOUND

            if decision is not ActionCompletionDecision.COMPLETED:
                return ControllerOperationResult(
                    False,
                    f"ACTION_COMPLETION_{decision.value}",
                    self._snapshot_locked(),
                )

            audited = self._append_event_locked(
                event_type=AuditEventType.ACTION_COMPLETED,
                request_id=request.request_id,
                operation_id=request.operation_id,
                reason_code="TRUSTED_EXECUTOR_REPORTED_TERMINAL_OPERATION",
                action_epoch=state_epoch,
            )
            if audited:
                self._unresolved_action_ids.discard(request.request_id)
            return ControllerOperationResult(
                True,
                "ACTION_COMPLETED" if audited else "ACTION_COMPLETED_AUDIT_FAILED",
                self._snapshot_locked(),
            )

    def reconcile_action(self, *, request_id: str) -> ControllerOperationResult:
        """Reconcile one durable action using independent evidence and human approval.

        This path is recovery-only: it never runs while the action gate is open.
        It cannot accept a caller-selected outcome, and OUTCOME_UNKNOWN cannot
        clear an action. The evidence provider must establish an operation-
        specific terminal fact independently of Core and Executor claims.
        """
        if type(request_id) is not str or not _REQUEST_ID_PATTERN.fullmatch(request_id):
            return ControllerOperationResult(
                False, "INVALID_RECONCILIATION_REQUEST_ID", self.snapshot()
            )
        if self._reconciliation_evidence is None:
            return ControllerOperationResult(
                False, "RECONCILIATION_EVIDENCE_PROVIDER_UNAVAILABLE", self.snapshot()
            )
        if self._reconciliation_authorizer is None:
            return ControllerOperationResult(
                False, "RECONCILIATION_HUMAN_AUTHORIZER_UNAVAILABLE", self.snapshot()
            )
        if not self._reconciliation_lock.acquire(blocking=False):
            return ControllerOperationResult(
                False, "RECONCILIATION_ALREADY_IN_PROGRESS", self.snapshot()
            )
        try:
            with self._lock:
                snapshot = self._snapshot_locked()
                if snapshot.state not in (GuardianState.FROZEN, GuardianState.DISENGAGING):
                    return ControllerOperationResult(
                        False, "RECONCILIATION_REQUIRES_RECOVERY_STATE", snapshot
                    )
                if not self._storage_healthy or self._record is None:
                    return ControllerOperationResult(
                        False, "PERSISTENCE_UNAVAILABLE", snapshot
                    )
                reader = getattr(self._repository, "unresolved_action_records", None)
                if not callable(reader):
                    return ControllerOperationResult(
                        False, "DURABLE_ACTION_IDENTITY_UNAVAILABLE", snapshot
                    )
                try:
                    records = reader()
                except Exception:
                    return ControllerOperationResult(
                        False, "DURABLE_ACTION_IDENTITY_UNAVAILABLE", snapshot
                    )
                if type(records) is not tuple or len(records) > 4096:
                    return ControllerOperationResult(
                        False, "INVALID_DURABLE_ACTION_IDENTITY_SET", snapshot
                    )
                if any(type(item) is not UnresolvedActionRecord for item in records):
                    return ControllerOperationResult(
                        False, "INVALID_DURABLE_ACTION_IDENTITY_SET", snapshot
                    )
                matches = tuple(item for item in records if item.request_id == request_id)
                if len(matches) != 1:
                    return ControllerOperationResult(
                        False,
                        "ACTION_NOT_UNRESOLVED" if not matches else "AMBIGUOUS_ACTION_IDENTITY",
                        snapshot,
                    )
                action = matches[0]
                try:
                    in_flight = self._action_registry.in_flight_action_ids()
                except Exception:
                    return ControllerOperationResult(
                        False, "ACTION_REGISTRY_UNAVAILABLE", snapshot
                    )
                if type(in_flight) is not frozenset or any(
                    type(item) is not str for item in in_flight
                ):
                    return ControllerOperationResult(
                        False, "INVALID_ACTION_REGISTRY_EVIDENCE", snapshot
                    )
                if request_id in in_flight:
                    return ControllerOperationResult(
                        False, "ACTION_STILL_IN_FLIGHT", snapshot
                    )

            try:
                evidence = self._reconciliation_evidence.collect_terminal_evidence(
                    snapshot, action
                )
            except Exception:
                evidence = None
            if type(evidence) is not ActionReconciliationEvidence:
                return ControllerOperationResult(
                    False, "INDEPENDENT_TERMINAL_EVIDENCE_UNAVAILABLE", self.snapshot()
                )
            evidence_now = time.monotonic()
            if (
                evidence.action != action
                or type(evidence.outcome) is not ActionReconciliationOutcome
                or evidence.outcome not in (
                    ActionReconciliationOutcome.OBSERVED_SUCCEEDED,
                    ActionReconciliationOutcome.OBSERVED_FAILED,
                )
                or evidence.captured_runtime_id != snapshot.runtime_id
                or evidence.captured_revision != snapshot.revision
                or evidence.expires_at_monotonic <= evidence_now
                or evidence.expires_at_monotonic > evidence_now + 60.0
            ):
                return ControllerOperationResult(
                    False, "INDEPENDENT_TERMINAL_EVIDENCE_INVALID_OR_STALE", self.snapshot()
                )

            try:
                authorization = self._reconciliation_authorizer.authorize_action_reconciliation(
                    snapshot, evidence
                )
            except Exception:
                return ControllerOperationResult(
                    False, "RECONCILIATION_HUMAN_AUTHORIZER_UNAVAILABLE", self.snapshot()
                )

            if authorization is None:
                with self._lock:
                    if self._snapshot_locked() != snapshot:
                        return ControllerOperationResult(
                            False, "STALE_RECONCILIATION_AUTHORIZATION", self._snapshot_locked()
                        )
                    audited = self._append_event_locked(
                        event_type=AuditEventType.ACTION_RECONCILIATION_AUTHORIZATION_DENIED,
                        request_id=action.request_id,
                        operation_id=action.operation_id,
                        reason_code="HUMAN_RECONCILIATION_AUTHORIZATION_DENIED",
                        action_epoch=action.action_epoch,
                        runtime_id=action.runtime_id,
                        canonical_action_digest=action.canonical_action_digest,
                        reconciliation_outcome=evidence.outcome,
                    )
                    return ControllerOperationResult(
                        False,
                        "RECONCILIATION_AUTHORIZATION_DENIED" if audited
                        else "PERSISTENCE_FAILURE_AUDITING_RECONCILIATION_DENIAL",
                        self._snapshot_locked(),
                    )

            now = time.monotonic()
            if (
                type(authorization) is not ActionReconciliationAuthorization
                or authorization.captured_runtime_id != snapshot.runtime_id
                or authorization.captured_revision != snapshot.revision
                or authorization.action != action
                or authorization.outcome is not evidence.outcome
                or authorization.evidence_id != evidence.evidence_id
                or authorization.expires_at_monotonic <= now
                or authorization.expires_at_monotonic > now + 60.0
            ):
                return ControllerOperationResult(
                    False, "INVALID_OR_EXPIRED_RECONCILIATION_AUTHORIZATION", self.snapshot()
                )
            if evidence.expires_at_monotonic <= now:
                return ControllerOperationResult(
                    False, "INDEPENDENT_TERMINAL_EVIDENCE_EXPIRED", self.snapshot()
                )

            with self._lock:
                if self._snapshot_locked() != snapshot:
                    return ControllerOperationResult(
                        False, "STALE_RECONCILIATION_AUTHORIZATION", self._snapshot_locked()
                    )
                try:
                    current_records = self._repository.unresolved_action_records()
                    if (
                        type(current_records) is not tuple
                        or len(current_records) > 4096
                        or any(type(item) is not UnresolvedActionRecord for item in current_records)
                    ):
                        raise ValueError("repository returned invalid unresolved action records")
                    current_matches = tuple(
                        item for item in current_records if item.request_id == request_id
                    )
                    final_in_flight = self._action_registry.in_flight_action_ids()
                except Exception:
                    return ControllerOperationResult(
                        False, "RECONCILIATION_FINAL_CHECK_UNAVAILABLE", self._snapshot_locked()
                    )
                if current_matches != (action,):
                    return ControllerOperationResult(
                        False, "ACTION_IDENTITY_CHANGED_DURING_RECONCILIATION",
                        self._snapshot_locked(),
                    )
                if (
                    type(final_in_flight) is not frozenset
                    or any(type(item) is not str for item in final_in_flight)
                ):
                    return ControllerOperationResult(
                        False, "INVALID_ACTION_REGISTRY_EVIDENCE", self._snapshot_locked()
                    )
                if request_id in final_in_flight:
                    return ControllerOperationResult(
                        False, "ACTION_STILL_IN_FLIGHT", self._snapshot_locked()
                    )
                commit_now = time.monotonic()
                if (
                    evidence.expires_at_monotonic <= commit_now
                    or authorization.expires_at_monotonic <= commit_now
                ):
                    return ControllerOperationResult(
                        False, "RECONCILIATION_EVIDENCE_OR_AUTHORIZATION_EXPIRED",
                        self._snapshot_locked(),
                    )
                audited = self._append_event_locked(
                    event_type=AuditEventType.ACTION_RECONCILED,
                    request_id=action.request_id,
                    operation_id=action.operation_id,
                    reason_code=evidence.reason_code,
                    action_epoch=action.action_epoch,
                    runtime_id=action.runtime_id,
                    canonical_action_digest=action.canonical_action_digest,
                    reconciliation_outcome=evidence.outcome,
                    authorization_id=authorization.authorization_id,
                )
                if not audited:
                    return ControllerOperationResult(
                        False, "PERSISTENCE_FAILURE_RECONCILING_ACTION",
                        self._snapshot_locked(),
                    )
                self._unresolved_action_ids.discard(
                    f"{action.action_epoch}:{action.request_id}"
                )
                # Live starts use the short request ID; startup recovery uses
                # epoch-qualified keys. Clear either representation for this exact
                # identity, without changing any other unresolved action.
                self._unresolved_action_ids.discard(action.request_id)
                return ControllerOperationResult(
                    True, "ACTION_RECONCILED", self._snapshot_locked()
                )
        finally:
            self._reconciliation_lock.release()

    def _revoke_action_capabilities_locked(self) -> None:
        if self._capability_ledger is not None:
            self._capability_ledger.revoke_all()

    def enqueue_action(self, request: ActionRequest) -> QueueDecision:
        """Record a bounded request while RUNNING; never executes it.

        No dequeue/dispatch API is exposed until authenticated Executor IPC and
        one-use action capabilities are implemented.
        """
        if type(request) is not ActionRequest:
            raise TypeError("request must be an ActionRequest")

        with self._lock:
            if not self._action_gate_open_locked():
                return QueueDecision.ACTION_GATE_CLOSED
            if any(item.request_id == request.request_id for item in self._queued):
                return QueueDecision.ALREADY_QUEUED
            if len(self._queued) >= self._max_queued_actions:
                return QueueDecision.FULL

            if not self._append_event_locked(
                event_type=AuditEventType.ACTION_QUEUED,
                request_id=request.request_id,
                operation_id=request.operation_id,
            ):
                return QueueDecision.STORAGE_UNAVAILABLE

            self._queued.append(request)
            return QueueDecision.ACCEPTED

    @property
    def freeze_notification_ready(self) -> bool:
        with self._lock:
            return self._freeze_notification_ready

    def signal_emergency_freeze(self) -> None:
        """Set the Python reference emergency action-gate latch.

        This avoids the controller state lock and performs no persistence,
        peer notification or IPC. It still takes a Python lock and uses
        threading.Event, so it is not proven non-blocking and must not be
        called directly from native HandlerEx. A coordinator worker must call
        freeze() to persist FROZEN and notify peers.
        """
        with self._emergency_signal_lock:
            self._freeze_generation += 1
            self._emergency_freeze_latch.set()

    def signal_service_stop(self) -> None:
        """Irreversibly latch this controller instance as stopping.

        SCM STOP/SHUTDOWN uses this one-way process-lifetime latch so a later
        authenticated RESUME cannot reopen the action gate before this service
        process exits. It also signals emergency FREEZE; durable state and peer
        notification remain worker-thread work. This Python method is not a
        native callback-safe primitive.
        """
        with self._emergency_signal_lock:
            self._freeze_generation += 1
            self._service_stop_latch.set()
            self._emergency_freeze_latch.set()

    @property
    def service_stop_requested(self) -> bool:
        return self._service_stop_latch.is_set()

    def closed_state_is_durable(self) -> bool:
        """Report whether storage holds the current, non-RUNNING state.

        freeze() closes the gate and returns applied=True even when the write
        fails, so its result must not be read as proof of persistence.
        """
        with self._lock:
            return (
                self._storage_healthy
                and self._record is not None
                and self._state is not GuardianState.RUNNING
                and self._record.state is self._state
            )

    def freeze(self) -> ControllerOperationResult:
        """Close the local gate immediately, then notify other components.

        Local state and the local queue are handled before any notifier or
        persistence acknowledgement. The notification is nonblocking and
        does not claim that in-flight operations were cancelled or rolled back.
        Repeated calls are idempotent and retry a previously failed notification.
        """
        # Signal before acquiring the state lock so a slow commit cannot keep the public gate open.
        self.signal_emergency_freeze()
        with self._lock:
            if self._state is GuardianState.DISENGAGED:
                # The terminal state already keeps the action gate closed.
                # Do not retain this transient latch across master recovery
                # into FROZEN, where it would block a later authorized RESUME.
                self._emergency_freeze_latch.clear()
                return ControllerOperationResult(
                    False, "ALREADY_DISENGAGED", self._snapshot_locked()
                )
            if self._state is GuardianState.DISENGAGING:
                # DISENGAGING is also permanently action-disabled. A FREEZE
                # request here is a no-op; leaving its transient latch set
                # would poison a later verified interrupted-shutdown recovery.
                self._emergency_freeze_latch.clear()
                return ControllerOperationResult(
                    False, "SHUTDOWN_ALREADY_IN_PROGRESS", self._snapshot_locked()
                )

            cancelled = tuple(item.request_id for item in self._queued)
            self._queued.clear()

            if self._state is GuardianState.RUNNING:
                if not is_transition_allowed(self._state, GuardianState.FROZEN):
                    return ControllerOperationResult(
                        False, "TRANSITION_REJECTED", self._snapshot_locked(), cancelled
                    )

                # Emergency linearization point. Close the local action gate
                # before persistence or any component notification.
                self._state = GuardianState.FROZEN
                self._epoch += 1
                self._resume_notification_ready = False
                self._revoke_action_capabilities_locked()
                committed = self._commit_record(
                    next_state=GuardianState.FROZEN,
                    next_epoch=self._epoch,
                    event_type=AuditEventType.FREEZE_ACTIVATED,
                    reason_code="IMMEDIATE_EMERGENCY_BRAKE",
                    fail_closed_state=GuardianState.FROZEN,
                )
                self._freeze_notification_ready = False
                if committed:
                    self._startup_recovery_required = False
                    self._startup_reason = "FROZEN_BY_HUMAN_OR_GUARDIAN_REQUEST"
                else:
                    self._storage_healthy = False
                    self._startup_reason = "PERSISTENCE_FAILURE_AFTER_FREEZE"

            # The durable/in-memory state is now FROZEN, so the state itself
            # keeps the gate closed. Clearing the transient latch here cannot
            # reopen actions, and avoids carrying a stale latch into RESUME.
            if self._state is GuardianState.FROZEN:
                self._emergency_freeze_latch.clear()

            # FROZEN on startup also needs to broadcast its closed gate before
            # any other component is permitted to start. If there is no
            # trusted runtime identity, keep the local controller fail-closed.
            if self._runtime_id is None:
                return ControllerOperationResult(
                    True, "FROZEN_RUNTIME_ID_UNAVAILABLE", self._snapshot_locked(), cancelled
                )
            if self._freeze_notification_ready:
                return ControllerOperationResult(
                    True, "ALREADY_FROZEN", self._snapshot_locked(), cancelled
                )
            challenge = self._snapshot_locked()

        notified = self._notify_freeze_coordinator(challenge)
        with self._lock:
            return ControllerOperationResult(
                True, notified.reason_code, self._snapshot_locked(), cancelled
            )

    def retry_freeze_notification(self) -> ControllerOperationResult:
        """Retry the idempotent component gate-closure notification."""
        with self._lock:
            if self._state is not GuardianState.FROZEN:
                return ControllerOperationResult(
                    False, "NOT_FROZEN", self._snapshot_locked()
                )
            if self._runtime_id is None:
                return ControllerOperationResult(
                    False, "RUNTIME_ID_UNAVAILABLE", self._snapshot_locked()
                )
            if self._freeze_notification_ready:
                return ControllerOperationResult(
                    True, "FREEZE_NOTIFICATION_ALREADY_DELIVERED", self._snapshot_locked()
                )
            challenge = self._snapshot_locked()

        return self._notify_freeze_coordinator(challenge)

    def _notify_freeze_coordinator(
        self, challenge: GuardianSnapshot
    ) -> ControllerOperationResult:
        try:
            decision = self._freeze_coordinator.notify_frozen(challenge)
        except Exception:
            decision = FreezeNotificationDecision.UNAVAILABLE

        with self._lock:
            if self._snapshot_locked() != challenge:
                return ControllerOperationResult(
                    False, "STALE_FREEZE_COORDINATOR_RESPONSE", self._snapshot_locked()
                )
            if decision is FreezeNotificationDecision.PENDING:
                self._freeze_notification_ready = False
                self._startup_reason = "FREEZE_COORDINATOR_PENDING"
                return ControllerOperationResult(
                    True, "FROZEN_COORDINATOR_PENDING", self._snapshot_locked()
                )
            if decision is not FreezeNotificationDecision.DELIVERED:
                self._freeze_notification_ready = False
                self._startup_reason = "FREEZE_COORDINATOR_UNAVAILABLE"
                self._append_event_locked(
                    event_type=AuditEventType.FREEZE_COORDINATOR_FAILED,
                    reason_code="FREEZE_GATE_NOTIFICATION_NOT_DELIVERED",
                )
                return ControllerOperationResult(
                    True, "FROZEN_COORDINATOR_UNAVAILABLE", self._snapshot_locked()
                )

            self._freeze_notification_ready = True
            self._startup_reason = "FROZEN_GATE_NOTIFICATION_DELIVERED"
            audited = self._append_event_locked(
                event_type=AuditEventType.FREEZE_COORDINATOR_DELIVERED,
                reason_code="FREEZE_GATE_NOTIFICATION_DELIVERED",
            )
            if not audited:
                reason = "FROZEN_NOTIFICATION_DELIVERED_AUDIT_FAILED"
            elif not self._storage_healthy:
                reason = "FROZEN_NOTIFICATION_DELIVERED_PERSISTENCE_UNAVAILABLE"
            else:
                reason = "FROZEN_NOTIFICATION_DELIVERED"
            return ControllerOperationResult(True, reason, self._snapshot_locked())
    def resume(self) -> ControllerOperationResult:
        """Resume only after peer gates are frozen and human auth is verified.

        Guardian first establishes that Core/Executor acknowledged the closed
        FREEZE gate. It then persists RUNNING with the local action gate still
        closed, notifies peers of the authenticated resume, and opens its local
        gate only after the peer coordinator acknowledges the handoff.
        """
        with self._emergency_signal_lock:
            resume_freeze_generation = self._freeze_generation
            service_stop_requested = self._service_stop_latch.is_set()
        with self._lock:
            if service_stop_requested:
                return ControllerOperationResult(
                    False, "SERVICE_STOP_PENDING", self._snapshot_locked()
                )
            if self._state is not GuardianState.FROZEN:
                return ControllerOperationResult(
                    False, "RESUME_REQUIRES_FROZEN", self._snapshot_locked()
                )
            if self._emergency_freeze_latch.is_set():
                return ControllerOperationResult(
                    False, "EMERGENCY_FREEZE_PENDING", self._snapshot_locked()
                )
            if not self._storage_healthy or self._record is None:
                return ControllerOperationResult(
                    False, "PERSISTENCE_UNAVAILABLE", self._snapshot_locked()
                )
            if self._interrupted_shutdown:
                return ControllerOperationResult(
                    False, "INTERRUPTED_SHUTDOWN_CANNOT_RESUME", self._snapshot_locked()
                )
            if self._unresolved_action_ids:
                return ControllerOperationResult(
                    False, "UNRESOLVED_ACTIONS_REQUIRE_EXTERNAL_RECONCILIATION",
                    self._snapshot_locked(),
                )
            freeze_ready = self._freeze_notification_ready
            freeze_challenge = self._snapshot_locked()

        if not freeze_ready:
            notified = self._notify_freeze_coordinator(freeze_challenge)
            with self._lock:
                if not self._freeze_notification_ready or not self._storage_healthy:
                    return ControllerOperationResult(
                        False,
                        "FREEZE_PEER_GATE_NOT_CONFIRMED",
                        self._snapshot_locked(),
                    )
                # FREEZE notification may have been delivered. Ensure the
                # state has not changed before beginning human authentication.
                freeze_challenge = self._snapshot_locked()

        try:
            in_flight = self._action_registry.in_flight_action_ids()
            if type(in_flight) is not frozenset or any(
                type(item) is not str or not item for item in in_flight
            ):
                raise TypeError("action registry returned invalid evidence")
        except Exception:
            return ControllerOperationResult(
                False, "ACTION_REGISTRY_UNAVAILABLE", self.snapshot()
            )
        if in_flight:
            return ControllerOperationResult(
                False, "IN_FLIGHT_ACTIONS_REMAIN", self.snapshot()
            )

        with self._lock:
            if self._snapshot_locked() != freeze_challenge:
                return ControllerOperationResult(
                    False, "STALE_RESUME_CHALLENGE", self._snapshot_locked()
                )
            challenge = self._snapshot_locked()
            recovery_required = self._startup_recovery_required

        try:
            decision = self._authorization.verify_resume(
                challenge, recovery_required=recovery_required
            )
        except Exception:
            decision = AuthorizationDecision.DENIED

        with self._lock:
            if self._snapshot_locked() != challenge:
                return ControllerOperationResult(
                    False, "STALE_RESUME_CHALLENGE", self._snapshot_locked()
                )
            if decision is not AuthorizationDecision.APPROVED:
                self._append_event_locked(
                    event_type=AuditEventType.RESUME_DENIED,
                    reason_code="HUMAN_AUTHENTICATION_DENIED_OR_UNAVAILABLE",
                )
                return ControllerOperationResult(
                    False, "HUMAN_AUTHENTICATION_DENIED", self._snapshot_locked()
                )

            if not is_transition_allowed(
                self._state, GuardianState.RUNNING, human_authorized=True
            ):
                return ControllerOperationResult(
                    False, "TRANSITION_REJECTED", self._snapshot_locked()
                )

            with self._emergency_signal_lock:
                if self._service_stop_latch.is_set():
                    return ControllerOperationResult(
                        False, "SERVICE_STOP_PENDING", self._snapshot_locked()
                    )
                if self._freeze_generation != resume_freeze_generation:
                    return ControllerOperationResult(
                        False, "EMERGENCY_FREEZE_SUPERSEDED_RESUME",
                        self._snapshot_locked(),
                    )

            next_epoch = self._epoch + 1
            committed = self._commit_record(
                next_state=GuardianState.RUNNING,
                next_epoch=next_epoch,
                event_type=AuditEventType.RESUME_AUTHORIZED,
                reason_code="GUARDIAN_VERIFIED_HUMAN_AUTHORIZATION",
            )
            if not committed:
                return ControllerOperationResult(
                    False, "PERSISTENCE_FAILURE", self._snapshot_locked()
                )

            self._startup_recovery_required = False
            self._resume_notification_ready = False
            self._startup_reason = "RESUME_PEER_NOTIFICATION_PENDING"
            resume_challenge = self._snapshot_locked()

        notified = self._notify_resume_coordinator(resume_challenge)
        with self._lock:
            if self._service_stop_latch.is_set():
                return ControllerOperationResult(
                    False, "SERVICE_STOP_PENDING", self._snapshot_locked()
                )
            return ControllerOperationResult(
                notified.applied, notified.reason_code, self._snapshot_locked()
            )

    @property
    def resume_notification_ready(self) -> bool:
        with self._lock:
            return self._resume_notification_ready

    def retry_resume_notification(self) -> ControllerOperationResult:
        """Retry an idempotent peer resume notification without opening early."""
        with self._lock:
            if self._state is not GuardianState.RUNNING:
                return ControllerOperationResult(
                    False, "NOT_RUNNING", self._snapshot_locked()
                )
            if not self._storage_healthy or self._record is None:
                return ControllerOperationResult(
                    False, "PERSISTENCE_UNAVAILABLE", self._snapshot_locked()
                )
            if self._resume_notification_ready:
                return ControllerOperationResult(
                    True, "RESUME_NOTIFICATION_ALREADY_DELIVERED", self._snapshot_locked()
                )
            challenge = self._snapshot_locked()

        return self._notify_resume_coordinator(challenge)

    def _notify_resume_coordinator(
        self, challenge: GuardianSnapshot
    ) -> ControllerOperationResult:
        try:
            decision = self._resume_coordinator.notify_resumed(challenge)
        except Exception:
            decision = ResumeNotificationDecision.UNAVAILABLE

        with self._lock:
            if self._snapshot_locked() != challenge:
                return ControllerOperationResult(
                    False, "STALE_RESUME_COORDINATOR_RESPONSE", self._snapshot_locked()
                )
            if decision is not ResumeNotificationDecision.DELIVERED:
                self._resume_notification_ready = False
                self._startup_reason = "RESUME_COORDINATOR_UNAVAILABLE"
                self._append_event_locked(
                    event_type=AuditEventType.RESUME_COORDINATOR_FAILED,
                    reason_code="RESUME_PEER_GATE_NOT_DELIVERED",
                )
                return ControllerOperationResult(
                    True, "RUNNING_PEER_NOTIFICATION_UNAVAILABLE", self._snapshot_locked()
                )

            audited = self._append_event_locked(
                event_type=AuditEventType.RESUME_COORDINATOR_DELIVERED,
                reason_code="RESUME_PEER_GATE_DELIVERED",
            )
            self._resume_notification_ready = audited and self._storage_healthy
            if self._resume_notification_ready:
                self._startup_reason = "RUNNING_AFTER_PEER_HANDOFF"
                reason = "RUNNING"
            else:
                self._startup_reason = "RESUME_NOTIFICATION_AUDIT_UNAVAILABLE"
                reason = "RUNNING_PEER_NOTIFICATION_AUDIT_FAILED"
            return ControllerOperationResult(
                True, reason, self._snapshot_locked()
            )

    def request_disengage(self, *, request_id: str) -> ControllerOperationResult:
        """Begin irreversible shutdown only after Guardian-owned confirmation."""
        if type(request_id) is not str or not _REQUEST_ID_PATTERN.fullmatch(request_id):
            raise ValueError("request_id contains invalid characters or length")

        # A new FREEZE request supersedes any DISENGAGE confirmation already
        # in progress, even when the controller was FROZEN before that request.
        with self._emergency_signal_lock:
            disengage_freeze_generation = self._freeze_generation

        with self._lock:
            if self._state not in (GuardianState.RUNNING, GuardianState.FROZEN):
                return ControllerOperationResult(
                    False, "DISENGAGE_NOT_ALLOWED_FROM_CURRENT_STATE", self._snapshot_locked()
                )
            if not self._storage_healthy or self._record is None:
                return ControllerOperationResult(
                    False, "PERSISTENCE_UNAVAILABLE", self._snapshot_locked()
                )
            if self._interrupted_shutdown:
                return ControllerOperationResult(
                    False, "INTERRUPTED_SHUTDOWN_CANNOT_REENTER", self._snapshot_locked()
                )
            # Startup recovery blocks resuming normal automation, but a
            # separately confirmed shutdown from FROZEN remains safe and
            # follows the owner-approved DISENGAGE semantics.
            challenge = self._snapshot_locked()

        try:
            decision = self._authorization.confirm_disengage(
                challenge, request_id=request_id
            )
        except Exception:
            decision = AuthorizationDecision.DENIED

        with self._lock:
            if self._snapshot_locked() != challenge:
                return ControllerOperationResult(
                    False, "STALE_DISENGAGE_CONFIRMATION", self._snapshot_locked()
                )
            if decision is not AuthorizationDecision.APPROVED:
                self._append_event_locked(
                    event_type=AuditEventType.DISENGAGE_CONFIRMATION_DENIED,
                    request_id=request_id,
                    reason_code="HUMAN_CONFIRMATION_DENIED_OR_UNAVAILABLE",
                )
                return ControllerOperationResult(
                    False, "HUMAN_CONFIRMATION_REQUIRED", self._snapshot_locked()
                )

            # Serialize the confirmation result against the lock-independent
            # FREEZE signal. Holding this short signal lock through the state
            # change gives the two emergency requests an unambiguous order.
            with self._emergency_signal_lock:
                if self._freeze_generation != disengage_freeze_generation:
                    return ControllerOperationResult(
                        False, "EMERGENCY_FREEZE_SUPERSEDED_DISENGAGE",
                        self._snapshot_locked(),
                    )
                if not is_transition_allowed(
                    self._state,
                    GuardianState.DISENGAGING,
                    disengage_confirmed=True,
                ):
                    return ControllerOperationResult(
                        False, "TRANSITION_REJECTED", self._snapshot_locked()
                    )

                cancelled = tuple(item.request_id for item in self._queued)
                self._queued.clear()

                # Close the gate before persistence. Failure leaves the live
                # controller irreversibly DISENGAGING, never RUNNING/FROZEN.
                self._state = GuardianState.DISENGAGING
                self._epoch += 1
                self._disengage_request_id = request_id
                self._shutdown_start_ready = False

            # Revoke capabilities after releasing the emergency-signal lock.
            # FREEZE must be able to raise its latch without waiting on the
            # capability ledger, while the controller lock still serializes
            # the state change and revocation.
            self._revoke_action_capabilities_locked()
            committed = self._commit_record(
                next_state=GuardianState.DISENGAGING,
                next_epoch=self._epoch,
                event_type=AuditEventType.DISENGAGE_STARTED,
                request_id=request_id,
                reason_code="GUARDIAN_CONFIRMED_HUMAN_INTENT",
                fail_closed_state=GuardianState.DISENGAGING,
            )
            if not committed:
                self._storage_healthy = False
                self._startup_reason = "PERSISTENCE_FAILURE_DURING_DISENGAGE"
            else:
                self._startup_recovery_required = False
                self._startup_reason = "SHUTDOWN_IN_PROGRESS"

            challenge_after_commit = self._snapshot_locked()

        # The coordinator contract is nonblocking and idempotent. It only
        # requests graceful component stop; it does not choose a timeout,
        # cancel an already-started user side effect, or force-terminate.
        start_result = self._notify_shutdown_coordinator(
            challenge_after_commit, request_id=request_id
        )
        with self._lock:
            return ControllerOperationResult(
                True,
                start_result.reason_code,
                self._snapshot_locked(),
                cancelled,
            )

    def retry_shutdown_notification(self) -> ControllerOperationResult:
        """Retry an idempotent graceful-stop notification after adapter failure."""
        with self._lock:
            if self._state is not GuardianState.DISENGAGING:
                return ControllerOperationResult(
                    False, "NOT_DISENGAGING", self._snapshot_locked()
                )
            if self._interrupted_shutdown or self._disengage_request_id is None:
                return ControllerOperationResult(
                    False,
                    "INTERRUPTED_SHUTDOWN_NOTIFICATION_CANNOT_BE_REPLAYED",
                    self._snapshot_locked(),
                )
            if self._shutdown_start_ready:
                return ControllerOperationResult(
                    True, "SHUTDOWN_NOTIFICATION_ALREADY_ACCEPTED", self._snapshot_locked()
                )
            challenge = self._snapshot_locked()
            request_id = self._disengage_request_id

        result = self._notify_shutdown_coordinator(challenge, request_id=request_id)
        with self._lock:
            return ControllerOperationResult(
                self._state is GuardianState.DISENGAGING,
                result.reason_code,
                self._snapshot_locked(),
            )

    def _notify_shutdown_coordinator(
        self, challenge: GuardianSnapshot, *, request_id: str
    ) -> ControllerOperationResult:
        try:
            decision = self._shutdown_coordinator.begin_graceful_shutdown(
                challenge, request_id=request_id
            )
        except Exception:
            decision = ShutdownStartDecision.UNAVAILABLE

        with self._lock:
            if self._snapshot_locked() != challenge:
                return ControllerOperationResult(
                    False, "STALE_SHUTDOWN_COORDINATOR_RESPONSE", self._snapshot_locked()
                )
            if decision is not ShutdownStartDecision.REQUESTED:
                self._shutdown_start_ready = False
                self._startup_reason = "SHUTDOWN_COORDINATOR_UNAVAILABLE"
                self._append_event_locked(
                    event_type=AuditEventType.SHUTDOWN_COORDINATOR_FAILED,
                    request_id=request_id,
                    reason_code="GRACEFUL_SHUTDOWN_REQUEST_NOT_ACCEPTED",
                )
                return ControllerOperationResult(
                    True, "DISENGAGING_COORDINATOR_UNAVAILABLE", self._snapshot_locked()
                )

            self._shutdown_start_ready = True
            self._startup_reason = "GRACEFUL_SHUTDOWN_REQUEST_ACCEPTED"
            audited = self._append_event_locked(
                event_type=AuditEventType.SHUTDOWN_COORDINATOR_ACCEPTED,
                request_id=request_id,
                reason_code="GRACEFUL_SHUTDOWN_REQUEST_ACCEPTED",
            )
            return ControllerOperationResult(
                True,
                "DISENGAGING_SHUTDOWN_REQUESTED"
                if audited
                else "DISENGAGING_SHUTDOWN_REQUESTED_AUDIT_FAILED",
                self._snapshot_locked(),
            )

    def recover_disengaged(self, *, master_password: str) -> ControllerOperationResult:
        """Run at most one DISENGAGED recovery attempt at a time."""
        if not self._disengaged_recovery_lock.acquire(blocking=False):
            return ControllerOperationResult(
                False, "DISENGAGED_RECOVERY_ALREADY_IN_PROGRESS", self.snapshot()
            )
        try:
            return self._recover_disengaged_once(master_password=master_password)
        finally:
            self._disengaged_recovery_lock.release()

    def _recover_disengaged_once(self, *, master_password: str) -> ControllerOperationResult:
        """Recover DISENGAGED to FROZEN after master auth and independent checks.

        The password authorizes only the attempt. It never opens the action gate.
        A subsequent normal FROZEN resume requires fresh human authorization
        and the existing peer FREEZE/RESUME handshake.
        """
        if type(master_password) is not str or not 1 <= len(master_password) <= 4096:
            return ControllerOperationResult(False, "MASTER_RECOVERY_CREDENTIAL_INVALID", self.snapshot())
        with self._lock:
            snapshot = self._snapshot_locked()
            if self._state is not GuardianState.DISENGAGED:
                return ControllerOperationResult(False, "DISENGAGED_RECOVERY_REQUIRES_TERMINAL_STATE", snapshot)
            if not self._storage_healthy or self._record is None:
                return ControllerOperationResult(False, "PERSISTENCE_UNAVAILABLE", snapshot)
            if self._disengaged_recovery is None:
                return ControllerOperationResult(False, "DISENGAGED_RECOVERY_COORDINATOR_UNAVAILABLE", snapshot)
            try:
                in_flight = self._action_registry.in_flight_action_ids()
                if type(in_flight) is not frozenset or any(
                    type(item) is not str or not item for item in in_flight
                ):
                    raise TypeError("action registry returned invalid in-flight evidence")
            except Exception:
                return ControllerOperationResult(
                    False, "ACTION_REGISTRY_UNAVAILABLE", snapshot
                )
            if in_flight:
                return ControllerOperationResult(
                    False, "IN_FLIGHT_ACTIONS_REQUIRE_EXTERNAL_RECONCILIATION",
                    snapshot,
                )

        try:
            decision = self._authorization.verify_disengaged_recovery(
                snapshot, master_password=master_password
            )
        except Exception:
            decision = AuthorizationDecision.DENIED
        finally:
            # Python strings cannot be reliably zeroized; do not retain or log it.
            master_password = ""

        if decision is not AuthorizationDecision.APPROVED:
            with self._lock:
                if self._snapshot_locked() == snapshot:
                    self._append_event_locked(
                        event_type=AuditEventType.DISENGAGED_RECOVERY_DENIED,
                        reason_code="MASTER_RECOVERY_AUTHENTICATION_DENIED",
                    )
                return ControllerOperationResult(False, "MASTER_RECOVERY_AUTHENTICATION_DENIED", self._snapshot_locked())

        with self._lock:
            if self._snapshot_locked() != snapshot:
                return ControllerOperationResult(False, "STALE_DISENGAGED_RECOVERY_CHALLENGE", self._snapshot_locked())
            if not self._append_event_locked(
                event_type=AuditEventType.DISENGAGED_RECOVERY_AUTHORIZED,
                reason_code="MASTER_RECOVERY_CREDENTIAL_ACCEPTED",
            ):
                return ControllerOperationResult(
                    False, "PERSISTENCE_FAILURE_AUDITING_RECOVERY_AUTH",
                    self._snapshot_locked(),
                )
            # The authorization audit advances repository revision. Evidence
            # must be captured against this new exact snapshot.
            snapshot = self._snapshot_locked()
            unresolved = frozenset(self._unresolved_action_ids)

        try:
            evidence = self._disengaged_recovery.collect_evidence(
                snapshot, unresolved_action_ids=unresolved
            )
            if (
                type(evidence) is not DisengagedRecoveryEvidence
                or not evidence.is_complete_for(snapshot)
                or unresolved
            ):
                with self._lock:
                    if self._snapshot_locked() == snapshot:
                        self._append_event_locked(
                            event_type=AuditEventType.DISENGAGED_RECOVERY_EVIDENCE_REJECTED,
                            reason_code="RECOVERY_EVIDENCE_INCOMPLETE_OR_ACTIONS_UNRESOLVED",
                        )
                    return ControllerOperationResult(False, "DISENGAGED_RECOVERY_EVIDENCE_INCOMPLETE", self._snapshot_locked())
        except Exception:
            with self._lock:
                if self._snapshot_locked() == snapshot:
                    self._append_event_locked(
                        event_type=AuditEventType.DISENGAGED_RECOVERY_EVIDENCE_REJECTED,
                        reason_code="RECOVERY_EVIDENCE_PROVIDER_UNAVAILABLE",
                    )
                return ControllerOperationResult(False, "DISENGAGED_RECOVERY_EVIDENCE_UNAVAILABLE", self._snapshot_locked())

        with self._lock:
            if self._snapshot_locked() != snapshot:
                return ControllerOperationResult(False, "STALE_DISENGAGED_RECOVERY_EVIDENCE", self._snapshot_locked())
            if self._unresolved_action_ids:
                return ControllerOperationResult(False, "UNRESOLVED_ACTIONS_REQUIRE_EXTERNAL_RECONCILIATION", self._snapshot_locked())
            try:
                final_in_flight = self._action_registry.in_flight_action_ids()
                if type(final_in_flight) is not frozenset or any(
                    type(item) is not str or not item for item in final_in_flight
                ):
                    raise TypeError("action registry returned invalid in-flight evidence")
            except Exception:
                return ControllerOperationResult(
                    False, "ACTION_REGISTRY_UNAVAILABLE", self._snapshot_locked()
                )
            if final_in_flight:
                return ControllerOperationResult(
                    False, "IN_FLIGHT_ACTIONS_REQUIRE_EXTERNAL_RECONCILIATION",
                    self._snapshot_locked(),
                )
            if not self._commit_record(
                next_state=GuardianState.FROZEN,
                next_epoch=self._epoch + 1,
                event_type=AuditEventType.DISENGAGED_RECOVERY_COMPLETED,
                reason_code="MASTER_AUTHENTICATED_AND_RECOVERY_EVIDENCE_VERIFIED",
                fail_closed_state=GuardianState.DISENGAGED,
            ):
                return ControllerOperationResult(False, "PERSISTENCE_FAILURE_COMMITTING_RECOVERY", self._snapshot_locked())
            self._startup_recovery_required = True
            self._interrupted_shutdown = False
            self._freeze_notification_ready = False
            self._resume_notification_ready = False
            self._shutdown_start_ready = False
            self._disengage_request_id = None
            self._startup_reason = "DISENGAGED_RECOVERY_COMPLETE_FROZEN_REAUTH_REQUIRED"
            return ControllerOperationResult(True, "RECOVERED_TO_FROZEN_REAUTH_REQUIRED", self._snapshot_locked())

    def recover_interrupted_shutdown(self) -> ControllerOperationResult:
        """Recover a crashed DISENGAGING runtime to a new FROZEN runtime."""
        if not self._interrupted_shutdown_recovery_lock.acquire(blocking=False):
            return ControllerOperationResult(
                False, "INTERRUPTED_SHUTDOWN_RECOVERY_ALREADY_IN_PROGRESS", self.snapshot()
            )
        try:
            return self._recover_interrupted_shutdown_once()
        finally:
            self._interrupted_shutdown_recovery_lock.release()

    def _recover_interrupted_shutdown_once(self) -> ControllerOperationResult:
        with self._lock:
            snapshot = self._snapshot_locked()
            if self._state is not GuardianState.DISENGAGING or not self._interrupted_shutdown:
                return ControllerOperationResult(
                    False, "INTERRUPTED_SHUTDOWN_RECOVERY_REQUIRES_INTERRUPTED_DISENGAGING",
                    snapshot,
                )
            if not self._storage_healthy or self._record is None:
                return ControllerOperationResult(False, "PERSISTENCE_UNAVAILABLE", snapshot)
            if self._interrupted_shutdown_recovery is None:
                return ControllerOperationResult(
                    False, "INTERRUPTED_SHUTDOWN_RECOVERY_COORDINATOR_UNAVAILABLE", snapshot
                )
            if self._interrupted_shutdown_authorizer is None:
                return ControllerOperationResult(
                    False, "INTERRUPTED_SHUTDOWN_RECOVERY_AUTHENTICATOR_UNAVAILABLE", snapshot
                )
            if self._queued:
                return ControllerOperationResult(
                    False, "QUEUED_ACTIONS_REMAIN", snapshot
                )
            try:
                in_flight = self._action_registry.in_flight_action_ids()
                if type(in_flight) is not frozenset or any(
                    type(item) is not str or not item for item in in_flight
                ):
                    raise TypeError("action registry returned invalid in-flight evidence")
            except Exception:
                return ControllerOperationResult(
                    False, "ACTION_REGISTRY_UNAVAILABLE", snapshot
                )
            if in_flight:
                return ControllerOperationResult(
                    False, "IN_FLIGHT_ACTIONS_REQUIRE_EXTERNAL_RECONCILIATION", snapshot
                )
            unresolved = frozenset(self._unresolved_action_ids)
            if unresolved:
                return ControllerOperationResult(
                    False, "UNRESOLVED_ACTIONS_REQUIRE_EXTERNAL_RECONCILIATION", snapshot
                )

        try:
            decision = self._interrupted_shutdown_authorizer.verify_interrupted_shutdown_recovery(
                snapshot
            )
        except Exception:
            decision = AuthorizationDecision.DENIED

        if decision is not AuthorizationDecision.APPROVED:
            with self._lock:
                if self._snapshot_locked() == snapshot:
                    self._append_event_locked(
                        event_type=AuditEventType.INTERRUPTED_SHUTDOWN_RECOVERY_DENIED,
                        reason_code="HUMAN_RECOVERY_AUTHENTICATION_DENIED",
                    )
                return ControllerOperationResult(
                    False, "INTERRUPTED_SHUTDOWN_RECOVERY_AUTHENTICATION_DENIED",
                    self._snapshot_locked(),
                )

        with self._lock:
            if self._snapshot_locked() != snapshot:
                return ControllerOperationResult(
                    False, "STALE_INTERRUPTED_SHUTDOWN_RECOVERY_CHALLENGE",
                    self._snapshot_locked(),
                )
            if not self._append_event_locked(
                event_type=AuditEventType.INTERRUPTED_SHUTDOWN_RECOVERY_AUTHORIZED,
                reason_code="HUMAN_RECOVERY_AUTHENTICATION_APPROVED",
            ):
                return ControllerOperationResult(
                    False, "PERSISTENCE_FAILURE_AUDITING_INTERRUPTED_RECOVERY_AUTH",
                    self._snapshot_locked(),
                )
            # Evidence must bind to the exact post-authorization audit revision.
            snapshot = self._snapshot_locked()
            unresolved = frozenset(self._unresolved_action_ids)
            if unresolved:
                return ControllerOperationResult(
                    False, "UNRESOLVED_ACTIONS_REQUIRE_EXTERNAL_RECONCILIATION",
                    self._snapshot_locked(),
                )
            next_runtime_id = secrets.token_hex(16)
            while next_runtime_id == snapshot.runtime_id:
                next_runtime_id = secrets.token_hex(16)

        try:
            evidence = self._interrupted_shutdown_recovery.collect_evidence(
                snapshot,
                next_runtime_id=next_runtime_id,
                unresolved_action_ids=unresolved,
            )
            if (
                type(evidence) is not InterruptedShutdownRecoveryEvidence
                or not evidence.is_complete_for(
                    snapshot, next_runtime_id=next_runtime_id
                )
                or unresolved
            ):
                with self._lock:
                    if self._snapshot_locked() == snapshot:
                        self._append_event_locked(
                            event_type=AuditEventType.INTERRUPTED_SHUTDOWN_RECOVERY_EVIDENCE_REJECTED,
                            reason_code="RECOVERY_EVIDENCE_INCOMPLETE_OR_ACTIONS_UNRESOLVED",
                        )
                    return ControllerOperationResult(
                        False, "INTERRUPTED_SHUTDOWN_RECOVERY_EVIDENCE_INCOMPLETE",
                        self._snapshot_locked(),
                    )
        except Exception:
            with self._lock:
                if self._snapshot_locked() == snapshot:
                    self._append_event_locked(
                        event_type=AuditEventType.INTERRUPTED_SHUTDOWN_RECOVERY_EVIDENCE_REJECTED,
                        reason_code="RECOVERY_EVIDENCE_PROVIDER_UNAVAILABLE",
                    )
                return ControllerOperationResult(
                    False, "INTERRUPTED_SHUTDOWN_RECOVERY_EVIDENCE_UNAVAILABLE",
                    self._snapshot_locked(),
                )

        with self._lock:
            if self._snapshot_locked() != snapshot:
                return ControllerOperationResult(
                    False, "STALE_INTERRUPTED_SHUTDOWN_RECOVERY_EVIDENCE",
                    self._snapshot_locked(),
                )
            if self._unresolved_action_ids:
                return ControllerOperationResult(
                    False, "UNRESOLVED_ACTIONS_REQUIRE_EXTERNAL_RECONCILIATION",
                    self._snapshot_locked(),
                )
            try:
                in_flight = self._action_registry.in_flight_action_ids()
                if type(in_flight) is not frozenset or any(
                    type(item) is not str or not item for item in in_flight
                ):
                    raise TypeError("action registry returned invalid in-flight evidence")
            except Exception:
                return ControllerOperationResult(
                    False, "ACTION_REGISTRY_UNAVAILABLE", self._snapshot_locked()
                )
            if in_flight:
                return ControllerOperationResult(
                    False, "IN_FLIGHT_ACTIONS_REQUIRE_EXTERNAL_RECONCILIATION",
                    self._snapshot_locked(),
                )
            if not self._commit_record(
                next_state=GuardianState.FROZEN,
                next_epoch=self._epoch + 1,
                next_runtime_id=next_runtime_id,
                event_type=AuditEventType.INTERRUPTED_SHUTDOWN_RECOVERY_COMPLETED,
                reason_code="HUMAN_AUTHENTICATED_AND_RECOVERY_EVIDENCE_VERIFIED",
                fail_closed_state=GuardianState.DISENGAGING,
            ):
                return ControllerOperationResult(
                    False, "PERSISTENCE_FAILURE_COMMITTING_INTERRUPTED_RECOVERY",
                    self._snapshot_locked(),
                )
            self._startup_recovery_required = True
            self._interrupted_shutdown = False
            self._freeze_notification_ready = False
            self._resume_notification_ready = False
            self._shutdown_start_ready = False
            self._disengage_request_id = None
            self._startup_reason = "INTERRUPTED_SHUTDOWN_RECOVERY_COMPLETE_FROZEN_REAUTH_REQUIRED"
            return ControllerOperationResult(
                True, "RECOVERED_TO_NEW_FROZEN_RUNTIME_REAUTH_REQUIRED",
                self._snapshot_locked(),
            )

    def verify_shutdown(self) -> ShutdownVerificationResult:
        """Finalize only on complete typed evidence from the trusted verifier.

        This method does not terminate processes. A separately reviewed
        Windows supervisor must request shutdown and supply handle-backed
        evidence. No timeouts or force-termination policy are chosen here.
        """
        with self._lock:
            snapshot = self._snapshot_locked()
            if self._state is not GuardianState.DISENGAGING:
                return ShutdownVerificationResult(
                    ShutdownDecision.INCOMPLETE,
                    "NOT_DISENGAGING",
                    snapshot,
                )
            if self._interrupted_shutdown:
                return ShutdownVerificationResult(
                    ShutdownDecision.INCOMPLETE,
                    "INTERRUPTED_SHUTDOWN_RECOVERY_REQUIRED",
                    snapshot,
                )
            if not self._shutdown_start_ready:
                return ShutdownVerificationResult(
                    ShutdownDecision.UNAVAILABLE,
                    "SHUTDOWN_COORDINATOR_NOT_ACCEPTED",
                    snapshot,
                )
            if not self._storage_healthy or self._record is None:
                return ShutdownVerificationResult(
                    ShutdownDecision.UNAVAILABLE, "PERSISTENCE_UNAVAILABLE", snapshot
                )
            if self._queued:
                return ShutdownVerificationResult(
                    ShutdownDecision.INCOMPLETE, "QUEUED_ACTIONS_REMAIN", snapshot
                )

        try:
            in_flight = self._action_registry.in_flight_action_ids()
            if type(in_flight) is not frozenset or any(
                type(item) is not str or not item for item in in_flight
            ):
                raise TypeError("action registry returned invalid evidence")
        except Exception:
            return self._record_shutdown_incomplete(
                "ACTION_REGISTRY_UNAVAILABLE", snapshot
            )

        with self._lock:
            unresolved_without_runtime = self._unresolved_action_ids.difference(in_flight)
        if unresolved_without_runtime:
            return self._record_shutdown_incomplete(
                "PERSISTED_ACTIONS_UNRESOLVED", snapshot
            )

        if in_flight:
            return self._record_shutdown_incomplete(
                "IN_FLIGHT_ACTIONS_REMAIN", snapshot
            )

        try:
            evidence = self._shutdown_evidence.collect_evidence(
                snapshot, in_flight_action_ids=in_flight
            )
            if type(evidence) is not ShutdownEvidence or not evidence.is_complete_for(
                snapshot.epoch
            ):
                return self._record_shutdown_incomplete(
                    "SHUTDOWN_EVIDENCE_INCOMPLETE", snapshot
                )
        except Exception:
            return self._record_shutdown_incomplete(
                "SHUTDOWN_EVIDENCE_UNAVAILABLE", snapshot
            )

        # Recheck every mutable gate immediately before committing DISENGAGED.
        with self._lock:
            if self._snapshot_locked() != snapshot:
                return ShutdownVerificationResult(
                    ShutdownDecision.INCOMPLETE,
                    "STALE_SHUTDOWN_EVIDENCE",
                    self._snapshot_locked(),
                )
            try:
                final_in_flight = self._action_registry.in_flight_action_ids()
                if type(final_in_flight) is not frozenset or any(
                    type(item) is not str or not item for item in final_in_flight
                ):
                    raise TypeError("action registry returned invalid evidence")
            except Exception:
                final_in_flight = frozenset({"ACTION_REGISTRY_UNAVAILABLE"})
            if final_in_flight:
                return ShutdownVerificationResult(
                    ShutdownDecision.INCOMPLETE,
                    "IN_FLIGHT_ACTIONS_CHANGED_DURING_VERIFICATION",
                    self._snapshot_locked(),
                )

            if not is_transition_allowed(
                GuardianState.DISENGAGING,
                GuardianState.DISENGAGED,
                shutdown_verified=True,
            ):
                return ShutdownVerificationResult(
                    ShutdownDecision.INCOMPLETE,
                    "TRANSITION_REJECTED",
                    self._snapshot_locked(),
                )

            committed = self._commit_record(
                next_state=GuardianState.DISENGAGED,
                next_epoch=self._epoch + 1,
                event_type=AuditEventType.DISENGAGED_VERIFIED,
                reason_code="ALL_REQUIRED_SHUTDOWN_EVIDENCE_SATISFIED",
            )
            if not committed:
                return ShutdownVerificationResult(
                    ShutdownDecision.INCOMPLETE,
                    "PERSISTENCE_FAILURE_FINALIZING_SHUTDOWN",
                    self._snapshot_locked(),
                )
            self._startup_reason = "DISENGAGED_VERIFIED"
            return ShutdownVerificationResult(
                ShutdownDecision.DISENGAGED, "VERIFIED", self._snapshot_locked()
            )

    def _record_shutdown_incomplete(
        self, reason_code: str, snapshot: GuardianSnapshot
    ) -> ShutdownVerificationResult:
        with self._lock:
            if self._snapshot_locked() == snapshot:
                self._append_event_locked(
                    event_type=AuditEventType.SHUTDOWN_VERIFICATION_INCOMPLETE,
                    reason_code=reason_code,
                )
            return ShutdownVerificationResult(
                ShutdownDecision.INCOMPLETE, reason_code, self._snapshot_locked()
            )

    def _action_gate_open_locked(self) -> bool:
        return (
            self._state is GuardianState.RUNNING
            and self._storage_healthy
            and self._resume_notification_ready
            and not self._startup_recovery_required
            and not self._interrupted_shutdown
            and not self._emergency_freeze_latch.is_set()
            and not self._service_stop_latch.is_set()
        )

    def _snapshot_locked(self) -> GuardianSnapshot:
        return GuardianSnapshot(
            state=self._state,
            epoch=self._epoch,
            revision=self._record.revision if self._record is not None else None,
            runtime_id=self._runtime_id,
            action_gate_open=self._action_gate_open_locked(),
            startup_recovery_required=self._startup_recovery_required,
            interrupted_shutdown=self._interrupted_shutdown,
            queued_request_ids=tuple(item.request_id for item in self._queued),
        )

    def _append_event_locked(
        self,
        *,
        event_type: AuditEventType,
        request_id: str | None = None,
        operation_id: str | None = None,
        reason_code: str | None = None,
        action_epoch: int | None = None,
        runtime_id: str | None = None,
        canonical_action_digest: str | None = None,
        reconciliation_outcome: ActionReconciliationOutcome | None = None,
        authorization_id: str | None = None,
    ) -> bool:
        return self._commit_record(
            next_state=self._state,
            next_epoch=self._epoch,
            event_type=event_type,
            request_id=request_id,
            operation_id=operation_id,
            reason_code=reason_code,
            action_epoch=action_epoch,
            runtime_id=runtime_id,
            canonical_action_digest=canonical_action_digest,
            reconciliation_outcome=reconciliation_outcome,
            authorization_id=authorization_id,
        )

    def _commit_record(
        self,
        *,
        next_state: GuardianState,
        next_epoch: int,
        event_type: AuditEventType,
        request_id: str | None = None,
        operation_id: str | None = None,
        reason_code: str | None = None,
        action_epoch: int | None = None,
        fail_closed_state: GuardianState | None = None,
        next_runtime_id: str | None = None,
        runtime_id: str | None = None,
        canonical_action_digest: str | None = None,
        reconciliation_outcome: ActionReconciliationOutcome | None = None,
        authorization_id: str | None = None,
    ) -> bool:
        if self._record is None or not self._storage_healthy:
            if fail_closed_state is not None:
                self._state = fail_closed_state
                self._epoch = min(max(self._epoch, next_epoch, 0), 0x7FFFFFFFFFFFFFFF)
            return False

        current = self._record
        try:
            if next_runtime_id is not None and (
                type(next_runtime_id) is not str
                or next_runtime_id == current.runtime_id
            ):
                raise ValueError("next_runtime_id must be a distinct runtime identifier")
            candidate = PersistedGuardianState(
                state=next_state,
                epoch=next_epoch,
                revision=current.revision + 1,
                runtime_id=current.runtime_id if next_runtime_id is None else next_runtime_id,
            )
            event = AuditEvent(
                event_type=event_type,
                epoch=next_epoch,
                state=next_state,
                request_id=request_id,
                operation_id=operation_id,
                reason_code=reason_code,
                action_epoch=action_epoch,
                runtime_id=runtime_id,
                canonical_action_digest=canonical_action_digest,
                reconciliation_outcome=reconciliation_outcome,
                authorization_id=authorization_id,
            )
        except Exception:
            # Exhausted epoch/revision counters must fail closed without leaving
            # an out-of-range in-memory epoch that makes snapshots unusable.
            self._storage_healthy = False
            if fail_closed_state is not None:
                self._state = fail_closed_state
                self._epoch = min(max(self._epoch, 0), 0x7FFFFFFFFFFFFFFF)
            return False

        try:
            saved = self._repository.commit(
                expected_revision=current.revision,
                new_state=candidate,
                event=event,
            )
            if saved != candidate:
                raise RuntimeError("repository returned a mismatched committed record")
        except Exception:
            self._storage_healthy = False
            if fail_closed_state is not None:
                self._state = fail_closed_state
                self._epoch = max(self._epoch, next_epoch)
            return False

        self._record = saved
        self._state = saved.state
        self._epoch = saved.epoch
        self._runtime_id = saved.runtime_id
        return True
