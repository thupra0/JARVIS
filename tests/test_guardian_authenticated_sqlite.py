import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from guardian.authenticated_sqlite import (
    AnchorCheckpoint,
    AuthenticatedSQLiteGuardianRepository,
    create_authenticated_backup,
    restore_authenticated_backup,
)
from guardian.contracts import (
    ActionCompletionDecision,
    ActionRequest,
    ActionStartDecision,
    AuditEvent,
    AuditEventType,
    AuthenticatedExecutorConnection,
    AuthorizationDecision as GuardianAuthorizationDecision,
    FreezeNotificationDecision,
    PersistedGuardianState,
    ResumeNotificationDecision,
)
from guardian.controller import GuardianController
from guardian.action_reconciliation import (
    ActionOutcome, AuthorizationDecision, AuthenticatedSQLiteActionReconciliationJournal,
    GuardianActionReconciler, HumanAuthorizationResult,
)
from guardian.state import GuardianState
from guardian.sqlite_repository import SQLiteGuardianRepository


class FakeKeyProvider:
    def __init__(self, key=b"JARVIS-test-integrity-key-material-32-bytes!!"):
        self.key = key

    def get_key(self):
        return self.key


class InMemoryMonotonicAnchor:
    """Test-only anchor. It is deliberately not a production anti-rollback store."""

    def __init__(self):
        self.checkpoint = None
        self.fail_advance = False
        self.fail_after_advance = False

    def read(self):
        return self.checkpoint

    def initialize_if_empty(self, *, counter, digest):
        if self.checkpoint is not None:
            return False
        self.checkpoint = AnchorCheckpoint(counter, digest)
        return True

    def advance(self, *, expected_counter, new_counter, digest):
        if self.fail_advance:
            return False
        if (
            self.checkpoint is None
            or self.checkpoint.counter != expected_counter
            or new_counter != expected_counter + 1
        ):
            return False
        self.checkpoint = AnchorCheckpoint(new_counter, digest)
        if self.fail_after_advance:
            self.fail_after_advance = False
            raise RuntimeError("simulated anchor response lost after increment")
        return True


class CommitFailingConnection:
    """Proxy that simulates SQLite failing before the underlying COMMIT."""

    def __init__(self, connection):
        self._connection = connection

    def execute(self, sql, *args, **kwargs):
        if type(sql) is str and sql.strip().upper() == "COMMIT":
            raise sqlite3.OperationalError("simulated SQLite COMMIT failure")
        return self._connection.execute(sql, *args, **kwargs)

    def __getattr__(self, name):
        return getattr(self._connection, name)


def make_reconciliation_controller(repository, action_reconciliation_authorizer=None):
    """Build the serialized controller boundary with an explicit Guardian-owned verifier port."""
    return GuardianController(
        repository=repository,
        authorization=object(),
        action_registry=object(),
        shutdown_evidence=object(),
        shutdown_coordinator=object(),
        freeze_coordinator=object(),
        resume_coordinator=object(),
        max_queued_actions=0,
        action_reconciliation_authorizer=action_reconciliation_authorizer,
    )


def make_live_reconciliation_controller(repository, action_reconciliation_authorizer):
    """Build a synthetic running Executor boundary for live reconciliation tests."""
    class ActionRegistry:
        def __init__(self):
            self.in_flight = set()
            self.next_start_decision = ActionStartDecision.STARTED

        def in_flight_action_ids(self):
            return frozenset(self.in_flight)

        def start_authorized_action(self, *, request, **kwargs):
            decision = self.next_start_decision
            if decision is ActionStartDecision.STARTED:
                self.in_flight.add(request.request_id)
            return decision

        def complete_authorized_action(self, *, request, **kwargs):
            self.in_flight.discard(request.request_id)
            return ActionCompletionDecision.COMPLETED

    class Coordinator:
        def notify_frozen(self, snapshot):
            return FreezeNotificationDecision.DELIVERED

        def notify_resumed(self, snapshot):
            return ResumeNotificationDecision.DELIVERED

    class ResumeAuthorizer:
        def verify_resume(self, snapshot, *, recovery_required):
            return GuardianAuthorizationDecision.APPROVED

    registry = ActionRegistry()
    coordinator = Coordinator()
    controller = GuardianController(
        repository=repository,
        authorization=ResumeAuthorizer(),
        action_registry=registry,
        shutdown_evidence=object(),
        shutdown_coordinator=object(),
        freeze_coordinator=coordinator,
        resume_coordinator=coordinator,
        max_queued_actions=0,
        action_reconciliation_authorizer=action_reconciliation_authorizer,
    )
    return controller, registry


class AuthenticatedSQLiteGuardianRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "guardian.sqlite"
        self.key_provider = FakeKeyProvider()
        self.anchor = InMemoryMonotonicAnchor()
        self.repository = AuthenticatedSQLiteGuardianRepository(
            self.database,
            key_provider=self.key_provider,
            monotonic_anchor=self.anchor,
        )

    def initialize(self):
        return self.repository.initialize_frozen(runtime_id="authenticated-runtime")

    def commit_audit_only(self, current, *, request_id="queued-1"):
        updated = PersistedGuardianState(
            state=current.state,
            epoch=current.epoch,
            revision=current.revision + 1,
            runtime_id=current.runtime_id,
        )
        event = AuditEvent(
            event_type=AuditEventType.ACTION_QUEUED,
            epoch=current.epoch,
            state=current.state,
            request_id=request_id,
            operation_id="files.read",
            reason_code="TEST_AUDIT_ONLY",
        )
        return self.repository.commit(
            expected_revision=current.revision,
            new_state=updated,
            event=event,
        )

    def test_initialize_and_commit_bind_state_audit_and_external_anchor(self):
        record = self.initialize()
        self.assertEqual(record.revision, 0)
        self.assertEqual(self.anchor.checkpoint.counter, 0)
        self.assertEqual(self.repository.verify_integrity(), record)
        self.assertEqual(len(self.repository.read_audit_events(limit=10)), 1)

        updated = self.commit_audit_only(record)
        self.assertEqual(updated.revision, 1)
        self.assertEqual(self.anchor.checkpoint.counter, 1)
        self.assertEqual(self.repository.load_state(), updated)
        self.assertEqual(self.repository.verify_integrity(), updated)


    def test_live_action_is_visible_and_reconcilable_before_restart(self):
        self.initialize()

        class Approver:
            def authorize(self, challenge):
                return HumanAuthorizationResult(
                    AuthorizationDecision.APPROVED,
                    challenge.digest,
                    "human-auth-live-1",
                )

        controller, registry = make_live_reconciliation_controller(
            self.repository, Approver()
        )
        self.assertTrue(controller.resume().applied)
        before = controller.snapshot()
        request = ActionRequest(
            request_id="live-reconcile-1",
            operation_id="files.read",
            canonical_action_digest="d" * 64,
        )
        executor = AuthenticatedExecutorConnection(
            principal_id="executor-role",
            connection_id="live-connection",
        )
        started = controller.start_authorized_action(
            executor=executor,
            request=request,
            state_epoch=before.epoch,
        )
        self.assertTrue(started.applied, started.reason_code)
        self.assertTrue(controller.freeze().applied)

        journal = AuthenticatedSQLiteActionReconciliationJournal(
            controller=controller
        )
        before_reconciliation = journal.snapshot()
        self.assertEqual(len(before_reconciliation.pending_actions), 1)
        action = before_reconciliation.pending_actions[0]
        self.assertEqual(action.request_id, request.request_id)
        self.assertEqual(action.action_epoch, before.epoch)

        result = GuardianActionReconciler(
            journal=journal, authorizer=journal
        ).reconcile(
            action_key=action.key,
            outcome=ActionOutcome.OBSERVED_SUCCEEDED,
            reason_code="OWNER_REVIEWED_OUTCOME",
        )
        self.assertEqual(result.code.value, "RECONCILED")
        after = journal.snapshot()
        self.assertEqual(after.pending_actions, ())
        self.assertEqual(after.operational_blockers, (action,))
        self.assertIn(
            f"{action.action_epoch}:{action.request_id}",
            controller.action_reconciliation_state()[2],
        )
        # An administrative disposition does not clear the live recovery blocker.
        self.assertTrue(controller.recovery_pending_action_ids)

    def test_live_trusted_completion_removes_exact_reconciliation_pending_key(self):
        self.initialize()

        class Approver:
            def authorize(self, challenge):
                return HumanAuthorizationResult(
                    AuthorizationDecision.APPROVED,
                    challenge.digest,
                    "human-auth-live-complete",
                )

        controller, registry = make_live_reconciliation_controller(
            self.repository, Approver()
        )
        self.assertTrue(controller.resume().applied)
        before = controller.snapshot()
        request = ActionRequest(
            request_id="live-complete-1",
            operation_id="files.read",
            canonical_action_digest="e" * 64,
        )
        executor = AuthenticatedExecutorConnection(
            principal_id="executor-role",
            connection_id="live-completion-connection",
        )
        started = controller.start_authorized_action(
            executor=executor,
            request=request,
            state_epoch=before.epoch,
        )
        self.assertTrue(started.applied, started.reason_code)
        completed = controller.complete_authorized_action(
            executor=executor,
            request=request,
            state_epoch=before.epoch,
            runtime_id=before.runtime_id,
        )
        self.assertTrue(completed.applied, completed.reason_code)
        self.assertNotIn(
            f"{before.epoch}:{request.request_id}",
            controller.action_reconciliation_state()[2],
        )
        journal = AuthenticatedSQLiteActionReconciliationJournal(
            controller=controller
        )
        snapshot = journal.snapshot()
        self.assertEqual(snapshot.pending_actions, ())
        # Executor-reported completion closes the administrative queue item,
        # but is not independent termination evidence against a compromised
        # same-user Executor. The operational blocker must remain.
        self.assertEqual(len(snapshot.operational_blockers), 1)
        self.assertEqual(
            snapshot.operational_blockers[0].request_id, request.request_id
        )


    def test_live_freeze_race_after_audited_start_remains_reconcilable(self):
        self.initialize()

        controller, registry = make_live_reconciliation_controller(
            self.repository, action_reconciliation_authorizer=None
        )
        self.assertTrue(controller.resume().applied)
        before = controller.snapshot()
        request = ActionRequest(
            request_id="live-freeze-race-1",
            operation_id="files.read",
            canonical_action_digest="b" * 64,
        )
        executor = AuthenticatedExecutorConnection(
            principal_id="executor-role",
            connection_id="live-freeze-race-connection",
        )

        class FreezeBeforeStartLock:
            def __enter__(self):
                # This simulates FREEZE winning after the durable start-request
                # audit append but before the registry crosses RESERVED->STARTED.
                controller._emergency_freeze_latch.set()
                return self

            def __exit__(self, exc_type, exc, traceback):
                return False

        controller._emergency_signal_lock = FreezeBeforeStartLock()
        result = controller.start_authorized_action(
            executor=executor,
            request=request,
            state_epoch=before.epoch,
        )
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "ACTION_GATE_CLOSED")
        self.assertEqual(registry.in_flight, set())

        journal = AuthenticatedSQLiteActionReconciliationJournal(
            controller=controller
        )
        snapshot = journal.snapshot()
        self.assertEqual(len(snapshot.pending_actions), 1)
        self.assertEqual(
            snapshot.pending_actions[0].request_id, request.request_id
        )
        self.assertEqual(len(snapshot.operational_blockers), 1)
        self.assertEqual(
            snapshot.operational_blockers[0].request_id, request.request_id
        )


    def test_live_session_expiry_after_audited_start_remains_reconcilable(self):
        self.initialize()
        controller, registry = make_live_reconciliation_controller(
            self.repository, action_reconciliation_authorizer=None
        )
        self.assertTrue(controller.resume().applied)
        before = controller.snapshot()
        request = ActionRequest(
            request_id="live-session-expiry-1",
            operation_id="files.read",
            canonical_action_digest="c" * 64,
        )
        executor = AuthenticatedExecutorConnection(
            principal_id="executor-role",
            connection_id="live-session-expiry-connection",
            expires_at_monotonic=1.0,
        )

        # The first read accepts the session; the second crosses its absolute
        # deadline after ACTION_START_REQUESTED is durably appended.
        with patch("guardian.controller.time.monotonic", side_effect=(0.0, 2.0)):
            result = controller.start_authorized_action(
                executor=executor,
                request=request,
                state_epoch=before.epoch,
            )

        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "EXECUTOR_SESSION_EXPIRED")
        self.assertEqual(registry.in_flight, set())
        snapshot = AuthenticatedSQLiteActionReconciliationJournal(
            controller=controller
        ).snapshot()
        self.assertEqual(len(snapshot.pending_actions), 1)
        self.assertEqual(
            snapshot.pending_actions[0].request_id, request.request_id
        )
        self.assertEqual(len(snapshot.operational_blockers), 1)
        self.assertEqual(
            snapshot.operational_blockers[0].request_id, request.request_id
        )


    def test_expired_executor_completion_keeps_live_action_pending(self):
        self.initialize()
        controller, registry = make_live_reconciliation_controller(
            self.repository, action_reconciliation_authorizer=None
        )
        self.assertTrue(controller.resume().applied)
        before = controller.snapshot()
        request = ActionRequest(
            request_id="live-expired-completion-1",
            operation_id="files.read",
            canonical_action_digest="d" * 64,
        )
        executor = AuthenticatedExecutorConnection(
            principal_id="executor-role",
            connection_id="live-expired-completion-connection",
            expires_at_monotonic=1.0,
        )

        # Allow the authenticated session through both start-boundary checks.
        with patch("guardian.controller.time.monotonic", side_effect=(0.0, 0.0)):
            started = controller.start_authorized_action(
                executor=executor,
                request=request,
                state_epoch=before.epoch,
            )
        self.assertTrue(started.applied)
        self.assertIn(request.request_id, registry.in_flight)

        # An expired connection cannot attest completion or clear the pending
        # action. The registry must retain the in-flight reservation.
        with patch("guardian.controller.time.monotonic", return_value=2.0):
            completed = controller.complete_authorized_action(
                executor=executor,
                request=request,
                state_epoch=before.epoch,
                runtime_id=before.runtime_id,
            )
        self.assertFalse(completed.applied)
        self.assertEqual(completed.reason_code, "EXECUTOR_SESSION_EXPIRED")
        self.assertIn(request.request_id, registry.in_flight)

        snapshot = AuthenticatedSQLiteActionReconciliationJournal(
            controller=controller
        ).snapshot()
        self.assertEqual(len(snapshot.pending_actions), 1)
        self.assertEqual(
            snapshot.pending_actions[0].request_id, request.request_id
        )
        self.assertEqual(len(snapshot.operational_blockers), 1)
        self.assertEqual(
            snapshot.operational_blockers[0].request_id, request.request_id
        )


    def test_live_start_rejected_before_side_effect_clears_exact_pending_key(self):
        self.initialize()

        class Approver:
            def authorize(self, challenge):
                return HumanAuthorizationResult(
                    AuthorizationDecision.APPROVED,
                    challenge.digest,
                    "human-auth-live-abort",
                )

        controller, registry = make_live_reconciliation_controller(
            self.repository, Approver()
        )
        self.assertTrue(controller.resume().applied)
        before = controller.snapshot()
        request = ActionRequest(
            request_id="live-abort-1",
            operation_id="files.read",
            canonical_action_digest="f" * 64,
        )
        executor = AuthenticatedExecutorConnection(
            principal_id="executor-role",
            connection_id="live-abort-connection",
        )
        registry.next_start_decision = ActionStartDecision.NOT_FOUND
        result = controller.start_authorized_action(
            executor=executor,
            request=request,
            state_epoch=before.epoch,
        )
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "ACTION_RESERVATION_NOT_FOUND")
        self.assertNotIn(
            f"{before.epoch}:{request.request_id}",
            controller.action_reconciliation_state()[2],
        )
        journal = AuthenticatedSQLiteActionReconciliationJournal(
            controller=controller
        )
        self.assertEqual(journal.snapshot().pending_actions, ())


    def test_durable_reconciliation_survives_restart_and_never_clears_operational_blocker(self):
        current = self.initialize()
        started = PersistedGuardianState(
            state=current.state, epoch=current.epoch,
            revision=current.revision + 1, runtime_id=current.runtime_id,
        )
        self.repository.commit(
            expected_revision=current.revision,
            new_state=started,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                epoch=current.epoch,
                state=current.state,
                request_id="durable-reconcile-1",
                operation_id="files.read",
                action_epoch=current.epoch,
                runtime_id=current.runtime_id,
                canonical_action_digest="a" * 64,
            ),
        )
        before_controller_history = self.repository.read_action_reconciliation_events()
        self.assertEqual(len(before_controller_history), 1)
        action_seed = before_controller_history[0]

        class Approver:
            def authorize(self, challenge):
                return HumanAuthorizationResult(
                    AuthorizationDecision.APPROVED,
                    challenge.digest,
                    "human-auth-durable-1",
                )

        controller = make_reconciliation_controller(
            self.repository, action_reconciliation_authorizer=Approver()
        )
        journal = AuthenticatedSQLiteActionReconciliationJournal(controller=controller)
        before = journal.snapshot()
        self.assertEqual(len(before.pending_actions), 1)
        action = before.pending_actions[0]
        self.assertEqual(action.request_id, action_seed.request_id)
        reconciler = GuardianActionReconciler(journal=journal, authorizer=journal)
        result = reconciler.reconcile(
            action_key=action.key,
            outcome=ActionOutcome.OBSERVED_SUCCEEDED,
            reason_code="OWNER_REVIEWED_OUTCOME",
        )
        self.assertEqual(result.code.value, "RECONCILED")
        after = journal.snapshot()
        self.assertEqual(after.pending_actions, ())
        self.assertEqual(after.operational_blockers, (action,))
        self.assertEqual(
            self.repository.unresolved_action_ids(),
            frozenset({f"{action.action_epoch}:{action.request_id}"}),
        )
        disposition = after.events[-1]
        self.assertEqual(disposition.challenge_digest, reconciler._journal.snapshot().events[-1].challenge_digest)
        self.assertEqual(disposition.outcome, ActionOutcome.OBSERVED_SUCCEEDED)
        # A subsequent controller-owned audit write proves the cached revision
        # advanced with the reconciliation transaction (no stale controller CAS).
        controller_result = controller.record_action_denial(
            request_id="after-reconciliation",
            reason_code="TEST_REVISION_STAYS_SYNCHRONIZED",
        )
        self.assertTrue(controller_result.applied, controller_result.reason_code)
        self.assertEqual(controller.snapshot().revision, self.repository.load_state().revision)

        reopened = AuthenticatedSQLiteGuardianRepository(
            self.database,
            key_provider=self.key_provider,
            monotonic_anchor=self.anchor,
        )
        recovered_controller = make_reconciliation_controller(reopened)
        recovered = AuthenticatedSQLiteActionReconciliationJournal(controller=recovered_controller).snapshot()
        self.assertEqual(recovered.pending_actions, ())
        self.assertEqual(recovered.operational_blockers, (action,))
        self.assertEqual(recovered.events[-1].challenge_digest, disposition.challenge_digest)
        self.assertEqual(reopened.verify_integrity(), reopened.load_state())


    def test_durable_outcome_unknown_remains_pending_after_restart(self):
        current = self.initialize()
        started = PersistedGuardianState(
            state=current.state, epoch=current.epoch,
            revision=current.revision + 1, runtime_id=current.runtime_id,
        )
        self.repository.commit(
            expected_revision=current.revision,
            new_state=started,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                epoch=current.epoch,
                state=current.state,
                request_id="durable-unknown-1",
                operation_id="files.read",
                action_epoch=current.epoch,
                runtime_id=current.runtime_id,
                canonical_action_digest="c" * 64,
            ),
        )
        class Approver:
            def authorize(self, challenge):
                return HumanAuthorizationResult(
                    AuthorizationDecision.APPROVED, challenge.digest, "human-auth-unknown"
                )

        controller = make_reconciliation_controller(
            self.repository, action_reconciliation_authorizer=Approver()
        )
        journal = AuthenticatedSQLiteActionReconciliationJournal(controller=controller)
        action = journal.snapshot().pending_actions[0]

        GuardianActionReconciler(journal=journal, authorizer=journal).reconcile(
            action_key=action.key,
            outcome=ActionOutcome.OUTCOME_UNKNOWN,
            reason_code="OWNER_REVIEWED_OUTCOME",
        )
        reopened = AuthenticatedSQLiteGuardianRepository(
            self.database,
            key_provider=self.key_provider,
            monotonic_anchor=self.anchor,
        )
        recovered = AuthenticatedSQLiteActionReconciliationJournal(controller=make_reconciliation_controller(reopened)).snapshot()
        self.assertEqual(recovered.pending_actions, (action,))
        self.assertEqual(recovered.operational_blockers, (action,))
        self.assertEqual(
            reopened.unresolved_action_ids(),
            frozenset({f"{action.action_epoch}:{action.request_id}"}),
        )

    def test_guardian_owned_denial_is_durable_and_keeps_action_pending(self):
        current = self.initialize()
        started = PersistedGuardianState(
            state=current.state, epoch=current.epoch,
            revision=current.revision + 1, runtime_id=current.runtime_id,
        )
        self.repository.commit(
            expected_revision=current.revision,
            new_state=started,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                epoch=current.epoch, state=current.state,
                request_id="durable-denied-1", operation_id="files.read",
                action_epoch=current.epoch, runtime_id=current.runtime_id,
                canonical_action_digest="9" * 64,
            ),
        )

        class Denier:
            def authorize(self, challenge):
                return HumanAuthorizationResult(AuthorizationDecision.DENIED)

        controller = make_reconciliation_controller(
            self.repository, action_reconciliation_authorizer=Denier()
        )
        journal = AuthenticatedSQLiteActionReconciliationJournal(controller=controller)
        action = journal.snapshot().pending_actions[0]
        result = GuardianActionReconciler(
            journal=journal, authorizer=journal
        ).reconcile(
            action_key=action.key,
            outcome=ActionOutcome.OUTCOME_UNKNOWN,
            reason_code="OWNER_REVIEWED_OUTCOME",
        )
        self.assertEqual(result.code.value, "AUTHORIZATION_DENIED")
        after = journal.snapshot()
        self.assertEqual(after.pending_actions, (action,))
        self.assertEqual(after.operational_blockers, (action,))
        self.assertEqual(
            after.events[-1].event_type.value,
            "RECONCILIATION_AUTHORIZATION_DENIED",
        )

        reopened = AuthenticatedSQLiteGuardianRepository(
            self.database,
            key_provider=self.key_provider,
            monotonic_anchor=self.anchor,
        )
        recovered = AuthenticatedSQLiteActionReconciliationJournal(
            controller=make_reconciliation_controller(reopened)
        ).snapshot()
        self.assertEqual(recovered.pending_actions, (action,))
        self.assertEqual(
            recovered.events[-1].event_type.value,
            "RECONCILIATION_AUTHORIZATION_DENIED",
        )

    def test_authenticated_history_after_approved_disposition_fails_closed(self):
        current = self.initialize()
        started = PersistedGuardianState(
            state=current.state, epoch=current.epoch,
            revision=current.revision + 1, runtime_id=current.runtime_id,
        )
        self.repository.commit(
            expected_revision=current.revision,
            new_state=started,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                epoch=current.epoch, state=current.state,
                request_id="durable-post-approval", operation_id="files.read",
                action_epoch=current.epoch, runtime_id=current.runtime_id,
                canonical_action_digest="8" * 64,
            ),
        )

        class Approver:
            def authorize(self, challenge):
                return HumanAuthorizationResult(
                    AuthorizationDecision.APPROVED,
                    challenge.digest,
                    "human-auth-post-approval",
                )

        controller = make_reconciliation_controller(
            self.repository, action_reconciliation_authorizer=Approver()
        )
        journal = AuthenticatedSQLiteActionReconciliationJournal(controller=controller)
        action = journal.snapshot().pending_actions[0]
        result = GuardianActionReconciler(
            journal=journal, authorizer=journal
        ).reconcile(
            action_key=action.key,
            outcome=ActionOutcome.OBSERVED_SUCCEEDED,
            reason_code="OWNER_REVIEWED_OUTCOME",
        )
        self.assertEqual(result.code.value, "RECONCILED")

        current = self.repository.load_state()
        invalid = PersistedGuardianState(
            state=current.state, epoch=current.epoch,
            revision=current.revision + 1, runtime_id=current.runtime_id,
        )
        self.repository.commit(
            expected_revision=current.revision,
            new_state=invalid,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_RECONCILIATION_DENIED,
                epoch=current.epoch, state=current.state,
                request_id=action.request_id, operation_id=action.operation_id,
                reason_code="TEST_POST_APPROVAL_DENIAL",
                action_epoch=action.action_epoch,
                runtime_id=action.runtime_id,
                canonical_action_digest=action.canonical_action_digest,
                challenge_digest="0" * 64,
                reconciliation_outcome=ActionOutcome.OBSERVED_SUCCEEDED.value,
            ),
        )
        reopened = AuthenticatedSQLiteGuardianRepository(
            self.database,
            key_provider=self.key_provider,
            monotonic_anchor=self.anchor,
        )
        failed_closed = make_reconciliation_controller(reopened)
        self.assertFalse(failed_closed.storage_healthy)
        self.assertEqual(failed_closed.state, GuardianState.FROZEN)

    def test_completed_start_is_not_admin_pending_but_remains_operational_blocker(self):
        current = self.initialize()
        request_id = "durable-completed-1"
        action_epoch = current.epoch
        started = PersistedGuardianState(
            state=current.state, epoch=current.epoch,
            revision=current.revision + 1, runtime_id=current.runtime_id,
        )
        self.repository.commit(
            expected_revision=current.revision,
            new_state=started,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                epoch=current.epoch, state=current.state,
                request_id=request_id, operation_id="files.read",
                action_epoch=action_epoch, runtime_id=current.runtime_id,
                canonical_action_digest="d" * 64,
            ),
        )
        completed = PersistedGuardianState(
            state=started.state, epoch=started.epoch,
            revision=started.revision + 1, runtime_id=started.runtime_id,
        )
        self.repository.commit(
            expected_revision=started.revision,
            new_state=completed,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_COMPLETED,
                epoch=completed.epoch, state=completed.state,
                request_id=request_id, operation_id="files.read",
                action_epoch=action_epoch,
            ),
        )
        controller = make_reconciliation_controller(self.repository)
        journal = AuthenticatedSQLiteActionReconciliationJournal(controller=controller)
        snapshot = journal.snapshot()
        self.assertEqual(snapshot.pending_actions, ())
        self.assertEqual(len(snapshot.operational_blockers), 1)
        self.assertEqual(
            self.repository.unresolved_action_ids(),
            frozenset(),
        )

    def test_stale_human_prompt_cannot_commit_after_controller_revision_changes(self):
        current = self.initialize()
        started = PersistedGuardianState(
            state=current.state, epoch=current.epoch,
            revision=current.revision + 1, runtime_id=current.runtime_id,
        )
        self.repository.commit(
            expected_revision=current.revision,
            new_state=started,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                epoch=current.epoch, state=current.state,
                request_id="durable-stale-prompt", operation_id="files.read",
                action_epoch=current.epoch, runtime_id=current.runtime_id,
                canonical_action_digest="e" * 64,
            ),
        )
        class RevisionChangingApprover:
            controller = None

            def authorize(self, challenge):
                result = self.controller.record_action_denial(
                    request_id="concurrent-controller-write",
                    reason_code="TEST_CONCURRENT_REVISION",
                )
                if not result.applied:
                    raise RuntimeError("controller revision update failed")
                return HumanAuthorizationResult(
                    AuthorizationDecision.APPROVED,
                    challenge.digest,
                    "human-auth-stale",
                )

        approver = RevisionChangingApprover()
        controller = make_reconciliation_controller(
            self.repository, action_reconciliation_authorizer=approver
        )
        approver.controller = controller
        journal = AuthenticatedSQLiteActionReconciliationJournal(controller=controller)
        action = journal.snapshot().pending_actions[0]
        reconciler = GuardianActionReconciler(journal=journal, authorizer=journal)
        result = reconciler.reconcile(
            action_key=action.key,
            outcome=ActionOutcome.OBSERVED_FAILED,
            reason_code="OWNER_REVIEWED_OUTCOME",
        )
        self.assertEqual(result.code.value, "STALE_SNAPSHOT")
        after = journal.snapshot()
        self.assertEqual(after.pending_actions, (action,))
        self.assertFalse(any(
            event.event_type.value == "ACTION_RECONCILED"
            for event in after.events
        ))
        self.assertEqual(controller.snapshot().revision, self.repository.load_state().revision)

    def test_caller_supplied_approver_cannot_bypass_guardian_owned_verifier(self):
        current = self.initialize()
        started = PersistedGuardianState(
            state=current.state, epoch=current.epoch,
            revision=current.revision + 1, runtime_id=current.runtime_id,
        )
        self.repository.commit(
            expected_revision=current.revision,
            new_state=started,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                epoch=current.epoch, state=current.state,
                request_id="durable-forged-approver", operation_id="files.read",
                action_epoch=current.epoch, runtime_id=current.runtime_id,
                canonical_action_digest="f" * 64,
            ),
        )

        class GuardianApprover:
            calls = 0

            def authorize(self, challenge):
                self.calls += 1
                return HumanAuthorizationResult(
                    AuthorizationDecision.APPROVED,
                    challenge.digest,
                    "guardian-auth-only",
                )

        guardian_approver = GuardianApprover()
        controller = make_reconciliation_controller(
            self.repository, action_reconciliation_authorizer=guardian_approver
        )
        journal = AuthenticatedSQLiteActionReconciliationJournal(controller=controller)
        action = journal.snapshot().pending_actions[0]

        class CallerSuppliedApprover:
            def authorize(self, challenge):
                return HumanAuthorizationResult(
                    AuthorizationDecision.APPROVED,
                    challenge.digest,
                    "forged-caller-auth",
                )

        result = GuardianActionReconciler(
            journal=journal, authorizer=CallerSuppliedApprover()
        ).reconcile(
            action_key=action.key,
            outcome=ActionOutcome.OBSERVED_SUCCEEDED,
            reason_code="OWNER_REVIEWED_OUTCOME",
        )
        self.assertEqual(result.code.value, "UNAVAILABLE")
        self.assertEqual(guardian_approver.calls, 0)
        after = journal.snapshot()
        self.assertEqual(after.pending_actions, (action,))
        self.assertFalse(any(
            event.event_type.value == "ACTION_RECONCILED"
            for event in after.events
        ))

    def test_durable_reconciliation_challenge_digest_is_authenticated(self):
        current = self.initialize()
        started = PersistedGuardianState(
            state=current.state, epoch=current.epoch,
            revision=current.revision + 1, runtime_id=current.runtime_id,
        )
        self.repository.commit(
            expected_revision=current.revision,
            new_state=started,
            event=AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                epoch=current.epoch,
                state=current.state,
                request_id="durable-reconcile-tamper",
                operation_id="files.read",
                action_epoch=current.epoch,
                runtime_id=current.runtime_id,
                canonical_action_digest="b" * 64,
            ),
        )
        class Approver:
            def authorize(self, challenge):
                return HumanAuthorizationResult(
                    AuthorizationDecision.APPROVED, challenge.digest, "human-auth-tamper"
                )

        controller = make_reconciliation_controller(
            self.repository, action_reconciliation_authorizer=Approver()
        )
        journal = AuthenticatedSQLiteActionReconciliationJournal(controller=controller)
        action = journal.snapshot().pending_actions[0]

        GuardianActionReconciler(journal=journal, authorizer=journal).reconcile(
            action_key=action.key,
            outcome=ActionOutcome.OUTCOME_UNKNOWN,
            reason_code="OWNER_REVIEWED_OUTCOME",
        )
        connection = sqlite3.connect(self.database)
        try:
            connection.execute(
                "UPDATE guardian_audit SET challenge_digest = ? WHERE event_type = ?",
                ("0" * 64, AuditEventType.ACTION_RECONCILIATION_APPROVED.value),
            )
            connection.commit()
        finally:
            connection.close()
        with self.assertRaisesRegex(ValueError, "audit-chain authentication failed"):
            self.repository.read_action_reconciliation_events()

    def test_state_tampering_is_rejected(self):
        self.initialize()
        connection = sqlite3.connect(self.database)
        try:
            connection.execute(
                "UPDATE guardian_state SET runtime_id = ? WHERE singleton = 1",
                ("attacker-runtime",),
            )
            connection.commit()
        finally:
            connection.close()
        with self.assertRaisesRegex(ValueError, "state authentication failed"):
            self.repository.load_state()

    def test_authenticated_commit_refuses_triggered_state_mutation_before_anchor_advance(self):
        current = self.initialize()
        connection = sqlite3.connect(self.database)
        try:
            connection.execute(
                """
                CREATE TRIGGER alter_authenticated_state AFTER UPDATE ON guardian_state
                BEGIN
                    UPDATE guardian_state SET state = 'RUNNING' WHERE singleton = 1;
                END
                """
            )
            connection.commit()
        finally:
            connection.close()

        with self.assertRaisesRegex(ValueError, "unexpected schema object"):
            self.commit_audit_only(current)

        self.assertEqual(self.anchor.checkpoint.counter, current.revision)
        connection = sqlite3.connect(self.database)
        try:
            row = connection.execute(
                "SELECT state, revision FROM guardian_state WHERE singleton = 1"
            ).fetchone()
        finally:
            connection.close()
        self.assertEqual(row, ("FROZEN", current.revision))

    def test_audit_tampering_is_rejected(self):
        self.initialize()
        connection = sqlite3.connect(self.database)
        try:
            connection.execute(
                "UPDATE guardian_audit SET reason_code = ? WHERE sequence = 1",
                ("ALTERED_AUDIT",),
            )
            connection.commit()
        finally:
            connection.close()
        with self.assertRaisesRegex(ValueError, "audit-chain authentication failed"):
            self.repository.read_audit_events(limit=10)

    def test_integrity_metadata_tampering_is_rejected(self):
        self.initialize()
        connection = sqlite3.connect(self.database)
        try:
            connection.execute(
                "UPDATE guardian_integrity SET checkpoint_digest = ? WHERE singleton = 1",
                ("0" * 64,),
            )
            connection.commit()
        finally:
            connection.close()
        with self.assertRaisesRegex(ValueError, "checkpoint authentication failed"):
            self.repository.verify_integrity()

    def test_external_anchor_detects_database_rollback(self):
        record = self.initialize()
        backup = self.root / "older.sqlite"
        shutil.copy2(self.database, backup)
        self.commit_audit_only(record)

        rolled_back = AuthenticatedSQLiteGuardianRepository(
            backup,
            key_provider=self.key_provider,
            monotonic_anchor=self.anchor,
        )
        with self.assertRaisesRegex(ValueError, "anti-rollback anchor mismatch"):
            rolled_back.load_state()

    def test_authenticated_backup_and_restore_verify_exact_current_checkpoint(self):
        self.initialize()
        backup = create_authenticated_backup(
            self.repository, self.root / "verified-backup.sqlite"
        )
        restored_path = restore_authenticated_backup(
            backup,
            self.root / "restored.sqlite",
            key_provider=self.key_provider,
            monotonic_anchor=self.anchor,
        )
        restored = AuthenticatedSQLiteGuardianRepository(
            restored_path,
            key_provider=self.key_provider,
            monotonic_anchor=self.anchor,
        )
        self.assertEqual(restored.verify_integrity(), self.repository.load_state())

    def test_stale_backup_is_rejected_before_destination_is_replaced(self):
        record = self.initialize()
        backup = create_authenticated_backup(
            self.repository, self.root / "stale-backup.sqlite"
        )
        self.commit_audit_only(record)
        destination = self.root / "restore-target.sqlite"
        with self.assertRaisesRegex(ValueError, "anti-rollback anchor mismatch"):
            restore_authenticated_backup(
                backup,
                destination,
                key_provider=self.key_provider,
                monotonic_anchor=self.anchor,
            )
        self.assertFalse(destination.exists())

    def test_authenticated_repository_allows_only_evidence_verified_runtime_rotation(self):
        current = self.initialize()
        disengaging = PersistedGuardianState(
            state=GuardianState.DISENGAGING,
            epoch=1,
            revision=1,
            runtime_id=current.runtime_id,
        )
        self.repository.commit(
            expected_revision=0,
            new_state=disengaging,
            event=AuditEvent(
                event_type=AuditEventType.DISENGAGE_STARTED,
                epoch=1,
                state=GuardianState.DISENGAGING,
                reason_code="OWNER_CONFIRMED_DISENGAGE",
            ),
        )
        recovered = PersistedGuardianState(
            state=GuardianState.FROZEN,
            epoch=2,
            revision=2,
            runtime_id="authenticated-recovered-runtime",
        )
        self.repository.commit(
            expected_revision=1,
            new_state=recovered,
            event=AuditEvent(
                event_type=AuditEventType.INTERRUPTED_SHUTDOWN_RECOVERY_COMPLETED,
                epoch=2,
                state=GuardianState.FROZEN,
                reason_code="HUMAN_AUTHENTICATED_AND_RECOVERY_EVIDENCE_VERIFIED",
            ),
        )
        self.assertEqual(self.repository.verify_integrity(), recovered)
        self.assertEqual(self.anchor.checkpoint.counter, 2)

    def test_anchor_response_loss_after_increment_fails_closed_without_retry(self):
        record = self.initialize()
        self.anchor.fail_after_advance = True

        with self.assertRaisesRegex(
            RuntimeError, "simulated anchor response lost after increment"
        ):
            self.commit_audit_only(record)

        # The provider advanced, but its response was lost. SQLite rolls back;
        # the repository must not blindly retry or accept the old database.
        self.assertEqual(self.anchor.checkpoint.counter, record.revision + 1)
        with self.assertRaisesRegex(ValueError, "anti-rollback anchor mismatch"):
            self.repository.verify_integrity()

    def test_anchor_advance_then_sqlite_commit_failure_fails_closed(self):
        record = self.initialize()
        original_connect = self.repository._connect
        fail_next_commit = True

        def connect_with_commit_failure():
            nonlocal fail_next_commit
            connection = original_connect()
            if fail_next_commit:
                fail_next_commit = False
                return CommitFailingConnection(connection)
            return connection

        self.repository._connect = connect_with_commit_failure
        with self.assertRaisesRegex(sqlite3.OperationalError, "simulated SQLite COMMIT failure"):
            self.commit_audit_only(record)
        self.repository._connect = original_connect

        # The external anchor advanced before SQLite COMMIT, but the database
        # transaction rolled back. Verification must reject the mismatch.
        inspection_connection = sqlite3.connect(self.database)
        try:
            stored_revision = inspection_connection.execute(
                "SELECT revision FROM guardian_state WHERE singleton = 1"
            ).fetchone()[0]
        finally:
            inspection_connection.close()
        self.assertEqual(stored_revision, record.revision)
        self.assertEqual(self.anchor.checkpoint.counter, record.revision + 1)
        with self.assertRaisesRegex(ValueError, "anti-rollback anchor mismatch"):
            self.repository.verify_integrity()

    def test_anchor_refusal_rolls_back_sqlite_transaction(self):
        record = self.initialize()
        self.anchor.fail_advance = True
        with self.assertRaisesRegex(RuntimeError, "anchor refused advancement"):
            self.commit_audit_only(record)
        self.assertEqual(self.repository.load_state(), record)
        self.assertEqual(self.anchor.checkpoint.counter, record.revision)

    def test_invalid_key_fails_closed_before_first_install(self):
        invalid = AuthenticatedSQLiteGuardianRepository(
            self.root / "invalid-key.sqlite",
            key_provider=FakeKeyProvider(b"short"),
            monotonic_anchor=InMemoryMonotonicAnchor(),
        )
        with self.assertRaisesRegex(ValueError, "integrity key must be"):
            invalid.initialize_frozen(runtime_id="invalid-key-runtime")
        self.assertIsNone(invalid.load_state())

    def test_existing_unprotected_sqlite_state_is_not_silently_adopted(self):
        plain_path = self.root / "plain.sqlite"
        plain = SQLiteGuardianRepository(plain_path)
        plain.initialize_frozen(runtime_id="plain-runtime")
        authenticated = AuthenticatedSQLiteGuardianRepository(
            plain_path,
            key_provider=self.key_provider,
            monotonic_anchor=InMemoryMonotonicAnchor(),
        )
        with self.assertRaisesRegex(ValueError, "integrity metadata is missing"):
            authenticated.load_state()

    def test_plain_repository_refuses_authenticated_database(self):
        current = self.initialize()
        with self.assertRaisesRegex(
            ValueError, "authenticated Guardian database requires the authenticated repository adapter"
        ):
            SQLiteGuardianRepository(self.database)
        self.assertEqual(self.repository.verify_integrity(), current)

    def test_anchor_cannot_be_reinitialized_for_existing_database(self):
        self.initialize()
        second_anchor = InMemoryMonotonicAnchor()
        second = AuthenticatedSQLiteGuardianRepository(
            self.database,
            key_provider=self.key_provider,
            monotonic_anchor=second_anchor,
        )
        with self.assertRaisesRegex(ValueError, "anti-rollback anchor mismatch"):
            second.verify_integrity()


    def test_commit_refuses_tampered_state_without_advancing_anchor(self):
        record = self.initialize()
        connection = sqlite3.connect(self.database)
        try:
            connection.execute(
                "UPDATE guardian_state SET runtime_id = ? WHERE singleton = 1",
                ("tampered-before-commit",),
            )
            connection.commit()
        finally:
            connection.close()

        with self.assertRaisesRegex(ValueError, "state authentication failed"):
            self.commit_audit_only(record)
        self.assertEqual(self.anchor.checkpoint.counter, record.revision)

    def test_commit_refuses_tampered_audit_without_advancing_anchor(self):
        record = self.initialize()
        connection = sqlite3.connect(self.database)
        try:
            connection.execute(
                "UPDATE guardian_audit SET reason_code = ? WHERE sequence = 1",
                ("tampered-before-commit",),
            )
            connection.commit()
        finally:
            connection.close()

        with self.assertRaisesRegex(ValueError, "audit-chain authentication failed"):
            self.commit_audit_only(record)
        self.assertEqual(self.anchor.checkpoint.counter, record.revision)

    def test_first_install_refuses_an_existing_external_anchor_without_state(self):
        orphan_anchor = InMemoryMonotonicAnchor()
        orphan_anchor.checkpoint = AnchorCheckpoint(0, "a" * 64)
        empty_database = self.root / "empty-with-orphan-anchor.sqlite"
        repository = AuthenticatedSQLiteGuardianRepository(
            empty_database,
            key_provider=self.key_provider,
            monotonic_anchor=orphan_anchor,
        )

        with self.assertRaisesRegex(ValueError, "authenticated metadata exists without Guardian state"):
            repository.initialize_frozen(runtime_id="must-not-adopt-anchor")
        inspection = sqlite3.connect(empty_database)
        try:
            state_row = inspection.execute(
                "SELECT 1 FROM guardian_state WHERE singleton = 1"
            ).fetchone()
        finally:
            inspection.close()
        self.assertIsNone(state_row)
        self.assertEqual(orphan_anchor.checkpoint.counter, 0)


    def test_create_backup_rejects_uninitialized_database(self):
        uninitialized = AuthenticatedSQLiteGuardianRepository(
            self.root / "uninitialized.sqlite",
            key_provider=self.key_provider,
            monotonic_anchor=InMemoryMonotonicAnchor(),
        )
        destination = self.root / "must-not-exist-backup.sqlite"
        with self.assertRaisesRegex(ValueError, "uninitialized Guardian database"):
            create_authenticated_backup(uninitialized, destination)
        self.assertFalse(destination.exists())

    def test_restore_rejects_missing_backup_without_creating_it(self):
        missing = self.root / "missing-backup.sqlite"
        destination = self.root / "must-not-exist-restore.sqlite"
        with self.assertRaisesRegex(ValueError, "does not exist"):
            restore_authenticated_backup(
                missing,
                destination,
                key_provider=self.key_provider,
                monotonic_anchor=InMemoryMonotonicAnchor(),
            )
        self.assertFalse(missing.exists())
        self.assertFalse(destination.exists())

    def test_restore_rejects_uninitialized_backup(self):
        uninitialized = AuthenticatedSQLiteGuardianRepository(
            self.root / "empty-backup.sqlite",
            key_provider=self.key_provider,
            monotonic_anchor=InMemoryMonotonicAnchor(),
        )
        destination = self.root / "must-not-exist-empty-restore.sqlite"
        with self.assertRaisesRegex(ValueError, "no initialized Guardian state"):
            restore_authenticated_backup(
                uninitialized.database_path,
                destination,
                key_provider=self.key_provider,
                monotonic_anchor=uninitialized._monotonic_anchor,
            )
        self.assertFalse(destination.exists())


    def test_integrity_calculation_streams_audit_rows(self):
        state_row = {
            "schema_version": 1,
            "state": "FROZEN",
            "epoch": 2,
            "revision": 7,
            "runtime_id": "streaming-test-runtime",
            "updated_utc": "2026-12-20T00:00:00Z",
        }
        audit_row = {
            "sequence": 1,
            "schema_version": 1,
            "event_type": "STARTUP_FAIL_CLOSED",
            "epoch": 0,
            "state": "FROZEN",
            "request_id": None,
            "operation_id": None,
            "reason_code": "TEST",
            "action_epoch": None,
            "created_utc": "2026-12-20T00:00:00Z",
            "runtime_id": None,
            "canonical_action_digest": None,
            "challenge_digest": None,
            "reconciliation_outcome": None,
            "authorization_id": None,
        }

        class Cursor:
            def __init__(self, rows):
                self.rows = rows

            def fetchone(self):
                return self.rows[0] if self.rows else None

            def __iter__(self):
                return iter(self.rows)

            def fetchall(self):
                raise AssertionError("audit history must be streamed, not materialized")

        class Connection:
            def execute(self, query):
                if "FROM guardian_state" in query:
                    return Cursor([state_row])
                if "FROM guardian_audit" in query:
                    return Cursor([audit_row])
                raise AssertionError("unexpected integrity query")

        revision, state_mac, audit_mac, checkpoint = self.repository._calculate_integrity(
            Connection(), self.key_provider.key
        )
        self.assertEqual(revision, 7)
        self.assertEqual(len(state_mac), 64)
        self.assertEqual(len(audit_mac), 64)
        self.assertEqual(len(checkpoint), 64)

    def commit_action_start(self, current):
        updated = PersistedGuardianState(
            state=current.state,
            epoch=current.epoch,
            revision=current.revision + 1,
            runtime_id=current.runtime_id,
        )
        event = AuditEvent(
            event_type=AuditEventType.ACTION_START_REQUESTED,
            epoch=current.epoch,
            state=current.state,
            request_id="started-1",
            operation_id="files.read",
            reason_code="TEST_START",
            action_epoch=current.epoch,
            runtime_id=current.runtime_id,
            canonical_action_digest="a" * 64,
        )
        return self.repository.commit(
            expected_revision=current.revision, new_state=updated, event=event
        )

    def reopen(self):
        return AuthenticatedSQLiteGuardianRepository(
            self.database,
            key_provider=self.key_provider,
            monotonic_anchor=self.anchor,
        )

    def test_action_identity_survives_reopen(self):
        self.commit_action_start(self.initialize())
        start = self.reopen().read_audit_events()[-1]
        self.assertEqual(start.runtime_id, "authenticated-runtime")
        self.assertEqual(start.canonical_action_digest, "a" * 64)

    def test_altering_or_removing_action_identity_fails_authentication(self):
        self.commit_action_start(self.initialize())
        for column, value in (
            ("canonical_action_digest", "b" * 64),
            ("runtime_id", "another-runtime"),
            ("canonical_action_digest", None),
            ("runtime_id", None),
        ):
            copy = self.root / "tampered.sqlite"
            shutil.copyfile(self.database, copy)
            connection = sqlite3.connect(copy)
            try:
                connection.execute(
                    f"UPDATE guardian_audit SET {column} = ? "
                    "WHERE request_id = 'started-1'",
                    (value,),
                )
                connection.commit()
            finally:
                connection.close()
            tampered = AuthenticatedSQLiteGuardianRepository(
                copy,
                key_provider=self.key_provider,
                monotonic_anchor=self.anchor,
            )
            with self.subTest(column=column, value=value):
                with self.assertRaisesRegex(ValueError, "audit-chain"):
                    tampered.verify_integrity()

    def test_schema_v2_migration_preserves_existing_authentication(self):
        self.commit_audit_only(self.initialize())
        connection = sqlite3.connect(self.database)
        try:
            for column in ("runtime_id", "canonical_action_digest", "challenge_digest", "reconciliation_outcome", "authorization_id"):
                connection.execute(f"ALTER TABLE guardian_audit DROP COLUMN {column}")
            connection.execute("PRAGMA user_version = 2")
            connection.commit()
        finally:
            connection.close()

        migrated = self.reopen()
        self.assertEqual(migrated.verify_integrity().revision, 1)
        self.assertIsNone(migrated.read_audit_events()[-1].runtime_id)


if __name__ == "__main__":
    unittest.main()
