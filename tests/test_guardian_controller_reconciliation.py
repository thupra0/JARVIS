import tempfile
import threading
import time
import unittest
from pathlib import Path

from guardian.contracts import (
    ActionReconciliationAuthorization,
    ActionReconciliationEvidence,
    ActionReconciliationOutcome,
    AuditEvent,
    AuditEventType,
    PersistedGuardianState,
    UnresolvedActionRecord,
)
from guardian.controller import GuardianController
from guardian.sqlite_repository import SQLiteGuardianRepository
from guardian.state import GuardianState


RUNTIME_ID = "runtime-before-crash"
REQUEST_ID = "reconcile-request-1"
DIGEST = "a" * 64


class MemoryRepository:
    def __init__(self):
        self.record = PersistedGuardianState(
            state=GuardianState.RUNNING,
            epoch=7,
            revision=10,
            runtime_id=RUNTIME_ID,
        )
        self.events = [
            AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                epoch=7,
                state=GuardianState.RUNNING,
                request_id=REQUEST_ID,
                operation_id="files.read",
                reason_code="EXECUTOR_REQUESTED_ACTION_START",
                action_epoch=7,
                runtime_id=RUNTIME_ID,
                canonical_action_digest=DIGEST,
            )
        ]

    def _unresolved(self):
        pending = {}
        for event in self.events:
            if event.request_id is None:
                continue
            epoch = event.action_epoch if event.action_epoch is not None else event.epoch
            key = (epoch, event.request_id)
            if event.event_type is AuditEventType.ACTION_START_REQUESTED:
                pending[key] = UnresolvedActionRecord(
                    runtime_id=event.runtime_id,
                    request_id=event.request_id,
                    operation_id=event.operation_id,
                    action_epoch=epoch,
                    canonical_action_digest=event.canonical_action_digest,
                )
            elif event.event_type in (
                AuditEventType.ACTION_COMPLETED,
                AuditEventType.ACTION_ABORTED,
            ):
                pending.pop(key, None)
            elif (
                event.event_type is AuditEventType.ACTION_RECONCILED
                and event.reconciliation_outcome in (
                    ActionReconciliationOutcome.OBSERVED_SUCCEEDED,
                    ActionReconciliationOutcome.OBSERVED_FAILED,
                )
            ):
                pending.pop(key, None)
        return pending

    def load_state(self):
        return self.record

    def unresolved_action_ids(self):
        return frozenset(
            f"{epoch}:{request_id}" for epoch, request_id in self._unresolved()
        )

    def unresolved_action_records(self):
        return tuple(self._unresolved().values())

    def commit(self, *, expected_revision, new_state, event):
        if self.record.revision != expected_revision:
            raise RuntimeError("revision conflict")
        self.record = new_state
        self.events.append(event)
        return new_state


class FakeRegistry:
    def __init__(self):
        self.in_flight = frozenset()

    def in_flight_action_ids(self):
        return self.in_flight


class FakeEvidenceProvider:
    def __init__(self, evidence=None):
        self.evidence = evidence
        self.calls = 0

    def collect_terminal_evidence(self, snapshot, action):
        self.calls += 1
        if callable(self.evidence):
            return self.evidence(snapshot, action)
        return self.evidence


class FakeAuthorizer:
    def __init__(self, decision="approve"):
        self.decision = decision
        self.calls = 0
        self.last_snapshot = None
        self.last_evidence = None

    def authorize_action_reconciliation(self, snapshot, evidence):
        self.calls += 1
        self.last_snapshot = snapshot
        self.last_evidence = evidence
        if callable(self.decision):
            return self.decision(snapshot, evidence)
        if self.decision == "deny":
            return None
        return ActionReconciliationAuthorization(
            authorization_id="owner-approval-1",
            captured_runtime_id=snapshot.runtime_id,
            captured_revision=snapshot.revision,
            action=evidence.action,
            outcome=evidence.outcome,
            evidence_id=evidence.evidence_id,
            expires_at_monotonic=time.monotonic() + 30.0,
        )


class GuardianControllerReconciliationTests(unittest.TestCase):
    def setUp(self):
        self.repository = MemoryRepository()
        self.registry = FakeRegistry()
        self.action = self.repository.unresolved_action_records()[0]
        self.provider = FakeEvidenceProvider()
        self.authorizer = FakeAuthorizer()
        self.controller = GuardianController(
            repository=self.repository,
            authorization=object(),
            action_registry=self.registry,
            shutdown_evidence=object(),
            shutdown_coordinator=object(),
            freeze_coordinator=object(),
            resume_coordinator=object(),
            max_queued_actions=0,
            reconciliation_evidence=self.provider,
            reconciliation_authorizer=self.authorizer,
        )
        self.evidence = self.make_evidence(
            ActionReconciliationOutcome.OBSERVED_SUCCEEDED,
            evidence_id="independent-proof-1",
            reason_code="READ_ONLY_RESULT_VERIFIED",
        )
        self.provider.evidence = self.evidence

    def make_evidence(self, outcome, *, evidence_id="independent-proof", reason_code="READ_ONLY_RESULT_VERIFIED", action=None):
        snapshot = self.controller.snapshot()
        return ActionReconciliationEvidence(
            action=self.action if action is None else action,
            outcome=outcome,
            evidence_id=evidence_id,
            reason_code=reason_code,
            captured_runtime_id=snapshot.runtime_id,
            captured_revision=snapshot.revision,
            expires_at_monotonic=time.monotonic() + 30.0,
        )

    def test_observed_terminal_evidence_and_human_approval_clear_exact_action(self):
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        # The live controller also uses short request-ID keys before restart.
        self.controller._unresolved_action_ids.add(REQUEST_ID)
        result = self.controller.reconcile_action(request_id=REQUEST_ID)
        self.assertTrue(result.applied, result.reason_code)
        self.assertEqual(result.reason_code, "ACTION_RECONCILED")
        self.assertEqual(self.controller.recovery_pending_action_ids, frozenset())
        event = self.repository.events[-1]
        self.assertEqual(event.event_type, AuditEventType.ACTION_RECONCILED)
        self.assertEqual(event.runtime_id, RUNTIME_ID)
        self.assertEqual(event.action_epoch, 7)
        self.assertEqual(event.canonical_action_digest, DIGEST)
        self.assertEqual(
            event.reconciliation_outcome,
            ActionReconciliationOutcome.OBSERVED_SUCCEEDED,
        )
        self.assertEqual(event.authorization_id, "owner-approval-1")
        self.assertFalse(self.controller.action_gate_open)

    def test_observed_failure_is_terminal_and_clears_exact_action(self):
        self.provider.evidence = self.make_evidence(
            ActionReconciliationOutcome.OBSERVED_FAILED,
            evidence_id="independent-proof-failed",
            reason_code="OPERATION_FAILURE_VERIFIED",
        )
        result = self.controller.reconcile_action(request_id=REQUEST_ID)
        self.assertTrue(result.applied, result.reason_code)
        self.assertEqual(
            self.repository.events[-1].reconciliation_outcome,
            ActionReconciliationOutcome.OBSERVED_FAILED,
        )
        self.assertEqual(self.controller.recovery_pending_action_ids, frozenset())

    def test_evidence_rejects_non_enum_outcome_even_with_adversarial_equality(self):
        class SpoofedOutcome:
            def __eq__(self, other):
                return True

        snapshot = self.controller.snapshot()
        with self.assertRaises(ValueError):
            ActionReconciliationEvidence(
                action=self.action,
                outcome=SpoofedOutcome(),
                evidence_id="spoofed-outcome",
                reason_code="READ_ONLY_RESULT_VERIFIED",
                captured_runtime_id=snapshot.runtime_id,
                captured_revision=snapshot.revision,
                expires_at_monotonic=time.monotonic() + 30.0,
            )

    def test_authorization_rejects_non_enum_outcome_even_with_adversarial_equality(self):
        class SpoofedOutcome:
            def __eq__(self, other):
                return True

        snapshot = self.controller.snapshot()
        with self.assertRaises(ValueError):
            ActionReconciliationAuthorization(
                authorization_id="spoofed-authorization",
                captured_runtime_id=snapshot.runtime_id,
                captured_revision=snapshot.revision,
                action=self.action,
                outcome=SpoofedOutcome(),
                evidence_id="evidence-id",
                expires_at_monotonic=time.monotonic() + 30.0,
            )

    def test_unknown_outcome_cannot_be_constructed_as_terminal_evidence(self):
        with self.assertRaisesRegex(ValueError, "terminal evidence"):
            self.make_evidence(
                ActionReconciliationOutcome.OUTCOME_UNKNOWN,
                evidence_id="unknown-proof",
                reason_code="OUTCOME_NOT_ESTABLISHED",
            )

    def test_missing_evidence_never_clears_action(self):
        self.provider.evidence = None
        result = self.controller.reconcile_action(request_id=REQUEST_ID)
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "INDEPENDENT_TERMINAL_EVIDENCE_UNAVAILABLE")
        self.assertEqual(self.controller.recovery_pending_action_ids, frozenset({"7:" + REQUEST_ID}))
        self.assertEqual(self.authorizer.calls, 0)

    def test_mismatched_evidence_identity_is_rejected(self):
        wrong = UnresolvedActionRecord(
            runtime_id=RUNTIME_ID,
            request_id=REQUEST_ID,
            operation_id="files.delete",
            action_epoch=7,
            canonical_action_digest=DIGEST,
        )
        self.provider.evidence = self.make_evidence(
            ActionReconciliationOutcome.OBSERVED_SUCCEEDED,
            evidence_id="wrong-proof",
            reason_code="READ_ONLY_RESULT_VERIFIED",
            action=wrong,
        )
        result = self.controller.reconcile_action(request_id=REQUEST_ID)
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "INDEPENDENT_TERMINAL_EVIDENCE_INVALID_OR_STALE")
        self.assertEqual(self.authorizer.calls, 0)
        self.assertFalse(any(event.event_type is AuditEventType.ACTION_RECONCILIATION_AUTHORIZATION_DENIED for event in self.repository.events))

    def test_stale_evidence_revision_is_rejected_before_human_prompt(self):
        snapshot = self.controller.snapshot()
        self.provider.evidence = ActionReconciliationEvidence(
            action=self.action,
            outcome=ActionReconciliationOutcome.OBSERVED_SUCCEEDED,
            evidence_id="stale-proof",
            reason_code="READ_ONLY_RESULT_VERIFIED",
            captured_runtime_id=snapshot.runtime_id,
            captured_revision=snapshot.revision - 1,
            expires_at_monotonic=time.monotonic() + 30.0,
        )
        result = self.controller.reconcile_action(request_id=REQUEST_ID)
        self.assertFalse(result.applied)
        self.assertEqual(
            result.reason_code,
            "INDEPENDENT_TERMINAL_EVIDENCE_INVALID_OR_STALE",
        )
        self.assertEqual(self.authorizer.calls, 0)
        self.assertEqual(self.controller.recovery_pending_action_ids, frozenset({"7:" + REQUEST_ID}))

    def test_expired_evidence_is_rejected_even_with_valid_authorization(self):
        snapshot = self.controller.snapshot()
        self.provider.evidence = ActionReconciliationEvidence(
            action=self.action,
            outcome=ActionReconciliationOutcome.OBSERVED_SUCCEEDED,
            evidence_id="expired-proof",
            reason_code="READ_ONLY_RESULT_VERIFIED",
            captured_runtime_id=snapshot.runtime_id,
            captured_revision=snapshot.revision,
            expires_at_monotonic=time.monotonic() - 1.0,
        )
        result = self.controller.reconcile_action(request_id=REQUEST_ID)
        self.assertFalse(result.applied)
        self.assertEqual(
            result.reason_code,
            "INDEPENDENT_TERMINAL_EVIDENCE_INVALID_OR_STALE",
        )
        self.assertEqual(self.authorizer.calls, 0)
        self.assertEqual(self.controller.recovery_pending_action_ids, frozenset({"7:" + REQUEST_ID}))

    def test_evidence_expiring_during_authorization_is_rejected_at_commit(self):
        snapshot = self.controller.snapshot()
        self.provider.evidence = ActionReconciliationEvidence(
            action=self.action,
            outcome=ActionReconciliationOutcome.OBSERVED_SUCCEEDED,
            evidence_id="short-lived-proof",
            reason_code="READ_ONLY_RESULT_VERIFIED",
            captured_runtime_id=snapshot.runtime_id,
            captured_revision=snapshot.revision,
            expires_at_monotonic=time.monotonic() + 0.02,
        )

        def delayed_authorization(current, evidence):
            time.sleep(0.05)
            return ActionReconciliationAuthorization(
                authorization_id="late-owner-approval",
                captured_runtime_id=current.runtime_id,
                captured_revision=current.revision,
                action=evidence.action,
                outcome=evidence.outcome,
                evidence_id=evidence.evidence_id,
                expires_at_monotonic=time.monotonic() + 30.0,
            )

        self.authorizer.decision = delayed_authorization
        result = self.controller.reconcile_action(request_id=REQUEST_ID)
        self.assertFalse(result.applied)
        self.assertEqual(
            result.reason_code,
            "INDEPENDENT_TERMINAL_EVIDENCE_EXPIRED",
        )
        self.assertEqual(self.controller.recovery_pending_action_ids, frozenset({"7:" + REQUEST_ID}))

    def test_evidence_expiry_during_final_repository_check_blocks_commit(self):
        snapshot = self.controller.snapshot()
        self.provider.evidence = ActionReconciliationEvidence(
            action=self.action,
            outcome=ActionReconciliationOutcome.OBSERVED_SUCCEEDED,
            evidence_id="final-check-proof",
            reason_code="READ_ONLY_RESULT_VERIFIED",
            captured_runtime_id=snapshot.runtime_id,
            captured_revision=snapshot.revision,
            expires_at_monotonic=time.monotonic() + 0.50,
        )
        original_reader = self.repository.unresolved_action_records
        calls = 0

        def delayed_final_read():
            nonlocal calls
            calls += 1
            if calls == 2:
                time.sleep(0.60)
            return original_reader()

        self.repository.unresolved_action_records = delayed_final_read
        result = self.controller.reconcile_action(request_id=REQUEST_ID)
        self.assertFalse(result.applied)
        self.assertEqual(
            result.reason_code,
            "RECONCILIATION_EVIDENCE_OR_AUTHORIZATION_EXPIRED",
        )
        self.assertEqual(self.controller.recovery_pending_action_ids, frozenset({"7:" + REQUEST_ID}))

    def test_authorizer_exception_is_unavailable_not_a_user_denial(self):
        def unavailable(snapshot, evidence):
            raise OSError("simulated authentication provider outage")
        self.authorizer.decision = unavailable
        result = self.controller.reconcile_action(request_id=REQUEST_ID)
        self.assertFalse(result.applied)
        self.assertEqual(
            result.reason_code,
            "RECONCILIATION_HUMAN_AUTHORIZER_UNAVAILABLE",
        )
        self.assertFalse(any(
            event.event_type in (
                AuditEventType.ACTION_RECONCILIATION_AUTHORIZATION_DENIED,
                AuditEventType.ACTION_RECONCILED,
            )
            for event in self.repository.events
        ))
        self.assertEqual(self.controller.recovery_pending_action_ids, frozenset({"7:" + REQUEST_ID}))

    def test_human_denial_is_audited_and_does_not_clear_action(self):
        self.authorizer.decision = "deny"
        result = self.controller.reconcile_action(request_id=REQUEST_ID)
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "RECONCILIATION_AUTHORIZATION_DENIED")
        self.assertEqual(self.controller.recovery_pending_action_ids, frozenset({"7:" + REQUEST_ID}))
        denial = self.repository.events[-1]
        self.assertEqual(
            denial.event_type,
            AuditEventType.ACTION_RECONCILIATION_AUTHORIZATION_DENIED,
        )
        self.assertIsNone(denial.authorization_id)

    def test_in_flight_action_cannot_be_reconciled(self):
        self.registry.in_flight = frozenset({REQUEST_ID})
        result = self.controller.reconcile_action(request_id=REQUEST_ID)
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "ACTION_STILL_IN_FLIGHT")
        self.assertEqual(self.provider.calls, 0)

    def test_expired_or_mismatched_authorization_is_rejected(self):
        def expired(snapshot, evidence):
            return ActionReconciliationAuthorization(
                authorization_id="expired-approval",
                captured_runtime_id=snapshot.runtime_id,
                captured_revision=snapshot.revision,
                action=evidence.action,
                outcome=evidence.outcome,
                evidence_id=evidence.evidence_id,
                expires_at_monotonic=time.monotonic() - 1.0,
            )
        self.authorizer.decision = expired
        result = self.controller.reconcile_action(request_id=REQUEST_ID)
        self.assertFalse(result.applied)
        self.assertEqual(
            result.reason_code,
            "INVALID_OR_EXPIRED_RECONCILIATION_AUTHORIZATION",
        )
        self.assertEqual(self.controller.recovery_pending_action_ids, frozenset({"7:" + REQUEST_ID}))

    def test_stale_authorization_cannot_commit_after_audit_revision_changes(self):
        def stale(snapshot, evidence):
            self.controller.record_action_denial(
                request_id="unrelated-denial",
                reason_code="TEST_REVISION_CHANGE",
            )
            return ActionReconciliationAuthorization(
                authorization_id="stale-approval",
                captured_runtime_id=snapshot.runtime_id,
                captured_revision=snapshot.revision,
                action=evidence.action,
                outcome=evidence.outcome,
                evidence_id=evidence.evidence_id,
                expires_at_monotonic=time.monotonic() + 30.0,
            )
        self.authorizer.decision = stale
        result = self.controller.reconcile_action(request_id=REQUEST_ID)
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "STALE_RECONCILIATION_AUTHORIZATION")
        self.assertEqual(self.controller.recovery_pending_action_ids, frozenset({"7:" + REQUEST_ID}))

    def test_concurrent_controller_reconciliation_is_serialized(self):
        entered = threading.Event()
        release = threading.Event()
        results = []

        def blocked_authorization(snapshot, evidence):
            entered.set()
            if not release.wait(timeout=3.0):
                return None
            return ActionReconciliationAuthorization(
                authorization_id="concurrent-owner-approval",
                captured_runtime_id=snapshot.runtime_id,
                captured_revision=snapshot.revision,
                action=evidence.action,
                outcome=evidence.outcome,
                evidence_id=evidence.evidence_id,
                expires_at_monotonic=time.monotonic() + 30.0,
            )

        self.authorizer.decision = blocked_authorization
        worker = threading.Thread(
            target=lambda: results.append(
                self.controller.reconcile_action(request_id=REQUEST_ID)
            )
        )
        worker.start()
        self.assertTrue(entered.wait(timeout=2.0))
        second = self.controller.reconcile_action(request_id=REQUEST_ID)
        self.assertFalse(second.applied)
        self.assertEqual(second.reason_code, "RECONCILIATION_ALREADY_IN_PROGRESS")
        release.set()
        worker.join(timeout=3.0)
        self.assertFalse(worker.is_alive())
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0].applied, results[0].reason_code)
        self.assertEqual(
            sum(
                event.event_type is AuditEventType.ACTION_RECONCILED
                for event in self.repository.events
            ),
            1,
        )

    def test_sqlite_restart_reconstructs_and_reconciles_exact_action(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "guardian.sqlite"
            initial = SQLiteGuardianRepository(database)
            record = initial.initialize_frozen(runtime_id="restart-runtime")
            started = PersistedGuardianState(
                state=record.state,
                epoch=record.epoch,
                revision=record.revision + 1,
                runtime_id=record.runtime_id,
            )
            initial.commit(
                expected_revision=record.revision,
                new_state=started,
                event=AuditEvent(
                    event_type=AuditEventType.ACTION_START_REQUESTED,
                    epoch=record.epoch,
                    state=record.state,
                    request_id="restart-request",
                    operation_id="files.read",
                    action_epoch=record.epoch,
                    runtime_id=record.runtime_id,
                    canonical_action_digest="c" * 64,
                ),
            )

            # Reopen the repository to model Guardian process restart.
            repository = SQLiteGuardianRepository(database)
            action = repository.unresolved_action_records()[0]
            registry = FakeRegistry()

            class RestartEvidence:
                def collect_terminal_evidence(self, snapshot, unresolved):
                    return ActionReconciliationEvidence(
                        action=unresolved,
                        outcome=ActionReconciliationOutcome.OBSERVED_SUCCEEDED,
                        evidence_id="restart-independent-proof",
                        reason_code="READ_ONLY_RESULT_VERIFIED",
                        captured_runtime_id=snapshot.runtime_id,
                        captured_revision=snapshot.revision,
                        expires_at_monotonic=time.monotonic() + 30.0,
                    )

            class RestartAuthorizer:
                def authorize_action_reconciliation(self, snapshot, evidence):
                    return ActionReconciliationAuthorization(
                        authorization_id="restart-owner-approval",
                        captured_runtime_id=snapshot.runtime_id,
                        captured_revision=snapshot.revision,
                        action=evidence.action,
                        outcome=evidence.outcome,
                        evidence_id=evidence.evidence_id,
                        expires_at_monotonic=time.monotonic() + 30.0,
                    )

            controller = GuardianController(
                repository=repository,
                authorization=object(),
                action_registry=registry,
                shutdown_evidence=object(),
                shutdown_coordinator=object(),
                freeze_coordinator=object(),
                resume_coordinator=object(),
                max_queued_actions=0,
                reconciliation_evidence=RestartEvidence(),
                reconciliation_authorizer=RestartAuthorizer(),
            )
            self.assertEqual(controller.state, GuardianState.FROZEN)
            self.assertEqual(controller.recovery_pending_action_ids, frozenset({"0:restart-request"}))
            result = controller.reconcile_action(request_id=action.request_id)
            self.assertTrue(result.applied, result.reason_code)

            reopened = SQLiteGuardianRepository(database)
            self.assertEqual(reopened.unresolved_action_ids(), frozenset())
            self.assertEqual(reopened.unresolved_action_records(), ())
            self.assertEqual(
                reopened.read_audit_events()[-1].authorization_id,
                "restart-owner-approval",
            )

    def test_duplicate_request_id_across_action_epochs_is_ambiguous(self):
        duplicate = UnresolvedActionRecord(
            runtime_id="runtime-another",
            request_id=REQUEST_ID,
            operation_id="files.read",
            action_epoch=6,
            canonical_action_digest="b" * 64,
        )
        self.repository.events.append(
            AuditEvent(
                event_type=AuditEventType.ACTION_START_REQUESTED,
                epoch=6,
                state=GuardianState.FROZEN,
                request_id=REQUEST_ID,
                operation_id=duplicate.operation_id,
                reason_code="EXECUTOR_REQUESTED_ACTION_START",
                action_epoch=6,
                runtime_id=duplicate.runtime_id,
                canonical_action_digest=duplicate.canonical_action_digest,
            )
        )
        result = self.controller.reconcile_action(request_id=REQUEST_ID)
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "AMBIGUOUS_ACTION_IDENTITY")
        self.assertEqual(self.provider.calls, 0)


if __name__ == "__main__":
    unittest.main()
