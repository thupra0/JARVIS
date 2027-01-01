import unittest
import ast
import threading
from guardian.action_reconciliation import (
    ActionOutcome, AuthorizationDecision, GuardianActionReconciler,
    HumanAuthorizationResult, JournalEvent, JournalEventType, ReconciliationChallenge,
    ReconciliationResultCode, ReferenceActionReconciliationJournal, StartedAction,
)

class Authorizer:
    def __init__(self):
        self.decision = AuthorizationDecision.APPROVED
        self.mutate = None
        self.result = None
    def authorize(self, challenge: ReconciliationChallenge):
        if self.mutate:
            self.mutate()
        if self.result is not None:
            return self.result
        if self.decision is AuthorizationDecision.DENIED:
            return HumanAuthorizationResult(AuthorizationDecision.DENIED)
        return HumanAuthorizationResult(AuthorizationDecision.APPROVED, challenge.digest, "human-auth-001")

def action(request="req-1"):
    return StartedAction("runtime-1", request, "files.read", 7, "a" * 64)

class ReconciliationTests(unittest.TestCase):
    def setUp(self):
        self.journal = ReferenceActionReconciliationJournal()
        self.action = action()
        self.journal.record_started(self.action)
        self.auth = Authorizer()
        self.reconciler = GuardianActionReconciler(journal=self.journal, authorizer=self.auth)
    def run_reconcile(self, outcome=ActionOutcome.OUTCOME_UNKNOWN):
        return self.reconciler.reconcile(action_key=self.action.key, outcome=outcome, reason_code="OWNER_REVIEWED_OUTCOME")
    def test_approved_unknown_is_append_only_and_remains_operationally_pending(self):
        before = self.journal.snapshot()
        result = self.run_reconcile()
        after = self.journal.snapshot()
        self.assertEqual(result.code, ReconciliationResultCode.RECONCILED)
        self.assertEqual(after.revision, before.revision + 1)
        self.assertEqual(after.events[0], before.events[0])
        self.assertEqual(after.events[-1].event_type, JournalEventType.ACTION_RECONCILED)
        self.assertIs(after.events[-1].outcome, ActionOutcome.OUTCOME_UNKNOWN)
        expected_challenge = ReconciliationChallenge(
            self.action,
            ActionOutcome.OUTCOME_UNKNOWN,
            "OWNER_REVIEWED_OUTCOME",
            before.revision,
        )
        self.assertEqual(after.events[-1].challenge_digest, expected_challenge.digest)
        self.assertEqual(after.pending_actions, (self.action,))
    def test_unknown_disposition_remains_pending_and_cannot_be_reconciled_twice(self):
        result = self.run_reconcile(ActionOutcome.OUTCOME_UNKNOWN)
        self.assertEqual(result.code, ReconciliationResultCode.RECONCILED)
        snapshot = self.journal.snapshot()
        self.assertEqual(snapshot.pending_actions, (self.action,))
        self.assertEqual(
            self.reconciler.reconcile(
                action_key=self.action.key,
                outcome=ActionOutcome.OBSERVED_SUCCEEDED,
                reason_code="OWNER_REVIEWED_OUTCOME",
            ).code,
            ReconciliationResultCode.ALREADY_DISPOSITIONED,
        )
        self.assertEqual(self.journal.snapshot().pending_actions, (self.action,))
        self.assertEqual(
            sum(event.event_type is JournalEventType.ACTION_RECONCILED for event in self.journal.snapshot().events),
            1,
        )

    def test_observed_terminal_dispositions_remove_reference_pending_action(self):
        for outcome in (ActionOutcome.OBSERVED_SUCCEEDED, ActionOutcome.OBSERVED_FAILED):
            journal = ReferenceActionReconciliationJournal()
            started = action(f"request-{outcome.value}")
            journal.record_started(started)
            reconciler = GuardianActionReconciler(journal=journal, authorizer=Authorizer())
            result = reconciler.reconcile(
                action_key=started.key,
                outcome=outcome,
                reason_code="OWNER_REVIEWED_OUTCOME",
            )
            self.assertEqual(result.code, ReconciliationResultCode.RECONCILED)
            self.assertEqual(journal.snapshot().pending_actions, ())

    def test_denial_is_audited_and_action_stays_pending(self):
        self.auth.decision = AuthorizationDecision.DENIED
        result = self.run_reconcile()
        snap = self.journal.snapshot()
        self.assertEqual(result.code, ReconciliationResultCode.AUTHORIZATION_DENIED)
        self.assertEqual(snap.pending_actions, (self.action,))
        self.assertIs(snap.events[-1].event_type, JournalEventType.RECONCILIATION_AUTHORIZATION_DENIED)
        expected_challenge = ReconciliationChallenge(
            self.action,
            ActionOutcome.OUTCOME_UNKNOWN,
            "OWNER_REVIEWED_OUTCOME",
            snap.revision - 1,
        )
        self.assertEqual(snap.events[-1].challenge_digest, expected_challenge.digest)
    def test_reconciliation_events_require_a_valid_challenge_digest(self):
        with self.assertRaises(ValueError):
            JournalEvent(
                2,
                JournalEventType.RECONCILIATION_AUTHORIZATION_DENIED,
                self.action,
                ActionOutcome.OUTCOME_UNKNOWN,
                "HUMAN_AUTHORIZATION_DENIED",
            )
        with self.assertRaises(ValueError):
            JournalEvent(
                2,
                JournalEventType.ACTION_RECONCILED,
                self.action,
                ActionOutcome.OBSERVED_SUCCEEDED,
                "OWNER_REVIEWED_OUTCOME",
                "human-auth-002",
                "not-a-digest",
            )

        with self.assertRaises(ValueError):
            JournalEvent(
                1,
                JournalEventType.ACTION_STARTED,
                self.action,
                None,
                "ACTION_START_DURABLY_RECORDED",
                challenge_digest="a" * 64,
            )

    def test_duplicate_reconciliation_is_rejected(self):
        self.assertEqual(self.run_reconcile().code, ReconciliationResultCode.RECONCILED)
        self.assertEqual(self.run_reconcile().code, ReconciliationResultCode.ALREADY_DISPOSITIONED)
        self.assertEqual(sum(e.event_type is JournalEventType.ACTION_RECONCILED for e in self.journal.snapshot().events), 1)
    def test_revision_change_during_human_prompt_fails_closed(self):
        self.auth.mutate = lambda: self.journal.record_started(action("other"))
        result = self.run_reconcile()
        self.assertEqual(result.code, ReconciliationResultCode.STALE_SNAPSHOT)
        self.assertTrue(any(a.key == self.action.key for a in self.journal.snapshot().pending_actions))
        self.assertFalse(any(e.event_type is JournalEventType.ACTION_RECONCILED for e in self.journal.snapshot().events))
    def test_authorization_must_bind_exact_challenge(self):
        self.auth.result = HumanAuthorizationResult(AuthorizationDecision.APPROVED, "b" * 64, "auth-2")
        self.assertEqual(self.run_reconcile().code, ReconciliationResultCode.UNAVAILABLE)
        self.assertEqual(self.journal.snapshot().pending_actions, (self.action,))
    def test_invalid_authorizer_result_fails_closed(self):
        self.auth.result = True
        self.assertEqual(self.run_reconcile().code, ReconciliationResultCode.UNAVAILABLE)
        self.assertEqual(self.journal.snapshot().pending_actions, (self.action,))
    def test_start_history_is_not_rewritten_or_removed(self):
        original = self.journal.snapshot().events[0]
        self.run_reconcile(ActionOutcome.OBSERVED_FAILED)
        events = self.journal.snapshot().events
        self.assertEqual(events[0], original)
        self.assertIs(events[0].event_type, JournalEventType.ACTION_STARTED)
        self.assertEqual(len(events), 2)
    def test_no_retry_api_exists(self):
        self.assertFalse(hasattr(self.reconciler, "retry"))
        self.assertFalse(hasattr(self.journal, "retry_action"))
    def test_resolved_action_key_cannot_be_started_again(self):
        self.run_reconcile()
        with self.assertRaises(ValueError):
            self.journal.record_started(self.action)
    def test_authorizer_failure_is_unavailable_not_stale(self):
        def fail():
            raise RuntimeError("verifier offline")
        self.auth.mutate = fail
        self.assertEqual(self.run_reconcile().code, ReconciliationResultCode.UNAVAILABLE)
        self.assertEqual(self.journal.snapshot().pending_actions, (self.action,))
    def test_unreadable_journal_returns_unavailable(self):
        def fail():
            raise OSError("storage unavailable")
        self.journal.snapshot = fail
        self.assertEqual(self.run_reconcile().code, ReconciliationResultCode.UNAVAILABLE)


    def test_action_key_does_not_collide_for_delimiter_containing_identifiers(self):
        left = StartedAction("a", "b:2:c", "files.read", 1, "a" * 64)
        right = StartedAction("a:1:b", "c", "files.read", 2, "a" * 64)
        self.assertNotEqual(left.key, right.key)

    def test_concurrent_reconciliation_appends_only_one_disposition(self):
        barrier = threading.Barrier(2)
        self.auth.mutate = lambda: barrier.wait(timeout=5)
        results = []
        errors = []

        def reconcile():
            try:
                results.append(self.run_reconcile())
            except Exception as exc:
                errors.append(exc)

        workers = [threading.Thread(target=reconcile) for _ in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=10)

        self.assertFalse(any(worker.is_alive() for worker in workers))
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 2)
        self.assertEqual(
            sum(result.code is ReconciliationResultCode.RECONCILED for result in results),
            1,
        )
        snapshot = self.journal.snapshot()
        self.assertEqual(snapshot.revision, 2)
        self.assertEqual(
            sum(event.event_type is JournalEventType.ACTION_RECONCILED for event in snapshot.events),
            1,
        )
        self.assertEqual(snapshot.pending_actions, (self.action,))

    def test_concurrent_start_appends_have_unique_monotonic_sequences(self):
        journal = ReferenceActionReconciliationJournal()
        errors = []

        def record(index):
            try:
                action = StartedAction(
                    "runtime-concurrent",
                    f"request-{index}",
                    "files.read",
                    index,
                    "b" * 64,
                )
                journal.record_started(action)
            except Exception as exc:
                errors.append(exc)

        workers = [threading.Thread(target=record, args=(index,)) for index in range(16)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=10)

        self.assertFalse(any(worker.is_alive() for worker in workers))
        self.assertEqual(errors, [])
        snapshot = journal.snapshot()
        self.assertEqual(snapshot.revision, 16)
        self.assertEqual([event.sequence for event in snapshot.events], list(range(1, 17)))
        self.assertEqual(len(snapshot.pending_actions), 16)

if __name__ == "__main__":
    unittest.main()
import threading
from guardian.action_reconciliation import (
    ActionOutcome, AuthorizationDecision, GuardianActionReconciler,
    HumanAuthorizationResult, JournalEvent, JournalEventType, ReconciliationChallenge,
    ReconciliationResultCode, ReferenceActionReconciliationJournal, StartedAction,
)

class Authorizer:
    def __init__(self):
        self.decision = AuthorizationDecision.APPROVED
        self.mutate = None
        self.result = None
    def authorize(self, challenge: ReconciliationChallenge):
        if self.mutate:
            self.mutate()
        if self.result is not None:
            return self.result
        if self.decision is AuthorizationDecision.DENIED:
            return HumanAuthorizationResult(AuthorizationDecision.DENIED)
        return HumanAuthorizationResult(AuthorizationDecision.APPROVED, challenge.digest, "human-auth-001")

def action(request="req-1"):
    return StartedAction("runtime-1", request, "files.read", 7, "a" * 64)

class ReconciliationTests(unittest.TestCase):
    def test_human_authorization_result_declares_challenge_digest_once(self):
        source_path = (
            __import__("pathlib").Path(__file__).resolve().parents[1]
            / "guardian"
            / "action_reconciliation.py"
        )
        module = ast.parse(source_path.read_text(encoding="utf-8"))
        target = next(
            node for node in module.body
            if isinstance(node, ast.ClassDef)
            and node.name == "HumanAuthorizationResult"
        )
        annotations = [
            node.target.id
            for node in target.body
            if isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
        ]
        self.assertEqual(annotations.count("challenge_digest"), 1)
    def setUp(self):
        self.journal = ReferenceActionReconciliationJournal()
        self.action = action()
        self.journal.record_started(self.action)
        self.auth = Authorizer()
        self.reconciler = GuardianActionReconciler(journal=self.journal, authorizer=self.auth)
    def run_reconcile(self, outcome=ActionOutcome.OUTCOME_UNKNOWN):
        return self.reconciler.reconcile(action_key=self.action.key, outcome=outcome, reason_code="OWNER_REVIEWED_OUTCOME")
    def test_approved_unknown_is_append_only_and_remains_operationally_pending(self):
        before = self.journal.snapshot()
        result = self.run_reconcile()
        after = self.journal.snapshot()
        self.assertEqual(result.code, ReconciliationResultCode.RECONCILED)
        self.assertEqual(after.revision, before.revision + 1)
        self.assertEqual(after.events[0], before.events[0])
        self.assertEqual(after.events[-1].event_type, JournalEventType.ACTION_RECONCILED)
        self.assertIs(after.events[-1].outcome, ActionOutcome.OUTCOME_UNKNOWN)
        expected_challenge = ReconciliationChallenge(
            self.action,
            ActionOutcome.OUTCOME_UNKNOWN,
            "OWNER_REVIEWED_OUTCOME",
            before.revision,
        )
        self.assertEqual(after.events[-1].challenge_digest, expected_challenge.digest)
        self.assertEqual(after.pending_actions, (self.action,))
    def test_unknown_disposition_remains_pending_and_cannot_be_reconciled_twice(self):
        result = self.run_reconcile(ActionOutcome.OUTCOME_UNKNOWN)
        self.assertEqual(result.code, ReconciliationResultCode.RECONCILED)
        snapshot = self.journal.snapshot()
        self.assertEqual(snapshot.pending_actions, (self.action,))
        self.assertEqual(
            self.reconciler.reconcile(
                action_key=self.action.key,
                outcome=ActionOutcome.OBSERVED_SUCCEEDED,
                reason_code="OWNER_REVIEWED_OUTCOME",
            ).code,
            ReconciliationResultCode.ALREADY_DISPOSITIONED,
        )
        self.assertEqual(self.journal.snapshot().pending_actions, (self.action,))
        self.assertEqual(
            sum(event.event_type is JournalEventType.ACTION_RECONCILED for event in self.journal.snapshot().events),
            1,
        )

    def test_observed_terminal_dispositions_remove_reference_pending_action(self):
        for outcome in (ActionOutcome.OBSERVED_SUCCEEDED, ActionOutcome.OBSERVED_FAILED):
            journal = ReferenceActionReconciliationJournal()
            started = action(f"request-{outcome.value}")
            journal.record_started(started)
            reconciler = GuardianActionReconciler(journal=journal, authorizer=Authorizer())
            result = reconciler.reconcile(
                action_key=started.key,
                outcome=outcome,
                reason_code="OWNER_REVIEWED_OUTCOME",
            )
            self.assertEqual(result.code, ReconciliationResultCode.RECONCILED)
            self.assertEqual(journal.snapshot().pending_actions, ())

    def test_denial_is_audited_and_action_stays_pending(self):
        self.auth.decision = AuthorizationDecision.DENIED
        result = self.run_reconcile()
        snap = self.journal.snapshot()
        self.assertEqual(result.code, ReconciliationResultCode.AUTHORIZATION_DENIED)
        self.assertEqual(snap.pending_actions, (self.action,))
        self.assertIs(snap.events[-1].event_type, JournalEventType.RECONCILIATION_AUTHORIZATION_DENIED)
        expected_challenge = ReconciliationChallenge(
            self.action,
            ActionOutcome.OUTCOME_UNKNOWN,
            "OWNER_REVIEWED_OUTCOME",
            snap.revision - 1,
        )
        self.assertEqual(snap.events[-1].challenge_digest, expected_challenge.digest)
    def test_reconciliation_events_require_a_valid_challenge_digest(self):
        with self.assertRaises(ValueError):
            JournalEvent(
                2,
                JournalEventType.RECONCILIATION_AUTHORIZATION_DENIED,
                self.action,
                ActionOutcome.OUTCOME_UNKNOWN,
                "HUMAN_AUTHORIZATION_DENIED",
            )
        with self.assertRaises(ValueError):
            JournalEvent(
                2,
                JournalEventType.ACTION_RECONCILED,
                self.action,
                ActionOutcome.OBSERVED_SUCCEEDED,
                "OWNER_REVIEWED_OUTCOME",
                "human-auth-002",
                "not-a-digest",
            )

        with self.assertRaises(ValueError):
            JournalEvent(
                1,
                JournalEventType.ACTION_STARTED,
                self.action,
                None,
                "ACTION_START_DURABLY_RECORDED",
                challenge_digest="a" * 64,
            )

    def test_duplicate_reconciliation_is_rejected(self):
        self.assertEqual(self.run_reconcile().code, ReconciliationResultCode.RECONCILED)
        self.assertEqual(self.run_reconcile().code, ReconciliationResultCode.ALREADY_DISPOSITIONED)
        self.assertEqual(sum(e.event_type is JournalEventType.ACTION_RECONCILED for e in self.journal.snapshot().events), 1)
    def test_revision_change_during_human_prompt_fails_closed(self):
        self.auth.mutate = lambda: self.journal.record_started(action("other"))
        result = self.run_reconcile()
        self.assertEqual(result.code, ReconciliationResultCode.STALE_SNAPSHOT)
        self.assertTrue(any(a.key == self.action.key for a in self.journal.snapshot().pending_actions))
        self.assertFalse(any(e.event_type is JournalEventType.ACTION_RECONCILED for e in self.journal.snapshot().events))
    def test_authorization_must_bind_exact_challenge(self):
        self.auth.result = HumanAuthorizationResult(AuthorizationDecision.APPROVED, "b" * 64, "auth-2")
        self.assertEqual(self.run_reconcile().code, ReconciliationResultCode.UNAVAILABLE)
        self.assertEqual(self.journal.snapshot().pending_actions, (self.action,))
    def test_invalid_authorizer_result_fails_closed(self):
        self.auth.result = True
        self.assertEqual(self.run_reconcile().code, ReconciliationResultCode.UNAVAILABLE)
        self.assertEqual(self.journal.snapshot().pending_actions, (self.action,))
    def test_start_history_is_not_rewritten_or_removed(self):
        original = self.journal.snapshot().events[0]
        self.run_reconcile(ActionOutcome.OBSERVED_FAILED)
        events = self.journal.snapshot().events
        self.assertEqual(events[0], original)
        self.assertIs(events[0].event_type, JournalEventType.ACTION_STARTED)
        self.assertEqual(len(events), 2)
    def test_no_retry_api_exists(self):
        self.assertFalse(hasattr(self.reconciler, "retry"))
        self.assertFalse(hasattr(self.journal, "retry_action"))
    def test_resolved_action_key_cannot_be_started_again(self):
        self.run_reconcile()
        with self.assertRaises(ValueError):
            self.journal.record_started(self.action)
    def test_authorizer_failure_is_unavailable_not_stale(self):
        def fail():
            raise RuntimeError("verifier offline")
        self.auth.mutate = fail
        self.assertEqual(self.run_reconcile().code, ReconciliationResultCode.UNAVAILABLE)
        self.assertEqual(self.journal.snapshot().pending_actions, (self.action,))
    def test_unreadable_journal_returns_unavailable(self):
        def fail():
            raise OSError("storage unavailable")
        self.journal.snapshot = fail
        self.assertEqual(self.run_reconcile().code, ReconciliationResultCode.UNAVAILABLE)


    def test_action_key_does_not_collide_for_delimiter_containing_identifiers(self):
        left = StartedAction("a", "b:2:c", "files.read", 1, "a" * 64)
        right = StartedAction("a:1:b", "c", "files.read", 2, "a" * 64)
        self.assertNotEqual(left.key, right.key)

    def test_concurrent_reconciliation_appends_only_one_disposition(self):
        barrier = threading.Barrier(2)
        self.auth.mutate = lambda: barrier.wait(timeout=5)
        results = []
        errors = []

        def reconcile():
            try:
                results.append(self.run_reconcile())
            except Exception as exc:
                errors.append(exc)

        workers = [threading.Thread(target=reconcile) for _ in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=10)

        self.assertFalse(any(worker.is_alive() for worker in workers))
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 2)
        self.assertEqual(
            sum(result.code is ReconciliationResultCode.RECONCILED for result in results),
            1,
        )
        snapshot = self.journal.snapshot()
        self.assertEqual(snapshot.revision, 2)
        self.assertEqual(
            sum(event.event_type is JournalEventType.ACTION_RECONCILED for event in snapshot.events),
            1,
        )
        self.assertEqual(snapshot.pending_actions, (self.action,))

    def test_concurrent_start_appends_have_unique_monotonic_sequences(self):
        journal = ReferenceActionReconciliationJournal()
        errors = []

        def record(index):
            try:
                action = StartedAction(
                    "runtime-concurrent",
                    f"request-{index}",
                    "files.read",
                    index,
                    "b" * 64,
                )
                journal.record_started(action)
            except Exception as exc:
                errors.append(exc)

        workers = [threading.Thread(target=record, args=(index,)) for index in range(16)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=10)

        self.assertFalse(any(worker.is_alive() for worker in workers))
        self.assertEqual(errors, [])
        snapshot = journal.snapshot()
        self.assertEqual(snapshot.revision, 16)
        self.assertEqual([event.sequence for event in snapshot.events], list(range(1, 17)))
        self.assertEqual(len(snapshot.pending_actions), 16)

if __name__ == "__main__":
    unittest.main()
