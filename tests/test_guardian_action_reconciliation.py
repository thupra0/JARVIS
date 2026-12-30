import unittest
from guardian.action_reconciliation import (
    ActionOutcome, AuthorizationDecision, GuardianActionReconciler,
    HumanAuthorizationResult, JournalEventType, ReconciliationChallenge,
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
    def test_approved_unknown_is_append_only_and_pending_becomes_dispositioned(self):
        before = self.journal.snapshot()
        result = self.run_reconcile()
        after = self.journal.snapshot()
        self.assertEqual(result.code, ReconciliationResultCode.RECONCILED)
        self.assertEqual(after.revision, before.revision + 1)
        self.assertEqual(after.events[0], before.events[0])
        self.assertEqual(after.events[-1].event_type, JournalEventType.ACTION_RECONCILED)
        self.assertIs(after.events[-1].outcome, ActionOutcome.OUTCOME_UNKNOWN)
        self.assertEqual(after.pending_actions, ())
    def test_denial_is_audited_and_action_stays_pending(self):
        self.auth.decision = AuthorizationDecision.DENIED
        result = self.run_reconcile()
        snap = self.journal.snapshot()
        self.assertEqual(result.code, ReconciliationResultCode.AUTHORIZATION_DENIED)
        self.assertEqual(snap.pending_actions, (self.action,))
        self.assertIs(snap.events[-1].event_type, JournalEventType.RECONCILIATION_AUTHORIZATION_DENIED)
    def test_duplicate_reconciliation_is_rejected(self):
        self.assertEqual(self.run_reconcile().code, ReconciliationResultCode.RECONCILED)
        self.assertEqual(self.run_reconcile().code, ReconciliationResultCode.NOT_PENDING)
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

if __name__ == "__main__":
    unittest.main()
