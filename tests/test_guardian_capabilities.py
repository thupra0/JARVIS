import threading
import unittest

from guardian.capabilities import ActionCapabilityLedger
from guardian.contracts import (
    ActionRequest,
    AuthenticatedExecutorConnection,
    AuthorizationDecision,
    CapabilityConsumeDecision,
    CapabilityIssueDecision,
    GuardianSnapshot,
)
from guardian.state import GuardianState


class MutableSnapshotProvider:
    def __init__(self):
        self.lock = threading.RLock()
        self.value = GuardianSnapshot(
            state=GuardianState.RUNNING,
            epoch=10,
            revision=20,
            runtime_id="runtime-cap-1",
            action_gate_open=True,
            startup_recovery_required=False,
            interrupted_shutdown=False,
            queued_request_ids=(),
        )

    def snapshot(self):
        with self.lock:
            return self.value

    def run_if_current(self, expected, operation):
        with self.lock:
            if self.value != expected:
                return False, None
            return True, operation(self.value)

    def set_snapshot(self, value):
        with self.lock:
            self.value = value


class FakeActionPolicy:
    def __init__(self, provider=None):
        self.decision = AuthorizationDecision.APPROVED
        self.provider = provider
        self.mutate_during_authorization = None
        self.calls = 0

    def authorize_action(self, snapshot, executor, request):
        self.calls += 1
        if self.mutate_during_authorization is not None:
            self.provider.set_snapshot(self.mutate_during_authorization)
        return self.decision


class FakeClock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def snapshot(state=GuardianState.RUNNING, epoch=10, gate=True, runtime="runtime-cap-1"):
    return GuardianSnapshot(
        state=state,
        epoch=epoch,
        revision=epoch + 10,
        runtime_id=runtime,
        action_gate_open=gate,
        startup_recovery_required=False,
        interrupted_shutdown=False,
        queued_request_ids=(),
    )


class ActionCapabilityLedgerTests(unittest.TestCase):
    def setUp(self):
        self.provider = MutableSnapshotProvider()
        self.policy = FakeActionPolicy(self.provider)
        self.clock = FakeClock()
        self.executor = AuthenticatedExecutorConnection(
            principal_id="executor-role-1",
            connection_id="pipe-connection-1",
        )
        self.request = ActionRequest(
            request_id="request-cap-1",
            operation_id="files.read",
            canonical_action_digest="a" * 64,
        )
        self.ledger = ActionCapabilityLedger(
            snapshot_provider=self.provider,
            authorization_policy=self.policy,
            max_active=2,
            max_seen_requests_per_epoch=8,
            ttl_seconds=5,
            maximum_ttl_seconds=10,
            clock=self.clock,
        )

    def issue(self):
        result = self.ledger.issue(executor=self.executor, request=self.request)
        self.assertEqual(result.decision, CapabilityIssueDecision.ISSUED)
        self.assertIsNotNone(result.opaque_token)
        return result.opaque_token

    def test_exact_action_grant_is_consumed_once(self):
        token = self.issue()
        result = self.ledger.consume(
            executor=self.executor,
            opaque_token=token,
            request=self.request,
        )
        self.assertEqual(result.decision, CapabilityConsumeDecision.CONSUMED)
        self.assertEqual(result.request_id, self.request.request_id)
        self.assertEqual(result.operation_id, self.request.operation_id)
        self.assertEqual(result.action_digest, self.request.canonical_action_digest)
        self.assertEqual(result.state_epoch, 10)
        self.assertEqual(self.ledger.active_count, 0)

    def test_replay_is_rejected_after_one_use_consumption(self):
        token = self.issue()
        first = self.ledger.consume(
            executor=self.executor, opaque_token=token, request=self.request
        )
        second = self.ledger.consume(
            executor=self.executor, opaque_token=token, request=self.request
        )
        self.assertEqual(first.decision, CapabilityConsumeDecision.CONSUMED)
        self.assertEqual(second.decision, CapabilityConsumeDecision.UNKNOWN_OR_REPLAYED)

    def test_wrong_executor_principal_cannot_consume_grant(self):
        token = self.issue()
        wrong = AuthenticatedExecutorConnection(
            principal_id="different-executor",
            connection_id="pipe-connection-1",
        )
        result = self.ledger.consume(
            executor=wrong, opaque_token=token, request=self.request
        )
        self.assertEqual(result.decision, CapabilityConsumeDecision.IDENTITY_MISMATCH)
        # A failed impersonation attempt does not burn the rightful Executor's grant.
        self.assertEqual(
            self.ledger.consume(
                executor=self.executor, opaque_token=token, request=self.request
            ).decision,
            CapabilityConsumeDecision.CONSUMED,
        )

    def test_reconnected_executor_cannot_consume_old_connection_grant(self):
        token = self.issue()
        reconnected = AuthenticatedExecutorConnection(
            principal_id="executor-role-1",
            connection_id="new-pipe-connection",
        )
        result = self.ledger.consume(
            executor=reconnected, opaque_token=token, request=self.request
        )
        self.assertEqual(result.decision, CapabilityConsumeDecision.IDENTITY_MISMATCH)

    def test_modified_request_id_operation_or_digest_is_rejected(self):
        token = self.issue()
        altered = ActionRequest(
            request_id=self.request.request_id,
            operation_id="files.write",
            canonical_action_digest=self.request.canonical_action_digest,
        )
        result = self.ledger.consume(
            executor=self.executor, opaque_token=token, request=altered
        )
        self.assertEqual(result.decision, CapabilityConsumeDecision.ACTION_MISMATCH)
        result = self.ledger.consume(
            executor=self.executor,
            opaque_token=token,
            request=ActionRequest(
                request_id="another-request",
                operation_id="files.read",
                canonical_action_digest=self.request.canonical_action_digest,
            ),
        )
        self.assertEqual(result.decision, CapabilityConsumeDecision.ACTION_MISMATCH)
        self.assertEqual(
            self.ledger.consume(
                executor=self.executor, opaque_token=token, request=self.request
            ).decision,
            CapabilityConsumeDecision.CONSUMED,
        )

    def test_expired_capability_cannot_be_consumed(self):
        token = self.issue()
        self.clock.advance(5.01)
        result = self.ledger.consume(
            executor=self.executor, opaque_token=token, request=self.request
        )
        self.assertEqual(result.decision, CapabilityConsumeDecision.EXPIRED)

    def test_epoch_change_invalidates_all_outstanding_capabilities(self):
        token = self.issue()
        self.provider.set_snapshot(snapshot(GuardianState.FROZEN, epoch=11, gate=False))
        result = self.ledger.consume(
            executor=self.executor, opaque_token=token, request=self.request
        )
        self.assertEqual(result.decision, CapabilityConsumeDecision.ACTION_GATE_CLOSED)
        self.assertEqual(self.ledger.active_count, 0)

    def test_new_running_epoch_does_not_accept_previous_epoch_token(self):
        token = self.issue()
        self.provider.set_snapshot(snapshot(GuardianState.FROZEN, epoch=11, gate=False))
        self.ledger.active_count
        self.provider.set_snapshot(snapshot(GuardianState.RUNNING, epoch=12, gate=True))
        result = self.ledger.consume(
            executor=self.executor, opaque_token=token, request=self.request
        )
        self.assertEqual(result.decision, CapabilityConsumeDecision.UNKNOWN_OR_REPLAYED)

    def test_issue_is_denied_when_policy_denies_or_throws(self):
        self.policy.decision = AuthorizationDecision.DENIED
        denied = self.ledger.issue(executor=self.executor, request=self.request)
        self.assertEqual(denied.decision, CapabilityIssueDecision.DENIED)

        class BrokenPolicy:
            def authorize_action(self, snapshot, executor, request):
                raise RuntimeError("policy unavailable")

        broken = ActionCapabilityLedger(
            snapshot_provider=self.provider,
            authorization_policy=BrokenPolicy(),
            clock=self.clock,
        )
        result = broken.issue(executor=self.executor, request=self.request)
        self.assertEqual(result.decision, CapabilityIssueDecision.DENIED)

    def test_issue_is_denied_when_action_gate_is_closed(self):
        self.provider.value = snapshot(GuardianState.FROZEN, epoch=11, gate=False)
        result = self.ledger.issue(executor=self.executor, request=self.request)
        self.assertEqual(result.decision, CapabilityIssueDecision.ACTION_GATE_CLOSED)

    def test_issue_rejects_policy_decision_if_state_changes_during_check(self):
        self.policy.mutate_during_authorization = snapshot(
            GuardianState.FROZEN, epoch=11, gate=False
        )
        result = self.ledger.issue(executor=self.executor, request=self.request)
        self.assertEqual(result.decision, CapabilityIssueDecision.STALE_STATE)
        self.assertEqual(self.ledger.active_count, 0)

    def test_duplicate_request_id_cannot_receive_second_capability_in_epoch(self):
        token = self.issue()
        consumed = self.ledger.consume(
            executor=self.executor, opaque_token=token, request=self.request
        )
        self.assertEqual(consumed.decision, CapabilityConsumeDecision.CONSUMED)
        result = self.ledger.issue(executor=self.executor, request=self.request)
        self.assertEqual(result.decision, CapabilityIssueDecision.DUPLICATE_REQUEST)

    def test_active_capability_capacity_is_bounded(self):
        first = self.ledger.issue(executor=self.executor, request=self.request)
        self.assertEqual(first.decision, CapabilityIssueDecision.ISSUED)
        second_request = ActionRequest(
            request_id="request-cap-2",
            operation_id="files.read",
            canonical_action_digest="b" * 64,
        )
        second = self.ledger.issue(executor=self.executor, request=second_request)
        self.assertEqual(second.decision, CapabilityIssueDecision.ISSUED)
        third_request = ActionRequest(
            request_id="request-cap-3",
            operation_id="files.read",
            canonical_action_digest="c" * 64,
        )
        third = self.ledger.issue(executor=self.executor, request=third_request)
        self.assertEqual(third.decision, CapabilityIssueDecision.CAPACITY_EXCEEDED)
        self.assertEqual(self.ledger.active_count, 2)

    def test_invalid_authenticated_identity_is_rejected_at_contract(self):
        with self.assertRaises(ValueError):
            AuthenticatedExecutorConnection("contains spaces", "connection-1")
        with self.assertRaises(ValueError):
            AuthenticatedExecutorConnection("executor-1", "bad\nconnection")

    def test_revoke_all_invalidates_outstanding_grants(self):
        token = self.issue()
        self.ledger.revoke_all()
        result = self.ledger.consume(
            executor=self.executor, opaque_token=token, request=self.request
        )
        self.assertEqual(result.decision, CapabilityConsumeDecision.UNKNOWN_OR_REPLAYED)



    def test_consume_rejects_snapshot_that_became_stale_before_atomic_check(self):
        token = self.issue()
        expected = self.provider.snapshot()

        class FreezeBeforeAtomicCheck(MutableSnapshotProvider):
            def __init__(self, wrapped):
                self.wrapped = wrapped
                self.changed = False

            def snapshot(self):
                return self.wrapped.snapshot()

            def run_if_current(self, expected_snapshot, operation):
                if not self.changed:
                    self.changed = True
                    self.wrapped.set_snapshot(
                        snapshot(GuardianState.FROZEN, epoch=11, gate=False)
                    )
                return self.wrapped.run_if_current(expected_snapshot, operation)

        race_provider = FreezeBeforeAtomicCheck(self.provider)
        race_ledger = ActionCapabilityLedger(
            snapshot_provider=race_provider,
            authorization_policy=self.policy,
            clock=self.clock,
        )
        # The token was issued in the old epoch; the atomic consume check must
        # refuse it once FREEZE wins between the initial read and the lock.
        race_result = race_ledger.consume(
            executor=self.executor, opaque_token=token, request=self.request
        )
        self.assertEqual(race_result.decision, CapabilityConsumeDecision.STALE_STATE)
        self.assertEqual(self.provider.snapshot().state, GuardianState.FROZEN)
if __name__ == "__main__":
    unittest.main()
