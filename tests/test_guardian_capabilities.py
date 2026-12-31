import threading
import unittest

from guardian.action_canonical import GuardianActionDescription, guardian_action_digest
from guardian.action_policy import GuardianActionPolicy, GuardianOperationRegistry, GuardianOperationSpec
from guardian.capabilities import ActionCapabilityLedger
from guardian.contracts import (
    ActionRequest,
    AuthenticatedExecutorConnection,
    AuthorizationDecision,
    CapabilityConsumeDecision,
    CapabilityIssueDecision,
    ActionReservationDecision,
    ActionCompletionDecision,
    ActionStartDecision,
    GuardianSnapshot,
)
from guardian.runtime import InMemoryActionRuntimeRegistry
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


def make_action_request(request_id, *, operation_id="files.read", epoch=10,
                        runtime_id="runtime-cap-1", digest_override=None):
    mutating = operation_id != "files.read"
    action = GuardianActionDescription(
        request_id=request_id,
        runtime_id=runtime_id,
        state_epoch=epoch,
        operation_id=operation_id,
        schema_version=1,
        timeout_ms=1000,
        max_output_bytes=512,
        risk="MUTATING" if mutating else "READ_ONLY",
        retry_policy="NEVER" if mutating else "IDEMPOTENT",
        requires_human_approval=mutating,
        parameters=(),
    )
    digest = digest_override or guardian_action_digest(action)
    return ActionRequest(
        request_id=request_id,
        operation_id=operation_id,
        canonical_action_digest=digest,
        canonical_action=action,
    )


class ActionCapabilityLedgerTests(unittest.TestCase):
    def setUp(self):
        self.provider = MutableSnapshotProvider()
        self.policy = FakeActionPolicy(self.provider)
        self.clock = FakeClock()
        self.registry = InMemoryActionRuntimeRegistry(max_in_flight=2, max_seen_per_runtime=8)
        self.executor = AuthenticatedExecutorConnection(
            principal_id="executor-role-1",
            connection_id="pipe-connection-1",
        )
        self.request = make_action_request("request-cap-1")
        self.ledger = ActionCapabilityLedger(
            snapshot_provider=self.provider,
            authorization_policy=self.policy,
            action_registry=self.registry,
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

    def test_expired_executor_session_cannot_receive_new_capability(self):
        expired = AuthenticatedExecutorConnection(
            principal_id="executor-role-1",
            connection_id="expired-session",
            expires_at_monotonic=self.clock.now - 0.01,
        )
        result = self.ledger.issue(executor=expired, request=self.request)
        self.assertEqual(result.decision, CapabilityIssueDecision.DENIED)
        self.assertEqual(self.policy.calls, 0)

    def test_capability_ttl_is_clamped_to_session_expiry(self):
        session = AuthenticatedExecutorConnection(
            principal_id="executor-role-1",
            connection_id="near-expiry-session",
            expires_at_monotonic=self.clock.now + 2,
        )
        issued = self.ledger.issue(executor=session, request=self.request)
        self.assertEqual(issued.decision, CapabilityIssueDecision.ISSUED)
        self.assertEqual(issued.expires_at_monotonic, session.expires_at_monotonic)

    def test_executor_session_expiry_revokes_pending_capability_consumption(self):
        session = AuthenticatedExecutorConnection(
            principal_id="executor-role-1",
            connection_id="short-session",
            expires_at_monotonic=self.clock.now + 5,
        )
        issued = self.ledger.issue(executor=session, request=self.request)
        self.assertEqual(issued.decision, CapabilityIssueDecision.ISSUED)
        self.clock.advance(5.01)
        consumed = self.ledger.consume(
            executor=session,
            opaque_token=issued.opaque_token,
            request=self.request,
        )
        self.assertEqual(consumed.decision, CapabilityConsumeDecision.EXPIRED)
        self.assertEqual(self.registry.in_flight_action_ids(), frozenset())

    def test_session_expiring_during_policy_check_cannot_issue_capability(self):
        session = AuthenticatedExecutorConnection(
            principal_id="executor-role-1",
            connection_id="policy-race-session",
            expires_at_monotonic=self.clock.now + 1,
        )

        class PolicyThatCrossesSessionDeadline:
            def authorize_action(inner_self, snapshot, executor, request):
                self.clock.advance(1.01)
                return AuthorizationDecision.APPROVED

        ledger = ActionCapabilityLedger(
            snapshot_provider=self.provider,
            authorization_policy=PolicyThatCrossesSessionDeadline(),
            action_registry=self.registry,
            clock=self.clock,
        )
        result = ledger.issue(executor=session, request=self.request)
        self.assertEqual(result.decision, CapabilityIssueDecision.DENIED)
        self.assertEqual(ledger.active_count, 0)

    def test_executor_identity_subclasses_are_rejected_at_ledger_boundary(self):
        class ForgedExecutor(AuthenticatedExecutorConnection):
            def __eq__(self, other):
                raise AssertionError("overridden equality executed")
        forged = ForgedExecutor("executor-role-1", "pipe-connection-1")
        with self.assertRaises(TypeError):
            self.ledger.issue(executor=forged, request=self.request)
        with self.assertRaises(TypeError):
            self.ledger.consume(
                executor=forged, opaque_token="x" * 32, request=self.request
            )

    def test_token_string_subclasses_are_rejected_before_encoding(self):
        class HostileToken(str):
            def encode(self, *args, **kwargs):
                raise AssertionError("overridden encode executed")
        token = HostileToken("x" * 32)
        result = self.ledger.consume(
            executor=self.executor, opaque_token=token, request=self.request
        )
        self.assertEqual(result.decision, CapabilityConsumeDecision.UNKNOWN_OR_REPLAYED)

    def test_capability_ttl_rejects_numeric_subclasses(self):
        class HostileFloat(float):
            def __lt__(self, other):
                raise AssertionError("overridden numeric comparison executed")
        with self.assertRaises(ValueError):
            ActionCapabilityLedger(
                snapshot_provider=self.provider,
                authorization_policy=self.policy,
                action_registry=self.registry,
                ttl_seconds=HostileFloat(5.0),
                clock=self.clock,
            )

    def test_issue_fails_closed_when_clock_raises_after_initial_check(self):
        class FailsOnSecondRead:
            def __init__(inner_self):
                inner_self.calls = 0

            def __call__(inner_self):
                inner_self.calls += 1
                if inner_self.calls == 2:
                    raise RuntimeError("monotonic clock unavailable")
                return 100.0

        clock = FailsOnSecondRead()
        ledger = ActionCapabilityLedger(
            snapshot_provider=self.provider,
            authorization_policy=self.policy,
            action_registry=self.registry,
            clock=clock,
        )
        result = ledger.issue(executor=self.executor, request=self.request)
        self.assertEqual(result.decision, CapabilityIssueDecision.DENIED)
        self.assertEqual(clock.calls, 2)
        self.assertEqual(ledger.active_count, 0)

    def test_non_finite_clock_cannot_issue_non_expiring_capability(self):
        ledger = ActionCapabilityLedger(
            snapshot_provider=self.provider,
            authorization_policy=self.policy,
            action_registry=self.registry,
            clock=lambda: float("nan"),
        )
        result = ledger.issue(executor=self.executor, request=self.request)
        self.assertEqual(result.decision, CapabilityIssueDecision.DENIED)
        self.assertEqual(ledger.active_count, 0)

    def test_clock_failure_during_consume_revokes_outstanding_capabilities(self):
        class ToggleClock:
            def __init__(inner_self):
                inner_self.now = 100.0
                inner_self.fail = False

            def __call__(inner_self):
                if inner_self.fail:
                    raise RuntimeError("monotonic clock unavailable")
                return inner_self.now

        clock = ToggleClock()
        ledger = ActionCapabilityLedger(
            snapshot_provider=self.provider,
            authorization_policy=self.policy,
            action_registry=self.registry,
            clock=clock,
        )
        first = ledger.issue(executor=self.executor, request=self.request)
        second_request = make_action_request("clock-failure-second")
        second = ledger.issue(executor=self.executor, request=second_request)
        self.assertEqual(first.decision, CapabilityIssueDecision.ISSUED)
        self.assertEqual(second.decision, CapabilityIssueDecision.ISSUED)

        clock.fail = True
        rejected = ledger.consume(
            executor=self.executor,
            opaque_token=first.opaque_token,
            request=self.request,
        )
        self.assertEqual(
            rejected.decision, CapabilityConsumeDecision.UNKNOWN_OR_REPLAYED
        )
        clock.fail = False
        replay = ledger.consume(
            executor=self.executor,
            opaque_token=second.opaque_token,
            request=second_request,
        )
        self.assertEqual(
            replay.decision, CapabilityConsumeDecision.UNKNOWN_OR_REPLAYED
        )
        self.assertEqual(ledger.active_count, 0)
        self.assertEqual(self.registry.in_flight_action_ids(), frozenset())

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
        self.assertEqual(self.registry.in_flight_action_ids(), frozenset({self.request.request_id}))
        started = self.registry.start_authorized_action(
            executor=self.executor,
            request=self.request,
            state_epoch=result.state_epoch,
            snapshot=self.provider.snapshot(),
        )
        self.assertEqual(started, ActionStartDecision.STARTED)
        completed = self.registry.complete_authorized_action(
            executor=self.executor, request=self.request, state_epoch=result.state_epoch,
            runtime_id="runtime-cap-1",
        )
        self.assertEqual(completed, ActionCompletionDecision.COMPLETED)
        self.assertEqual(self.registry.in_flight_action_ids(), frozenset())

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
        altered = make_action_request(
            self.request.request_id, operation_id="files.write"
        )
        result = self.ledger.consume(
            executor=self.executor, opaque_token=token, request=altered
        )
        self.assertEqual(result.decision, CapabilityConsumeDecision.ACTION_MISMATCH)
        result = self.ledger.consume(
            executor=self.executor,
            opaque_token=token,
            request=make_action_request(
                "another-request", digest_override=self.request.canonical_action_digest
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

    def test_issue_recomputes_digest_and_rejects_tampered_action(self):
        tampered = make_action_request(
            "tampered-digest", digest_override="a" * 64
        )
        result = self.ledger.issue(executor=self.executor, request=tampered)
        self.assertEqual(result.decision, CapabilityIssueDecision.DENIED)
        self.assertEqual(self.policy.calls, 0)

    def test_issue_requires_a_canonical_action_description(self):
        legacy = ActionRequest("legacy-request", "files.read", "a" * 64)
        result = self.ledger.issue(executor=self.executor, request=legacy)
        self.assertEqual(result.decision, CapabilityIssueDecision.DENIED)
        self.assertEqual(self.policy.calls, 0)

    def test_issue_rejects_stale_runtime_or_epoch_binding(self):
        stale_epoch = make_action_request("stale-epoch", epoch=9)
        stale_runtime = make_action_request("stale-runtime", runtime_id="runtime-old")
        for request in (stale_epoch, stale_runtime):
            with self.subTest(request=request.request_id):
                result = self.ledger.issue(executor=self.executor, request=request)
                self.assertEqual(result.decision, CapabilityIssueDecision.STALE_STATE)

    def test_consume_recomputes_digest_and_keeps_valid_grant_unconsumed(self):
        token = self.issue()
        changed_action = GuardianActionDescription(
            request_id=self.request.request_id,
            runtime_id="runtime-cap-1",
            state_epoch=10,
            operation_id="files.read",
            schema_version=1,
            timeout_ms=1000,
            max_output_bytes=511,
            risk="READ_ONLY",
            retry_policy="IDEMPOTENT",
            requires_human_approval=False,
            parameters=(),
        )
        forged = ActionRequest(
            self.request.request_id,
            self.request.operation_id,
            self.request.canonical_action_digest,
            changed_action,
        )
        rejected = self.ledger.consume(
            executor=self.executor, opaque_token=token, request=forged
        )
        self.assertEqual(rejected.decision, CapabilityConsumeDecision.ACTION_MISMATCH)
        accepted = self.ledger.consume(
            executor=self.executor, opaque_token=token, request=self.request
        )
        self.assertEqual(accepted.decision, CapabilityConsumeDecision.CONSUMED)

    def test_guardian_owned_operation_policy_is_used_by_capability_ledger(self):
        policy = GuardianActionPolicy(
            GuardianOperationRegistry((GuardianOperationSpec(
                "files.read", 1, "READ_ONLY", "IDEMPOTENT", False, 1000, 512
            ),)),
            allowed_executor_principals=frozenset({"executor-role-1"}),
        )
        ledger = ActionCapabilityLedger(
            snapshot_provider=self.provider,
            authorization_policy=policy,
            action_registry=self.registry,
            clock=self.clock,
        )
        result = ledger.issue(executor=self.executor, request=self.request)
        self.assertEqual(result.decision, CapabilityIssueDecision.ISSUED)

    def test_guardian_policy_rejects_spoofed_caller_risk_metadata(self):
        action = GuardianActionDescription(
            request_id="spoofed-risk",
            runtime_id="runtime-cap-1",
            state_epoch=10,
            operation_id="files.read",
            schema_version=1,
            timeout_ms=1000,
            max_output_bytes=512,
            risk="MUTATING",
            retry_policy="NEVER",
            requires_human_approval=True,
            parameters=(),
        )
        spoofed = ActionRequest(
            action.request_id, action.operation_id,
            guardian_action_digest(action), action,
        )
        policy = GuardianActionPolicy(
            GuardianOperationRegistry((GuardianOperationSpec(
                "files.read", 1, "READ_ONLY", "IDEMPOTENT", False, 1000, 512
            ),)),
            allowed_executor_principals=frozenset({"executor-role-1"}),
        )
        ledger = ActionCapabilityLedger(
            snapshot_provider=self.provider,
            authorization_policy=policy,
            action_registry=self.registry,
            clock=self.clock,
        )
        result = ledger.issue(executor=self.executor, request=spoofed)
        self.assertEqual(result.decision, CapabilityIssueDecision.DENIED)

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
            action_registry=self.registry,
            clock=self.clock,
        )
        result = broken.issue(executor=self.executor, request=self.request)
        self.assertEqual(result.decision, CapabilityIssueDecision.DENIED)

    def test_issue_is_denied_when_action_gate_is_closed(self):
        self.provider.set_snapshot(snapshot(GuardianState.FROZEN, epoch=11, gate=False))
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
        second_request = make_action_request("request-cap-2")
        second = self.ledger.issue(executor=self.executor, request=second_request)
        self.assertEqual(second.decision, CapabilityIssueDecision.ISSUED)
        third_request = make_action_request("request-cap-3")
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
        class FreezeBeforeAtomicCheck(MutableSnapshotProvider):
            def __init__(self):
                super().__init__()
                self.freeze_on_next_check = False

            def run_if_current(self, expected_snapshot, operation):
                if self.freeze_on_next_check:
                    self.freeze_on_next_check = False
                    self.set_snapshot(
                        snapshot(GuardianState.FROZEN, epoch=11, gate=False)
                    )
                return super().run_if_current(expected_snapshot, operation)

        provider = FreezeBeforeAtomicCheck()
        ledger = ActionCapabilityLedger(
            snapshot_provider=provider,
            authorization_policy=FakeActionPolicy(provider),
            action_registry=InMemoryActionRuntimeRegistry(),
            clock=self.clock,
        )
        issued = ledger.issue(executor=self.executor, request=self.request)
        self.assertEqual(issued.decision, CapabilityIssueDecision.ISSUED)
        provider.freeze_on_next_check = True
        result = ledger.consume(
            executor=self.executor,
            opaque_token=issued.opaque_token,
            request=self.request,
        )
        self.assertEqual(result.decision, CapabilityConsumeDecision.STALE_STATE)
        self.assertEqual(provider.snapshot().state, GuardianState.FROZEN)


    def test_expired_request_id_cannot_be_reissued_in_same_epoch(self):
        token = self.issue()
        self.clock.advance(5.01)
        expired = self.ledger.consume(
            executor=self.executor, opaque_token=token, request=self.request
        )
        self.assertEqual(expired.decision, CapabilityConsumeDecision.EXPIRED)
        retried = self.ledger.issue(executor=self.executor, request=self.request)
        self.assertEqual(retried.decision, CapabilityIssueDecision.DUPLICATE_REQUEST)

    def test_revoke_does_not_reset_request_id_replay_protection(self):
        token = self.issue()
        self.ledger.revoke_all()
        replay = self.ledger.issue(executor=self.executor, request=self.request)
        self.assertEqual(replay.decision, CapabilityIssueDecision.DUPLICATE_REQUEST)
        self.assertEqual(
            self.ledger.consume(
                executor=self.executor, opaque_token=token, request=self.request
            ).decision,
            CapabilityConsumeDecision.UNKNOWN_OR_REPLAYED,
        )

    def test_reservation_capacity_failure_does_not_consume_the_capability(self):
        limited_registry = InMemoryActionRuntimeRegistry(
            max_in_flight=1, max_seen_per_runtime=4
        )
        ledger = ActionCapabilityLedger(
            snapshot_provider=self.provider,
            authorization_policy=self.policy,
            action_registry=limited_registry,
            clock=self.clock,
        )
        blocker = ActionRequest("blocker", "files.read", "b" * 64)
        self.assertEqual(
            limited_registry.reserve_authorized_action(
                executor=self.executor, request=blocker, snapshot=self.provider.snapshot()
            ),
            ActionReservationDecision.RESERVED,
        )
        grant = ledger.issue(executor=self.executor, request=self.request)
        self.assertEqual(grant.decision, CapabilityIssueDecision.ISSUED)
        rejected = ledger.consume(
            executor=self.executor, opaque_token=grant.opaque_token, request=self.request
        )
        self.assertEqual(
            rejected.decision, CapabilityConsumeDecision.RESERVATION_REJECTED
        )
        self.assertEqual(ledger.active_count, 1)
        self.assertEqual(
            limited_registry.start_authorized_action(
                executor=self.executor,
                request=blocker,
                state_epoch=10,
                snapshot=self.provider.snapshot(),
            ),
            ActionStartDecision.STARTED,
        )
        self.assertEqual(
            limited_registry.complete_authorized_action(
                executor=self.executor, request=blocker, state_epoch=10,
                runtime_id="runtime-cap-1",
            ),
            ActionCompletionDecision.COMPLETED,
        )
        accepted = ledger.consume(
            executor=self.executor, opaque_token=grant.opaque_token, request=self.request
        )
        self.assertEqual(accepted.decision, CapabilityConsumeDecision.CONSUMED)
        self.assertEqual(
            limited_registry.in_flight_action_ids(), frozenset({self.request.request_id})
        )

    def test_freeze_wins_before_atomic_consumption_and_prevents_reservation(self):
        token = self.issue()
        self.provider.set_snapshot(snapshot(GuardianState.FROZEN, epoch=11, gate=False))
        result = self.ledger.consume(
            executor=self.executor, opaque_token=token, request=self.request
        )
        self.assertEqual(result.decision, CapabilityConsumeDecision.ACTION_GATE_CLOSED)
        self.assertEqual(self.registry.in_flight_action_ids(), frozenset())

    def test_consume_linearizes_before_concurrent_freeze_with_reservation_visible(self):
        entered = threading.Event()
        release = threading.Event()

        class BlockingRegistry(InMemoryActionRuntimeRegistry):
            def reserve_authorized_action(self, **kwargs):
                entered.set()
                if not release.wait(timeout=3):
                    return ActionReservationDecision.UNAVAILABLE
                return super().reserve_authorized_action(**kwargs)

        registry = BlockingRegistry(max_in_flight=2, max_seen_per_runtime=8)
        ledger = ActionCapabilityLedger(
            snapshot_provider=self.provider,
            authorization_policy=self.policy,
            action_registry=registry,
            clock=self.clock,
        )
        grant = ledger.issue(executor=self.executor, request=self.request)
        results = []
        consumer = threading.Thread(
            target=lambda: results.append(
                ledger.consume(
                    executor=self.executor,
                    opaque_token=grant.opaque_token,
                    request=self.request,
                )
            )
        )
        consumer.start()
        self.assertTrue(entered.wait(timeout=2))

        frozen = snapshot(GuardianState.FROZEN, epoch=11, gate=False)
        freezer = threading.Thread(target=lambda: self.provider.set_snapshot(frozen))
        freezer.start()
        # The provider's state lock is held by run_if_current while the
        # in-flight reservation is committed. FREEZE cannot overtake it.
        self.assertTrue(consumer.is_alive())
        release.set()
        consumer.join(timeout=3)
        freezer.join(timeout=3)
        self.assertFalse(consumer.is_alive())
        self.assertFalse(freezer.is_alive())
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].decision, CapabilityConsumeDecision.CONSUMED)
        self.assertEqual(registry.in_flight_action_ids(), frozenset({self.request.request_id}))
        self.assertEqual(self.provider.snapshot().state, GuardianState.FROZEN)
