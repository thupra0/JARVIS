from __future__ import annotations

import threading
import unittest

from executor.canonical import ActionEnvelope, canonical_action_digest
from executor.dispatcher import DispatchStatus, InProcessDispatcher
from executor.registry import (
    CancellationContract,
    CancellationEscalation,
    CancellationMode,
    OperationProposal,
    OperationRegistry,
    OperationRisk,
    OperationSpec,
    ParameterKind,
    ParameterRule,
    RetryPolicy,
)
from guardian.action_canonical import GuardianActionDescription
from guardian.action_policy import (
    GuardianActionPolicy,
    GuardianOperationRegistry,
    GuardianOperationSpec,
    GuardianParameterKind,
    GuardianParameterRule,
)
from guardian.capabilities import ActionCapabilityLedger
from guardian.contracts import (
    ActionRequest,
    AuthenticatedExecutorConnection,
    CapabilityConsumeDecision,
    CapabilityIssueDecision,
    GuardianSnapshot,
)
from guardian.runtime import InMemoryActionRuntimeRegistry
from guardian.state import GuardianState


class SnapshotProvider:
    def __init__(self):
        self.lock = threading.RLock()
        self.value = GuardianSnapshot(
            state=GuardianState.RUNNING, epoch=7, revision=11,
            runtime_id="runtime-flow-1", action_gate_open=True,
            startup_recovery_required=False, interrupted_shutdown=False,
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

    def freeze(self):
        with self.lock:
            current = self.value
            self.value = GuardianSnapshot(
                state=GuardianState.FROZEN, epoch=current.epoch + 1,
                revision=current.revision + 1, runtime_id=current.runtime_id,
                action_gate_open=False, startup_recovery_required=False,
                interrupted_shutdown=False, queued_request_ids=(),
            )


class FakeClock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def make_fixture():
    executor_registry = OperationRegistry((OperationSpec(
        operation_id="fixture.inspect", schema_version=1,
        description="Read a synthetic in-memory fixture",
        risk=OperationRisk.READ_ONLY, retry_policy=RetryPolicy.IDEMPOTENT,
        requires_human_approval=False, max_timeout_ms=1000,
        max_output_bytes=128,
        cancellation=CancellationContract(
            CancellationMode.COOPERATIVE, 1000, CancellationEscalation.NONE, ("fixture_boundary",)
        ),
        parameters=(ParameterRule(
            "record_id", ParameterKind.STRING, min_length=1, max_length=32
        ),),
    ),))
    guardian_registry = GuardianOperationRegistry((GuardianOperationSpec(
        operation_id="fixture.inspect", schema_version=1, risk="READ_ONLY",
        retry_policy="IDEMPOTENT", requires_human_approval=False,
        max_timeout_ms=1000, max_output_bytes=128,
        parameters=(GuardianParameterRule(
            "record_id", GuardianParameterKind.STRING, min_length=1, max_length=32
        ),),
    ),))
    proposal = OperationProposal(
        "fixture.inspect", 1, {"record_id": "fixture-001"}, 500, 64
    )
    snapshot_provider = SnapshotProvider()
    snapshot = snapshot_provider.snapshot()
    envelope = ActionEnvelope(
        "flow-request-1", snapshot.runtime_id, snapshot.epoch, proposal
    )
    validated = executor_registry.validate(proposal)
    action = GuardianActionDescription(
        request_id=envelope.request_id,
        runtime_id=envelope.runtime_id,
        state_epoch=envelope.state_epoch,
        operation_id=validated.operation_id,
        schema_version=validated.schema_version,
        timeout_ms=validated.timeout_ms,
        max_output_bytes=validated.max_output_bytes,
        risk=validated.risk.value,
        retry_policy=validated.retry_policy.value,
        requires_human_approval=validated.requires_human_approval,
        parameters=validated.parameters,
    )
    request = ActionRequest(
        envelope.request_id,
        proposal.operation_id,
        canonical_action_digest(executor_registry, envelope),
        action,
    )
    executor = AuthenticatedExecutorConnection("executor-fixture", "fixture-connection-1")
    clock = FakeClock()
    action_registry = InMemoryActionRuntimeRegistry(max_in_flight=2, max_seen_per_runtime=8)
    policy = GuardianActionPolicy(
        guardian_registry,
        allowed_executor_principals=frozenset({"executor-fixture"}),
    )
    ledger = ActionCapabilityLedger(
        snapshot_provider=snapshot_provider,
        authorization_policy=policy,
        action_registry=action_registry,
        ttl_seconds=5,
        clock=clock,
    )
    return (
        executor_registry, proposal, snapshot_provider, request, executor,
        clock, action_registry, ledger,
    )


class ExecutorGuardianReferenceFlowTests(unittest.TestCase):
    def test_full_guardian_authorized_synthetic_read_lifecycle(self):
        (
            executor_registry, proposal, provider, request, executor,
            clock, action_registry, ledger,
        ) = make_fixture()
        issued = ledger.issue(executor=executor, request=request)
        self.assertEqual(issued.decision, CapabilityIssueDecision.ISSUED)

        handler_calls = []
        def handler(context, parameters):
            handler_calls.append(parameters["record_id"])
            return ("synthetic:" + parameters["record_id"]).encode("utf-8")

        def authorize(validated):
            consumed = ledger.consume(
                executor=executor, opaque_token=issued.opaque_token, request=request
            )
            if consumed.decision is not CapabilityConsumeDecision.CONSUMED:
                return False
            started = action_registry.start_authorized_action(
                executor=executor, request=request,
                state_epoch=consumed.state_epoch, snapshot=provider.snapshot(),
            )
            self.assertEqual(started.value, "STARTED")
            return True

        dispatcher = InProcessDispatcher(
            executor_registry, {"fixture.inspect": handler},
            authorizer=authorize,
        )
        result = dispatcher.dispatch(proposal)
        self.assertEqual(result.status, DispatchStatus.SUCCEEDED)
        self.assertEqual(result.output, b"synthetic:fixture-001")
        self.assertEqual(handler_calls, ["fixture-001"])
        self.assertEqual(
            action_registry.in_flight_action_ids(), frozenset({request.request_id})
        )

        completed = action_registry.complete_authorized_action(
            executor=executor, request=request, state_epoch=7,
            runtime_id="runtime-flow-1",
        )
        self.assertEqual(completed.value, "COMPLETED")
        self.assertEqual(action_registry.in_flight_action_ids(), frozenset())

    def test_tampered_digest_cannot_receive_guardian_capability(self):
        (
            _, _, provider, request, executor, clock, action_registry, ledger,
        ) = make_fixture()
        forged = ActionRequest(
            request.request_id, request.operation_id, "a" * 64,
            request.canonical_action,
        )
        issued = ledger.issue(executor=executor, request=forged)
        self.assertEqual(issued.decision, CapabilityIssueDecision.DENIED)
        self.assertEqual(ledger.active_count, 0)

    def test_freeze_between_issue_and_consume_blocks_executor_handler(self):
        (
            executor_registry, proposal, provider, request, executor,
            clock, action_registry, ledger,
        ) = make_fixture()
        issued = ledger.issue(executor=executor, request=request)
        self.assertEqual(issued.decision, CapabilityIssueDecision.ISSUED)
        provider.freeze()
        handler_calls = []
        dispatcher = InProcessDispatcher(
            executor_registry,
            {"fixture.inspect": lambda ctx, params: handler_calls.append(True) or b"bad"},
            authorizer=lambda validated: (
                ledger.consume(
                    executor=executor, opaque_token=issued.opaque_token, request=request
                ).decision is CapabilityConsumeDecision.CONSUMED
            ),
        )
        result = dispatcher.dispatch(proposal)
        self.assertEqual(result.status, DispatchStatus.DENIED)
        self.assertEqual(result.rejection_code, "AUTHORIZATION_REQUIRED")
        self.assertEqual(handler_calls, [])

    def test_expired_guardian_capability_never_reaches_handler(self):
        (
            executor_registry, proposal, provider, request, executor,
            clock, action_registry, ledger,
        ) = make_fixture()
        issued = ledger.issue(executor=executor, request=request)
        clock.advance(5.01)
        handler_calls = []
        dispatcher = InProcessDispatcher(
            executor_registry,
            {"fixture.inspect": lambda ctx, params: handler_calls.append(True) or b"bad"},
            authorizer=lambda validated: (
                ledger.consume(
                    executor=executor, opaque_token=issued.opaque_token, request=request
                ).decision is CapabilityConsumeDecision.CONSUMED
            ),
        )
        result = dispatcher.dispatch(proposal)
        self.assertEqual(result.status, DispatchStatus.DENIED)
        self.assertEqual(handler_calls, [])

    def test_default_executor_and_guardian_registries_remain_empty(self):
        self.assertEqual(OperationRegistry().operation_ids, frozenset())
        self.assertEqual(GuardianOperationRegistry().operation_ids, frozenset())


if __name__ == "__main__":
    unittest.main()
