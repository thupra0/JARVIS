import threading
from dataclasses import replace
import time
import unittest
from unittest.mock import patch

from executor.dispatcher import DispatchStatus, InProcessDispatcher
from executor.guardian_lifecycle import GuardianDispatchLifecycle, GuardianLifecycleError
from executor.registry import (
    CancellationContract, CancellationEscalation, CancellationMode,
    OperationProposal, OperationRegistry, OperationRisk, OperationSpec,
    RetryPolicy,
    ValidatedOperationProposal,
)

from guardian.action_canonical import GuardianActionDescription, guardian_action_digest
from guardian.capabilities import ActionCapabilityLedger
from guardian.contracts import (
    ActionRequest,
    ActionCompletionDecision,
    ActionReservationDecision,
    ActionStartDecision,
    CapabilityConsumeDecision,
    CapabilityIssueDecision,
    AuditEvent,
    AuditEventType,
    AuthenticatedExecutorConnection,
    AuthorizationDecision,
    FreezeNotificationDecision,
    ResumeNotificationDecision,
    GuardianSnapshot,
    PersistedGuardianState,
    ShutdownEvidence,
    ShutdownStartDecision,
    ShutdownDecision,
)
from guardian.controller import GuardianController
from guardian.runtime import InMemoryActionRuntimeRegistry
from guardian.state import GuardianState


class MemoryRepository:
    def __init__(self):
        self.record = PersistedGuardianState(
            state=GuardianState.RUNNING,
            epoch=3,
            revision=5,
            runtime_id="runtime-cap-integration",
        )
        self.events = []

    def load_state(self):
        return self.record

    def unresolved_action_ids(self):
        pending = set()
        for event in self.events:
            if event.request_id is None:
                continue
            key = f"{event.epoch}:{event.request_id}"
            if event.event_type is AuditEventType.ACTION_START_REQUESTED:
                pending.add(key)
            elif event.event_type in (
                AuditEventType.ACTION_COMPLETED, AuditEventType.ACTION_ABORTED
            ):
                pending.discard(key)
        return frozenset(pending)

    def commit(self, *, expected_revision, new_state, event):
        if self.record.revision != expected_revision:
            raise RuntimeError("revision conflict")
        if new_state.revision != expected_revision + 1:
            raise ValueError("invalid revision")
        self.record = new_state
        self.events.append(event)
        return new_state


class AllowHumanAuth:
    def verify_resume(self, snapshot, *, recovery_required):
        return AuthorizationDecision.APPROVED

    def confirm_disengage(self, snapshot, *, request_id):
        return AuthorizationDecision.APPROVED


class NoInFlightActions:
    def in_flight_action_ids(self):
        return frozenset()


class CompleteEvidence:
    def collect_evidence(self, snapshot, *, in_flight_action_ids):
        return ShutdownEvidence(
            captured_epoch=snapshot.epoch,
            expected_processes=frozenset(),
            terminated_processes=frozenset(),
            unresolved_processes=frozenset(),
            required_resources=frozenset(),
            released_resources=frozenset(),
            unresolved_launch_ids=frozenset(),
            unresolved_action_ids=frozenset(),
            launch_gate_closed=True,
            accepted_launches_reconciled=True,
            process_creation_coverage_complete=True,
        )


class AcceptedShutdown:
    def begin_graceful_shutdown(self, snapshot, *, request_id):
        return ShutdownStartDecision.REQUESTED


class DeliveredFreeze:
    def notify_frozen(self, snapshot):
        return FreezeNotificationDecision.DELIVERED


class DeliveredResume:
    def notify_resumed(self, snapshot):
        return ResumeNotificationDecision.DELIVERED


class AllowActionPolicy:
    def __init__(self):
        self.entered = threading.Event()
        self.release = threading.Event()
        self.block = False

    def authorize_action(self, snapshot, executor, request):
        if self.block:
            self.entered.set()
            if not self.release.wait(timeout=3):
                return AuthorizationDecision.DENIED
        return AuthorizationDecision.APPROVED


def make_action_request(request_id, snapshot, operation_id="files.read"):
    action = GuardianActionDescription(
        request_id=request_id,
        runtime_id=snapshot.runtime_id,
        state_epoch=snapshot.epoch,
        operation_id=operation_id,
        schema_version=1,
        timeout_ms=1000,
        max_output_bytes=512,
        risk="READ_ONLY",
        retry_policy="IDEMPOTENT",
        requires_human_approval=False,
        parameters=(),
    )
    return ActionRequest(
        request_id=request_id,
        operation_id=operation_id,
        canonical_action_digest=guardian_action_digest(action),
        canonical_action=action,
    )


class GuardianCapabilityIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.repository = MemoryRepository()
        self.action_registry = InMemoryActionRuntimeRegistry()
        self.policy = AllowActionPolicy()
        self.controller = GuardianController(
            repository=self.repository,
            authorization=AllowHumanAuth(),
            action_registry=self.action_registry,
            shutdown_evidence=CompleteEvidence(),
            shutdown_coordinator=AcceptedShutdown(),
            freeze_coordinator=DeliveredFreeze(),
            resume_coordinator=DeliveredResume(),
            max_queued_actions=4,
            action_authorization_policy=self.policy,
        )
        self.ledger = ActionCapabilityLedger(
            snapshot_provider=self.controller,
            authorization_policy=self.policy,
            action_registry=self.action_registry,
            max_active=4,
            ttl_seconds=5,
        )
        self.executor = AuthenticatedExecutorConnection(
            principal_id="executor-role",
            connection_id="executor-connection-1",
        )
        self.request = None

    def start_running(self):
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        resumed = self.controller.resume()
        self.assertTrue(resumed.applied, resumed.reason_code)
        self.assertEqual(self.controller.state, GuardianState.RUNNING)
        self.request = make_action_request(
            "capability-integration-1", self.controller.snapshot()
        )

    def test_real_controller_snapshot_provider_issue_and_consume(self):
        self.start_running()
        issued = self.ledger.issue(executor=self.executor, request=self.request)
        self.assertIsNotNone(issued.opaque_token)
        self.assertEqual(issued.decision.value, "ISSUED")

        consumed = self.ledger.consume(
            executor=self.executor,
            opaque_token=issued.opaque_token,
            request=self.request,
        )
        self.assertEqual(consumed.decision.value, "CONSUMED")
        started = self.controller.start_authorized_action(
            executor=self.executor,
            request=self.request,
            state_epoch=consumed.state_epoch,
        )
        self.assertTrue(started.applied)
        self.assertEqual(started.reason_code, "ACTION_STARTED")
        self.assertEqual(
            self.action_registry.in_flight_action_ids(),
            frozenset({self.request.request_id}),
        )
        completed = self.controller.complete_authorized_action(
            executor=self.executor,
            request=self.request,
            state_epoch=consumed.state_epoch,
            runtime_id=consumed.runtime_id,
        )
        self.assertTrue(completed.applied)
        self.assertEqual(completed.reason_code, "ACTION_COMPLETED")
        self.assertEqual(self.action_registry.in_flight_action_ids(), frozenset())
        replay = self.ledger.consume(
            executor=self.executor,
            opaque_token=issued.opaque_token,
            request=self.request,
        )
        self.assertEqual(replay.decision.value, "UNKNOWN_OR_REPLAYED")

    def test_expired_executor_session_cannot_cross_started_boundary(self):
        self.start_running()
        snapshot = self.controller.snapshot()
        expired = AuthenticatedExecutorConnection(
            principal_id="executor-role",
            connection_id="expired-start-session",
            expires_at_monotonic=1.0,
        )
        reserved = self.action_registry.reserve_authorized_action(
            executor=expired,
            request=self.request,
            snapshot=snapshot,
        )
        self.assertIs(reserved, ActionReservationDecision.RESERVED)

        started = self.controller.start_authorized_action(
            executor=expired,
            request=self.request,
            state_epoch=snapshot.epoch,
        )
        self.assertFalse(started.applied)
        self.assertEqual(started.reason_code, "EXECUTOR_SESSION_EXPIRED")
        self.assertEqual(
            self.action_registry.in_flight_action_ids(),
            frozenset({self.request.request_id}),
        )

        aborted = self.controller.abort_unstarted_action(
            executor=expired,
            request=self.request,
            state_epoch=snapshot.epoch,
        )
        self.assertTrue(aborted.applied)
        self.assertEqual(self.action_registry.in_flight_action_ids(), frozenset())

    def test_session_expiry_during_audit_cannot_cross_started_boundary(self):
        self.start_running()
        snapshot = self.controller.snapshot()
        executor = AuthenticatedExecutorConnection(
            principal_id="executor-role",
            connection_id="expiry-race-session",
            expires_at_monotonic=100.5,
        )
        self.assertIs(
            self.action_registry.reserve_authorized_action(
                executor=executor,
                request=self.request,
                snapshot=snapshot,
            ),
            ActionReservationDecision.RESERVED,
        )

        # The first check is valid; the final check after audit persistence is
        # expired. No RESERVED -> STARTED transition may occur.
        with patch("guardian.controller.time.monotonic", side_effect=[100.0, 101.0]):
            started = self.controller.start_authorized_action(
                executor=executor,
                request=self.request,
                state_epoch=snapshot.epoch,
            )
        self.assertFalse(started.applied)
        self.assertEqual(started.reason_code, "EXECUTOR_SESSION_EXPIRED")
        self.assertEqual(
            self.action_registry.in_flight_action_ids(),
            frozenset({self.request.request_id}),
        )
        aborted = self.controller.abort_unstarted_action(
            executor=executor,
            request=self.request,
            state_epoch=snapshot.epoch,
        )
        self.assertTrue(aborted.applied)

    def test_expired_session_cannot_submit_executor_completion_receipt(self):
        self.start_running()
        snapshot = self.controller.snapshot()
        executor = AuthenticatedExecutorConnection(
            principal_id="executor-role",
            connection_id="completion-expiry-session",
            expires_at_monotonic=100.5,
        )
        self.assertIs(
            self.action_registry.reserve_authorized_action(
                executor=executor,
                request=self.request,
                snapshot=snapshot,
            ),
            ActionReservationDecision.RESERVED,
        )
        with patch("guardian.controller.time.monotonic", side_effect=[100.0, 100.0]):
            started = self.controller.start_authorized_action(
                executor=executor,
                request=self.request,
                state_epoch=snapshot.epoch,
            )
        self.assertTrue(started.applied)

        with patch("guardian.controller.time.monotonic", return_value=101.0):
            completed = self.controller.complete_authorized_action(
                executor=executor,
                request=self.request,
                state_epoch=snapshot.epoch,
                runtime_id=snapshot.runtime_id,
            )
        self.assertFalse(completed.applied)
        self.assertEqual(completed.reason_code, "EXECUTOR_SESSION_EXPIRED")
        self.assertEqual(
            self.action_registry.in_flight_action_ids(),
            frozenset({self.request.request_id}),
        )

    def test_real_freeze_invalidates_existing_capability_immediately(self):
        self.start_running()
        issued = self.ledger.issue(executor=self.executor, request=self.request)
        self.assertEqual(issued.decision.value, "ISSUED")

        frozen = self.controller.freeze()
        self.assertTrue(frozen.applied)
        self.assertEqual(self.controller.state, GuardianState.FROZEN)

        result = self.ledger.consume(
            executor=self.executor,
            opaque_token=issued.opaque_token,
            request=self.request,
        )
        self.assertEqual(result.decision.value, "ACTION_GATE_CLOSED")
        self.assertEqual(self.ledger.active_count, 0)

    def test_freeze_winning_during_policy_check_prevents_capability_issuance(self):
        self.start_running()
        self.policy.block = True
        results = []
        thread = threading.Thread(
            target=lambda: results.append(
                self.ledger.issue(executor=self.executor, request=self.request)
            )
        )
        thread.start()
        self.assertTrue(self.policy.entered.wait(timeout=2))

        frozen = self.controller.freeze()
        self.assertTrue(frozen.applied)
        self.policy.release.set()
        thread.join(timeout=3)

        self.assertFalse(thread.is_alive())
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].decision.value, "STALE_STATE")
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertEqual(self.ledger.active_count, 0)

    def test_controller_state_lock_rejects_stale_snapshot_callback(self):
        self.start_running()
        old = self.controller.snapshot()
        self.controller.freeze()
        callback_calls = []
        accepted, result = self.controller.run_if_current(
            old, lambda current: callback_calls.append(current)
        )
        self.assertFalse(accepted)
        self.assertIsNone(result)
        self.assertEqual(callback_calls, [])

    def test_controller_exposes_policy_gated_one_use_capabilities(self):
        policy = AllowActionPolicy()
        controller = GuardianController(
            repository=MemoryRepository(),
            authorization=AllowHumanAuth(),
            action_registry=InMemoryActionRuntimeRegistry(),
            shutdown_evidence=CompleteEvidence(),
            shutdown_coordinator=AcceptedShutdown(),
            freeze_coordinator=DeliveredFreeze(),
            resume_coordinator=DeliveredResume(),
            max_queued_actions=4,
            action_authorization_policy=policy,
        )
        self.assertTrue(controller.resume().applied)
        executor = AuthenticatedExecutorConnection(
            principal_id="executor-controller-role",
            connection_id="executor-controller-connection",
        )
        request = make_action_request("controller-capability-1", controller.snapshot())
        issued = controller.issue_action_capability(executor=executor, request=request)
        self.assertEqual(issued.decision, CapabilityIssueDecision.ISSUED)
        consumed = controller.consume_action_capability(
            executor=executor, opaque_token=issued.opaque_token, request=request
        )
        self.assertEqual(consumed.decision, CapabilityConsumeDecision.CONSUMED)
        replay = controller.consume_action_capability(
            executor=executor, opaque_token=issued.opaque_token, request=request
        )
        self.assertEqual(replay.decision, CapabilityConsumeDecision.UNKNOWN_OR_REPLAYED)

    def test_controller_freeze_revokes_action_capabilities(self):
        policy = AllowActionPolicy()
        controller = GuardianController(
            repository=MemoryRepository(),
            authorization=AllowHumanAuth(),
            action_registry=InMemoryActionRuntimeRegistry(),
            shutdown_evidence=CompleteEvidence(),
            shutdown_coordinator=AcceptedShutdown(),
            freeze_coordinator=DeliveredFreeze(),
            resume_coordinator=DeliveredResume(),
            max_queued_actions=4,
            action_authorization_policy=policy,
        )
        self.assertTrue(controller.resume().applied)
        executor = AuthenticatedExecutorConnection(
            principal_id="executor-freeze-role",
            connection_id="executor-freeze-connection",
        )
        request = make_action_request("controller-freeze-capability", controller.snapshot())
        issued = controller.issue_action_capability(executor=executor, request=request)
        self.assertEqual(issued.decision, CapabilityIssueDecision.ISSUED)
        self.assertTrue(controller.freeze().applied)
        denied = controller.consume_action_capability(
            executor=executor, opaque_token=issued.opaque_token, request=request
        )
        self.assertEqual(denied.decision, CapabilityConsumeDecision.ACTION_GATE_CLOSED)


    def test_shutdown_waits_for_reserved_action_then_completes_after_verified_end(self):
        self.assertTrue(self.controller.resume().applied)
        self.request = make_action_request(
            "capability-integration-1", self.controller.snapshot()
        )
        self.assertIsNotNone(self.controller._capability_ledger)
        self.assertTrue(self.controller.action_gate_open)
        issued = self.controller.issue_action_capability(
            executor=self.executor, request=self.request
        )
        self.assertEqual(issued.decision, CapabilityIssueDecision.ISSUED)
        consumed = self.controller.consume_action_capability(
            executor=self.executor,
            opaque_token=issued.opaque_token,
            request=self.request,
        )
        self.assertEqual(consumed.decision, CapabilityConsumeDecision.CONSUMED)
        action_started = self.controller.start_authorized_action(
            executor=self.executor,
            request=self.request,
            state_epoch=consumed.state_epoch,
        )
        self.assertTrue(action_started.applied)

        stale_completion = self.controller.complete_authorized_action(
            executor=self.executor,
            request=self.request,
            state_epoch=consumed.state_epoch,
            runtime_id="previous-guardian-runtime",
        )
        self.assertFalse(stale_completion.applied)
        self.assertEqual(stale_completion.reason_code, "ACTION_COMPLETION_WRONG_RUNTIME")
        self.assertEqual(
            self.action_registry.in_flight_action_ids(),
            frozenset({self.request.request_id}),
        )

        started = self.controller.request_disengage(request_id="action-inflight-disengage")
        self.assertTrue(started.applied)
        blocked = self.controller.verify_shutdown()
        self.assertEqual(blocked.decision.value, "INCOMPLETE")
        self.assertEqual(blocked.reason_code, "IN_FLIGHT_ACTIONS_REMAIN")
        self.assertEqual(
            self.action_registry.in_flight_action_ids(),
            frozenset({self.request.request_id}),
        )

        completed = self.controller.complete_authorized_action(
            executor=self.executor,
            request=self.request,
            state_epoch=consumed.state_epoch,
            runtime_id=consumed.runtime_id,
        )
        self.assertTrue(completed.applied)
        self.assertEqual(completed.reason_code, "ACTION_COMPLETED")
        self.assertEqual(self.action_registry.in_flight_action_ids(), frozenset())

        final = self.controller.verify_shutdown()
        self.assertEqual(final.decision.value, "DISENGAGED")
        self.assertEqual(self.controller.state, GuardianState.DISENGAGED)

    def test_freeze_does_not_erase_inflight_reservation_and_allows_verified_completion(self):
        self.assertTrue(self.controller.resume().applied)
        self.request = make_action_request(
            "capability-integration-1", self.controller.snapshot()
        )
        issued = self.controller.issue_action_capability(
            executor=self.executor, request=self.request
        )
        consumed = self.controller.consume_action_capability(
            executor=self.executor,
            opaque_token=issued.opaque_token,
            request=self.request,
        )
        self.assertEqual(consumed.decision, CapabilityConsumeDecision.CONSUMED)
        action_started = self.controller.start_authorized_action(
            executor=self.executor,
            request=self.request,
            state_epoch=consumed.state_epoch,
        )
        self.assertTrue(action_started.applied)

        frozen = self.controller.freeze()
        self.assertTrue(frozen.applied)
        self.assertFalse(self.controller.action_gate_open)
        self.assertEqual(
            self.action_registry.in_flight_action_ids(),
            frozenset({self.request.request_id}),
        )

        completed = self.controller.complete_authorized_action(
            executor=self.executor,
            request=self.request,
            state_epoch=consumed.state_epoch,
            runtime_id=consumed.runtime_id,
        )
        self.assertTrue(completed.applied)
        self.assertEqual(self.action_registry.in_flight_action_ids(), frozenset())
        self.assertEqual(self.controller.state, GuardianState.FROZEN)

    def test_concurrent_freeze_cannot_overtake_action_start_boundary(self):
        entered = threading.Event()
        release = threading.Event()

        class BlockingStartRegistry(InMemoryActionRuntimeRegistry):
            def start_authorized_action(self, **kwargs):
                entered.set()
                if not release.wait(timeout=3):
                    return ActionStartDecision.ACTION_GATE_CLOSED
                return super().start_authorized_action(**kwargs)

        registry = BlockingStartRegistry()
        policy = AllowActionPolicy()
        repository = MemoryRepository()
        controller = GuardianController(
            repository=repository,
            authorization=AllowHumanAuth(),
            action_registry=registry,
            shutdown_evidence=CompleteEvidence(),
            shutdown_coordinator=AcceptedShutdown(),
            freeze_coordinator=DeliveredFreeze(),
            resume_coordinator=DeliveredResume(),
            max_queued_actions=4,
            action_authorization_policy=policy,
        )
        self.assertTrue(controller.resume().applied)
        race_request = make_action_request("start-freeze-race-request", controller.snapshot())
        issued = controller.issue_action_capability(
            executor=self.executor, request=race_request
        )
        self.assertEqual(issued.decision, CapabilityIssueDecision.ISSUED)
        consumed = controller.consume_action_capability(
            executor=self.executor,
            opaque_token=issued.opaque_token,
            request=race_request,
        )
        self.assertEqual(consumed.decision, CapabilityConsumeDecision.CONSUMED)

        start_results = []
        start_thread = threading.Thread(
            target=lambda: start_results.append(
                controller.start_authorized_action(
                    executor=self.executor,
                    request=race_request,
                    state_epoch=consumed.state_epoch,
                )
            )
        )
        start_thread.start()
        self.assertTrue(entered.wait(timeout=2))

        freeze_results = []
        freeze_thread = threading.Thread(
            target=lambda: freeze_results.append(controller.freeze())
        )
        freeze_thread.start()
        # Guardian holds its state lock across the RESERVED -> STARTED change.
        # FREEZE therefore cannot close the gate between the start check and
        # the registry transition.
        self.assertTrue(freeze_thread.is_alive())
        release.set()
        start_thread.join(timeout=3)
        freeze_thread.join(timeout=3)
        self.assertFalse(start_thread.is_alive())
        self.assertFalse(freeze_thread.is_alive())
        self.assertTrue(start_results[0].applied)
        self.assertTrue(freeze_results[0].applied)
        self.assertEqual(controller.state, GuardianState.FROZEN)
        self.assertEqual(registry.in_flight_action_ids(), frozenset({race_request.request_id}))

        abort = controller.abort_unstarted_action(
            executor=self.executor,
            request=race_request,
            state_epoch=consumed.state_epoch,
        )
        self.assertFalse(abort.applied)
        self.assertEqual(abort.reason_code, "ALREADY_STARTED")

        completed = controller.complete_authorized_action(
            executor=self.executor,
            request=race_request,
            state_epoch=consumed.state_epoch,
            runtime_id=consumed.runtime_id,
        )
        self.assertTrue(completed.applied)
        self.assertEqual(registry.in_flight_action_ids(), frozenset())

    def test_controller_without_action_policy_issues_no_capability(self):
        controller = GuardianController(
            repository=MemoryRepository(),
            authorization=AllowHumanAuth(),
            action_registry=InMemoryActionRuntimeRegistry(),
            shutdown_evidence=CompleteEvidence(),
            shutdown_coordinator=AcceptedShutdown(),
            freeze_coordinator=DeliveredFreeze(),
            resume_coordinator=DeliveredResume(),
            max_queued_actions=4,
        )
        self.assertTrue(controller.resume().applied)
        executor = AuthenticatedExecutorConnection(
            principal_id="executor-no-policy",
            connection_id="executor-no-policy-connection",
        )
        request = ActionRequest(
            request_id="no-policy-request",
            operation_id="files.read",
            canonical_action_digest="1" * 64,
        )
        result = controller.issue_action_capability(executor=executor, request=request)
        self.assertEqual(result.decision, CapabilityIssueDecision.DENIED)

    def test_reserved_action_cannot_complete_until_start_boundary(self):
        self.start_running()
        issued = self.controller.issue_action_capability(
            executor=self.executor, request=self.request
        )
        self.assertEqual(issued.decision, CapabilityIssueDecision.ISSUED)
        consumed = self.controller.consume_action_capability(
            executor=self.executor,
            opaque_token=issued.opaque_token,
            request=self.request,
        )
        self.assertEqual(consumed.decision, CapabilityConsumeDecision.CONSUMED)
        premature = self.controller.complete_authorized_action(
            executor=self.executor, request=self.request, state_epoch=consumed.state_epoch,
            runtime_id=consumed.runtime_id,
        )
        self.assertFalse(premature.applied)
        self.assertEqual(premature.reason_code, "ACTION_COMPLETION_NOT_STARTED")
        self.assertEqual(
            self.action_registry.in_flight_action_ids(), frozenset({self.request.request_id})
        )

        started = self.controller.start_authorized_action(
            executor=self.executor, request=self.request, state_epoch=consumed.state_epoch
        )
        self.assertTrue(started.applied)
        self.assertEqual(started.reason_code, "ACTION_STARTED")
        completed = self.controller.complete_authorized_action(
            executor=self.executor, request=self.request, state_epoch=consumed.state_epoch,
            runtime_id=consumed.runtime_id,
        )
        self.assertTrue(completed.applied)
        self.assertEqual(self.action_registry.in_flight_action_ids(), frozenset())

    def test_resume_waits_for_reserved_action_to_be_aborted(self):
        self.start_running()
        issued = self.controller.issue_action_capability(
            executor=self.executor, request=self.request
        )
        self.assertEqual(issued.decision, CapabilityIssueDecision.ISSUED)
        consumed = self.controller.consume_action_capability(
            executor=self.executor,
            opaque_token=issued.opaque_token,
            request=self.request,
        )
        self.assertEqual(consumed.decision, CapabilityConsumeDecision.CONSUMED)
        self.assertTrue(self.controller.freeze().applied)

        blocked = self.controller.resume()
        self.assertFalse(blocked.applied)
        self.assertEqual(blocked.reason_code, "IN_FLIGHT_ACTIONS_REMAIN")

        aborted = self.controller.abort_unstarted_action(
            executor=self.executor,
            request=self.request,
            state_epoch=consumed.state_epoch,
        )
        self.assertTrue(aborted.applied)
        self.assertTrue(self.controller.resume().applied)

    def test_freeze_before_action_start_allows_only_unstarted_abort(self):
        self.start_running()
        issued = self.controller.issue_action_capability(
            executor=self.executor, request=self.request
        )
        consumed = self.controller.consume_action_capability(
            executor=self.executor, opaque_token=issued.opaque_token, request=self.request
        )
        self.assertEqual(consumed.decision, CapabilityConsumeDecision.CONSUMED)

        frozen = self.controller.freeze()
        self.assertTrue(frozen.applied)
        start = self.controller.start_authorized_action(
            executor=self.executor, request=self.request, state_epoch=consumed.state_epoch
        )
        self.assertFalse(start.applied)
        self.assertEqual(start.reason_code, "ACTION_GATE_CLOSED")

        aborted = self.controller.abort_unstarted_action(
            executor=self.executor, request=self.request, state_epoch=consumed.state_epoch
        )
        self.assertTrue(aborted.applied)
        self.assertEqual(aborted.reason_code, "ACTION_ABORTED")
        self.assertEqual(self.action_registry.in_flight_action_ids(), frozenset())

    def test_freeze_after_action_start_keeps_it_inflight_until_completion(self):
        self.start_running()
        issued = self.controller.issue_action_capability(
            executor=self.executor, request=self.request
        )
        consumed = self.controller.consume_action_capability(
            executor=self.executor, opaque_token=issued.opaque_token, request=self.request
        )
        started = self.controller.start_authorized_action(
            executor=self.executor, request=self.request, state_epoch=consumed.state_epoch
        )
        self.assertTrue(started.applied)

        start = next(
            event for event in self.repository.events
            if event.event_type is AuditEventType.ACTION_START_REQUESTED
        )
        self.assertEqual(start.runtime_id, consumed.runtime_id)
        self.assertEqual(
            start.canonical_action_digest, self.request.canonical_action_digest
        )

        frozen = self.controller.freeze()
        self.assertTrue(frozen.applied)
        abort = self.controller.abort_unstarted_action(
            executor=self.executor, request=self.request, state_epoch=consumed.state_epoch
        )
        self.assertFalse(abort.applied)
        self.assertEqual(abort.reason_code, "ALREADY_STARTED")
        self.assertEqual(
            self.action_registry.in_flight_action_ids(), frozenset({self.request.request_id})
        )

        self.controller.request_disengage(request_id="disengage-started-action")
        blocked = self.controller.verify_shutdown()
        self.assertEqual(blocked.decision, ShutdownDecision.INCOMPLETE)
        self.assertEqual(blocked.reason_code, "IN_FLIGHT_ACTIONS_REMAIN")
        completed = self.controller.complete_authorized_action(
            executor=self.executor, request=self.request, state_epoch=consumed.state_epoch,
            runtime_id=consumed.runtime_id,
        )
        self.assertTrue(completed.applied)
        final = self.controller.verify_shutdown()
        self.assertEqual(final.decision, ShutdownDecision.DISENGAGED)

    def _run_dispatch_through_guardian_lifecycle(
        self, handler, *, freeze_before_start=False, timeout_ms=500, authorization_delay=0.0
    ):
        self.start_running()
        proposal = OperationProposal("files.read", 1, {}, timeout_ms, 64)
        registry = OperationRegistry((OperationSpec(
            operation_id="files.read",
            schema_version=1,
            description="Synthetic lifecycle test",
            risk=OperationRisk.READ_ONLY,
            retry_policy=RetryPolicy.IDEMPOTENT,
            requires_human_approval=False,
            max_timeout_ms=1000,
            max_output_bytes=128,
            parameters=(),
            cancellation=CancellationContract(
                CancellationMode.COOPERATIVE, 1000, CancellationEscalation.NONE,
                ("dispatch_boundary",),
            ),
        ),))
        validated = registry.validate(proposal)
        action = GuardianActionDescription(
            request_id="dispatch-lifecycle-" + str(len(self.repository.events)),
            runtime_id=self.controller.snapshot().runtime_id,
            state_epoch=self.controller.snapshot().epoch,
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
            request_id=action.request_id,
            operation_id=action.operation_id,
            canonical_action_digest=guardian_action_digest(action),
            canonical_action=action,
        )
        issued = self.controller.issue_action_capability(
            executor=self.executor, request=request
        )
        self.assertEqual(issued.decision, CapabilityIssueDecision.ISSUED)
        if freeze_before_start:
            original_start = self.controller.start_authorized_action
            def freeze_then_start(**kwargs):
                self.controller.freeze()
                return original_start(**kwargs)
            self.controller.start_authorized_action = freeze_then_start
        bridge = GuardianDispatchLifecycle(
            controller=self.controller,
            executor=self.executor,
            opaque_token=issued.opaque_token,
            request=request,
        )
        def authorize(validated):
            approved = bridge(validated)
            if authorization_delay:
                time.sleep(authorization_delay)
            return approved

        dispatcher = InProcessDispatcher(
            registry,
            {"files.read": handler},
            authorizer=authorize,
            terminal_observer=bridge.finalize,
            start_callback=bridge.start,
        )
        result = dispatcher.dispatch(proposal)
        self.assertEqual(self.action_registry.in_flight_action_ids(), frozenset())
        self.assertEqual(
            self.controller.state,
            GuardianState.FROZEN if freeze_before_start else GuardianState.RUNNING,
        )
        return result

    def test_authorization_overrun_aborts_reserved_action_before_start(self):
        handler_calls = []
        result = self._run_dispatch_through_guardian_lifecycle(
            lambda context, parameters: handler_calls.append(True) or b"must-not-run",
            timeout_ms=10,
            authorization_delay=0.03,
        )
        self.assertEqual(result.status, DispatchStatus.TIMED_OUT)
        self.assertEqual(handler_calls, [])
        self.assertEqual(self.action_registry.in_flight_action_ids(), frozenset())

    def test_lifecycle_rejects_different_proposal_at_start_and_finalize(self):
        self.start_running()
        validated = ValidatedOperationProposal(
            operation_id="files.read",
            schema_version=1,
            risk=OperationRisk.READ_ONLY,
            retry_policy=RetryPolicy.IDEMPOTENT,
            requires_human_approval=False,
            timeout_ms=1000,
            max_output_bytes=512,
            parameters=(),
            cancellation=CancellationContract(
                CancellationMode.COOPERATIVE, 1000, CancellationEscalation.NONE,
                ("dispatch_boundary",),
            ),
        )
        issued = self.controller.issue_action_capability(
            executor=self.executor, request=self.request
        )
        self.assertEqual(issued.decision, CapabilityIssueDecision.ISSUED)
        bridge = GuardianDispatchLifecycle(
            controller=self.controller,
            executor=self.executor,
            opaque_token=issued.opaque_token,
            request=self.request,
        )
        self.assertTrue(bridge(validated))
        forged = replace(validated, timeout_ms=999)
        self.assertFalse(bridge.start(forged))
        with self.assertRaises(GuardianLifecycleError):
            bridge.finalize(forged)
        self.assertEqual(
            self.action_registry.in_flight_action_ids(),
            frozenset({self.request.request_id}),
        )
        self.assertTrue(bridge.start(validated))
        bridge.finalize(validated)
        self.assertEqual(self.action_registry.in_flight_action_ids(), frozenset())

    def test_dispatch_bridge_completes_guardian_reservation_after_success(self):
        result = self._run_dispatch_through_guardian_lifecycle(
            lambda context, parameters: b"verified-output"
        )
        self.assertEqual(result.status, DispatchStatus.SUCCEEDED)
        self.assertEqual(result.output, b"verified-output")

    def test_dispatch_bridge_aborts_reserved_action_when_freeze_wins_start_race(self):
        handler_calls = []
        result = self._run_dispatch_through_guardian_lifecycle(
            lambda context, parameters: handler_calls.append(True) or b"must-not-run",
            freeze_before_start=True,
        )
        self.assertEqual(result.status, DispatchStatus.DENIED)
        self.assertEqual(handler_calls, [])
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertEqual(self.action_registry.in_flight_action_ids(), frozenset())

    def test_dispatch_bridge_completes_guardian_reservation_after_handler_failure(self):
        def broken(context, parameters):
            raise RuntimeError("synthetic failure")
        result = self._run_dispatch_through_guardian_lifecycle(broken)
        self.assertEqual(result.status, DispatchStatus.HANDLER_FAILED)

if __name__ == "__main__":
    unittest.main()
