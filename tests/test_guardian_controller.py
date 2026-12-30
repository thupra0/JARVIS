import threading
import unittest

from guardian.contracts import (
    ActionRequest,
    ActionStartDecision,
    AuthenticatedExecutorConnection,
    AuditEvent,
    AuditEventType,
    AuthorizationDecision,
    PersistedGuardianState,
    ProcessIdentity,
    QueueDecision,
    ShutdownDecision,
    ShutdownEvidence,
    ShutdownStartDecision,
    FreezeNotificationDecision,
)
from guardian.controller import GuardianController
from guardian.state import GuardianState


DIGEST_A = "a" * 64
DIGEST_B = "b" * 64


class MemoryRepository:
    """Test-only atomic repository. Not a production persistence adapter."""

    def __init__(self, record=None):
        self.record = record
        self.events = []
        self.fail_load = False
        self.fail_commit = False

    def load_state(self):
        if self.fail_load:
            raise OSError("simulated repository read failure")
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
        if self.fail_commit:
            raise OSError("simulated atomic commit failure")
        if self.record is None or self.record.revision != expected_revision:
            raise RuntimeError("revision conflict")
        if new_state.revision != expected_revision + 1:
            raise ValueError("revision must advance exactly once")
        if not isinstance(event, AuditEvent):
            raise TypeError("audit event required")
        self.record = new_state
        self.events.append(event)
        return new_state


class FakeAuthorization:
    def __init__(self):
        self.resume_decision = AuthorizationDecision.APPROVED
        self.disengage_decision = AuthorizationDecision.APPROVED
        self.resume_entered = threading.Event()
        self.resume_release = threading.Event()
        self.block_resume = False
        self.resume_calls = 0
        self.disengage_calls = 0
        self.disengage_entered = threading.Event()
        self.disengage_release = threading.Event()
        self.block_disengage = False

    def verify_resume(self, snapshot, *, recovery_required):
        self.resume_calls += 1
        self.last_recovery_required = recovery_required
        if self.block_resume:
            self.resume_entered.set()
            if not self.resume_release.wait(timeout=3):
                return AuthorizationDecision.DENIED
        return self.resume_decision

    def confirm_disengage(self, snapshot, *, request_id):
        self.disengage_calls += 1
        self.last_disengage_request_id = request_id
        if self.block_disengage:
            self.disengage_entered.set()
            if not self.disengage_release.wait(timeout=3):
                return AuthorizationDecision.DENIED
        return self.disengage_decision


class FakeActionRegistry:
    def __init__(self):
        self.in_flight = frozenset()
        self.fail = False

    def in_flight_action_ids(self):
        if self.fail:
            raise OSError("simulated registry failure")
        return self.in_flight


class FakeFreezeCoordinator:
    def __init__(self):
        self.decision = FreezeNotificationDecision.DELIVERED
        self.fail = False
        self.calls = 0
        self.snapshots = []

    def notify_frozen(self, snapshot):
        self.calls += 1
        self.snapshots.append(snapshot)
        if self.fail:
            raise OSError("simulated FREEZE notifier failure")
        return self.decision

class FakeResumeCoordinator:
    def __init__(self):
        from guardian.contracts import ResumeNotificationDecision
        self.decision = ResumeNotificationDecision.DELIVERED
        self.fail = False
        self.calls = 0
        self.snapshots = []
        self.entered = threading.Event()
        self.release = threading.Event()
        self.block = False

    def notify_resumed(self, snapshot):
        from guardian.contracts import ResumeNotificationDecision
        self.calls += 1
        self.snapshots.append(snapshot)
        if self.block:
            self.entered.set()
            if not self.release.wait(timeout=3):
                return ResumeNotificationDecision.UNAVAILABLE
        if self.fail:
            raise OSError("simulated resume notifier failure")
        return self.decision

class FakeShutdownCoordinator:
    def __init__(self):
        self.decision = ShutdownStartDecision.REQUESTED
        self.fail = False
        self.calls = 0
        self.requests = []

    def begin_graceful_shutdown(self, snapshot, *, request_id):
        self.calls += 1
        self.requests.append((snapshot, request_id))
        if self.fail:
            raise OSError("simulated shutdown coordinator failure")
        return self.decision

class FakeShutdownEvidenceProvider:
    def __init__(self, evidence=None):
        self.evidence = evidence
        self.fail = False
        self.calls = 0

    def collect_evidence(self, snapshot, *, in_flight_action_ids):
        self.calls += 1
        if self.fail:
            raise OSError("simulated verifier failure")
        if callable(self.evidence):
            return self.evidence(snapshot, in_flight_action_ids)
        return self.evidence


def make_record(state=GuardianState.RUNNING, epoch=7, revision=10):
    return PersistedGuardianState(
        state=state,
        epoch=epoch,
        revision=revision,
        runtime_id="runtime-test-001",
    )


def make_evidence(epoch, **overrides):
    values = {
        "captured_epoch": epoch,
        "expected_processes": frozenset(),
        "terminated_processes": frozenset(),
        "unresolved_processes": frozenset(),
        "required_resources": frozenset(),
        "released_resources": frozenset(),
        "unresolved_launch_ids": frozenset(),
        "unresolved_action_ids": frozenset(),
        "launch_gate_closed": True,
        "accepted_launches_reconciled": True,
        "process_creation_coverage_complete": True,
    }
    values.update(overrides)
    return ShutdownEvidence(**values)


class GuardianControllerTests(unittest.TestCase):
    def setUp(self):
        self.repository = MemoryRepository(make_record())
        self.authorization = FakeAuthorization()
        self.action_registry = FakeActionRegistry()
        self.shutdown_provider = FakeShutdownEvidenceProvider()
        self.shutdown_coordinator = FakeShutdownCoordinator()
        self.freeze_coordinator = FakeFreezeCoordinator()
        self.resume_coordinator = FakeResumeCoordinator()
        self.controller = GuardianController(
            repository=self.repository,
            authorization=self.authorization,
            action_registry=self.action_registry,
            shutdown_evidence=self.shutdown_provider,
            shutdown_coordinator=self.shutdown_coordinator,
            freeze_coordinator=self.freeze_coordinator,
            resume_coordinator=self.resume_coordinator,
            max_queued_actions=2,
        )

    def start_running(self):
        # Loading an active persisted runtime always enters FROZEN first.
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        result = self.controller.resume()
        self.assertTrue(result.applied, result.reason_code)
        self.assertEqual(self.controller.state, GuardianState.RUNNING)
        self.assertTrue(self.controller.action_gate_open)
        return result

    def action(self, request_id, operation_id="files.read", digest=DIGEST_A):
        return ActionRequest(
            request_id=request_id,
            operation_id=operation_id,
            canonical_action_digest=digest,
        )

    def test_run_if_current_rejects_capability_reservation_after_freeze_signal(self):
        self.start_running()
        self.controller._emergency_freeze_latch.set()
        snapshot = self.controller.snapshot()
        called = []
        unchanged, result = self.controller.run_if_current(
            snapshot, lambda current: called.append(current)
        )
        self.assertFalse(unchanged)
        self.assertIsNone(result)
        self.assertEqual(called, [])

    def test_action_start_rechecks_freeze_signal_at_final_start_boundary(self):
        self.start_running()
        controller = self.controller
        registry = type(
            "NeverStartRegistry",
            (),
            {
                "called": False,
                "start_authorized_action": lambda self, **kwargs: (
                    setattr(self, "called", True) or ActionStartDecision.STARTED
                ),
            },
        )()
        controller._action_registry = registry

        class FreezeBeforeStartLock:
            def __enter__(self):
                controller._emergency_freeze_latch.set()
                return self

            def __exit__(self, exc_type, exc, traceback):
                return False

        controller._emergency_signal_lock = FreezeBeforeStartLock()
        request = self.action("freeze-races-start")
        result = controller.start_authorized_action(
            executor=AuthenticatedExecutorConnection(
                principal_id="executor-test",
                connection_id="executor-test-connection",
            ),
            request=request,
            state_epoch=controller.snapshot().epoch,
        )
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "ACTION_GATE_CLOSED")
        self.assertFalse(registry.called)
        self.assertIn("freeze-races-start", controller.recovery_pending_action_ids)

    def test_action_gate_property_rechecks_emergency_latch_under_lock(self):
        self.start_running()

        class LatchRaisedBetweenFastPathAndLock:
            def __init__(self):
                self.calls = 0

            def is_set(self):
                self.calls += 1
                return self.calls >= 2

        latch = LatchRaisedBetweenFastPathAndLock()
        self.controller._emergency_freeze_latch = latch
        self.assertFalse(self.controller.action_gate_open)
        self.assertEqual(latch.calls, 2)

    def test_startup_never_restores_running_automatically(self):
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertFalse(self.controller.action_gate_open)
        self.assertTrue(self.controller.snapshot().startup_recovery_required)
        self.assertEqual(self.controller.snapshot().epoch, 8)
        self.assertEqual(self.repository.record.state, GuardianState.FROZEN)
        self.assertEqual(self.repository.record.epoch, 8)
        self.assertEqual(
            self.repository.events[-1].event_type,
            AuditEventType.STARTUP_FAIL_CLOSED,
        )

    def test_epoch_exhaustion_fails_closed_without_invalid_snapshot(self):
        repository = MemoryRepository(
            make_record(state=GuardianState.FROZEN, epoch=0x7FFFFFFFFFFFFFFF, revision=10)
        )
        controller = GuardianController(
            repository=repository,
            authorization=self.authorization,
            action_registry=self.action_registry,
            shutdown_evidence=self.shutdown_provider,
            shutdown_coordinator=self.shutdown_coordinator,
            freeze_coordinator=self.freeze_coordinator,
            resume_coordinator=self.resume_coordinator,
            max_queued_actions=2,
        )
        snapshot = controller.snapshot()
        self.assertEqual(snapshot.epoch, 0x7FFFFFFFFFFFFFFF)
        self.assertEqual(snapshot.state, GuardianState.FROZEN)
        self.assertFalse(snapshot.action_gate_open)
        self.assertFalse(controller.storage_healthy)
        self.assertFalse(controller.resume().applied)

    def test_startup_requires_recovery_authentication(self):
        self.controller.resume()
        self.assertTrue(self.authorization.last_recovery_required)

    def test_missing_state_fails_closed_and_cannot_be_overridden_by_auth(self):
        repository = MemoryRepository(None)
        controller = GuardianController(
            repository=repository,
            authorization=self.authorization,
            action_registry=self.action_registry,
            shutdown_evidence=self.shutdown_provider,
            shutdown_coordinator=self.shutdown_coordinator,
            freeze_coordinator=self.freeze_coordinator,
            resume_coordinator=self.resume_coordinator,
            max_queued_actions=2,
        )
        result = controller.resume()
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "PERSISTENCE_UNAVAILABLE")
        self.assertEqual(controller.state, GuardianState.FROZEN)
        self.assertFalse(controller.action_gate_open)

    def test_unreadable_state_fails_closed(self):
        repository = MemoryRepository(make_record())
        repository.fail_load = True
        controller = GuardianController(
            repository=repository,
            authorization=self.authorization,
            action_registry=self.action_registry,
            shutdown_evidence=self.shutdown_provider,
            shutdown_coordinator=self.shutdown_coordinator,
            freeze_coordinator=self.freeze_coordinator,
            resume_coordinator=self.resume_coordinator,
            max_queued_actions=2,
        )
        self.assertEqual(controller.state, GuardianState.FROZEN)
        self.assertFalse(controller.storage_healthy)
        self.assertEqual(controller.startup_reason, "STATE_UNAVAILABLE_FAIL_CLOSED")

    def test_disengaging_restart_cannot_claim_shutdown_complete(self):
        repository = MemoryRepository(make_record(GuardianState.DISENGAGING, epoch=21))
        provider = FakeShutdownEvidenceProvider(make_evidence(21))
        controller = GuardianController(
            repository=repository,
            authorization=self.authorization,
            action_registry=self.action_registry,
            shutdown_evidence=provider,
            shutdown_coordinator=FakeShutdownCoordinator(),
            freeze_coordinator=FakeFreezeCoordinator(),
            resume_coordinator=FakeResumeCoordinator(),
            max_queued_actions=2,
        )
        result = controller.verify_shutdown()
        self.assertEqual(result.decision, ShutdownDecision.INCOMPLETE)
        self.assertEqual(
            result.reason_code, "INTERRUPTED_SHUTDOWN_RECOVERY_REQUIRED"
        )
        self.assertEqual(provider.calls, 0)
        self.assertEqual(controller.state, GuardianState.DISENGAGING)

    def test_disengaged_restart_remains_terminal(self):
        repository = MemoryRepository(make_record(GuardianState.DISENGAGED, epoch=30))
        controller = GuardianController(
            repository=repository,
            authorization=self.authorization,
            action_registry=self.action_registry,
            shutdown_evidence=self.shutdown_provider,
            shutdown_coordinator=self.shutdown_coordinator,
            freeze_coordinator=self.freeze_coordinator,
            resume_coordinator=self.resume_coordinator,
            max_queued_actions=2,
        )
        self.assertEqual(controller.state, GuardianState.DISENGAGED)
        self.assertFalse(controller.action_gate_open)
        self.assertFalse(controller.resume().applied)

    def test_resume_denial_keeps_gate_closed(self):
        self.authorization.resume_decision = AuthorizationDecision.DENIED
        result = self.controller.resume()
        self.assertFalse(result.applied)
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertFalse(self.controller.action_gate_open)
        self.assertEqual(self.repository.events[-1].event_type, AuditEventType.RESUME_DENIED)

    def test_resume_requires_exact_decision_enum_not_truthy_value(self):
        self.authorization.resume_decision = True
        result = self.controller.resume()
        self.assertFalse(result.applied)
        self.assertEqual(self.controller.state, GuardianState.FROZEN)

    def test_resume_opens_gate_only_after_atomic_persistence(self):
        result = self.controller.resume()
        self.assertTrue(result.applied)
        self.assertEqual(self.controller.state, GuardianState.RUNNING)
        self.assertTrue(self.controller.action_gate_open)
        self.assertTrue(self.controller.resume_notification_ready)
        self.assertEqual(self.repository.record.state, GuardianState.RUNNING)
        self.assertEqual(self.repository.record.epoch, result.snapshot.epoch)
        self.assertEqual(self.repository.events[-1].event_type, AuditEventType.RESUME_COORDINATOR_DELIVERED)

    def test_resume_peer_notification_failure_keeps_local_gate_closed_until_retry(self):
        from guardian.contracts import ResumeNotificationDecision

        self.resume_coordinator.decision = ResumeNotificationDecision.UNAVAILABLE
        result = self.controller.resume()
        self.assertTrue(result.applied)
        self.assertEqual(result.reason_code, "RUNNING_PEER_NOTIFICATION_UNAVAILABLE")
        self.assertEqual(self.controller.state, GuardianState.RUNNING)
        self.assertFalse(self.controller.action_gate_open)
        self.assertFalse(self.controller.resume_notification_ready)

        self.resume_coordinator.decision = ResumeNotificationDecision.DELIVERED
        retried = self.controller.retry_resume_notification()
        self.assertTrue(retried.applied)
        self.assertEqual(retried.reason_code, "RUNNING")
        self.assertTrue(self.controller.resume_notification_ready)
        self.assertTrue(self.controller.action_gate_open)
        self.assertEqual(self.resume_coordinator.calls, 2)

    def test_resume_requires_peer_freeze_acknowledgement_before_human_auth(self):
        from guardian.contracts import FreezeNotificationDecision

        self.freeze_coordinator.decision = FreezeNotificationDecision.UNAVAILABLE
        result = self.controller.resume()
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "FREEZE_PEER_GATE_NOT_CONFIRMED")
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertEqual(self.authorization.resume_calls, 0)
        self.assertFalse(self.controller.action_gate_open)

    def test_freeze_racing_with_resume_notification_cannot_reopen_gate(self):
        self.resume_coordinator.block = True
        results = []
        thread = threading.Thread(target=lambda: results.append(self.controller.resume()))
        thread.start()
        self.assertTrue(self.resume_coordinator.entered.wait(timeout=2))

        frozen = self.controller.freeze()
        self.assertTrue(frozen.applied)
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertFalse(self.controller.action_gate_open)

        self.resume_coordinator.release.set()
        thread.join(timeout=3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0].applied)
        self.assertEqual(results[0].reason_code, "STALE_RESUME_COORDINATOR_RESPONSE")
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertFalse(self.controller.resume_notification_ready)
        self.assertFalse(self.controller.action_gate_open)

    def test_freeze_is_immediate_and_cancels_queued_requests(self):
        self.start_running()
        self.assertEqual(self.controller.enqueue_action(self.action("r1")), QueueDecision.ACCEPTED)
        self.assertEqual(self.controller.enqueue_action(self.action("r2")), QueueDecision.ACCEPTED)

        result = self.controller.freeze()

        self.assertTrue(result.applied)
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertFalse(self.controller.action_gate_open)
        self.assertEqual(set(result.cancelled_request_ids), {"r1", "r2"})
        self.assertEqual(self.controller.queued_actions(), ())
        self.assertEqual(self.repository.record.state, GuardianState.FROZEN)

    def test_pending_nonblocking_freeze_ack_keeps_resume_blocked_until_retry(self):
        self.start_running()
        resume_calls_before = self.authorization.resume_calls
        self.freeze_coordinator.decision = FreezeNotificationDecision.PENDING

        frozen = self.controller.freeze()
        self.assertTrue(frozen.applied)
        self.assertEqual(frozen.reason_code, "FROZEN_COORDINATOR_PENDING")
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertFalse(self.controller.freeze_notification_ready)
        self.assertFalse(self.controller.action_gate_open)

        resume_calls_before_blocked_attempt = self.authorization.resume_calls
        blocked = self.controller.resume()
        self.assertFalse(blocked.applied)
        self.assertEqual(blocked.reason_code, "FREEZE_PEER_GATE_NOT_CONFIRMED")
        self.assertEqual(
            self.authorization.resume_calls, resume_calls_before_blocked_attempt
        )
        self.assertFalse(self.controller.action_gate_open)

        self.freeze_coordinator.decision = FreezeNotificationDecision.DELIVERED
        resumed = self.controller.resume()
        self.assertTrue(resumed.applied, resumed.reason_code)
        self.assertEqual(self.authorization.resume_calls, resume_calls_before + 1)
        self.assertEqual(self.controller.state, GuardianState.RUNNING)
        self.assertTrue(self.controller.action_gate_open)

    def test_repeated_freeze_is_idempotent(self):
        self.start_running()
        first = self.controller.freeze()
        revision = first.snapshot.revision
        epoch = first.snapshot.epoch
        second = self.controller.freeze()
        self.assertTrue(second.applied)
        self.assertEqual(second.reason_code, "ALREADY_FROZEN")
        self.assertEqual(second.snapshot.revision, revision)
        self.assertEqual(second.snapshot.epoch, epoch)

    def test_freeze_stays_closed_when_persistence_fails(self):
        self.start_running()
        self.repository.fail_commit = True
        result = self.controller.freeze()
        self.assertTrue(result.applied)
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertFalse(self.controller.action_gate_open)
        self.assertFalse(self.controller.storage_healthy)
        self.assertEqual(
            result.reason_code, "FROZEN_NOTIFICATION_DELIVERED_AUDIT_FAILED"
        )
        self.assertTrue(self.controller.freeze_notification_ready)
        self.assertFalse(self.controller.storage_healthy)
        self.assertFalse(self.controller.resume().applied)

    def test_queue_is_bounded_and_never_executes_actions(self):
        self.start_running()
        self.assertEqual(self.controller.enqueue_action(self.action("r1")), QueueDecision.ACCEPTED)
        self.assertEqual(self.controller.enqueue_action(self.action("r2")), QueueDecision.ACCEPTED)
        self.assertEqual(self.controller.enqueue_action(self.action("r3")), QueueDecision.FULL)
        self.assertEqual(len(self.controller.queued_actions()), 2)
        self.assertEqual(self.repository.events[-1].event_type, AuditEventType.ACTION_QUEUED)

    def test_duplicate_queued_request_id_is_rejected(self):
        self.start_running()
        self.assertEqual(self.controller.enqueue_action(self.action("same")), QueueDecision.ACCEPTED)
        self.assertEqual(
            self.controller.enqueue_action(self.action("same", "files.write", DIGEST_B)),
            QueueDecision.ALREADY_QUEUED,
        )
        self.assertEqual(len(self.controller.queued_actions()), 1)

    def test_queue_rejects_requests_while_frozen(self):
        result = self.controller.enqueue_action(self.action("r1"))
        self.assertEqual(result, QueueDecision.ACTION_GATE_CLOSED)
        self.assertEqual(self.controller.queued_actions(), ())

    def test_bad_action_digest_is_rejected_before_queueing(self):
        self.start_running()
        with self.assertRaises(ValueError):
            self.action("bad", digest="not-a-digest")

    def test_disengage_requires_guardian_confirmation(self):
        self.start_running()
        self.authorization.disengage_decision = AuthorizationDecision.DENIED
        result = self.controller.request_disengage(request_id="shutdown-1")
        self.assertFalse(result.applied)
        self.assertEqual(self.controller.state, GuardianState.RUNNING)
        self.assertTrue(self.controller.action_gate_open)
        self.assertEqual(
            self.repository.events[-1].event_type,
            AuditEventType.DISENGAGE_CONFIRMATION_DENIED,
        )

    def test_disengage_closes_gate_and_is_irreversible(self):
        self.start_running()
        self.controller.enqueue_action(self.action("queued"))
        result = self.controller.request_disengage(request_id="shutdown-2")
        self.assertTrue(result.applied)
        self.assertEqual(self.controller.state, GuardianState.DISENGAGING)
        self.assertFalse(self.controller.action_gate_open)
        self.assertEqual(result.cancelled_request_ids, ("queued",))
        self.assertFalse(self.controller.resume().applied)
        self.assertFalse(self.controller.freeze().applied)

    def test_disengage_confirmation_exception_fails_closed(self):
        class BrokenAuthorization(FakeAuthorization):
            def confirm_disengage(self, snapshot, *, request_id):
                raise RuntimeError("UI unavailable")

        auth = BrokenAuthorization()
        controller = GuardianController(
            repository=MemoryRepository(make_record()),
            authorization=auth,
            action_registry=self.action_registry,
            shutdown_evidence=self.shutdown_provider,
            shutdown_coordinator=self.shutdown_coordinator,
            freeze_coordinator=self.freeze_coordinator,
            resume_coordinator=self.resume_coordinator,
            max_queued_actions=2,
        )
        controller.resume()
        result = controller.request_disengage(request_id="shutdown-error")
        self.assertFalse(result.applied)
        self.assertEqual(controller.state, GuardianState.RUNNING)

    def test_disengage_persistence_failure_never_reopens_gate(self):
        self.start_running()
        self.repository.fail_commit = True
        result = self.controller.request_disengage(request_id="shutdown-store-fail")
        self.assertTrue(result.applied)
        self.assertEqual(self.controller.state, GuardianState.DISENGAGING)
        self.assertFalse(self.controller.action_gate_open)
        self.assertFalse(self.controller.storage_healthy)

    def test_shutdown_cannot_complete_while_actions_are_in_flight(self):
        self.start_running()
        self.controller.request_disengage(request_id="shutdown-inflight")
        self.action_registry.in_flight = frozenset({"action-1"})
        result = self.controller.verify_shutdown()
        self.assertEqual(result.decision, ShutdownDecision.INCOMPLETE)
        self.assertEqual(result.reason_code, "IN_FLIGHT_ACTIONS_REMAIN")
        self.assertEqual(self.shutdown_provider.calls, 0)
        self.assertEqual(self.controller.state, GuardianState.DISENGAGING)

    def test_shutdown_evidence_provider_failure_is_not_success(self):
        self.start_running()
        self.controller.request_disengage(request_id="shutdown-provider")
        self.shutdown_provider.fail = True
        result = self.controller.verify_shutdown()
        self.assertEqual(result.decision, ShutdownDecision.INCOMPLETE)
        self.assertEqual(result.reason_code, "SHUTDOWN_EVIDENCE_UNAVAILABLE")
        self.assertEqual(self.controller.state, GuardianState.DISENGAGING)

    def test_complete_typed_evidence_is_required_to_enter_disengaged(self):
        self.start_running()
        self.controller.request_disengage(request_id="shutdown-valid")
        epoch = self.controller.snapshot().epoch
        process = ProcessIdentity(1234, 987654321, DIGEST_A)
        self.shutdown_provider.evidence = make_evidence(
            epoch,
            expected_processes=frozenset({process}),
            terminated_processes=frozenset({process}),
            required_resources=frozenset({"audio-session", "provider-session"}),
            released_resources=frozenset({"audio-session", "provider-session"}),
        )

        result = self.controller.verify_shutdown()

        self.assertEqual(result.decision, ShutdownDecision.DISENGAGED)
        self.assertEqual(self.controller.state, GuardianState.DISENGAGED)
        self.assertFalse(self.controller.action_gate_open)
        self.assertEqual(self.repository.events[-1].event_type, AuditEventType.DISENGAGED_VERIFIED)

    def test_stale_shutdown_evidence_cannot_finalize(self):
        self.start_running()
        self.controller.request_disengage(request_id="shutdown-stale")
        epoch = self.controller.snapshot().epoch
        self.shutdown_provider.evidence = make_evidence(epoch - 1)
        result = self.controller.verify_shutdown()
        self.assertEqual(result.decision, ShutdownDecision.INCOMPLETE)
        self.assertEqual(result.reason_code, "SHUTDOWN_EVIDENCE_INCOMPLETE")
        self.assertEqual(self.controller.state, GuardianState.DISENGAGING)

    def test_each_missing_shutdown_predicate_blocks_disengaged(self):
        base = {
            "expected_processes": frozenset(),
            "terminated_processes": frozenset(),
            "unresolved_processes": frozenset(),
            "required_resources": frozenset(),
            "released_resources": frozenset(),
            "unresolved_launch_ids": frozenset(),
            "unresolved_action_ids": frozenset(),
            "launch_gate_closed": True,
            "accepted_launches_reconciled": True,
            "process_creation_coverage_complete": True,
        }
        variations = (
            {"launch_gate_closed": False},
            {"accepted_launches_reconciled": False},
            {"process_creation_coverage_complete": False},
            {"unresolved_launch_ids": frozenset({"launch-1"})},
            {"unresolved_action_ids": frozenset({"action-1"})},
            {"unresolved_processes": frozenset({ProcessIdentity(12, 34, DIGEST_B)})},
            {"required_resources": frozenset({"resource-a"})},
        )
        for variation in variations:
            with self.subTest(variation=variation):
                values = dict(base)
                values.update(variation)
                evidence = make_evidence(5, **values)
                self.assertFalse(evidence.is_complete_for(5))

    def test_shutdown_requires_creation_coverage_and_exact_process_identity(self):
        process = ProcessIdentity(44, 555, DIGEST_A)
        evidence = make_evidence(
            4,
            expected_processes=frozenset({process}),
            terminated_processes=frozenset(),
        )
        self.assertFalse(evidence.is_complete_for(4))
        self.assertFalse(evidence.is_complete_for(5))

    def test_resume_authentication_race_cannot_override_disengage(self):
        self.start_running()
        self.controller.freeze()
        self.authorization.block_resume = True
        results = []

        thread = threading.Thread(target=lambda: results.append(self.controller.resume()))
        thread.start()
        self.assertTrue(self.authorization.resume_entered.wait(timeout=2))

        disengage = self.controller.request_disengage(request_id="race-shutdown")
        self.assertTrue(disengage.applied)
        self.authorization.resume_release.set()
        thread.join(timeout=3)

        self.assertFalse(thread.is_alive())
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0].applied)
        self.assertEqual(results[0].reason_code, "STALE_RESUME_CHALLENGE")
        self.assertEqual(self.controller.state, GuardianState.DISENGAGING)

    def test_invalid_shutdown_request_identifier_is_rejected(self):
        self.start_running()
        with self.assertRaises(ValueError):
            self.controller.request_disengage(request_id="contains spaces")

    def test_shutdown_verifier_cannot_finalize_when_registry_fails(self):
        self.start_running()
        self.controller.request_disengage(request_id="registry-fail")
        self.action_registry.fail = True
        result = self.controller.verify_shutdown()
        self.assertEqual(result.decision, ShutdownDecision.INCOMPLETE)
        self.assertEqual(result.reason_code, "ACTION_REGISTRY_UNAVAILABLE")
        self.assertEqual(self.shutdown_provider.calls, 0)


    def test_queue_commit_failure_does_not_accept_request(self):
        self.start_running()
        self.repository.fail_commit = True
        result = self.controller.enqueue_action(self.action("no-commit"))
        self.assertEqual(result, QueueDecision.STORAGE_UNAVAILABLE)
        self.assertEqual(self.controller.queued_actions(), ())
        self.assertFalse(self.controller.action_gate_open)

    def test_shutdown_final_commit_failure_never_claims_disengaged(self):
        self.start_running()
        self.controller.request_disengage(request_id="shutdown-final-commit")
        epoch = self.controller.snapshot().epoch
        self.shutdown_provider.evidence = make_evidence(epoch)
        self.repository.fail_commit = True
        result = self.controller.verify_shutdown()
        self.assertEqual(result.decision, ShutdownDecision.INCOMPLETE)
        self.assertEqual(
            result.reason_code, "PERSISTENCE_FAILURE_FINALIZING_SHUTDOWN"
        )
        self.assertEqual(self.controller.state, GuardianState.DISENGAGING)
        self.assertFalse(self.controller.action_gate_open)

    def test_shutdown_evidence_must_be_the_typed_contract(self):
        self.start_running()
        self.controller.request_disengage(request_id="shutdown-untyped")
        self.shutdown_provider.evidence = {"looks": "complete"}
        result = self.controller.verify_shutdown()
        self.assertEqual(result.decision, ShutdownDecision.INCOMPLETE)
        self.assertEqual(result.reason_code, "SHUTDOWN_EVIDENCE_INCOMPLETE")
        self.assertEqual(self.controller.state, GuardianState.DISENGAGING)

    def test_shutdown_rechecks_inflight_registry_before_final_commit(self):
        self.start_running()
        self.controller.request_disengage(request_id="shutdown-race")
        epoch = self.controller.snapshot().epoch
        entered = threading.Event()
        release = threading.Event()

        def collect(snapshot, in_flight_action_ids):
            entered.set()
            if not release.wait(timeout=3):
                raise TimeoutError("test verifier timeout")
            return make_evidence(snapshot.epoch)

        self.shutdown_provider.evidence = collect
        results = []
        thread = threading.Thread(
            target=lambda: results.append(self.controller.verify_shutdown())
        )
        thread.start()
        self.assertTrue(entered.wait(timeout=2))
        self.action_registry.in_flight = frozenset({"late-action"})
        release.set()
        thread.join(timeout=3)

        self.assertFalse(thread.is_alive())
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].decision, ShutdownDecision.INCOMPLETE)
        self.assertEqual(
            results[0].reason_code,
            "IN_FLIGHT_ACTIONS_CHANGED_DURING_VERIFICATION",
        )
        self.assertEqual(self.controller.state, GuardianState.DISENGAGING)

    def test_shutdown_evidence_rejects_wrong_member_types(self):
        with self.assertRaises(TypeError):
            make_evidence(1, expected_processes=frozenset({"pid-only"}))
        with self.assertRaises(TypeError):
            make_evidence(1, unresolved_action_ids=frozenset({123}))
        with self.assertRaises(TypeError):
            make_evidence(1, process_creation_coverage_complete=1)


    def test_repeated_freeze_invalidates_disengage_confirmation_from_frozen(self):
        # Establish the already-notified FROZEN state. A subsequent FREEZE is
        # idempotent and does not change the persisted snapshot, but it must
        # still supersede an outstanding DISENGAGE confirmation.
        self.assertTrue(self.controller.freeze().applied)
        self.assertTrue(self.controller.freeze_notification_ready)
        self.authorization.block_disengage = True
        results = []
        thread = threading.Thread(
            target=lambda: results.append(
                self.controller.request_disengage(request_id="frozen-freeze-race")
            )
        )
        thread.start()
        self.assertTrue(self.authorization.disengage_entered.wait(timeout=2))

        repeated_freeze = self.controller.freeze()
        self.assertTrue(repeated_freeze.applied)
        self.assertEqual(repeated_freeze.reason_code, "ALREADY_FROZEN")
        self.authorization.disengage_release.set()
        thread.join(timeout=3)

        self.assertFalse(thread.is_alive())
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0].applied)
        self.assertEqual(
            results[0].reason_code,
            "EMERGENCY_FREEZE_SUPERSEDED_DISENGAGE",
        )
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertFalse(self.controller.action_gate_open)

    def test_freeze_during_disengage_confirmation_invalidates_stale_approval(self):
        self.start_running()
        self.authorization.block_disengage = True
        results = []
        thread = threading.Thread(
            target=lambda: results.append(
                self.controller.request_disengage(request_id="race-freeze")
            )
        )
        thread.start()
        self.assertTrue(self.authorization.disengage_entered.wait(timeout=2))

        frozen = self.controller.freeze()
        self.assertTrue(frozen.applied)
        self.assertEqual(self.controller.state, GuardianState.FROZEN)

        self.authorization.disengage_release.set()
        thread.join(timeout=3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0].applied)
        self.assertEqual(results[0].reason_code, "STALE_DISENGAGE_CONFIRMATION")
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertFalse(self.controller.action_gate_open)

    def test_zero_queue_capacity_disables_action_intake(self):
        controller = GuardianController(
            repository=MemoryRepository(make_record()),
            authorization=self.authorization,
            action_registry=self.action_registry,
            shutdown_evidence=self.shutdown_provider,
            shutdown_coordinator=self.shutdown_coordinator,
            freeze_coordinator=self.freeze_coordinator,
            resume_coordinator=self.resume_coordinator,
            max_queued_actions=0,
        )
        self.assertTrue(controller.resume().applied)
        self.assertEqual(
            controller.enqueue_action(self.action("disabled")),
            QueueDecision.FULL,
        )
        self.assertEqual(controller.queued_actions(), ())

    def test_queue_capacity_cannot_be_configured_above_hard_limit(self):
        with self.assertRaises(ValueError):
            GuardianController(
                repository=MemoryRepository(make_record()),
                authorization=self.authorization,
                action_registry=self.action_registry,
                shutdown_evidence=self.shutdown_provider,
                shutdown_coordinator=self.shutdown_coordinator,
                freeze_coordinator=self.freeze_coordinator,
                resume_coordinator=self.resume_coordinator,
                max_queued_actions=4097,
            )

    def test_queue_capacity_rejects_boolean_value(self):
        with self.assertRaises(ValueError):
            GuardianController(
                repository=MemoryRepository(make_record()),
                authorization=self.authorization,
                action_registry=self.action_registry,
                shutdown_evidence=self.shutdown_provider,
                shutdown_coordinator=self.shutdown_coordinator,
                freeze_coordinator=self.freeze_coordinator,
                resume_coordinator=self.resume_coordinator,
                max_queued_actions=True,
            )

    def test_malformed_repository_record_fails_closed(self):
        class InvalidRepository(MemoryRepository):
            def load_state(self):
                return object()

        controller = GuardianController(
            repository=InvalidRepository(make_record()),
            authorization=self.authorization,
            action_registry=self.action_registry,
            shutdown_evidence=self.shutdown_provider,
            shutdown_coordinator=self.shutdown_coordinator,
            freeze_coordinator=self.freeze_coordinator,
            resume_coordinator=self.resume_coordinator,
            max_queued_actions=2,
        )
        self.assertEqual(controller.state, GuardianState.FROZEN)
        self.assertFalse(controller.storage_healthy)
        self.assertFalse(controller.action_gate_open)


    def test_confirmed_disengage_is_allowed_from_startup_recovery_frozen(self):
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertTrue(self.controller.snapshot().startup_recovery_required)
        result = self.controller.request_disengage(request_id="recovery-shutdown")
        self.assertTrue(result.applied)
        self.assertEqual(self.controller.state, GuardianState.DISENGAGING)
        self.assertFalse(self.controller.action_gate_open)


    def test_disengage_requests_graceful_shutdown_after_gate_closes(self):
        self.start_running()
        result = self.controller.request_disengage(request_id="shutdown-coordinator-1")
        self.assertTrue(result.applied)
        self.assertEqual(result.reason_code, "DISENGAGING_SHUTDOWN_REQUESTED")
        self.assertEqual(self.controller.state, GuardianState.DISENGAGING)
        self.assertEqual(self.shutdown_coordinator.calls, 1)
        snapshot, request_id = self.shutdown_coordinator.requests[0]
        self.assertEqual(snapshot.state, GuardianState.DISENGAGING)
        self.assertFalse(snapshot.action_gate_open)
        self.assertEqual(request_id, "shutdown-coordinator-1")

    def test_shutdown_verification_waits_for_coordinator_acceptance(self):
        self.start_running()
        self.shutdown_coordinator.decision = ShutdownStartDecision.UNAVAILABLE
        started = self.controller.request_disengage(request_id="shutdown-coordinator-offline")
        self.assertTrue(started.applied)
        self.assertEqual(started.reason_code, "DISENGAGING_COORDINATOR_UNAVAILABLE")
        blocked = self.controller.verify_shutdown()
        self.assertEqual(blocked.decision, ShutdownDecision.UNAVAILABLE)
        self.assertEqual(blocked.reason_code, "SHUTDOWN_COORDINATOR_NOT_ACCEPTED")
        self.assertEqual(self.controller.state, GuardianState.DISENGAGING)

    def test_shutdown_notification_can_be_retried_idempotently(self):
        self.start_running()
        self.shutdown_coordinator.decision = ShutdownStartDecision.UNAVAILABLE
        self.controller.request_disengage(request_id="shutdown-retry")
        self.shutdown_coordinator.decision = ShutdownStartDecision.REQUESTED
        retried = self.controller.retry_shutdown_notification()
        self.assertTrue(retried.applied)
        self.assertEqual(retried.reason_code, "DISENGAGING_SHUTDOWN_REQUESTED")
        self.assertEqual(self.shutdown_coordinator.calls, 2)
        epoch = self.controller.snapshot().epoch
        self.shutdown_provider.evidence = make_evidence(epoch)
        final = self.controller.verify_shutdown()
        self.assertEqual(final.decision, ShutdownDecision.DISENGAGED)

    def test_shutdown_coordinator_exception_fails_closed(self):
        self.start_running()
        self.shutdown_coordinator.fail = True
        result = self.controller.request_disengage(request_id="shutdown-coordinator-error")
        self.assertTrue(result.applied)
        self.assertEqual(result.reason_code, "DISENGAGING_COORDINATOR_UNAVAILABLE")
        blocked = self.controller.verify_shutdown()
        self.assertEqual(blocked.reason_code, "SHUTDOWN_COORDINATOR_NOT_ACCEPTED")
        self.assertEqual(self.controller.state, GuardianState.DISENGAGING)

    def test_interrupted_shutdown_cannot_retry_old_coordinator_request(self):
        repository = MemoryRepository(make_record(GuardianState.DISENGAGING, epoch=21))
        coordinator = FakeShutdownCoordinator()
        controller = GuardianController(
            repository=repository,
            authorization=self.authorization,
            action_registry=self.action_registry,
            shutdown_evidence=self.shutdown_provider,
            shutdown_coordinator=coordinator,
            freeze_coordinator=FakeFreezeCoordinator(),
            resume_coordinator=FakeResumeCoordinator(),
            max_queued_actions=2,
        )
        result = controller.retry_shutdown_notification()
        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "INTERRUPTED_SHUTDOWN_NOTIFICATION_CANNOT_BE_REPLAYED")
        self.assertEqual(coordinator.calls, 0)

    def test_freeze_notifies_other_components_after_local_gate_closes(self):
        self.start_running()
        result = self.controller.freeze()
        self.assertTrue(result.applied)
        self.assertEqual(result.reason_code, "FROZEN_NOTIFICATION_DELIVERED")
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertFalse(self.controller.action_gate_open)
        self.assertTrue(self.controller.freeze_notification_ready)
        self.assertEqual(self.freeze_coordinator.calls, 2)
        self.assertEqual(self.freeze_coordinator.snapshots[-1].state, GuardianState.FROZEN)
        self.assertFalse(self.freeze_coordinator.snapshots[-1].action_gate_open)

    def test_freeze_notification_failure_keeps_gate_closed_and_can_retry(self):
        self.start_running()
        self.freeze_coordinator.decision = FreezeNotificationDecision.UNAVAILABLE
        first = self.controller.freeze()
        self.assertTrue(first.applied)
        self.assertEqual(first.reason_code, "FROZEN_COORDINATOR_UNAVAILABLE")
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertFalse(self.controller.action_gate_open)
        self.assertFalse(self.controller.freeze_notification_ready)

        self.freeze_coordinator.decision = FreezeNotificationDecision.DELIVERED
        retried = self.controller.retry_freeze_notification()
        self.assertTrue(retried.applied)
        self.assertEqual(retried.reason_code, "FROZEN_NOTIFICATION_DELIVERED")
        self.assertTrue(self.controller.freeze_notification_ready)
        self.assertEqual(self.freeze_coordinator.calls, 3)

    def test_freeze_notifier_exception_fails_closed(self):
        self.start_running()
        self.freeze_coordinator.fail = True
        result = self.controller.freeze()
        self.assertTrue(result.applied)
        self.assertEqual(result.reason_code, "FROZEN_COORDINATOR_UNAVAILABLE")
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertFalse(self.controller.action_gate_open)

    def test_startup_frozen_gate_can_be_notified_before_components_start(self):
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        result = self.controller.freeze()
        self.assertTrue(result.applied)
        self.assertEqual(result.reason_code, "FROZEN_NOTIFICATION_DELIVERED")
        self.assertEqual(self.freeze_coordinator.calls, 1)

    def test_freeze_does_not_claim_inflight_action_cancelled(self):
        self.start_running()
        self.action_registry.in_flight = frozenset({"already-running"})
        result = self.controller.freeze()
        self.assertTrue(result.applied)
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertEqual(self.action_registry.in_flight, frozenset({"already-running"}))
        self.assertEqual(self.freeze_coordinator.calls, 2)
    def test_signal_only_emergency_freeze_does_not_wait_for_state_lock_or_persist(self):
        self.start_running()
        record_before = self.repository.record
        event_count_before = len(self.repository.events)
        notification_count_before = self.freeze_coordinator.calls
        completed = threading.Event()
        errors = []

        self.controller._lock.acquire()
        def signal_only():
            try:
                self.controller.signal_emergency_freeze()
            except Exception as exc:
                errors.append(exc)
            finally:
                completed.set()

        thread = threading.Thread(target=signal_only)
        try:
            thread.start()
            self.assertTrue(completed.wait(timeout=1))
            self.assertTrue(self.controller._emergency_freeze_latch.is_set())
        finally:
            self.controller._lock.release()
        thread.join(timeout=1)

        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(self.controller.state, GuardianState.RUNNING)
        self.assertIs(self.repository.record, record_before)
        self.assertEqual(len(self.repository.events), event_count_before)
        self.assertEqual(self.freeze_coordinator.calls, notification_count_before)
        self.assertFalse(self.controller.action_gate_open)

        persisted_freeze = self.controller.freeze()
        self.assertTrue(persisted_freeze.applied, persisted_freeze.reason_code)
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertFalse(self.controller.action_gate_open)

    def test_resume_refuses_while_signal_only_emergency_freeze_is_pending(self):
        record_before = self.repository.record
        self.controller.signal_emergency_freeze()

        result = self.controller.resume()

        self.assertFalse(result.applied)
        self.assertEqual(result.reason_code, "EMERGENCY_FREEZE_PENDING")
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertIs(self.repository.record, record_before)
        self.assertEqual(self.authorization.resume_calls, 0)
        self.assertEqual(self.resume_coordinator.calls, 0)
        self.assertTrue(self.controller._emergency_freeze_latch.is_set())

    def test_emergency_freeze_latch_closes_gate_without_waiting_for_state_lock(self):
        self.start_running()
        self.controller._lock.acquire()
        results = []
        thread = threading.Thread(target=lambda: results.append(self.controller.freeze()))
        try:
            thread.start()
            self.assertTrue(self.controller._emergency_freeze_latch.wait(timeout=2))
            # The state lock is deliberately held. The public gate query must
            # still return immediately and deny new action starts.
            self.assertFalse(self.controller.action_gate_open)
        finally:
            self.controller._lock.release()
        thread.join(timeout=3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(results), 1)
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertFalse(self.controller.action_gate_open)


    def test_completed_freeze_latch_does_not_block_explicit_resume(self):
        self.start_running()
        frozen = self.controller.freeze()
        self.assertTrue(frozen.applied)
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertFalse(self.controller._emergency_freeze_latch.is_set())
        resumed = self.controller.resume()
        self.assertTrue(resumed.applied, resumed.reason_code)
        self.assertEqual(self.controller.state, GuardianState.RUNNING)
        self.assertTrue(self.controller.action_gate_open)


    def test_freeze_during_resume_authentication_invalidates_approval(self):
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.authorization.block_resume = True
        results = []
        thread = threading.Thread(target=lambda: results.append(self.controller.resume()))
        thread.start()
        self.assertTrue(self.authorization.resume_entered.wait(timeout=2))

        # A FREEZE request while RESUME authentication is outstanding must
        # invalidate that challenge even though the persisted state is FROZEN.
        frozen = self.controller.freeze()
        self.assertTrue(frozen.applied)
        self.authorization.resume_release.set()
        thread.join(timeout=3)

        self.assertFalse(thread.is_alive())
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0].applied)
        self.assertEqual(
            results[0].reason_code, "EMERGENCY_FREEZE_SUPERSEDED_RESUME"
        )
        self.assertEqual(self.controller.state, GuardianState.FROZEN)
        self.assertFalse(self.controller.action_gate_open)


if __name__ == "__main__":
    unittest.main()
