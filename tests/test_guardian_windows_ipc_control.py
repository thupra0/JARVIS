import queue
import threading
import time
import unittest

from guardian.contracts import (
    FreezeNotificationDecision,
    GuardianSnapshot,
    ResumeNotificationDecision,
    ShutdownStartDecision,
)
from guardian.ipc_control import (
    GuardianControlMessage,
    GuardianControlType,
    make_guardian_control_ack,
    parse_guardian_control_message,
)
from guardian.state import GuardianState
from guardian.windows_ipc_control import GuardianIpcControlCoordinator
from ipc.multiplexer import AuthenticatedMessageMultiplexer


class _FakeMultiplexer:
    def __init__(self, *, accepted=True, response_mutator=None):
        self.closed = False
        self.accepted = accepted
        self.response_mutator = response_mutator
        self.calls = []

    def close(self):
        self.closed = True

    def request(self, message, *, expected_response_type, timeout_ms):
        request = parse_guardian_control_message(message)
        self.calls.append((request, expected_response_type, timeout_ms))
        ack = make_guardian_control_ack(
            request,
            accepted=self.accepted,
            reason_code="ACKNOWLEDGED" if self.accepted else "PEER_REJECTED",
        )
        response = ack.to_wire()
        return self.response_mutator(response) if self.response_mutator else response


def _snapshot(state=GuardianState.FROZEN, epoch=4):
    return GuardianSnapshot(
        state=state,
        epoch=epoch,
        revision=7,
        runtime_id="runtime-jarvis-1",
        action_gate_open=False,
        startup_recovery_required=False,
        interrupted_shutdown=False,
        queued_request_ids=(),
    )


class ShutdownDeliveryTests(unittest.TestCase):
    def test_longest_controller_request_id_is_delivered(self):
        mux = _FakeMultiplexer()
        coordinator = GuardianIpcControlCoordinator()
        coordinator.attach(mux)
        self.assertIs(
            coordinator.begin_graceful_shutdown(
                _snapshot(GuardianState.DISENGAGING, 4), request_id="x" * 128
            ),
            ShutdownStartDecision.REQUESTED,
        )

    def test_retry_after_refusal_reaches_the_peer_on_the_same_session(self):
        received = queue.Queue()
        requests = []

        class Peer:
            def send_message(self, message, *, timeout_ms):
                request = parse_guardian_control_message(message)
                requests.append(request)
                accepted = len(requests) > 1
                received.put(make_guardian_control_ack(
                    request,
                    accepted=accepted,
                    reason_code="ACKNOWLEDGED" if accepted else "PEER_BUSY",
                ).to_wire())

            def receive_message(self, *, timeout_ms):
                message = received.get(timeout=timeout_ms / 1000)
                if message is None:
                    raise OSError("closed")
                return message

            def close(self):
                received.put(None)

        mux = AuthenticatedMessageMultiplexer(
            Peer(),
            inbound_handler=lambda message: message,
            response_types={"CONTROL_SHUTDOWN": {"CONTROL_SHUTDOWN_ACK"}},
        )
        self.addCleanup(mux.close)
        coordinator = GuardianIpcControlCoordinator()
        coordinator.attach(mux)
        snapshot = _snapshot(GuardianState.DISENGAGING, 4)

        first = coordinator.begin_graceful_shutdown(snapshot, request_id="owner-1")
        second = coordinator.begin_graceful_shutdown(snapshot, request_id="owner-1")

        self.assertIs(first, ShutdownStartDecision.UNAVAILABLE)
        self.assertIs(second, ShutdownStartDecision.REQUESTED)
        self.assertEqual(len(requests), 2)


class GuardianIpcControlCoordinatorTests(unittest.TestCase):
    def test_freeze_uses_authenticated_duplex_request_and_exact_ack(self):
        mux = _FakeMultiplexer()
        coordinator = GuardianIpcControlCoordinator(timeout_ms=300)
        coordinator.attach(mux)
        self.assertIs(
            coordinator.notify_frozen(_snapshot()),
            FreezeNotificationDecision.PENDING,
        )
        deadline = time.monotonic() + 1
        while coordinator.notify_frozen(_snapshot()) is FreezeNotificationDecision.PENDING and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertIs(
            coordinator.notify_frozen(_snapshot()),
            FreezeNotificationDecision.DELIVERED,
        )
        request, response_type, timeout = mux.calls[0]
        self.assertIs(request.message_type, GuardianControlType.FREEZE)
        self.assertEqual(request.runtime_id, "runtime-jarvis-1")
        self.assertEqual(request.epoch, 4)
        self.assertEqual(response_type, "CONTROL_FREEZE_ACK")
        self.assertEqual(timeout, 300)

    def test_emergency_freeze_notification_never_waits_for_peer_ack(self):
        class SlowMultiplexer:
            closed = False
            def __init__(self):
                self.entered = threading.Event()
                self.release = threading.Event()
                self.calls = 0
            def request(self, message, *, expected_response_type, timeout_ms):
                request = parse_guardian_control_message(message)
                self.calls += 1
                self.entered.set()
                self.release.wait(2)
                return make_guardian_control_ack(
                    request, accepted=True, reason_code="ACKNOWLEDGED"
                ).to_wire()

        mux = SlowMultiplexer()
        coordinator = GuardianIpcControlCoordinator(timeout_ms=2000)
        coordinator.attach(mux)
        started = time.monotonic()
        decision = coordinator.notify_frozen(_snapshot())
        elapsed = time.monotonic() - started
        self.assertIs(decision, FreezeNotificationDecision.PENDING)
        self.assertLess(elapsed, 0.5)
        self.assertTrue(mux.entered.wait(1))
        self.assertFalse(coordinator.action_gate_ready)
        mux.release.set()
        deadline = time.monotonic() + 1
        while coordinator.notify_frozen(_snapshot()) is FreezeNotificationDecision.PENDING and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertIs(
            coordinator.notify_frozen(_snapshot()),
            FreezeNotificationDecision.DELIVERED,
        )
        self.assertFalse(coordinator.action_gate_ready)

    def test_pending_freeze_ack_cannot_be_mistaken_for_newer_epoch_ack(self):
        class FirstFreezeBlockedMultiplexer:
            closed = False
            def __init__(self):
                self.calls = []
                self.first_entered = threading.Event()
                self.release_first = threading.Event()
            def request(self, message, *, expected_response_type, timeout_ms):
                request = parse_guardian_control_message(message)
                self.calls.append(request)
                if len(self.calls) == 1:
                    self.first_entered.set()
                    self.release_first.wait(1)
                return make_guardian_control_ack(
                    request, accepted=True, reason_code="ACKNOWLEDGED"
                ).to_wire()

        mux = FirstFreezeBlockedMultiplexer()
        coordinator = GuardianIpcControlCoordinator()
        coordinator.attach(mux)
        old_snapshot = _snapshot(epoch=4)
        new_snapshot = _snapshot(epoch=5)
        self.assertIs(
            coordinator.notify_frozen(old_snapshot),
            FreezeNotificationDecision.PENDING,
        )
        self.assertTrue(mux.first_entered.wait(1))
        self.assertIs(
            coordinator.notify_frozen(new_snapshot),
            FreezeNotificationDecision.PENDING,
        )
        mux.release_first.set()
        deadline = time.monotonic() + 1
        while coordinator._freeze_pending is not None and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertEqual(coordinator._peer_epoch, 5)
        self.assertEqual(coordinator._peer_state, "FROZEN")
        self.assertEqual(len(mux.calls), 2)
        self.assertIs(
            coordinator.notify_frozen(new_snapshot),
            FreezeNotificationDecision.DELIVERED,
        )

    def test_resume_binds_prior_frozen_epoch_and_new_epoch(self):
        mux = _FakeMultiplexer()
        coordinator = GuardianIpcControlCoordinator()
        coordinator.attach(mux)
        self.assertIs(
            coordinator.notify_resumed(_snapshot(GuardianState.RUNNING, 5)),
            ResumeNotificationDecision.DELIVERED,
        )
        self.assertEqual(len(mux.calls), 2)
        sync_freeze = mux.calls[0][0]
        resume = mux.calls[1][0]
        self.assertIs(sync_freeze.message_type, GuardianControlType.FREEZE)
        self.assertEqual(sync_freeze.epoch, 4)
        self.assertIs(resume.message_type, GuardianControlType.RESUME)
        self.assertEqual(resume.epoch, 5)
        self.assertEqual(resume.body["prior_frozen_epoch"], 4)
        self.assertTrue(coordinator.action_gate_ready)
        self.assertIs(
            coordinator.notify_resumed(_snapshot(GuardianState.RUNNING, 5)),
            ResumeNotificationDecision.DELIVERED,
        )
        self.assertEqual(len(mux.calls), 2)

    def test_newer_freeze_invalidates_inflight_resume_ack(self):
        class BlockingResumeMultiplexer:
            closed = False
            def __init__(self):
                self.resume_entered = threading.Event()
                self.release_resume = threading.Event()
                self.calls = []
            def request(self, message, *, expected_response_type, timeout_ms):
                request = parse_guardian_control_message(message)
                self.calls.append(request)
                if expected_response_type == "CONTROL_RESUME_ACK":
                    self.resume_entered.set()
                    self.release_resume.wait(1)
                return make_guardian_control_ack(
                    request, accepted=True, reason_code="ACKNOWLEDGED"
                ).to_wire()

        mux = BlockingResumeMultiplexer()
        coordinator = GuardianIpcControlCoordinator()
        coordinator.attach(mux)
        self.assertIs(
            coordinator.notify_frozen(_snapshot(epoch=4)),
            FreezeNotificationDecision.PENDING,
        )
        deadline = time.monotonic() + 1
        while coordinator.notify_frozen(_snapshot(epoch=4)) is FreezeNotificationDecision.PENDING and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertIs(
            coordinator.notify_frozen(_snapshot(epoch=4)),
            FreezeNotificationDecision.DELIVERED,
        )

        results = []
        worker = threading.Thread(
            target=lambda: results.append(
                coordinator.notify_resumed(_snapshot(GuardianState.RUNNING, 5))
            )
        )
        worker.start()
        self.assertTrue(mux.resume_entered.wait(1))
        self.assertIs(
            coordinator.notify_frozen(_snapshot(epoch=6)),
            FreezeNotificationDecision.PENDING,
        )
        mux.release_resume.set()
        worker.join(1)
        self.assertFalse(worker.is_alive())
        self.assertEqual(results, [ResumeNotificationDecision.UNAVAILABLE])
        deadline = time.monotonic() + 1
        while coordinator._freeze_pending is not None and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertEqual(coordinator._peer_state, "FROZEN")
        self.assertEqual(coordinator._peer_epoch, 6)
        self.assertFalse(coordinator.action_gate_ready)

    def test_shutdown_invalidates_inflight_resume_ack(self):
        class BlockingResumeMultiplexer:
            closed = False
            def __init__(self):
                self.resume_entered = threading.Event()
                self.release_resume = threading.Event()
            def request(self, message, *, expected_response_type, timeout_ms):
                request = parse_guardian_control_message(message)
                if expected_response_type == "CONTROL_RESUME_ACK":
                    self.resume_entered.set()
                    self.release_resume.wait(1)
                return make_guardian_control_ack(
                    request, accepted=True, reason_code="ACKNOWLEDGED"
                ).to_wire()

        mux = BlockingResumeMultiplexer()
        coordinator = GuardianIpcControlCoordinator()
        coordinator.attach(mux)
        self.assertIs(
            coordinator.notify_frozen(_snapshot(epoch=4)),
            FreezeNotificationDecision.PENDING,
        )
        deadline = time.monotonic() + 1
        while coordinator.notify_frozen(_snapshot(epoch=4)) is FreezeNotificationDecision.PENDING and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertIs(
            coordinator.notify_frozen(_snapshot(epoch=4)),
            FreezeNotificationDecision.DELIVERED,
        )

        results = []
        worker = threading.Thread(
            target=lambda: results.append(
                coordinator.notify_resumed(_snapshot(GuardianState.RUNNING, 5))
            )
        )
        worker.start()
        self.assertTrue(mux.resume_entered.wait(1))
        shutdown = coordinator.begin_graceful_shutdown(
            _snapshot(GuardianState.DISENGAGING, 6),
            request_id="shutdown-during-resume",
        )
        self.assertIs(shutdown, ShutdownStartDecision.REQUESTED)
        mux.release_resume.set()
        worker.join(1)
        self.assertFalse(worker.is_alive())
        self.assertEqual(results, [ResumeNotificationDecision.UNAVAILABLE])
        self.assertEqual(coordinator._peer_state, "DISENGAGED")
        self.assertFalse(coordinator.action_gate_ready)

    def test_shutdown_ack_is_only_request_acceptance(self):
        mux = _FakeMultiplexer()
        coordinator = GuardianIpcControlCoordinator()
        coordinator.attach(mux)
        self.assertIs(
            coordinator.begin_graceful_shutdown(_snapshot(GuardianState.DISENGAGING, 4), request_id="owner-confirmed-9"),
            ShutdownStartDecision.REQUESTED,
        )
        request = mux.calls[0][0]
        self.assertIs(request.message_type, GuardianControlType.SHUTDOWN)
        self.assertRegex(request.request_id, r"^shutdown:[0-9a-f]{32}$")
        # The adapter reports REQUESTED, never process termination evidence.
        calls_before_resume = len(mux.calls)
        self.assertIs(
            coordinator.notify_resumed(_snapshot(GuardianState.RUNNING, 5)),
            ResumeNotificationDecision.UNAVAILABLE,
        )
        self.assertEqual(len(mux.calls), calls_before_resume)
        self.assertIs(
            coordinator.notify_frozen(_snapshot(GuardianState.FROZEN, 4)),
            FreezeNotificationDecision.UNAVAILABLE,
        )
        self.assertEqual(len(mux.calls), calls_before_resume)

    def test_missing_closed_or_rejecting_peer_fails_closed(self):
        coordinator = GuardianIpcControlCoordinator()
        self.assertIs(
            coordinator.notify_frozen(_snapshot()),
            FreezeNotificationDecision.UNAVAILABLE,
        )
        mux = _FakeMultiplexer(accepted=False)
        coordinator.attach(mux)
        self.assertIs(
            coordinator.notify_frozen(_snapshot()),
            FreezeNotificationDecision.PENDING,
        )
        deadline = time.monotonic() + 1
        while coordinator._freeze_pending is not None and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertIsNone(coordinator._freeze_pending)
        self.assertIs(
            coordinator.notify_frozen(_snapshot()),
            FreezeNotificationDecision.UNAVAILABLE,
        )
        self.assertFalse(coordinator.action_gate_ready)
        coordinator.detach(mux)
        self.assertIs(
            coordinator.notify_resumed(_snapshot(GuardianState.RUNNING, 5)),
            ResumeNotificationDecision.UNAVAILABLE,
        )

    def test_malformed_control_ack_retires_authenticated_session(self):
        mux = _FakeMultiplexer(
            response_mutator=lambda response: {
                **response,
                "body": {**response["body"], "accepted": "yes"},
            }
        )
        coordinator = GuardianIpcControlCoordinator()
        coordinator.attach(mux)
        self.assertIs(
            coordinator.notify_frozen(_snapshot()),
            FreezeNotificationDecision.PENDING,
        )
        deadline = time.monotonic() + 1
        while not mux.closed and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertTrue(mux.closed)
        deadline = time.monotonic() + 1
        while coordinator._freeze_pending is not None and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertIsNone(coordinator._freeze_pending)
        self.assertFalse(coordinator.action_gate_ready)

    def test_misbound_control_ack_retires_authenticated_session(self):
        mux = _FakeMultiplexer(
            response_mutator=lambda response: {
                **response,
                "request_id": "different-request",
            }
        )
        coordinator = GuardianIpcControlCoordinator()
        coordinator.attach(mux)
        self.assertIs(
            coordinator.notify_frozen(_snapshot()),
            FreezeNotificationDecision.PENDING,
        )
        deadline = time.monotonic() + 1
        while not mux.closed and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertTrue(mux.closed)
        deadline = time.monotonic() + 1
        while coordinator._freeze_pending is not None and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertIsNone(coordinator._freeze_pending)
        self.assertFalse(coordinator.action_gate_ready)

    def test_well_formed_negative_ack_keeps_gate_closed_without_protocol_teardown(self):
        mux = _FakeMultiplexer(accepted=False)
        coordinator = GuardianIpcControlCoordinator()
        coordinator.attach(mux)
        self.assertIs(
            coordinator.notify_frozen(_snapshot()),
            FreezeNotificationDecision.PENDING,
        )
        deadline = time.monotonic() + 1
        while coordinator._freeze_pending is not None and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertIsNone(coordinator._freeze_pending)
        self.assertFalse(mux.closed)
        self.assertFalse(coordinator.action_gate_ready)

    def test_detach_does_not_detach_a_replacement_session(self):
        coordinator = GuardianIpcControlCoordinator()
        first, second = _FakeMultiplexer(), _FakeMultiplexer()
        coordinator.attach(first)
        coordinator.detach(second)
        self.assertIs(
            coordinator.notify_frozen(_snapshot()),
            FreezeNotificationDecision.PENDING,
        )
        deadline = time.monotonic() + 1
        while coordinator.notify_frozen(_snapshot()) is FreezeNotificationDecision.PENDING and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertIs(
            coordinator.notify_frozen(_snapshot()),
            FreezeNotificationDecision.DELIVERED,
        )
        with self.assertRaises(RuntimeError):
            coordinator.attach(second)
        coordinator.detach(first)
        coordinator.attach(second)

    def test_late_freeze_ack_cannot_regress_a_newer_successful_resume(self):
        class BlockingFirstFreezeMultiplexer:
            closed = False
            def __init__(self):
                self.freeze_calls = 0
                self.first_freeze_entered = threading.Event()
                self.release_first_freeze = threading.Event()
            def request(self, message, *, expected_response_type, timeout_ms):
                request = parse_guardian_control_message(message)
                if expected_response_type == "CONTROL_FREEZE_ACK":
                    self.freeze_calls += 1
                    if self.freeze_calls == 1:
                        self.first_freeze_entered.set()
                        self.release_first_freeze.wait(1)
                return make_guardian_control_ack(
                    request, accepted=True, reason_code="ACKNOWLEDGED"
                ).to_wire()

        coordinator = GuardianIpcControlCoordinator()
        mux = BlockingFirstFreezeMultiplexer()
        coordinator.attach(mux)
        self.assertIs(
            coordinator.notify_frozen(_snapshot()),
            FreezeNotificationDecision.PENDING,
        )
        self.assertTrue(mux.first_freeze_entered.wait(1))
        self.assertIs(
            coordinator.notify_resumed(_snapshot(GuardianState.RUNNING, 5)),
            ResumeNotificationDecision.DELIVERED,
        )
        self.assertTrue(coordinator.action_gate_ready)
        mux.release_first_freeze.set()
        deadline = time.monotonic() + 1
        while coordinator._freeze_pending is not None and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertTrue(coordinator.action_gate_ready)
        self.assertEqual(coordinator._peer_state, "RUNNING")
        self.assertEqual(coordinator._peer_epoch, 5)

    def test_resume_supports_maximum_length_runtime_identifier(self):
        mux = _FakeMultiplexer()
        coordinator = GuardianIpcControlCoordinator()
        coordinator.attach(mux)
        snapshot = GuardianSnapshot(
            state=GuardianState.RUNNING,
            epoch=5,
            revision=9,
            runtime_id="r" * 128,
            action_gate_open=True,
            startup_recovery_required=False,
            interrupted_shutdown=False,
            queued_request_ids=(),
        )
        self.assertIs(
            coordinator.notify_resumed(snapshot),
            ResumeNotificationDecision.DELIVERED,
        )
        resume = next(
            call[0] for call in mux.calls
            if call[0].message_type is GuardianControlType.RESUME
        )
        self.assertLessEqual(len(resume.request_id), 128)
        self.assertEqual(resume.runtime_id, "r" * 128)

    def test_late_resume_ack_from_detached_session_cannot_open_replacement(self):
        class BlockingResumeMultiplexer:
            closed = False
            def __init__(self):
                self.resume_entered = threading.Event()
                self.release_resume = threading.Event()
                self.calls = []
            def request(self, message, *, expected_response_type, timeout_ms):
                request = parse_guardian_control_message(message)
                self.calls.append(request)
                if expected_response_type == "CONTROL_RESUME_ACK":
                    self.resume_entered.set()
                    self.release_resume.wait(1)
                return make_guardian_control_ack(
                    request, accepted=True, reason_code="ACKNOWLEDGED"
                ).to_wire()

        coordinator = GuardianIpcControlCoordinator()
        old_session = BlockingResumeMultiplexer()
        replacement = _FakeMultiplexer()
        coordinator.attach(old_session)
        results = []
        thread = threading.Thread(
            target=lambda: results.append(
                coordinator.notify_resumed(_snapshot(GuardianState.RUNNING, 5))
            )
        )
        thread.start()
        self.assertTrue(old_session.resume_entered.wait(1))
        coordinator.detach(old_session)
        coordinator.attach(replacement)
        old_session.release_resume.set()
        thread.join(1)
        self.assertFalse(thread.is_alive())
        self.assertEqual(results, [ResumeNotificationDecision.UNAVAILABLE])
        self.assertFalse(coordinator.action_gate_ready)
        self.assertEqual(replacement.calls, [])

    def test_late_shutdown_ack_from_detached_session_cannot_mark_replacement(self):
        class BlockingShutdownMultiplexer:
            closed = False
            def __init__(self):
                self.shutdown_entered = threading.Event()
                self.release_shutdown = threading.Event()
            def request(self, message, *, expected_response_type, timeout_ms):
                request = parse_guardian_control_message(message)
                if expected_response_type == "CONTROL_SHUTDOWN_ACK":
                    self.shutdown_entered.set()
                    self.release_shutdown.wait(1)
                return make_guardian_control_ack(
                    request, accepted=True, reason_code="ACKNOWLEDGED"
                ).to_wire()

        coordinator = GuardianIpcControlCoordinator()
        old_session = BlockingShutdownMultiplexer()
        replacement = _FakeMultiplexer()
        coordinator.attach(old_session)
        results = []
        thread = threading.Thread(
            target=lambda: results.append(
                coordinator.begin_graceful_shutdown(
                    _snapshot(GuardianState.DISENGAGING, 4), request_id="old-session-shutdown"
                )
            )
        )
        thread.start()
        self.assertTrue(old_session.shutdown_entered.wait(1))
        coordinator.detach(old_session)
        coordinator.attach(replacement)
        old_session.release_shutdown.set()
        thread.join(1)
        self.assertFalse(thread.is_alive())
        self.assertEqual(results, [ShutdownStartDecision.UNAVAILABLE])
        self.assertFalse(coordinator.action_gate_ready)
        self.assertEqual(replacement.calls, [])
        self.assertEqual(coordinator._peer_state, "UNKNOWN")

    def test_closed_authenticated_session_immediately_closes_action_gate(self):
        mux = _FakeMultiplexer()
        coordinator = GuardianIpcControlCoordinator()
        coordinator.attach(mux)
        self.assertIs(
            coordinator.notify_resumed(_snapshot(GuardianState.RUNNING, 5)),
            ResumeNotificationDecision.DELIVERED,
        )
        self.assertTrue(coordinator.action_gate_ready)
        mux.closed = True
        self.assertFalse(coordinator.action_gate_ready)
        self.assertIs(
            coordinator.notify_resumed(_snapshot(GuardianState.RUNNING, 5)),
            ResumeNotificationDecision.UNAVAILABLE,
        )

    def test_control_methods_reject_mismatched_guardian_states(self):
        mux = _FakeMultiplexer()
        coordinator = GuardianIpcControlCoordinator()
        coordinator.attach(mux)
        self.assertIs(
            coordinator.notify_frozen(_snapshot(GuardianState.RUNNING, 5)),
            FreezeNotificationDecision.UNAVAILABLE,
        )
        self.assertIs(
            coordinator.notify_resumed(_snapshot(GuardianState.FROZEN, 4)),
            ResumeNotificationDecision.UNAVAILABLE,
        )
        self.assertIs(
            coordinator.begin_graceful_shutdown(
                _snapshot(GuardianState.FROZEN, 4), request_id="wrong-state"
            ),
            ShutdownStartDecision.UNAVAILABLE,
        )
        self.assertEqual(mux.calls, [])

    def test_invalid_shutdown_request_id_is_rejected(self):
        coordinator = GuardianIpcControlCoordinator()
        coordinator.attach(_FakeMultiplexer())
        self.assertIs(
            coordinator.begin_graceful_shutdown(_snapshot(GuardianState.DISENGAGING, 4), request_id=""),
            ShutdownStartDecision.UNAVAILABLE,
        )


if __name__ == "__main__":
    unittest.main()
