from __future__ import annotations

import threading
import time

import unittest
from unittest import mock
from unittest.mock import patch

from guardian.contracts import AuthenticatedExecutorConnection, GuardianSnapshot, GuardianState
from guardian.ipc_control import make_guardian_control_ack, parse_guardian_control_message
from guardian.windows_identity import (
    WindowsPipePeerExpectation,
    WindowsPipePeerIdentity,
    WindowsPeerIdentityError,
)
from guardian.windows_ipc import GuardianExecutorChannel
from guardian.windows_ipc_service import (
    GuardianExecutorPipeService,
    _PeerProcessAttemptLimiter,
)
from guardian.windows_ipc_control import GuardianIpcControlCoordinator
from ipc.authenticated_protocol import AuthenticatedSession
from tests.test_guardian_capability_controller import (
    AcceptedShutdown,
    AllowHumanAuth,
    CompleteEvidence,
    DeliveredFreeze,
    DeliveredResume,
    MemoryRepository,
)
from guardian.action_gateway import GuardianActionGateway
from guardian.action_policy import GuardianActionPolicy, GuardianOperationRegistry
from guardian.controller import GuardianController
from guardian.runtime import InMemoryActionRuntimeRegistry


EXPECTED = WindowsPipePeerExpectation(
    user_sid="S-1-5-80-1-2-3-4-5",
    appcontainer_sid="S-1-15-2-10-20-30",
    process_id=567,
    process_creation_time_100ns=123456789,
    session_id=1,
)


def make_authenticated_channel():
    session = AuthenticatedSession(
        key=b"t" * 32,
        session_id=b"t" * 16,
        local_id="guardian",
        peer_id="executor",
    )
    peer = WindowsPipePeerIdentity(
        user_sid="S-1-5-21-100",
        appcontainer_sid="S-1-15-2-100",
        integrity_rid=0x1000,
        is_appcontainer=True,
        process_id=123,
        process_creation_time_100ns=456,
        session_id=1,
    )
    connection = AuthenticatedExecutorConnection(
        principal_id="executor-test",
        connection_id="connection-test",
    )
    return GuardianExecutorChannel(
        pipe_handle=999,
        session=session,
        peer_identity=peer,
        executor_connection=connection,
    )


def make_gateway(control_coordinator=None):
    registry = GuardianOperationRegistry()
    policy = GuardianActionPolicy(
        registry,
        allowed_executor_principals=frozenset({"executor"}),
    )
    controller = GuardianController(
        repository=MemoryRepository(),
        authorization=AllowHumanAuth(),
        action_registry=InMemoryActionRuntimeRegistry(),
        shutdown_evidence=CompleteEvidence(),
        shutdown_coordinator=control_coordinator if control_coordinator is not None else AcceptedShutdown(),
        freeze_coordinator=control_coordinator if control_coordinator is not None else DeliveredFreeze(),
        resume_coordinator=control_coordinator if control_coordinator is not None else DeliveredResume(),
        max_queued_actions=0,
        action_authorization_policy=policy,
    )
    return GuardianActionGateway(
        controller=controller,
        operation_registry=registry,
    )


class FakeChannel:
    def __init__(self):
        from guardian.contracts import AuthenticatedExecutorConnection
        self.executor_connection = AuthenticatedExecutorConnection(
            "executor", "connection-service-test"
        )
        self.closed = False
    def close(self):
        self.closed = True


class GuardianWindowsIpcServiceTests(unittest.TestCase):
    def setUp(self):
        self.service_identity_patch = patch(
            "guardian.windows_ipc_service.verify_current_process_service_identity"
        )
        self.service_identity_patch.start()
        self.addCleanup(self.service_identity_patch.stop)
        self.gateway = make_gateway()
        self.service = GuardianExecutorPipeService(
            pipe_name=r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
            guardian_service_sid="S-1-5-80-1-2-3-4-5",
            expected_executor=EXPECTED,
            gateway=self.gateway,
            allow_action_only_compatibility=True,
        )
        self.channel = FakeChannel()

    def test_peer_process_attempt_limiter_bounds_repeated_handshakes_and_expires(self):
        now = [100.0]
        limiter = _PeerProcessAttemptLimiter(
            max_attempts=2,
            window_seconds=10,
            max_entries=4,
            clock=lambda: now[0],
        )
        self.assertTrue(limiter.allow(123, 456, 1))
        self.assertTrue(limiter.allow(123, 456, 1))
        self.assertFalse(limiter.allow(123, 456, 1))
        # A different OS process instance has an independent budget.
        self.assertTrue(limiter.allow(124, 789, 1))
        now[0] = 110.1
        self.assertTrue(limiter.allow(123, 456, 1))

    def test_peer_process_attempt_limiter_counts_unopenable_process_sentinel(self):
        limiter = _PeerProcessAttemptLimiter(
            max_attempts=1,
            max_global_attempts=4,
            window_seconds=60,
            clock=lambda: 1.0,
        )
        self.assertTrue(limiter.allow(123, 0, 1))
        self.assertFalse(limiter.allow(123, 0, 1))

    def test_peer_process_attempt_limiter_caps_aggregate_process_churn(self):
        now = [50.0]
        limiter = _PeerProcessAttemptLimiter(
            max_attempts=8,
            max_global_attempts=3,
            window_seconds=10,
            max_entries=8,
            clock=lambda: now[0],
        )
        self.assertTrue(limiter.allow(1, 101, 1))
        self.assertTrue(limiter.allow(2, 202, 1))
        self.assertTrue(limiter.allow(3, 303, 1))
        # A new PID cannot reset the aggregate untrusted-attempt budget.
        self.assertFalse(limiter.allow(4, 404, 1))
        now[0] = 60.1
        self.assertTrue(limiter.allow(4, 404, 1))

    def test_service_exempts_only_exact_supervised_executor_from_untrusted_budget(self):
        self.service._peer_attempt_limiter = _PeerProcessAttemptLimiter(
            max_attempts=1,
            max_global_attempts=1,
            window_seconds=60,
            clock=lambda: 1.0,
        )
        self.assertTrue(self.service._admit_pipe_peer(999, 987654321, 1))
        self.assertFalse(self.service._admit_pipe_peer(1000, 987654322, 1))
        # PID match alone is insufficient: a different creation time is untrusted.
        self.assertFalse(self.service._admit_pipe_peer(
            EXPECTED.process_id,
            EXPECTED.process_creation_time_100ns + 1,
            EXPECTED.session_id,
        ))
        # Even after the aggregate untrusted budget is exhausted, the exact
        # supervised Executor process instance is not starved by same-user peers.
        self.assertTrue(self.service._admit_pipe_peer(
            EXPECTED.process_id,
            EXPECTED.process_creation_time_100ns,
            EXPECTED.session_id,
        ))
        self.assertEqual(len(self.service._peer_attempt_limiter._attempts), 1)

    def test_peer_process_attempt_limiter_is_bounded_under_pid_churn(self):
        limiter = _PeerProcessAttemptLimiter(
            max_attempts=1,
            window_seconds=60,
            max_entries=2,
            clock=lambda: 1.0,
        )
        self.assertTrue(limiter.allow(1, 101, 1))
        self.assertTrue(limiter.allow(2, 202, 1))
        self.assertTrue(limiter.allow(3, 303, 1))
        self.assertEqual(len(limiter._attempts), 2)

    def test_normal_service_requires_duplex_control_coordinator(self):
        with self.assertRaisesRegex(ValueError, "duplex control coordinator is required"):
            GuardianExecutorPipeService(
                pipe_name=r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
                guardian_service_sid="S-1-5-80-1-2-3-4-5",
                expected_executor=EXPECTED,
                gateway=self.gateway,
            )

    def test_expected_executor_identity_requires_process_creation_binding(self):
        with self.assertRaisesRegex(
            ValueError, "process ID and creation time must be provisioned together"
        ):
            WindowsPipePeerExpectation(
                user_sid=EXPECTED.user_sid,
                appcontainer_sid=EXPECTED.appcontainer_sid,
                process_id=EXPECTED.process_id,
                session_id=EXPECTED.session_id,
            )

    def test_service_rejects_control_coordinator_not_wired_into_controller(self):
        with self.assertRaisesRegex(ValueError, "exact FREEZE/RESUME/SHUTDOWN adapter"):
            GuardianExecutorPipeService(
                pipe_name=r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
                guardian_service_sid="S-1-5-80-1-2-3-4-5",
                expected_executor=EXPECTED,
                gateway=self.gateway,
                control_coordinator=GuardianIpcControlCoordinator(),
            )

    def test_factory_derives_process_pinned_identity_from_supervisor(self):
        expected = WindowsPipePeerExpectation(
            user_sid=EXPECTED.user_sid,
            appcontainer_sid=EXPECTED.appcontainer_sid,
            process_id=987,
            process_creation_time_100ns=987654321,
            session_id=7,
        )
        supervisor = mock.Mock()
        managed_process = object()
        supervisor.appcontainer_peer_expectation.return_value = expected
        service = GuardianExecutorPipeService.for_managed_executor(
            pipe_name=r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
            guardian_service_sid="S-1-5-80-1-2-3-4-5",
            executor_supervisor=supervisor,
            executor_process=managed_process,
            expected_appcontainer_sid=EXPECTED.appcontainer_sid,
            gateway=self.gateway,
            allow_action_only_compatibility=True,
        )
        supervisor.appcontainer_peer_expectation.assert_called_once_with(
            managed_process,
            expected_appcontainer_sid=EXPECTED.appcontainer_sid,
        )
        self.assertEqual(service._expected_executor, expected)
        self.assertEqual(service._expected_executor.process_id, 987)

    def test_constructor_requires_current_restricted_service_identity(self):
        with patch(
            "guardian.windows_ipc_service.verify_current_process_service_identity",
            side_effect=WindowsPeerIdentityError("SERVICE_SID_NOT_RESTRICTED"),
        ):
            with self.assertRaisesRegex(
                WindowsPeerIdentityError, "SERVICE_SID_NOT_RESTRICTED"
            ):
                GuardianExecutorPipeService(
                    pipe_name=r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
                    guardian_service_sid="S-1-5-80-1-2-3-4-5",
                    expected_executor=EXPECTED,
                    gateway=self.gateway,
                )

    def test_first_pipe_instance_squatting_fails_closed_before_handshake(self):
        with (
            patch(
                "guardian.windows_ipc_service.create_guardian_executor_pipe",
                side_effect=OSError("first pipe instance already exists"),
            ) as create,
            patch(
                "guardian.windows_ipc_service.accept_guardian_executor_channel"
            ) as accept,
        ):
            result = self.service.serve_next_connection(timeout_ms=100)
        self.assertFalse(result.accepted)
        self.assertEqual(result.reason_code, "CONNECTION_CLOSED_OR_TIMED_OUT")
        create.assert_called_once()
        accept.assert_not_called()

    def test_service_creates_local_role_pipe_and_serves_bounded_messages(self):
        def accept_peer(_pipe, *, expected_executor, timeout_ms, preflight_admission):
            self.assertIs(expected_executor, EXPECTED)
            self.assertTrue(preflight_admission(567, 123456789, 1))
            return self.channel

        with (
            patch("guardian.windows_ipc_service.create_guardian_executor_pipe", return_value=100) as create,
            patch("guardian.windows_ipc_service.accept_guardian_executor_channel", side_effect=accept_peer) as accept,
            patch.object(self.gateway, "serve_once", return_value={"message_type":"ACTION_DENIED"}) as serve,
            patch.object(self.gateway, "drop_connection", return_value=0) as drop,
        ):
            result = self.service.serve_next_connection(timeout_ms=1234, max_messages=3)
        self.assertTrue(result.accepted)
        self.assertEqual(result.messages_processed, 3)
        self.assertEqual(result.reason_code, "MESSAGE_LIMIT_REACHED")
        create.assert_called_once_with(
            r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
            guardian_service_sid="S-1-5-80-1-2-3-4-5",
            executor_user_sid=EXPECTED.user_sid,
            executor_appcontainer_sid=EXPECTED.appcontainer_sid,
            client_session_id=EXPECTED.session_id,
            input_buffer_bytes=65536,
            output_buffer_bytes=65536,
        )
        accept.assert_called_once_with(
            100,
            expected_executor=EXPECTED,
            timeout_ms=1234,
            preflight_admission=self.service._admit_pipe_peer,
        )
        self.assertEqual(serve.call_count, 3)
        drop.assert_called_once_with(self.channel.executor_connection)
        self.assertTrue(self.channel.closed)

    def test_duplex_control_mode_attaches_multiplexer_and_detaches_on_close(self):
        class FakeMultiplexer:
            instances = []
            def __init__(self, channel, **kwargs):
                self.instances.append(self)
                self.channel = channel
                self.kwargs = kwargs
                self.closed = False
                self.received_count = 4
                self.close_reason = "CONNECTION_MESSAGE_LIMIT_REACHED"

            def request(self, message, *, expected_response_type, timeout_ms):
                raise AssertionError("no coordinator request expected in this service-host test")

            def wait_closed(self, timeout=None):
                return True

            def close(self):
                self.closed = True

        coordinator = GuardianIpcControlCoordinator()
        gateway = make_gateway(coordinator)
        service = GuardianExecutorPipeService(
            pipe_name=r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
            guardian_service_sid="S-1-5-80-1-2-3-4-5",
            expected_executor=EXPECTED,
            gateway=gateway,
            control_coordinator=coordinator,
        )
        with (
            patch("guardian.windows_ipc_service.create_guardian_executor_pipe", return_value=103),
            patch("guardian.windows_ipc_service.accept_guardian_executor_channel", return_value=self.channel),
            patch("guardian.windows_ipc_service.AuthenticatedMessageMultiplexer", FakeMultiplexer),
            patch.object(self.gateway, "serve_once") as serve,
            patch.object(gateway, "drop_connection", return_value=0) as drop,
        ):
            result = service.serve_next_connection(timeout_ms=900, max_messages=7, receive_timeout_ms=1800)
        self.assertTrue(result.accepted)
        self.assertEqual(result.messages_processed, 4)
        self.assertEqual(FakeMultiplexer.instances[-1].kwargs["receive_timeout_ms"], 1800)
        self.assertIs(gateway.snapshot.state, GuardianState.FROZEN)
        self.assertFalse(coordinator.action_gate_ready)
        self.assertEqual(result.reason_code, "CONNECTION_MESSAGE_LIMIT_REACHED")
        serve.assert_not_called()
        drop.assert_called_once_with(self.channel.executor_connection)
        self.assertIsNone(coordinator._multiplexer)
        self.assertTrue(self.channel.closed)

    def test_service_stop_event_interrupts_duplex_session(self):
        class WaitingMultiplexer:
            def __init__(self, channel, **kwargs):
                self.closed = False
                self.received_count = 0
                self.close_reason = "MULTIPLEXER_CLOSED"
            def request(self, message, *, expected_response_type, timeout_ms):
                raise OSError("simulated unavailable peer")
            def wait_closed(self, timeout=None):
                if self.closed:
                    return True
                time.sleep(timeout or 0)
                return self.closed
            def close(self):
                self.closed = True

        coordinator = GuardianIpcControlCoordinator()
        gateway = make_gateway(coordinator)
        service = GuardianExecutorPipeService(
            pipe_name=r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
            guardian_service_sid="S-1-5-80-1-2-3-4-5",
            expected_executor=EXPECTED,
            gateway=gateway,
            control_coordinator=coordinator,
        )
        stop_event = threading.Event()
        stopper = threading.Thread(target=lambda: (time.sleep(0.05), stop_event.set()))
        stopper.start()
        with (
            patch("guardian.windows_ipc_service.create_guardian_executor_pipe", return_value=103),
            patch("guardian.windows_ipc_service.accept_guardian_executor_channel", return_value=self.channel),
            patch("guardian.windows_ipc_service.AuthenticatedMessageMultiplexer", WaitingMultiplexer),
            patch.object(gateway, "drop_connection", return_value=0),
        ):
            result = service.serve_next_connection(
                timeout_ms=900, max_messages=7, receive_timeout_ms=120000,
                stop_event=stop_event,
            )
        stopper.join(1)
        self.assertFalse(stopper.is_alive())
        self.assertEqual(result.reason_code, "SERVICE_STOP_REQUESTED")
        self.assertTrue(self.channel.closed)
        self.assertIsNone(coordinator._multiplexer)

    def test_actions_are_denied_until_exact_peer_resume_ack(self):
        class AckMultiplexer:
            closed = False
            def request(self, message, *, expected_response_type, timeout_ms):
                request = parse_guardian_control_message(message)
                return make_guardian_control_ack(
                    request, accepted=True, reason_code="ACKNOWLEDGED"
                ).to_wire()

        coordinator = GuardianIpcControlCoordinator()
        coordinator.attach(AckMultiplexer())
        gateway = make_gateway(coordinator)
        service = GuardianExecutorPipeService(
            pipe_name=r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
            guardian_service_sid="S-1-5-80-1-2-3-4-5",
            expected_executor=EXPECTED,
            gateway=gateway,
            control_coordinator=coordinator,
        )
        action = {
            "schema_version": 1,
            "message_type": "ACTION_AUTHORIZE",
            "request_id": "action-1",
            "body": {},
        }
        authenticated_channel = make_authenticated_channel()
        revision_before = gateway.snapshot.revision
        denied = service._handle_multiplexed_action(authenticated_channel, action)
        self.assertEqual(denied["message_type"], "ACTION_DENIED")
        self.assertEqual(denied["body"]["reason_code"], "PEER_CONTROL_NOT_READY")
        self.assertGreater(gateway.snapshot.revision, revision_before)
        with patch.object(gateway, "handle_message", return_value={"message_type": "ACTION_AUTHORIZED"}) as handle:
            decision = coordinator.notify_resumed(GuardianSnapshot(
                state=GuardianState.RUNNING,
                epoch=5,
                revision=9,
                runtime_id="runtime-service-test",
                action_gate_open=True,
                startup_recovery_required=False,
                interrupted_shutdown=False,
                queued_request_ids=(),
            ))
            self.assertEqual(decision.value, "DELIVERED")
            self.assertTrue(coordinator.action_gate_ready)
            response = service._handle_multiplexed_action(authenticated_channel, action)
        handle.assert_called_once_with(authenticated_channel, action)
        self.assertEqual(response["message_type"], "ACTION_AUTHORIZED")

    def test_peer_not_ready_denial_fails_closed_when_audit_persistence_is_unavailable(self):
        coordinator = GuardianIpcControlCoordinator()
        gateway = make_gateway(coordinator)
        gateway._controller._storage_healthy = False
        service = GuardianExecutorPipeService(
            pipe_name=r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
            guardian_service_sid="S-1-5-80-1-2-3-4-5",
            expected_executor=EXPECTED,
            gateway=gateway,
            control_coordinator=coordinator,
        )
        action = {
            "schema_version": 1,
            "message_type": "ACTION_AUTHORIZE",
            "request_id": "audit-failure-action",
            "body": {},
        }
        response = service._handle_multiplexed_action(
            make_authenticated_channel(), action
        )
        self.assertEqual(response["message_type"], "ACTION_DENIED")
        self.assertEqual(response["body"]["reason_code"], "PERSISTENCE_UNAVAILABLE")

    def test_authentication_failure_does_not_serve_gateway_and_handshake_owns_handle(self):
        with (
            patch("guardian.windows_ipc_service.create_guardian_executor_pipe", return_value=101),
            patch(
                "guardian.windows_ipc_service.accept_guardian_executor_channel",
                side_effect=WindowsPeerIdentityError("UNEXPECTED_APPCONTAINER_SID"),
            ) as accept,
            patch.object(self.gateway, "serve_once") as serve,
        ):
            result = self.service.serve_next_connection(timeout_ms=1000)
        self.assertFalse(result.accepted)
        self.assertEqual(result.messages_processed, 0)
        self.assertEqual(result.reason_code, "PEER_OR_HANDSHAKE_REJECTED")
        accept.assert_called_once()
        serve.assert_not_called()

    def test_gateway_failure_closes_channel_and_revokes_connection(self):
        with (
            patch("guardian.windows_ipc_service.create_guardian_executor_pipe", return_value=102),
            patch("guardian.windows_ipc_service.accept_guardian_executor_channel", return_value=self.channel),
            patch.object(
                self.gateway, "serve_once",
                side_effect=RuntimeError("synthetic failure"),
            ) as serve,
            patch.object(self.gateway, "drop_connection", return_value=1) as drop,
        ):
            result = self.service.serve_next_connection(timeout_ms=1000)
        self.assertTrue(result.accepted)
        self.assertEqual(result.messages_processed, 0)
        self.assertEqual(result.reason_code, "SESSION_FAILED_CLOSED")
        serve.assert_called_once()
        drop.assert_called_once_with(self.channel.executor_connection)
        self.assertTrue(self.channel.closed)

    def test_concurrent_session_is_rejected_without_creating_second_pipe(self):
        self.assertTrue(self.service._serve_lock.acquire(blocking=False))
        try:
            with patch("guardian.windows_ipc_service.create_guardian_executor_pipe") as create:
                result = self.service.serve_next_connection()
            self.assertEqual(result.reason_code, "SERVICE_SESSION_ALREADY_ACTIVE")
            create.assert_not_called()
        finally:
            self.service._serve_lock.release()

    def test_invalid_pipe_names_and_unbounded_settings_are_rejected(self):
        with self.assertRaises(ValueError):
            GuardianExecutorPipeService(
                pipe_name=r"\\.\pipe\JARVIS.Guardian.Executor",
                guardian_service_sid="S-1-5-80-1-2-3-4-5",
                expected_executor=EXPECTED,
                gateway=self.gateway,
            )
        with self.assertRaises(ValueError):
            self.service.serve_next_connection(max_messages=5000)

    def test_connection_loop_lock_is_released_after_failed_session(self):
        with (
            patch("guardian.windows_ipc_service.create_guardian_executor_pipe", side_effect=OSError("offline")),
        ):
            first = self.service.serve_next_connection()
            self.assertEqual(first.reason_code, "CONNECTION_CLOSED_OR_TIMED_OUT")
        with patch("guardian.windows_ipc_service.create_guardian_executor_pipe", side_effect=OSError("offline")):
            second = self.service.serve_next_connection()
        self.assertEqual(second.reason_code, "CONNECTION_CLOSED_OR_TIMED_OUT")


if __name__ == "__main__":
    unittest.main()
