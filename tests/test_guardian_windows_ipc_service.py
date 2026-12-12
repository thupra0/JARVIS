from __future__ import annotations

import unittest
from unittest import mock
from unittest.mock import patch

from guardian.windows_identity import (
    WindowsPipePeerExpectation,
    WindowsPeerIdentityError,
)
from guardian.windows_ipc import GuardianExecutorChannel
from guardian.windows_ipc_service import GuardianExecutorPipeService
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


def make_gateway():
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
        shutdown_coordinator=AcceptedShutdown(),
        freeze_coordinator=DeliveredFreeze(),
        resume_coordinator=DeliveredResume(),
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
        )
        self.channel = FakeChannel()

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

    def test_service_creates_local_role_pipe_and_serves_bounded_messages(self):
        with (
            patch("guardian.windows_ipc_service.create_guardian_executor_pipe", return_value=100) as create,
            patch("guardian.windows_ipc_service.accept_guardian_executor_channel", return_value=self.channel) as accept,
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
            100, expected_executor=EXPECTED, timeout_ms=1234
        )
        self.assertEqual(serve.call_count, 3)
        drop.assert_called_once_with(self.channel.executor_connection)
        self.assertTrue(self.channel.closed)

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

    def test_session_time_budget_bounds_a_slow_authenticated_peer(self):
        now = [0.0]

        def clock():
            return now[0]

        self.service = GuardianExecutorPipeService(
            pipe_name=r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
            guardian_service_sid="S-1-5-80-1-2-3-4-5",
            expected_executor=EXPECTED,
            gateway=self.gateway,
            max_session_duration_ms=1000,
            clock=clock,
        )

        def slow_message(_channel, *, timeout_ms):
            # Simulate a peer consuming time on each request. The second
            # iteration receives a smaller I/O budget; the third is not run.
            now[0] += 0.6
            return {"message_type": "ACTION_DENIED", "timeout_ms": timeout_ms}

        with (
            patch("guardian.windows_ipc_service.create_guardian_executor_pipe", return_value=103),
            patch("guardian.windows_ipc_service.accept_guardian_executor_channel", return_value=self.channel),
            patch.object(self.gateway, "serve_once", side_effect=slow_message) as serve,
            patch.object(self.gateway, "drop_connection", return_value=0),
        ):
            result = self.service.serve_next_connection(
                timeout_ms=1000, max_messages=5
            )

        self.assertTrue(result.accepted)
        self.assertEqual(result.messages_processed, 2)
        self.assertEqual(result.reason_code, "SESSION_TIME_BUDGET_EXHAUSTED")
        self.assertEqual(
            [call.kwargs["timeout_ms"] for call in serve.call_args_list],
            [500, 200],
        )
        self.assertTrue(self.channel.closed)

    def test_session_budget_is_validated_and_factory_forwards_it(self):
        for invalid in (True, 999, 120001):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    GuardianExecutorPipeService(
                        pipe_name=r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
                        guardian_service_sid="S-1-5-80-1-2-3-4-5",
                        expected_executor=EXPECTED,
                        gateway=self.gateway,
                        max_session_duration_ms=invalid,
                    )

        expected = EXPECTED
        supervisor = mock.Mock()
        supervisor.appcontainer_peer_expectation.return_value = expected
        service = GuardianExecutorPipeService.for_managed_executor(
            pipe_name=r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
            guardian_service_sid="S-1-5-80-1-2-3-4-5",
            executor_supervisor=supervisor,
            executor_process=object(),
            expected_appcontainer_sid=EXPECTED.appcontainer_sid,
            gateway=self.gateway,
            max_session_duration_ms=45000,
        )
        self.assertEqual(service._max_session_duration_ms, 45000)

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
