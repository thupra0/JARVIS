"""Service integration tests for nonblocking Guardian IPC rate limiting."""
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from guardian.rate_limit import TokenBucket
from guardian.windows_identity import WindowsPeerIdentityError
from guardian.windows_ipc_service import GuardianExecutorPipeService


class FakeClock:
    def __init__(self):
        self.value = 50.0

    def __call__(self):
        return self.value


class GuardianIpcRateLimitIntegrationTests(unittest.TestCase):
    def _service_without_windows_initialization(self):
        service = GuardianExecutorPipeService.__new__(GuardianExecutorPipeService)
        service._pipe_name = r"\\.\pipe\LOCAL\JARVIS.Guardian.Test"
        service._guardian_service_sid = "S-1-5-80-1-2-3-4-5"
        service._expected_executor = SimpleNamespace(
            user_sid="S-1-5-21-1-2-3-1001",
            appcontainer_sid="S-1-15-2-1-2-3",
            session_id=1,
        )
        service._gateway = object()
        service._input_buffer_bytes = 4096
        service._output_buffer_bytes = 4096
        service._serve_lock = threading.Lock()
        service._connection_limiter = TokenBucket(
            capacity=1, refill_interval_seconds=60.0, clock=FakeClock()
        )
        return service

    def test_failed_peer_authentication_consumes_connection_budget(self):
        service = self._service_without_windows_initialization()
        with (
            patch(
                "guardian.windows_ipc_service.create_guardian_executor_pipe",
                return_value=123,
            ) as create_pipe,
            patch(
                "guardian.windows_ipc_service.accept_guardian_executor_channel",
                side_effect=WindowsPeerIdentityError("SYNTHETIC_DENIAL"),
            ),
        ):
            first = service.serve_next_connection(timeout_ms=10, max_messages=1)
            second = service.serve_next_connection(timeout_ms=10, max_messages=1)

        self.assertFalse(first.accepted)
        self.assertEqual(first.reason_code, "PEER_OR_HANDSHAKE_REJECTED")
        self.assertFalse(second.accepted)
        self.assertEqual(second.reason_code, "CONNECTION_RATE_LIMITED")
        self.assertEqual(create_pipe.call_count, 1)

    def test_active_session_rejection_does_not_consume_another_token(self):
        service = self._service_without_windows_initialization()
        service._serve_lock.acquire()
        try:
            result = service.serve_next_connection(timeout_ms=10, max_messages=1)
        finally:
            service._serve_lock.release()
        self.assertEqual(result.reason_code, "SERVICE_SESSION_ALREADY_ACTIVE")
        self.assertTrue(service._connection_limiter.try_acquire())


    def test_rate_limiter_failure_releases_service_lock_and_fails_closed(self):
        service = self._service_without_windows_initialization()

        class BrokenLimiter:
            def try_acquire(self):
                raise RuntimeError("synthetic clock failure")

        service._connection_limiter = BrokenLimiter()
        result = service.serve_next_connection(timeout_ms=10, max_messages=1)
        self.assertFalse(result.accepted)
        self.assertEqual(result.reason_code, "RATE_LIMITER_UNAVAILABLE")
        self.assertTrue(service._serve_lock.acquire(blocking=False))
        service._serve_lock.release()


if __name__ == "__main__":
    unittest.main()
