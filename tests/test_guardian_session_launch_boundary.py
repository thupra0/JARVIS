"""Static and synthetic contracts for the Session 0 / interactive-session boundary.

These tests do not claim a real multi-session Windows acceptance run. They
prevent Guardian's service-side launcher and pipe factory from treating
Session 0 as an interactive desktop target.
"""
from pathlib import Path
import unittest
from unittest.mock import patch

from guardian.session_policy import (
    require_interactive_session_id,
    require_same_session,
)


ROOT = Path(__file__).resolve().parents[1]


class GuardianSessionPolicyTests(unittest.TestCase):
    def test_session_zero_is_not_an_interactive_target(self):
        with self.assertRaisesRegex(RuntimeError, "INTERACTIVE_SESSION_REQUIRED"):
            require_interactive_session_id(0)

    def test_nonzero_interactive_session_is_accepted(self):
        self.assertEqual(require_interactive_session_id(9), 9)

    def test_interactive_session_id_requires_exact_unsigned_integer(self):
        for value in (True, False, -1, 0x1_0000_0000, "9", None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                require_interactive_session_id(value)

    def test_child_session_must_match_expected_interactive_session(self):
        require_same_session(9, 9)
        with self.assertRaisesRegex(RuntimeError, "WORKER_SESSION_MISMATCH"):
            require_same_session(9, 10)

    def test_child_session_cannot_be_session_zero(self):
        with self.assertRaisesRegex(RuntimeError, "INTERACTIVE_SESSION_REQUIRED"):
            require_same_session(9, 0)

    def test_child_session_id_requires_exact_unsigned_integer(self):
        for value in (True, -1, 0x1_0000_0000, "9", None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                require_same_session(9, value)


class GuardianSessionLaunchBoundaryTests(unittest.TestCase):
    def _source(self, relative_path: str) -> str:
        return (ROOT / relative_path).read_text(encoding="utf-8")

    def test_appcontainer_launcher_rejects_session_zero_before_side_effects(self):
        source = self._source("guardian/windows_job.py")
        start = source.index("    def launch_appcontainer(")
        end = source.index("    def appcontainer_peer_expectation(", start)
        launcher = source[start:end]
        session_guard = launcher.index("require_interactive_session_id(")
        profile_path = launcher.index("get_appcontainer_local_data_path(")
        process_create = launcher.index("CreateProcessW(")
        self.assertLess(session_guard, profile_path)
        self.assertLess(session_guard, process_create)

    def test_child_session_is_checked_before_primary_thread_resume(self):
        source = self._source("guardian/windows_job.py")
        start = source.index("    def launch_appcontainer(")
        end = source.index("    def appcontainer_peer_expectation(", start)
        launcher = source[start:end]
        self.assertLess(
            launcher.index("require_same_session("),
            launcher.index("self.resume(managed)"),
        )

    def test_launcher_binds_expected_identity_to_creator_session(self):
        source = self._source("guardian/windows_job.py")
        start = source.index("    def launch_appcontainer(")
        end = source.index("    def appcontainer_peer_expectation(", start)
        self.assertIn("session_id=creator_session_id", source[start:end])

    def test_service_rejects_session_zero_executor(self):
        source = self._source("guardian/windows_ipc_service.py")
        start = source.index("class GuardianExecutorPipeService")
        end = source.index("    def serve_next_connection(", start)
        self.assertIn(
            "require_interactive_session_id(expected_executor.session_id)",
            source[start:end],
        )

    def test_low_level_pipe_creator_rejects_session_zero_before_native_api(self):
        from guardian.windows_identity import create_guardian_named_pipe

        with patch("guardian.windows_identity._windows_api") as native_api:
            with self.assertRaisesRegex(
                RuntimeError, "INTERACTIVE_SESSION_REQUIRED"
            ):
                create_guardian_named_pipe(
                    r"\\.\pipe\LOCAL\JARVIS.Guardian.Test",
                    service_sid="S-1-5-80-1-2-3-4-5",
                    client_user_sid="S-1-5-21-1-2-3-1001",
                    client_role_sid="S-1-15-2-1-2-3",
                    client_session_id=0,
                )
        native_api.assert_not_called()

    def test_executor_pipe_factory_rejects_session_zero_before_pipe_creation(self):
        from guardian.windows_ipc import create_guardian_executor_pipe

        with patch("guardian.windows_ipc.create_guardian_named_pipe") as create_pipe:
            with self.assertRaisesRegex(
                RuntimeError, "INTERACTIVE_SESSION_REQUIRED"
            ):
                create_guardian_executor_pipe(
                    r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
                    guardian_service_sid="S-1-5-80-1-2-3-4-5",
                    executor_user_sid="S-1-5-21-1-2-3-1001",
                    executor_appcontainer_sid="S-1-15-2-1-2-3",
                    client_session_id=0,
                )
        create_pipe.assert_not_called()


if __name__ == "__main__":
    unittest.main()
