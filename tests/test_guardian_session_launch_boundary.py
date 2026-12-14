"""Static and synthetic contracts for the Session 0 / interactive-session boundary.

These tests do not claim a real multi-session Windows acceptance run. They
prevent the current restricted Guardian service from acquiring an unapproved
session-launch path and verify the session-qualified pipe policy.
"""
from pathlib import Path
import unittest
from unittest.mock import patch

from guardian.windows_identity import _bind_appcontainer_object_path_to_session


ROOT = Path(__file__).resolve().parents[1]


class GuardianSessionLaunchBoundaryTests(unittest.TestCase):
    def _source(self, relative_path: str) -> str:
        return (ROOT / relative_path).read_text(encoding="utf-8")

    def test_service_host_does_not_use_privileged_or_interactive_launch_apis(self):
        source = self._source("guardian/windows_ipc_service.py")
        forbidden = (
            "WTSQueryUserToken",
            "CreateProcessAsUser",
            "CreateProcessWithToken",
            "SERVICE_INTERACTIVE_PROCESS",
            "SeTcbPrivilege",
            "SeAssignPrimaryTokenPrivilege",
            "SeIncreaseQuotaPrivilege",
        )
        for symbol in forbidden:
            with self.subTest(symbol=symbol):
                self.assertNotIn(symbol, source)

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

    def test_pipe_namespace_is_bound_to_requested_session_not_api_default(self):
        source = self._source("guardian/windows_identity.py")
        start = source.index("def create_guardian_named_pipe(")
        end = source.index("def open_guardian_named_pipe_client(", start)
        creator = source[start:end]
        self.assertIn("session_id=client_session_id", creator)
        self.assertIn("_qualify_appcontainer_local_pipe_name(", creator)

    def test_pipe_namespace_resolver_rebinds_api_path_to_target_session(self):
        source = self._source("guardian/windows_identity.py")
        start = source.index("def _qualify_appcontainer_local_pipe_name(")
        end = source.index("def _validate_appcontainer_pipe_sid(", start)
        resolver = source[start:end]
        self.assertRegex(
            resolver,
            r"_bind_appcontainer_object_path_to_session\\(\\s*object_path,\\s*session_id\\s*\\)",
        )

    def test_service_supplies_expected_executor_session_and_process_instance(self):
        source = self._source("guardian/windows_ipc_service.py")
        self.assertIn("appcontainer_peer_expectation", source)
        self.assertIn("executor_supervisor", source)
        self.assertIn("executor_process", source)
        self.assertIn("client_session_id=self._expected_executor.session_id", source)
        self.assertIn("expected_executor=self._expected_executor", source)

    def test_pipe_client_session_is_read_from_kernel_and_checked(self):
        source = self._source("guardian/windows_identity.py")
        start = source.index("def verify_named_pipe_client_process(")
        end = source.index("def verify_named_pipe_client(", start)
        verifier = source[start:end]
        self.assertIn("GetNamedPipeClientSessionId", verifier)
        self.assertIn("pipe_session.value != expected.session_id", verifier)
        self.assertIn("GetNamedPipeClientProcessId", verifier)

    def test_session_namespace_rewrite_targets_requested_interactive_session(self):
        base = r"\Sessions\1\AppContainerNamedObjects\S-1-15-2-123"
        self.assertEqual(
            _bind_appcontainer_object_path_to_session(base, 9),
            r"Sessions\9\AppContainerNamedObjects\S-1-15-2-123",
        )

    def test_session_namespace_rewrite_rejects_wrong_object_namespace(self):
        with self.assertRaisesRegex(RuntimeError, "APPCONTAINER_OBJECT_PATH_INVALID"):
            _bind_appcontainer_object_path_to_session(
                r"\Sessions\1\BaseNamedObjects\JARVIS", 9
            )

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

    def test_session_zero_is_not_an_interactive_target(self):
        from guardian.session_policy import require_interactive_session_id

        with self.assertRaisesRegex(RuntimeError, "INTERACTIVE_SESSION_REQUIRED"):
            require_interactive_session_id(0)
        self.assertEqual(require_interactive_session_id(9), 9)


if __name__ == "__main__":
    unittest.main()
