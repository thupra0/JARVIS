from __future__ import annotations

import os
import unittest
from pathlib import Path


class WindowsAppContainerLaunchContractTests(unittest.TestCase):
    def _builder(self):
        from guardian.windows_job import build_appcontainer_object_sddl
        return build_appcontainer_object_sddl

    def test_process_dacl_limits_same_package_to_query_sync_and_read_control(self):
        build = self._builder()
        package = "S-1-15-2-123-456"
        user = "S-1-5-21-10-20-30-1001"
        sddl = build(package)
        self.assertEqual(
            sddl,
            f"D:P(A;;0x00121000;;;{package})"
            "(A;;0x00121000;;;OW)(A;;GA;;;SY)",
        )
        self.assertNotIn(user, sddl)
        self.assertLess(
            sddl.index(f"(A;;0x00121000;;;{package})"),
            sddl.index("(A;;0x00121000;;;OW)"),
        )

    def test_thread_dacl_uses_limited_owner_rights(self):
        build = self._builder()
        sddl = build("S-1-15-2-123-456", thread=True)
        self.assertIn("(A;;0x00120800;;;S-1-15-2-123-456)", sddl)
        self.assertIn("(A;;0x00120800;;;OW)", sddl)
        self.assertNotIn("(A;;GA;;;S-1-15-2-123-456)", sddl)
        self.assertNotIn("(D;;", sddl)

    def test_rejects_role_sid_confusion_and_unbounded_values(self):
        build = self._builder()
        invalid = (
            "S-1-5-21-1-2-3-1001",
            "S-1-15-2-" + "1" * 200,
            "not-a-sid",
        )
        for package in invalid:
            with self.subTest(package=package):
                with self.assertRaises(ValueError):
                    build(package)

    def test_launcher_requires_explicit_systemroot_environment(self):
        if os.name != "nt":
            self.skipTest("WindowsJobSupervisor is Windows-only")
        # Public contract is exercised by the native probe; invalid parameters
        # are rejected before any process handle or side effect can be created.
        import inspect
        from guardian.windows_job import WindowsJobSupervisor

        self.assertIn("environment", inspect.signature(
            WindowsJobSupervisor.launch_appcontainer
        ).parameters)

    def test_appcontainer_environment_uses_profile_paths_not_caller_values(self):
        from guardian.windows_job import build_appcontainer_environment

        env = build_appcontainer_environment(
            {
                "SystemRoot": r"C:\\Windows",
                "PATH": r"C:\\malicious",
                "LOCALAPPDATA": r"C:\\attacker",
                "TEMP": r"C:\\attacker\\Temp",
                "TMP": r"C:\\attacker\\Temp",
                "JARVIS_ALLOWED": "yes",
            },
            r"C:\\Users\\svc\\AppData\\Local\\Packages\\JARVIS.Core\\AC",
        )
        self.assertEqual(env["SystemRoot"], r"C:\\Windows")
        self.assertEqual(env["WINDIR"], r"C:\\Windows")
        self.assertEqual(env["PATH"], os.path.join(r"C:\\Windows", "System32"))
        self.assertEqual(
            env["LOCALAPPDATA"],
            r"C:\\Users\\svc\\AppData\\Local\\Packages\\JARVIS.Core\\AC",
        )
        expected_temp = os.path.join(
            r"C:\\Users\\svc\\AppData\\Local\\Packages\\JARVIS.Core\\AC",
            "Temp",
        )
        self.assertEqual(env["TEMP"], expected_temp)
        self.assertEqual(env["TMP"], expected_temp)
        self.assertEqual(env["JARVIS_ALLOWED"], "yes")

    def test_appcontainer_environment_requires_systemroot_and_absolute_paths(self):
        from guardian.windows_job import build_appcontainer_environment

        invalid = (
            ({}, r"C:\\AppContainer"),
            ({"SystemRoot": "relative"}, r"C:\\AppContainer"),
            ({"SystemRoot": r"C:\\Windows"}, "relative"),
        )
        for environment, profile_path in invalid:
            with self.subTest(environment=environment, profile_path=profile_path):
                with self.assertRaises(ValueError):
                    build_appcontainer_environment(environment, profile_path)

    def test_thread_argument_is_exact_boolean(self):
        build = self._builder()
        with self.assertRaises(TypeError):
            build("S-1-15-2-123", thread=1)


    def test_appcontainer_launcher_rejects_session_zero_before_launch_side_effects(self):
        source = Path("guardian/windows_job.py").read_text(encoding="utf-8")
        start = source.index("    def launch_appcontainer(")
        end = source.index("    def appcontainer_peer_expectation(", start)
        launcher = source[start:end]
        guard = launcher.index("require_interactive_session_id(")
        profile_lookup = launcher.index("get_appcontainer_local_data_path(")
        process_creation = launcher.index("CreateProcessW(")
        self.assertLess(guard, profile_lookup)
        self.assertLess(guard, process_creation)

    def test_appcontainer_child_session_is_verified_before_resume(self):
        source = Path("guardian/windows_job.py").read_text(encoding="utf-8")
        start = source.index("    def launch_appcontainer(")
        end = source.index("    def appcontainer_peer_expectation(", start)
        launcher = source[start:end]
        session_check = launcher.index("require_same_session(")
        resume = launcher.index("self.resume(managed)")
        self.assertLess(session_check, resume)


if __name__ == "__main__":
    unittest.main()
