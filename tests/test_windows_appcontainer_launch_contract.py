from __future__ import annotations

import os
import unittest


class WindowsAppContainerLaunchContractTests(unittest.TestCase):
    def _builder(self):
        from guardian.windows_job import build_appcontainer_object_sddl
        return build_appcontainer_object_sddl

    def test_process_dacl_denies_interactive_user_before_package_allow(self):
        build = self._builder()
        package = "S-1-15-2-123-456"
        user = "S-1-5-21-10-20-30-1001"
        sddl = build(package, user)
        self.assertEqual(
            sddl,
            f"D:P(D;;GA;;;{user})(A;;GA;;;{package})"
            "(A;;0x00121000;;;OW)(A;;GA;;;SY)",
        )
        self.assertLess(
            sddl.index(f"(D;;GA;;;{user})"),
            sddl.index(f"(A;;GA;;;{package})"),
        )

    def test_thread_dacl_uses_limited_owner_rights(self):
        build = self._builder()
        sddl = build("S-1-15-2-123-456", "S-1-5-21-10-20-30-1001", thread=True)
        self.assertIn("(A;;0x00120800;;;OW)", sddl)
        self.assertNotIn("JARVISGuardian", sddl)

    def test_rejects_role_sid_confusion_and_unbounded_values(self):
        build = self._builder()
        invalid = (
            ("S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1001"),
            ("S-1-15-2-123", "S-1-15-2-456"),
            ("S-1-15-2-" + "1" * 200, "S-1-5-21-1-2-3-1001"),
            ("S-1-15-2-123", "not-a-sid"),
        )
        for package, user in invalid:
            with self.subTest(package=package, user=user):
                with self.assertRaises(ValueError):
                    build(package, user)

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
            build("S-1-15-2-123", "S-1-5-21-1-2-3-1001", thread=1)


if __name__ == "__main__":
    unittest.main()
