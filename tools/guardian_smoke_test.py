"""Focused end-to-end smoke suite for the JARVIS Guardian reference boundary.

Run from the repository root:
    python -m tools.guardian_smoke_test

This composes existing isolated integration suites. It does not claim that
Guardian IPC, OS identity separation, production side effects, or the real
Executor process boundary exists.
"""
from __future__ import annotations

import sys
import unittest

MODULES = (
    "tests.test_guardian_controller",
    "tests.test_guardian_capability_controller",
    "tests.test_guardian_sqlite_controller",
    "tests.test_guardian_sqlite_backup_recovery",
    "tests.test_executor_guardian_reference_flow",
    "tests.test_guardian_windows_job_reference",
    "tests.test_guardian_unavailable",
    "tests.test_guardian_webauthn_challenge",
    "tests.test_guardian_windows_cng_policy",
    "tests.test_guardian_authenticated_sqlite_repository",
    "tests.test_guardian_windows_registry_anchor",
)


def main() -> int:
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for module in MODULES:
        try:
            suite.addTests(loader.loadTestsFromName(module))
        except Exception as exc:
            print(f"[FAIL] Could not load {module}: {exc}", file=sys.stderr)
            return 2

    count = suite.countTestCases()
    print(f"JARVIS GUARDIAN SMOKE: running {count} focused integration tests")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        print("JARVIS GUARDIAN SMOKE FAILED")
        return 1
    print(f"JARVIS GUARDIAN SMOKE PASSED ({result.testsRun} tests)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
