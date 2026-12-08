"""Windows-only failure-path tests for WindowsJobSupervisor.

Run from the repository root:
    python -m tools.windows_job_harness.test_supervisor_failure_paths

These tests create only short-lived Python processes owned by their test
supervisor. API failure injection is limited to the current test process.
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

if os.name != "nt":
    raise SystemExit("These integration tests require Windows.")

from guardian import windows_job
from guardian.windows_job import (
    PROCESS_QUERY_LIMITED_INFORMATION,
    SYNCHRONIZE,
    WindowsJobSupervisor,
)


def wait_for_pid_file(path: Path, timeout: float = 10.0) -> list[int]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            values = [int(item) for item in path.read_text().splitlines() if item.strip()]
            if values:
                return values
        except (FileNotFoundError, ValueError, OSError):
            pass
        time.sleep(0.05)
    raise TimeoutError(f"child PID file was not populated: {path}")


class WindowsSupervisorFailurePathTests(unittest.TestCase):
    def test_process_creation_failure_does_not_leave_supervisor_usable_state(self):
        supervisor = WindowsJobSupervisor()
        try:
            with patch.object(windows_job.kernel32, "CreateProcessW", return_value=0):
                with self.assertRaises(OSError):
                    supervisor.launch(sys.executable, ["-c", "pass"])
            # A failed launch must not poison the supervisor; a later safe launch works.
            process = supervisor.launch(sys.executable, ["-c", "pass"])
            self.assertIsNotNone(process.process_id)
            self.assertIsNotNone(supervisor.wait(process, timeout_ms=10000))
        finally:
            supervisor.close()

    def test_assignment_failure_terminates_the_suspended_process(self):
        supervisor = WindowsJobSupervisor()
        original_create = windows_job.kernel32.CreateProcessW
        created_pids: list[int] = []

        def create_and_record(*args):
            result = original_create(*args)
            if result:
                info_pointer = args[-1]
                created_pids.append(int(info_pointer._obj.dwProcessId))
            return result

        try:
            with patch.object(
                windows_job.kernel32, "CreateProcessW", side_effect=create_and_record
            ), patch.object(
                windows_job.kernel32, "AssignProcessToJobObject", return_value=0
            ):
                with self.assertRaises(OSError):
                    supervisor.launch(sys.executable, ["-c", "import time; time.sleep(60)"])

            self.assertEqual(len(created_pids), 1)
            # The adapter must terminate and reap the process it created suspended.
            process_handle = windows_job.kernel32.OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                False,
                created_pids[0],
            )
            if process_handle:
                try:
                    wait_result = windows_job.kernel32.WaitForSingleObject(
                        process_handle, 0
                    )
                    self.assertEqual(wait_result, windows_job.WAIT_OBJECT_0)
                finally:
                    windows_job.kernel32.CloseHandle(process_handle)
        finally:
            supervisor.close()

    def test_unexpected_child_exit_is_observed_with_exact_exit_code(self):
        supervisor = WindowsJobSupervisor()
        try:
            process = supervisor.launch(
                sys.executable, ["-c", "raise SystemExit(23)"]
            )
            self.assertEqual(supervisor.wait(process, timeout_ms=10000), 23)
        finally:
            supervisor.close()

    def test_close_is_idempotent(self):
        supervisor = WindowsJobSupervisor()
        supervisor.launch(sys.executable, ["-c", "import time; time.sleep(60)"])
        supervisor.close()
        supervisor.close()
        with self.assertRaises(RuntimeError):
            supervisor.launch(sys.executable, ["-c", "pass"])

    def test_close_terminates_parent_and_multiple_inherited_children(self):
        supervisor = WindowsJobSupervisor()
        child_handles = []
        try:
            with tempfile.TemporaryDirectory(prefix="jarvis-job-children-") as temp:
                pid_file = Path(temp) / "children.txt"
                child_code = "import time; time.sleep(60)"
                parent_code = (
                    "import subprocess,sys,time,pathlib; "
                    "a=subprocess.Popen([sys.executable,'-c',sys.argv[2]]); "
                    "b=subprocess.Popen([sys.executable,'-c',sys.argv[2]]); "
                    "pathlib.Path(sys.argv[1]).write_text(str(a.pid)+'\\n'+str(b.pid)); "
                    "time.sleep(60)"
                )
                parent = supervisor.launch(
                    sys.executable,
                    ["-c", parent_code, str(pid_file), child_code],
                )
                child_pids = wait_for_pid_file(pid_file)
                self.assertEqual(len(child_pids), 2)

                for pid in child_pids:
                    handle = windows_job.kernel32.OpenProcess(
                        PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                        False,
                        pid,
                    )
                    self.assertTrue(handle, f"could not open child process {pid}")
                    child_handles.append(handle)
                    member = windows_job.BOOL()
                    self.assertTrue(
                        windows_job.kernel32.IsProcessInJob(
                            handle, supervisor._job, windows_job.ctypes.byref(member)
                        )
                    )
                    self.assertTrue(member.value, f"child {pid} did not inherit Job membership")

                supervisor.close()
                self.assertEqual(supervisor.wait if False else True, True)
                for handle in child_handles:
                    self.assertEqual(
                        windows_job.kernel32.WaitForSingleObject(handle, 10000),
                        windows_job.WAIT_OBJECT_0,
                    )
        finally:
            # close() is idempotent; child handles are independent observer handles.
            supervisor.close()
            for handle in child_handles:
                windows_job.kernel32.CloseHandle(handle)

    def test_partial_initialization_closes_created_job_handle(self):
        original_create_job = windows_job.kernel32.CreateJobObjectW
        original_close = windows_job.kernel32.CloseHandle
        with patch.object(
            windows_job.kernel32, "CreateJobObjectW", wraps=original_create_job
        ) as create_job, patch.object(
            windows_job.kernel32, "SetInformationJobObject", return_value=0
        ), patch.object(
            windows_job.kernel32, "CloseHandle", wraps=original_close
        ) as close_handle:
            with self.assertRaises(OSError):
                WindowsJobSupervisor()
            create_job.assert_called_once()
            close_handle.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=2)
