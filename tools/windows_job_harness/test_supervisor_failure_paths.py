"""Windows-only failure-path tests for WindowsJobSupervisor.

Run from the repository root:
    python -m tools.windows_job_harness.test_supervisor_failure_paths

Only harmless Python child processes created by these tests are supervised.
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
from guardian.windows_job import WindowsJobSupervisor


def configure_observer_apis() -> None:
    windows_job.kernel32.OpenProcess.restype = windows_job.HANDLE
    windows_job.kernel32.OpenProcess.argtypes = [
        windows_job.DWORD, windows_job.BOOL, windows_job.DWORD
    ]
    windows_job.kernel32.IsProcessInJob.restype = windows_job.BOOL
    windows_job.kernel32.IsProcessInJob.argtypes = [
        windows_job.HANDLE, windows_job.HANDLE,
        windows_job.ctypes.POINTER(windows_job.BOOL),
    ]


def wait_for_pid_file(path: Path, expected: int, timeout: float = 10.0) -> list[int]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            values = [int(item) for item in path.read_text().splitlines() if item.strip()]
            if len(values) == expected:
                return values
        except (FileNotFoundError, ValueError, OSError):
            pass
        time.sleep(0.05)
    raise TimeoutError(f"expected {expected} child PIDs in {path}")


class WindowsSupervisorFailurePathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        configure_observer_apis()

    def test_process_creation_failure_does_not_poison_supervisor(self):
        supervisor = WindowsJobSupervisor()
        try:
            with patch.object(windows_job.kernel32, "CreateProcessW", return_value=0):
                with self.assertRaises(OSError):
                    supervisor.launch(sys.executable, ["-c", "pass"])
            process = supervisor.launch(sys.executable, ["-c", "pass"])
            self.assertIsNotNone(process.process_id)
            self.assertIsNotNone(supervisor.wait(process, timeout_ms=10000))
        finally:
            supervisor.close()

    def test_assignment_failure_terminates_and_reaps_suspended_process(self):
        supervisor = WindowsJobSupervisor()
        original_create = windows_job.kernel32.CreateProcessW
        created_pids: list[int] = []

        def create_and_record(*args):
            result = original_create(*args)
            if result:
                created_pids.append(int(args[-1]._obj.dwProcessId))
            return result

        original_terminate = windows_job.kernel32.TerminateProcess
        original_wait = windows_job.kernel32.WaitForSingleObject
        try:
            with patch.object(
                windows_job.kernel32, "CreateProcessW", side_effect=create_and_record
            ), patch.object(
                windows_job.kernel32, "AssignProcessToJobObject", return_value=0
            ), patch.object(
                windows_job.kernel32, "TerminateProcess", wraps=original_terminate
            ) as terminate, patch.object(
                windows_job.kernel32, "WaitForSingleObject", wraps=original_wait
            ) as wait:
                with self.assertRaises(OSError):
                    supervisor.launch(
                        sys.executable, ["-c", "import time; time.sleep(60)"]
                    )
                terminate.assert_called_once()
                wait.assert_called_once()
            self.assertEqual(len(created_pids), 1)
        finally:
            supervisor.close()

    def test_unexpected_process_exit_is_observed_with_exact_exit_code(self):
        supervisor = WindowsJobSupervisor()
        try:
            process = supervisor.launch(
                sys.executable, ["-c", "raise SystemExit(23)"]
            )
            self.assertEqual(supervisor.wait(process, timeout_ms=10000), 23)
        finally:
            supervisor.close()

    def test_close_is_idempotent_and_rejects_future_launches(self):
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
                supervisor.launch(
                    sys.executable,
                    ["-c", parent_code, str(pid_file), child_code],
                )
                child_pids = wait_for_pid_file(pid_file, expected=2)

                for pid in child_pids:
                    handle = windows_job.kernel32.OpenProcess(
                        windows_job.PROCESS_QUERY_LIMITED_INFORMATION
                        | windows_job.SYNCHRONIZE,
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
                    self.assertTrue(
                        member.value, f"child {pid} did not inherit Job membership"
                    )

                supervisor.close()
                for handle in child_handles:
                    self.assertEqual(
                        windows_job.kernel32.WaitForSingleObject(handle, 10000),
                        windows_job.WAIT_OBJECT_0,
                    )
        finally:
            supervisor.close()
            for handle in child_handles:
                windows_job.kernel32.CloseHandle(handle)

    def test_terminate_all_and_verify_waits_for_parent_and_descendant_drain(self):
        supervisor = WindowsJobSupervisor()
        try:
            with tempfile.TemporaryDirectory(prefix="jarvis-job-drain-") as temp:
                pid_file = Path(temp) / "children.txt"
                child_code = "import time; time.sleep(60)"
                parent_code = (
                    "import subprocess,sys,time,pathlib; "
                    "children=[subprocess.Popen([sys.executable,'-c',sys.argv[2]]) "
                    "for _ in range(4)]; "
                    "pathlib.Path(sys.argv[1]).write_text('\\n'.join(str(p.pid) for p in children)); "
                    "time.sleep(60)"
                )
                parent = supervisor.launch(
                    sys.executable,
                    ["-c", parent_code, str(pid_file), child_code],
                )
                child_pids = wait_for_pid_file(pid_file, expected=4)

                # Confirm real descendants joined the Job Object, then release
                # our extra process-object references before checking accounting.
                for pid in child_pids:
                    handle = windows_job.kernel32.OpenProcess(
                        windows_job.PROCESS_QUERY_LIMITED_INFORMATION
                        | windows_job.SYNCHRONIZE,
                        False,
                        pid,
                    )
                    self.assertTrue(handle, f"could not open child process {pid}")
                    member = windows_job.BOOL()
                    self.assertTrue(
                        windows_job.kernel32.IsProcessInJob(
                            handle, supervisor._job, windows_job.ctypes.byref(member)
                        )
                    )
                    self.assertTrue(member.value, f"child {pid} escaped Job Object")
                    self.assertTrue(windows_job.kernel32.CloseHandle(handle))

                self.assertTrue(
                    supervisor.terminate_all_and_verify(
                        exit_code=0xBEEF, timeout_ms=10000
                    ),
                    "Job Object did not reach ActiveProcesses == 0",
                )
                self.assertEqual(supervisor._query_active_process_count(), 0)
                self.assertEqual(supervisor.wait(parent, timeout_ms=0), 0xBEEF)
                print(
                    "[PASS] TerminateJobObject plus retained-handle release and "
                    "JobObjectBasicAccountingInformation verified parent and "
                    "descendant drain (ActiveProcesses=0)."
                )
        finally:
            supervisor.close()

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
