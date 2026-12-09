"""Mocked Windows supervisor ownership tests.

These tests run on Windows CI but mock all Win32 process/job operations. They
create no operating-system processes and are safe for ordinary unit discovery.
"""
from __future__ import annotations

import os
import sys
import unittest
from unittest.mock import patch

if os.name != "nt":
    raise unittest.SkipTest("WindowsJobSupervisor contract tests require Windows.")

from guardian import windows_job
from guardian.windows_job import WAIT_OBJECT_0, WAIT_TIMEOUT, WindowsJobSupervisor


class WindowsJobSupervisorOwnershipTests(unittest.TestCase):
    def make_supervisor(self) -> WindowsJobSupervisor:
        with patch.object(
            windows_job.kernel32, "CreateJobObjectW", return_value=101
        ), patch.object(
            windows_job.kernel32, "SetInformationJobObject", return_value=1
        ):
            return WindowsJobSupervisor()

    def launch_mocked_processes(
        self, supervisor: WindowsJobSupervisor, count: int
    ) -> list[windows_job.ManagedProcess]:
        next_handle = 200
        processes = []

        def fake_create_process(*args):
            nonlocal next_handle
            info = args[-1]._obj
            info.hProcess = next_handle
            info.hThread = next_handle + 1000
            info.dwProcessId = 4242  # Deliberately reuse one PID.
            info.dwThreadId = next_handle + 2000
            next_handle += 1
            return 1

        with patch.object(
            windows_job.kernel32, "CreateProcessW",
            side_effect=fake_create_process,
        ), patch.object(
            windows_job.kernel32, "AssignProcessToJobObject", return_value=1
        ), patch.object(
            windows_job.kernel32, "ResumeThread", return_value=1
        ), patch.object(
            windows_job.kernel32, "CloseHandle", return_value=1
        ):
            for _ in range(count):
                processes.append(supervisor.launch(sys.executable, ["-c", "pass"]))
        return processes

    def test_registry_uses_retained_handle_not_reusable_pid(self):
        supervisor = self.make_supervisor()
        processes = self.launch_mocked_processes(supervisor, 2)
        try:
            self.assertEqual(processes[0].process_id, processes[1].process_id)
            self.assertNotEqual(processes[0]._handle, processes[1]._handle)
            self.assertEqual(len(supervisor._processes), 2)
            self.assertIs(supervisor._processes[processes[0]._handle], processes[0])
            self.assertIs(supervisor._processes[processes[1]._handle], processes[1])
        finally:
            with patch.object(
                windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_OBJECT_0
            ), patch.object(windows_job.kernel32, "CloseHandle", return_value=1):
                supervisor.close()

    def test_close_retains_process_handle_after_wait_timeout_and_retries(self):
        supervisor = self.make_supervisor()
        process = self.launch_mocked_processes(supervisor, 1)[0]
        with patch.object(
            windows_job.kernel32, "WaitForSingleObject",
            side_effect=[WAIT_TIMEOUT, WAIT_OBJECT_0],
        ) as wait, patch.object(
            windows_job.kernel32, "CloseHandle", return_value=1
        ) as close_handle:
            with self.assertRaises(RuntimeError):
                supervisor.close()

            self.assertTrue(supervisor._closed)
            self.assertIn(process._handle, supervisor._processes)

            # The second close retries the retained process handle even though
            # the Job Object handle was already closed on the first attempt.
            supervisor.close()
            self.assertEqual(wait.call_count, 2)
            self.assertNotIn(process._handle, supervisor._processes)
            self.assertEqual(close_handle.call_count, 2)  # Job once, process once

    def test_close_does_not_forget_process_handle_when_close_handle_fails(self):
        supervisor = self.make_supervisor()
        process = self.launch_mocked_processes(supervisor, 1)[0]
        with patch.object(
            windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_OBJECT_0
        ), patch.object(
            windows_job.kernel32, "CloseHandle", side_effect=[1, 0, 1]
        ) as close_handle:
            with self.assertRaises(OSError):
                supervisor.close()
            self.assertIn(process._handle, supervisor._processes)

            supervisor.close()
            self.assertNotIn(process._handle, supervisor._processes)
            self.assertEqual(close_handle.call_count, 3)


    def test_failed_launch_retains_unresolved_suspended_process_for_close_retry(self):
        supervisor = self.make_supervisor()

        def fake_create_process(*args):
            info = args[-1]._obj
            info.hProcess = 700
            info.hThread = 1700
            info.dwProcessId = 777
            info.dwThreadId = 1777
            return 1

        with patch.object(
            windows_job.kernel32, "CreateProcessW",
            side_effect=fake_create_process,
        ), patch.object(
            windows_job.kernel32, "AssignProcessToJobObject", return_value=0
        ), patch.object(
            windows_job.kernel32, "TerminateProcess", side_effect=[0, 0]
        ) as terminate, patch.object(
            windows_job.kernel32, "WaitForSingleObject",
            side_effect=[WAIT_TIMEOUT, WAIT_OBJECT_0],
        ) as wait, patch.object(
            windows_job.kernel32, "CloseHandle", return_value=1
        ) as close_handle:
            with self.assertRaisesRegex(RuntimeError, "cleanup is unresolved"):
                supervisor.launch(sys.executable, ["-c", "pass"])

            self.assertIn(700, supervisor._pending_cleanup)
            # close() retries termination and verifies the original process
            # handle before releasing it.
            supervisor.close()
            self.assertNotIn(700, supervisor._pending_cleanup)
            self.assertEqual(terminate.call_count, 2)
            self.assertEqual(wait.call_count, 2)
            close_handle.assert_any_call(700)


if __name__ == "__main__":
    unittest.main(verbosity=2)
