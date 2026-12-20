"""Mocked Windows supervisor ownership tests.

These tests run on Windows CI but mock all Win32 process/job operations. They
create no operating-system processes and are safe for ordinary unit discovery.
"""
from __future__ import annotations

import ctypes
import os
import sys
import threading
import unittest
from pathlib import Path
from contextlib import contextmanager
from unittest.mock import patch

if os.name != "nt":
    raise unittest.SkipTest("WindowsJobSupervisor contract tests require Windows.")

from guardian import windows_job
from guardian.windows_job import ManagedProcess, WAIT_OBJECT_0, WAIT_TIMEOUT, WindowsJobSupervisor


@contextmanager
def _patch_creation_job_api(*, member_result: bool = True):
    def initialize(attributes, count, flags, required):
        if not attributes:
            required._obj.value = 256
            return 0
        return 1

    def is_member(process, job, member):
        member._obj.value = 1 if member_result else 0
        return 1

    with patch.object(
        windows_job.kernel32,
        "InitializeProcThreadAttributeList",
        side_effect=initialize,
    ), patch.object(
        windows_job.kernel32, "UpdateProcThreadAttribute", return_value=1
    ), patch.object(
        windows_job.kernel32, "IsProcessInJob", side_effect=is_member
    ):
        yield


class WindowsJobSupervisorOwnershipTests(unittest.TestCase):
    def test_environment_block_is_explicit_sorted_and_double_nul_terminated(self):
        block = windows_job._build_environment_block({"zVar": "last", "A_VAR": "first"})
        self.assertEqual(block, "A_VAR=first\x00zVar=last\x00\x00")
        self.assertEqual(windows_job._build_environment_block(None), "\x00\x00")

    def test_environment_block_rejects_ambiguous_or_malformed_entries(self):
        invalid = [
            {"": "x"}, {"A=B": "x"}, {"A": "x\x00y"},
            {"A": "1", "a": "2"}, {1: "x"}, {"A": 1},
        ]
        for environment in invalid:
            with self.subTest(environment=environment):
                with self.assertRaises(ValueError):
                    windows_job._build_environment_block(environment)
        with self.assertRaises(ValueError):
            windows_job._build_environment_block([("A", "1")])

    def test_environment_block_rejects_oversized_and_invalid_unicode(self):
        with self.assertRaises(ValueError):
            windows_job._build_environment_block({"A": "x" * 32767})
        with self.assertRaises(ValueError):
            windows_job._build_environment_block({"A": "\ud800"})

    def test_create_process_receives_explicit_unicode_environment(self):
        supervisor = self.make_supervisor()
        captured = {}

        def fake_create_process(*args):
            captured["flags"] = args[5]
            pointer = ctypes.cast(args[6], ctypes.POINTER(ctypes.c_wchar))
            chars = []
            index = 0
            while index < 32768:
                char = pointer[index]
                chars.append(char)
                index += 1
                if len(chars) >= 2 and chars[-1] == "\x00" and chars[-2] == "\x00":
                    break
            captured["environment"] = "".join(chars)
            info = args[-1]._obj
            info.hProcess = 222
            info.hThread = 1222
            info.dwProcessId = 4222
            info.dwThreadId = 5222
            return 1

        try:
            with patch.object(
                windows_job.kernel32, "CreateProcessW", side_effect=fake_create_process
            ), _patch_creation_job_api(), patch.object(
                windows_job.kernel32, "ResumeThread", return_value=1
            ), patch.object(
                windows_job.kernel32, "CloseHandle", return_value=1
            ):
                process = supervisor.launch(
                    sys.executable, ["-c", "pass"],
                    environment={"JARVIS_TEST": "isolated"},
                )
            self.assertTrue(captured["flags"] & windows_job.CREATE_UNICODE_ENVIRONMENT)
            self.assertEqual(captured["environment"], "JARVIS_TEST=isolated\x00\x00")
            self.assertEqual(process.process_id, 4222)
        finally:
            with patch.object(windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_OBJECT_0), patch.object(windows_job.kernel32, "CloseHandle", return_value=1):
                supervisor.close()

    def make_supervisor(self, *, max_processes: int = 64) -> WindowsJobSupervisor:
        def query_empty_job(job, info_class, buffer, size, returned):
            buffer._obj.ActiveProcesses = 0
            return 1

        def get_exit_code(handle, buffer):
            buffer._obj.value = 0
            return 1

        query_patch = patch.object(
            windows_job.kernel32,
            "QueryInformationJobObject",
            side_effect=query_empty_job,
        )
        query_patch.start()
        self.addCleanup(query_patch.stop)
        exit_code_patch = patch.object(
            windows_job.kernel32, "GetExitCodeProcess", side_effect=get_exit_code
        )
        exit_code_patch.start()
        self.addCleanup(exit_code_patch.stop)
        with patch.object(
            windows_job.kernel32, "CreateJobObjectW", return_value=101
        ), patch.object(
            windows_job.kernel32, "SetInformationJobObject", return_value=1
        ):
            return WindowsJobSupervisor(max_processes=max_processes)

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
        ), _patch_creation_job_api(), patch.object(
            windows_job.kernel32, "ResumeThread", return_value=1
        ), patch.object(
            windows_job.kernel32, "CloseHandle", return_value=1
        ):
            for _ in range(count):
                processes.append(supervisor.launch(sys.executable, ["-c", "pass"]))
        return processes

    def test_generic_launch_uses_creation_time_job_list_before_resume(self):
        supervisor = self.make_supervisor()
        captured = {}

        def initialize(attributes, count, flags, required):
            if not attributes:
                required._obj.value = 256
                return 0
            return 1

        def update(attributes, flags, attribute, value, size, previous, returned):
            captured["attribute"] = attribute
            captured["job_handle"] = ctypes.cast(
                value, ctypes.POINTER(ctypes.c_void_p)
            )[0]
            return 1

        def create_process(*args):
            captured["flags"] = args[5]
            startup = ctypes.cast(
                args[-2], ctypes.POINTER(windows_job.STARTUPINFOEX)
            ).contents
            captured["startup_cb"] = startup.StartupInfo.cb
            info = args[-1]._obj
            info.hProcess = 222
            info.hThread = 1222
            info.dwProcessId = 4222
            info.dwThreadId = 5222
            return 1

        def is_member(process, job, member):
            member._obj.value = 1
            captured["membership_verified"] = True
            return 1

        def resume(thread_handle):
            self.assertTrue(captured["membership_verified"])
            self.assertIn(222, supervisor._processes)
            self.assertIn(222, supervisor._suspended_thread_handles)
            return 1

        try:
            with patch.object(
                windows_job.kernel32, "InitializeProcThreadAttributeList",
                side_effect=initialize,
            ), patch.object(
                windows_job.kernel32, "UpdateProcThreadAttribute",
                side_effect=update,
            ), patch.object(
                windows_job.kernel32, "CreateProcessW",
                side_effect=create_process,
            ), patch.object(
                windows_job.kernel32, "IsProcessInJob",
                side_effect=is_member,
            ), patch.object(
                windows_job.kernel32, "ResumeThread", side_effect=resume
            ), patch.object(
                windows_job.kernel32, "CloseHandle", return_value=1
            ):
                process = supervisor.launch(sys.executable, ["-c", "pass"])

            self.assertEqual(
                captured["attribute"], windows_job.PROC_THREAD_ATTRIBUTE_JOB_LIST
            )
            self.assertEqual(captured["job_handle"].value, 101)
            self.assertTrue(captured["flags"] & windows_job.EXTENDED_STARTUPINFO_PRESENT)
            self.assertEqual(
                captured["startup_cb"], ctypes.sizeof(windows_job.STARTUPINFOEX)
            )
            self.assertEqual(process.process_id, 4222)
        finally:
            with patch.object(
                windows_job.kernel32, "WaitForSingleObject",
                return_value=WAIT_OBJECT_0,
            ), patch.object(
                windows_job.kernel32, "CloseHandle", return_value=1
            ):
                supervisor.close()

    def test_job_object_enforces_total_process_tree_limit(self):
        captured = []
        def capture_limits(job, info_class, pointer, size):
            limits = pointer._obj
            captured.append((
                int(limits.BasicLimitInformation.LimitFlags),
                int(limits.BasicLimitInformation.ActiveProcessLimit),
            ))
            return 1
        with patch.object(
            windows_job.kernel32, "CreateJobObjectW", return_value=101
        ), patch.object(
            windows_job.kernel32, "SetInformationJobObject", side_effect=capture_limits
        ):
            supervisor = WindowsJobSupervisor(
                max_processes=8, max_job_processes=24
            )
        flags, active_limit = captured[0]
        self.assertTrue(flags & windows_job.JOB_OBJECT_LIMIT_ACTIVE_PROCESS)
        self.assertTrue(flags & windows_job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)
        self.assertEqual(active_limit, 24)
        def query_empty_job(job, info_class, buffer, size, returned):
            buffer._obj.ActiveProcesses = 0
            return 1
        with patch.object(
            windows_job.kernel32, "QueryInformationJobObject",
            side_effect=query_empty_job,
        ), patch.object(
            windows_job.kernel32, "CloseHandle", return_value=1
        ):
            supervisor.close()

    def test_job_process_tree_limit_must_cover_direct_launch_limit(self):
        with self.assertRaises(ValueError):
            WindowsJobSupervisor(max_processes=8, max_job_processes=7)
        with self.assertRaises(ValueError):
            WindowsJobSupervisor(max_job_processes=True)

    def test_supervisor_cannot_disable_kill_on_job_close(self):
        with self.assertRaisesRegex(ValueError, "KILL_ON_JOB_CLOSE"):
            WindowsJobSupervisor(kill_on_close=False)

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

    def test_concurrent_close_calls_never_close_same_handle_twice(self):
        supervisor = self.make_supervisor()
        self.launch_mocked_processes(supervisor, 1)
        wait_entered = threading.Event()
        release_wait = threading.Event()
        finished = []
        second_started = threading.Event()
        def fake_wait(handle, timeout_ms):
            if threading.current_thread().name == "first-close-test":
                wait_entered.set()
                if not release_wait.wait(timeout=3):
                    return WAIT_TIMEOUT
            return WAIT_OBJECT_0
        def close_worker(label):
            if label == "second":
                second_started.set()
            supervisor.close()
            finished.append(label)
        with patch.object(
            windows_job.kernel32, "WaitForSingleObject", side_effect=fake_wait
        ), patch.object(
            windows_job.kernel32, "CloseHandle", return_value=1
        ) as close_handle:
            first = threading.Thread(
                name="first-close-test", target=lambda: close_worker("first")
            )
            second = threading.Thread(
                name="second-close-test", target=lambda: close_worker("second")
            )
            first.start()
            self.assertTrue(wait_entered.wait(timeout=2))
            second.start()
            self.assertTrue(second_started.wait(timeout=2))
            self.assertEqual(finished, [])
            release_wait.set()
            first.join(timeout=3)
            second.join(timeout=3)
            self.assertFalse(first.is_alive())
            self.assertFalse(second.is_alive())
            self.assertCountEqual(finished, ["first", "second"])
            self.assertEqual(close_handle.call_count, 2)  # Job and process exactly once

    def test_close_retains_process_handle_after_wait_timeout_and_retries(self):
        supervisor = self.make_supervisor()
        process = self.launch_mocked_processes(supervisor, 1)[0]
        with patch.object(
            windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_TIMEOUT
        ), patch.object(
            windows_job.time, "monotonic", side_effect=[100.0, 111.0]
        ), patch.object(
            windows_job.kernel32, "CloseHandle", return_value=1
        ):
            with self.assertRaises(RuntimeError):
                supervisor.close()
            self.assertTrue(supervisor._closed)
            self.assertEqual(supervisor._job, 101)
            self.assertIn(process._handle, supervisor._processes)

        # The retry waits for the retained process handle, caches its exit
        # code, then closes the Job Object only after accounting is empty.
        with patch.object(
            windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_OBJECT_0
        ), patch.object(
            windows_job.kernel32, "CloseHandle", return_value=1
        ):
            supervisor.close()
        self.assertNotIn(process._handle, supervisor._processes)
        self.assertEqual(supervisor.wait(process, 0), 0)
        self.assertIsNone(supervisor._job)

    def test_close_does_not_forget_process_handle_when_close_handle_fails(self):
        supervisor = self.make_supervisor()
        process = self.launch_mocked_processes(supervisor, 1)[0]
        with patch.object(
            windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_OBJECT_0
        ), patch.object(
            windows_job.time, "monotonic", side_effect=[100.0, 111.0]
        ), patch.object(
            windows_job.kernel32, "CloseHandle", return_value=0
        ):
            with self.assertRaises(RuntimeError):
                supervisor.close()
            self.assertIn(process._handle, supervisor._processes)
            self.assertEqual(supervisor._job, 101)

        with patch.object(
            windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_OBJECT_0
        ), patch.object(
            windows_job.kernel32, "CloseHandle", return_value=1
        ):
            supervisor.close()
        self.assertNotIn(process._handle, supervisor._processes)
        self.assertEqual(supervisor.wait(process, 0), 0)
        self.assertIsNone(supervisor._job)

    def test_terminate_all_includes_unassigned_pending_launch_cleanup(self):
        supervisor = self.make_supervisor()
        pending = ManagedProcess(707, 707)
        supervisor._pending_cleanup[pending._handle] = pending
        try:
            with patch.object(
                windows_job.kernel32, "TerminateJobObject", return_value=1
            ) as terminate_job, patch.object(
                windows_job.kernel32, "TerminateProcess", return_value=1
            ) as terminate_process, patch.object(
                windows_job.kernel32, "WaitForSingleObject",
                side_effect=[WAIT_TIMEOUT, WAIT_OBJECT_0],
            ) as wait, patch.object(
                windows_job.kernel32, "CloseHandle", return_value=1
            ):
                self.assertFalse(supervisor.terminate_all(timeout_ms=0))
                self.assertTrue(supervisor.terminate_all(timeout_ms=0))
                terminate_job.assert_called_once_with(101, 1)
                self.assertEqual(terminate_process.call_count, 2)
                self.assertEqual(wait.call_args_list, [
                    unittest.mock.call(707, 0),
                    unittest.mock.call(707, 0),
                ])
            self.assertNotIn(pending._handle, supervisor._pending_cleanup)
        finally:
            with patch.object(
                windows_job.kernel32, "TerminateProcess", return_value=1
            ), patch.object(
                windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_OBJECT_0
            ), patch.object(
                windows_job.kernel32, "CloseHandle", return_value=1
            ):
                supervisor.close()

    def test_terminate_all_does_not_report_success_while_untracked_descendant_remains(self):
        supervisor = self.make_supervisor()
        process = self.launch_mocked_processes(supervisor, 1)[0]
        active_counts = iter((1, 0))

        def query_active(job, info_class, buffer, size, returned):
            buffer._obj.ActiveProcesses = next(active_counts)
            return 1

        try:
            with patch.object(
                windows_job.kernel32, "QueryInformationJobObject",
                side_effect=query_active,
            ), patch.object(
                windows_job.kernel32, "TerminateJobObject", return_value=1
            ), patch.object(
                windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_OBJECT_0
            ), patch.object(
                windows_job.kernel32, "CloseHandle", return_value=1
            ):
                # The tracked parent handle is signalled, but one untracked
                # descendant is still counted by the Job Object.
                self.assertFalse(supervisor.terminate_all(timeout_ms=0))
                self.assertTrue(supervisor.terminate_all(timeout_ms=0))
                self.assertEqual(supervisor.wait(process, 0), 0)
                with patch.object(windows_job.kernel32, "CreateProcessW") as create:
                    with self.assertRaisesRegex(RuntimeError, "shutdown has started"):
                        supervisor.launch(sys.executable, ["-c", "pass"])
                    create.assert_not_called()
        finally:
            with patch.object(windows_job.kernel32, "CloseHandle", return_value=1):
                supervisor.close()

    def test_wait_for_graceful_exit_waits_for_descendants_without_terminating_job(self):
        supervisor = self.make_supervisor()
        process = self.launch_mocked_processes(supervisor, 1)[0]
        active_counts = iter((1, 0))

        def query_active(job, info_class, buffer, size, returned):
            buffer._obj.ActiveProcesses = next(active_counts)
            return 1

        try:
            with patch.object(
                windows_job.kernel32, "QueryInformationJobObject",
                side_effect=query_active,
            ), patch.object(
                windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_OBJECT_0
            ), patch.object(
                windows_job.kernel32, "CloseHandle", return_value=1
            ), patch.object(
                windows_job.kernel32, "TerminateJobObject"
            ) as terminate:
                # The direct worker is reaped, but an untracked descendant is
                # still active. Graceful wait returns false without escalation.
                self.assertFalse(supervisor.wait_for_graceful_exit(timeout_ms=0))
                self.assertTrue(supervisor.wait_for_graceful_exit(timeout_ms=0))
                terminate.assert_not_called()
                self.assertEqual(supervisor.wait(process, 0), 0)
        finally:
            with patch.object(windows_job.kernel32, "CloseHandle", return_value=1):
                supervisor.close()

    def test_repeated_graceful_waits_cannot_extend_fifteen_second_deadline(self):
        supervisor = self.make_supervisor()
        self.launch_mocked_processes(supervisor, 1)

        def query_active(job, info_class, buffer, size, returned):
            buffer._obj.ActiveProcesses = 1
            return 1

        try:
            with patch.object(
                windows_job.time, "monotonic",
                side_effect=[100.0, 116.0, 120.0, 121.0],
            ), patch.object(
                windows_job.kernel32, "QueryInformationJobObject",
                side_effect=query_active,
            ), patch.object(
                windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_TIMEOUT
            ):
                self.assertFalse(supervisor.wait_for_graceful_exit(timeout_ms=15000))
                self.assertEqual(supervisor._graceful_deadline, 115.0)
                self.assertFalse(supervisor.wait_for_graceful_exit(timeout_ms=15000))
                self.assertEqual(supervisor._graceful_deadline, 115.0)
        finally:
            with patch.object(
                windows_job.kernel32, "QueryInformationJobObject",
                side_effect=lambda job, info_class, buffer, size, returned: (
                    setattr(buffer._obj, "ActiveProcesses", 0) or 1
                ),
            ), patch.object(
                windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_OBJECT_0
            ), patch.object(
                windows_job.kernel32, "CloseHandle", return_value=1
            ):
                supervisor.close()

    def test_graceful_exit_timeout_is_bounded_and_cannot_follow_termination(self):
        supervisor = self.make_supervisor()
        with self.assertRaises(ValueError):
            supervisor.wait_for_graceful_exit(timeout_ms=15001)
        with patch.object(
            windows_job.kernel32, "TerminateJobObject", return_value=1
        ), patch.object(
            windows_job.kernel32, "QueryInformationJobObject",
            side_effect=lambda job, info_class, buffer, size, returned: (
                setattr(buffer._obj, "ActiveProcesses", 0) or 1
            ),
        ), patch.object(
            windows_job.kernel32, "CloseHandle", return_value=1
        ):
            supervisor.request_termination()
            with self.assertRaisesRegex(RuntimeError, "termination was already requested"):
                supervisor.wait_for_graceful_exit(timeout_ms=0)
            supervisor.close()

    def test_request_termination_closes_launch_gate_and_is_not_reissued(self):
        supervisor = self.make_supervisor()
        with patch.object(
            windows_job.kernel32, "TerminateJobObject", return_value=1
        ) as terminate, patch.object(
            windows_job.kernel32, "QueryInformationJobObject",
            side_effect=lambda job, info_class, buffer, size, returned: (
                setattr(buffer._obj, "ActiveProcesses", 0) or 1
            ),
        ), patch.object(
            windows_job.kernel32, "CloseHandle", return_value=1
        ):
            supervisor.request_termination(exit_code=7)
            with patch.object(windows_job.kernel32, "CreateProcessW") as create:
                with self.assertRaisesRegex(RuntimeError, "shutdown has started"):
                    supervisor.launch(sys.executable, ["-c", "pass"])
                create.assert_not_called()
            self.assertTrue(supervisor.terminate_all(timeout_ms=0))
            terminate.assert_called_once_with(101, 7)
            supervisor.close()

    def test_terminate_all_waits_out_transient_accounting_count_above_limit(self):
        supervisor = self.make_supervisor()
        active_counts = iter((129, 0))

        def query_active(job, info_class, buffer, size, returned):
            buffer._obj.ActiveProcesses = next(active_counts)
            return 1

        try:
            with patch.object(
                windows_job.kernel32, "QueryInformationJobObject",
                side_effect=query_active,
            ), patch.object(
                windows_job.kernel32, "TerminateJobObject", return_value=1
            ):
                # Windows can temporarily increment ActiveProcesses for a
                # rejected association until its process references are gone.
                self.assertFalse(supervisor.terminate_all(timeout_ms=0))
                self.assertTrue(supervisor.terminate_all(timeout_ms=0))
        finally:
            with patch.object(windows_job.kernel32, "CloseHandle", return_value=1):
                supervisor.close()

    def test_terminate_all_fails_closed_when_job_accounting_query_fails(self):
        supervisor = self.make_supervisor()
        try:
            with patch.object(
                windows_job.kernel32, "QueryInformationJobObject", return_value=0
            ), patch.object(
                windows_job.kernel32, "TerminateJobObject", return_value=1
            ), patch.object(
                windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_OBJECT_0
            ):
                self.assertFalse(supervisor.terminate_all(timeout_ms=0))
        finally:
            with patch.object(windows_job.kernel32, "CloseHandle", return_value=1):
                supervisor.close()

    def test_close_terminates_job_but_retains_handle_when_accounting_query_fails(self):
        supervisor = self.make_supervisor()
        with patch.object(
            windows_job.kernel32, "QueryInformationJobObject", return_value=0
        ), patch.object(
            windows_job.kernel32, "TerminateJobObject", return_value=1
        ) as terminate, patch.object(
            windows_job.kernel32, "CloseHandle"
        ) as close_handle:
            with self.assertRaises(OSError):
                supervisor.close()
            terminate.assert_called_once_with(101, 1)
            close_handle.assert_not_called()
            self.assertEqual(supervisor._job, 101)
            self.assertTrue(supervisor._termination_requested)

        with patch.object(
            windows_job.kernel32, "QueryInformationJobObject",
            side_effect=lambda job, info_class, buffer, size, returned: (
                setattr(buffer._obj, "ActiveProcesses", 0) or 1
            ),
        ), patch.object(
            windows_job.kernel32, "CloseHandle", return_value=1
        ):
            supervisor.close()
        self.assertIsNone(supervisor._job)

    def test_close_does_not_extend_termination_evidence_deadline(self):
        supervisor = self.make_supervisor()
        process = self.launch_mocked_processes(supervisor, 1)[0]

        def query_active(job, info_class, buffer, size, returned):
            buffer._obj.ActiveProcesses = 1
            return 1

        with patch.object(
            windows_job.time, "monotonic", side_effect=[100.0, 104.0, 106.0, 107.0]
        ), patch.object(
            windows_job.kernel32, "QueryInformationJobObject",
            side_effect=query_active,
        ), patch.object(
            windows_job.kernel32, "TerminateJobObject", return_value=1
        ) as terminate, patch.object(
            windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_TIMEOUT
        ), patch.object(
            windows_job.kernel32, "CloseHandle"
        ) as close_handle:
            supervisor.request_termination()
            self.assertFalse(supervisor.terminate_all(timeout_ms=5000))
            with self.assertRaises(RuntimeError):
                supervisor.close()
            terminate.assert_called_once_with(101, 1)
            close_handle.assert_not_called()
            self.assertEqual(supervisor._job, 101)

        # The retry can finish once the descendants have exited, but it uses
        # the original deadline and never reopens the evidence window.
        with patch.object(
            windows_job.kernel32, "QueryInformationJobObject",
            side_effect=lambda job, info_class, buffer, size, returned: (
                setattr(buffer._obj, "ActiveProcesses", 0) or 1
            ),
        ), patch.object(
            windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_OBJECT_0
        ), patch.object(
            windows_job.kernel32, "CloseHandle", return_value=1
        ):
            supervisor.close()
        self.assertEqual(supervisor.wait(process, 0), 0)
        self.assertIsNone(supervisor._job)

    def test_close_retains_job_handle_when_descendants_cannot_be_verified_exited(self):
        supervisor = self.make_supervisor()
        self.launch_mocked_processes(supervisor, 1)

        def query_active(job, info_class, buffer, size, returned):
            buffer._obj.ActiveProcesses = 1
            return 1

        try:
            with patch.object(
                windows_job.kernel32, "QueryInformationJobObject",
                side_effect=query_active,
            ), patch.object(
                windows_job.kernel32, "TerminateJobObject", return_value=1
            ), patch.object(
                windows_job.time, "monotonic", side_effect=[100.0, 111.0]
            ), patch.object(
                windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_OBJECT_0
            ), patch.object(
                windows_job.kernel32, "CloseHandle", return_value=1
            ) as close_handle:
                with self.assertRaisesRegex(RuntimeError, "active processes"):
                    supervisor.close()
                self.assertEqual(supervisor._job, 101)
                close_handle.assert_called_once_with(200)
        finally:
            def query_empty(job, info_class, buffer, size, returned):
                buffer._obj.ActiveProcesses = 0
                return 1
            with patch.object(
                windows_job.kernel32, "QueryInformationJobObject",
                side_effect=query_empty,
            ), patch.object(
                windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_OBJECT_0
            ), patch.object(
                windows_job.kernel32, "CloseHandle", return_value=1
            ):
                supervisor.close()

    def test_terminate_all_rejects_invalid_timeout_before_job_termination(self):
        supervisor = self.make_supervisor()
        try:
            with patch.object(
                windows_job.kernel32, "TerminateJobObject", return_value=1
            ) as terminate:
                for invalid in (-1, 5001, 0xFFFFFFFF, True, 1.5):
                    with self.subTest(timeout_ms=invalid):
                        with self.assertRaises(ValueError):
                            supervisor.terminate_all(timeout_ms=invalid)
                terminate.assert_not_called()
        finally:
            with patch.object(windows_job.kernel32, "CloseHandle", return_value=1):
                supervisor.close()

    def test_terminate_all_holds_ownership_lock_until_waits_finish(self):
        supervisor = self.make_supervisor()
        process = self.launch_mocked_processes(supervisor, 1)[0]
        wait_entered = threading.Event()
        release_wait = threading.Event()
        close_started = threading.Event()
        close_finished = threading.Event()
        terminate_results = []

        def fake_wait(handle, timeout_ms):
            if threading.current_thread().name == "terminate-all-test":
                wait_entered.set()
                if not release_wait.wait(timeout=3):
                    return WAIT_TIMEOUT
            return WAIT_OBJECT_0

        def close_supervisor():
            close_started.set()
            supervisor.close()
            close_finished.set()

        with patch.object(
            windows_job.kernel32, "TerminateJobObject", return_value=1
        ), patch.object(
            windows_job.kernel32, "WaitForSingleObject", side_effect=fake_wait
        ), patch.object(
            windows_job.kernel32, "CloseHandle", return_value=1
        ):
            terminate_thread = threading.Thread(
                name="terminate-all-test",
                target=lambda: terminate_results.append(supervisor.terminate_all()),
            )
            close_thread = threading.Thread(target=close_supervisor)
            terminate_thread.start()
            self.assertTrue(wait_entered.wait(timeout=2))
            close_thread.start()
            self.assertTrue(close_started.wait(timeout=2))
            self.assertFalse(close_finished.wait(timeout=0.05))
            release_wait.set()
            terminate_thread.join(timeout=3)
            close_thread.join(timeout=3)

        self.assertFalse(terminate_thread.is_alive())
        self.assertFalse(close_thread.is_alive())
        self.assertEqual(terminate_results, [True])
        self.assertTrue(close_finished.is_set())
        self.assertNotIn(process._handle, supervisor._processes)

    def test_launch_rejects_unbounded_or_hostile_argument_sequences(self):
        supervisor = self.make_supervisor()
        class HostileString(str):
            pass
        invalid_arguments = (
            "not-an-argument-vector",
            b"not-an-argument-vector",
            [HostileString("hostile")],
            ["contains" + chr(0) + "nul"],
            ["x" * 32768],
            ["ok"] * 257,
        )
        try:
            with patch.object(
                windows_job.kernel32, "CreateProcessW"
            ) as create_process:
                for arguments in invalid_arguments:
                    with self.subTest(arguments_type=type(arguments).__name__):
                        with self.assertRaises(ValueError):
                            supervisor.launch(sys.executable, arguments)
                create_process.assert_not_called()
        finally:
            with patch.object(windows_job.kernel32, "CloseHandle", return_value=1):
                supervisor.close()

    def test_require_owned_rejects_managed_process_subclasses(self):
        supervisor = self.make_supervisor()
        process = self.launch_mocked_processes(supervisor, 1)[0]
        class HostileManagedProcess(windows_job.ManagedProcess):
            def __eq__(self, other):
                raise AssertionError("overridden equality executed")
        forged = HostileManagedProcess(process.process_id, process._handle)
        try:
            with self.assertRaises(TypeError):
                supervisor.is_member(forged)
        finally:
            with patch.object(
                windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_OBJECT_0
            ), patch.object(windows_job.kernel32, "CloseHandle", return_value=1):
                supervisor.close()

    def test_launch_rejects_unexpected_initial_suspend_count(self):
        supervisor = self.make_supervisor()
        def fake_create_process(*args):
            info = args[-1]._obj
            info.hProcess = 710
            info.hThread = 1710
            info.dwProcessId = 778
            info.dwThreadId = 1778
            return 1
        with patch.object(
            windows_job.kernel32, "CreateProcessW", side_effect=fake_create_process
        ), _patch_creation_job_api(), patch.object(
            windows_job.kernel32, "ResumeThread", return_value=2
        ), patch.object(
            windows_job.kernel32, "TerminateProcess", return_value=1
        ) as terminate, patch.object(
            windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_OBJECT_0
        ), patch.object(
            windows_job.kernel32, "CloseHandle", return_value=1
        ):
            with self.assertRaisesRegex(RuntimeError, "suspend count"):
                supervisor.launch(sys.executable, ["-c", "pass"])
            terminate.assert_called_once()
            self.assertEqual(terminate.call_args.args[0].value, 710)
            self.assertEqual(terminate.call_args.args[1], 1)
            self.assertEqual(supervisor._processes, {})
            self.assertEqual(supervisor._pending_cleanup, {})

    def test_launch_rejects_unc_executable_and_working_directory(self):
        supervisor = self.make_supervisor()
        unc_share = chr(92) * 2 + "server" + chr(92) + "share"
        try:
            with patch.object(
                windows_job.kernel32, "CreateProcessW"
            ) as create_process:
                with self.assertRaisesRegex(ValueError, "UNC"):
                    supervisor.launch(unc_share + chr(92) + "tool.exe")
                with self.assertRaisesRegex(ValueError, "UNC"):
                    supervisor.launch(
                        sys.executable, ["-c", "pass"],
                        working_directory=unc_share,
                    )
                create_process.assert_not_called()
        finally:
            with patch.object(windows_job.kernel32, "CloseHandle", return_value=1):
                supervisor.close()

    def test_default_working_directory_is_executable_parent(self):
        supervisor = self.make_supervisor()
        captured = []
        def fake_create_process(*args):
            captured.append(args[7])
            info = args[-1]._obj
            info.hProcess = 730
            info.hThread = 1730
            info.dwProcessId = 780
            info.dwThreadId = 1780
            return 1
        with patch.object(
            windows_job.kernel32, "CreateProcessW", side_effect=fake_create_process
        ), _patch_creation_job_api(), patch.object(
            windows_job.kernel32, "ResumeThread", return_value=1
        ), patch.object(
            windows_job.kernel32, "CloseHandle", return_value=1
        ):
            supervisor.launch(sys.executable, ["-c", "pass"])
        self.assertEqual(captured, [str(Path(sys.executable).resolve().parent)])
        with patch.object(
            windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_OBJECT_0
        ), patch.object(windows_job.kernel32, "CloseHandle", return_value=1):
            supervisor.close()

    def test_supervisor_enforces_process_capacity_before_create(self):
        supervisor = self.make_supervisor(max_processes=1)
        process = self.launch_mocked_processes(supervisor, 1)[0]
        try:
            with patch.object(windows_job.kernel32, "CreateProcessW") as create_process:
                with self.assertRaisesRegex(RuntimeError, "capacity"):
                    supervisor.launch(sys.executable, ["-c", "pass"])
                create_process.assert_not_called()
        finally:
            with patch.object(
                windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_OBJECT_0
            ), patch.object(windows_job.kernel32, "CloseHandle", return_value=1):
                supervisor.close()
        self.assertNotIn(process._handle, supervisor._processes)

    def test_failed_thread_handle_close_is_retained_for_retry(self):
        supervisor = self.make_supervisor()
        def fake_create_process(*args):
            info = args[-1]._obj
            info.hProcess = 720
            info.hThread = 1720
            info.dwProcessId = 779
            info.dwThreadId = 1779
            return 1
        with patch.object(
            windows_job.kernel32, "CreateProcessW", side_effect=fake_create_process
        ), _patch_creation_job_api(), patch.object(
            windows_job.kernel32, "ResumeThread", return_value=1
        ), patch.object(
            windows_job.kernel32, "CloseHandle", return_value=0
        ):
            process = supervisor.launch(sys.executable, ["-c", "pass"])
        self.assertIn(1720, supervisor._pending_thread_handles)
        with patch.object(
            windows_job.kernel32, "WaitForSingleObject", return_value=WAIT_OBJECT_0
        ), patch.object(
            windows_job.kernel32, "CloseHandle", side_effect=[1, 1, 1]
        ) as close_handle:
            supervisor.close()
        self.assertNotIn(1720, supervisor._pending_thread_handles)
        self.assertEqual(close_handle.call_count, 3)
        self.assertNotIn(process._handle, supervisor._processes)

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
        ), _patch_creation_job_api(member_result=False), patch.object(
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
