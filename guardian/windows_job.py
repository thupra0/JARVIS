"""Windows Job Object process supervisor reference adapter.

This adapter is deliberately standalone. It is not wired into GuardianController,
does not authenticate Core/Executor identities, and does not provide IPC or
crash-recovery reconciliation. It launches only an explicit executable with
an argument vector, assigns the process while suspended, then resumes it.
"""
from __future__ import annotations

import ctypes
import os
import subprocess
import threading
import time
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from guardian.windows_path_policy import (
    reject_windows_reparse_points,
    validate_windows_path_syntax,
)


if os.name != "nt":  # pragma: no cover - platform guard
    raise OSError("WindowsJobSupervisor is available only on Windows")

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

HANDLE = wintypes.HANDLE
DWORD = wintypes.DWORD
BOOL = wintypes.BOOL
SIZE_T = ctypes.c_size_t
ULONG_PTR = ctypes.c_size_t

CREATE_SUSPENDED = 0x00000004
CREATE_NO_WINDOW = 0x08000000
CREATE_UNICODE_ENVIRONMENT = 0x00000400
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400
JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SYNCHRONIZE = 0x00100000
WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 0x102
INFINITE = 0xFFFFFFFF
STILL_ACTIVE = 259


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


class BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", DWORD),
        ("MinimumWorkingSetSize", SIZE_T),
        ("MaximumWorkingSetSize", SIZE_T),
        ("ActiveProcessLimit", DWORD),
        ("Affinity", ULONG_PTR),
        ("PriorityClass", DWORD),
        ("SchedulingClass", DWORD),
    ]


class EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", SIZE_T),
        ("JobMemoryLimit", SIZE_T),
        ("PeakProcessMemoryUsed", SIZE_T),
        ("PeakJobMemoryUsed", SIZE_T),
    ]


class STARTUPINFO(ctypes.Structure):
    _fields_ = [
        ("cb", DWORD), ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR), ("lpTitle", wintypes.LPWSTR),
        ("dwX", DWORD), ("dwY", DWORD), ("dwXSize", DWORD),
        ("dwYSize", DWORD), ("dwXCountChars", DWORD),
        ("dwYCountChars", DWORD), ("dwFillAttribute", DWORD),
        ("dwFlags", DWORD), ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.POINTER(ctypes.c_ubyte)),
        ("hStdInput", HANDLE), ("hStdOutput", HANDLE),
        ("hStdError", HANDLE),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", HANDLE), ("hThread", HANDLE),
        ("dwProcessId", DWORD), ("dwThreadId", DWORD),
    ]


@dataclass(frozen=True, slots=True)
class ManagedProcess:
    """Opaque supervisor-owned process handle token."""
    process_id: int
    _handle: int


def _build_environment_block(environment: dict[str, str] | None) -> str:
    """Build a bounded, explicit Unicode environment block without inheritance.

    The caller must deliberately select every variable the worker receives.
    Names are case-insensitively unique and cannot use Windows pseudo-variable
    syntax (names beginning with '=').
    """
    if environment is None:
        environment = {}
    if type(environment) is not dict:
        raise ValueError("environment must be an exact dict of string keys and values")
    entries: list[tuple[str, str]] = []
    seen: set[str] = set()
    for name, value in environment.items():
        if (
            type(name) is not str or not name or "=" in name or "\x00" in name
            or type(value) is not str or "\x00" in value
        ):
            raise ValueError("environment names and values must be valid NUL-free strings")
        folded = name.casefold()
        if folded in seen:
            raise ValueError("environment variable names must be case-insensitively unique")
        seen.add(folded)
        entries.append((name, value))
    entries.sort(key=lambda item: item[0].casefold())
    block = "\x00".join(f"{name}={value}" for name, value in entries) + "\x00\x00"
    try:
        units = len(block.encode("utf-16-le", "strict")) // 2
    except UnicodeEncodeError:
        raise ValueError("environment block contains invalid UTF-16 text") from None
    if units > 32767:
        raise ValueError("environment block exceeds the Windows limit")
    return block

def _check(result: object, operation: str) -> None:
    if not result:
        raise ctypes.WinError(ctypes.get_last_error(), operation)


def _configure_api() -> None:
    kernel32.CreateJobObjectW.restype = HANDLE
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel32.SetInformationJobObject.restype = BOOL
    kernel32.SetInformationJobObject.argtypes = [
        HANDLE, ctypes.c_int, ctypes.c_void_p, DWORD
    ]
    kernel32.CreateProcessW.restype = BOOL
    kernel32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
        BOOL, DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
        ctypes.POINTER(STARTUPINFO), ctypes.POINTER(PROCESS_INFORMATION),
    ]
    kernel32.AssignProcessToJobObject.restype = BOOL
    kernel32.AssignProcessToJobObject.argtypes = [HANDLE, HANDLE]
    kernel32.ResumeThread.restype = DWORD
    kernel32.ResumeThread.argtypes = [HANDLE]
    kernel32.TerminateProcess.restype = BOOL
    kernel32.TerminateProcess.argtypes = [HANDLE, wintypes.UINT]
    kernel32.TerminateJobObject.restype = BOOL
    kernel32.TerminateJobObject.argtypes = [HANDLE, wintypes.UINT]
    kernel32.IsProcessInJob.restype = BOOL
    kernel32.IsProcessInJob.argtypes = [
        HANDLE, HANDLE, ctypes.POINTER(BOOL)
    ]
    kernel32.WaitForSingleObject.restype = DWORD
    kernel32.WaitForSingleObject.argtypes = [HANDLE, DWORD]
    kernel32.GetExitCodeProcess.restype = BOOL
    kernel32.GetExitCodeProcess.argtypes = [HANDLE, ctypes.POINTER(DWORD)]
    kernel32.CloseHandle.restype = BOOL
    kernel32.CloseHandle.argtypes = [HANDLE]


class WindowsJobSupervisor:
    """Owns one non-breakaway Job Object and retained process handles.

    Closing the supervisor closes its Job Object. KILL_ON_JOB_CLOSE then asks
    Windows to terminate remaining assigned processes. Call close() explicitly
    and treat a failed termination/wait as unresolved, never as success.
    """

    def __init__(
        self, *, kill_on_close: bool = True, max_processes: int = 64,
        max_job_processes: int = 128,
    ) -> None:
        if type(kill_on_close) is not bool or not kill_on_close:
            raise ValueError("KILL_ON_JOB_CLOSE must remain enabled for this supervisor")
        if type(max_processes) is not int or not 1 <= max_processes <= 256:
            raise ValueError("max_processes must be an exact integer from 1 to 256")
        if (
            type(max_job_processes) is not int
            or not max_processes <= max_job_processes <= 4096
        ):
            raise ValueError(
                "max_job_processes must be an exact integer >= max_processes and <= 4096"
            )
        _configure_api()
        self._lock = threading.RLock()
        self._processes: dict[int, ManagedProcess] = {}  # keyed by retained HANDLE, not reusable PID
        self._pending_cleanup: dict[int, ManagedProcess] = {}
        self._pending_thread_handles: set[int] = set()
        self._max_processes = max_processes
        self._closed = False
        self._job = _check_handle(
            kernel32.CreateJobObjectW(None, None), "CreateJobObjectW"
        )
        limits = EXTENDED_LIMIT_INFORMATION()
        flags = (
            JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
            | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        )
        limits.BasicLimitInformation.LimitFlags = flags
        limits.BasicLimitInformation.ActiveProcessLimit = max_job_processes
        try:
            _check(
                kernel32.SetInformationJobObject(
                    self._job, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                    ctypes.byref(limits), ctypes.sizeof(limits)
                ),
                "SetInformationJobObject",
            )
        except Exception:
            kernel32.CloseHandle(self._job)
            self._job = None
            raise

    def launch(self, executable: str | os.PathLike[str],
               args: Sequence[str] = (), *,
               working_directory: str | os.PathLike[str] | None = None,
               environment: dict[str, str] | None = None) -> ManagedProcess:
        """Create suspended, assign to this job, then resume.

        Executable must be an absolute existing file. Arguments are individual
        strings; shell execution and caller-supplied raw command lines are not
        supported. The child receives only the explicitly supplied environment;
        the supervisor never inherits the caller's full environment.
        """
        with self._lock:
            self._ensure_open()
            if len(self._processes) + len(self._pending_cleanup) >= self._max_processes:
                raise RuntimeError("supervisor process capacity is exhausted")
            executable_path = validate_windows_path_syntax(
                executable, purpose="executable"
            )
            reject_windows_reparse_points(executable_path, purpose="executable")
            exe = Path(executable_path)
            if not exe.is_absolute() or not exe.is_file():
                raise ValueError("executable must be an absolute path to an existing file")
            exe = exe.resolve(strict=True)
            if type(args) not in (tuple, list) or len(args) > 256 or any(
                type(arg) is not str or "\x00" in arg for arg in args
            ):
                raise ValueError("args must be a bounded list/tuple of exact NUL-free strings")
            cwd = str(exe.parent)
            if working_directory is not None:
                working_path = validate_windows_path_syntax(
                    working_directory, purpose="working_directory"
                )
                reject_windows_reparse_points(
                    working_path, purpose="working_directory"
                )
                directory = Path(working_path)
                if not directory.is_absolute() or not directory.is_dir():
                    raise ValueError("working_directory must be an existing absolute directory")
                cwd = str(directory.resolve(strict=True))

            command = subprocess.list2cmdline([str(exe), *args])
            try:
                command_units = len(command.encode("utf-16-le", "strict")) // 2
            except UnicodeEncodeError:
                raise ValueError("command line contains invalid UTF-16 text") from None
            if command_units >= 32767:
                raise ValueError("command line exceeds the Windows CreateProcessW limit")
            command_buffer = ctypes.create_unicode_buffer(command)
            environment_block = _build_environment_block(environment)
            environment_buffer = ctypes.create_unicode_buffer(environment_block)
            startup = STARTUPINFO()
            startup.cb = ctypes.sizeof(STARTUPINFO)
            info = PROCESS_INFORMATION()
            flags = CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT

            _check(
                kernel32.CreateProcessW(
                    str(exe), command_buffer, None, None, False, flags,
                    ctypes.cast(environment_buffer, ctypes.c_void_p), cwd,
                    ctypes.byref(startup), ctypes.byref(info)
                ),
                "CreateProcessW",
            )
            process_handle = info.hProcess
            thread_handle = info.hThread
            try:
                _check(
                    kernel32.AssignProcessToJobObject(self._job, process_handle),
                    "AssignProcessToJobObject",
                )
                previous = kernel32.ResumeThread(thread_handle)
                if previous == 0xFFFFFFFF:
                    raise ctypes.WinError(ctypes.get_last_error(), "ResumeThread")
                if previous != 1:
                    raise RuntimeError(
                        f"unexpected initial thread suspend count: {previous}"
                    )
                managed = ManagedProcess(int(info.dwProcessId), int(process_handle))
                self._processes[managed._handle] = managed
                return managed
            except Exception:
                # Preserve the original handle before cleanup. If termination
                # or the wait is inconclusive, close() must retain the ability
                # to retry rather than orphaning an unverified suspended process.
                pending = ManagedProcess(
                    int(info.dwProcessId), int(process_handle)
                )
                with self._lock:
                    self._pending_cleanup[pending._handle] = pending
                try:
                    # Terminate only this process handle; never terminate
                    # unrelated processes already in the shared Job Object.
                    kernel32.TerminateProcess(process_handle, 1)
                    result = kernel32.WaitForSingleObject(process_handle, 5000)
                    if result != WAIT_OBJECT_0:
                        raise RuntimeError(
                            f"launch cleanup remains unresolved for PID {pending.process_id}"
                        )
                    _check(
                        kernel32.CloseHandle(process_handle),
                        "CloseHandle(failed launch process)",
                    )
                    with self._lock:
                        self._pending_cleanup.pop(pending._handle, None)
                except Exception as cleanup_error:
                    raise RuntimeError(
                        f"launch failed and process cleanup is unresolved for PID {pending.process_id}"
                    ) from cleanup_error
                raise
            finally:
                # A failed thread-handle close must remain owned for close()
                # retry; silently dropping it would leak a kernel handle.
                if thread_handle and not kernel32.CloseHandle(thread_handle):
                    with self._lock:
                        self._pending_thread_handles.add(int(thread_handle))

    def is_member(self, process: ManagedProcess) -> bool:
        with self._lock:
            self._require_owned(process)
            member = BOOL()
            _check(
                kernel32.IsProcessInJob(
                    HANDLE(process._handle), self._job, ctypes.byref(member)
                ),
                "IsProcessInJob",
            )
            return bool(member.value)

    def wait(self, process: ManagedProcess, timeout_ms: int = 0) -> int | None:
        if type(timeout_ms) is not int or not 0 <= timeout_ms <= 0xFFFFFFFE:
            raise ValueError("timeout_ms must be between 0 and 0xFFFFFFFE")
        with self._lock:
            self._require_owned(process)
            result = kernel32.WaitForSingleObject(process._handle, timeout_ms)
            if result == WAIT_TIMEOUT:
                return None
            if result != WAIT_OBJECT_0:
                raise ctypes.WinError(ctypes.get_last_error(), "WaitForSingleObject")
            code = DWORD()
            _check(
                kernel32.GetExitCodeProcess(process._handle, ctypes.byref(code)),
                "GetExitCodeProcess",
            )
            return int(code.value)

    def terminate_all(self, exit_code: int = 1, timeout_ms: int = 10000) -> bool:
        if type(exit_code) is not int or not 0 <= exit_code <= 0xFFFFFFFF:
            raise ValueError("exit_code must be an unsigned 32-bit integer")
        if type(timeout_ms) is not int or not 0 <= timeout_ms <= 0xFFFFFFFE:
            raise ValueError("timeout_ms must be between 0 and 0xFFFFFFFE")
        # Keep ownership stable through all waits. close(), wait(), and launch()
        # cannot close/reuse a retained HANDLE while this method is waiting on it.
        with self._lock:
            self._ensure_open()
            _check(
                kernel32.TerminateJobObject(self._job, exit_code),
                "TerminateJobObject",
            )
            all_exited = True
            deadline = time.monotonic() + timeout_ms / 1000
            # Failed-launch processes may not have been assigned to the Job
            # Object. They remain owned by retained handles and must be
            # explicitly terminated and waited here as well; otherwise this
            # method could report success while an unassigned child survives.
            pending = tuple(self._pending_cleanup.values())
            for process in pending:
                # A false return can mean the process already exited. The
                # retained-handle wait below is the authoritative evidence.
                kernel32.TerminateProcess(process._handle, exit_code)
            owned = (*tuple(self._processes.values()), *pending)
            for process in owned:
                remaining_ms = max(0, int((deadline - time.monotonic()) * 1000))
                result = kernel32.WaitForSingleObject(process._handle, remaining_ms)
                if result != WAIT_OBJECT_0:
                    all_exited = False
            return all_exited

    def close(self) -> None:
        # Serialize the entire close/retry sequence. Two concurrent close()
        # calls must never wait on and CloseHandle() the same retained HANDLE.
        with self._lock:
            self._closed = True
            if self._job:
                _check(kernel32.CloseHandle(self._job), "CloseHandle(Job Object)")
                self._job = None

            cleanup_deadline = time.monotonic() + 10.0
            unresolved = []
            for process in tuple(self._processes.values()):
                remaining_ms = max(
                    0, int((cleanup_deadline - time.monotonic()) * 1000)
                )
                result = kernel32.WaitForSingleObject(process._handle, remaining_ms)
                if result != WAIT_OBJECT_0:
                    unresolved.append(process.process_id)
                    continue
                _check(
                    kernel32.CloseHandle(process._handle),
                    "CloseHandle(Process)",
                )
                if self._processes.get(process._handle) == process:
                    del self._processes[process._handle]

            for process in tuple(self._pending_cleanup.values()):
                # Failed launches may not belong to this Job Object. Retry
                # termination by the original retained handle before waiting.
                kernel32.TerminateProcess(process._handle, 1)
                remaining_ms = max(
                    0, int((cleanup_deadline - time.monotonic()) * 1000)
                )
                result = kernel32.WaitForSingleObject(process._handle, remaining_ms)
                if result != WAIT_OBJECT_0:
                    unresolved.append(process.process_id)
                    continue
                _check(
                    kernel32.CloseHandle(process._handle),
                    "CloseHandle(PendingLaunchProcess)",
                )
                if self._pending_cleanup.get(process._handle) == process:
                    del self._pending_cleanup[process._handle]

            unresolved_threads = []
            for thread_handle in tuple(self._pending_thread_handles):
                if not kernel32.CloseHandle(thread_handle):
                    unresolved_threads.append(thread_handle)
                    continue
                self._pending_thread_handles.discard(thread_handle)

            if unresolved or unresolved_threads:
                raise RuntimeError(
                    "supervisor cleanup remains unresolved: "
                    f"processes={unresolved}, thread_handles={unresolved_threads}"
                )

    def _require_owned(self, process: ManagedProcess) -> None:
        self._ensure_open()
        if type(process) is not ManagedProcess:
            raise TypeError("process must be an exact ManagedProcess returned by this supervisor")
        if type(process.process_id) is not int or type(process._handle) is not int:
            raise TypeError("managed process identity fields must be exact integers")
        if self._processes.get(process._handle) != process:
            raise ValueError("process handle is not owned by this supervisor")

    def _ensure_open(self) -> None:
        if self._closed or not self._job:
            raise RuntimeError("supervisor is closed")


def _check_handle(handle: HANDLE, operation: str) -> int:
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error(), operation)
    return int(handle)
