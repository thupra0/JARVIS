"""Windows Job Object process supervisor reference adapter.

This is a Windows process-supervision adapter, not a complete Guardian runtime.
It includes a bounded AppContainer launch path with explicit process/thread
DACLs and creation-time Job Object assignment. It is not yet wired into
GuardianController or a production service loop and does not provide IPC,
key provisioning or crash-recovery reconciliation. Its stronger
terminate_all_and_verify() method verifies that the Job Object's kernel
ActiveProcesses count reaches zero; this is not evidence about processes or
resources outside that Job Object.
"""
from __future__ import annotations

import ctypes
import os
import re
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
EXTENDED_STARTUPINFO_PRESENT = 0x00080000
PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
PROC_THREAD_ATTRIBUTE_JOB_LIST = 0x0002000D
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION = 1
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


class BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("TotalUserTime", ctypes.c_longlong),
        ("TotalKernelTime", ctypes.c_longlong),
        ("ThisPeriodTotalUserTime", ctypes.c_longlong),
        ("ThisPeriodTotalKernelTime", ctypes.c_longlong),
        ("TotalPageFaultCount", DWORD),
        ("TotalProcesses", DWORD),
        ("ActiveProcesses", DWORD),
        ("TotalTerminatedProcesses", DWORD),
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


class STARTUPINFOEX(ctypes.Structure):
    _fields_ = [("StartupInfo", STARTUPINFO), ("lpAttributeList", ctypes.c_void_p)]


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", BOOL),
    ]


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", DWORD)]


class SECURITY_CAPABILITIES(ctypes.Structure):
    _fields_ = [
        ("AppContainerSid", ctypes.c_void_p),
        ("Capabilities", ctypes.POINTER(SID_AND_ATTRIBUTES)),
        ("CapabilityCount", DWORD),
        ("Reserved", DWORD),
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
    thread_id: int = 0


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
    kernel32.QueryInformationJobObject.restype = BOOL
    kernel32.QueryInformationJobObject.argtypes = [
        HANDLE, ctypes.c_int, ctypes.c_void_p, DWORD, ctypes.c_void_p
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
    kernel32.InitializeProcThreadAttributeList.argtypes = [
        ctypes.c_void_p, DWORD, DWORD, ctypes.POINTER(SIZE_T)
    ]
    kernel32.InitializeProcThreadAttributeList.restype = BOOL
    kernel32.UpdateProcThreadAttribute.argtypes = [
        ctypes.c_void_p, DWORD, SIZE_T, ctypes.c_void_p, SIZE_T,
        ctypes.c_void_p, ctypes.c_void_p,
    ]
    kernel32.UpdateProcThreadAttribute.restype = BOOL
    kernel32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
    kernel32.DeleteProcThreadAttributeList.restype = None

    kernel32.CloseHandle.argtypes = [HANDLE]


class WindowsJobSupervisor:
    """Owns one non-breakaway Job Object and retained process handles.

    Both public terminate_all() entry points release retained process handles
    and require JobObjectBasicAccountingInformation.ActiveProcesses == 0
    before reporting a drained Job Object. Neither method proves processes launched
    outside this Job Object or non-process resource cleanup. Closing the
    supervisor retains KILL_ON_JOB_CLOSE as a final containment fallback.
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
        self._suspended_thread_handles: dict[int, int] = {}
        self._completed_exit_codes: dict[ManagedProcess, int] = {}
        self._max_processes = max_processes
        self._termination_requested = False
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
        """Create suspended with creation-time Job Object membership, verify it, then resume.

        Executable must be an absolute existing file. Arguments are individual
        strings; shell execution and caller-supplied raw command lines are not
        supported. The child receives only the explicitly supplied environment;
        the supervisor never inherits the caller's full environment.
        """
        with self._lock:
            self._ensure_launchable()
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
            # JOB_LIST places the suspended child in the Job Object as part
            # of CreateProcessW. This removes the deterministic gap between
            # CreateProcessW returning and a later AssignProcessToJobObject call.
            # It does not resolve creator termination while CreateProcessW itself
            # is in progress; that API-contract limitation remains documented.
            job_handles = (HANDLE * 1)(HANDLE(self._job))
            required = SIZE_T()
            kernel32.InitializeProcThreadAttributeList(
                None, 1, 0, ctypes.byref(required)
            )
            if required.value <= 0:
                raise ctypes.WinError(
                    ctypes.get_last_error(),
                    "InitializeProcThreadAttributeList(size)",
                )
            attribute_storage = ctypes.create_string_buffer(required.value)
            attributes = ctypes.cast(attribute_storage, ctypes.c_void_p)
            attribute_list_initialized = False
            info = PROCESS_INFORMATION()
            managed: ManagedProcess | None = None
            registered = False
            try:
                _check(
                    kernel32.InitializeProcThreadAttributeList(
                        attributes, 1, 0, ctypes.byref(required)
                    ),
                    "InitializeProcThreadAttributeList",
                )
                attribute_list_initialized = True
                _check(
                    kernel32.UpdateProcThreadAttribute(
                        attributes,
                        0,
                        PROC_THREAD_ATTRIBUTE_JOB_LIST,
                        ctypes.cast(job_handles, ctypes.c_void_p),
                        ctypes.sizeof(job_handles),
                        None,
                        None,
                    ),
                    "UpdateProcThreadAttribute(JOB_LIST)",
                )
                startup = STARTUPINFOEX()
                startup.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEX)
                startup.lpAttributeList = attributes
                flags = (
                    CREATE_SUSPENDED
                    | CREATE_NO_WINDOW
                    | CREATE_UNICODE_ENVIRONMENT
                    | EXTENDED_STARTUPINFO_PRESENT
                )
                _check(
                    kernel32.CreateProcessW(
                        str(exe), command_buffer, None, None, False, flags,
                        ctypes.cast(environment_buffer, ctypes.c_void_p), cwd,
                        ctypes.cast(
                            ctypes.byref(startup), ctypes.POINTER(STARTUPINFO)
                        ),
                        ctypes.byref(info)
                    ),
                    "CreateProcessW(JOB_LIST)",
                )
                managed = ManagedProcess(
                    int(info.dwProcessId), int(info.hProcess), int(info.dwThreadId)
                )
                self._processes[managed._handle] = managed
                self._suspended_thread_handles[managed._handle] = int(info.hThread)
                registered = True
                # Ownership transfers to the supervisor before any resume.
                info.hProcess = None
                info.hThread = None

                member = BOOL()
                _check(
                    kernel32.IsProcessInJob(
                        HANDLE(managed._handle), self._job, ctypes.byref(member)
                    ),
                    "IsProcessInJob(creation-time assignment)",
                )
                if not member.value:
                    raise RuntimeError(
                        "worker was not in its Job Object at process creation"
                    )
                self.resume(managed)
                return managed
            except BaseException:
                if managed is not None and registered:
                    if managed._handle in self._processes:
                        self._abort_failed_launch(managed)
                elif info.hProcess:
                    pending = ManagedProcess(
                        int(info.dwProcessId), int(info.hProcess), int(info.dwThreadId)
                    )
                    self._pending_cleanup[pending._handle] = pending
                    try:
                        kernel32.TerminateProcess(info.hProcess, 1)
                        waited = kernel32.WaitForSingleObject(info.hProcess, 5000)
                        if waited != WAIT_OBJECT_0:
                            raise RuntimeError(
                                f"launch failed and process cleanup is unresolved for PID {pending.process_id}"
                            )
                        _check(
                            kernel32.CloseHandle(info.hProcess),
                            "CloseHandle(failed launch process)",
                        )
                        self._pending_cleanup.pop(pending._handle, None)
                    except Exception as cleanup_error:
                        raise RuntimeError(
                            f"launch failed and process cleanup is unresolved for PID {pending.process_id}"
                        ) from cleanup_error
                    if info.hThread and not kernel32.CloseHandle(info.hThread):
                        self._pending_thread_handles.add(int(info.hThread))
                raise
            finally:
                if attribute_list_initialized:
                    kernel32.DeleteProcThreadAttributeList(attributes)

    def launch_appcontainer(
        self,
        executable: str | os.PathLike[str],
        *,
        package_sid: str,
        args: Sequence[str] = (),
        working_directory: str | os.PathLike[str] | None = None,
        environment: dict[str, str] | None = None,
        resume_immediately: bool = True,
    ) -> ManagedProcess:
        """Create an AppContainer worker with process DACLs and creation-time job assignment.

        package_sid must come from protected provisioning. Optional
        AppContainer capabilities are intentionally not accepted here. The
        current process TokenUser must match the child TokenUser. The package
        SID and object owner receive query/synchronize/read-control only; the
        child itself uses pseudo-handles while Guardian retains the original
        full-access creation handles.

        PROC_THREAD_ATTRIBUTE_JOB_LIST assigns the process during CreateProcessW;
        the worker is still created suspended and is not resumed until membership,
        AppContainer SID, user SID and Low integrity have been verified. This does
        not settle every possible creator-death outcome while CreateProcessW itself
        is in progress; that remains a documented Windows API contract limitation.
        """
        if type(resume_immediately) is not bool:
            raise ValueError("resume_immediately must be an exact bool")
        if type(environment) is not dict or not any(
            type(name) is str and name.casefold() == "systemroot"
            for name in environment
        ):
            raise ValueError(
                "AppContainer launch requires an explicit trusted SystemRoot environment variable"
            )
        _validate_appcontainer_sid(package_sid, "package_sid")

        from guardian.windows_identity import (
            WindowsPipePeerExpectation,
            get_process_session_id,
            inspect_current_process_session_id,
            inspect_current_process_user_sid,
            verify_process_appcontainer_identity,
        )
        from guardian.session_policy import (
            require_interactive_session_id,
            require_same_session,
        )

        # CreateProcessW inherits the caller's session. A service in Session 0
        # cannot use this path to create a desktop Executor in the logged-on
        # user's session. Refuse before profile, temp-directory or process work.
        creator_session_id = require_interactive_session_id(
            inspect_current_process_session_id()
        )
        creator_user_sid = inspect_current_process_user_sid()
        expected_identity = WindowsPipePeerExpectation(
            user_sid=creator_user_sid,
            appcontainer_sid=package_sid,
            session_id=creator_session_id,
        )

        with self._lock:
            self._ensure_launchable()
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

            local_data_path = get_appcontainer_local_data_path(package_sid)
            local_data = Path(validate_windows_path_syntax(
                local_data_path, purpose="working_directory"
            ))
            reject_windows_reparse_points(
                local_data, purpose="working_directory"
            )
            if not local_data.is_dir():
                raise RuntimeError("AppContainer local-data directory is missing")
            temp_path = local_data / "Temp"
            if temp_path.exists():
                if not temp_path.is_dir():
                    raise RuntimeError("AppContainer TEMP path is not a directory")
            else:
                temp_path.mkdir()
            reject_windows_reparse_points(
                temp_path, purpose="working_directory"
            )
            child_environment = build_appcontainer_environment(
                environment, str(local_data)
            )
            environment_buffer = ctypes.create_unicode_buffer(
                _build_environment_block(child_environment)
            )

            advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
            advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
                wintypes.LPCWSTR, DWORD, ctypes.POINTER(ctypes.c_void_p),
                ctypes.POINTER(DWORD),
            ]
            advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = BOOL
            advapi32.ConvertStringSidToSidW.argtypes = [
                wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)
            ]
            advapi32.ConvertStringSidToSidW.restype = BOOL
            kernel32.LocalFree.argtypes = [ctypes.c_void_p]
            kernel32.LocalFree.restype = ctypes.c_void_p

            descriptors: list[int] = []
            package_sid_pointer = ctypes.c_void_p()
            attribute_storage = None
            attributes = ctypes.c_void_p()
            attribute_list_initialized = False
            info = PROCESS_INFORMATION()
            managed: ManagedProcess | None = None
            registered = False
            try:
                process_sddl = build_appcontainer_object_sddl(
                    package_sid, thread=False
                )
                thread_sddl = build_appcontainer_object_sddl(
                    package_sid, thread=True
                )
                process_descriptor = ctypes.c_void_p()
                thread_descriptor = ctypes.c_void_p()
                needed = DWORD()
                _check(
                    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        process_sddl, 1, ctypes.byref(process_descriptor),
                        ctypes.byref(needed),
                    ),
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW(process DACL)",
                )
                descriptors.append(int(process_descriptor.value))
                _check(
                    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        thread_sddl, 1, ctypes.byref(thread_descriptor),
                        ctypes.byref(needed),
                    ),
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW(thread DACL)",
                )
                descriptors.append(int(thread_descriptor.value))
                process_security = SECURITY_ATTRIBUTES(
                    ctypes.sizeof(SECURITY_ATTRIBUTES), process_descriptor, False
                )
                thread_security = SECURITY_ATTRIBUTES(
                    ctypes.sizeof(SECURITY_ATTRIBUTES), thread_descriptor, False
                )

                _check(
                    advapi32.ConvertStringSidToSidW(
                        package_sid, ctypes.byref(package_sid_pointer)
                    ),
                    "ConvertStringSidToSidW(AppContainer SID)",
                )
                security_capabilities = SECURITY_CAPABILITIES(
                    package_sid_pointer, None, 0, 0
                )
                job_handles = (HANDLE * 1)(HANDLE(self._job))

                required = SIZE_T()
                kernel32.InitializeProcThreadAttributeList(
                    None, 2, 0, ctypes.byref(required)
                )
                if required.value <= 0:
                    raise ctypes.WinError(
                        ctypes.get_last_error(),
                        "InitializeProcThreadAttributeList(size)",
                    )
                attribute_storage = ctypes.create_string_buffer(required.value)
                attributes = ctypes.cast(attribute_storage, ctypes.c_void_p)
                _check(
                    kernel32.InitializeProcThreadAttributeList(
                        attributes, 2, 0, ctypes.byref(required)
                    ),
                    "InitializeProcThreadAttributeList",
                )
                attribute_list_initialized = True

                _check(
                    kernel32.UpdateProcThreadAttribute(
                        attributes, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                        ctypes.byref(security_capabilities),
                        ctypes.sizeof(security_capabilities), None, None,
                    ),
                    "UpdateProcThreadAttribute(SECURITY_CAPABILITIES)",
                )
                _check(
                    kernel32.UpdateProcThreadAttribute(
                        attributes, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
                        ctypes.cast(job_handles, ctypes.c_void_p),
                        ctypes.sizeof(job_handles), None, None,
                    ),
                    "UpdateProcThreadAttribute(JOB_LIST)",
                )

                startup = STARTUPINFOEX()
                startup.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEX)
                startup.lpAttributeList = attributes
                flags = (
                    CREATE_SUSPENDED
                    | CREATE_NO_WINDOW
                    | CREATE_UNICODE_ENVIRONMENT
                    | EXTENDED_STARTUPINFO_PRESENT
                )
                _check(
                    kernel32.CreateProcessW(
                        str(exe), command_buffer,
                        ctypes.byref(process_security),
                        ctypes.byref(thread_security),
                        False,
                        flags,
                        ctypes.cast(environment_buffer, ctypes.c_void_p),
                        cwd,
                        ctypes.cast(
                            ctypes.byref(startup), ctypes.POINTER(STARTUPINFO)
                        ),
                        ctypes.byref(info),
                    ),
                    "CreateProcessW(AppContainer + JOB_LIST)",
                )

                managed = ManagedProcess(
                    int(info.dwProcessId), int(info.hProcess), int(info.dwThreadId)
                )
                self._processes[managed._handle] = managed
                self._suspended_thread_handles[managed._handle] = int(info.hThread)
                registered = True
                # Ownership transfers to the supervisor immediately after the
                # process and thread handles are inserted into its registries.
                info.hProcess = None
                info.hThread = None

                member = BOOL()
                _check(
                    kernel32.IsProcessInJob(
                        HANDLE(managed._handle), self._job, ctypes.byref(member)
                    ),
                    "IsProcessInJob(creation-time assignment)",
                )
                if not member.value:
                    raise RuntimeError("AppContainer worker was not in its Job Object at creation")

                identity = verify_process_appcontainer_identity(
                    managed._handle, expected_identity
                )
                if (
                    identity.appcontainer_sid != package_sid
                    or identity.user_sid != creator_user_sid
                    or identity.integrity_rid != 0x1000
                    or not identity.is_appcontainer
                ):
                    raise RuntimeError("AppContainer worker token verification failed")

                # Verify the actual child process object is still in the
                # interactive session before its primary thread is resumed.
                actual_session_id = get_process_session_id(managed._handle)
                require_same_session(creator_session_id, actual_session_id)

                if resume_immediately:
                    self.resume(managed)
                return managed
            except BaseException:
                if managed is not None and registered:
                    # resume() also aborts on an unexpected suspend count.
                    # It removes the process from our live registry, so this
                    # second check is harmless and never reuses a PID.
                    if managed._handle in self._processes:
                        self._abort_failed_launch(managed)
                elif info.hProcess:
                    temporary = ManagedProcess(
                        int(info.dwProcessId), int(info.hProcess), int(info.dwThreadId)
                    )
                    kernel32.TerminateProcess(info.hProcess, 1)
                    waited = kernel32.WaitForSingleObject(info.hProcess, 5000)
                    if waited == WAIT_OBJECT_0:
                        if not kernel32.CloseHandle(info.hProcess):
                            self._pending_cleanup[temporary._handle] = temporary
                    else:
                        self._pending_cleanup[temporary._handle] = temporary
                    if info.hThread and not kernel32.CloseHandle(info.hThread):
                        self._pending_thread_handles.add(int(info.hThread))
                raise
            finally:
                if attribute_list_initialized:
                    kernel32.DeleteProcThreadAttributeList(attributes)
                if package_sid_pointer:
                    kernel32.LocalFree(package_sid_pointer)
                for descriptor in descriptors:
                    kernel32.LocalFree(ctypes.c_void_p(descriptor))

    def appcontainer_peer_expectation(
        self,
        process: ManagedProcess,
        *,
        expected_appcontainer_sid: str,
    ):
        """Create a pipe expectation from a retained process handle and provisioned role SID.

        The SID is supplied by Guardian's protected provisioning, not read from
        the child and then blindly trusted. The process token must match the
        current Guardian service user's SID and the exact provisioned AppContainer
        package SID before PID + creation FILETIME are bound into the expectation.
        """
        from guardian.windows_identity import (
            WindowsPipePeerExpectation,
            get_process_creation_time_100ns,
            get_process_session_id,
            inspect_current_process_user_sid,
            verify_process_appcontainer_identity,
        )

        with self._lock:
            self._require_owned(process)
            expected_user_sid = inspect_current_process_user_sid()
            expected = WindowsPipePeerExpectation(
                user_sid=expected_user_sid,
                appcontainer_sid=expected_appcontainer_sid,
            )
            identity = verify_process_appcontainer_identity(
                process._handle, expected
            )
            creation_time = get_process_creation_time_100ns(process._handle)
            return WindowsPipePeerExpectation(
                user_sid=expected_user_sid,
                appcontainer_sid=expected_appcontainer_sid,
                process_id=process.process_id,
                process_creation_time_100ns=creation_time,
                session_id=get_process_session_id(process._handle),
            )

    def resume(self, process: ManagedProcess) -> None:
        """Resume only a still-owned AppContainer worker created by this supervisor."""
        with self._lock:
            self._ensure_launchable()
            self._require_owned(process)
            thread_handle = self._suspended_thread_handles.get(process._handle)
            if thread_handle is None:
                raise ValueError("process is not held in the supervisor's suspended state")
            try:
                previous = kernel32.ResumeThread(HANDLE(thread_handle))
                if previous == 0xFFFFFFFF:
                    raise ctypes.WinError(
                        ctypes.get_last_error(), "ResumeThread(AppContainer worker)"
                    )
                if previous != 1:
                    raise RuntimeError(
                        f"unexpected initial thread suspend count: {previous}"
                    )
                del self._suspended_thread_handles[process._handle]
                if not kernel32.CloseHandle(HANDLE(thread_handle)):
                    self._pending_thread_handles.add(thread_handle)
            except BaseException:
                self._abort_failed_launch(process)
                raise

    def _abort_failed_launch(self, process: ManagedProcess) -> None:
        """Terminate by the retained creation handle and keep unresolved handles owned."""
        with self._lock:
            current = self._processes.pop(process._handle, None)
            if current is None:
                current = self._pending_cleanup.get(process._handle, process)
            thread_handle = self._suspended_thread_handles.pop(process._handle, None)
            kernel32.TerminateProcess(HANDLE(process._handle), 1)
            waited = kernel32.WaitForSingleObject(HANDLE(process._handle), 5000)
            if waited != WAIT_OBJECT_0:
                self._pending_cleanup[process._handle] = current
                raise RuntimeError(
                    f"launch failed and process cleanup is unresolved for PID {process.process_id}"
                )
            if not kernel32.CloseHandle(HANDLE(process._handle)):
                self._pending_cleanup[process._handle] = current
                raise RuntimeError(
                    f"launch process handle cleanup remains unresolved for PID {process.process_id}"
                )
            self._pending_cleanup.pop(process._handle, None)
            if thread_handle is not None and not kernel32.CloseHandle(HANDLE(thread_handle)):
                self._pending_thread_handles.add(thread_handle)

    def is_member(self, process: ManagedProcess) -> bool:
        with self._lock:
            self._ensure_open()
            if type(process) is ManagedProcess and process in self._completed_exit_codes:
                return False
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
            self._ensure_open()
            if type(process) is ManagedProcess and process in self._completed_exit_codes:
                return self._completed_exit_codes[process]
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
        """Terminate all assigned work and verify the Job Object is drained."""
        return self.terminate_all_and_verify(
            exit_code=exit_code,
            timeout_ms=timeout_ms,
        )

    def _terminate_direct_processes_locked(
        self, exit_code: int, timeout_ms: int
    ) -> bool:
        """Request job termination and wait for every retained direct handle.

        Caller holds _lock and has already latched shutdown. This is only the
        first phase; its result alone is never complete descendant evidence.
        """
        _check(
            kernel32.TerminateJobObject(self._job, exit_code),
            "TerminateJobObject",
        )
        all_exited = True
        deadline = time.monotonic() + timeout_ms / 1000
        # Failed-launch processes may not have been assigned to the Job
        # Object. They remain owned by retained handles and must be explicitly
        # terminated and waited here as well.
        pending = tuple(self._pending_cleanup.values())
        for process in pending:
            # A false return can mean the process already exited. The retained
            # handle wait below is the authoritative evidence.
            kernel32.TerminateProcess(process._handle, exit_code)
        owned = (*tuple(self._processes.values()), *pending)
        for process in owned:
            remaining_ms = max(0, int((deadline - time.monotonic()) * 1000))
            result = kernel32.WaitForSingleObject(process._handle, remaining_ms)
            if result != WAIT_OBJECT_0:
                all_exited = False
        return all_exited

    def _query_active_process_count(self) -> int:
        """Read the kernel's current Job Object membership count."""
        if not self._job:
            raise RuntimeError("Job Object handle is unavailable")
        info = BASIC_ACCOUNTING_INFORMATION()
        _check(
            kernel32.QueryInformationJobObject(
                HANDLE(self._job),
                JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION,
                ctypes.byref(info),
                ctypes.sizeof(info),
                None,
            ),
            "QueryInformationJobObject(BasicAccountingInformation)",
        )
        return int(info.ActiveProcesses)

    def terminate_all_and_verify(
        self, exit_code: int = 1, timeout_ms: int = 10000
    ) -> bool:
        """Terminate owned work and verify the entire Job Object has drained.

        terminate_all() waits for the retained direct-process handles only.
        This stronger method then releases those process-object references and
        polls the documented Job Object ActiveProcesses accounting field until
        it reaches zero. A timeout or accounting/API failure is never success.
        The supervisor becomes one-way shutdown-only after this method starts.
        """
        if type(exit_code) is not int or not 0 <= exit_code <= 0xFFFFFFFF:
            raise ValueError("exit_code must be an unsigned 32-bit integer")
        if type(timeout_ms) is not int or not 0 <= timeout_ms <= 0xFFFFFFFE:
            raise ValueError("timeout_ms must be between 0 and 0xFFFFFFFE")

        deadline = time.monotonic() + timeout_ms / 1000
        with self._lock:
            self._ensure_open()
            self._termination_requested = True
            remaining_ms = max(0, int((deadline - time.monotonic()) * 1000))
            if not self._terminate_direct_processes_locked(
                exit_code=exit_code,
                timeout_ms=remaining_ms,
            ):
                return False

            # Direct process handles are now signaled. Capture exit codes before
            # closing them, because their references can delay ActiveProcesses
            # from reaching zero. Keep the results so wait() remains truthful.
            for mapping in (self._processes, self._pending_cleanup):
                for handle, process in tuple(mapping.items()):
                    code = DWORD()
                    _check(
                        kernel32.GetExitCodeProcess(
                            HANDLE(handle), ctypes.byref(code)
                        ),
                        "GetExitCodeProcess(terminated worker)",
                    )
                    _check(
                        kernel32.CloseHandle(HANDLE(handle)),
                        "CloseHandle(terminated worker)",
                    )
                    del mapping[handle]
                    self._completed_exit_codes[process] = int(code.value)

                    thread_handle = self._suspended_thread_handles.pop(handle, None)
                    if thread_handle is not None and not kernel32.CloseHandle(
                        HANDLE(thread_handle)
                    ):
                        self._pending_thread_handles.add(thread_handle)

            for process_handle, thread_handle in tuple(
                self._suspended_thread_handles.items()
            ):
                if kernel32.CloseHandle(HANDLE(thread_handle)):
                    del self._suspended_thread_handles[process_handle]
                else:
                    self._pending_thread_handles.add(thread_handle)
                    del self._suspended_thread_handles[process_handle]

            for thread_handle in tuple(self._pending_thread_handles):
                if kernel32.CloseHandle(HANDLE(thread_handle)):
                    self._pending_thread_handles.discard(thread_handle)

            if self._pending_thread_handles:
                return False

            while True:
                active = self._query_active_process_count()
                if active == 0:
                    return True
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                time.sleep(min(0.01, remaining))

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
            for process_handle, thread_handle in tuple(self._suspended_thread_handles.items()):
                if not kernel32.CloseHandle(thread_handle):
                    unresolved_threads.append(thread_handle)
                    continue
                self._suspended_thread_handles.pop(process_handle, None)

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
        if (
            type(process.process_id) is not int
            or type(process._handle) is not int
            or type(process.thread_id) is not int
            or not 0 <= process.thread_id <= 0xFFFFFFFF
        ):
            raise TypeError("managed process identity fields must be exact integers")
        if self._processes.get(process._handle) != process:
            raise ValueError("process handle is not owned by this supervisor")

    def _ensure_launchable(self) -> None:
        self._ensure_open()
        if self._termination_requested:
            raise RuntimeError("supervisor is shutting down; new process launches are disabled")

    def _ensure_open(self) -> None:
        if self._closed or not self._job:
            raise RuntimeError("supervisor is closed")


def get_appcontainer_local_data_path(package_sid: str) -> str:
    """Resolve LOCALAPPDATA for a provisioned AppContainer SID via Userenv."""
    _validate_appcontainer_sid(package_sid, "package_sid")
    userenv = ctypes.WinDLL("userenv", use_last_error=True)
    ole32 = ctypes.WinDLL("ole32", use_last_error=True)
    userenv.GetAppContainerFolderPath.argtypes = [
        wintypes.LPCWSTR, ctypes.POINTER(wintypes.LPWSTR)
    ]
    userenv.GetAppContainerFolderPath.restype = ctypes.c_long
    ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    ole32.CoTaskMemFree.restype = None
    folder = wintypes.LPWSTR()
    result = int(userenv.GetAppContainerFolderPath(package_sid, ctypes.byref(folder)))
    if result != 0:
        raise OSError(
            f"GetAppContainerFolderPath failed with HRESULT 0x{result & 0xFFFFFFFF:08X}"
        )
    try:
        value = folder.value
        if type(value) is not str or not value or len(value) > 32767:
            raise RuntimeError("GetAppContainerFolderPath returned an invalid path")
        return value
    finally:
        if folder:
            ole32.CoTaskMemFree(ctypes.cast(folder, ctypes.c_void_p))


def build_appcontainer_environment(
    environment: dict[str, str],
    local_data_path: str,
) -> dict[str, str]:
    """Create a minimal worker environment with the OS-required AppContainer paths.

    Parent/user-specific values are never inherited. The caller must supply an
    explicit SystemRoot; PATH is constrained to System32 and AppContainer
    LOCALAPPDATA/TEMP/TMP are taken from the OS profile API, not caller input.
    """
    if type(environment) is not dict:
        raise ValueError("environment must be an exact dict")
    values: dict[str, str] = {}
    for name, value in environment.items():
        if (
            type(name) is not str
            or type(value) is not str
            or not name
            or "=" in name
            or "\x00" in name
            or "\x00" in value
        ):
            raise ValueError("environment keys and values must be exact NUL-free strings")
        folded = name.casefold()
        if folded in values:
            raise ValueError("environment variable names must be case-insensitively unique")
        values[folded] = value

    system_root = values.get("systemroot")
    if type(system_root) is not str or not system_root:
        raise ValueError("environment must include a trusted SystemRoot")
    if (
        len(system_root) > 32767
        or not os.path.isabs(system_root)
        or any(character in system_root for character in ('"', "\x00"))
    ):
        raise ValueError("SystemRoot must be a bounded absolute local path")
    if (
        type(local_data_path) is not str
        or not local_data_path
        or len(local_data_path) > 32767
        or not os.path.isabs(local_data_path)
        or any(character in local_data_path for character in ('"', "\x00"))
    ):
        raise ValueError("AppContainer local-data path must be a bounded absolute path")

    temp_path = os.path.join(local_data_path, "Temp")
    result = {
        name: value
        for name, value in (
            (name, values[name.casefold()])
            for name in environment
            if name.casefold() not in {"localappdata", "temp", "tmp", "windir", "path"}
        )
    }
    result.update({
        "SystemRoot": system_root,
        "WINDIR": system_root,
        "PATH": os.path.join(system_root, "System32"),
        "LOCALAPPDATA": local_data_path,
        "TEMP": temp_path,
        "TMP": temp_path,
    })
    return result


def _validate_appcontainer_sid(value: str, field: str) -> None:
    if (
        type(value) is not str
        or len(value) > 184
        or re.fullmatch(r"S-1-15-2-[0-9]+(?:-[0-9]+)*", value) is None
    ):
        raise ValueError(f"{field} must be a bounded AppContainer SID")


def build_appcontainer_object_sddl(
    package_sid: str,
    *,
    thread: bool = False,
) -> str:
    """Build a least-privilege AppContainer process/thread DACL.

    The package SID receives only query/synchronize/read-control, never
    terminate, create-thread, VM-write, duplicate-handle or DACL-owner rights.
    This is deliberate: another process with the same AppContainer package SID
    must not gain control over its peer. The child uses its own process/thread
    pseudo-handles; Guardian retains the original full-access creation handles.
    OWNER RIGHTS independently suppresses default owner WRITE_DAC. SYSTEM
    retains recovery access. No deny ACE is placed on the shared user SID,
    because AppContainer access checks also evaluate the user principal.
    """
    _validate_appcontainer_sid(package_sid, "package_sid")
    if type(thread) is not bool:
        raise TypeError("thread must be an exact bool")
    package_rights = "0x00120800" if thread else "0x00121000"
    owner_rights = package_rights
    return (
        f"D:P(A;;{package_rights};;;{package_sid})"
        f"(A;;{owner_rights};;;OW)"
        f"(A;;GA;;;SY)"
    )



def _check_handle(handle: HANDLE, operation: str) -> int:
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error(), operation)
    return int(handle)
