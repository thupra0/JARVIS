"""Probe whether a same-user standard process can reopen AppContainer processes.

The harness launches suspended, harmless whoami.exe children under distinct
Core and Executor AppContainer identities. It then attempts a fresh OpenProcess
with sensitive process rights. Only ERROR_ACCESS_DENIED counts as a denial.
This is a narrow process-object DACL probe, not a complete malware/IPC test.

Run: python -m tools.windows_identity_harness.appcontainer_access_probe
"""
from __future__ import annotations
import ctypes
import os
import subprocess
from ctypes import wintypes

if os.name != "nt":
    raise SystemExit("Windows only")

from tools.windows_identity_harness import appcontainer_probe as base

DWORD, BOOL, HANDLE = wintypes.DWORD, wintypes.BOOL, wintypes.HANDLE
CREATE_SUSPENDED = 0x00000004
ERROR_ACCESS_DENIED = 5
SENSITIVE_RIGHTS = {
    "PROCESS_TERMINATE": 0x0001,
    "PROCESS_CREATE_THREAD": 0x0002,
    "PROCESS_VM_OPERATION": 0x0008,
    "PROCESS_VM_READ": 0x0010,
    "PROCESS_VM_WRITE": 0x0020,
    "PROCESS_DUP_HANDLE": 0x0040,
    "PROCESS_CREATE_PROCESS": 0x0080,
    "PROCESS_SET_QUOTA": 0x0100,
    "PROCESS_SET_INFORMATION": 0x0200,
    "PROCESS_QUERY_INFORMATION": 0x0400,
    "PROCESS_SUSPEND_RESUME": 0x0800,
    "WRITE_DAC": 0x00040000,
    "WRITE_OWNER": 0x00080000,
}
THREAD_RIGHTS = {
    "THREAD_TERMINATE": 0x0001,
    "THREAD_SUSPEND_RESUME": 0x0002,
    "THREAD_GET_CONTEXT": 0x0008,
    "THREAD_SET_CONTEXT": 0x0010,
    "THREAD_SET_INFORMATION": 0x0020,
    "THREAD_SET_THREAD_TOKEN": 0x0080,
    "THREAD_IMPERSONATE": 0x0100,
    "THREAD_DIRECT_IMPERSONATION": 0x0200,
    "THREAD_WRITE_DAC": 0x00040000,
    "THREAD_WRITE_OWNER": 0x00080000,
}
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
adv = ctypes.WinDLL("advapi32", use_last_error=True)

k32.InitializeProcThreadAttributeList.argtypes = [ctypes.c_void_p, DWORD, DWORD, ctypes.POINTER(ctypes.c_size_t)]
k32.InitializeProcThreadAttributeList.restype = BOOL
k32.UpdateProcThreadAttribute.argtypes = [ctypes.c_void_p, DWORD, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]
k32.UpdateProcThreadAttribute.restype = BOOL
k32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
k32.CreateProcessW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, BOOL, DWORD, ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(base.STARTUPINFOEXW), ctypes.POINTER(base.PROCESS_INFORMATION)]
k32.CreateProcessW.restype = BOOL
k32.OpenProcess.argtypes = [DWORD, BOOL, DWORD]
k32.OpenProcess.restype = HANDLE
k32.ResumeThread.argtypes = [HANDLE]
k32.ResumeThread.restype = DWORD
k32.TerminateProcess.argtypes = [HANDLE, wintypes.UINT]
k32.TerminateProcess.restype = BOOL
k32.WaitForSingleObject.argtypes = [HANDLE, DWORD]
k32.WaitForSingleObject.restype = DWORD
k32.CloseHandle.argtypes = [HANDLE]
k32.CloseHandle.restype = BOOL
adv.FreeSid.argtypes = [ctypes.c_void_p]
adv.FreeSid.restype = ctypes.c_void_p



TOKEN_ADJUST_PRIVILEGES = 0x0020
TOKEN_QUERY = 0x0008
ERROR_NOT_ALL_ASSIGNED = 1300


class LUID(ctypes.Structure):
    _fields_ = [("LowPart", DWORD), ("HighPart", wintypes.LONG)]


class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", LUID), ("Attributes", DWORD)]


class TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", DWORD), ("Privileges", LUID_AND_ATTRIBUTES * 1)]


k32.GetCurrentProcess.argtypes = []
k32.GetCurrentProcess.restype = HANDLE
adv.OpenProcessToken.argtypes = [HANDLE, DWORD, ctypes.POINTER(HANDLE)]
adv.OpenProcessToken.restype = BOOL
adv.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(LUID)]
adv.LookupPrivilegeValueW.restype = BOOL
adv.AdjustTokenPrivileges.argtypes = [HANDLE, BOOL, ctypes.POINTER(TOKEN_PRIVILEGES), DWORD, ctypes.c_void_p, ctypes.c_void_p]
adv.AdjustTokenPrivileges.restype = BOOL


def assert_standard_user_context():
    """Reject elevated/admin CI contexts when a standard-user probe is requested."""
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.IsUserAnAdmin.argtypes = []
    shell32.IsUserAnAdmin.restype = BOOL
    if shell32.IsUserAnAdmin():
        raise AssertionError(
            "JARVIS_REQUIRE_STANDARD_USER=1 but the probe token is an administrator"
        )
    print("[PASS] Probe is running as a non-administrator standard user.")


def disable_se_debug_privilege():
    """Ensure this probe does not accidentally bypass DACLs via SeDebugPrivilege."""
    if os.environ.get("JARVIS_REQUIRE_STANDARD_USER") == "1":
        assert_standard_user_context()
    token = HANDLE()
    if not adv.OpenProcessToken(k32.GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error(), "OpenProcessToken")
    try:
        luid = LUID()
        if not adv.LookupPrivilegeValueW(None, "SeDebugPrivilege", ctypes.byref(luid)):
            raise ctypes.WinError(ctypes.get_last_error(), "LookupPrivilegeValueW(SeDebugPrivilege)")
        privileges = TOKEN_PRIVILEGES()
        privileges.PrivilegeCount = 1
        privileges.Privileges[0].Luid = luid
        privileges.Privileges[0].Attributes = 0  # disabled
        ctypes.set_last_error(0)
        if not adv.AdjustTokenPrivileges(token, False, ctypes.byref(privileges), ctypes.sizeof(privileges), None, None):
            raise ctypes.WinError(ctypes.get_last_error(), "AdjustTokenPrivileges")
        error = ctypes.get_last_error()
        if error == ERROR_NOT_ALL_ASSIGNED:
            print("[INFO] SeDebugPrivilege is not present in the probe token.")
        elif error:
            raise ctypes.WinError(error, "AdjustTokenPrivileges(SeDebugPrivilege)")
        else:
            print("[PASS] SeDebugPrivilege disabled for DACL attack checks.")
    finally:
        k32.CloseHandle(token)


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("nLength", DWORD), ("lpSecurityDescriptor", ctypes.c_void_p), ("bInheritHandle", BOOL)]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
    )]


class BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", DWORD),
        ("SchedulingClass", DWORD),
    ]


class EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
    wintypes.LPCWSTR, DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(DWORD)
]
adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = BOOL
k32.LocalFree.argtypes = [ctypes.c_void_p]
k32.LocalFree.restype = ctypes.c_void_p
k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
k32.CreateJobObjectW.restype = HANDLE
k32.SetInformationJobObject.argtypes = [HANDLE, ctypes.c_int, ctypes.c_void_p, DWORD]
k32.SetInformationJobObject.restype = BOOL
k32.AssignProcessToJobObject.argtypes = [HANDLE, HANDLE]
k32.AssignProcessToJobObject.restype = BOOL
k32.IsProcessInJob.argtypes = [HANDLE, HANDLE, ctypes.POINTER(BOOL)]
k32.IsProcessInJob.restype = BOOL
k32.OpenThread.argtypes = [DWORD, BOOL, DWORD]
k32.OpenThread.restype = HANDLE
k32.TerminateJobObject.argtypes = [HANDLE, wintypes.UINT]
k32.TerminateJobObject.restype = BOOL


def _security_attributes(package_sid, thread=False):
    # OWNER RIGHTS limits the creator/user owner to harmless query/synchronize
    # rights. The AppContainer SID and SYSTEM receive full access. The package
    # SID is the owner-independent component identity; the same-user creator
    # is deliberately not granted VM/handle/thread/control rights.
    owner_rights = "0x00120800" if thread else "0x00121000"
    sddl = (
        f"D:P(A;;GA;;;{package_sid})"
        f"(A;;{owner_rights};;;OW)(A;;GA;;;SY)"
    )
    descriptor = ctypes.c_void_p()
    needed = DWORD()
    if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, 1, ctypes.byref(descriptor), ctypes.byref(needed)
    ):
        raise ctypes.WinError(ctypes.get_last_error(), "build explicit process/thread DACL")
    sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), descriptor, False)
    return sa, descriptor


def launch_suspended(profile):
    sid = base._profile_sid(profile)
    package_sid = base._sid_text(sid)
    startup = base.STARTUPINFOEXW()
    startup.StartupInfo.cb = ctypes.sizeof(base.STARTUPINFOEXW)
    size = ctypes.c_size_t()
    k32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
    if not size.value:
        adv.FreeSid(sid)
        raise ctypes.WinError(ctypes.get_last_error(), "attribute sizing")
    storage = ctypes.create_string_buffer(size.value)
    attrs = ctypes.cast(storage, ctypes.c_void_p)
    if not k32.InitializeProcThreadAttributeList(attrs, 1, 0, ctypes.byref(size)):
        adv.FreeSid(sid)
        raise ctypes.WinError(ctypes.get_last_error(), "attribute initialization")
    startup.lpAttributeList = attrs
    caps = base.SECURITY_CAPABILITIES(sid, None, 0, 0)
    process_sa, process_sd = _security_attributes(package_sid, thread=False)
    thread_sa, thread_sd = _security_attributes(package_sid, thread=True)
    pi = base.PROCESS_INFORMATION()
    job = k32.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error(), "CreateJobObjectW")
    limits = EXTENDED_LIMIT_INFORMATION()
    limits.BasicLimitInformation.LimitFlags = 0x00002000  # KILL_ON_JOB_CLOSE
    try:
        if not k32.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            raise ctypes.WinError(ctypes.get_last_error(), "SetInformationJobObject")
        if not k32.UpdateProcThreadAttribute(attrs, 0, base.PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, ctypes.byref(caps), ctypes.sizeof(caps), None, None):
            raise ctypes.WinError(ctypes.get_last_error(), "set security capabilities")
        exe = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "whoami.exe")
        cmd = ctypes.create_unicode_buffer(f'"{exe}" /user')
        flags = base.EXTENDED_STARTUPINFO_PRESENT | base.CREATE_NO_WINDOW | CREATE_SUSPENDED
        if not k32.CreateProcessW(exe, cmd, ctypes.byref(process_sa), ctypes.byref(thread_sa), False, flags, None, None, ctypes.byref(startup), ctypes.byref(pi)):
            raise ctypes.WinError(ctypes.get_last_error(), "CreateProcessW with explicit DACL")
        identity = base._token_identity(pi.hProcess)
        if not k32.AssignProcessToJobObject(job, pi.hProcess):
            raise ctypes.WinError(ctypes.get_last_error(), "AssignProcessToJobObject")
        in_job = BOOL()
        if not k32.IsProcessInJob(pi.hProcess, job, ctypes.byref(in_job)) or not in_job.value:
            raise AssertionError("AppContainer probe process not confirmed in cleanup Job Object")
        pid, tid = pi.dwProcessId, pi.dwThreadId
        # Critical: discard the full-access creation handles before the attack
        # checks. The attacker has only PID/TID, not a process/thread handle.
        k32.CloseHandle(pi.hThread)
        k32.CloseHandle(pi.hProcess)
        pi.hThread = None
        pi.hProcess = None
        return pid, tid, identity, job
    except Exception:
        if pi.hThread:
            k32.CloseHandle(pi.hThread)
        if pi.hProcess:
            k32.TerminateProcess(pi.hProcess, 1)
            k32.CloseHandle(pi.hProcess)
        k32.TerminateJobObject(job, 1)
        k32.CloseHandle(job)
        raise
    finally:
        k32.DeleteProcThreadAttributeList(attrs)
        k32.LocalFree(process_sd)
        k32.LocalFree(thread_sd)
        adv.FreeSid(sid)


def assert_denied(role, pid, tid):
    for right_name, access_mask in SENSITIVE_RIGHTS.items():
        ctypes.set_last_error(0)
        handle = k32.OpenProcess(access_mask, False, pid)
        if handle:
            k32.CloseHandle(handle)
            raise AssertionError(f"{role}: same-user process opened process with {right_name} (0x{access_mask:X})")
        error = ctypes.get_last_error()
        if error != ERROR_ACCESS_DENIED:
            raise OSError(f"{role}: {right_name}: expected ERROR_ACCESS_DENIED, got WinError {error}")
        print(f"[PASS] {role}: {right_name} denied")
    for right_name, access_mask in THREAD_RIGHTS.items():
        ctypes.set_last_error(0)
        handle = k32.OpenThread(access_mask, False, tid)
        if handle:
            k32.CloseHandle(handle)
            raise AssertionError(f"{role}: same-user process opened primary thread with {right_name} (0x{access_mask:X})")
        error = ctypes.get_last_error()
        if error != ERROR_ACCESS_DENIED:
            raise OSError(f"{role}: {right_name}: expected ERROR_ACCESS_DENIED, got WinError {error}")
        print(f"[PASS] {role}: {right_name} denied")


def cleanup(job):
    if job:
        k32.TerminateJobObject(job, 0)
        k32.WaitForSingleObject(job, 5000)
        k32.CloseHandle(job)


def main():
    disable_se_debug_privilege()
    for args in (["whoami", "/user"], ["whoami", "/priv"]):
        result = subprocess.run(args, capture_output=True, text=True, check=False)
        print("[ATTACKER TOKEN]", " ".join(args))
        print(result.stdout.strip())
    targets = []
    try:
        for role, profile in (
            ("Core", "JARVIS.Core.IdentityProbe"),
            ("Executor", "JARVIS.Executor.IdentityProbe"),
        ):
            pid, tid, (sid, integrity), job = launch_suspended(profile)
            targets.append(job)
            if not sid.startswith("S-1-15-2-") or integrity != 0x1000:
                raise AssertionError(f"{role}: unexpected AppContainer identity/integrity: {sid}, 0x{integrity:X}")
            print(f"[PASS] {role}: {sid}; Low integrity 0x{integrity:X}")
            assert_denied(role, pid, tid)
        print("[PASS] Same-user standard-token process denied sensitive reopen access to both suspended AppContainer processes.")
        print("LIMIT: does not test cross-role code, a hostile process stealing handles from the production Guardian service, Guardian service-SID access, IPC, injection chains, or production launch.")
        return 0
    finally:
        for job in reversed(targets):
            cleanup(job)


if __name__ == "__main__":
    raise SystemExit(main())
