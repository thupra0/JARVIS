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
from ctypes import wintypes

if os.name != "nt":
    raise SystemExit("Windows only")

from tools.windows_identity_harness import appcontainer_probe as base

DWORD, BOOL, HANDLE = wintypes.DWORD, wintypes.BOOL, wintypes.HANDLE
CREATE_SUSPENDED = 0x00000004
ERROR_ACCESS_DENIED = 5
SENSITIVE = (
    0x0002 | 0x0008 | 0x0010 | 0x0020 | 0x0040 |
    0x0001 | 0x0800 | 0x0200
)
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


def launch_suspended(profile):
    sid = base._profile_sid(profile)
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
    pi = base.PROCESS_INFORMATION()
    try:
        if not k32.UpdateProcThreadAttribute(attrs, 0, base.PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, ctypes.byref(caps), ctypes.sizeof(caps), None, None):
            raise ctypes.WinError(ctypes.get_last_error(), "set security capabilities")
        exe = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "whoami.exe")
        cmd = ctypes.create_unicode_buffer(f'"{exe}" /user')
        flags = base.EXTENDED_STARTUPINFO_PRESENT | base.CREATE_NO_WINDOW | CREATE_SUSPENDED
        if not k32.CreateProcessW(exe, cmd, None, None, False, flags, None, None, ctypes.byref(startup), ctypes.byref(pi)):
            raise ctypes.WinError(ctypes.get_last_error(), "CreateProcessW")
        identity = base._token_identity(pi.hProcess)
        return pi, identity
    except Exception:
        if pi.hThread:
            k32.CloseHandle(pi.hThread)
        if pi.hProcess:
            k32.TerminateProcess(pi.hProcess, 1)
            k32.CloseHandle(pi.hProcess)
        raise
    finally:
        k32.DeleteProcThreadAttributeList(attrs)
        adv.FreeSid(sid)


def assert_denied(role, pid):
    ctypes.set_last_error(0)
    h = k32.OpenProcess(SENSITIVE, False, pid)
    if h:
        k32.CloseHandle(h)
        raise AssertionError(f"{role}: same-user process reopened target with sensitive rights 0x{SENSITIVE:X}")
    err = ctypes.get_last_error()
    if err != ERROR_ACCESS_DENIED:
        raise OSError(f"{role}: expected ERROR_ACCESS_DENIED, got WinError {err}; denial is unproven")
    print(f"[PASS] {role}: same-user sensitive OpenProcess denied (WinError 5)")


def cleanup(pi):
    if pi.hThread:
        k32.ResumeThread(pi.hThread)
        k32.CloseHandle(pi.hThread)
    if pi.hProcess:
        k32.TerminateProcess(pi.hProcess, 0)
        k32.WaitForSingleObject(pi.hProcess, 5000)
        k32.CloseHandle(pi.hProcess)


def main():
    targets = []
    try:
        for role, profile in (
            ("Core", "JARVIS.Core.IdentityProbe"),
            ("Executor", "JARVIS.Executor.IdentityProbe"),
        ):
            pi, (sid, integrity) = launch_suspended(profile)
            targets.append(pi)
            if not sid.startswith("S-1-15-2-") or integrity != 0x1000:
                raise AssertionError(f"{role}: unexpected AppContainer identity/integrity: {sid}, 0x{integrity:X}")
            print(f"[PASS] {role}: {sid}; Low integrity 0x{integrity:X}")
            assert_denied(role, pi.dwProcessId)
        print("[PASS] Same-user standard-token process denied sensitive reopen access to both suspended AppContainer processes.")
        print("LIMIT: does not test cross-role code, inherited/duplicated handles, pre-existing handles, injection chains, Guardian IPC, or production launch.")
        return 0
    finally:
        for pi in reversed(targets):
            cleanup(pi)


if __name__ == "__main__":
    raise SystemExit(main())
