"""Disposable Windows AppContainer identity probe.

Creates two low-privilege AppContainer profiles, launches harmless system
processes under each identity, and verifies the resulting process tokens.
This is a prototype probe, not the production Guardian launcher or a complete
same-user isolation test.

Run from the repository root:
    python -m tools.windows_identity_harness.appcontainer_probe
"""
from __future__ import annotations

import ctypes
import os
import sys
from ctypes import wintypes


if os.name != "nt":
    raise SystemExit("This probe requires Windows.")

HRESULT = ctypes.c_long
DWORD = wintypes.DWORD
BOOL = wintypes.BOOL
HANDLE = wintypes.HANDLE
LPVOID = wintypes.LPVOID
PSID = LPVOID

ERROR_ALREADY_EXISTS = 183
ERROR_INSUFFICIENT_BUFFER = 122
EXTENDED_STARTUPINFO_PRESENT = 0x00080000
CREATE_NO_WINDOW = 0x08000000
PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
TOKEN_QUERY = 0x0008
TOKEN_APPCONTAINER_SID = 31
TOKEN_INTEGRITY_LEVEL = 25
WAIT_OBJECT_0 = 0
INFINITE = 0xFFFFFFFF

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
userenv = ctypes.WinDLL("userenv", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
advapi32.GetSidSubAuthorityCount.argtypes = [PSID]
advapi32.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
advapi32.GetSidSubAuthority.argtypes = [PSID, DWORD]
advapi32.GetSidSubAuthority.restype = ctypes.POINTER(DWORD)
advapi32.FreeSid.argtypes = [PSID]
advapi32.FreeSid.restype = PSID
advapi32.ConvertSidToStringSidW.argtypes = [PSID, ctypes.POINTER(wintypes.LPWSTR)]
advapi32.ConvertSidToStringSidW.restype = BOOL


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", PSID), ("Attributes", DWORD)]


class SECURITY_CAPABILITIES(ctypes.Structure):
    _fields_ = [
        ("AppContainerSid", PSID),
        ("Capabilities", ctypes.POINTER(SID_AND_ATTRIBUTES)),
        ("CapabilityCount", DWORD),
        ("Reserved", DWORD),
    ]


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", DWORD), ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR), ("lpTitle", wintypes.LPWSTR),
        ("dwX", DWORD), ("dwY", DWORD), ("dwXSize", DWORD),
        ("dwYSize", DWORD), ("dwXCountChars", DWORD),
        ("dwYCountChars", DWORD), ("dwFillAttribute", DWORD),
        ("dwFlags", DWORD), ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD), ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", HANDLE), ("hStdOutput", HANDLE), ("hStdError", HANDLE),
    ]


class STARTUPINFOEXW(ctypes.Structure):
    _fields_ = [("StartupInfo", STARTUPINFOW), ("lpAttributeList", ctypes.c_void_p)]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", HANDLE), ("hThread", HANDLE),
        ("dwProcessId", DWORD), ("dwThreadId", DWORD),
    ]


class TOKEN_APPCONTAINER_INFORMATION(ctypes.Structure):
    _fields_ = [("TokenAppContainer", PSID)]


class TOKEN_MANDATORY_LABEL(ctypes.Structure):
    _fields_ = [("Label", SID_AND_ATTRIBUTES)]


def _check_bool(ok: bool, operation: str) -> None:
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error(), operation)


def _sid_text(sid: PSID) -> str:
    text_ptr = wintypes.LPWSTR()
    _check_bool(
        advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text_ptr)),
        "ConvertSidToStringSidW",
    )
    try:
        return text_ptr.value or ""
    finally:
        kernel32.LocalFree(ctypes.cast(text_ptr, HANDLE))


def _profile_sid(name: str) -> PSID:
    sid = PSID()
    userenv.CreateAppContainerProfile.argtypes = [
        wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR,
        ctypes.POINTER(SID_AND_ATTRIBUTES), DWORD, ctypes.POINTER(PSID),
    ]
    userenv.CreateAppContainerProfile.restype = HRESULT
    hr = userenv.CreateAppContainerProfile(
        name, name, "JARVIS disposable identity probe", None, 0, ctypes.byref(sid)
    )
    if hr & 0x80000000:
        # Existing profile: derive its SID. No profile is deleted by this probe.
        derive = userenv.DeriveAppContainerSidFromAppContainerName
        derive.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(PSID)]
        derive.restype = HRESULT
        hr = derive(name, ctypes.byref(sid))
        if hr & 0x80000000:
            raise OSError(f"Could not create/derive AppContainer profile {name}: HRESULT 0x{hr & 0xffffffff:08X}")
    return sid


def _token_identity(process: HANDLE) -> tuple[str, int]:
    token = HANDLE()
    _check_bool(
        advapi32.OpenProcessToken(process, TOKEN_QUERY, ctypes.byref(token)),
        "OpenProcessToken",
    )
    try:
        needed = DWORD()
        advapi32.GetTokenInformation(
            token, TOKEN_APPCONTAINER_SID, None, 0, ctypes.byref(needed)
        )
        if not needed.value:
            raise OSError("GetTokenInformation(TokenAppContainerSid) returned no size")
        buf = ctypes.create_string_buffer(needed.value)
        _check_bool(
            advapi32.GetTokenInformation(
                token, TOKEN_APPCONTAINER_SID, buf, needed, ctypes.byref(needed)
            ),
            "GetTokenInformation(TokenAppContainerSid)",
        )
        app_info = ctypes.cast(
            buf, ctypes.POINTER(TOKEN_APPCONTAINER_INFORMATION)
        ).contents
        if not app_info.TokenAppContainer:
            raise AssertionError("Child token has no AppContainer SID")

        needed = DWORD()
        advapi32.GetTokenInformation(
            token, TOKEN_INTEGRITY_LEVEL, None, 0, ctypes.byref(needed)
        )
        if not needed.value:
            raise OSError("GetTokenInformation(TokenIntegrityLevel) returned no size")
        ibuf = ctypes.create_string_buffer(needed.value)
        _check_bool(
            advapi32.GetTokenInformation(
                token, TOKEN_INTEGRITY_LEVEL, ibuf, needed, ctypes.byref(needed)
            ),
            "GetTokenInformation(TokenIntegrityLevel)",
        )
        label = ctypes.cast(ibuf, ctypes.POINTER(TOKEN_MANDATORY_LABEL)).contents
        sid = label.Label.Sid
        count = advapi32.GetSidSubAuthorityCount(sid)
        if not count:
            raise OSError("GetSidSubAuthorityCount failed")
        rid_ptr = advapi32.GetSidSubAuthority(sid, count[0] - 1)
        integrity_rid = ctypes.cast(rid_ptr, ctypes.POINTER(DWORD)).contents.value
        return _sid_text(app_info.TokenAppContainer), integrity_rid
    finally:
        kernel32.CloseHandle(token)


def _launch_probe(profile_name: str) -> tuple[str, int]:
    package_sid = _profile_sid(profile_name)
    startup = STARTUPINFOEXW()
    startup.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
    size = ctypes.c_size_t()
    kernel32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size)
    )
    if not size.value:
        raise ctypes.WinError(ctypes.get_last_error(), "InitializeProcThreadAttributeList(size)")
    attribute_buffer = ctypes.create_string_buffer(size.value)
    attributes = ctypes.cast(attribute_buffer, ctypes.c_void_p)
    _check_bool(
        kernel32.InitializeProcThreadAttributeList(attributes, 1, 0, ctypes.byref(size)),
        "InitializeProcThreadAttributeList",
    )
    startup.lpAttributeList = attributes
    caps = SECURITY_CAPABILITIES(package_sid, None, 0, 0)
    process = PROCESS_INFORMATION()
    try:
        _check_bool(
            kernel32.UpdateProcThreadAttribute(
                attributes, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                ctypes.byref(caps), ctypes.sizeof(caps), None, None,
            ),
            "UpdateProcThreadAttribute(SECURITY_CAPABILITIES)",
        )
        executable = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "whoami.exe")
        command = ctypes.create_unicode_buffer(f'"{executable}" /user')
        kernel32.CreateProcessW.argtypes = [
            wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
            BOOL, DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
            ctypes.POINTER(STARTUPINFOEXW), ctypes.POINTER(PROCESS_INFORMATION),
        ]
        kernel32.CreateProcessW.restype = BOOL
        _check_bool(
            kernel32.CreateProcessW(
                executable, command, None, None, False,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
                None, None, ctypes.byref(startup), ctypes.byref(process),
            ),
            "CreateProcessW(AppContainer)",
        )
        wait = kernel32.WaitForSingleObject(process.hProcess, 30000)
        if wait != WAIT_OBJECT_0:
            raise TimeoutError(f"AppContainer probe process did not exit; wait result={wait}")
        exit_code = DWORD()
        _check_bool(
            kernel32.GetExitCodeProcess(process.hProcess, ctypes.byref(exit_code)),
            "GetExitCodeProcess",
        )
        if exit_code.value != 0:
            raise RuntimeError(f"AppContainer whoami exited with {exit_code.value}")
        return _token_identity(process.hProcess)
    finally:
        if process.hThread:
            kernel32.CloseHandle(process.hThread)
        if process.hProcess:
            kernel32.CloseHandle(process.hProcess)
        kernel32.DeleteProcThreadAttributeList(attributes)
        advapi32.FreeSid(package_sid)


def main() -> int:
    core_sid, core_il = _launch_probe("JARVIS.Core.IdentityProbe")
    executor_sid, executor_il = _launch_probe("JARVIS.Executor.IdentityProbe")
    if core_sid == executor_sid:
        raise AssertionError("Core and Executor unexpectedly share an AppContainer SID")
    print(f"[PASS] Core AppContainer SID: {core_sid}; integrity RID=0x{core_il:X}")
    print(f"[PASS] Executor AppContainer SID: {executor_sid}; integrity RID=0x{executor_il:X}")
    if core_il != 0x1000 or executor_il != 0x1000:
        raise AssertionError("Expected Low integrity (0x1000) for both AppContainer processes")
    print("[PASS] Distinct AppContainer identities and Low integrity verified.")
    print("LIMIT: this probe does not test Guardian service identity, process DACLs, cross-role OpenProcess denial, IPC ACLs, or broker security.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
