"""Windows identity, named-pipe, and service-object security primitives.

This module resolves and inspects Windows service SIDs, configures restricted
service SID type for the owner-approved stopped Guardian service only, reads
service-object DACLs, deliberately disables DACL mutation until a narrow
maintenance principal is provisioned, creates a protected local named pipe,
and inspects connected peer tokens. It does not install services, provision
or protect role credentials, provide cryptographic server authentication,
implement a request dispatcher, or prove process-object isolation. These
primitives are not a production IPC boundary until integrated and attacked
on Windows.

No caller-supplied PID, SID string, role label, or Core message is accepted as
identity evidence. Server-side client identity comes from the pipe impersonation
token; client-side server identity comes from the process token associated with
the server PID queried from the connected pipe handle.
"""
from __future__ import annotations

import ctypes
import os
import re
from ctypes import wintypes
from dataclasses import dataclass, replace


TOKEN_QUERY = 0x0008
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TOKEN_USER_CLASS = 1
SE_GROUP_ENABLED = 0x00000004
TOKEN_GROUPS_CLASS = 2
TOKEN_RESTRICTED_SIDS_CLASS = 11
TOKEN_INTEGRITY_LEVEL_CLASS = 25
TOKEN_IS_APPCONTAINER_CLASS = 29
TOKEN_APPCONTAINER_SID_CLASS = 31
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_MORE_DATA = 234
PIPE_ACCESS_DUPLEX = 0x00000003
PIPE_CLIENT_ACCESS = 0x0012019B  # Read/write data, EA, attributes, READ_CONTROL, SYNCHRONIZE; no APPEND
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
PIPE_TYPE_MESSAGE = 0x00000004
PIPE_READMODE_MESSAGE = 0x00000002
PIPE_WAIT = 0x00000000
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
FILE_FLAG_OVERLAPPED = 0x40000000
SECURITY_SQOS_PRESENT = 0x00100000
SECURITY_IDENTIFICATION = 0x00010000
OPEN_EXISTING = 3
ERROR_IO_PENDING = 997
ERROR_PIPE_CONNECTED = 535
ERROR_OPERATION_ABORTED = 995
ERROR_NOT_FOUND = 1168
CANCEL_DRAIN_TIMEOUT_MS = 5000
WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 258
SDDL_REVISION_1 = 1
SC_MANAGER_CONNECT = 0x0001
SERVICE_QUERY_CONFIG = 0x0001
SERVICE_QUERY_STATUS = 0x0004
SERVICE_READ_CONTROL = 0x00020000
SERVICE_WRITE_DAC = 0x00040000
DACL_SECURITY_INFORMATION = 0x00000004
SERVICE_CHANGE_CONFIG = 0x0002
SERVICE_WIN32_OWN_PROCESS = 0x00000010
MAX_SERVICE_CONFIG_BYTES = 8192
SERVICE_CONFIG_SERVICE_SID_INFO = 5
SERVICE_SID_TYPE_RESTRICTED = 0x00000003
SERVICE_STOPPED = 0x00000001
MAX_PIPE_MESSAGE_BYTES = 1024 * 1024
MAX_TOKEN_INFO_BYTES = 1024 * 1024
MAX_SID_STRING_CHARS = 184
PIPE_HELLO = b"JARVIS-GUARDIAN-HELLO/1"
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", wintypes.BOOL),
    ]


class _SERVICE_SID_INFO(ctypes.Structure):
    _fields_ = [("dwServiceSidType", wintypes.DWORD)]


class _QUERY_SERVICE_CONFIG(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwStartType", wintypes.DWORD),
        ("dwErrorControl", wintypes.DWORD),
        ("lpBinaryPathName", wintypes.LPWSTR),
        ("lpLoadOrderGroup", wintypes.LPWSTR),
        ("dwTagId", wintypes.DWORD),
        ("lpDependencies", wintypes.LPWSTR),
        ("lpServiceStartName", wintypes.LPWSTR),
        ("lpDisplayName", wintypes.LPWSTR),
    ]


class _SERVICE_STATUS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwCurrentState", wintypes.DWORD),
        ("dwControlsAccepted", wintypes.DWORD),
        ("dwWin32ExitCode", wintypes.DWORD),
        ("dwServiceSpecificExitCode", wintypes.DWORD),
        ("dwCheckPoint", wintypes.DWORD),
        ("dwWaitHint", wintypes.DWORD),
    ]


class _OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", wintypes.HANDLE),
    ]


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


@dataclass(frozen=True, slots=True)
class WindowsPipePeerIdentity:
    user_sid: str
    appcontainer_sid: str
    integrity_rid: int
    is_appcontainer: bool
    process_id: int | None = None
    process_creation_time_100ns: int | None = None
    session_id: int | None = None

    def __post_init__(self) -> None:
        if type(self.user_sid) is not str or type(self.appcontainer_sid) is not str:
            raise TypeError("peer SID fields must be exact strings")
        if type(self.integrity_rid) is not int or not 0 <= self.integrity_rid <= 0xFFFFFFFF:
            raise ValueError("integrity_rid is out of range")
        if type(self.is_appcontainer) is not bool:
            raise TypeError("is_appcontainer must be an exact bool")
        if (self.process_id is None) != (self.process_creation_time_100ns is None):
            raise ValueError("process ID and creation time must be present together")
        if self.process_id is not None and (
            type(self.process_id) is not int or not 1 <= self.process_id <= 0xFFFFFFFF
        ):
            raise ValueError("process_id must be a positive unsigned 32-bit integer")
        if self.process_creation_time_100ns is not None and (
            type(self.process_creation_time_100ns) is not int
            or not 1 <= self.process_creation_time_100ns <= 0xFFFFFFFFFFFFFFFF
        ):
            raise ValueError("process_creation_time_100ns must be a positive unsigned 64-bit integer")
        if self.session_id is not None and (
            type(self.session_id) is not int or not 0 <= self.session_id <= 0xFFFFFFFF
        ):
            raise ValueError("session_id must be an unsigned 32-bit integer")



@dataclass(frozen=True, slots=True)
class WindowsServicePeerIdentity:
    user_sid: str
    group_sids: frozenset[str]
    restricted_sids: frozenset[str]


@dataclass(frozen=True, slots=True)
class WindowsPipeServerIdentity:
    """OS-token identity of the process owning the connected pipe server end.

    process_id is diagnostic only; service_identity is the authorization
    evidence and is derived from the process token opened by this helper.
    """

    process_id: int
    service_identity: WindowsServicePeerIdentity


@dataclass(frozen=True, slots=True)
class WindowsServicePeerExpectation:
    """Provisioned virtual service-account SID for a role."""

    service_sid: str

    def __post_init__(self) -> None:
        if (
            type(self.service_sid) is not str
            or len(self.service_sid) > MAX_SID_STRING_CHARS
            or re.fullmatch(
                r"S-1-5-80-(?:[0-9]+-){4}[0-9]+", self.service_sid
            ) is None
        ):
            raise ValueError("service_sid must be a bounded valid NT SERVICE SID")


@dataclass(frozen=True, slots=True)
class WindowsPipePeerExpectation:
    """Provisioned token and optional exact-process identity held by Guardian."""

    user_sid: str
    appcontainer_sid: str
    process_id: int | None = None
    process_creation_time_100ns: int | None = None
    session_id: int | None = None

    def __post_init__(self) -> None:
        for value, name in (
            (self.user_sid, "user_sid"),
            (self.appcontainer_sid, "appcontainer_sid"),
        ):
            if (
                type(value) is not str
                or len(value) > MAX_SID_STRING_CHARS
                or re.fullmatch(r"S-1-(?:[0-9]+-)*[0-9]+", value) is None
            ):
                raise ValueError(f"{name} must be a bounded Windows SID string")
        if not self.appcontainer_sid.startswith("S-1-15-2-"):
            raise ValueError("appcontainer_sid must use the AppContainer SID authority")
        if (self.process_id is None) != (self.process_creation_time_100ns is None):
            raise ValueError("process ID and creation time must be provisioned together")
        if self.process_id is not None and (
            type(self.process_id) is not int or not 1 <= self.process_id <= 0xFFFFFFFF
        ):
            raise ValueError("process_id must be a positive unsigned 32-bit integer")
        if self.process_creation_time_100ns is not None and (
            type(self.process_creation_time_100ns) is not int
            or not 1 <= self.process_creation_time_100ns <= 0xFFFFFFFFFFFFFFFF
        ):
            raise ValueError("process_creation_time_100ns must be a positive unsigned 64-bit integer")
        if self.session_id is not None and (
            type(self.session_id) is not int or not 0 <= self.session_id <= 0xFFFFFFFF
        ):
            raise ValueError("session_id must be an unsigned 32-bit integer")


class WindowsPeerIdentityError(RuntimeError):
    """Stable fail-closed error raised when the pipe peer cannot be verified."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class _TOKEN_GROUPS(ctypes.Structure):
    _fields_ = [("GroupCount", wintypes.DWORD), ("Groups", _SID_AND_ATTRIBUTES * 1)]


class _TOKEN_APPCONTAINER_INFORMATION(ctypes.Structure):
    _fields_ = [("TokenAppContainer", ctypes.c_void_p)]


class _TOKEN_MANDATORY_LABEL(ctypes.Structure):
    _fields_ = [("Label", _SID_AND_ATTRIBUTES)]


def _windows_api():
    if os.name != "nt":
        raise WindowsPeerIdentityError("WINDOWS_ONLY")
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32.GetCurrentThread.argtypes = []
    kernel32.GetCurrentThread.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.ReadFile.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(_OVERLAPPED),
    ]
    kernel32.ReadFile.restype = wintypes.BOOL
    kernel32.WriteFile.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(_OVERLAPPED),
    ]
    kernel32.WriteFile.restype = wintypes.BOOL
    kernel32.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
    kernel32.WaitNamedPipeW.restype = wintypes.BOOL
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.GetNamedPipeServerProcessId.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.GetNamedPipeServerProcessId.restype = wintypes.BOOL
    kernel32.GetNamedPipeClientProcessId.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.GetNamedPipeClientProcessId.restype = wintypes.BOOL
    kernel32.GetNamedPipeClientSessionId.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.GetNamedPipeClientSessionId.restype = wintypes.BOOL
    kernel32.GetProcessTimes.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
    ]
    kernel32.GetProcessTimes.restype = wintypes.BOOL
    kernel32.GetProcessId.argtypes = [wintypes.HANDLE]
    kernel32.GetProcessId.restype = wintypes.DWORD
    kernel32.ProcessIdToSessionId.argtypes = [
        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.ProcessIdToSessionId.restype = wintypes.BOOL
    kernel32.OpenProcess.argtypes = [
        wintypes.DWORD, wintypes.BOOL, wintypes.DWORD,
    ]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
    kernel32.DisconnectNamedPipe.restype = wintypes.BOOL

    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    kernel32.CreateNamedPipeW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
        wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(_SECURITY_ATTRIBUTES),
    ]
    kernel32.CreateNamedPipeW.restype = wintypes.HANDLE
    kernel32.CreateEventW.argtypes = [
        ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR,
    ]
    kernel32.CreateEventW.restype = wintypes.HANDLE
    kernel32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, ctypes.POINTER(_OVERLAPPED)]
    kernel32.ConnectNamedPipe.restype = wintypes.BOOL
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetOverlappedResult.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(_OVERLAPPED),
        ctypes.POINTER(wintypes.DWORD), wintypes.BOOL,
    ]
    kernel32.GetOverlappedResult.restype = wintypes.BOOL
    kernel32.GetOverlappedResultEx.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(_OVERLAPPED),
        ctypes.POINTER(wintypes.DWORD), wintypes.DWORD, wintypes.BOOL,
    ]
    kernel32.GetOverlappedResultEx.restype = wintypes.BOOL
    kernel32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(_OVERLAPPED)]
    kernel32.CancelIoEx.restype = wintypes.BOOL
    advapi32.ImpersonateNamedPipeClient.argtypes = [wintypes.HANDLE]
    advapi32.ImpersonateNamedPipeClient.restype = wintypes.BOOL
    advapi32.OpenThreadToken.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenThreadToken.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.RevertToSelf.argtypes = []
    advapi32.RevertToSelf.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    advapi32.OpenSCManagerW.restype = wintypes.HANDLE
    advapi32.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
    advapi32.OpenServiceW.restype = wintypes.HANDLE
    advapi32.QueryServiceConfigW.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.QueryServiceConfigW.restype = wintypes.BOOL
    advapi32.QueryServiceConfig2W.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.QueryServiceConfig2W.restype = wintypes.BOOL
    advapi32.ChangeServiceConfig2W.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p,
    ]
    advapi32.ChangeServiceConfig2W.restype = wintypes.BOOL
    advapi32.QueryServiceStatus.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(_SERVICE_STATUS),
    ]
    advapi32.QueryServiceStatus.restype = wintypes.BOOL
    advapi32.QueryServiceObjectSecurity.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.QueryServiceObjectSecurity.restype = wintypes.BOOL
    advapi32.SetServiceObjectSecurity.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p,
    ]
    advapi32.SetServiceObjectSecurity.restype = wintypes.BOOL
    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL
    advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
    advapi32.CloseServiceHandle.restype = wintypes.BOOL
    advapi32.LookupAccountNameW.argtypes = [
        wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.LookupAccountNameW.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR),
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi32.GetSidSubAuthorityCount.argtypes = [ctypes.c_void_p]
    advapi32.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
    advapi32.GetSidSubAuthority.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    advapi32.GetSidSubAuthority.restype = ctypes.POINTER(wintypes.DWORD)
    return kernel32, advapi32


def _validate_service_name(service_name: str) -> None:
    if type(service_name) is not str or re.fullmatch(
        r"[A-Za-z][A-Za-z0-9._-]{0,79}", service_name
    ) is None:
        raise ValueError("service_name must be a bounded Windows service name")


def query_service_sid_type(service_name: str) -> int:
    """Read SERVICE_SID_INFO for an installed Windows service."""
    _validate_service_name(service_name)
    _, advapi32 = _windows_api()
    scm = advapi32.OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
    if not scm:
        raise _last_error("SCM_OPEN_FAILED")
    service = wintypes.HANDLE()
    try:
        service = advapi32.OpenServiceW(
            scm, service_name, SERVICE_QUERY_CONFIG
        )
        if not service:
            raise _last_error("SERVICE_OPEN_FAILED")
        needed = wintypes.DWORD()
        advapi32.QueryServiceConfig2W(
            service, SERVICE_CONFIG_SERVICE_SID_INFO, None, 0, ctypes.byref(needed)
        )
        error = ctypes.get_last_error()
        if error != ERROR_INSUFFICIENT_BUFFER or needed.value < ctypes.sizeof(_SERVICE_SID_INFO):
            raise WindowsPeerIdentityError(f"SERVICE_SID_QUERY_SIZE_FAILED:WIN32_{error}")
        buffer = ctypes.create_string_buffer(needed.value)
        if not advapi32.QueryServiceConfig2W(
            service, SERVICE_CONFIG_SERVICE_SID_INFO, buffer, needed,
            ctypes.byref(needed),
        ):
            raise _last_error("SERVICE_SID_QUERY_FAILED")
        return ctypes.cast(buffer, ctypes.POINTER(_SERVICE_SID_INFO)).contents.dwServiceSidType
    finally:
        if service:
            advapi32.CloseServiceHandle(service)
        advapi32.CloseServiceHandle(scm)


def _validate_guardian_service_configuration(
    service_type: int,
    service_start_name: str,
) -> None:
    """Require a dedicated own-process service under the approved virtual account."""
    if type(service_type) is not int or service_type != SERVICE_WIN32_OWN_PROCESS:
        raise WindowsPeerIdentityError("GUARDIAN_MUST_RUN_AS_OWN_PROCESS")
    if (
        type(service_start_name) is not str
        or service_start_name.casefold() != r"NT SERVICE\JARVISGuardian".casefold()
    ):
        raise WindowsPeerIdentityError("GUARDIAN_MUST_USE_VIRTUAL_SERVICE_ACCOUNT")


def _query_service_configuration(advapi32, service) -> tuple[int, str]:
    needed = wintypes.DWORD()
    advapi32.QueryServiceConfigW(
        service, None, 0, ctypes.byref(needed)
    )
    error = ctypes.get_last_error()
    if (
        error != ERROR_INSUFFICIENT_BUFFER
        or needed.value < ctypes.sizeof(_QUERY_SERVICE_CONFIG)
        or needed.value > MAX_SERVICE_CONFIG_BYTES
    ):
        raise WindowsPeerIdentityError(
            f"SERVICE_CONFIG_QUERY_SIZE_FAILED:WIN32_{error}"
        )
    buffer = ctypes.create_string_buffer(needed.value)
    if not advapi32.QueryServiceConfigW(
        service, buffer, needed, ctypes.byref(needed)
    ):
        raise _last_error("SERVICE_CONFIG_QUERY_FAILED")
    config = ctypes.cast(
        buffer, ctypes.POINTER(_QUERY_SERVICE_CONFIG)
    ).contents
    return int(config.dwServiceType), config.lpServiceStartName or ""


def configure_jarvis_service_sid_restricted(service_name: str) -> None:
    """Set SID type 3 on the stopped, owner-approved Guardian service only."""
    _validate_service_name(service_name)
    if service_name != "JARVISGuardian":
        raise ValueError("only the owner-approved JARVISGuardian service may be modified")
    _, advapi32 = _windows_api()
    scm = advapi32.OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
    if not scm:
        raise _last_error("SCM_OPEN_FAILED")
    service = wintypes.HANDLE()
    try:
        service = advapi32.OpenServiceW(
            scm, service_name,
            SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG
        )
        if not service:
            raise _last_error("SERVICE_OPEN_FAILED")
        service_type, service_start_name = _query_service_configuration(
            advapi32, service
        )
        _validate_guardian_service_configuration(
            service_type, service_start_name
        )
        status = _SERVICE_STATUS()
        if not advapi32.QueryServiceStatus(service, ctypes.byref(status)):
            raise _last_error("SERVICE_STATUS_QUERY_FAILED")
        if status.dwCurrentState != SERVICE_STOPPED:
            raise WindowsPeerIdentityError("SERVICE_MUST_BE_STOPPED_FOR_SID_CHANGE")
        info = _SERVICE_SID_INFO(SERVICE_SID_TYPE_RESTRICTED)
        if not advapi32.ChangeServiceConfig2W(
            service, SERVICE_CONFIG_SERVICE_SID_INFO, ctypes.byref(info)
        ):
            raise _last_error("SERVICE_SID_CONFIGURATION_FAILED")
        if query_service_sid_type(service_name) != SERVICE_SID_TYPE_RESTRICTED:
            raise WindowsPeerIdentityError("SERVICE_SID_CONFIGURATION_NOT_VERIFIED")
    finally:
        if service:
            advapi32.CloseServiceHandle(service)
        advapi32.CloseServiceHandle(scm)


def query_service_dacl_sddl(service_name: str) -> str:
    """Read the service object's DACL as SDDL without modifying it."""
    _validate_service_name(service_name)
    _, advapi32 = _windows_api()
    scm = advapi32.OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
    if not scm:
        raise _last_error("SCM_OPEN_FAILED")
    service = wintypes.HANDLE()
    try:
        service = advapi32.OpenServiceW(scm, service_name, SERVICE_READ_CONTROL)
        if not service:
            raise _last_error("SERVICE_OPEN_FAILED")
        needed = wintypes.DWORD()
        advapi32.QueryServiceObjectSecurity(
            service, DACL_SECURITY_INFORMATION, None, 0, ctypes.byref(needed)
        )
        error = ctypes.get_last_error()
        if error != ERROR_INSUFFICIENT_BUFFER or not needed.value:
            raise WindowsPeerIdentityError(f"SERVICE_DACL_QUERY_SIZE_FAILED:WIN32_{error}")
        descriptor = ctypes.create_string_buffer(needed.value)
        if not advapi32.QueryServiceObjectSecurity(
            service, DACL_SECURITY_INFORMATION, descriptor, needed,
            ctypes.byref(needed),
        ):
            raise _last_error("SERVICE_DACL_QUERY_FAILED")
        sddl_ptr = wintypes.LPWSTR()
        if not advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor, SDDL_REVISION_1, DACL_SECURITY_INFORMATION,
            ctypes.byref(sddl_ptr), None,
        ):
            raise _last_error("SERVICE_DACL_SDDL_CONVERSION_FAILED")
        try:
            return sddl_ptr.value or ""
        finally:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.LocalFree.argtypes = [ctypes.c_void_p]
            kernel32.LocalFree.restype = ctypes.c_void_p
            kernel32.LocalFree(ctypes.cast(sddl_ptr, ctypes.c_void_p))
    finally:
        if service:
            advapi32.CloseServiceHandle(service)
        advapi32.CloseServiceHandle(scm)


def lock_jarvis_service_control_dacl(service_name: str) -> None:
    """Fail closed until the dedicated maintenance principal is provisioned.

    The previous SYSTEM/Administrators DACL granted broad service-object
    control to every elevated local administrator. That does not meet the
    owner's approved separate, narrowly scoped maintenance-process boundary.
    No service DACL is changed until that principal and its exact rights are
    selected, provisioned and protected by the installer.
    """
    _validate_service_name(service_name)
    if service_name != "JARVISGuardian":
        raise ValueError("only the owner-approved JARVISGuardian service may be modified")
    raise WindowsPeerIdentityError("MAINTENANCE_PRINCIPAL_NOT_CONFIGURED")


def lookup_nt_service_sid(service_name: str) -> str:
    """Resolve NT SERVICE\\<name> to its OS-assigned service SID."""
    if type(service_name) is not str or re.fullmatch(
        r"[A-Za-z][A-Za-z0-9._-]{0,79}", service_name
    ) is None:
        raise ValueError("service_name must be a bounded Windows service name")
    _, advapi32 = _windows_api()
    account = f"NT SERVICE\\{service_name}"
    sid_bytes = wintypes.DWORD()
    domain_chars = wintypes.DWORD()
    sid_use = wintypes.DWORD()
    advapi32.LookupAccountNameW(
        None, account, None, ctypes.byref(sid_bytes), None,
        ctypes.byref(domain_chars), ctypes.byref(sid_use),
    )
    error = ctypes.get_last_error()
    if error != ERROR_INSUFFICIENT_BUFFER or not sid_bytes.value or not domain_chars.value:
        raise WindowsPeerIdentityError(f"SERVICE_SID_LOOKUP_SIZE_FAILED:WIN32_{error}")
    sid_buffer = ctypes.create_string_buffer(sid_bytes.value)
    domain_buffer = ctypes.create_unicode_buffer(domain_chars.value)
    if not advapi32.LookupAccountNameW(
        None, account, sid_buffer, ctypes.byref(sid_bytes),
        domain_buffer, ctypes.byref(domain_chars), ctypes.byref(sid_use),
    ):
        raise _last_error("SERVICE_SID_LOOKUP_FAILED")
    if domain_buffer.value.upper() != "NT SERVICE":
        raise WindowsPeerIdentityError("SERVICE_SID_WRONG_ACCOUNT_DOMAIN")
    sid = _sid_string(advapi32, ctypes.cast(sid_buffer, ctypes.c_void_p))
    if re.fullmatch(r"S-1-5-80-(?:[0-9]+-){4}[0-9]+", sid) is None:
        raise WindowsPeerIdentityError("SERVICE_SID_INVALID")
    return sid


def _last_error(code: str) -> WindowsPeerIdentityError:
    error = ctypes.get_last_error()
    return WindowsPeerIdentityError(f"{code}:WIN32_{error}")


def _validate_token_info_size(size: int) -> int:
    """Reject invalid or excessive OS-reported token metadata sizes."""
    if type(size) is not int or size <= 0:
        raise WindowsPeerIdentityError("TOKEN_INFO_SIZE_INVALID")
    if size > MAX_TOKEN_INFO_BYTES:
        raise WindowsPeerIdentityError("TOKEN_INFO_SIZE_EXCEEDED")
    return size


def _token_buffer(advapi32, token, info_class: int) -> ctypes.Array:
    needed = wintypes.DWORD()
    advapi32.GetTokenInformation(token, info_class, None, 0, ctypes.byref(needed))
    if not needed.value:
        raise _last_error("TOKEN_INFO_SIZE_FAILED")
    size = _validate_token_info_size(int(needed.value))
    buffer = ctypes.create_string_buffer(size)
    if not advapi32.GetTokenInformation(
        token, info_class, buffer, needed, ctypes.byref(needed)
    ):
        raise _last_error("TOKEN_INFO_READ_FAILED")
    return buffer


def _sid_string(advapi32, sid: ctypes.c_void_p) -> str:
    if not sid:
        raise WindowsPeerIdentityError("TOKEN_SID_MISSING")
    result = wintypes.LPWSTR()
    if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(result)):
        raise _last_error("SID_CONVERSION_FAILED")
    try:
        value = result.value or ""
        if (
            len(value) > MAX_SID_STRING_CHARS
            or re.fullmatch(r"S-1-(?:[0-9]+-)*[0-9]+", value) is None
        ):
            raise WindowsPeerIdentityError("TOKEN_SID_INVALID")
        return value
    finally:
        # ConvertSidToStringSid allocates with LocalAlloc.
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        kernel32.LocalFree(ctypes.cast(result, ctypes.c_void_p))


def _token_group_sid_strings(
    advapi32, token, info_class: int, *, enabled_only: bool = False
) -> frozenset[str]:
    """Read token group SIDs, optionally retaining only access-enabled groups.

    TokenGroups entries without SE_GROUP_ENABLED are ignored for allow checks;
    deny-only SIDs must never satisfy a required service-role membership.
    TokenRestrictedSids are handled separately because restricting SIDs are
    evaluated by Windows' second access check and are not ordinary groups.
    """
    if type(enabled_only) is not bool:
        raise TypeError("enabled_only must be an exact bool")
    buffer = _token_buffer(advapi32, token, info_class)
    groups = ctypes.cast(buffer, ctypes.POINTER(_TOKEN_GROUPS)).contents
    count = groups.GroupCount
    if count > 1024:
        raise WindowsPeerIdentityError("TOKEN_GROUP_COUNT_EXCEEDED")
    if count == 0:
        return frozenset()
    first = ctypes.addressof(buffer) + _TOKEN_GROUPS.Groups.offset
    array_type = _SID_AND_ATTRIBUTES * count
    entries = ctypes.cast(first, ctypes.POINTER(array_type)).contents
    all_values = tuple(_sid_string(advapi32, entry.Sid) for entry in entries)
    if len(set(all_values)) != count:
        raise WindowsPeerIdentityError("TOKEN_GROUPS_DUPLICATED")
    if enabled_only:
        return frozenset(
            sid for sid, entry in zip(all_values, entries)
            if int(entry.Attributes) & SE_GROUP_ENABLED
        )
    return frozenset(all_values)


def _inspect_service_token(advapi32, token) -> WindowsServicePeerIdentity:
    user_buffer = _token_buffer(advapi32, token, TOKEN_USER_CLASS)
    user_sid_ptr = ctypes.cast(
        user_buffer, ctypes.POINTER(_SID_AND_ATTRIBUTES)
    ).contents.Sid
    return WindowsServicePeerIdentity(
        user_sid=_sid_string(advapi32, user_sid_ptr),
        group_sids=_token_group_sid_strings(
            advapi32, token, TOKEN_GROUPS_CLASS, enabled_only=True
        ),
        restricted_sids=_token_group_sid_strings(
            advapi32, token, TOKEN_RESTRICTED_SIDS_CLASS
        ),
    )


def inspect_current_process_service_identity() -> WindowsServicePeerIdentity:
    """Inspect the current process token as a restricted virtual service identity."""
    kernel32, advapi32 = _windows_api()
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)
    ):
        raise _last_error("CURRENT_SERVICE_TOKEN_OPEN_FAILED")
    try:
        return _inspect_service_token(advapi32, token)
    finally:
        kernel32.CloseHandle(token)


def verify_current_process_service_identity(
    expected: WindowsServicePeerExpectation,
) -> WindowsServicePeerIdentity:
    """Require this process to be the exact provisioned restricted service account."""
    if type(expected) is not WindowsServicePeerExpectation:
        raise TypeError("expected must be an exact WindowsServicePeerExpectation")
    identity = inspect_current_process_service_identity()
    return _verify_expected_service_identity(identity, expected)


def get_process_creation_time_100ns(process_handle: int) -> int:
    """Return the creation FILETIME for a retained process handle."""
    if type(process_handle) is not int or process_handle <= 0:
        raise ValueError("process_handle must be a positive native handle")
    kernel32, _ = _windows_api()
    creation = _FILETIME()
    exit_time = _FILETIME()
    kernel_time = _FILETIME()
    user_time = _FILETIME()
    if not kernel32.GetProcessTimes(
        wintypes.HANDLE(process_handle),
        ctypes.byref(creation),
        ctypes.byref(exit_time),
        ctypes.byref(kernel_time),
        ctypes.byref(user_time),
    ):
        raise _last_error("PROCESS_CREATION_TIME_QUERY_FAILED")
    value = (int(creation.dwHighDateTime) << 32) | int(creation.dwLowDateTime)
    if value <= 0:
        raise WindowsPeerIdentityError("PROCESS_CREATION_TIME_INVALID")
    return value


def get_process_session_id(process_handle: int) -> int:
    """Return the Windows session for the exact process held by this handle."""
    if type(process_handle) is not int or process_handle <= 0:
        raise ValueError("process_handle must be a positive native handle")
    kernel32, _ = _windows_api()
    handle = wintypes.HANDLE(process_handle)
    if kernel32.WaitForSingleObject(handle, 0) != WAIT_TIMEOUT:
        raise WindowsPeerIdentityError("PROCESS_EXITED_BEFORE_SESSION_QUERY")
    process_id = kernel32.GetProcessId(handle)
    if not process_id:
        raise _last_error("PROCESS_ID_FROM_HANDLE_FAILED")
    session_id = wintypes.DWORD()
    if not kernel32.ProcessIdToSessionId(
        process_id, ctypes.byref(session_id)
    ):
        raise _last_error("PROCESS_SESSION_ID_QUERY_FAILED")
    # PID-based ProcessIdToSessionId is safe here only while the retained
    # process object is still signaled as running. Recheck after the lookup so
    # an exit/PID-reuse race cannot bind the replacement process's session.
    if kernel32.WaitForSingleObject(handle, 0) != WAIT_TIMEOUT:
        raise WindowsPeerIdentityError("PROCESS_EXITED_DURING_SESSION_QUERY")
    return int(session_id.value)


def _inspect_named_pipe_client_process(
    pipe_handle: int,
) -> tuple[int, int, int]:
    """Query client PID from the pipe and bind it to the current process instance."""
    kernel32, _ = _windows_api()
    client_pid = wintypes.DWORD()
    if not kernel32.GetNamedPipeClientProcessId(
        wintypes.HANDLE(pipe_handle), ctypes.byref(client_pid)
    ):
        raise _last_error("PIPE_CLIENT_PID_QUERY_FAILED")
    if client_pid.value <= 0:
        raise WindowsPeerIdentityError("PIPE_CLIENT_PID_INVALID")
    process = kernel32.OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION, False, client_pid.value
    )
    if not process:
        raise _last_error("PIPE_CLIENT_PROCESS_OPEN_FAILED")
    try:
        creation_time = get_process_creation_time_100ns(int(process))
        session_id = wintypes.DWORD()
        if not kernel32.GetNamedPipeClientSessionId(
            wintypes.HANDLE(pipe_handle), ctypes.byref(session_id)
        ):
            raise _last_error("PIPE_CLIENT_SESSION_ID_QUERY_FAILED")
        return int(client_pid.value), creation_time, int(session_id.value)
    finally:
        kernel32.CloseHandle(process)


def _inspect_token(advapi32, token) -> WindowsPipePeerIdentity:
    user_buffer = _token_buffer(advapi32, token, TOKEN_USER_CLASS)
    user_sid_ptr = ctypes.cast(
        user_buffer, ctypes.POINTER(_SID_AND_ATTRIBUTES)
    ).contents.Sid
    user_sid = _sid_string(advapi32, user_sid_ptr)

    app_buffer = _token_buffer(advapi32, token, TOKEN_APPCONTAINER_SID_CLASS)
    app_sid_ptr = ctypes.cast(
        app_buffer, ctypes.POINTER(_TOKEN_APPCONTAINER_INFORMATION)
    ).contents.TokenAppContainer
    app_sid = _sid_string(advapi32, app_sid_ptr)

    app_flag_buffer = _token_buffer(advapi32, token, TOKEN_IS_APPCONTAINER_CLASS)
    is_appcontainer = bool(ctypes.cast(
        app_flag_buffer, ctypes.POINTER(wintypes.DWORD)
    ).contents.value)
    if not is_appcontainer:
        raise WindowsPeerIdentityError("PEER_NOT_APPCONTAINER")

    integrity_buffer = _token_buffer(advapi32, token, TOKEN_INTEGRITY_LEVEL_CLASS)
    label = ctypes.cast(
        integrity_buffer, ctypes.POINTER(_TOKEN_MANDATORY_LABEL)
    ).contents
    count_ptr = advapi32.GetSidSubAuthorityCount(label.Label.Sid)
    if not count_ptr:
        raise WindowsPeerIdentityError("INTEGRITY_SID_INVALID")
    count = count_ptr.contents.value
    if count == 0:
        raise WindowsPeerIdentityError("INTEGRITY_SID_INVALID")
    rid_ptr = advapi32.GetSidSubAuthority(label.Label.Sid, count - 1)
    if not rid_ptr:
        raise WindowsPeerIdentityError("INTEGRITY_RID_MISSING")
    integrity_rid = rid_ptr.contents.value

    return WindowsPipePeerIdentity(
        user_sid=user_sid,
        appcontainer_sid=app_sid,
        integrity_rid=integrity_rid,
        is_appcontainer=True,
    )


def inspect_current_process_user_sid() -> str:
    """Return TokenUser for the current process, without trusting caller input."""
    kernel32, advapi32 = _windows_api()
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)
    ):
        raise _last_error("CURRENT_PROCESS_TOKEN_OPEN_FAILED")
    try:
        user_buffer = _token_buffer(advapi32, token, TOKEN_USER_CLASS)
        user_sid_ptr = ctypes.cast(
            user_buffer, ctypes.POINTER(_SID_AND_ATTRIBUTES)
        ).contents.Sid
        return _sid_string(advapi32, user_sid_ptr)
    finally:
        kernel32.CloseHandle(token)


def inspect_process_appcontainer_identity(
    process_handle: int,
) -> WindowsPipePeerIdentity:
    """Inspect AppContainer identity through an already-held process handle.

    The handle must come from a trusted process-creation result or a separately
    authenticated process lookup. A PID alone is deliberately not accepted.
    """
    if type(process_handle) is not int or process_handle <= 0:
        raise ValueError("process_handle must be a positive native handle")
    kernel32, advapi32 = _windows_api()
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
        wintypes.HANDLE(process_handle), TOKEN_QUERY, ctypes.byref(token)
    ):
        raise _last_error("PROCESS_TOKEN_OPEN_FAILED")
    try:
        return _inspect_token(advapi32, token)
    finally:
        kernel32.CloseHandle(token)


def verify_process_appcontainer_identity(
    process_handle: int,
    expected: WindowsPipePeerExpectation,
) -> WindowsPipePeerIdentity:
    """Require the exact expected user/package SIDs and Low AppContainer token."""
    if type(expected) is not WindowsPipePeerExpectation:
        raise TypeError("expected must be a WindowsPipePeerExpectation")
    identity = inspect_process_appcontainer_identity(process_handle)
    if identity.user_sid != expected.user_sid:
        raise WindowsPeerIdentityError("UNEXPECTED_PROCESS_USER_SID")
    if identity.appcontainer_sid != expected.appcontainer_sid:
        raise WindowsPeerIdentityError("UNEXPECTED_PROCESS_APPCONTAINER_SID")
    if not identity.is_appcontainer:
        raise WindowsPeerIdentityError("PROCESS_NOT_APPCONTAINER")
    if identity.integrity_rid != 0x1000:
        raise WindowsPeerIdentityError("UNEXPECTED_PROCESS_INTEGRITY_LEVEL")
    return identity


def build_guardian_pipe_sddl(
    service_sid: str,
    client_user_sid: str,
    client_role_sid: str,
) -> str:
    """Build the DACL and Low-IL label for one exact AppContainer client.

    AppContainer access is the intersection of ordinary user/group SIDs and
    AppContainer package/capability SIDs. The client therefore needs the same
    narrow data-I/O grant on BOTH its TokenUser SID and exact package SID. A
    same-user process without the package SID fails the second access check.
    The Low mandatory label permits a Low-IL AppContainer to write to the pipe;
    the DACL remains the authority boundary.
    """
    if (
        type(service_sid) is not str
        or len(service_sid) > MAX_SID_STRING_CHARS
        or re.fullmatch(r"S-1-5-80-(?:[0-9]+-){4}[0-9]+", service_sid) is None
    ):
        raise ValueError("service_sid must be a bounded NT SERVICE SID")
    if (
        type(client_user_sid) is not str
        or len(client_user_sid) > MAX_SID_STRING_CHARS
        or re.fullmatch(r"S-1-(?:[0-9]+-)*[0-9]+", client_user_sid) is None
        or client_user_sid.startswith("S-1-15-2-")
    ):
        raise ValueError("client_user_sid must be a bounded non-AppContainer user SID")
    if (
        type(client_role_sid) is not str
        or len(client_role_sid) > MAX_SID_STRING_CHARS
        or re.fullmatch(r"S-1-15-2-[0-9]+(?:-[0-9]+)*", client_role_sid) is None
    ):
        raise ValueError("client_role_sid must be a bounded AppContainer SID")
    if client_user_sid == client_role_sid or service_sid == client_role_sid:
        raise ValueError("service, user, and AppContainer identities must be distinct")

    user_access = f"(A;;0x{PIPE_CLIENT_ACCESS:08X};;;{client_user_sid})"
    package_access = f"(A;;0x{PIPE_CLIENT_ACCESS:08X};;;{client_role_sid})"
    # The object is explicitly Low IL with No-Write-Up. The DACL still decides
    # which principals receive data I/O; the label only removes the Low-vs-Medium
    # mandatory integrity conflict for the intended LowBox client.
    return (
        f"D:P(A;;GA;;;SY)(A;;GA;;;{service_sid})"
        f"{user_access}{package_access}"
        "S:(ML;;NW;;;LW)"
    )

def _current_windows_session_id() -> int:
    """Return the current process session ID using the OS process table."""
    kernel32, _ = _windows_api()
    kernel32.GetCurrentProcessId.argtypes = []
    kernel32.GetCurrentProcessId.restype = wintypes.DWORD
    kernel32.ProcessIdToSessionId.argtypes = [
        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)
    ]
    kernel32.ProcessIdToSessionId.restype = wintypes.BOOL
    session_id = wintypes.DWORD()
    if not kernel32.ProcessIdToSessionId(
        kernel32.GetCurrentProcessId(), ctypes.byref(session_id)
    ):
        raise _last_error("CURRENT_SESSION_ID_LOOKUP_FAILED")
    return int(session_id.value)


def inspect_current_process_session_id() -> int:
    """Return the caller's session ID for launch-policy enforcement."""
    return _current_windows_session_id()


def _bind_appcontainer_object_path_to_session(
    object_path: str,
    session_id: int,
) -> str:
    """Bind the AppContainer namespace path to the target worker's session."""
    if type(object_path) is not str or not object_path.strip("\\"):
        raise ValueError("object_path must be a non-empty Windows object path")
    if type(session_id) is not int or not 0 <= session_id <= 0xFFFFFFFF:
        raise ValueError("session_id must be an unsigned 32-bit integer")
    path = object_path.strip("\\")
    parts = path.split("\\")
    if parts[0].casefold() == "sessions":
        if (
            len(parts) < 3
            or not parts[1].isdigit()
            or parts[2].casefold() != "appcontainernamedobjects"
        ):
            raise WindowsPeerIdentityError("APPCONTAINER_OBJECT_PATH_INVALID")
        suffix = "\\".join(parts[2:])
    else:
        if parts[0].casefold() != "appcontainernamedobjects":
            raise WindowsPeerIdentityError("APPCONTAINER_OBJECT_PATH_INVALID")
        suffix = path
    return f"Sessions\\{session_id}\\{suffix}"


def _qualify_appcontainer_local_pipe_name(
    pipe_name: str,
    package_sid: str,
    *,
    session_id: int,
) -> str:
    """Resolve LOCAL\\name to the package's AppContainer named-object path.

    AppContainer clients pass \\\\.\\pipe\\LOCAL\\name. In an AppContainer,
    Windows expands LOCAL\\ to that package's private named-object namespace.
    A full-trust Guardian server must create the pipe at the corresponding
    fully-qualified path, including the Windows session segment. Passing the
    literal LOCAL\\ name to CreateNamedPipeW creates a different object and
    causes the AppContainer client to see ERROR_FILE_NOT_FOUND.
    """
    prefix = "\\\\.\\pipe\\LOCAL\\"
    if type(pipe_name) is not str or not pipe_name.startswith(prefix):
        raise ValueError("pipe_name must use the reserved LOCAL AppContainer namespace")
    if type(session_id) is not int or not 0 <= session_id <= 0xFFFFFFFF:
        raise ValueError("session_id must be an unsigned 32-bit integer")
    _validate_appcontainer_pipe_sid(package_sid)

    unqualified_name = pipe_name[len(prefix):]
    if not unqualified_name or "\\" in unqualified_name:
        raise ValueError("pipe_name must contain one unqualified pipe name")

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32, _ = _windows_api()
    advapi32.ConvertStringSidToSidW.argtypes = [
        wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)
    ]
    advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.GetAppContainerNamedObjectPath.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, wintypes.ULONG,
        wintypes.LPWSTR, ctypes.POINTER(wintypes.ULONG),
    ]
    kernel32.GetAppContainerNamedObjectPath.restype = wintypes.BOOL

    package_sid_pointer = ctypes.c_void_p()
    if not advapi32.ConvertStringSidToSidW(
        package_sid, ctypes.byref(package_sid_pointer)
    ):
        raise _last_error("APPCONTAINER_SID_CONVERSION_FAILED")
    try:
        required = wintypes.ULONG()
        # Like the Windows API sample, the first call queries the required
        # character count. ERROR_INSUFFICIENT_BUFFER is expected on this call.
        kernel32.GetAppContainerNamedObjectPath(
            None, package_sid_pointer, 0, None, ctypes.byref(required)
        )
        if required.value == 0:
            raise _last_error("APPCONTAINER_OBJECT_PATH_SIZE_FAILED")

        object_path_buffer = ctypes.create_unicode_buffer(required.value)
        if not kernel32.GetAppContainerNamedObjectPath(
            None,
            package_sid_pointer,
            required.value,
            object_path_buffer,
            ctypes.byref(required),
        ):
            raise _last_error("APPCONTAINER_OBJECT_PATH_LOOKUP_FAILED")

        object_path = object_path_buffer.value.strip("\\")
        if not object_path:
            raise WindowsPeerIdentityError("APPCONTAINER_OBJECT_PATH_EMPTY")
        # GetAppContainerNamedObjectPath resolves the namespace for the
        # calling process, which is Session 0 when invoked by Guardian's
        # service. Always rebind the returned base path to the authenticated
        # Executor session instead of preserving the service's session.
        object_path = _bind_appcontainer_object_path_to_session(
            object_path, session_id
        )
        return "\\\\.\\pipe\\" + object_path + "\\" + unqualified_name
    finally:
        kernel32.LocalFree(package_sid_pointer)


def _validate_appcontainer_pipe_sid(package_sid: str) -> None:
    if (
        type(package_sid) is not str
        or len(package_sid) > MAX_SID_STRING_CHARS
        or re.fullmatch(r"S-1-15-2-[0-9]+(?:-[0-9]+)*", package_sid) is None
    ):
        raise ValueError("package_sid must be a bounded AppContainer SID")


def create_guardian_named_pipe(
    pipe_name: str,
    *,
    service_sid: str,
    client_user_sid: str,
    client_role_sid: str,
    client_session_id: int | None = None,
    input_buffer_bytes: int = 65536,
    output_buffer_bytes: int = 65536,
) -> int:
    """Create one local-only, first-instance message pipe with an explicit DACL.

    A pre-created pipe causes failure instead of silently connecting to an
    attacker-owned endpoint. The caller owns the returned handle and must
    connect, authenticate the peer token, then close it on every path.
    """
    if type(pipe_name) is not str or re.fullmatch(
        r"\\\\\.\\pipe\\LOCAL\\JARVIS\.Guardian\.[A-Za-z0-9._-]{1,64}", pipe_name
    ) is None:
        raise ValueError("pipe_name must use the reserved local JARVIS Guardian namespace")
    for value, name in (
        (input_buffer_bytes, "input_buffer_bytes"),
        (output_buffer_bytes, "output_buffer_bytes"),
    ):
        if type(value) is not int or not 1024 <= value <= 1024 * 1024:
            raise ValueError(f"{name} must be between 1 KiB and 1 MiB")
    sddl = build_guardian_pipe_sddl(
        service_sid, client_user_sid, client_role_sid
    )
    if client_session_id is None:
        client_session_id = _current_windows_session_id()
    if type(client_session_id) is not int or not 0 <= client_session_id <= 0xFFFFFFFF:
        raise ValueError("client_session_id must be an unsigned 32-bit integer")
    native_pipe_name = _qualify_appcontainer_local_pipe_name(
        pipe_name,
        client_role_sid,
        session_id=client_session_id,
    )
    kernel32, advapi32 = _windows_api()
    security_descriptor = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, SDDL_REVISION_1, ctypes.byref(security_descriptor), None
    ):
        raise _last_error("PIPE_DACL_CONVERSION_FAILED")
    try:
        attributes = _SECURITY_ATTRIBUTES(
            ctypes.sizeof(_SECURITY_ATTRIBUTES), security_descriptor, False
        )
        handle = kernel32.CreateNamedPipeW(
            native_pipe_name,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            output_buffer_bytes,
            input_buffer_bytes,
            0,
            ctypes.byref(attributes),
        )
        if not handle or handle == INVALID_HANDLE_VALUE:
            raise _last_error("PIPE_CREATE_FAILED")
        return int(handle)
    finally:
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        kernel32.LocalFree(security_descriptor)


def open_guardian_named_pipe_client(
    pipe_name: str,
    *,
    timeout_ms: int = 5000,
) -> int:
    """Open a role-authorized local pipe with data-I/O-only rights.

    SECURITY_IDENTIFICATION limits the server to inspecting the client's token;
    it does not permit the server to impersonate the client for arbitrary
    resource access. The server uses OpenThreadToken(OpenAsSelf=True).
    """
    if type(pipe_name) is not str or re.fullmatch(
        r"\\\\\.\\pipe\\LOCAL\\JARVIS\.Guardian\.[A-Za-z0-9._-]{1,64}", pipe_name
    ) is None:
        raise ValueError("pipe_name must use the reserved local JARVIS Guardian namespace")
    if type(timeout_ms) is not int or not 1 <= timeout_ms <= 120000:
        raise ValueError("timeout_ms must be between 1 and 120000")
    kernel32, _ = _windows_api()
    if not kernel32.WaitNamedPipeW(pipe_name, timeout_ms):
        raise _last_error("PIPE_WAIT_FAILED")
    handle = kernel32.CreateFileW(
        pipe_name,
        PIPE_CLIENT_ACCESS,
        0,
        None,
        OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
        None,
    )
    if not handle or handle == INVALID_HANDLE_VALUE:
        raise _last_error("PIPE_CLIENT_OPEN_FAILED")
    return int(handle)


def set_guardian_pipe_message_mode(pipe_handle: int) -> None:
    """Set a client pipe handle to message-read mode before framed IPC reads."""
    if type(pipe_handle) is not int or pipe_handle <= 0:
        raise ValueError("pipe_handle must be a positive native handle")
    kernel32, _ = _windows_api()
    mode = wintypes.DWORD(PIPE_READMODE_MESSAGE)
    kernel32.SetNamedPipeHandleState.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    kernel32.SetNamedPipeHandleState.restype = wintypes.BOOL
    if not kernel32.SetNamedPipeHandleState(
        wintypes.HANDLE(pipe_handle), ctypes.byref(mode), None, None
    ):
        raise _last_error("PIPE_SET_MESSAGE_MODE_FAILED")


def _cancel_and_drain_pipe_io(
    kernel32,
    pipe_handle: int,
    operation: _OVERLAPPED,
    transferred,
) -> tuple[bool, int, bool, int]:
    """Cancel one pending operation and bound completion before releasing memory.

    CancelIoEx only requests cancellation. GetOverlappedResultEx then waits for
    a bounded completion. If it times out, the kernel may still own the
    OVERLAPPED/event/buffer, so the only safe local response is process
    fail-stop; returning would free memory still referenced by the kernel.
    """
    cancelled = kernel32.CancelIoEx(
        wintypes.HANDLE(pipe_handle), ctypes.byref(operation)
    )
    cancel_error = 0 if cancelled else ctypes.get_last_error()
    completed = kernel32.GetOverlappedResultEx(
        wintypes.HANDLE(pipe_handle), ctypes.byref(operation),
        ctypes.byref(transferred), CANCEL_DRAIN_TIMEOUT_MS, False,
    )
    completion_error = 0 if completed else ctypes.get_last_error()
    if not completed and completion_error == WAIT_TIMEOUT:
        _fail_stop_after_pipe_cancel_timeout()
    return bool(cancelled), cancel_error, bool(completed), completion_error


def _fail_stop_after_pipe_cancel_timeout() -> None:
    """Terminate rather than release OVERLAPPED state while I/O may still be pending."""
    os._exit(-1073741823)  # Signed 32-bit form of NTSTATUS 0xC0000001.
    raise WindowsPeerIdentityError("PIPE_CANCEL_DRAIN_TIMEOUT")  # defensive if replaced


def write_guardian_pipe_message(
    pipe_handle: int,
    message: bytes,
    *,
    timeout_ms: int = 5000,
) -> None:
    """Write one bounded message using overlapped I/O and a hard timeout."""
    if type(pipe_handle) is not int or pipe_handle <= 0:
        raise ValueError("pipe_handle must be a positive native handle")
    if type(message) is not bytes or not 1 <= len(message) <= MAX_PIPE_MESSAGE_BYTES:
        raise ValueError("message must be 1 byte to 1 MiB of exact bytes")
    if type(timeout_ms) is not int or not 1 <= timeout_ms <= 120000:
        raise ValueError("timeout_ms must be between 1 and 120000")
    kernel32, _ = _windows_api()
    event = kernel32.CreateEventW(None, True, False, None)
    if not event:
        raise _last_error("PIPE_WRITE_EVENT_FAILED")
    operation = _OVERLAPPED()
    operation.hEvent = event
    buffer = ctypes.create_string_buffer(message)
    transferred = wintypes.DWORD()
    try:
        completed = kernel32.WriteFile(
            wintypes.HANDLE(pipe_handle), buffer, len(message),
            ctypes.byref(transferred), ctypes.byref(operation),
        )
        if not completed:
            error = ctypes.get_last_error()
            if error != ERROR_IO_PENDING:
                _disconnect_after_protocol_error(
                    pipe_handle, f"PIPE_WRITE_FAILED:WIN32_{error}"
                )
            wait_result = kernel32.WaitForSingleObject(event, timeout_ms)
            if wait_result == WAIT_TIMEOUT:
                cancelled, cancel_error, completed, completion_error = (
                    _cancel_and_drain_pipe_io(kernel32, pipe_handle, operation, transferred)
                )
                if not completed:
                    if not cancelled and cancel_error != ERROR_NOT_FOUND:
                        _disconnect_after_protocol_error(
                            pipe_handle, f"PIPE_WRITE_CANCEL_FAILED:WIN32_{cancel_error}"
                        )
                    if completion_error == ERROR_OPERATION_ABORTED:
                        _disconnect_after_protocol_error(
                            pipe_handle, "PIPE_WRITE_TIMEOUT"
                        )
                    _disconnect_after_protocol_error(
                        pipe_handle,
                        f"PIPE_WRITE_CANCEL_COMPLETION_FAILED:WIN32_{completion_error}",
                    )
            elif wait_result != WAIT_OBJECT_0:
                cancelled, cancel_error, drained, completion_error = (
                    _cancel_and_drain_pipe_io(kernel32, pipe_handle, operation, transferred)
                )
                if not drained:
                    reason = f"PIPE_WRITE_WAIT_FAILED_COMPLETION:{completion_error}"
                elif not cancelled and cancel_error != ERROR_NOT_FOUND:
                    reason = f"PIPE_WRITE_WAIT_FAILED_CANCEL:{cancel_error}"
                else:
                    reason = f"PIPE_WRITE_WAIT_FAILED:{wait_result}"
                _disconnect_after_protocol_error(pipe_handle, reason)
            elif not kernel32.GetOverlappedResult(
                wintypes.HANDLE(pipe_handle), ctypes.byref(operation),
                ctypes.byref(transferred), False,
            ):
                error = ctypes.get_last_error()
                _disconnect_after_protocol_error(
                    pipe_handle, f"PIPE_WRITE_COMPLETION_FAILED:WIN32_{error}"
                )
        if transferred.value != len(message):
            _disconnect_after_protocol_error(pipe_handle, "PIPE_WRITE_SHORT")
    finally:
        kernel32.CloseHandle(event)


def _disconnect_after_protocol_error(pipe_handle: int, reason: str) -> None:
    kernel32, _ = _windows_api()
    if not kernel32.DisconnectNamedPipe(wintypes.HANDLE(pipe_handle)):
        error = ctypes.get_last_error()
        raise WindowsPeerIdentityError(f"{reason}_DISCONNECT_FAILED:WIN32_{error}")
    raise WindowsPeerIdentityError(reason)


def read_guardian_pipe_message(
    pipe_handle: int,
    *,
    max_bytes: int = MAX_PIPE_MESSAGE_BYTES,
    timeout_ms: int = 5000,
) -> bytes:
    """Read exactly one bounded message using overlapped I/O.

    Oversized messages disconnect the peer so unread message tails cannot
    desynchronize the next protocol operation. This function is also the
    required first read before ImpersonateNamedPipeClient-based peer identity
    inspection.
    """
    if type(pipe_handle) is not int or pipe_handle <= 0:
        raise ValueError("pipe_handle must be a positive native handle")
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_PIPE_MESSAGE_BYTES:
        raise ValueError("max_bytes must be between 1 byte and 1 MiB")
    if type(timeout_ms) is not int or not 1 <= timeout_ms <= 120000:
        raise ValueError("timeout_ms must be between 1 and 120000")
    kernel32, _ = _windows_api()
    event = kernel32.CreateEventW(None, True, False, None)
    if not event:
        raise _last_error("PIPE_READ_EVENT_FAILED")
    operation = _OVERLAPPED()
    operation.hEvent = event
    buffer = ctypes.create_string_buffer(max_bytes)
    transferred = wintypes.DWORD()
    try:
        completed = kernel32.ReadFile(
            wintypes.HANDLE(pipe_handle), buffer, max_bytes,
            ctypes.byref(transferred), ctypes.byref(operation),
        )
        if not completed:
            error = ctypes.get_last_error()
            if error == ERROR_MORE_DATA:
                _disconnect_after_protocol_error(pipe_handle, "PIPE_MESSAGE_TOO_LARGE")
            if error != ERROR_IO_PENDING:
                _disconnect_after_protocol_error(
                    pipe_handle, f"PIPE_READ_FAILED:WIN32_{error}"
                )
            wait_result = kernel32.WaitForSingleObject(event, timeout_ms)
            if wait_result == WAIT_TIMEOUT:
                cancelled, cancel_error, completed, completion_error = (
                    _cancel_and_drain_pipe_io(kernel32, pipe_handle, operation, transferred)
                )
                if not completed:
                    if completion_error == ERROR_MORE_DATA:
                        _disconnect_after_protocol_error(pipe_handle, "PIPE_MESSAGE_TOO_LARGE")
                    if not cancelled and cancel_error != ERROR_NOT_FOUND:
                        _disconnect_after_protocol_error(
                            pipe_handle, f"PIPE_READ_CANCEL_FAILED:WIN32_{cancel_error}"
                        )
                    if completion_error == ERROR_OPERATION_ABORTED:
                        _disconnect_after_protocol_error(
                            pipe_handle, "PIPE_READ_TIMEOUT"
                        )
                    _disconnect_after_protocol_error(
                        pipe_handle,
                        f"PIPE_READ_CANCEL_COMPLETION_FAILED:WIN32_{completion_error}",
                    )
            elif wait_result != WAIT_OBJECT_0:
                cancelled, cancel_error, drained, completion_error = (
                    _cancel_and_drain_pipe_io(kernel32, pipe_handle, operation, transferred)
                )
                if not drained:
                    if completion_error == ERROR_MORE_DATA:
                        _disconnect_after_protocol_error(
                            pipe_handle, "PIPE_MESSAGE_TOO_LARGE"
                        )
                    reason = f"PIPE_READ_WAIT_FAILED_COMPLETION:{completion_error}"
                elif not cancelled and cancel_error != ERROR_NOT_FOUND:
                    reason = f"PIPE_READ_WAIT_FAILED_CANCEL:{cancel_error}"
                else:
                    reason = f"PIPE_READ_WAIT_FAILED:{wait_result}"
                _disconnect_after_protocol_error(pipe_handle, reason)
            elif not kernel32.GetOverlappedResult(
                wintypes.HANDLE(pipe_handle), ctypes.byref(operation),
                ctypes.byref(transferred), False,
            ):
                completion_error = ctypes.get_last_error()
                if completion_error == ERROR_MORE_DATA:
                    _disconnect_after_protocol_error(pipe_handle, "PIPE_MESSAGE_TOO_LARGE")
                _disconnect_after_protocol_error(
                    pipe_handle, f"PIPE_READ_COMPLETION_FAILED:WIN32_{completion_error}"
                )
        if transferred.value == 0:
            _disconnect_after_protocol_error(pipe_handle, "PIPE_EMPTY_MESSAGE")
        if transferred.value > max_bytes:
            _disconnect_after_protocol_error(pipe_handle, "PIPE_MESSAGE_TOO_LARGE")
        return buffer.raw[:transferred.value]
    finally:
        kernel32.CloseHandle(event)


def connect_guardian_named_pipe(pipe_handle: int, *, timeout_ms: int = 5000) -> None:
    """Accept one local client with overlapped I/O and a hard connection timeout."""
    if type(pipe_handle) is not int or pipe_handle <= 0:
        raise ValueError("pipe_handle must be a positive native handle")
    if type(timeout_ms) is not int or not 1 <= timeout_ms <= 120000:
        raise ValueError("timeout_ms must be between 1 and 120000")
    kernel32, _ = _windows_api()
    event = kernel32.CreateEventW(None, True, False, None)
    if not event:
        raise _last_error("PIPE_CONNECT_EVENT_FAILED")
    operation = _OVERLAPPED()
    operation.hEvent = event
    try:
        connected = kernel32.ConnectNamedPipe(
            wintypes.HANDLE(pipe_handle), ctypes.byref(operation)
        )
        if connected:
            return
        error = ctypes.get_last_error()
        if error == ERROR_PIPE_CONNECTED:
            return
        if error != ERROR_IO_PENDING:
            raise WindowsPeerIdentityError(f"PIPE_CONNECT_FAILED:WIN32_{error}")
        wait_result = kernel32.WaitForSingleObject(event, timeout_ms)
        if wait_result == WAIT_TIMEOUT:
            transferred = wintypes.DWORD()
            cancelled, cancel_error, completed, completion_error = (
                _cancel_and_drain_pipe_io(kernel32, pipe_handle, operation, transferred)
            )
            if completed:
                # The client connected in the timeout/cancel race. The
                # connection is real and the caller must still authenticate it.
                return
            if not cancelled and cancel_error != ERROR_NOT_FOUND:
                raise WindowsPeerIdentityError(
                    f"PIPE_CONNECT_CANCEL_FAILED:WIN32_{cancel_error}"
                )
            if completion_error != ERROR_OPERATION_ABORTED:
                raise WindowsPeerIdentityError(
                    f"PIPE_CONNECT_CANCEL_COMPLETION_FAILED:WIN32_{completion_error}"
                )
            raise WindowsPeerIdentityError("PIPE_CONNECT_TIMEOUT")
        if wait_result != WAIT_OBJECT_0:
            # ConnectNamedPipe may still own the OVERLAPPED structure and event.
            # Cancel and drain before the finally block releases either object.
            transferred = wintypes.DWORD()
            cancelled, cancel_error, completed, completion_error = (
                _cancel_and_drain_pipe_io(kernel32, pipe_handle, operation, transferred)
            )
            if completed:
                # The connection won the cancellation race despite the failed
                # wait. Do not leave an unauthenticated client attached to a
                # handle whose accept operation is being reported as failed.
                _disconnect_after_protocol_error(
                    pipe_handle, f"PIPE_CONNECT_WAIT_FAILED:{wait_result}"
                )
            if not cancelled and cancel_error != ERROR_NOT_FOUND:
                raise WindowsPeerIdentityError(
                    f"PIPE_CONNECT_CANCEL_FAILED:WIN32_{cancel_error}"
                )
            if completion_error != ERROR_OPERATION_ABORTED:
                raise WindowsPeerIdentityError(
                    f"PIPE_CONNECT_CANCEL_COMPLETION_FAILED:WIN32_{completion_error}"
                )
            raise WindowsPeerIdentityError(f"PIPE_CONNECT_WAIT_FAILED:{wait_result}")
        transferred = wintypes.DWORD()
        if not kernel32.GetOverlappedResult(
            wintypes.HANDLE(pipe_handle), ctypes.byref(operation),
            ctypes.byref(transferred), False,
        ):
            error = ctypes.get_last_error()
            _disconnect_after_protocol_error(
                pipe_handle, f"PIPE_CONNECT_COMPLETION_FAILED:WIN32_{error}"
            )
    finally:
        kernel32.CloseHandle(event)


def close_guardian_named_pipe(pipe_handle: int) -> None:
    """Close a server or client named-pipe handle."""
    if type(pipe_handle) is not int or pipe_handle <= 0:
        raise ValueError("pipe_handle must be a positive native handle")
    kernel32, _ = _windows_api()
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    if not kernel32.CloseHandle(wintypes.HANDLE(pipe_handle)):
        raise _last_error("PIPE_CLOSE_FAILED")


def _fail_stop_after_revert_failure() -> None:
    """Terminate the hosting process if Windows cannot remove impersonation.

    Continuing after this failure could execute later requests under the
    previous client's thread token. This is intentionally process-fatal.
    """
    os._exit(-1073741823)  # Signed 32-bit form of NTSTATUS 0xC0000001.
    raise WindowsPeerIdentityError("REVERT_TO_SELF_FAILED")  # defensive if replaced


def inspect_named_pipe_client(pipe_handle: int) -> WindowsPipePeerIdentity:
    """Inspect the peer token after at least one client message was read.

    Windows associates ImpersonateNamedPipeClient with the last message read
    from the pipe. Prefer receive_guardian_hello_and_verify() so this ordering
    cannot be accidentally skipped. Serialize use of the impersonating server
    thread. RevertToSelf is mandatory; if it fails, Windows leaves the process
    running in the client context. The service host must terminate the entire
    process and must not treat this as a recoverable request error.
    """
    if type(pipe_handle) is not int or pipe_handle <= 0:
        raise ValueError("pipe_handle must be a positive native handle")
    kernel32, advapi32 = _windows_api()
    token = wintypes.HANDLE()
    impersonated = False
    identity = None
    try:
        if not advapi32.ImpersonateNamedPipeClient(wintypes.HANDLE(pipe_handle)):
            raise _last_error("PIPE_CLIENT_IMPERSONATION_FAILED")
        impersonated = True
        if not advapi32.OpenThreadToken(
            kernel32.GetCurrentThread(), TOKEN_QUERY, True, ctypes.byref(token)
        ):
            raise _last_error("PIPE_CLIENT_TOKEN_OPEN_FAILED")
        identity = _inspect_token(advapi32, token)
    finally:
        if token:
            kernel32.CloseHandle(token)
        if impersonated and not advapi32.RevertToSelf():
            # Reverting impersonation is a security boundary. Raising a normal
            # Exception would let a request loop continue as the client token.
            _fail_stop_after_revert_failure()

    # Query the process only after RevertToSelf, under the Guardian service
    # identity. The creation FILETIME closes the PID-reuse ambiguity.
    process_id, creation_time, session_id = _inspect_named_pipe_client_process(pipe_handle)
    return replace(
        identity,
        process_id=process_id,
        process_creation_time_100ns=creation_time,
        session_id=session_id,
    )


def _receive_fixed_pipe_hello(pipe_handle: int, *, timeout_ms: int) -> None:
    message = read_guardian_pipe_message(
        pipe_handle, max_bytes=len(PIPE_HELLO), timeout_ms=timeout_ms
    )
    if message != PIPE_HELLO:
        _disconnect_after_protocol_error(pipe_handle, "UNEXPECTED_PIPE_HELLO")
        raise WindowsPeerIdentityError("UNEXPECTED_PIPE_HELLO")


def receive_guardian_service_hello_and_verify(
    pipe_handle: int,
    expected: WindowsServicePeerExpectation,
    *,
    timeout_ms: int = 5000,
) -> WindowsServicePeerIdentity:
    """Read the fixed HELLO then authenticate a restricted service peer."""
    if type(expected) is not WindowsServicePeerExpectation:
        raise TypeError("expected must be a WindowsServicePeerExpectation")
    _receive_fixed_pipe_hello(pipe_handle, timeout_ms=timeout_ms)
    try:
        return verify_named_pipe_service_client(pipe_handle, expected)
    except Exception as authentication_error:
        # Never leave an unauthenticated service peer attached to a reusable
        # server handle. Preserve the identity failure when disconnect succeeds;
        # surface a teardown failure if the pipe cannot be disconnected.
        try:
            _disconnect_after_protocol_error(
                pipe_handle, "PIPE_PEER_AUTHENTICATION_FAILED"
            )
        except WindowsPeerIdentityError as disconnect_result:
            if disconnect_result.code == "PIPE_PEER_AUTHENTICATION_FAILED":
                raise authentication_error
            raise disconnect_result from authentication_error


def receive_guardian_hello_and_verify(
    pipe_handle: int,
    expected: WindowsPipePeerExpectation,
    *,
    timeout_ms: int = 5000,
) -> WindowsPipePeerIdentity:
    """Pre-authenticate the process, read HELLO, then verify pipe impersonation.

    The preflight rejects unauthorized processes before waiting for a message.
    The subsequent message-bound impersonation check ensures the peer did not
    change between preflight and HELLO. No session key is issued by this helper.
    """
    if type(expected) is not WindowsPipePeerExpectation:
        raise TypeError("expected must be a WindowsPipePeerExpectation")
    try:
        process_identity = verify_named_pipe_client_process(pipe_handle, expected)
    except Exception as authentication_error:
        try:
            _disconnect_after_protocol_error(
                pipe_handle, "PIPE_PEER_PROCESS_AUTHENTICATION_FAILED"
            )
        except WindowsPeerIdentityError as disconnect_result:
            if disconnect_result.code == "PIPE_PEER_PROCESS_AUTHENTICATION_FAILED":
                raise authentication_error
            raise disconnect_result from authentication_error
        raise authentication_error

    _receive_fixed_pipe_hello(pipe_handle, timeout_ms=timeout_ms)
    try:
        identity = verify_named_pipe_client(pipe_handle, expected)
        if (
            identity.process_id != process_identity.process_id
            or identity.process_creation_time_100ns
            != process_identity.process_creation_time_100ns
            or identity.session_id != process_identity.session_id
        ):
            raise WindowsPeerIdentityError("PIPE_PEER_CHANGED_AFTER_PREFLIGHT")
        return identity
    except Exception as authentication_error:
        try:
            _disconnect_after_protocol_error(
                pipe_handle, "PIPE_PEER_AUTHENTICATION_FAILED"
            )
        except WindowsPeerIdentityError as disconnect_result:
            if disconnect_result.code == "PIPE_PEER_AUTHENTICATION_FAILED":
                raise authentication_error
            raise disconnect_result from authentication_error
        raise authentication_error


def inspect_named_pipe_service_client(pipe_handle: int) -> WindowsServicePeerIdentity:
    """Inspect a connected service peer's token after at least one message read."""
    if type(pipe_handle) is not int or pipe_handle <= 0:
        raise ValueError("pipe_handle must be a positive native handle")
    kernel32, advapi32 = _windows_api()
    token = wintypes.HANDLE()
    impersonated = False
    try:
        if not advapi32.ImpersonateNamedPipeClient(wintypes.HANDLE(pipe_handle)):
            raise _last_error("PIPE_CLIENT_IMPERSONATION_FAILED")
        impersonated = True
        if not advapi32.OpenThreadToken(
            kernel32.GetCurrentThread(), TOKEN_QUERY, True, ctypes.byref(token)
        ):
            raise _last_error("PIPE_CLIENT_TOKEN_OPEN_FAILED")
        return _inspect_service_token(advapi32, token)
    finally:
        if token:
            kernel32.CloseHandle(token)
        if impersonated and not advapi32.RevertToSelf():
            _fail_stop_after_revert_failure()


def _verify_expected_service_identity(
    identity: WindowsServicePeerIdentity,
    expected: WindowsServicePeerExpectation,
) -> WindowsServicePeerIdentity:
    if identity.user_sid != expected.service_sid:
        raise WindowsPeerIdentityError("UNEXPECTED_SERVICE_USER_SID")
    if expected.service_sid not in identity.group_sids:
        raise WindowsPeerIdentityError("SERVICE_SID_NOT_ENABLED")
    if expected.service_sid not in identity.restricted_sids:
        raise WindowsPeerIdentityError("SERVICE_SID_NOT_RESTRICTED")
    return identity


def verify_named_pipe_service_client(
    pipe_handle: int,
    expected: WindowsServicePeerExpectation,
) -> WindowsServicePeerIdentity:
    """Require the expected virtual service account and restricted service SID."""
    if type(expected) is not WindowsServicePeerExpectation:
        raise TypeError("expected must be a WindowsServicePeerExpectation")
    identity = inspect_named_pipe_service_client(pipe_handle)
    return _verify_expected_service_identity(identity, expected)


def inspect_named_pipe_service_server(
    pipe_handle: int,
) -> WindowsPipeServerIdentity:
    """Inspect the process token owning the server end of a connected pipe.

    This is the client-side server-authentication primitive. It does not trust
    a PID supplied by the server or protocol: the PID is queried from the pipe
    handle, then the process token is opened with query-only rights. The
    returned process_id is diagnostic; authorization must use service_identity.
    """
    if type(pipe_handle) is not int or pipe_handle <= 0:
        raise ValueError("pipe_handle must be a positive native handle")
    kernel32, advapi32 = _windows_api()
    server_pid = wintypes.DWORD()
    if not kernel32.GetNamedPipeServerProcessId(
        wintypes.HANDLE(pipe_handle), ctypes.byref(server_pid)
    ):
        raise _last_error("PIPE_SERVER_PID_QUERY_FAILED")
    if server_pid.value <= 0:
        raise WindowsPeerIdentityError("PIPE_SERVER_PID_INVALID")

    process = kernel32.OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION, False, server_pid.value
    )
    if not process:
        raise _last_error("PIPE_SERVER_PROCESS_OPEN_FAILED")
    token = wintypes.HANDLE()
    try:
        if not advapi32.OpenProcessToken(
            process, TOKEN_QUERY, ctypes.byref(token)
        ):
            raise _last_error("PIPE_SERVER_TOKEN_OPEN_FAILED")
        identity = _inspect_service_token(advapi32, token)
        return WindowsPipeServerIdentity(
            process_id=int(server_pid.value),
            service_identity=identity,
        )
    finally:
        if token:
            kernel32.CloseHandle(token)
        kernel32.CloseHandle(process)


def verify_named_pipe_service_server(
    pipe_handle: int,
    expected: WindowsServicePeerExpectation,
) -> WindowsPipeServerIdentity:
    """Require the connected pipe server to run as the expected restricted service."""
    if type(expected) is not WindowsServicePeerExpectation:
        raise TypeError("expected must be a WindowsServicePeerExpectation")
    server = inspect_named_pipe_service_server(pipe_handle)
    _verify_expected_service_identity(server.service_identity, expected)
    return server


def open_verified_guardian_named_pipe_client(
    pipe_name: str,
    *,
    expected_server: WindowsServicePeerExpectation,
    timeout_ms: int = 5000,
) -> tuple[int, WindowsPipeServerIdentity]:
    """Open the Guardian pipe and return it only after OS-token server verification.

    On every verification failure, close the newly opened client handle before
    propagating the error. Callers that need server authentication must use
    this function rather than open_guardian_named_pipe_client() directly.
    """
    if type(expected_server) is not WindowsServicePeerExpectation:
        raise TypeError("expected_server must be a WindowsServicePeerExpectation")
    pipe_handle = open_guardian_named_pipe_client(
        pipe_name, timeout_ms=timeout_ms
    )
    try:
        server = verify_named_pipe_service_server(pipe_handle, expected_server)
    except BaseException as authentication_error:
        try:
            close_guardian_named_pipe(pipe_handle)
        except BaseException as close_error:
            raise WindowsPeerIdentityError(
                "UNVERIFIED_PIPE_HANDLE_CLOSE_FAILED"
            ) from close_error
        raise authentication_error
    return pipe_handle, server


def _verify_expected_pipe_identity(
    identity: WindowsPipePeerIdentity,
    expected: WindowsPipePeerExpectation,
) -> WindowsPipePeerIdentity:
    if identity.user_sid != expected.user_sid:
        raise WindowsPeerIdentityError("UNEXPECTED_USER_SID")
    if identity.appcontainer_sid != expected.appcontainer_sid:
        raise WindowsPeerIdentityError("UNEXPECTED_APPCONTAINER_SID")
    if not identity.is_appcontainer:
        raise WindowsPeerIdentityError("PEER_NOT_APPCONTAINER")
    if identity.integrity_rid != 0x1000:
        raise WindowsPeerIdentityError("UNEXPECTED_INTEGRITY_LEVEL")
    if expected.session_id is not None and identity.session_id != expected.session_id:
        raise WindowsPeerIdentityError("UNEXPECTED_PIPE_CLIENT_SESSION")
    if expected.process_id is not None:
        if identity.process_id != expected.process_id:
            raise WindowsPeerIdentityError("UNEXPECTED_PIPE_CLIENT_PROCESS_ID")
        if identity.process_creation_time_100ns != expected.process_creation_time_100ns:
            raise WindowsPeerIdentityError("UNEXPECTED_PIPE_CLIENT_PROCESS_INSTANCE")
    return identity


def verify_named_pipe_client_process(
    pipe_handle: int,
    expected: WindowsPipePeerExpectation,
) -> WindowsPipePeerIdentity:
    """Authenticate the connected client process before waiting for its HELLO.

    This process-handle preflight prevents a same-user non-AppContainer client
    from holding the single pipe instance while the server waits for a message.
    The pipe PID is read both before and after token inspection, and the opened
    process handle supplies the creation time and session identity.
    """
    if type(expected) is not WindowsPipePeerExpectation:
        raise TypeError("expected must be a WindowsPipePeerExpectation")
    if type(pipe_handle) is not int or pipe_handle <= 0:
        raise ValueError("pipe_handle must be a positive native handle")
    kernel32, _ = _windows_api()
    client_pid = wintypes.DWORD()
    if not kernel32.GetNamedPipeClientProcessId(
        wintypes.HANDLE(pipe_handle), ctypes.byref(client_pid)
    ):
        raise _last_error("PIPE_CLIENT_PID_QUERY_FAILED")
    if client_pid.value <= 0:
        raise WindowsPeerIdentityError("PIPE_CLIENT_PID_INVALID")

    process = kernel32.OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION, False, client_pid.value
    )
    if not process:
        raise _last_error("PIPE_CLIENT_PROCESS_OPEN_FAILED")
    try:
        process_handle = int(process)
        handle_pid = kernel32.GetProcessId(wintypes.HANDLE(process_handle))
        if handle_pid != client_pid.value:
            raise WindowsPeerIdentityError("PIPE_CLIENT_PROCESS_HANDLE_MISMATCH")
        identity = inspect_process_appcontainer_identity(process_handle)
        creation_time = get_process_creation_time_100ns(process_handle)

        pipe_session = wintypes.DWORD()
        if not kernel32.GetNamedPipeClientSessionId(
            wintypes.HANDLE(pipe_handle), ctypes.byref(pipe_session)
        ):
            raise _last_error("PIPE_CLIENT_SESSION_ID_QUERY_FAILED")
        if (
            expected.session_id is not None
            and pipe_session.value != expected.session_id
        ):
            raise WindowsPeerIdentityError("UNEXPECTED_PIPE_CLIENT_SESSION")

        final_pid = wintypes.DWORD()
        if not kernel32.GetNamedPipeClientProcessId(
            wintypes.HANDLE(pipe_handle), ctypes.byref(final_pid)
        ):
            raise _last_error("PIPE_CLIENT_PID_RECHECK_FAILED")
        if final_pid.value != client_pid.value:
            raise WindowsPeerIdentityError("PIPE_CLIENT_CHANGED_DURING_AUTHENTICATION")

        verified = replace(
            identity,
            process_id=int(client_pid.value),
            process_creation_time_100ns=creation_time,
            session_id=int(pipe_session.value),
        )
        return _verify_expected_pipe_identity(verified, expected)
    finally:
        kernel32.CloseHandle(process)


def verify_named_pipe_client(
    pipe_handle: int,
    expected: WindowsPipePeerExpectation,
) -> WindowsPipePeerIdentity:
    """Verify the message-bound impersonation token and exact pipe client."""
    if type(expected) is not WindowsPipePeerExpectation:
        raise TypeError("expected must be a WindowsPipePeerExpectation")
    identity = inspect_named_pipe_client(pipe_handle)
    return _verify_expected_pipe_identity(identity, expected)



# Native CNG boundary. Keep ctypes/NCrypt calls inside this dedicated
# Windows-native module; policy and record-codec modules consume this API
# without importing ctypes themselves.
class WindowsCngApi:
    """Narrow NCrypt wrapper used by Guardian's high-level CNG signer."""

    _SILENT = 0x00000040
    _ALGORITHM = "Algorithm Name"
    _LENGTH = "Length"
    _IMPL_TYPE = "Impl Type"
    _IMPL_HARDWARE = 0x00000001
    _IMPL_SOFTWARE = 0x00000002
    _ECC_PUBLIC_BLOB = "ECCPUBLICBLOB"
    _NTE_BAD_SIGNATURE = 0x80090006
    _SIGNATURE_BYTES = 64

    def __init__(self) -> None:
        if os.name != "nt":
            raise OSError("Windows CNG is available only on Windows")
        self._dll = ctypes.WinDLL("ncrypt.dll")
        byte_pointer = ctypes.POINTER(ctypes.c_ubyte)
        dword_pointer = ctypes.POINTER(wintypes.DWORD)
        handle_pointer = ctypes.POINTER(ctypes.c_void_p)

        self._dll.NCryptOpenStorageProvider.argtypes = [
            handle_pointer, wintypes.LPCWSTR, wintypes.DWORD
        ]
        self._dll.NCryptOpenStorageProvider.restype = ctypes.c_long
        self._dll.NCryptOpenKey.argtypes = [
            ctypes.c_void_p, handle_pointer, wintypes.LPCWSTR,
            wintypes.DWORD, wintypes.DWORD,
        ]
        self._dll.NCryptOpenKey.restype = ctypes.c_long
        self._dll.NCryptGetProperty.argtypes = [
            ctypes.c_void_p, wintypes.LPCWSTR, byte_pointer, wintypes.DWORD,
            dword_pointer, wintypes.DWORD,
        ]
        self._dll.NCryptGetProperty.restype = ctypes.c_long
        self._dll.NCryptExportKey.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, wintypes.LPCWSTR,
            ctypes.c_void_p, byte_pointer, wintypes.DWORD,
            dword_pointer, wintypes.DWORD,
        ]
        self._dll.NCryptExportKey.restype = ctypes.c_long
        self._dll.NCryptSignHash.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, byte_pointer, wintypes.DWORD,
            byte_pointer, wintypes.DWORD, dword_pointer, wintypes.DWORD,
        ]
        self._dll.NCryptSignHash.restype = ctypes.c_long
        self._dll.NCryptVerifySignature.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, byte_pointer, wintypes.DWORD,
            byte_pointer, wintypes.DWORD, wintypes.DWORD,
        ]
        self._dll.NCryptVerifySignature.restype = ctypes.c_long
        self._dll.NCryptFreeObject.argtypes = [ctypes.c_void_p]
        self._dll.NCryptFreeObject.restype = ctypes.c_long

        self._advapi32 = ctypes.WinDLL("advapi32.dll", use_last_error=True)
        self._kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        self._advapi32.IsValidSecurityDescriptor.argtypes = [ctypes.c_void_p]
        self._advapi32.IsValidSecurityDescriptor.restype = wintypes.BOOL
        self._advapi32.GetSecurityDescriptorControl.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(wintypes.WORD),
            ctypes.POINTER(wintypes.DWORD),
        ]
        self._advapi32.GetSecurityDescriptorControl.restype = wintypes.BOOL
        self._advapi32.GetSecurityDescriptorDacl.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL),
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL),
        ]
        self._advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL
        self._advapi32.GetSecurityDescriptorOwner.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.BOOL),
        ]
        self._advapi32.GetSecurityDescriptorOwner.restype = wintypes.BOOL
        self._advapi32.GetAclInformation.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.c_int,
        ]
        self._advapi32.GetAclInformation.restype = wintypes.BOOL
        self._advapi32.GetAce.argtypes = [
            ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
        ]
        self._advapi32.GetAce.restype = wintypes.BOOL
        self._advapi32.GetLengthSid.argtypes = [ctypes.c_void_p]
        self._advapi32.GetLengthSid.restype = wintypes.DWORD
        self._advapi32.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
        ]
        self._advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
        self._kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        self._kernel32.LocalFree.restype = ctypes.c_void_p

    @staticmethod
    def _check(status: int, operation: str) -> None:
        code = int(status) & 0xFFFFFFFF
        if code:
            raise OSError(f"{operation} failed with SECURITY_STATUS 0x{code:08X}")

    @staticmethod
    def _handle(value: int) -> ctypes.c_void_p:
        if type(value) is not int or value <= 0:
            raise ValueError("NCrypt handle must be a positive integer")
        return ctypes.c_void_p(value)

    def open_provider(self, provider_name: str) -> int:
        handle = ctypes.c_void_p()
        status = self._dll.NCryptOpenStorageProvider(
            ctypes.byref(handle), provider_name, 0
        )
        self._check(status, "NCryptOpenStorageProvider")
        if not handle.value:
            raise OSError("NCryptOpenStorageProvider returned a null handle")
        return int(handle.value)

    def open_key(self, provider: int, key_name: str) -> int:
        handle = ctypes.c_void_p()
        status = self._dll.NCryptOpenKey(
            self._handle(provider),
            ctypes.byref(handle),
            key_name,
            0,
            self._SILENT,
        )
        self._check(status, "NCryptOpenKey")
        if not handle.value:
            raise OSError("NCryptOpenKey returned a null handle")
        return int(handle.value)

    def get_dword(self, handle: int, property_name: str) -> int:
        value = wintypes.DWORD()
        returned = wintypes.DWORD()
        output = ctypes.cast(
            ctypes.byref(value), ctypes.POINTER(ctypes.c_ubyte)
        )
        status = self._dll.NCryptGetProperty(
            self._handle(handle),
            property_name,
            output,
            ctypes.sizeof(value),
            ctypes.byref(returned),
            self._SILENT,
        )
        self._check(status, f"NCryptGetProperty:{property_name}")
        if returned.value != ctypes.sizeof(value):
            raise OSError("NCrypt DWORD property had an unexpected size")
        return int(value.value)

    def get_string(self, handle: int, property_name: str) -> str:
        value = ctypes.create_unicode_buffer(256)
        returned = wintypes.DWORD()
        output = ctypes.cast(value, ctypes.POINTER(ctypes.c_ubyte))
        status = self._dll.NCryptGetProperty(
            self._handle(handle),
            property_name,
            output,
            ctypes.sizeof(value),
            ctypes.byref(returned),
            self._SILENT,
        )
        self._check(status, f"NCryptGetProperty:{property_name}")
        wchar_size = ctypes.sizeof(ctypes.c_wchar)
        if (
            returned.value < wchar_size
            or returned.value > ctypes.sizeof(value)
            or returned.value % wchar_size != 0
        ):
            raise OSError("NCrypt string property had an unexpected size")
        return value.value

    def export_public_blob(self, key: int) -> bytes:
        required = wintypes.DWORD()
        status = self._dll.NCryptExportKey(
            self._handle(key), None, self._ECC_PUBLIC_BLOB,
            None, None, 0, ctypes.byref(required), 0,
        )
        self._check(status, "NCryptExportKey:size")
        if required.value != 72:
            raise OSError("ECDSA-P256 public key blob must be 72 bytes")
        buffer = (ctypes.c_ubyte * required.value)()
        returned = wintypes.DWORD()
        status = self._dll.NCryptExportKey(
            self._handle(key), None, self._ECC_PUBLIC_BLOB,
            None, buffer, required.value, ctypes.byref(returned), 0,
        )
        self._check(status, "NCryptExportKey")
        if returned.value != 72:
            raise OSError("ECDSA-P256 public key blob size changed")
        blob = bytes(buffer[:returned.value])
        magic = int.from_bytes(blob[:4], "little")
        key_bytes = int.from_bytes(blob[4:8], "little")
        if magic != 0x31534345 or key_bytes != 32:
            raise OSError("NCrypt returned a non-P256 public key blob")
        return blob

    def sign_hash(self, key: int, digest: bytes) -> bytes:
        if type(digest) is not bytes or len(digest) != 32:
            raise ValueError("CNG signing requires a 32-byte SHA-256 digest")
        digest_buffer = (ctypes.c_ubyte * 32).from_buffer_copy(digest)
        required = wintypes.DWORD()
        status = self._dll.NCryptSignHash(
            self._handle(key), None, digest_buffer, 32,
            None, 0, ctypes.byref(required), 0,
        )
        self._check(status, "NCryptSignHash:size")
        if required.value != self._SIGNATURE_BYTES:
            raise OSError("ECDSA-P256 signature must be 64 bytes")
        signature = (ctypes.c_ubyte * required.value)()
        returned = wintypes.DWORD()
        status = self._dll.NCryptSignHash(
            self._handle(key), None, digest_buffer, 32,
            signature, required.value, ctypes.byref(returned), 0,
        )
        self._check(status, "NCryptSignHash")
        if returned.value != self._SIGNATURE_BYTES:
            raise OSError("ECDSA-P256 signature size changed")
        return bytes(signature[:returned.value])

    def verify_hash(self, key: int, digest: bytes, signature: bytes) -> bool:
        if (
            type(digest) is not bytes
            or len(digest) != 32
            or type(signature) is not bytes
            or len(signature) != self._SIGNATURE_BYTES
        ):
            return False
        digest_buffer = (ctypes.c_ubyte * 32).from_buffer_copy(digest)
        signature_buffer = (
            ctypes.c_ubyte * len(signature)
        ).from_buffer_copy(signature)
        status = int(
            self._dll.NCryptVerifySignature(
                self._handle(key), None, digest_buffer, 32,
                signature_buffer, len(signature), 0,
            )
        ) & 0xFFFFFFFF
        if status == self._NTE_BAD_SIGNATURE:
            return False
        self._check(status, "NCryptVerifySignature")
        return True

    def get_key_security_descriptor(self, provider: int, key: int) -> bytes:
        support = self.get_dword(provider, "Security Descr Support")
        if support != 1:
            raise OSError("CNG provider does not support persisted key security descriptors")
        flags = 0x00000001 | 0x00000004 | self._SILENT
        required = wintypes.DWORD()
        status = self._dll.NCryptGetProperty(
            self._handle(key), "Security Descr", None, 0,
            ctypes.byref(required), flags,
        )
        self._check(status, "NCryptGetProperty:Security Descr:size")
        if not 20 <= required.value <= 65536:
            raise OSError("CNG key security descriptor size is outside bounds")
        buffer = (ctypes.c_ubyte * required.value)()
        returned = wintypes.DWORD()
        status = self._dll.NCryptGetProperty(
            self._handle(key), "Security Descr", buffer, required.value,
            ctypes.byref(returned), flags,
        )
        self._check(status, "NCryptGetProperty:Security Descr")
        if returned.value != required.value:
            raise OSError("CNG key security descriptor size changed")
        return bytes(buffer[:returned.value])

    def inspect_security_descriptor(self, descriptor: bytes) -> tuple[str, tuple[str, ...], bool, int]:
        owner_sid, allowed_aces, protected, ace_count = (
            self.inspect_security_descriptor_with_masks(descriptor)
        )
        return (
            owner_sid,
            tuple(sorted(sid for sid, _mask in allowed_aces)),
            protected,
            ace_count,
        )

    def inspect_security_descriptor_with_masks(
        self, descriptor: bytes
    ) -> tuple[str, tuple[tuple[str, int], ...], bool, int]:
        """Return owner SID, (allow ACE SID, mask) pairs, DACL protection and count.

        This is structural/principal inspection only. It rejects deny,
        inherited, object, callback and unknown ACE types, but it does not
        validate ACE access masks or prove provider-specific CNG key rights.
        Callers must not treat this result as proof that a KSP key is
        signing-only or that its DACL cannot be modified.
        """
        if type(descriptor) is not bytes or not 20 <= len(descriptor) <= 65536:
            raise ValueError("security descriptor bytes are outside bounds")
        sd_buffer = ctypes.create_string_buffer(descriptor)
        sd_ptr = ctypes.cast(sd_buffer, ctypes.c_void_p)
        if not self._advapi32.IsValidSecurityDescriptor(sd_ptr):
            raise OSError("key security descriptor is invalid")

        control = wintypes.WORD()
        revision = wintypes.DWORD()
        if not self._advapi32.GetSecurityDescriptorControl(
            sd_ptr, ctypes.byref(control), ctypes.byref(revision)
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        if not (int(control.value) & 0x8000):
            raise OSError("CNG key security descriptor is not self-relative")
        dacl_protected = bool(int(control.value) & 0x1000)

        dacl_present = wintypes.BOOL()
        dacl = ctypes.c_void_p()
        dacl_defaulted = wintypes.BOOL()
        if not self._advapi32.GetSecurityDescriptorDacl(
            sd_ptr, ctypes.byref(dacl_present), ctypes.byref(dacl),
            ctypes.byref(dacl_defaulted),
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        if not dacl_present.value or not dacl.value:
            raise OSError("CNG key has a null or absent DACL")
        if dacl_defaulted.value:
            raise OSError("CNG key DACL is defaulted")

        owner = ctypes.c_void_p()
        owner_defaulted = wintypes.BOOL()
        if not self._advapi32.GetSecurityDescriptorOwner(
            sd_ptr, ctypes.byref(owner), ctypes.byref(owner_defaulted)
        ) or not owner.value:
            raise ctypes.WinError(ctypes.get_last_error())

        def sid_text(sid_pointer: ctypes.c_void_p) -> str:
            string_pointer = ctypes.c_void_p()
            if not self._advapi32.ConvertSidToStringSidW(
                sid_pointer, ctypes.byref(string_pointer)
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                return ctypes.wstring_at(string_pointer)
            finally:
                self._kernel32.LocalFree(string_pointer)

        if owner_defaulted.value:
            raise OSError("CNG key owner is defaulted")
        owner_sid = sid_text(owner)

        class _AclSizeInformation(ctypes.Structure):
            _fields_ = [
                ("AceCount", wintypes.DWORD),
                ("AclBytesInUse", wintypes.DWORD),
                ("AclBytesFree", wintypes.DWORD),
            ]

        class _AceHeader(ctypes.Structure):
            _fields_ = [
                ("AceType", ctypes.c_ubyte),
                ("AceFlags", ctypes.c_ubyte),
                ("AceSize", wintypes.WORD),
            ]

        class _AllowedAce(ctypes.Structure):
            _fields_ = [
                ("AceType", ctypes.c_ubyte),
                ("AceFlags", ctypes.c_ubyte),
                ("AceSize", wintypes.WORD),
                ("Mask", wintypes.DWORD),
                ("SidStart", wintypes.DWORD),
            ]

        size_info = _AclSizeInformation()
        if not self._advapi32.GetAclInformation(
            dacl, ctypes.byref(size_info), ctypes.sizeof(size_info), 2
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        if not 1 <= size_info.AceCount <= 64:
            raise OSError("CNG key DACL ACE count is outside bounds")

        allowed_aces = []
        for index in range(int(size_info.AceCount)):
            ace_pointer = ctypes.c_void_p()
            if not self._advapi32.GetAce(
                dacl, index, ctypes.byref(ace_pointer)
            ) or not ace_pointer.value:
                raise ctypes.WinError(ctypes.get_last_error())
            header = ctypes.cast(
                ace_pointer, ctypes.POINTER(_AceHeader)
            ).contents
            if header.AceType != 0:
                raise OSError("CNG key DACL contains a deny or unsupported ACE")
            if int(header.AceFlags) != 0:
                raise OSError("CNG key DACL contains inherited or flagged ACEs")
            ace = ctypes.cast(
                ace_pointer, ctypes.POINTER(_AllowedAce)
            ).contents
            if ace.Mask == 0 or header.AceSize < 8:
                raise OSError("CNG key DACL contains an invalid allow ACE")
            sid_pointer = ctypes.c_void_p(
                ace_pointer.value + ctypes.sizeof(_AceHeader) + ctypes.sizeof(wintypes.DWORD)
            )
            sid_length = int(self._advapi32.GetLengthSid(sid_pointer))
            if sid_length <= 0 or header.AceSize < 8 + sid_length:
                raise OSError("CNG key DACL ACE SID is truncated")
            allowed_aces.append((sid_text(sid_pointer), int(ace.Mask)))

        allowed_sids = [sid for sid, _mask in allowed_aces]
        if len(set(allowed_sids)) != len(allowed_sids):
            raise OSError("security descriptor contains duplicate allow principals")
        return (
            owner_sid,
            tuple(sorted(allowed_aces)),
            dacl_protected,
            int(size_info.AceCount),
        )

    def free_object(self, handle: int, operation: str = "NCryptFreeObject") -> None:
        if type(handle) is not int or handle <= 0:
            return
        self._check(self._dll.NCryptFreeObject(self._handle(handle)), operation)

