"""Windows named-pipe client token inspection for Guardian.

This module is deliberately a narrow OS adapter. It inspects the impersonation
token obtained from an already-connected named-pipe client; it does not create
the pipe, set its DACL, authenticate Guardian to clients, provision profiles,
or prove process-object isolation. Callers must create a local-only pipe with
an explicit reviewed DACL and must fail closed on every exception.

No caller-supplied PID, SID string, role label, or Core message is accepted as
identity evidence. The peer token is obtained by impersonating the connected
pipe client and querying that thread token.
"""
from __future__ import annotations

import ctypes
import os
import re
from ctypes import wintypes
from dataclasses import dataclass


TOKEN_QUERY = 0x0008
TOKEN_USER_CLASS = 1
TOKEN_INTEGRITY_LEVEL_CLASS = 25
TOKEN_IS_APPCONTAINER_CLASS = 29
TOKEN_APPCONTAINER_SID_CLASS = 31
ERROR_INSUFFICIENT_BUFFER = 122


@dataclass(frozen=True, slots=True)
class WindowsPipePeerIdentity:
    user_sid: str
    appcontainer_sid: str
    integrity_rid: int
    is_appcontainer: bool


@dataclass(frozen=True, slots=True)
class WindowsPipePeerExpectation:
    """Provisioned values held by Guardian, never supplied by the peer."""

    user_sid: str
    appcontainer_sid: str

    def __post_init__(self) -> None:
        for value, name in (
            (self.user_sid, "user_sid"),
            (self.appcontainer_sid, "appcontainer_sid"),
        ):
            if type(value) is not str or len(value) > 184 or re.fullmatch(r"S-1-(?:[0-9]+-)*[0-9]+", value) is None:
                raise ValueError(f"{name} must be a bounded Windows SID string")


class WindowsPeerIdentityError(RuntimeError):
    """Stable fail-closed error raised when the pipe peer cannot be verified."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class _TOKEN_APPCONTAINER_INFORMATION(ctypes.Structure):
    _fields_ = [("TokenAppContainer", ctypes.c_void_p)]


class _TOKEN_MANDATORY_LABEL(ctypes.Structure):
    _fields_ = [("Label", _SID_AND_ATTRIBUTES)]


def _windows_api():
    if os.name != "nt":
        raise WindowsPeerIdentityError("WINDOWS_ONLY")
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    advapi32.ImpersonateNamedPipeClient.argtypes = [wintypes.HANDLE]
    advapi32.ImpersonateNamedPipeClient.restype = wintypes.BOOL
    advapi32.OpenThreadToken.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenThreadToken.restype = wintypes.BOOL
    advapi32.RevertToSelf.argtypes = []
    advapi32.RevertToSelf.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR),
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi32.GetSidSubAuthorityCount.argtypes = [ctypes.c_void_p]
    advapi32.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
    advapi32.GetSidSubAuthority.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    advapi32.GetSidSubAuthority.restype = ctypes.POINTER(wintypes.DWORD)
    return kernel32, advapi32


def _last_error(code: str) -> WindowsPeerIdentityError:
    error = ctypes.get_last_error()
    return WindowsPeerIdentityError(f"{code}:WIN32_{error}")


def _token_buffer(advapi32, token, info_class: int) -> ctypes.Array:
    needed = wintypes.DWORD()
    advapi32.GetTokenInformation(token, info_class, None, 0, ctypes.byref(needed))
    if not needed.value:
        raise _last_error("TOKEN_INFO_SIZE_FAILED")
    buffer = ctypes.create_string_buffer(needed.value)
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
        if not value.startswith("S-1-"):
            raise WindowsPeerIdentityError("TOKEN_SID_INVALID")
        return value
    finally:
        # ConvertSidToStringSid allocates with LocalAlloc.
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
        kernel32.LocalFree.restype = wintypes.HLOCAL
        kernel32.LocalFree(ctypes.cast(result, wintypes.HLOCAL))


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


def inspect_named_pipe_client(pipe_handle: int) -> WindowsPipePeerIdentity:
    """Inspect the connected client token via named-pipe impersonation.

    The caller must serialize use of the impersonating server thread. The
    function always calls RevertToSelf before returning or raising.
    """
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
        return _inspect_token(advapi32, token)
    finally:
        if token:
            kernel32.CloseHandle(token)
        if impersonated and not advapi32.RevertToSelf():
            # A failed revert poisons this server thread. Do not continue using it.
            raise WindowsPeerIdentityError("REVERT_TO_SELF_FAILED")


def verify_named_pipe_client(
    pipe_handle: int,
    expected: WindowsPipePeerExpectation,
) -> WindowsPipePeerIdentity:
    """Return verified peer identity or fail closed.

    Expected SIDs must come from Guardian's protected provisioning/configuration
    store, not from the request or the connecting client.
    """
    if type(expected) is not WindowsPipePeerExpectation:
        raise TypeError("expected must be a WindowsPipePeerExpectation")
    identity = inspect_named_pipe_client(pipe_handle)
    if identity.user_sid != expected.user_sid:
        raise WindowsPeerIdentityError("UNEXPECTED_USER_SID")
    if identity.appcontainer_sid != expected.appcontainer_sid:
        raise WindowsPeerIdentityError("UNEXPECTED_APPCONTAINER_SID")
    if not identity.is_appcontainer:
        raise WindowsPeerIdentityError("PEER_NOT_APPCONTAINER")
    # AppContainer should run at Low integrity. Do not silently accept a
    # higher-integrity peer because it may have a broader write surface.
    if identity.integrity_rid != 0x1000:
        raise WindowsPeerIdentityError("UNEXPECTED_INTEGRITY_LEVEL")
    return identity
