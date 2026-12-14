"""Test-only disposable user-scoped Software KSP key provisioning helpers."""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import re


_PROVIDER = "Microsoft Software Key Storage Provider"
_ALGORITHM = "ECDSA_P256"
_EXPORT_POLICY = "Export Policy"
_KEY_USAGE = "Key Usage"
_ALLOW_SIGNING = 0x00000002
_SILENT = 0x00000040
_PERSIST = 0x80000000
_KEY_NAME_RE = re.compile(r"^[A-Za-z0-9._ -]{1,128}$")


def _api():
    if os.name != "nt":
        raise OSError("test KSP key provisioning requires Windows")
    dll = ctypes.WinDLL("ncrypt.dll")
    byte_p = ctypes.POINTER(ctypes.c_ubyte)
    handle_p = ctypes.POINTER(ctypes.c_void_p)
    dll.NCryptOpenStorageProvider.argtypes = [
        handle_p, wintypes.LPCWSTR, wintypes.DWORD
    ]
    dll.NCryptOpenStorageProvider.restype = ctypes.c_long
    dll.NCryptOpenKey.argtypes = [
        ctypes.c_void_p, handle_p, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD
    ]
    dll.NCryptOpenKey.restype = ctypes.c_long
    dll.NCryptCreatePersistedKey.argtypes = [
        ctypes.c_void_p, handle_p, wintypes.LPCWSTR, wintypes.LPCWSTR,
        wintypes.DWORD, wintypes.DWORD,
    ]
    dll.NCryptCreatePersistedKey.restype = ctypes.c_long
    dll.NCryptSetProperty.argtypes = [
        ctypes.c_void_p, wintypes.LPCWSTR, byte_p, wintypes.DWORD, wintypes.DWORD
    ]
    dll.NCryptSetProperty.restype = ctypes.c_long
    dll.NCryptFinalizeKey.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    dll.NCryptFinalizeKey.restype = ctypes.c_long
    dll.NCryptDeleteKey.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    dll.NCryptDeleteKey.restype = ctypes.c_long
    dll.NCryptFreeObject.argtypes = [ctypes.c_void_p]
    dll.NCryptFreeObject.restype = ctypes.c_long
    return dll


def _check(status, operation):
    code = int(status) & 0xFFFFFFFF
    if code:
        raise OSError(f"{operation} failed with SECURITY_STATUS 0x{code:08X}")


def create_software_ksp_test_key(key_name: str) -> None:
    if type(key_name) is not str or _KEY_NAME_RE.fullmatch(key_name) is None:
        raise ValueError("key_name must be a bounded safe identifier")
    dll = _api()
    provider = ctypes.c_void_p()
    key = ctypes.c_void_p()
    _check(
        dll.NCryptOpenStorageProvider(ctypes.byref(provider), _PROVIDER, 0),
        "NCryptOpenStorageProvider:test",
    )
    try:
        _check(
            dll.NCryptCreatePersistedKey(
                provider, ctypes.byref(key), _ALGORITHM, key_name, 0, 0
            ),
            "NCryptCreatePersistedKey:test",
        )
        try:
            export_policy = wintypes.DWORD(0)
            _check(
                dll.NCryptSetProperty(
                    key,
                    _EXPORT_POLICY,
                    ctypes.cast(
                        ctypes.byref(export_policy),
                        ctypes.POINTER(ctypes.c_ubyte),
                    ),
                    ctypes.sizeof(export_policy),
                    _PERSIST,
                ),
                "NCryptSetProperty:Export Policy:test",
            )
            usage = wintypes.DWORD(_ALLOW_SIGNING)
            _check(
                dll.NCryptSetProperty(
                    key,
                    _KEY_USAGE,
                    ctypes.cast(
                        ctypes.byref(usage),
                        ctypes.POINTER(ctypes.c_ubyte),
                    ),
                    ctypes.sizeof(usage),
                    _PERSIST,
                ),
                "NCryptSetProperty:Key Usage:test",
            )
            _check(dll.NCryptFinalizeKey(key, 0), "NCryptFinalizeKey:test")
        except Exception:
            try:
                delete_status = dll.NCryptDeleteKey(key, 0)
                if (int(delete_status) & 0xFFFFFFFF) == 0:
                    key = ctypes.c_void_p()
            except Exception:
                pass
            raise
        finally:
            if key.value:
                dll.NCryptFreeObject(key)
                key = ctypes.c_void_p()
    finally:
        if provider.value:
            _check(dll.NCryptFreeObject(provider), "NCryptFreeObject:test-provider")


def delete_software_ksp_test_key(key_name: str) -> None:
    if type(key_name) is not str or _KEY_NAME_RE.fullmatch(key_name) is None:
        raise ValueError("key_name must be a bounded safe identifier")
    dll = _api()
    provider = ctypes.c_void_p()
    key = ctypes.c_void_p()
    _check(
        dll.NCryptOpenStorageProvider(ctypes.byref(provider), _PROVIDER, 0),
        "NCryptOpenStorageProvider:test-delete",
    )
    try:
        _check(
            dll.NCryptOpenKey(
                provider, ctypes.byref(key), key_name, 0, _SILENT
            ),
            "NCryptOpenKey:test-delete",
        )
        _check(dll.NCryptDeleteKey(key, 0), "NCryptDeleteKey:test")
        key = ctypes.c_void_p()
    finally:
        if key.value:
            dll.NCryptFreeObject(key)
        if provider.value:
            _check(
                dll.NCryptFreeObject(provider),
                "NCryptFreeObject:test-delete-provider",
            )


def security_descriptor_from_sddl(sddl: str) -> bytes:
    """Create a disposable self-relative descriptor for parser tests."""
    if type(sddl) is not str or not sddl or len(sddl) > 4096:
        raise ValueError("SDDL input is invalid")
    advapi32 = ctypes.WinDLL("advapi32.dll", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    advapi32.GetSecurityDescriptorLength.argtypes = [ctypes.c_void_p]
    advapi32.GetSecurityDescriptorLength.restype = wintypes.DWORD
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    descriptor = ctypes.c_void_p()
    revision = wintypes.DWORD()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, 1, ctypes.byref(descriptor), ctypes.byref(revision)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        length = int(advapi32.GetSecurityDescriptorLength(descriptor))
        if not 20 <= length <= 65536:
            raise ValueError("generated security descriptor length is outside bounds")
        return ctypes.string_at(descriptor, length)
    finally:
        kernel32.LocalFree(descriptor)
