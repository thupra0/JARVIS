"""Windows HKLM monotonic-anchor adapter.

This adapter opens an already-provisioned key; it never creates registry keys
or changes ACLs. The installer must create the protected key and its random
global mutex-name value. All registry and mutex operations are fail-closed.
"""
from __future__ import annotations

import contextlib
import ctypes
import os
import re
import threading
from ctypes import wintypes

class WindowsRegistryAnchorError(RuntimeError):
    """Stable fail-closed error raised by the native registry anchor backend."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


_REGISTRY_SUBKEY_RE = re.compile(
    r"^SOFTWARE\\JARVIS\\Guardian\\[A-Za-z0-9_.\\-]{1,180}$"
)
_MUTEX_NAME_RE = re.compile(
    r"^Global\\JARVISGuardianAnchor-[0-9a-f]{32}$"
)
_SERVICE_SID_RE = re.compile(r"^S-1-5-80-(?:[0-9]+-){4}[0-9]+$")

HKEY_READ_ANCHOR = 0x0001 | 0x0002 | 0x00020000 | 0x0100
REG_SZ = 1
REG_BINARY = 3
WAIT_OBJECT_0 = 0x00000000
WAIT_ABANDONED = 0x00000080
WAIT_TIMEOUT = 0x00000102
WAIT_FAILED = 0xFFFFFFFF
ERROR_ACCESS_DENIED = 5
ERROR_INSUFFICIENT_BUFFER = 122
OWNER_SECURITY_INFORMATION = 0x00000001
DACL_SECURITY_INFORMATION = 0x00000004
MUTEX_ACCESS_REQUIRED = 0x00120001  # READ_CONTROL | SYNCHRONIZE | MUTEX_MODIFY_STATE
REGISTRY_KEY_ACCESS_REQUIRED = 0x00020003  # READ_CONTROL | KEY_QUERY_VALUE | KEY_SET_VALUE
_MAX_ANCHOR_BYTES = 4096
_PENDING_CLEANUP_LOCK = threading.RLock()
_PENDING_CLEANUP_STORES = []


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", wintypes.LPVOID),
        ("bInheritHandle", wintypes.BOOL),
    ]


def _build_mutex_sddl(service_sid: str, maintenance_sid: str) -> str:
    """Build a protected mutex DACL granting only the exact required rights."""
    return (
        f"D:P(A;;0x{MUTEX_ACCESS_REQUIRED:08x};;;{service_sid})"
        f"(A;;0x{MUTEX_ACCESS_REQUIRED:08x};;;{maintenance_sid})"
    )


class _WindowsRegistryApi:
    """Small Win32 adapter. Import/instantiate only on Windows."""

    def __init__(self) -> None:
        if os.name != "nt":
            raise OSError("Windows registry anchor is available only on Windows")
        import winreg

        self._winreg = winreg
        self._advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._configure()

    def _configure(self) -> None:
        self._advapi32.RegGetKeySecurity.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPVOID,
            ctypes.POINTER(wintypes.DWORD),
        ]
        self._advapi32.RegGetKeySecurity.restype = wintypes.LONG
        self._advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.LPVOID),
            ctypes.POINTER(wintypes.DWORD),
        ]
        self._advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
        self._advapi32.GetKernelObjectSecurity.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        self._advapi32.GetKernelObjectSecurity.restype = wintypes.BOOL
        self._kernel32.CreateMutexW.argtypes = [
            ctypes.POINTER(_SECURITY_ATTRIBUTES),
            wintypes.BOOL,
            wintypes.LPCWSTR,
        ]
        self._kernel32.CreateMutexW.restype = wintypes.HANDLE
        self._kernel32.OpenMutexW.argtypes = [
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.LPCWSTR,
        ]
        self._kernel32.OpenMutexW.restype = wintypes.HANDLE
        self._kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        self._kernel32.WaitForSingleObject.restype = wintypes.DWORD
        self._kernel32.ReleaseMutex.argtypes = [wintypes.HANDLE]
        self._kernel32.ReleaseMutex.restype = wintypes.BOOL
        self._kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        self._kernel32.CloseHandle.restype = wintypes.BOOL
        self._kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
        self._kernel32.LocalFree.restype = wintypes.HLOCAL

    def open_key(self, subkey: str, access: int):
        return self._winreg.OpenKey(
            self._winreg.HKEY_LOCAL_MACHINE, subkey, 0, access
        )

    def query_value(self, key, name: str):
        return self._winreg.QueryValueEx(key, name)

    def set_binary_value(self, key, name: str, value: bytes) -> None:
        self._winreg.SetValueEx(key, name, 0, self._winreg.REG_BINARY, value)

    def flush_key(self, key) -> None:
        self._winreg.FlushKey(key)

    def close_key(self, key) -> None:
        self._winreg.CloseKey(key)

    def get_registry_security_descriptor(self, key) -> bytes:
        required = wintypes.DWORD(0)
        status = self._advapi32.RegGetKeySecurity(
            wintypes.HANDLE(key.handle),
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            None,
            ctypes.byref(required),
        )
        if status != ERROR_INSUFFICIENT_BUFFER or not 1 <= required.value <= 65536:
            raise OSError(int(status), "RegGetKeySecurity size query failed")
        buffer = ctypes.create_string_buffer(required.value)
        status = self._advapi32.RegGetKeySecurity(
            wintypes.HANDLE(key.handle),
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            buffer,
            ctypes.byref(required),
        )
        if status != 0:
            raise OSError(int(status), "RegGetKeySecurity failed")
        return bytes(buffer.raw[: required.value])

    def create_mutex(self, name: str, service_sid: str, maintenance_sid: str):
        # The random name is provisioned in the protected HKLM key. The DACL
        # grants full mutex access only to the two trusted identities.
        sddl = _build_mutex_sddl(service_sid, maintenance_sid)
        descriptor = wintypes.LPVOID()
        if not self._advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, ctypes.byref(descriptor), None
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            attributes = _SECURITY_ATTRIBUTES(
                ctypes.sizeof(_SECURITY_ATTRIBUTES), descriptor, False
            )
            handle = self._kernel32.CreateMutexW(
                ctypes.byref(attributes), False, name
            )
            if handle:
                # Keep the CreateMutexW handle alive while opening a second,
                # limited handle. Closing the only handle first would destroy
                # a newly-created named mutex before OpenMutexW can find it.
                limited = self._kernel32.OpenMutexW(
                    MUTEX_ACCESS_REQUIRED, False, name
                )
                if not limited:
                    error = ctypes.get_last_error()
                    self._kernel32.CloseHandle(handle)
                    raise ctypes.WinError(error)
                if not self._kernel32.CloseHandle(handle):
                    error = ctypes.get_last_error()
                    self._kernel32.CloseHandle(limited)
                    raise ctypes.WinError(error)
                return limited

            error = ctypes.get_last_error()
            if error == ERROR_ACCESS_DENIED:
                # Existing object may grant the service only its narrow rights;
                # CreateMutexW's all-access open can fail while OpenMutexW works.
                limited = self._kernel32.OpenMutexW(
                    MUTEX_ACCESS_REQUIRED, False, name
                )
                if limited:
                    return limited
                error = ctypes.get_last_error()
            raise ctypes.WinError(error)
        finally:
            self._kernel32.LocalFree(descriptor)

    def get_mutex_security_descriptor(self, handle) -> bytes:
        required = wintypes.DWORD(0)
        ok = self._advapi32.GetKernelObjectSecurity(
            handle,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            None,
            0,
            ctypes.byref(required),
        )
        error = ctypes.get_last_error()
        if ok or error != ERROR_INSUFFICIENT_BUFFER or not 1 <= required.value <= 65536:
            raise ctypes.WinError(error)
        buffer = ctypes.create_string_buffer(required.value)
        ok = self._advapi32.GetKernelObjectSecurity(
            handle,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            buffer,
            required.value,
            ctypes.byref(required),
        )
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())
        return bytes(buffer.raw[: required.value])

    def wait_mutex(self, handle, timeout_ms: int) -> int:
        return int(self._kernel32.WaitForSingleObject(handle, timeout_ms))

    def release_mutex(self, handle) -> bool:
        return bool(self._kernel32.ReleaseMutex(handle))

    def close_mutex(self, handle) -> bool:
        return bool(self._kernel32.CloseHandle(handle))


class WindowsRegistryAnchorStore:
    """Protected HKLM anchor with named-mutex cross-process serialization.

    The registry key must already exist and have a protected DACL containing
    exactly the Guardian service SID and maintenance SID, with the maintenance
    service SID as owner and exact least-privilege registry ACE masks. Its
    AnchorMutexName
    REG_SZ value must contain a random Global\\JARVISGuardianAnchor-<32 hex>
    name. This class never creates the key or modifies its ACL. The supplied
    descriptor inspector must return owner, principals, protection, ACE count
    and raw (SID, mask) pairs; this adapter enforces exact registry/mutex masks.

    RegFlushKey is called after each anchor write. This is intentionally
    expensive because the monotonic anchor must be durable before a repository
    commit is reported successful. It flushes the containing registry hive.
    """

    ANCHOR_VALUE_NAME = "MonotonicAnchorV1"
    MUTEX_VALUE_NAME = "AnchorMutexName"

    def __init__(
        self,
        *,
        subkey: str,
        guardian_service_sid: str,
        maintenance_sid: str,
        security_descriptor_inspector,
        api=None,
        lock_timeout_ms: int = 5000,
    ) -> None:
        if (
            type(subkey) is not str
            or _REGISTRY_SUBKEY_RE.fullmatch(subkey) is None
            or any(part in ("", ".", "..") for part in subkey.split("\\"))
        ):
            raise ValueError("subkey must be below HKLM\\SOFTWARE\\JARVIS\\Guardian")
        if (
            type(guardian_service_sid) is not str
            or _SERVICE_SID_RE.fullmatch(guardian_service_sid) is None
        ):
            raise ValueError("guardian_service_sid is invalid")
        if (
            type(maintenance_sid) is not str
            or _SERVICE_SID_RE.fullmatch(maintenance_sid) is None
            or maintenance_sid == guardian_service_sid
        ):
            raise ValueError("maintenance_sid must be a distinct restricted service SID")
        if not callable(security_descriptor_inspector):
            raise ValueError("security_descriptor_inspector is required")
        if type(lock_timeout_ms) is not int or not 100 <= lock_timeout_ms <= 30000:
            raise ValueError("lock_timeout_ms must be between 100 and 30000")

        self._service_sid = guardian_service_sid
        self._maintenance_sid = maintenance_sid
        self._inspect = security_descriptor_inspector
        self._api = api if api is not None else _WindowsRegistryApi()
        self._lock_timeout_ms = lock_timeout_ms
        self._lock = threading.RLock()
        self._closed = False
        self._poisoned = False
        self._key = None
        self._mutex = None

        try:
            self._key = self._api.open_key(subkey, HKEY_READ_ANCHOR)
            self._verify_descriptor(
                self._api.get_registry_security_descriptor(self._key),
                "ANCHOR_REGISTRY_DACL_INVALID",
                expected_mask=REGISTRY_KEY_ACCESS_REQUIRED,
                expected_owners={maintenance_sid},
            )
            mutex_name, value_type = self._api.query_value(
                self._key, self.MUTEX_VALUE_NAME
            )
            if value_type != REG_SZ or type(mutex_name) is not str:
                raise WindowsRegistryAnchorError("ANCHOR_MUTEX_NAME_INVALID")
            if _MUTEX_NAME_RE.fullmatch(mutex_name) is None:
                raise WindowsRegistryAnchorError("ANCHOR_MUTEX_NAME_INVALID")
            self._mutex = self._api.create_mutex(
                mutex_name, guardian_service_sid, maintenance_sid
            )
            if self._mutex is None:
                raise WindowsRegistryAnchorError("ANCHOR_MUTEX_CREATE_FAILED")
            self._verify_descriptor(
                self._api.get_mutex_security_descriptor(self._mutex),
                "ANCHOR_MUTEX_DACL_INVALID",
                expected_mask=MUTEX_ACCESS_REQUIRED,
                expected_owners={guardian_service_sid, maintenance_sid},
            )
        except Exception:
            try:
                self._cleanup_constructor_failure()
            except Exception as cleanup_error:
                with _PENDING_CLEANUP_LOCK:
                    _PENDING_CLEANUP_STORES.append(self)
                raise WindowsRegistryAnchorError(
                    "ANCHOR_CONSTRUCTOR_CLEANUP_FAILED"
                ) from cleanup_error
            raise

    def _verify_descriptor(
        self,
        descriptor: bytes,
        error_code: str,
        *,
        expected_mask: int,
        expected_owners: set[str],
    ) -> None:
        try:
            owner_sid, allowed_sids, protected, ace_count, ace_masks = self._inspect(
                descriptor
            )
        except Exception as exc:
            raise WindowsRegistryAnchorError(error_code) from exc
        expected = {self._service_sid, self._maintenance_sid}
        expected_masks = tuple(sorted((sid, expected_mask) for sid in expected))
        if (
            type(owner_sid) is not str
            or owner_sid not in expected_owners
            or type(allowed_sids) is not tuple
            or len(allowed_sids) != 2
            or any(type(sid) is not str for sid in allowed_sids)
            or set(allowed_sids) != expected
            or type(protected) is not bool
            or protected is not True
            or type(ace_count) is not int
            or ace_count != 2
            or type(ace_masks) is not tuple
            or len(ace_masks) != 2
            or any(
                type(entry) is not tuple
                or len(entry) != 2
                or type(entry[0]) is not str
                or type(entry[1]) is not int
                for entry in ace_masks
            )
            or tuple(sorted(ace_masks)) != expected_masks
        ):
            raise WindowsRegistryAnchorError(error_code)

    def _ensure_healthy(self) -> None:
        if self._closed:
            raise WindowsRegistryAnchorError("ANCHOR_STORE_CLOSED")
        if self._poisoned:
            raise WindowsRegistryAnchorError("ANCHOR_STORE_POISONED")

    @contextlib.contextmanager
    def _locked(self):
        with self._lock:
            self._ensure_healthy()
            try:
                result = self._api.wait_mutex(self._mutex, self._lock_timeout_ms)
            except Exception as exc:
                self._poisoned = True
                raise WindowsRegistryAnchorError("ANCHOR_MUTEX_WAIT_FAILED") from exc
            if type(result) is not int or result not in (WAIT_OBJECT_0, WAIT_ABANDONED):
                # Timeout is a bounded availability failure; every other
                # unexpected wait result makes mutex ownership uncertain.
                self._poisoned = not (
                    type(result) is int and result == WAIT_TIMEOUT
                )
                raise WindowsRegistryAnchorError("ANCHOR_MUTEX_WAIT_FAILED")
            try:
                # WAIT_ABANDONED is accepted. The repository compares the
                # anchor to the signed DB snapshot and fails closed on mismatch.
                yield
            finally:
                try:
                    released = self._api.release_mutex(self._mutex)
                except Exception as exc:
                    self._poisoned = True
                    raise WindowsRegistryAnchorError(
                        "ANCHOR_MUTEX_RELEASE_FAILED"
                    ) from exc
                if released is not True:
                    self._poisoned = True
                    raise WindowsRegistryAnchorError("ANCHOR_MUTEX_RELEASE_FAILED")

    def _read_unlocked(self) -> bytes | None:
        try:
            value, value_type = self._api.query_value(self._key, self.ANCHOR_VALUE_NAME)
        except FileNotFoundError:
            return None
        except Exception as exc:
            self._poisoned = True
            raise WindowsRegistryAnchorError("ANCHOR_READ_FAILED") from exc
        if value_type != REG_BINARY or type(value) is not bytes:
            self._poisoned = True
            raise WindowsRegistryAnchorError("ANCHOR_VALUE_TYPE_INVALID")
        if not 1 <= len(value) <= _MAX_ANCHOR_BYTES:
            self._poisoned = True
            raise WindowsRegistryAnchorError("ANCHOR_VALUE_LENGTH_INVALID")
        return value

    def read_anchor(self) -> bytes | None:
        with self._locked():
            return self._read_unlocked()

    def compare_and_swap(self, expected: bytes | None, replacement: bytes) -> bool:
        if expected is not None and (
            type(expected) is not bytes or not 1 <= len(expected) <= _MAX_ANCHOR_BYTES
        ):
            raise ValueError("expected anchor must be bounded bytes or None")
        if type(replacement) is not bytes or not 1 <= len(replacement) <= _MAX_ANCHOR_BYTES:
            raise ValueError("replacement anchor must be bounded bytes")
        with self._locked():
            current = self._read_unlocked()
            if current != expected:
                return False
            try:
                self._api.set_binary_value(
                    self._key, self.ANCHOR_VALUE_NAME, replacement
                )
                self._api.flush_key(self._key)
                readback = self._read_unlocked()
                if readback != replacement:
                    self._poisoned = True
                    raise WindowsRegistryAnchorError("ANCHOR_DURABLE_READBACK_MISMATCH")
                return True
            except WindowsRegistryAnchorError:
                raise
            except Exception as exc:
                self._poisoned = True
                raise WindowsRegistryAnchorError("ANCHOR_DURABLE_WRITE_FAILED") from exc

    def _cleanup_constructor_failure(self) -> None:
        failed = False
        if self._mutex is not None:
            try:
                if self._api.close_mutex(self._mutex) is True:
                    self._mutex = None
                else:
                    failed = True
            except Exception:
                failed = True
        if self._key is not None:
            try:
                self._api.close_key(self._key)
                self._key = None
            except Exception:
                failed = True
        if failed:
            self._poisoned = True
            raise WindowsRegistryAnchorError("ANCHOR_CONSTRUCTOR_HANDLE_CLOSE_FAILED")

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            failures = []
            if self._mutex is not None:
                try:
                    if self._api.close_mutex(self._mutex) is True:
                        self._mutex = None
                    else:
                        failures.append("MUTEX_CLOSE_FAILED")
                except Exception:
                    failures.append("MUTEX_CLOSE_FAILED")
            if self._key is not None:
                try:
                    self._api.close_key(self._key)
                    self._key = None
                except Exception:
                    failures.append("REGISTRY_KEY_CLOSE_FAILED")
            if failures:
                # Retain every handle whose close failed so an explicit
                # subsequent close() can retry cleanup.
                self._poisoned = True
                raise WindowsRegistryAnchorError("ANCHOR_HANDLE_CLOSE_FAILED")
            self._closed = True

    def __enter__(self):
        self._ensure_healthy()
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()

def retry_pending_anchor_handle_cleanup() -> int:
    """Retry cleanup for handles retained after a failed constructor unwind.

    Returns the number of stores fully cleaned. Raises while any handle remains
    live; callers must not ignore this error during service shutdown/recovery.
    """
    with _PENDING_CLEANUP_LOCK:
        pending = tuple(_PENDING_CLEANUP_STORES)
    cleaned = 0
    failures = []
    for store in pending:
        try:
            store.close()
        except Exception as exc:
            failures.append(exc)
            continue
        with _PENDING_CLEANUP_LOCK:
            if store in _PENDING_CLEANUP_STORES:
                _PENDING_CLEANUP_STORES.remove(store)
        cleaned += 1
    if failures:
        raise WindowsRegistryAnchorError(
            "PENDING_ANCHOR_HANDLE_CLEANUP_FAILED"
        ) from failures[0]
    return cleaned


def pending_anchor_handle_cleanup_count() -> int:
    with _PENDING_CLEANUP_LOCK:
        return len(_PENDING_CLEANUP_STORES)
