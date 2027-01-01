"""Synthetic failure-path tests for the Windows registry anchor backend.

These tests do not provision or modify the real Windows registry. Native
security-descriptor parsing and installed-service acceptance remain separate.
"""
import ctypes
import os
import unittest
import uuid
from ctypes import wintypes

from guardian.registry_anchor_adapter import RegistryAnchorProtocolAdapter
from guardian.authenticated_sqlite import AnchorCheckpoint
from guardian.windows_identity import WindowsRegistryAnchorApi, WindowsSecurityDescriptorInspector

from guardian.windows_registry_anchor import (
    HKEY_READ_ANCHOR,
    MUTEX_ACCESS_REQUIRED,
    REGISTRY_KEY_ACCESS_REQUIRED,
    REG_BINARY,
    REG_SZ,
    WAIT_ABANDONED,
    WAIT_OBJECT_0,
    WAIT_TIMEOUT,
    WindowsRegistryAnchorError,
    WindowsRegistryAnchorStore,
    _build_mutex_sddl,
    pending_anchor_handle_cleanup_count,
    retry_pending_anchor_handle_cleanup,
)


SERVICE_SID = "S-1-5-80-1-2-3-4-5"
MAINTENANCE_SID = "S-1-5-80-9-8-7-6-5"
MUTEX_NAME = "Global\\JARVISGuardianAnchor-" + "a" * 32
SUBKEY = "SOFTWARE\\JARVIS\\Guardian\\Persistence"


class FakeRegistryApi:
    def __init__(self):
        self.key = object()
        self.mutex = object()
        self.anchor = None
        self.mutex_name = MUTEX_NAME
        self.key_descriptor = b"key-descriptor"
        self.mutex_descriptor = b"mutex-descriptor"
        self.open_access = None
        self.opened_subkey = None
        self.created_mutex = None
        self.set_calls = []
        self.flush_calls = 0
        self.wait_result = WAIT_OBJECT_0
        self.release_result = True
        self.close_mutex_result = True
        self.query_anchor_override = None
        self.fail_flush = False
        self.fail_wait = False

    def open_key(self, subkey, access):
        self.opened_subkey = subkey
        self.open_access = access
        return self.key

    def get_registry_security_descriptor(self, key):
        return self.key_descriptor

    def query_value(self, key, name):
        if name == "AnchorMutexName":
            return self.mutex_name, REG_SZ
        if name == "MonotonicAnchorV1":
            if self.query_anchor_override is not None:
                return self.query_anchor_override
            if self.anchor is None:
                raise FileNotFoundError("anchor value missing")
            return self.anchor, REG_BINARY
        raise FileNotFoundError(name)

    def set_binary_value(self, key, name, value):
        self.set_calls.append((key, name, value))
        self.anchor = value

    def flush_key(self, key):
        self.flush_calls += 1
        if self.fail_flush:
            raise OSError("synthetic RegFlushKey failure")

    def close_key(self, key):
        return None

    def create_mutex(self, name, service_sid, maintenance_sid):
        self.created_mutex = (name, service_sid, maintenance_sid)
        return self.mutex

    def get_mutex_security_descriptor(self, handle):
        return self.mutex_descriptor

    def wait_mutex(self, handle, timeout_ms):
        if self.fail_wait:
            raise OSError("synthetic mutex wait failure")
        return self.wait_result

    def release_mutex(self, handle):
        return self.release_result

    def close_mutex(self, handle):
        return self.close_mutex_result


def make_inspector(
    *,
    key_owner=MAINTENANCE_SID,
    key_mask=REGISTRY_KEY_ACCESS_REQUIRED,
    mutex_owner=SERVICE_SID,
    mutex_mask=MUTEX_ACCESS_REQUIRED,
):
    def inspect(descriptor):
        principals = tuple(sorted((MAINTENANCE_SID, SERVICE_SID)))
        if descriptor == b"key-descriptor":
            masks = tuple(sorted((sid, key_mask) for sid in principals))
            return key_owner, masks, True, 2
        if descriptor == b"mutex-descriptor":
            masks = tuple(sorted((sid, mutex_mask) for sid in principals))
            return mutex_owner, masks, True, 2
        return "S-1-5-21-99-99-99-1001", ((SERVICE_SID, 0),), False, 1
    return inspect


def make_store(api=None, **overrides):
    api = api or FakeRegistryApi()
    values = {
        "subkey": SUBKEY,
        "guardian_service_sid": SERVICE_SID,
        "maintenance_sid": MAINTENANCE_SID,
        "security_descriptor_inspector": make_inspector(),
        "api": api,
    }
    values.update(overrides)
    return WindowsRegistryAnchorStore(**values), api


class WindowsRegistryAnchorStoreTests(unittest.TestCase):

    @unittest.skipUnless(os.name == "nt", "requires native Windows security descriptor APIs")
    def test_native_inspector_extracts_exact_registry_owner_and_ace_masks(self):
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        sddl = (
            f"O:{MAINTENANCE_SID}D:P"
            f"(A;;0x{REGISTRY_KEY_ACCESS_REQUIRED:08x};;;{SERVICE_SID})"
            f"(A;;0x{REGISTRY_KEY_ACCESS_REQUIRED:08x};;;{MAINTENANCE_SID})"
        )
        descriptor_pointer = ctypes.c_void_p()
        descriptor_size = wintypes.DWORD()
        self.assertTrue(
            advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, 1, ctypes.byref(descriptor_pointer), ctypes.byref(descriptor_size)
            ),
            ctypes.FormatError(ctypes.get_last_error()),
        )
        try:
            descriptor = ctypes.string_at(descriptor_pointer, descriptor_size.value)
            inspector = WindowsSecurityDescriptorInspector()
            owner, ace_masks, protected, count = inspector.inspect_security_descriptor_with_masks(
                descriptor
            )
            self.assertEqual(owner, MAINTENANCE_SID)
            self.assertEqual(
                ace_masks,
                tuple(sorted((
                    (SERVICE_SID, REGISTRY_KEY_ACCESS_REQUIRED),
                    (MAINTENANCE_SID, REGISTRY_KEY_ACCESS_REQUIRED),
                ))),
            )
            self.assertTrue(protected)
            self.assertEqual(count, 2)
        finally:
            kernel32.LocalFree(descriptor_pointer)

    @unittest.skipUnless(os.name == "nt", "requires native Windows security descriptor APIs")
    def test_default_native_inspector_composes_with_registry_store(self):
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        def build_descriptor(owner_sid, mask):
            sddl = (
                f"O:{owner_sid}D:P"
                f"(A;;0x{mask:08x};;;{SERVICE_SID})"
                f"(A;;0x{mask:08x};;;{MAINTENANCE_SID})"
            )
            pointer = ctypes.c_void_p()
            size = wintypes.DWORD()
            self.assertTrue(
                advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl, 1, ctypes.byref(pointer), ctypes.byref(size)
                ),
                ctypes.FormatError(ctypes.get_last_error()),
            )
            return ctypes.string_at(pointer, size.value), pointer

        key_descriptor, key_pointer = build_descriptor(
            MAINTENANCE_SID, REGISTRY_KEY_ACCESS_REQUIRED
        )
        mutex_descriptor, mutex_pointer = build_descriptor(
            SERVICE_SID, MUTEX_ACCESS_REQUIRED
        )

        class NativeDescriptorApi(FakeRegistryApi):
            def get_registry_security_descriptor(self, key):
                return key_descriptor

            def get_mutex_security_descriptor(self, handle):
                return mutex_descriptor

        store = None
        try:
            store, _api = make_store(
                NativeDescriptorApi(), security_descriptor_inspector=None
            )
            self.assertIsNone(store.read_anchor())
        finally:
            if store is not None:
                store.close()
            kernel32.LocalFree(key_pointer)
            kernel32.LocalFree(mutex_pointer)

    @unittest.skipUnless(os.name == "nt", "requires native Windows security descriptor APIs")
    def test_native_inspector_rejects_deny_aces(self):
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        sddl = (
            f"O:{MAINTENANCE_SID}D:P"
            f"(D;;0x00000001;;;{SERVICE_SID})"
            f"(A;;0x{REGISTRY_KEY_ACCESS_REQUIRED:08x};;;{SERVICE_SID})"
            f"(A;;0x{REGISTRY_KEY_ACCESS_REQUIRED:08x};;;{MAINTENANCE_SID})"
        )
        descriptor_pointer = ctypes.c_void_p()
        descriptor_size = wintypes.DWORD()
        self.assertTrue(
            advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, 1, ctypes.byref(descriptor_pointer), ctypes.byref(descriptor_size)
            ),
            ctypes.FormatError(ctypes.get_last_error()),
        )
        try:
            descriptor = ctypes.string_at(descriptor_pointer, descriptor_size.value)
            inspector = WindowsSecurityDescriptorInspector()
            with self.assertRaises(OSError):
                inspector.inspect_security_descriptor_with_masks(descriptor)
        finally:
            kernel32.LocalFree(descriptor_pointer)

    @unittest.skipUnless(os.name == "nt", "requires native Windows mutex APIs")
    def test_native_mutex_api_creates_and_verifies_limited_access_mutex(self):
        api = WindowsRegistryAnchorApi()
        name = "Local\\JARVIS-Anchor-Test-" + uuid.uuid4().hex
        service_sid = "S-1-1-0"
        maintenance_sid = "S-1-5-11"
        handle = api.create_mutex(name, service_sid, maintenance_sid)
        try:
            descriptor = api.get_mutex_security_descriptor(handle)
            advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
            advapi32.SetKernelObjectSecurity.argtypes = [
                wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID,
            ]
            advapi32.SetKernelObjectSecurity.restype = wintypes.BOOL
            descriptor_buffer = ctypes.create_string_buffer(descriptor)
            self.assertFalse(
                advapi32.SetKernelObjectSecurity(
                    handle, 0x00000004, descriptor_buffer
                ),
                "limited mutex handle unexpectedly has WRITE_DAC access",
            )
            self.assertEqual(ctypes.get_last_error(), 5)
            owner, ace_masks, protected, count = (
                WindowsSecurityDescriptorInspector().inspect_security_descriptor_with_masks(
                    descriptor
                )
            )
            self.assertTrue(owner.startswith("S-1-"))
            self.assertEqual(
                ace_masks,
                tuple(sorted((
                    (service_sid, MUTEX_ACCESS_REQUIRED),
                    (maintenance_sid, MUTEX_ACCESS_REQUIRED),
                ))),
            )
            self.assertTrue(protected)
            self.assertEqual(count, 2)
            self.assertEqual(api.wait_mutex(handle, 0), WAIT_OBJECT_0)
            self.assertTrue(api.release_mutex(handle))
        finally:
            self.assertTrue(api.close_mutex(handle))

    def test_mutex_sddl_grants_only_exact_limited_rights_to_both_principals(self):
        sddl = _build_mutex_sddl(SERVICE_SID, MAINTENANCE_SID)
        expected = (
            f"D:P(A;;0x{MUTEX_ACCESS_REQUIRED:08x};;;{SERVICE_SID})"
            f"(A;;0x{MUTEX_ACCESS_REQUIRED:08x};;;{MAINTENANCE_SID})"
        )
        self.assertEqual(sddl, expected)
        self.assertNotIn("MUTEX_ALL_ACCESS", sddl)

    def test_opens_only_existing_hklm_key_with_minimum_required_access(self):
        store, api = make_store()
        self.assertEqual(api.opened_subkey, SUBKEY)
        self.assertEqual(api.open_access, HKEY_READ_ANCHOR)
        self.assertEqual(api.created_mutex, (MUTEX_NAME, SERVICE_SID, MAINTENANCE_SID))
        self.assertIsNone(store.read_anchor())
        store.close()

    def test_reads_only_bounded_reg_binary_anchor(self):
        store, api = make_store()
        api.anchor = b"canonical-anchor"
        self.assertEqual(store.read_anchor(), b"canonical-anchor")
        store.close()

    def test_compare_and_swap_writes_flushes_and_reads_back(self):
        store, api = make_store()
        replacement = b"next-canonical-anchor"
        self.assertTrue(store.compare_and_swap(None, replacement))
        self.assertEqual(api.anchor, replacement)
        self.assertEqual(api.flush_calls, 1)
        self.assertEqual(api.set_calls[0][1], "MonotonicAnchorV1")
        self.assertEqual(store.read_anchor(), replacement)
        store.close()

    def test_compare_and_swap_refuses_stale_expected_value(self):
        store, api = make_store()
        api.anchor = b"current"
        self.assertFalse(store.compare_and_swap(b"stale", b"replacement"))
        self.assertEqual(api.anchor, b"current")
        self.assertEqual(api.set_calls, [])
        self.assertEqual(api.flush_calls, 0)
        store.close()

    def test_registry_key_owner_must_be_maintenance_sid(self):
        api = FakeRegistryApi()
        with self.assertRaises(WindowsRegistryAnchorError):
            make_store(api, security_descriptor_inspector=make_inspector(key_owner=SERVICE_SID))

    def test_registry_key_and_mutex_masks_must_be_exact_and_minimal(self):
        api = FakeRegistryApi()
        with self.assertRaises(WindowsRegistryAnchorError):
            make_store(api, security_descriptor_inspector=make_inspector(
                key_mask=REGISTRY_KEY_ACCESS_REQUIRED | 0x4
            ))
        api = FakeRegistryApi()
        with self.assertRaises(WindowsRegistryAnchorError):
            make_store(api, security_descriptor_inspector=make_inspector(
                mutex_mask=0x001F0001
            ))

    def test_registry_key_and_mutex_acl_must_match_exact_principals(self):
        for target in ("key", "mutex"):
            with self.subTest(target=target):
                api = FakeRegistryApi()
                if target == "key":
                    api.key_descriptor = b"bad-key"
                else:
                    api.mutex_descriptor = b"bad-mutex"
                with self.assertRaises(WindowsRegistryAnchorError):
                    make_store(api)

    def test_registry_mutex_name_must_be_random_global_name(self):
        for name in (
            "Global\\JARVISGuardianAnchor-fixed",
            "Local\\JARVISGuardianAnchor-" + "a" * 32,
            "Global\\JARVISGuardianAnchor-" + "A" * 32,
            "Global\\OtherProduct-" + "a" * 32,
        ):
            with self.subTest(name=name):
                api = FakeRegistryApi()
                api.mutex_name = name
                with self.assertRaises(WindowsRegistryAnchorError):
                    make_store(api)

    def test_wrong_registry_value_types_fail_closed(self):
        class WrongMutexTypeApi(FakeRegistryApi):
            def query_value(self, key, name):
                if name == "AnchorMutexName":
                    return MUTEX_NAME, REG_BINARY
                return super().query_value(key, name)

        with self.assertRaises(WindowsRegistryAnchorError):
            make_store(WrongMutexTypeApi())

        class WrongAnchorTypeApi(FakeRegistryApi):
            def query_value(self, key, name):
                if name == "MonotonicAnchorV1":
                    return b"not-binary", REG_SZ
                return super().query_value(key, name)

        store, _api = make_store(WrongAnchorTypeApi())
        with self.assertRaises(WindowsRegistryAnchorError):
            store.read_anchor()
        with self.assertRaises(WindowsRegistryAnchorError):
            store.read_anchor()

    def test_oversized_anchor_value_is_rejected(self):
        store, api = make_store()
        api.anchor = b"x" * 4097
        with self.assertRaises(WindowsRegistryAnchorError):
            store.read_anchor()
        store.close()

    def test_abandoned_mutex_is_acquired_for_reconciliation(self):
        store, api = make_store()
        api.wait_result = WAIT_ABANDONED
        self.assertIsNone(store.read_anchor())
        store.close()

    def test_mutex_timeout_fails_closed_without_writing(self):
        store, api = make_store()
        api.wait_result = WAIT_TIMEOUT
        with self.assertRaises(WindowsRegistryAnchorError):
            store.compare_and_swap(None, b"replacement")
        self.assertEqual(api.set_calls, [])
        store.close()

    def test_unexpected_mutex_wait_result_poisons_store(self):
        store, _api = make_store()
        store._api.wait_mutex = lambda *_args: 0xDEADBEEF
        with self.assertRaises(WindowsRegistryAnchorError):
            store.read_anchor()
        with self.assertRaises(WindowsRegistryAnchorError):
            store.read_anchor()

    def test_mutex_wait_api_error_poisons_store(self):
        store, api = make_store()
        api.fail_wait = True
        with self.assertRaises(WindowsRegistryAnchorError):
            store.read_anchor()
        with self.assertRaises(WindowsRegistryAnchorError):
            store.read_anchor()

    def test_mutex_release_failure_fails_closed(self):
        store, api = make_store()
        api.release_result = False
        with self.assertRaises(WindowsRegistryAnchorError):
            store.read_anchor()
        with self.assertRaises(WindowsRegistryAnchorError):
            store.read_anchor()

    def test_registry_flush_failure_poisons_store(self):
        store, api = make_store()
        api.fail_flush = True
        with self.assertRaises(WindowsRegistryAnchorError):
            store.compare_and_swap(None, b"replacement")
        with self.assertRaises(WindowsRegistryAnchorError):
            store.read_anchor()

    def test_registry_readback_mismatch_poisons_store(self):
        class MismatchingReadbackApi(FakeRegistryApi):
            def query_value(self, key, name):
                if name == "MonotonicAnchorV1" and self.anchor is not None:
                    return b"wrong-readback", REG_BINARY
                return super().query_value(key, name)

        store, _api = make_store(MismatchingReadbackApi())
        with self.assertRaises(WindowsRegistryAnchorError):
            store.compare_and_swap(None, b"replacement")
        with self.assertRaises(WindowsRegistryAnchorError):
            store.read_anchor()

    def test_constructor_closes_opened_handles_when_mutex_acl_is_invalid(self):
        api = FakeRegistryApi()
        api.mutex_descriptor = b"bad-mutex"
        closed = []
        original_close_mutex, original_close_key = api.close_mutex, api.close_key
        api.close_mutex = lambda handle: (closed.append("mutex"), original_close_mutex(handle))[1]
        api.close_key = lambda handle: (closed.append("key"), original_close_key(handle))[1]
        with self.assertRaises(WindowsRegistryAnchorError):
            make_store(api)
        self.assertEqual(closed, ["mutex", "key"])

    def test_constructor_cleanup_failure_retains_handle_for_explicit_retry(self):
        api = FakeRegistryApi()
        api.mutex_descriptor = b"bad-mutex"
        api.close_mutex_result = False
        before = pending_anchor_handle_cleanup_count()
        with self.assertRaises(WindowsRegistryAnchorError) as caught:
            make_store(api)
        self.assertEqual(caught.exception.code, "ANCHOR_CONSTRUCTOR_CLEANUP_FAILED")
        self.assertEqual(pending_anchor_handle_cleanup_count(), before + 1)
        api.close_mutex_result = True
        self.assertEqual(retry_pending_anchor_handle_cleanup(), 1)
        self.assertEqual(pending_anchor_handle_cleanup_count(), before)

    def test_invalid_subkey_and_sid_configuration_is_rejected_before_open(self):
        for subkey in (
            "SOFTWARE\\OtherProduct\\Guardian\\Persistence",
            "SOFTWARE\\JARVIS\\Guardian\\..\\Persistence",
            "SOFTWARE/JARVIS/Guardian/Persistence",
            "SOFTWARE\\JARVIS\\Guardian",
        ):
            api = FakeRegistryApi()
            with self.subTest(subkey=subkey), self.assertRaises(ValueError):
                make_store(api, subkey=subkey)
            self.assertIsNone(api.opened_subkey)
        for kwargs in (
            {"guardian_service_sid": "S-1-5-18"},
            {"maintenance_sid": "S-1-5-21-10-20-30-1001"},
            {"maintenance_sid": SERVICE_SID},
        ):
            api = FakeRegistryApi()
            with self.assertRaises(ValueError):
                make_store(api, **kwargs)
            self.assertIsNone(api.opened_subkey)

    def test_typed_guardian_anchor_adapter_round_trips_through_registry_backend(self):
        store, api = make_store()
        anchor = RegistryAnchorProtocolAdapter(store)
        self.assertTrue(anchor.initialize_if_empty(counter=0, digest="a" * 64))
        self.assertEqual(anchor.read(), AnchorCheckpoint(0, "a" * 64))
        self.assertTrue(
            anchor.advance(expected_counter=0, new_counter=1, digest="b" * 64)
        )
        self.assertEqual(anchor.read(), AnchorCheckpoint(1, "b" * 64))
        self.assertEqual(api.flush_calls, 2)
        store.close()

    def test_close_is_idempotent_and_future_reads_fail(self):
        store, _api = make_store()
        store.close()
        store.close()
        with self.assertRaises(WindowsRegistryAnchorError):
            store.read_anchor()

    def test_close_failure_retains_handle_and_can_be_retried(self):
        store, api = make_store()
        api.close_mutex_result = False
        with self.assertRaises(WindowsRegistryAnchorError):
            store.close()
        self.assertIsNotNone(store._mutex)
        api.close_mutex_result = True
        store.close()
        self.assertIsNone(store._mutex)
        self.assertTrue(store._closed)


if __name__ == "__main__":
    unittest.main()
