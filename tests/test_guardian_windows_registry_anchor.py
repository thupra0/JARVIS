import ctypes
import hashlib
import hmac
import os
import tempfile
import unittest
from pathlib import Path
from ctypes import wintypes

from guardian.authenticated_records import AuthenticatedPersistenceError
from guardian.authenticated_sqlite_repository import AuthenticatedSQLiteGuardianRepository
from guardian.contracts import AuditEvent, AuditEventType, PersistedGuardianState
from guardian.state import GuardianState
from guardian.windows_identity import WindowsCngApi
from guardian.windows_registry_anchor import (
    HKEY_READ_ANCHOR,
    MUTEX_ACCESS_REQUIRED,
    REGISTRY_KEY_ACCESS_REQUIRED,
    REG_BINARY,
    REG_SZ,
    WAIT_ABANDONED,
    WAIT_OBJECT_0,
    WAIT_TIMEOUT,
    WindowsRegistryAnchorStore,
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
    api,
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
            return key_owner, principals, True, 2, masks
        if descriptor == b"mutex-descriptor":
            masks = tuple(sorted((sid, mutex_mask) for sid in principals))
            return mutex_owner, principals, True, 2, masks
        return (
            "S-1-5-21-99-99-99-1001",
            (SERVICE_SID,),
            False,
            1,
            ((SERVICE_SID, 0),),
        )
    return inspect


def make_store(api=None, **overrides):
    api = api or FakeRegistryApi()
    values = {
        "subkey": SUBKEY,
        "guardian_service_sid": SERVICE_SID,
        "maintenance_sid": MAINTENANCE_SID,
        "security_descriptor_inspector": make_inspector(api),
        "api": api,
    }
    values.update(overrides)
    return WindowsRegistryAnchorStore(**values), api


class _TestRecordSigner:
    def sign(self, key_id, digest):
        return hmac.new(b"registry-anchor-test-key", digest, hashlib.sha256).digest()

    def verify(self, key_id, digest, signature):
        expected = self.sign(key_id, digest)
        return hmac.compare_digest(expected, signature)


class WindowsRegistryAnchorStoreTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "requires native Windows security descriptor APIs")
    def test_native_descriptor_inspector_returns_registry_ace_masks(self):
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.LPVOID),
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
        kernel32.LocalFree.restype = wintypes.HLOCAL

        sddl = (
            f"O:{MAINTENANCE_SID}D:P"
            f"(A;;0x{REGISTRY_KEY_ACCESS_REQUIRED:08x};;;{SERVICE_SID})"
            f"(A;;0x{REGISTRY_KEY_ACCESS_REQUIRED:08x};;;{MAINTENANCE_SID})"
        )
        descriptor_pointer = wintypes.LPVOID()
        descriptor_size = wintypes.DWORD()
        self.assertTrue(
            advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl,
                1,
                ctypes.byref(descriptor_pointer),
                ctypes.byref(descriptor_size),
            ),
            ctypes.FormatError(ctypes.get_last_error()),
        )
        try:
            descriptor = ctypes.string_at(
                descriptor_pointer, descriptor_size.value
            )
            inspector = WindowsCngApi()
            owner, ace_masks, protected, count = (
                inspector.inspect_security_descriptor_with_masks(descriptor)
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

    def test_authenticated_repository_uses_registry_anchor_compare_and_swap(self):
        store, api = make_store()
        with tempfile.TemporaryDirectory() as directory:
            repository = AuthenticatedSQLiteGuardianRepository(
                Path(directory) / "guardian-authenticated.sqlite",
                signer=_TestRecordSigner(),
                key_id="registry-anchor-test-key",
                anchor_store=store,
            )
            initial = repository.initialize_frozen(
                runtime_id="registry-anchor-integration"
            )
            self.assertEqual(initial.state, GuardianState.FROZEN)
            first_anchor = store.read_anchor()
            self.assertIsNotNone(first_anchor)

            updated = PersistedGuardianState(
                state=GuardianState.FROZEN,
                epoch=0,
                revision=1,
                runtime_id=initial.runtime_id,
            )
            event = AuditEvent(
                event_type=AuditEventType.ACTION_QUEUED,
                epoch=0,
                state=GuardianState.FROZEN,
                reason_code="REGISTRY_ANCHOR_INTEGRATION",
            )
            saved = repository.commit(
                expected_revision=0,
                new_state=updated,
                event=event,
            )
            self.assertEqual(saved, updated)
            self.assertEqual(repository.load_state(), updated)
            self.assertNotEqual(store.read_anchor(), first_anchor)
            self.assertEqual(api.flush_calls, 2)
        store.close()

    def test_opens_only_existing_hklm_key_with_minimum_required_access(self):
        store, api = make_store()
        self.assertEqual(api.opened_subkey, SUBKEY)
        self.assertEqual(api.open_access, HKEY_READ_ANCHOR)
        self.assertEqual(
            api.created_mutex,
            (MUTEX_NAME, SERVICE_SID, MAINTENANCE_SID),
        )
        self.assertEqual(store.read_anchor(), None)
        store.close()

    def test_missing_anchor_reads_as_none(self):
        store, _api = make_store()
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

    def test_registry_key_owner_must_be_the_maintenance_service_sid(self):
        api = FakeRegistryApi()
        with self.assertRaises(AuthenticatedPersistenceError):
            make_store(
                api,
                security_descriptor_inspector=make_inspector(
                    api, key_owner=SERVICE_SID
                ),
            )

    def test_registry_key_access_masks_must_be_exact_and_minimal(self):
        api = FakeRegistryApi()
        with self.assertRaises(AuthenticatedPersistenceError):
            make_store(
                api,
                security_descriptor_inspector=make_inspector(
                    api, key_mask=REGISTRY_KEY_ACCESS_REQUIRED | 0x00000004
                ),
            )

    def test_mutex_access_masks_must_include_only_required_rights(self):
        api = FakeRegistryApi()
        with self.assertRaises(AuthenticatedPersistenceError):
            make_store(
                api,
                security_descriptor_inspector=make_inspector(
                    api, mutex_mask=0x001F0001
                ),
            )

    def test_registry_key_and_mutex_acl_must_match_exact_principals(self):
        for target in ("key", "mutex"):
            with self.subTest(target=target):
                api = FakeRegistryApi()
                if target == "key":
                    api.key_descriptor = b"bad-key"
                else:
                    api.mutex_descriptor = b"bad-mutex"
                with self.assertRaises(AuthenticatedPersistenceError):
                    make_store(api)
                if target == "mutex":
                    self.assertTrue(api.close_mutex_result)
                self.assertIsNotNone(api.opened_subkey)

    def test_registry_mutex_name_must_be_random_global_name_from_provisioned_key(self):
        for name in (
            "Global\\JARVISGuardianAnchor-fixed",
            "Local\\JARVISGuardianAnchor-" + "a" * 32,
            "Global\\JARVISGuardianAnchor-" + "A" * 32,
            "Global\\OtherProduct-" + "a" * 32,
        ):
            with self.subTest(name=name):
                api = FakeRegistryApi()
                api.mutex_name = name
                with self.assertRaises(AuthenticatedPersistenceError):
                    make_store(api)

    def test_wrong_mutex_registry_value_type_is_rejected(self):
        class WrongTypeApi(FakeRegistryApi):
            def query_value(self, key, name):
                if name == "AnchorMutexName":
                    return MUTEX_NAME, REG_BINARY
                return super().query_value(key, name)

        with self.assertRaises(AuthenticatedPersistenceError):
            make_store(WrongTypeApi())

    def test_wrong_anchor_value_type_is_rejected_and_poisons_store(self):
        class WrongAnchorTypeApi(FakeRegistryApi):
            def query_value(self, key, name):
                if name == "MonotonicAnchorV1":
                    return b"not-binary", REG_SZ
                return super().query_value(key, name)

        store, _api = make_store(WrongAnchorTypeApi())
        with self.assertRaises(AuthenticatedPersistenceError):
            store.read_anchor()
        with self.assertRaises(AuthenticatedPersistenceError):
            store.read_anchor()

    def test_oversized_anchor_value_is_rejected(self):
        store, api = make_store()
        api.anchor = b"x" * 4097
        with self.assertRaises(AuthenticatedPersistenceError):
            store.read_anchor()
        store.close()

    def test_abandoned_mutex_is_acquired_for_repository_reconciliation(self):
        store, api = make_store()
        api.wait_result = WAIT_ABANDONED
        self.assertIsNone(store.read_anchor())
        store.close()

    def test_mutex_timeout_fails_closed_without_writing(self):
        store, api = make_store()
        api.wait_result = WAIT_TIMEOUT
        with self.assertRaises(AuthenticatedPersistenceError):
            store.compare_and_swap(None, b"replacement")
        self.assertEqual(api.set_calls, [])
        store.close()

    def test_unexpected_mutex_wait_result_poisons_store(self):
        store, api = make_store()
        api.wait_result = 0xDEADBEEF
        with self.assertRaises(AuthenticatedPersistenceError):
            store.read_anchor()
        with self.assertRaises(AuthenticatedPersistenceError):
            store.read_anchor()

    def test_mutex_api_error_poisons_store(self):
        store, api = make_store()
        api.fail_wait = True
        with self.assertRaises(AuthenticatedPersistenceError):
            store.read_anchor()
        with self.assertRaises(AuthenticatedPersistenceError):
            store.read_anchor()

    def test_mutex_release_failure_fails_closed(self):
        store, api = make_store()
        api.release_result = False
        with self.assertRaises(AuthenticatedPersistenceError):
            store.read_anchor()
        with self.assertRaises(AuthenticatedPersistenceError):
            store.read_anchor()

    def test_registry_flush_failure_poisons_store(self):
        store, api = make_store()
        api.fail_flush = True
        with self.assertRaises(AuthenticatedPersistenceError):
            store.compare_and_swap(None, b"replacement")
        with self.assertRaises(AuthenticatedPersistenceError):
            store.read_anchor()

    def test_registry_readback_mismatch_poisons_store(self):
        class MismatchingReadbackApi(FakeRegistryApi):
            def query_value(self, key, name):
                if name == "MonotonicAnchorV1" and self.anchor is not None:
                    return b"wrong-readback", REG_BINARY
                return super().query_value(key, name)

        store, _api = make_store(MismatchingReadbackApi())
        with self.assertRaises(AuthenticatedPersistenceError):
            store.compare_and_swap(None, b"replacement")
        with self.assertRaises(AuthenticatedPersistenceError):
            store.read_anchor()

    def test_constructor_closes_opened_handles_when_mutex_acl_is_invalid(self):
        api = FakeRegistryApi()
        api.mutex_descriptor = b"bad-mutex"
        closed = []
        original_close_mutex = api.close_mutex
        original_close_key = api.close_key

        def close_mutex(handle):
            closed.append("mutex")
            return original_close_mutex(handle)

        def close_key(handle):
            closed.append("key")
            return original_close_key(handle)

        api.close_mutex = close_mutex
        api.close_key = close_key
        with self.assertRaises(AuthenticatedPersistenceError):
            make_store(api)
        self.assertEqual(closed, ["mutex", "key"])

    def test_constructor_cleanup_failure_retains_handle_for_explicit_retry(self):
        api = FakeRegistryApi()
        api.mutex_descriptor = b"bad-mutex"
        api.close_mutex_result = False
        before = pending_anchor_handle_cleanup_count()
        with self.assertRaises(AuthenticatedPersistenceError) as caught:
            make_store(api)
        self.assertEqual(
            caught.exception.code, "ANCHOR_CONSTRUCTOR_CLEANUP_FAILED"
        )
        self.assertEqual(pending_anchor_handle_cleanup_count(), before + 1)
        api.close_mutex_result = True
        self.assertEqual(retry_pending_anchor_handle_cleanup(), 1)
        self.assertEqual(pending_anchor_handle_cleanup_count(), before)

    def test_invalid_subkey_and_sid_configuration_is_rejected_before_open(self):
        invalid_subkeys = (
            "SOFTWARE\\OtherProduct\\Guardian\\Persistence",
            "SOFTWARE\\JARVIS\\Guardian\\..\\Persistence",
            "SOFTWARE/JARVIS/Guardian/Persistence",
            "SOFTWARE\\JARVIS\\Guardian",
        )
        for subkey in invalid_subkeys:
            with self.subTest(subkey=subkey):
                api = FakeRegistryApi()
                with self.assertRaises(ValueError):
                    make_store(api, subkey=subkey)
                self.assertIsNone(api.opened_subkey)
        api = FakeRegistryApi()
        with self.assertRaises(ValueError):
            make_store(api, guardian_service_sid="S-1-5-18")
        api = FakeRegistryApi()
        with self.assertRaises(ValueError):
            make_store(api, maintenance_sid="S-1-5-21-10-20-30-1001")
        self.assertIsNone(api.opened_subkey)
        self.assertIsNone(api.opened_subkey)
        api = FakeRegistryApi()
        with self.assertRaises(ValueError):
            make_store(api, maintenance_sid=SERVICE_SID)
        self.assertIsNone(api.opened_subkey)

    def test_close_is_idempotent_and_future_reads_fail(self):
        store, _api = make_store()
        store.close()
        store.close()
        with self.assertRaises(AuthenticatedPersistenceError):
            store.read_anchor()

    def test_close_failure_is_reported_and_retained_handle_can_be_retried(self):
        store, api = make_store()
        api.close_mutex_result = False
        with self.assertRaises(AuthenticatedPersistenceError):
            store.close()
        self.assertIsNotNone(store._mutex)
        api.close_mutex_result = True
        store.close()
        self.assertIsNone(store._mutex)
        self.assertTrue(store._closed)


if __name__ == "__main__":
    unittest.main()
