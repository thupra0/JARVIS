"""Windows CNG ECDSA-P256 signer for Guardian authenticated records.

This adapter opens an existing persisted KSP key. It never provisions, deletes,
exports or changes a key. By default it requires a hardware-backed provider;
software KSP is accepted only when a caller explicitly sets
require_hardware=False (intended for disposable CI keys).

Key ACL inspection/provisioning and service-SID ownership are separate
acceptance requirements and are NOT implemented here.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import hashlib
import os
import re
import threading
from typing import Mapping


_NCRYPT_SILENT_FLAG = 0x00000040
_NCRYPT_ECDSA_P256_ALGORITHM = "ECDSA_P256"
_NCRYPT_ALGORITHM_PROPERTY = "Algorithm Name"
_NCRYPT_LENGTH_PROPERTY = "Length"
_NCRYPT_EXPORT_POLICY_PROPERTY = "Export Policy"
_NCRYPT_KEY_USAGE_PROPERTY = "Key Usage"
_NCRYPT_IMPL_TYPE_PROPERTY = "Impl Type"
_NCRYPT_ALLOW_SIGNING_FLAG = 0x00000002
_NCRYPT_IMPL_HARDWARE_FLAG = 0x00000001
_NCRYPT_IMPL_SOFTWARE_FLAG = 0x00000002
_BCRYPT_ECCPUBLIC_BLOB = "EccPublicBlob"
_NTE_BAD_SIGNATURE = 0x80090006
_ECDSA_P256_SIGNATURE_BYTES = 64
_KEY_NAME_RE = re.compile(r"^[A-Za-z0-9._ -]{1,128}$")


class CngError(RuntimeError):
    def __init__(self, operation: str, status: int):
        self.operation = operation
        self.status = status & 0xFFFFFFFF
        super().__init__(f"{operation} failed with SECURITY_STATUS 0x{self.status:08X}")


class CngKeyPolicyError(RuntimeError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class CngEcdsaP256KeyInfo:
    provider_name: str
    key_name: str
    algorithm: str
    key_length_bits: int
    export_policy: int
    key_usage: int
    implementation_type: int
    key_id: str


class _CngApi:
    def __init__(self):
        if os.name != "nt":
            raise OSError("Windows CNG is available only on Windows")
        self.dll = ctypes.WinDLL("ncrypt.dll")
        byte_p = ctypes.POINTER(ctypes.c_ubyte)
        dword_p = ctypes.POINTER(wintypes.DWORD)
        handle_p = ctypes.POINTER(ctypes.c_void_p)

        self.dll.NCryptOpenStorageProvider.argtypes = [
            handle_p, wintypes.LPCWSTR, wintypes.DWORD
        ]
        self.dll.NCryptOpenStorageProvider.restype = ctypes.c_long
        self.dll.NCryptOpenKey.argtypes = [
            ctypes.c_void_p, handle_p, wintypes.LPCWSTR,
            wintypes.DWORD, wintypes.DWORD,
        ]
        self.dll.NCryptOpenKey.restype = ctypes.c_long
        self.dll.NCryptGetProperty.argtypes = [
            ctypes.c_void_p, wintypes.LPCWSTR, byte_p, wintypes.DWORD,
            dword_p, wintypes.DWORD,
        ]
        self.dll.NCryptGetProperty.restype = ctypes.c_long
        self.dll.NCryptExportKey.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, wintypes.LPCWSTR,
            ctypes.c_void_p, byte_p, wintypes.DWORD, dword_p, wintypes.DWORD,
        ]
        self.dll.NCryptExportKey.restype = ctypes.c_long
        self.dll.NCryptSignHash.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, byte_p, wintypes.DWORD,
            byte_p, wintypes.DWORD, dword_p, wintypes.DWORD,
        ]
        self.dll.NCryptSignHash.restype = ctypes.c_long
        self.dll.NCryptVerifySignature.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, byte_p, wintypes.DWORD,
            byte_p, wintypes.DWORD, wintypes.DWORD,
        ]
        self.dll.NCryptVerifySignature.restype = ctypes.c_long
        self.dll.NCryptFreeObject.argtypes = [ctypes.c_void_p]
        self.dll.NCryptFreeObject.restype = ctypes.c_long
        self.dll.NCryptCreatePersistedKey.argtypes = [
            ctypes.c_void_p, handle_p, wintypes.LPCWSTR, wintypes.LPCWSTR,
            wintypes.DWORD, wintypes.DWORD,
        ]
        self.dll.NCryptCreatePersistedKey.restype = ctypes.c_long
        self.dll.NCryptSetProperty.argtypes = [
            ctypes.c_void_p, wintypes.LPCWSTR, byte_p,
            wintypes.DWORD, wintypes.DWORD,
        ]
        self.dll.NCryptSetProperty.restype = ctypes.c_long
        self.dll.NCryptFinalizeKey.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        self.dll.NCryptFinalizeKey.restype = ctypes.c_long
        self.dll.NCryptDeleteKey.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        self.dll.NCryptDeleteKey.restype = ctypes.c_long

    @staticmethod
    def check(status: int, operation: str) -> None:
        code = int(status) & 0xFFFFFFFF
        if code != 0:
            raise CngError(operation, code)

    def open_provider(self, provider_name: str) -> ctypes.c_void_p:
        handle = ctypes.c_void_p()
        status = self.dll.NCryptOpenStorageProvider(
            ctypes.byref(handle), provider_name, 0
        )
        self.check(status, "NCryptOpenStorageProvider")
        if not handle.value:
            raise CngKeyPolicyError("CNG_PROVIDER_HANDLE_MISSING")
        return handle

    def open_key(self, provider: ctypes.c_void_p, key_name: str) -> ctypes.c_void_p:
        handle = ctypes.c_void_p()
        status = self.dll.NCryptOpenKey(
            provider,
            ctypes.byref(handle),
            key_name,
            0,
            _NCRYPT_SILENT_FLAG,
        )
        self.check(status, "NCryptOpenKey")
        if not handle.value:
            raise CngKeyPolicyError("CNG_KEY_HANDLE_MISSING")
        return handle

    def get_dword(self, handle: ctypes.c_void_p, property_name: str) -> int:
        value = wintypes.DWORD()
        returned = wintypes.DWORD()
        output = ctypes.cast(
            ctypes.byref(value), ctypes.POINTER(ctypes.c_ubyte)
        )
        status = self.dll.NCryptGetProperty(
            handle,
            property_name,
            output,
            ctypes.sizeof(value),
            ctypes.byref(returned),
            _NCRYPT_SILENT_FLAG,
        )
        self.check(status, f"NCryptGetProperty:{property_name}")
        if returned.value != ctypes.sizeof(value):
            raise CngKeyPolicyError("CNG_PROPERTY_SIZE_INVALID")
        return int(value.value)

    def get_string(self, handle: ctypes.c_void_p, property_name: str) -> str:
        value = ctypes.create_unicode_buffer(256)
        returned = wintypes.DWORD()
        output = ctypes.cast(
            value, ctypes.POINTER(ctypes.c_ubyte)
        )
        status = self.dll.NCryptGetProperty(
            handle,
            property_name,
            output,
            ctypes.sizeof(value),
            ctypes.byref(returned),
            _NCRYPT_SILENT_FLAG,
        )
        self.check(status, f"NCryptGetProperty:{property_name}")
        if (
            returned.value < ctypes.sizeof(ctypes.c_wchar)
            or returned.value > ctypes.sizeof(value)
            or returned.value % ctypes.sizeof(ctypes.c_wchar) != 0
        ):
            raise CngKeyPolicyError("CNG_STRING_PROPERTY_SIZE_INVALID")
        return value.value

    def export_public_blob(self, key: ctypes.c_void_p) -> bytes:
        required = wintypes.DWORD()
        status = self.dll.NCryptExportKey(
            key,
            None,
            _BCRYPT_ECCPUBLIC_BLOB,
            None,
            None,
            0,
            ctypes.byref(required),
            _NCRYPT_SILENT_FLAG,
        )
        self.check(status, "NCryptExportKey:size")
        if required.value != 72:
            raise CngKeyPolicyError("CNG_ECDSA_P256_PUBLIC_BLOB_SIZE_INVALID")
        buffer = (ctypes.c_ubyte * required.value)()
        returned = wintypes.DWORD()
        status = self.dll.NCryptExportKey(
            key,
            None,
            _BCRYPT_ECCPUBLIC_BLOB,
            None,
            buffer,
            required.value,
            ctypes.byref(returned),
            _NCRYPT_SILENT_FLAG,
        )
        self.check(status, "NCryptExportKey")
        if returned.value != 72:
            raise CngKeyPolicyError("CNG_ECDSA_P256_PUBLIC_BLOB_SIZE_INVALID")
        blob = bytes(buffer[:returned.value])
        magic = int.from_bytes(blob[:4], "little")
        key_bytes = int.from_bytes(blob[4:8], "little")
        if magic != 0x31534345 or key_bytes != 32:
            raise CngKeyPolicyError("CNG_ECDSA_P256_PUBLIC_BLOB_INVALID")
        return blob

    def free_object(self, handle: ctypes.c_void_p, operation: str) -> None:
        if handle is None or not handle.value:
            return
        status = self.dll.NCryptFreeObject(handle)
        self.check(status, operation)

    def create_persisted_key_for_test(
        self, provider: ctypes.c_void_p, key_name: str
    ) -> None:
        """Private test helper; production code must provision keys separately."""
        key = ctypes.c_void_p()
        status = self.dll.NCryptCreatePersistedKey(
            provider,
            ctypes.byref(key),
            _NCRYPT_ECDSA_P256_ALGORITHM,
            key_name,
            0,
            0,
        )
        self.check(status, "NCryptCreatePersistedKey:test")
        try:
            export_policy = wintypes.DWORD(0)
            export_ptr = ctypes.cast(
                ctypes.byref(export_policy), ctypes.POINTER(ctypes.c_ubyte)
            )
            status = self.dll.NCryptSetProperty(
                key, _NCRYPT_EXPORT_POLICY_PROPERTY, export_ptr,
                ctypes.sizeof(export_policy), 0,
            )
            self.check(status, "NCryptSetProperty:Export Policy:test")

            usage = wintypes.DWORD(_NCRYPT_ALLOW_SIGNING_FLAG)
            usage_ptr = ctypes.cast(
                ctypes.byref(usage), ctypes.POINTER(ctypes.c_ubyte)
            )
            status = self.dll.NCryptSetProperty(
                key, _NCRYPT_KEY_USAGE_PROPERTY, usage_ptr,
                ctypes.sizeof(usage), 0,
            )
            self.check(status, "NCryptSetProperty:Key Usage:test")
            status = self.dll.NCryptFinalizeKey(key, 0)
            self.check(status, "NCryptFinalizeKey:test")
        except Exception:
            try:
                self.dll.NCryptDeleteKey(key, 0)
            except Exception:
                pass
            raise
        else:
            self.free_object(key, "NCryptFreeObject:test-key")

    def delete_persisted_key_for_test(
        self, provider: ctypes.c_void_p, key_name: str
    ) -> None:
        key = self.open_key(provider, key_name)
        status = self.dll.NCryptDeleteKey(key, 0)
        self.check(status, "NCryptDeleteKey:test")


class CngEcdsaP256Signer:
    """Open and use one pre-provisioned non-exportable ECDSA-P256 KSP key."""

    def __init__(
        self,
        provider_name: str,
        key_name: str,
        *,
        require_hardware: bool = True,
    ):
        if type(require_hardware) is not bool:
            raise TypeError("require_hardware must be an exact bool")
        if (
            type(provider_name) is not str
            or not provider_name
            or len(provider_name) > 256
            or any(ord(char) < 0x20 for char in provider_name)
        ):
            raise ValueError("provider_name is invalid")
        if type(key_name) is not str or _KEY_NAME_RE.fullmatch(key_name) is None:
            raise ValueError("key_name must be a bounded safe identifier")

        self._api = _CngApi()
        self._provider = None
        self._key = None
        self._lock = threading.RLock()
        self._closed = False
        self.key_id = ""
        self.info = None

        try:
            self._provider = self._api.open_provider(provider_name)
            implementation_type = self._api.get_dword(
                self._provider, _NCRYPT_IMPL_TYPE_PROPERTY
            )
            if require_hardware:
                if not implementation_type & _NCRYPT_IMPL_HARDWARE_FLAG:
                    raise CngKeyPolicyError("CNG_PROVIDER_NOT_HARDWARE_BACKED")
            elif not implementation_type & (
                _NCRYPT_IMPL_HARDWARE_FLAG | _NCRYPT_IMPL_SOFTWARE_FLAG
            ):
                raise CngKeyPolicyError("CNG_PROVIDER_IMPLEMENTATION_UNKNOWN")

            self._key = self._api.open_key(self._provider, key_name)
            algorithm = self._api.get_string(
                self._key, _NCRYPT_ALGORITHM_PROPERTY
            )
            key_length = self._api.get_dword(
                self._key, _NCRYPT_LENGTH_PROPERTY
            )
            export_policy = self._api.get_dword(
                self._key, _NCRYPT_EXPORT_POLICY_PROPERTY
            )
            key_usage = self._api.get_dword(
                self._key, _NCRYPT_KEY_USAGE_PROPERTY
            )

            if algorithm != _NCRYPT_ECDSA_P256_ALGORITHM:
                raise CngKeyPolicyError("CNG_KEY_ALGORITHM_MISMATCH")
            if key_length != 256:
                raise CngKeyPolicyError("CNG_KEY_LENGTH_MISMATCH")
            if export_policy != 0:
                raise CngKeyPolicyError("CNG_PRIVATE_KEY_EXPORT_ALLOWED")
            if key_usage != _NCRYPT_ALLOW_SIGNING_FLAG:
                raise CngKeyPolicyError("CNG_KEY_USAGE_NOT_SIGNING_ONLY")

            public_blob = self._api.export_public_blob(self._key)
            self.key_id = "p256-" + hashlib.sha256(public_blob).hexdigest()[:32]
            self.info = CngEcdsaP256KeyInfo(
                provider_name=provider_name,
                key_name=key_name,
                algorithm=algorithm,
                key_length_bits=key_length,
                export_policy=export_policy,
                key_usage=key_usage,
                implementation_type=implementation_type,
                key_id=self.key_id,
            )
        except Exception:
            self.close()
            raise

    def _ensure_open(self) -> None:
        if self._closed or self._key is None or not self._key.value:
            raise RuntimeError("CNG signer is closed")

    def sign(self, key_id: str, digest: bytes) -> bytes:
        if key_id != self.key_id:
            raise KeyError("CNG signer does not own the requested key_id")
        if type(digest) is not bytes or len(digest) != 32:
            raise ValueError("CNG ECDSA-P256 signer requires a 32-byte SHA-256 digest")
        with self._lock:
            self._ensure_open()
            digest_buffer = (ctypes.c_ubyte * 32).from_buffer_copy(digest)
            required = wintypes.DWORD()
            status = self._api.dll.NCryptSignHash(
                self._key,
                None,
                digest_buffer,
                32,
                None,
                0,
                ctypes.byref(required),
                _NCRYPT_SILENT_FLAG,
            )
            self._api.check(status, "NCryptSignHash:size")
            if required.value != _ECDSA_P256_SIGNATURE_BYTES:
                raise CngKeyPolicyError("CNG_SIGNATURE_SIZE_INVALID")
            signature_buffer = (ctypes.c_ubyte * required.value)()
            returned = wintypes.DWORD()
            status = self._api.dll.NCryptSignHash(
                self._key,
                None,
                digest_buffer,
                32,
                signature_buffer,
                required.value,
                ctypes.byref(returned),
                _NCRYPT_SILENT_FLAG,
            )
            self._api.check(status, "NCryptSignHash")
            if returned.value != _ECDSA_P256_SIGNATURE_BYTES:
                raise CngKeyPolicyError("CNG_SIGNATURE_SIZE_INVALID")
            return bytes(signature_buffer[:returned.value])

    def verify(self, key_id: str, digest: bytes, signature: bytes) -> bool:
        if key_id != self.key_id:
            return False
        if (
            type(digest) is not bytes
            or len(digest) != 32
            or type(signature) is not bytes
            or len(signature) != _ECDSA_P256_SIGNATURE_BYTES
        ):
            return False
        with self._lock:
            self._ensure_open()
            digest_buffer = (ctypes.c_ubyte * 32).from_buffer_copy(digest)
            signature_buffer = (
                ctypes.c_ubyte * len(signature)
            ).from_buffer_copy(signature)
            status = int(
                self._api.dll.NCryptVerifySignature(
                    self._key,
                    None,
                    digest_buffer,
                    32,
                    signature_buffer,
                    len(signature),
                    0,
                )
            ) & 0xFFFFFFFF
            if status == _NTE_BAD_SIGNATURE:
                return False
            self._api.check(status, "NCryptVerifySignature")
            return True

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            key, provider = self._key, self._provider
            self._key = None
            self._provider = None
            self._closed = True
            first_error = None
            if key is not None and key.value:
                try:
                    self._api.free_object(key, "NCryptFreeObject:key")
                except Exception as exc:
                    first_error = exc
            if provider is not None and provider.value:
                try:
                    self._api.free_object(provider, "NCryptFreeObject:provider")
                except Exception as exc:
                    if first_error is None:
                        first_error = exc
            if first_error is not None:
                raise first_error

    def __enter__(self) -> "CngEcdsaP256Signer":
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


class CngEcdsaP256KeyRing:
    """Verifier key ring; only current_key_id may create new signatures."""

    def __init__(
        self,
        keys: Mapping[str, CngEcdsaP256Signer],
        *,
        current_key_id: str,
    ):
        if type(keys) is not dict or not keys:
            raise TypeError("keys must be a non-empty exact dict")
        for key_id, signer in keys.items():
            if (
                type(key_id) is not str
                or type(signer) is not CngEcdsaP256Signer
                or signer.key_id != key_id
            ):
                raise ValueError("CNG key ring mapping does not match signer key IDs")
        if current_key_id not in keys:
            raise ValueError("current_key_id is not present in the key ring")
        self._keys = dict(keys)
        self.current_key_id = current_key_id
        self._closed = False
        self._lock = threading.RLock()

    def sign(self, key_id: str, digest: bytes) -> bytes:
        with self._lock:
            if self._closed:
                raise RuntimeError("CNG key ring is closed")
            if key_id != self.current_key_id:
                raise KeyError("only the current CNG key may sign new records")
            return self._keys[key_id].sign(key_id, digest)

    def verify(self, key_id: str, digest: bytes, signature: bytes) -> bool:
        with self._lock:
            if self._closed:
                raise RuntimeError("CNG key ring is closed")
            signer = self._keys.get(key_id)
            if signer is None:
                return False
            return signer.verify(key_id, digest, signature)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            first_error = None
            for signer in self._keys.values():
                try:
                    signer.close()
                except Exception as exc:
                    if first_error is None:
                        first_error = exc
            if first_error is not None:
                raise first_error
