"""High-level Windows CNG ECDSA-P256 signer for Guardian authenticated records.

All native NCrypt/ctypes calls are centralized in guardian.windows_identity.
This module owns only key policy, key identity and signer/key-ring behavior.

The signer opens an existing persisted KSP key. It never provisions, deletes,
exports or changes a key. By default it requires a hardware-backed provider;
software KSP is accepted only when a caller explicitly sets
require_hardware=False (intended for disposable CI keys).

When hardware mode is used, the key DACL must be protected and grant access
only to the provisioned Guardian service SID and an explicitly configured
maintenance SID. The adapter verifies owner/principal structure only; it does
not prove provider-specific access-mask semantics or provision the key/ACL.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
import threading
from typing import Mapping

from guardian.windows_identity import WindowsCngApi


_NCRYPT_ECDSA_P256_ALGORITHM = "ECDSA_P256"
_NCRYPT_ALLOW_SIGNING_FLAG = 0x00000002
_NCRYPT_IMPL_HARDWARE_FLAG = 0x00000001
_NCRYPT_IMPL_SOFTWARE_FLAG = 0x00000002
_KEY_NAME_RE = re.compile(r"^[A-Za-z0-9._ -]{1,128}$")
_SERVICE_SID_RE = re.compile(r"^S-1-5-80-(?:[0-9]+-){4}[0-9]+$")
_SID_RE = re.compile(r"^S-1-(?:[0-9]+-){1,14}[0-9]+$")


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
    key_acl_principals_verified: bool


def validate_guardian_key_acl(
    owner_sid: str,
    allowed_sids: tuple[str, ...],
    dacl_protected: bool,
    ace_count: int,
    guardian_service_sid: str,
    maintenance_sid: str,
) -> None:
    if type(guardian_service_sid) is not str or _SERVICE_SID_RE.fullmatch(guardian_service_sid) is None:
        raise CngKeyPolicyError("CNG_GUARDIAN_SERVICE_SID_INVALID")
    if type(maintenance_sid) is not str or _SID_RE.fullmatch(maintenance_sid) is None:
        raise CngKeyPolicyError("CNG_MAINTENANCE_SID_INVALID")
    if maintenance_sid == guardian_service_sid:
        raise CngKeyPolicyError("CNG_MAINTENANCE_SID_MUST_BE_DISTINCT")
    expected = {guardian_service_sid, maintenance_sid}
    if type(owner_sid) is not str or owner_sid not in expected:
        raise CngKeyPolicyError("CNG_KEY_OWNER_UNTRUSTED")
    if type(dacl_protected) is not bool or not dacl_protected:
        raise CngKeyPolicyError("CNG_KEY_DACL_NOT_PROTECTED")
    if (
        type(allowed_sids) is not tuple
        or len(allowed_sids) != 2
        or any(type(sid) is not str for sid in allowed_sids)
        or set(allowed_sids) != expected
    ):
        raise CngKeyPolicyError("CNG_KEY_DACL_PRINCIPALS_UNEXPECTED")
    if type(ace_count) is not int or ace_count != 2:
        raise CngKeyPolicyError("CNG_KEY_DACL_ACE_COUNT_INVALID")


class CngEcdsaP256Signer:
    """Open and use one pre-provisioned non-exportable ECDSA-P256 KSP key."""

    def __init__(
        self,
        provider_name: str,
        key_name: str,
        *,
        require_hardware: bool = True,
        guardian_service_sid: str | None = None,
        maintenance_sid: str | None = None,
        require_acl: bool | None = None,
    ):
        if type(require_hardware) is not bool:
            raise TypeError("require_hardware must be an exact bool")
        if require_acl is None:
            require_acl = require_hardware
        if type(require_acl) is not bool:
            raise TypeError("require_acl must be an exact bool or None")
        if require_hardware and not require_acl:
            raise CngKeyPolicyError("CNG_KEY_ACL_REQUIRED_FOR_HARDWARE_MODE")
        if require_acl and (
            type(guardian_service_sid) is not str
            or _SERVICE_SID_RE.fullmatch(guardian_service_sid) is None
        ):
            raise CngKeyPolicyError("CNG_GUARDIAN_SERVICE_SID_REQUIRED")
        if require_acl and (
            type(maintenance_sid) is not str
            or _SID_RE.fullmatch(maintenance_sid) is None
        ):
            raise CngKeyPolicyError("CNG_MAINTENANCE_SID_REQUIRED")
        if require_acl and maintenance_sid == guardian_service_sid:
            raise CngKeyPolicyError("CNG_MAINTENANCE_SID_MUST_BE_DISTINCT")
        if (
            type(provider_name) is not str
            or not provider_name
            or len(provider_name) > 256
            or any(ord(char) < 0x20 for char in provider_name)
        ):
            raise ValueError("provider_name is invalid")
        if type(key_name) is not str or _KEY_NAME_RE.fullmatch(key_name) is None:
            raise ValueError("key_name must be a bounded safe identifier")

        self._api = WindowsCngApi()
        self._provider: int | None = None
        self._key: int | None = None
        self._lock = threading.RLock()
        self._closed = False
        self.key_id = ""
        self.info: CngEcdsaP256KeyInfo | None = None

        try:
            self._provider = self._api.open_provider(provider_name)
            implementation_type = self._api.get_dword(
                self._provider, "Impl Type"
            )
            if require_hardware:
                if not implementation_type & _NCRYPT_IMPL_HARDWARE_FLAG:
                    raise CngKeyPolicyError("CNG_PROVIDER_NOT_HARDWARE_BACKED")
            elif not implementation_type & (
                _NCRYPT_IMPL_HARDWARE_FLAG | _NCRYPT_IMPL_SOFTWARE_FLAG
            ):
                raise CngKeyPolicyError("CNG_PROVIDER_IMPLEMENTATION_UNKNOWN")

            self._key = self._api.open_key(self._provider, key_name)
            algorithm = self._api.get_string(self._key, "Algorithm Name")
            key_length = self._api.get_dword(self._key, "Length")
            export_policy = self._api.get_dword(self._key, "Export Policy")
            key_usage = self._api.get_dword(self._key, "Key Usage")

            if algorithm != _NCRYPT_ECDSA_P256_ALGORITHM:
                raise CngKeyPolicyError("CNG_KEY_ALGORITHM_MISMATCH")
            if key_length != 256:
                raise CngKeyPolicyError("CNG_KEY_LENGTH_MISMATCH")
            if export_policy != 0:
                raise CngKeyPolicyError("CNG_PRIVATE_KEY_EXPORT_ALLOWED")
            if key_usage != _NCRYPT_ALLOW_SIGNING_FLAG:
                raise CngKeyPolicyError("CNG_KEY_USAGE_NOT_SIGNING_ONLY")

            key_acl_principals_verified = False
            if require_acl:
                try:
                    descriptor = self._api.get_key_security_descriptor(
                        self._provider, self._key
                    )
                    owner_sid, allowed_sids, dacl_protected, ace_count = (
                        self._api.inspect_security_descriptor(descriptor)
                    )
                except Exception as exc:
                    raise CngKeyPolicyError("CNG_KEY_ACL_UNVERIFIABLE") from exc
                validate_guardian_key_acl(
                    owner_sid,
                    allowed_sids,
                    dacl_protected,
                    ace_count,
                    guardian_service_sid,
                    maintenance_sid,
                )
                key_acl_principals_verified = True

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
                key_acl_principals_verified=key_acl_principals_verified,
            )
        except Exception:
            self.close()
            raise

    def _ensure_open(self) -> None:
        if self._closed or self._key is None or self._key <= 0:
            raise RuntimeError("CNG signer is closed")

    def sign(self, key_id: str, digest: bytes) -> bytes:
        if key_id != self.key_id:
            raise KeyError("CNG signer does not own the requested key_id")
        if type(digest) is not bytes or len(digest) != 32:
            raise ValueError("CNG ECDSA-P256 signer requires a 32-byte SHA-256 digest")
        with self._lock:
            self._ensure_open()
            return self._api.sign_hash(self._key, digest)

    def verify(self, key_id: str, digest: bytes, signature: bytes) -> bool:
        if key_id != self.key_id:
            return False
        if (
            type(digest) is not bytes
            or len(digest) != 32
            or type(signature) is not bytes
            or len(signature) != 64
        ):
            return False
        with self._lock:
            self._ensure_open()
            return self._api.verify_hash(self._key, digest, signature)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            key, provider = self._key, self._provider
            self._key = None
            self._provider = None
            self._closed = True
            first_error = None
            if key is not None:
                try:
                    self._api.free_object(key, "NCryptFreeObject:key")
                except Exception as exc:
                    first_error = exc
            if provider is not None:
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
