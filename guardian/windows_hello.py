"""Guardian-side Windows Hello challenge/response verification.

The interactive Windows Hello broker, OS-protected credential store and durable
rate limiter are explicit injected ports. No caller-supplied boolean, UI result,
or password fallback can authorize Guardian. The native signature verifier uses
Windows CNG and accepts only a 2048-bit RSA public-key blob with RSA-PSS/SHA-256.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import secrets
import struct
import threading
import time
from ctypes import wintypes
from dataclasses import dataclass
from enum import Enum
from typing import Protocol

from guardian.contracts import AuthorizationDecision, GuardianSnapshot
from guardian.state import GuardianState


_DOMAIN = b"JARVIS-WINDOWS-HELLO-AUTH\x00v1\x00"
_REQUIRED_DISENGAGE_PHRASE = "DISENGAGE JARVIS"
_MAX_CHALLENGE_TTL_NS = 60_000_000_000
_NONCE_BYTES = 32
_RSA_BITS = 2048
_RSA_MODULUS_BYTES = _RSA_BITS // 8
_RSA_SIGNATURE_BYTES = _RSA_MODULUS_BYTES
_RSA_PUBLIC_MAGIC = 0x31415352  # BCRYPT_RSAPUBLIC_MAGIC ("RSA1")
_BCRYPT_RSA_ALGORITHM = "RSA"
_BCRYPT_RSA_PUBLIC_BLOB = "RSAPUBLICBLOB"
_BCRYPT_PAD_PSS = 0x00000008
_IDENTIFIER_RE = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
_CHALLENGE_ID_RE = re.compile(r"[0-9a-f]{32}\Z")


class WindowsHelloPurpose(Enum):
    RESUME = "RESUME"
    DISENGAGE = "DISENGAGE"


class WindowsHelloError(RuntimeError):
    """Stable fail-closed Windows Hello adapter error."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class WindowsHelloChallenge:
    challenge_id: str
    purpose: WindowsHelloPurpose
    runtime_id: str
    state_epoch: int
    issued_at_monotonic_ns: int
    expires_at_monotonic_ns: int
    nonce: bytes
    recovery_required: bool = False
    request_id: str | None = None
    required_phrase: str | None = None

    def __post_init__(self) -> None:
        if type(self.challenge_id) is not str or not _CHALLENGE_ID_RE.fullmatch(self.challenge_id):
            raise ValueError("challenge_id must be 128-bit lowercase hexadecimal")
        if type(self.purpose) is not WindowsHelloPurpose:
            raise TypeError("purpose must be a WindowsHelloPurpose")
        if type(self.runtime_id) is not str or not _IDENTIFIER_RE.fullmatch(self.runtime_id):
            raise ValueError("runtime_id is invalid")
        if type(self.state_epoch) is not int or not 0 <= self.state_epoch <= 0x7FFFFFFFFFFFFFFF:
            raise ValueError("state_epoch is out of range")
        if type(self.issued_at_monotonic_ns) is not int or self.issued_at_monotonic_ns < 0:
            raise ValueError("issued_at_monotonic_ns is invalid")
        if type(self.expires_at_monotonic_ns) is not int or not (
            self.issued_at_monotonic_ns < self.expires_at_monotonic_ns
            <= self.issued_at_monotonic_ns + _MAX_CHALLENGE_TTL_NS
        ):
            raise ValueError("challenge expiry must be within 60 seconds")
        if type(self.nonce) is not bytes or len(self.nonce) != _NONCE_BYTES:
            raise ValueError("nonce must contain exactly 32 random bytes")
        if type(self.recovery_required) is not bool:
            raise TypeError("recovery_required must be an exact bool")
        if self.purpose is WindowsHelloPurpose.RESUME:
            if self.request_id is not None or self.required_phrase is not None:
                raise ValueError("resume challenges cannot contain disengage confirmation fields")
        else:
            if type(self.request_id) is not str or not _IDENTIFIER_RE.fullmatch(self.request_id):
                raise ValueError("disengage challenge requires a valid request_id")
            if self.required_phrase != _REQUIRED_DISENGAGE_PHRASE:
                raise ValueError("disengage challenge must bind the exact confirmation phrase")
            if self.recovery_required:
                raise ValueError("disengage challenge cannot be a startup-recovery challenge")

    def signing_payload(self) -> bytes:
        """Return deterministic, domain-separated bytes for Windows Hello signing."""
        document = {
            "challenge_id": self.challenge_id,
            "expires_at_monotonic_ns": self.expires_at_monotonic_ns,
            "issued_at_monotonic_ns": self.issued_at_monotonic_ns,
            "nonce": self.nonce.hex(),
            "purpose": self.purpose.value,
            "recovery_required": self.recovery_required,
            "request_id": self.request_id,
            "required_phrase": self.required_phrase,
            "runtime_id": self.runtime_id,
            "state_epoch": self.state_epoch,
            "version": 1,
        }
        encoded = json.dumps(
            document, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
        return _DOMAIN + encoded


@dataclass(frozen=True, slots=True)
class WindowsHelloCredential:
    credential_id: str
    public_key_blob: bytes

    def __post_init__(self) -> None:
        if type(self.credential_id) is not str or not _IDENTIFIER_RE.fullmatch(self.credential_id):
            raise ValueError("credential_id is invalid")
        if type(self.public_key_blob) is not bytes or not self.public_key_blob:
            raise ValueError("public_key_blob must be non-empty bytes")


@dataclass(frozen=True, slots=True)
class WindowsHelloAssertion:
    challenge_id: str
    credential_id: str
    signature: bytes

    def __post_init__(self) -> None:
        if type(self.challenge_id) is not str or not _CHALLENGE_ID_RE.fullmatch(self.challenge_id):
            raise ValueError("assertion challenge_id is invalid")
        if type(self.credential_id) is not str or not _IDENTIFIER_RE.fullmatch(self.credential_id):
            raise ValueError("assertion credential_id is invalid")
        if type(self.signature) is not bytes or len(self.signature) != _RSA_SIGNATURE_BYTES:
            raise ValueError("Windows Hello RSA-2048 signature must be exactly 256 bytes")


class WindowsHelloCredentialStore(Protocol):
    """Guardian-service-only store for the enrolled public credential.

    Production implementation must be protected by the Guardian service DACL,
    integrity-protected and provisioned only through an owner-present enrollment
    ceremony. A normal user-writable file is not an acceptable implementation.
    """

    def load_active_credential(self) -> WindowsHelloCredential:
        ...


class WindowsHelloAssertionBroker(Protocol):
    """Interactive user-session AppContainer broker; never run in Session 0.

    It must show the signed purpose/runtime context, require exact typed phrase
    entry when requested, call the Windows Hello key-signing API, and return
    only the signature. The pipe endpoint must be ACL-bound to the provisioned
    broker AppContainer identity and independently verified by Guardian.
    """

    def request_signature(
        self,
        challenge: WindowsHelloChallenge,
        *,
        signing_payload: bytes,
        required_phrase: str | None,
        deadline_monotonic_ns: int,
    ) -> WindowsHelloAssertion:
        ...


class WindowsHelloAttemptGuard(Protocol):
    """Durable, atomic, cross-process rate limiter.

    begin_attempt() must persist the attempt before any UI prompt and return
    the exact bool True only when permitted. Failures remain counted. Success
    may clear the failure window only after the signature is verified.
    """

    def begin_attempt(self) -> bool:
        ...

    def record_success(self) -> None:
        ...


class WindowsHelloSignatureVerifier(Protocol):
    def verify(self, public_key_blob: bytes, message: bytes, signature: bytes) -> bool:
        ...


class BoundedWindowsHelloChallengeStore:
    """Process-local, one-use challenge ledger; restart invalidates its entries."""

    def __init__(self, *, max_pending: int = 16, clock_ns=time.monotonic_ns) -> None:
        if type(max_pending) is not int or not 1 <= max_pending <= 128:
            raise ValueError("max_pending must be between 1 and 128")
        self._max_pending = max_pending
        self._clock_ns = clock_ns
        self._lock = threading.Lock()
        self._pending: dict[str, WindowsHelloChallenge] = {}

    def issue(self, challenge: WindowsHelloChallenge) -> bool:
        if type(challenge) is not WindowsHelloChallenge:
            raise TypeError("challenge must be a WindowsHelloChallenge")
        now = self._clock_ns()
        with self._lock:
            self._pending = {
                key: item for key, item in self._pending.items()
                if item.expires_at_monotonic_ns > now
            }
            if challenge.challenge_id in self._pending or len(self._pending) >= self._max_pending:
                return False
            self._pending[challenge.challenge_id] = challenge
            return True

    def consume(self, challenge_id: str) -> WindowsHelloChallenge | None:
        if type(challenge_id) is not str or not _CHALLENGE_ID_RE.fullmatch(challenge_id):
            return None
        now = self._clock_ns()
        with self._lock:
            challenge = self._pending.pop(challenge_id, None)
        if challenge is None or now >= challenge.expires_at_monotonic_ns:
            return None
        return challenge

    def discard(self, challenge_id: str) -> None:
        if type(challenge_id) is not str:
            return
        with self._lock:
            self._pending.pop(challenge_id, None)


class _BCRYPT_PSS_PADDING_INFO(ctypes.Structure):
    _fields_ = [("pszAlgId", wintypes.LPCWSTR), ("cbSalt", wintypes.ULONG)]


def validate_windows_hello_rsa_public_blob(public_key_blob: bytes) -> None:
    """Validate the exact CNG RSA-2048 public-blob shape before native import."""
    if type(public_key_blob) is not bytes or len(public_key_blob) != 24 + 3 + _RSA_MODULUS_BYTES:
        raise ValueError("invalid CNG RSA public blob length")
    magic, bits, exponent_size, modulus_size, prime1_size, prime2_size = struct.unpack_from(
        "<6I", public_key_blob, 0
    )
    if (
        magic != _RSA_PUBLIC_MAGIC
        or bits != _RSA_BITS
        or exponent_size != 3
        or modulus_size != _RSA_MODULUS_BYTES
        or prime1_size != 0
        or prime2_size != 0
    ):
        raise ValueError("unsupported CNG RSA public blob parameters")
    exponent = public_key_blob[24:27]
    modulus = public_key_blob[27:]
    if exponent != b"\x01\x00\x01":
        raise ValueError("Windows Hello RSA exponent must be 65537")
    if not (modulus[0] & 0x80) or not (modulus[-1] & 1):
        raise ValueError("RSA modulus must be a full-width odd 2048-bit value")


class WindowsCngRsaPssSha256Verifier:
    """Verify Windows Hello KeyCredential RSA-PSS/SHA-256 signatures with CNG."""

    def verify(self, public_key_blob: bytes, message: bytes, signature: bytes) -> bool:
        if os.name != "nt":
            raise WindowsHelloError("WINDOWS_CNG_UNAVAILABLE")
        if type(message) is not bytes or not message:
            return False
        if type(signature) is not bytes or len(signature) != _RSA_SIGNATURE_BYTES:
            return False
        try:
            validate_windows_hello_rsa_public_blob(public_key_blob)
        except (TypeError, ValueError):
            return False

        bcrypt = ctypes.WinDLL("bcrypt.dll", use_last_error=True)
        bcrypt.BCryptOpenAlgorithmProvider.argtypes = [
            ctypes.POINTER(ctypes.c_void_p), wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.ULONG
        ]
        bcrypt.BCryptOpenAlgorithmProvider.restype = ctypes.c_long
        bcrypt.BCryptImportKeyPair.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, wintypes.LPCWSTR,
            ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p,
            wintypes.ULONG, wintypes.ULONG,
        ]
        bcrypt.BCryptImportKeyPair.restype = ctypes.c_long
        bcrypt.BCryptVerifySignature.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, wintypes.ULONG,
            ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG,
        ]
        bcrypt.BCryptVerifySignature.restype = ctypes.c_long
        bcrypt.BCryptDestroyKey.argtypes = [ctypes.c_void_p]
        bcrypt.BCryptDestroyKey.restype = ctypes.c_long
        bcrypt.BCryptCloseAlgorithmProvider.argtypes = [ctypes.c_void_p, wintypes.ULONG]
        bcrypt.BCryptCloseAlgorithmProvider.restype = ctypes.c_long

        algorithm = ctypes.c_void_p()
        key = ctypes.c_void_p()
        blob_buffer = ctypes.create_string_buffer(public_key_blob)
        digest_buffer = ctypes.create_string_buffer(hashlib.sha256(message).digest())
        signature_buffer = ctypes.create_string_buffer(signature)
        padding = _BCRYPT_PSS_PADDING_INFO("SHA256", 32)
        try:
            status = bcrypt.BCryptOpenAlgorithmProvider(
                ctypes.byref(algorithm), _BCRYPT_RSA_ALGORITHM, None, 0
            )
            if status != 0:
                return False
            status = bcrypt.BCryptImportKeyPair(
                algorithm, None, _BCRYPT_RSA_PUBLIC_BLOB, ctypes.byref(key),
                blob_buffer, len(public_key_blob), 0,
            )
            if status != 0:
                return False
            status = bcrypt.BCryptVerifySignature(
                key, ctypes.byref(padding), digest_buffer, 32,
                signature_buffer, len(signature), _BCRYPT_PAD_PSS,
            )
            return status == 0
        except Exception:
            return False
        finally:
            if key:
                bcrypt.BCryptDestroyKey(key)
            if algorithm:
                bcrypt.BCryptCloseAlgorithmProvider(algorithm, 0)


class WindowsHelloHumanAuthorizationProvider:
    """Guardian-side challenge verifier for normal RESUME and DISENGAGE."""

    _authorization_lock = threading.Lock()

    def __init__(
        self,
        *,
        credential_store: WindowsHelloCredentialStore,
        assertion_broker: WindowsHelloAssertionBroker,
        attempt_guard: WindowsHelloAttemptGuard,
        signature_verifier: WindowsHelloSignatureVerifier | None = None,
        challenge_store: BoundedWindowsHelloChallengeStore | None = None,
        clock_ns=time.monotonic_ns,
        random_bytes=secrets.token_bytes,
    ) -> None:
        self._credential_store = credential_store
        self._assertion_broker = assertion_broker
        self._attempt_guard = attempt_guard
        self._signature_verifier = signature_verifier or WindowsCngRsaPssSha256Verifier()
        self._clock_ns = clock_ns
        self._random_bytes = random_bytes
        self._challenge_store = challenge_store or BoundedWindowsHelloChallengeStore(
            clock_ns=clock_ns
        )

    def verify_resume(
        self, snapshot: GuardianSnapshot, *, recovery_required: bool
    ) -> AuthorizationDecision:
        if (
            type(snapshot) is not GuardianSnapshot
            or snapshot.state is not GuardianState.FROZEN
            or type(recovery_required) is not bool
            or recovery_required is not snapshot.startup_recovery_required
            or type(snapshot.runtime_id) is not str
            or snapshot.interrupted_shutdown
        ):
            return AuthorizationDecision.DENIED
        return self._authorize(
            snapshot,
            purpose=WindowsHelloPurpose.RESUME,
            recovery_required=recovery_required,
            request_id=None,
            required_phrase=None,
        )

    def confirm_disengage(
        self, snapshot: GuardianSnapshot, *, request_id: str
    ) -> AuthorizationDecision:
        if (
            type(snapshot) is not GuardianSnapshot
            or snapshot.state not in (GuardianState.RUNNING, GuardianState.FROZEN)
            or type(request_id) is not str
            or not _IDENTIFIER_RE.fullmatch(request_id)
            or type(snapshot.runtime_id) is not str
            or snapshot.interrupted_shutdown
        ):
            return AuthorizationDecision.DENIED
        return self._authorize(
            snapshot,
            purpose=WindowsHelloPurpose.DISENGAGE,
            recovery_required=False,
            request_id=request_id,
            required_phrase=_REQUIRED_DISENGAGE_PHRASE,
        )

    def _authorize(
        self,
        snapshot: GuardianSnapshot,
        *,
        purpose: WindowsHelloPurpose,
        recovery_required: bool,
        request_id: str | None,
        required_phrase: str | None,
    ) -> AuthorizationDecision:
        if not WindowsHelloHumanAuthorizationProvider._authorization_lock.acquire(blocking=False):
            return AuthorizationDecision.DENIED
        challenge: WindowsHelloChallenge | None = None
        try:
            if self._attempt_guard.begin_attempt() is not True:
                return AuthorizationDecision.DENIED
            credential = self._credential_store.load_active_credential()
            if type(credential) is not WindowsHelloCredential:
                return AuthorizationDecision.DENIED

            issued = self._clock_ns()
            challenge = WindowsHelloChallenge(
                challenge_id=secrets.token_hex(16),
                purpose=purpose,
                runtime_id=snapshot.runtime_id,
                state_epoch=snapshot.epoch,
                issued_at_monotonic_ns=issued,
                expires_at_monotonic_ns=issued + _MAX_CHALLENGE_TTL_NS,
                nonce=self._random_bytes(_NONCE_BYTES),
                recovery_required=recovery_required,
                request_id=request_id,
                required_phrase=required_phrase,
            )
            if not self._challenge_store.issue(challenge):
                return AuthorizationDecision.DENIED

            payload = challenge.signing_payload()
            assertion = self._assertion_broker.request_signature(
                challenge,
                signing_payload=payload,
                required_phrase=required_phrase,
                deadline_monotonic_ns=challenge.expires_at_monotonic_ns,
            )
            consumed = self._challenge_store.consume(challenge.challenge_id)
            if consumed != challenge or self._clock_ns() >= challenge.expires_at_monotonic_ns:
                return AuthorizationDecision.DENIED
            if type(assertion) is not WindowsHelloAssertion:
                return AuthorizationDecision.DENIED
            if (
                assertion.challenge_id != challenge.challenge_id
                or assertion.credential_id != credential.credential_id
            ):
                return AuthorizationDecision.DENIED
            if self._signature_verifier.verify(
                credential.public_key_blob, payload, assertion.signature
            ) is not True:
                return AuthorizationDecision.DENIED
            self._attempt_guard.record_success()
            return AuthorizationDecision.APPROVED
        except Exception:
            return AuthorizationDecision.DENIED
        finally:
            if challenge is not None:
                self._challenge_store.discard(challenge.challenge_id)
            WindowsHelloHumanAuthorizationProvider._authorization_lock.release()
