"""Master recovery password hashing and fail-closed verifier adapter.

This module never persists credentials itself. Production must inject a
protected OS-backed credential store and a durable, atomic attempt guard.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import threading
from typing import Protocol

from guardian.contracts import AuthorizationDecision, GuardianSnapshot


_PREFIX = "scrypt-v1"
_N = 1 << 15
_R = 8
_P = 1
_DKLEN = 32
_SALT_BYTES = 16
_MAX_PASSWORD_CHARS = 1024
_RECORD_RE = re.compile(
    r"^scrypt-v1\$([A-Za-z0-9_-]{22})\$([A-Za-z0-9_-]{43})$"
)


class ProtectedRecoveryCredentialStore(Protocol):
    """Must protect the encoded salted hash with OS-backed ACL/key custody."""

    def load_recovery_credential(self) -> str:
        ...


class DurableRecoveryAttemptGuard(Protocol):
    """Must atomically persist lockout state across restarts and concurrent calls."""

    def begin_attempt(self) -> bool:
        """Reserve an attempt; return False when locked out or throttled."""
        ...

    def record_success(self) -> None:
        """Clear failure state after a verified password, durably and atomically."""
        ...


class ScryptRecoveryPassword:
    """Fixed-parameter scrypt password record; plaintext is never retained."""

    @staticmethod
    def _password_bytes(password: object) -> bytes:
        if type(password) is not str or not 16 <= len(password) <= _MAX_PASSWORD_CHARS:
            raise ValueError("master recovery password must be 16 to 1024 characters")
        try:
            encoded = password.encode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise ValueError("master recovery password is not valid UTF-8") from exc
        if not encoded or len(encoded) > 4096:
            raise ValueError("master recovery password encoding is too large")
        return encoded

    @classmethod
    def create_record(cls, password: str) -> str:
        """Create a versioned salted hash record for protected persistent storage."""
        secret = cls._password_bytes(password)
        salt = secrets.token_bytes(_SALT_BYTES)
        digest = hashlib.scrypt(
            secret, salt=salt, n=_N, r=_R, p=_P, dklen=_DKLEN, maxmem=64 * 1024 * 1024
        )
        return (
            f"{_PREFIX}$"
            f"{base64.urlsafe_b64encode(salt).decode('ascii').rstrip('=')}$"
            f"{base64.urlsafe_b64encode(digest).decode('ascii').rstrip('=')}"
        )

    @classmethod
    def verify(cls, password: str, encoded_record: str) -> bool:
        """Verify in constant time; malformed records and bad inputs fail closed."""
        try:
            secret = cls._password_bytes(password)
            if type(encoded_record) is not str or len(encoded_record) > 256:
                return False
            match = _RECORD_RE.fullmatch(encoded_record)
            if match is None:
                return False
            salt_text, digest_text = match.groups()
            salt = base64.urlsafe_b64decode(salt_text + "==")
            expected = base64.urlsafe_b64decode(digest_text + "=")
            if len(salt) != _SALT_BYTES or len(expected) != _DKLEN:
                return False
            actual = hashlib.scrypt(
                secret, salt=salt, n=_N, r=_R, p=_P, dklen=_DKLEN,
                maxmem=64 * 1024 * 1024,
            )
            return hmac.compare_digest(actual, expected)
        except (ValueError, TypeError, UnicodeError, MemoryError):
            return False


class ScryptMasterRecoveryVerifier:
    """Human-auth adapter for a protected credential store and durable lockout.

    The store must be ACL-protected for the Guardian service identity. The
    attempt guard must enforce a persistent cooldown/lockout atomically. This
    class deliberately has no insecure file/SQLite fallback.
    """

    # Shared across verifier instances in this process. Cross-process control
    # still belongs to the injected durable attempt guard.
    _verification_lock = threading.Lock()

    def __init__(
        self,
        *,
        credential_store: ProtectedRecoveryCredentialStore,
        attempt_guard: DurableRecoveryAttemptGuard,
    ) -> None:
        self._credential_store = credential_store
        self._attempt_guard = attempt_guard

    def verify_disengaged_recovery(
        self, snapshot: GuardianSnapshot, *, master_password: str
    ) -> AuthorizationDecision:
        if type(snapshot) is not GuardianSnapshot:
            return AuthorizationDecision.DENIED
        if snapshot.state.value != "DISENGAGED":
            return AuthorizationDecision.DENIED
        if type(master_password) is not str:
            return AuthorizationDecision.DENIED
        # A durable cross-process attempt guard is still mandatory. This local
        # gate additionally prevents the process from running many
        # memory-hard scrypt computations concurrently and exhausting Guardian.
        if not ScryptMasterRecoveryVerifier._verification_lock.acquire(blocking=False):
            return AuthorizationDecision.DENIED
        try:
            if self._attempt_guard.begin_attempt() is not True:
                return AuthorizationDecision.DENIED
            record = self._credential_store.load_recovery_credential()
            if not ScryptRecoveryPassword.verify(master_password, record):
                return AuthorizationDecision.DENIED
            self._attempt_guard.record_success()
            return AuthorizationDecision.APPROVED
        except Exception:
            return AuthorizationDecision.DENIED
        finally:
            ScryptMasterRecoveryVerifier._verification_lock.release()


class NormalHumanAuthorizationProvider(Protocol):
    """Existing UI/provider for normal resume and deliberate disengage confirmation."""

    def verify_resume(self, snapshot: GuardianSnapshot, *, recovery_required: bool) -> AuthorizationDecision:
        ...

    def confirm_disengage(self, snapshot: GuardianSnapshot, *, request_id: str) -> AuthorizationDecision:
        ...


class CompositeHumanAuthorizationVerifier:
    """Wires ordinary human auth and the separate master recovery verifier."""

    def __init__(
        self,
        *,
        normal_authorization: NormalHumanAuthorizationProvider,
        recovery_authorization: ScryptMasterRecoveryVerifier,
    ) -> None:
        self._normal = normal_authorization
        self._recovery = recovery_authorization

    def verify_resume(
        self, snapshot: GuardianSnapshot, *, recovery_required: bool
    ) -> AuthorizationDecision:
        return self._normal.verify_resume(
            snapshot, recovery_required=recovery_required
        )

    def confirm_disengage(
        self, snapshot: GuardianSnapshot, *, request_id: str
    ) -> AuthorizationDecision:
        return self._normal.confirm_disengage(snapshot, request_id=request_id)

    def verify_disengaged_recovery(
        self, snapshot: GuardianSnapshot, *, master_password: str
    ) -> AuthorizationDecision:
        return self._recovery.verify_disengaged_recovery(
            snapshot, master_password=master_password
        )
