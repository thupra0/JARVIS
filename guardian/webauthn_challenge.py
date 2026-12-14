"""Fail-closed, in-memory WebAuthn transition challenge ledger.

This module implements only Guardian-owned challenge lifecycle and binding.
It does not call the Windows WebAuthn API, parse assertions, verify signatures,
provision credentials, or provide a trusted display. Production transitions
must remain disabled until those independent adapters and Windows 11 acceptance
requirements are complete.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import secrets
import threading
import time
import unicodedata
from collections import deque
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Protocol

from guardian.contracts import GuardianSnapshot
from guardian.state import GuardianState


_DOMAIN = b"JARVIS-WEBAUTHN-TRANSITION-V1\x00"
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_MAX_ASSERTION_BYTES = 64 * 1024
_MAX_SUMMARY_CHARS = 512
_CHALLENGE_BYTES = 32


class WebAuthnPurpose(str, Enum):
    RESUME = "RESUME"
    DISENGAGE = "DISENGAGE"


class WebAuthnChallengeError(RuntimeError):
    """Stable, non-secret challenge lifecycle failure."""


class WebAuthnRateLimitedError(WebAuthnChallengeError):
    """Assertion verification is temporarily rate-limited."""


@dataclass(frozen=True, slots=True)
class WebAuthnChallengeRequest:
    challenge: str
    purpose: WebAuthnPurpose
    runtime_id: str
    epoch: int
    revision: int
    request_id: str | None
    state: GuardianState
    confirmation_summary: str
    confirmation_digest: bytes
    expires_in_seconds: int


@dataclass(frozen=True, slots=True)
class WebAuthnApproval:
    """A verified, one-use assertion result bound to one exact Guardian snapshot."""

    purpose: WebAuthnPurpose
    runtime_id: str
    epoch: int
    revision: int
    request_id: str | None
    confirmation_digest: bytes


@dataclass(slots=True)
class _PendingChallenge:
    request: WebAuthnChallengeRequest
    expires_at: float
    verifying: bool = False


class WebAuthnAssertionVerifier(Protocol):
    def verify(
        self,
        assertion: bytes,
        *,
        challenge: str,
        rp_id: str,
        allowed_origins: tuple[str, ...],
        require_user_verification: bool,
    ) -> bool:
        """Verify assertion signature, RP ID, origin, credential, UP and UV."""
        ...


SnapshotProvider = Callable[[], GuardianSnapshot]


def _validate_summary(value: object) -> str:
    if type(value) is not str or not 1 <= len(value) <= _MAX_SUMMARY_CHARS:
        raise ValueError("confirmation_summary must be 1..512 characters")
    if any(unicodedata.category(char).startswith("C") for char in value):
        raise ValueError("confirmation_summary contains control or format characters")
    if unicodedata.normalize("NFC", value) != value:
        raise ValueError("confirmation_summary must already be NFC-normalized")
    return value


def _snapshot_matches(
    snapshot: object, request: WebAuthnChallengeRequest
) -> bool:
    if type(snapshot) is not GuardianSnapshot:
        return False
    if (
        snapshot.runtime_id != request.runtime_id
        or snapshot.epoch != request.epoch
        or snapshot.revision != request.revision
        or snapshot.state is not request.state
    ):
        return False
    if request.purpose is WebAuthnPurpose.RESUME:
        return (
            snapshot.state is GuardianState.FROZEN
            and not snapshot.action_gate_open
            and not snapshot.interrupted_shutdown
        )
    if request.purpose is WebAuthnPurpose.DISENGAGE:
        return (
            snapshot.state is GuardianState.RUNNING
            and snapshot.action_gate_open
            and not snapshot.interrupted_shutdown
        )
    return False


class GuardianWebAuthnChallengeLedger:
    """Thread-safe one-use challenge manager; intentionally not a verifier.

    At most one challenge may be outstanding per purpose. Challenges expire
    after 60 seconds, are bound to runtime/epoch/revision/state/request/digest,
    and are consumed only after an injected verifier accepts the assertion.
    Five invalid assertions in a rolling 60-second window trigger a 60-second
    cooldown. All pending challenges are process-local and disappear on restart.
    """

    def __init__(
        self,
        *,
        rp_id: str,
        allowed_origins: tuple[str, ...],
        clock: Callable[[], float] = time.monotonic,
        challenge_lifetime_seconds: int = 60,
        invalid_attempt_limit: int = 5,
        invalid_attempt_window_seconds: int = 60,
        cooldown_seconds: int = 60,
    ) -> None:
        if type(rp_id) is not str or not 1 <= len(rp_id) <= 253 or any(
            char.isspace() or ord(char) < 0x21 for char in rp_id
        ):
            raise ValueError("rp_id must be a bounded non-whitespace identifier")
        if (
            type(allowed_origins) is not tuple
            or not allowed_origins
            or len(allowed_origins) > 8
            or any(
                type(origin) is not str
                or not 1 <= len(origin) <= 512
                or any(unicodedata.category(char).startswith("C") for char in origin)
                for origin in allowed_origins
            )
            or len(set(allowed_origins)) != len(allowed_origins)
        ):
            raise ValueError("allowed_origins must be a bounded tuple of unique exact origins")
        if not callable(clock):
            raise ValueError("clock must be callable")
        if type(challenge_lifetime_seconds) is not int or challenge_lifetime_seconds != 60:
            raise ValueError("challenge lifetime is fixed at 60 seconds by Guardian policy")
        if type(invalid_attempt_limit) is not int or invalid_attempt_limit != 5:
            raise ValueError("invalid attempt limit is fixed at five by Guardian policy")
        if type(invalid_attempt_window_seconds) is not int or invalid_attempt_window_seconds != 60:
            raise ValueError("invalid attempt window is fixed at 60 seconds by Guardian policy")
        if type(cooldown_seconds) is not int or cooldown_seconds != 60:
            raise ValueError("cooldown is fixed at 60 seconds by Guardian policy")

        self._rp_id = rp_id
        self._allowed_origins = allowed_origins
        self._clock = clock
        self._lifetime = challenge_lifetime_seconds
        self._attempt_limit = invalid_attempt_limit
        self._attempt_window = invalid_attempt_window_seconds
        self._cooldown_seconds = cooldown_seconds
        self._lock = threading.RLock()
        self._pending: dict[str, _PendingChallenge] = {}
        self._by_purpose: dict[WebAuthnPurpose, str] = {}
        self._invalid_attempts: deque[float] = deque()
        self._cooldown_until: float | None = None
        self._last_now: float | None = None

    @property
    def outstanding_count(self) -> int:
        with self._lock:
            self._prune_expired_locked(self._now())
            return len(self._pending)

    @property
    def is_rate_limited(self) -> bool:
        with self._lock:
            now = self._now()
            self._refresh_rate_limit_locked(now)
            return self._cooldown_until is not None and now < self._cooldown_until

    def issue(
        self,
        snapshot: GuardianSnapshot,
        *,
        purpose: WebAuthnPurpose,
        confirmation_summary: str,
        request_id: str | None = None,
    ) -> WebAuthnChallengeRequest:
        if type(snapshot) is not GuardianSnapshot:
            raise ValueError("snapshot must be a GuardianSnapshot")
        if type(purpose) is not WebAuthnPurpose:
            raise ValueError("purpose must be an exact WebAuthnPurpose")
        summary = _validate_summary(confirmation_summary)
        if purpose is WebAuthnPurpose.RESUME:
            if (
                snapshot.state is not GuardianState.FROZEN
                or snapshot.action_gate_open
                or snapshot.interrupted_shutdown
            ):
                raise WebAuthnChallengeError(
                    "RESUME challenge requires a closed, non-interrupted FROZEN snapshot"
                )
            if request_id is not None:
                raise ValueError("RESUME challenge does not accept a caller request_id")
        elif purpose is WebAuthnPurpose.DISENGAGE:
            if (
                snapshot.state is not GuardianState.RUNNING
                or not snapshot.action_gate_open
                or snapshot.interrupted_shutdown
            ):
                raise WebAuthnChallengeError(
                    "DISENGAGE challenge requires a non-interrupted open RUNNING snapshot"
                )
            if type(request_id) is not str or _REQUEST_ID_RE.fullmatch(request_id) is None:
                raise ValueError("DISENGAGE challenge requires a bounded request_id")

        now = self._now()
        with self._lock:
            self._refresh_rate_limit_locked(now)
            if self._cooldown_until is not None and now < self._cooldown_until:
                raise WebAuthnRateLimitedError("WebAuthn assertion verification is cooling down")

            existing_id = self._by_purpose.get(purpose)
            if existing_id is not None:
                existing = self._pending.get(existing_id)
                if existing is not None and now < existing.expires_at:
                    raise WebAuthnChallengeError("a challenge for this transition is already outstanding")
                self._remove_locked(existing_id)

            binding = {
                "purpose": purpose.value,
                "runtime_id": snapshot.runtime_id,
                "epoch": snapshot.epoch,
                "revision": snapshot.revision,
                "state": snapshot.state.value,
                "request_id": request_id,
                "confirmation_summary": summary,
            }
            canonical = json.dumps(
                binding, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ).encode("ascii")
            digest = hashlib.sha256(_DOMAIN + canonical).digest()
            challenge = base64.urlsafe_b64encode(
                secrets.token_bytes(_CHALLENGE_BYTES)
            ).decode("ascii").rstrip("=")
            request = WebAuthnChallengeRequest(
                challenge=challenge,
                purpose=purpose,
                runtime_id=snapshot.runtime_id,
                epoch=snapshot.epoch,
                revision=snapshot.revision,
                request_id=request_id,
                state=snapshot.state,
                confirmation_summary=summary,
                confirmation_digest=digest,
                expires_in_seconds=self._lifetime,
            )
            self._pending[challenge] = _PendingChallenge(
                request=request,
                expires_at=now + self._lifetime,
            )
            self._by_purpose[purpose] = challenge
            return request

    def verify_and_consume(
        self,
        challenge: str,
        assertion: bytes,
        *,
        snapshot_provider: SnapshotProvider,
        verifier: WebAuthnAssertionVerifier,
    ) -> WebAuthnApproval | None:
        if (
            type(challenge) is not str
            or not 40 <= len(challenge) <= 64
            or type(assertion) is not bytes
            or not 1 <= len(assertion) <= _MAX_ASSERTION_BYTES
            or not callable(snapshot_provider)
            or not callable(getattr(verifier, "verify", None))
        ):
            return None

        now = self._now()
        with self._lock:
            self._refresh_rate_limit_locked(now)
            if self._cooldown_until is not None and now < self._cooldown_until:
                return None
            pending = self._pending.get(challenge)
            if pending is None or pending.verifying or now >= pending.expires_at:
                if pending is not None and now >= pending.expires_at:
                    self._remove_locked(challenge)
                return None
            pending.verifying = True

        assertion_checked = False
        verified = False
        try:
            before = snapshot_provider()
            if _snapshot_matches(before, pending.request):
                assertion_checked = True
                verified = (
                    verifier.verify(
                        assertion,
                        challenge=pending.request.challenge,
                        rp_id=self._rp_id,
                        allowed_origins=self._allowed_origins,
                        require_user_verification=True,
                    )
                    is True
                )
                after = snapshot_provider()
                if not _snapshot_matches(after, pending.request):
                    verified = False
                    assertion_checked = False
        except Exception:
            # Verifier/API faults are fail-closed infrastructure errors, not
            # evidence of a bad user assertion; do not charge the invalid-attempt budget.
            verified = False
            assertion_checked = False

        with self._lock:
            current = self._pending.get(challenge)
            if current is not pending:
                return None
            try:
                final_now = self._now()
            except WebAuthnChallengeError:
                self._remove_locked(challenge)
                return None
            expired = final_now >= pending.expires_at
            self._refresh_rate_limit_locked(final_now)
            cooling_down = (
                self._cooldown_until is not None
                and final_now < self._cooldown_until
            )
            self._remove_locked(challenge)
            if not verified or expired or cooling_down:
                if assertion_checked and not expired and not cooling_down:
                    self._record_invalid_attempt_locked(final_now)
                return None
            self._invalid_attempts.clear()
            self._cooldown_until = None
            request = pending.request
            return WebAuthnApproval(
                purpose=request.purpose,
                runtime_id=request.runtime_id,
                epoch=request.epoch,
                revision=request.revision,
                request_id=request.request_id,
                confirmation_digest=request.confirmation_digest,
            )

    def cancel(self, challenge: str) -> bool:
        if type(challenge) is not str:
            return False
        with self._lock:
            return self._remove_locked(challenge)

    def invalidate_all(self) -> None:
        """Invalidate every challenge; call on runtime transition or shutdown."""
        with self._lock:
            self._pending.clear()
            self._by_purpose.clear()

    def _now(self) -> float:
        try:
            value = self._clock()
        except Exception as exc:
            raise WebAuthnChallengeError("monotonic clock is unavailable") from exc
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            raise WebAuthnChallengeError("monotonic clock is unavailable")
        value = float(value)
        with self._lock:
            if self._last_now is not None and value < self._last_now:
                raise WebAuthnChallengeError("monotonic clock moved backwards")
            self._last_now = value
        return value

    def _remove_locked(self, challenge: str) -> bool:
        pending = self._pending.pop(challenge, None)
        if pending is None:
            return False
        if self._by_purpose.get(pending.request.purpose) == challenge:
            self._by_purpose.pop(pending.request.purpose, None)
        return True

    def _prune_expired_locked(self, now: float) -> None:
        for challenge, pending in tuple(self._pending.items()):
            if now >= pending.expires_at and not pending.verifying:
                self._remove_locked(challenge)

    def _refresh_rate_limit_locked(self, now: float) -> None:
        while self._invalid_attempts and now - self._invalid_attempts[0] >= self._attempt_window:
            self._invalid_attempts.popleft()
        if self._cooldown_until is not None and now >= self._cooldown_until:
            self._cooldown_until = None
            self._invalid_attempts.clear()

    def _record_invalid_attempt_locked(self, now: float) -> None:
        self._refresh_rate_limit_locked(now)
        self._invalid_attempts.append(now)
        if len(self._invalid_attempts) >= self._attempt_limit:
            self._cooldown_until = now + self._cooldown_seconds
            self._pending.clear()
            self._by_purpose.clear()
