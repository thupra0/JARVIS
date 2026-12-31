"""Guardian coordinator adapters for authenticated duplex IPC.

The adapter is a bounded transport bridge. It does not authenticate the peer:
the service host must attach only a multiplexer over an OS-authenticated
GuardianExecutorChannel. ACKs attest peer gate acceptance, never process death.
"""
from __future__ import annotations

import re
import secrets
import threading
from typing import Any

from guardian.contracts import (
    FreezeNotificationDecision,
    GuardianSnapshot,
    GuardianState,
    ResumeNotificationDecision,
    ShutdownStartDecision,
)
from guardian.ipc_control import (
    GuardianControlMessage,
    GuardianControlRejected,
    make_freeze_message,
    make_resume_message,
    make_shutdown_message,
    parse_guardian_control_message,
    validate_guardian_control_ack,
)


class GuardianIpcControlCoordinator:
    """Implements Guardian's three coordinator ports over one duplex session."""

    def __init__(self, *, timeout_ms: int = 750) -> None:
        if type(timeout_ms) is not int or not 1 <= timeout_ms <= 120000:
            raise ValueError("timeout_ms is out of range")
        self._timeout_ms = timeout_ms
        self._lock = threading.RLock()
        self._multiplexer: Any | None = None
        self._peer_frozen_acknowledged = False
        self._peer_ready = False
        self._peer_runtime_id: str | None = None
        self._peer_epoch: int | None = None
        self._peer_state = "UNKNOWN"
        self._freeze_pending: tuple[Any, GuardianSnapshot, GuardianControlMessage, int] | None = None
        self._generation = 0
        self._freeze_failure: tuple[Any, GuardianSnapshot] | None = None

    def attach(self, multiplexer: Any) -> None:
        if not callable(getattr(multiplexer, "request", None)):
            raise TypeError("multiplexer must expose correlated request()")
        with self._lock:
            if self._multiplexer is not None:
                raise RuntimeError("Guardian IPC control session is already attached")
            if getattr(multiplexer, "closed", False):
                raise RuntimeError("cannot attach a closed IPC multiplexer")
            self._multiplexer = multiplexer
            self._generation += 1
            self._peer_frozen_acknowledged = False
            self._peer_ready = False
            self._peer_runtime_id = None
            self._peer_epoch = None
            self._peer_state = "UNKNOWN"
            self._freeze_pending = None
            self._freeze_failure = None

    @property
    def action_gate_ready(self) -> bool:
        with self._lock:
            return (
                self._multiplexer is not None
                and not getattr(self._multiplexer, "closed", False)
                and self._peer_ready
            )

    def detach(self, multiplexer: Any) -> None:
        with self._lock:
            if self._multiplexer is multiplexer:
                self._multiplexer = None
                self._generation += 1
                self._peer_frozen_acknowledged = False
                self._peer_ready = False
                self._peer_runtime_id = None
                self._peer_epoch = None
                self._peer_state = "UNKNOWN"
                self._freeze_pending = None
                self._freeze_failure = None

    def notify_frozen(self, snapshot: GuardianSnapshot) -> FreezeNotificationDecision:
        """Queue a peer FREEZE without waiting for the IPC acknowledgement."""
        if not self._valid_snapshot(snapshot) or snapshot.state is not GuardianState.FROZEN:
            return FreezeNotificationDecision.UNAVAILABLE
        with self._lock:
            session = self._multiplexer
            if session is None or getattr(session, "closed", False):
                return FreezeNotificationDecision.UNAVAILABLE
            if self._peer_state == "DISENGAGED":
                return FreezeNotificationDecision.UNAVAILABLE
            if (
                self._peer_state == "FROZEN"
                and self._peer_runtime_id == snapshot.runtime_id
                and self._peer_epoch == snapshot.epoch
            ):
                return FreezeNotificationDecision.DELIVERED
            failure = self._freeze_failure
            if failure is not None and failure == (session, snapshot):
                self._freeze_failure = None
                return FreezeNotificationDecision.UNAVAILABLE
            pending = self._freeze_pending
            if (
                pending is not None
                and pending[0] is session
                and pending[1] == snapshot
                and pending[3] == self._generation
            ):
                return FreezeNotificationDecision.PENDING
            self._generation += 1
            generation = self._generation
            self._freeze_pending = None
            self._peer_ready = False
            self._freeze_failure = None
            message = make_freeze_message(
                request_id=f"freeze:{secrets.token_hex(16)}",
                runtime_id=snapshot.runtime_id,
                epoch=snapshot.epoch,
            )
            token = (session, snapshot, message, generation)
            self._freeze_pending = token

        def deliver() -> None:
            delivered = self._request(
                message, "CONTROL_FREEZE_ACK", expected_session=session
            )
            with self._lock:
                if self._freeze_pending is not token:
                    return
                self._freeze_pending = None
                if generation != self._generation:
                    return
                if (
                    delivered
                    and self._multiplexer is session
                    and not getattr(session, "closed", False)
                ):
                    self._freeze_failure = None
                    self._peer_frozen_acknowledged = True
                    self._peer_ready = False
                    self._peer_runtime_id = snapshot.runtime_id
                    self._peer_epoch = snapshot.epoch
                    self._peer_state = "FROZEN"
                elif self._multiplexer is session:
                    self._freeze_failure = (session, snapshot)

        try:
            threading.Thread(
                target=deliver,
                name="jarvis-guardian-freeze-notify",
                daemon=True,
            ).start()
        except Exception:
            with self._lock:
                if self._freeze_pending is token:
                    self._freeze_pending = None
            return FreezeNotificationDecision.UNAVAILABLE
        return FreezeNotificationDecision.PENDING

    def notify_resumed(self, snapshot: GuardianSnapshot) -> ResumeNotificationDecision:
        if (
            not self._valid_snapshot(snapshot)
            or snapshot.state is not GuardianState.RUNNING
            or snapshot.epoch < 1
        ):
            return ResumeNotificationDecision.UNAVAILABLE
        message = make_resume_message(
            request_id=f"resume:{secrets.token_hex(16)}",
            runtime_id=snapshot.runtime_id,
            epoch=snapshot.epoch,
            prior_frozen_epoch=snapshot.epoch - 1,
        )
        with self._lock:
            session = self._multiplexer
            if session is None or getattr(session, "closed", False):
                return ResumeNotificationDecision.UNAVAILABLE
            if self._peer_state == "DISENGAGED":
                return ResumeNotificationDecision.UNAVAILABLE
            if (
                self._peer_state == "FROZEN"
                and self._peer_runtime_id == snapshot.runtime_id
                and self._peer_epoch is not None
                and self._peer_epoch >= snapshot.epoch
            ):
                return ResumeNotificationDecision.UNAVAILABLE
            if (
                self._peer_state == "RUNNING"
                and self._peer_ready
                and self._peer_runtime_id == snapshot.runtime_id
                and self._peer_epoch == snapshot.epoch
            ):
                return ResumeNotificationDecision.DELIVERED
            self._generation += 1
            generation = self._generation
            self._freeze_pending = None
            self._freeze_failure = None
            frozen_acknowledged = (
                self._peer_state == "FROZEN"
                and self._peer_runtime_id == snapshot.runtime_id
                and self._peer_epoch == snapshot.epoch - 1
                and self._peer_frozen_acknowledged
            )
            self._peer_ready = False
        if not frozen_acknowledged:
            synchronize_freeze = make_freeze_message(
                request_id=f"resync-freeze:{secrets.token_hex(16)}",
                runtime_id=snapshot.runtime_id,
                epoch=snapshot.epoch - 1,
            )
            if not self._request(
                synchronize_freeze, "CONTROL_FREEZE_ACK", expected_session=session
            ):
                return ResumeNotificationDecision.UNAVAILABLE
            with self._lock:
                if (
                    self._multiplexer is not session
                    or generation != self._generation
                    or getattr(session, "closed", False)
                ):
                    return ResumeNotificationDecision.UNAVAILABLE
                self._peer_frozen_acknowledged = True
                self._peer_runtime_id = snapshot.runtime_id
                self._peer_epoch = snapshot.epoch - 1
                self._peer_state = "FROZEN"
        if not self._request(message, "CONTROL_RESUME_ACK", expected_session=session):
            return ResumeNotificationDecision.UNAVAILABLE
        with self._lock:
            if (
                self._multiplexer is not session
                or generation != self._generation
                or getattr(session, "closed", False)
            ):
                return ResumeNotificationDecision.UNAVAILABLE
            self._peer_frozen_acknowledged = False
            self._peer_ready = True
            self._peer_runtime_id = snapshot.runtime_id
            self._peer_epoch = snapshot.epoch
            self._peer_state = "RUNNING"
        return ResumeNotificationDecision.DELIVERED

    def begin_graceful_shutdown(
        self, snapshot: GuardianSnapshot, *, request_id: str
    ) -> ShutdownStartDecision:
        if (
            not self._valid_snapshot(snapshot)
            or snapshot.state not in (GuardianState.DISENGAGING, GuardianState.DISENGAGED)
        ):
            return ShutdownStartDecision.UNAVAILABLE
        # Same bound as GuardianController.request_disengage. A tighter limit
        # here would leave an accepted DISENGAGE unable to notify the peer.
        if (
            type(request_id) is not str
            or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", request_id)
        ):
            return ShutdownStartDecision.UNAVAILABLE
        with self._lock:
            session = self._multiplexer
            if session is None or getattr(session, "closed", False):
                return ShutdownStartDecision.UNAVAILABLE
            if (
                self._peer_state == "DISENGAGED"
                and self._peer_runtime_id == snapshot.runtime_id
                and self._peer_epoch == snapshot.epoch
            ):
                return ShutdownStartDecision.REQUESTED
            self._generation += 1
            generation = self._generation
            self._freeze_pending = None
            self._freeze_failure = None
            self._peer_ready = False
        # The multiplexer never reuses a request ID on a session, so each
        # delivery attempt needs its own, as FREEZE and RESUME already do.
        message = make_shutdown_message(
            request_id=f"shutdown:{secrets.token_hex(16)}",
            runtime_id=snapshot.runtime_id,
            epoch=snapshot.epoch,
        )
        if not self._request(message, "CONTROL_SHUTDOWN_ACK", expected_session=session):
            return ShutdownStartDecision.UNAVAILABLE
        with self._lock:
            if (
                self._multiplexer is not session
                or generation != self._generation
                or getattr(session, "closed", False)
            ):
                return ShutdownStartDecision.UNAVAILABLE
            self._peer_frozen_acknowledged = False
            self._peer_ready = False
            self._peer_runtime_id = snapshot.runtime_id
            self._peer_epoch = snapshot.epoch
            self._peer_state = "DISENGAGED"
        return ShutdownStartDecision.REQUESTED

    @staticmethod
    def _valid_snapshot(snapshot: GuardianSnapshot) -> bool:
        return (
            type(snapshot) is GuardianSnapshot
            and type(snapshot.runtime_id) is str
            and re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", snapshot.runtime_id) is not None
            and type(snapshot.epoch) is int
            and snapshot.epoch >= 0
        )

    def _request(
        self,
        message: GuardianControlMessage,
        response_type: str,
        *,
        expected_session: Any | None = None,
    ) -> bool:
        with self._lock:
            multiplexer = self._multiplexer
            if (
                multiplexer is None
                or (expected_session is not None and multiplexer is not expected_session)
                or getattr(multiplexer, "closed", False)
            ):
                return False
        try:
            response = multiplexer.request(
                message.to_wire(),
                expected_response_type=response_type,
                timeout_ms=self._timeout_ms,
            )
        except Exception:
            return False

        try:
            acknowledgement = parse_guardian_control_message(response)
        except Exception:
            # The authenticated peer returned a correlated but invalid control
            # envelope. Retire this session rather than accepting more traffic
            # after a protocol-integrity failure.
            try:
                multiplexer.close()
            except Exception:
                pass
            return False

        if (
            acknowledgement.message_type.value != response_type
            or acknowledgement.request_id != message.request_id
            or acknowledgement.runtime_id != message.runtime_id
            or acknowledgement.epoch != message.epoch
        ):
            try:
                multiplexer.close()
            except Exception:
                pass
            return False
        if acknowledgement.body["accepted"] is not True:
            # A well-formed negative ACK is a policy/state rejection, not a
            # malformed transport frame. Keep the action gate closed.
            return False
        try:
            validate_guardian_control_ack(message, acknowledgement)
        except GuardianControlRejected:
            try:
                multiplexer.close()
            except Exception:
                pass
            return False
        with self._lock:
            return (
                self._multiplexer is multiplexer
                and not getattr(multiplexer, "closed", False)
            )
