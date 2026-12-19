"""Guardian coordinator adapters for authenticated duplex IPC.

The adapter is a bounded transport bridge. It does not authenticate the peer:
the service host must attach only a multiplexer over an OS-authenticated
GuardianExecutorChannel. ACKs attest peer gate acceptance, never process death.
"""
from __future__ import annotations

import secrets
import threading
from typing import Any, Mapping

from guardian.contracts import (
    FreezeNotificationDecision,
    GuardianSnapshot,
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

    def attach(self, multiplexer: Any) -> None:
        if not callable(getattr(multiplexer, "request", None)):
            raise TypeError("multiplexer must expose correlated request()")
        with self._lock:
            if self._multiplexer is not None:
                raise RuntimeError("Guardian IPC control session is already attached")
            if getattr(multiplexer, "closed", False):
                raise RuntimeError("cannot attach a closed IPC multiplexer")
            self._multiplexer = multiplexer

    def detach(self, multiplexer: Any) -> None:
        with self._lock:
            if self._multiplexer is multiplexer:
                self._multiplexer = None

    def notify_frozen(self, snapshot: GuardianSnapshot) -> FreezeNotificationDecision:
        if not self._valid_snapshot(snapshot):
            return FreezeNotificationDecision.UNAVAILABLE
        message = make_freeze_message(
            request_id=f"freeze:{secrets.token_hex(16)}",
            runtime_id=snapshot.runtime_id,
            epoch=snapshot.epoch,
        )
        return (
            FreezeNotificationDecision.DELIVERED
            if self._request(message, "CONTROL_FREEZE_ACK")
            else FreezeNotificationDecision.UNAVAILABLE
        )

    def notify_resumed(self, snapshot: GuardianSnapshot) -> ResumeNotificationDecision:
        if not self._valid_snapshot(snapshot) or snapshot.epoch < 1:
            return ResumeNotificationDecision.UNAVAILABLE
        message = make_resume_message(
            request_id=f"resume:{secrets.token_hex(16)}",
            runtime_id=snapshot.runtime_id,
            epoch=snapshot.epoch,
            prior_frozen_epoch=snapshot.epoch - 1,
        )
        return (
            ResumeNotificationDecision.DELIVERED
            if self._request(message, "CONTROL_RESUME_ACK")
            else ResumeNotificationDecision.UNAVAILABLE
        )

    def begin_graceful_shutdown(
        self, snapshot: GuardianSnapshot, *, request_id: str
    ) -> ShutdownStartDecision:
        if not self._valid_snapshot(snapshot):
            return ShutdownStartDecision.UNAVAILABLE
        if type(request_id) is not str or not request_id or len(request_id) > 96:
            return ShutdownStartDecision.UNAVAILABLE
        message = make_shutdown_message(
            request_id=f"shutdown:{request_id}",
            runtime_id=snapshot.runtime_id,
            epoch=snapshot.epoch,
        )
        return (
            ShutdownStartDecision.REQUESTED
            if self._request(message, "CONTROL_SHUTDOWN_ACK")
            else ShutdownStartDecision.UNAVAILABLE
        )

    @staticmethod
    def _valid_snapshot(snapshot: GuardianSnapshot) -> bool:
        return (
            type(snapshot) is GuardianSnapshot
            and type(snapshot.runtime_id) is str
            and bool(snapshot.runtime_id)
            and type(snapshot.epoch) is int
            and snapshot.epoch >= 0
        )

    def _request(self, message: GuardianControlMessage, response_type: str) -> bool:
        with self._lock:
            multiplexer = self._multiplexer
            if multiplexer is None or getattr(multiplexer, "closed", False):
                return False
        try:
            response = multiplexer.request(
                message.to_wire(),
                expected_response_type=response_type,
                timeout_ms=self._timeout_ms,
            )
            acknowledgement = parse_guardian_control_message(response)
            validate_guardian_control_ack(message, acknowledgement)
            return True
        except (GuardianControlRejected, TimeoutError, OSError, RuntimeError, ValueError):
            return False
        except Exception:
            return False
