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
        self._peer_frozen_acknowledged = False
        self._peer_ready = False
        self._peer_runtime_id: str | None = None
        self._peer_epoch: int | None = None
        self._peer_state = "UNKNOWN"

    def attach(self, multiplexer: Any) -> None:
        if not callable(getattr(multiplexer, "request", None)):
            raise TypeError("multiplexer must expose correlated request()")
        with self._lock:
            if self._multiplexer is not None:
                raise RuntimeError("Guardian IPC control session is already attached")
            if getattr(multiplexer, "closed", False):
                raise RuntimeError("cannot attach a closed IPC multiplexer")
            self._multiplexer = multiplexer
            self._peer_frozen_acknowledged = False
            self._peer_ready = False
            self._peer_runtime_id = None
            self._peer_epoch = None
            self._peer_state = "UNKNOWN"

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
                self._peer_frozen_acknowledged = False
                self._peer_ready = False
                self._peer_runtime_id = None
                self._peer_epoch = None
                self._peer_state = "UNKNOWN"

    def notify_frozen(self, snapshot: GuardianSnapshot) -> FreezeNotificationDecision:
        if not self._valid_snapshot(snapshot):
            return FreezeNotificationDecision.UNAVAILABLE
        with self._lock:
            if (
                self._peer_state == "FROZEN"
                and self._peer_runtime_id == snapshot.runtime_id
                and self._peer_epoch == snapshot.epoch
                and self._multiplexer is not None
                and not getattr(self._multiplexer, "closed", False)
            ):
                return FreezeNotificationDecision.DELIVERED
            self._peer_ready = False
        message = make_freeze_message(
            request_id=f"freeze:{secrets.token_hex(16)}",
            runtime_id=snapshot.runtime_id,
            epoch=snapshot.epoch,
        )
        if not self._request(message, "CONTROL_FREEZE_ACK"):
            return FreezeNotificationDecision.UNAVAILABLE
        with self._lock:
            self._peer_frozen_acknowledged = True
            self._peer_ready = False
            self._peer_runtime_id = snapshot.runtime_id
            self._peer_epoch = snapshot.epoch
            self._peer_state = "FROZEN"
        return FreezeNotificationDecision.DELIVERED

    def notify_resumed(self, snapshot: GuardianSnapshot) -> ResumeNotificationDecision:
        if not self._valid_snapshot(snapshot) or snapshot.epoch < 1:
            return ResumeNotificationDecision.UNAVAILABLE
        message = make_resume_message(
            request_id=f"resume:{secrets.token_hex(16)}",
            runtime_id=snapshot.runtime_id,
            epoch=snapshot.epoch,
            prior_frozen_epoch=snapshot.epoch - 1,
        )
        with self._lock:
            if (
                self._peer_state == "RUNNING"
                and self._peer_runtime_id == snapshot.runtime_id
                and self._peer_epoch == snapshot.epoch
                and self._multiplexer is not None
                and not getattr(self._multiplexer, "closed", False)
            ):
                return ResumeNotificationDecision.DELIVERED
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
            if not self._request(synchronize_freeze, "CONTROL_FREEZE_ACK"):
                return ResumeNotificationDecision.UNAVAILABLE
            with self._lock:
                self._peer_frozen_acknowledged = True
                self._peer_runtime_id = snapshot.runtime_id
                self._peer_epoch = snapshot.epoch - 1
                self._peer_state = "FROZEN"
        if not self._request(message, "CONTROL_RESUME_ACK"):
            return ResumeNotificationDecision.UNAVAILABLE
        with self._lock:
            self._peer_frozen_acknowledged = False
            self._peer_ready = True
            self._peer_runtime_id = snapshot.runtime_id
            self._peer_epoch = snapshot.epoch
            self._peer_state = "RUNNING"
        return ResumeNotificationDecision.DELIVERED

    def begin_graceful_shutdown(
        self, snapshot: GuardianSnapshot, *, request_id: str
    ) -> ShutdownStartDecision:
        if not self._valid_snapshot(snapshot):
            return ShutdownStartDecision.UNAVAILABLE
        if type(request_id) is not str or not request_id or len(request_id) > 96:
            return ShutdownStartDecision.UNAVAILABLE
        with self._lock:
            if (
                self._peer_state == "DISENGAGED"
                and self._peer_runtime_id == snapshot.runtime_id
                and self._peer_epoch == snapshot.epoch
                and self._multiplexer is not None
                and not getattr(self._multiplexer, "closed", False)
            ):
                return ShutdownStartDecision.REQUESTED
            self._peer_ready = False
        message = make_shutdown_message(
            request_id=f"shutdown:{request_id}",
            runtime_id=snapshot.runtime_id,
            epoch=snapshot.epoch,
        )
        if not self._request(message, "CONTROL_SHUTDOWN_ACK"):
            return ShutdownStartDecision.UNAVAILABLE
        with self._lock:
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
