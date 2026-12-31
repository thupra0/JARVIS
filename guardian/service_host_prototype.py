"""Non-installing SCM control bridge prototype for Guardian.

This module models the callback/worker boundary only. It does not register a
Windows service, call native SCM APIs, configure recovery actions, or perform
service installation. SCM callbacks only set Guardian's emergency latch and
wake the service worker; durable FREEZE and peer notification run on the
worker thread.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass
from enum import Enum

from guardian.controller import ControllerOperationResult, GuardianController


class GuardianServiceControl(Enum):
    STOP = "STOP"
    SHUTDOWN = "SHUTDOWN"
    INTERROGATE = "INTERROGATE"
    PRESHUTDOWN = "PRESHUTDOWN"
    POWER_SUSPEND = "POWER_SUSPEND"
    POWER_RESUME = "POWER_RESUME"
    SESSION_LOCK = "SESSION_LOCK"
    SESSION_LOGOFF = "SESSION_LOGOFF"
    SESSION_DISCONNECT = "SESSION_DISCONNECT"
    SESSION_UNLOCK = "SESSION_UNLOCK"
    SESSION_LOGON = "SESSION_LOGON"


class ServiceControlDisposition(Enum):
    ACCEPTED = "ACCEPTED"
    NOT_ACCEPTED = "NOT_ACCEPTED"
    INVALID_CONTROL = "INVALID_CONTROL"


@dataclass(frozen=True, slots=True)
class ServiceControlResult:
    disposition: ServiceControlDisposition
    reason_code: str
    worker_woken: bool
    stop_requested: bool
    shutdown_requested: bool


@dataclass(frozen=True, slots=True)
class ServiceWorkerResult:
    freeze_result: ControllerOperationResult | None
    stop_requested: bool
    shutdown_requested: bool


class GuardianServiceWorkerRetryPolicy:
    """Capped exponential delay for a future SCM worker loop.

    This policy never sleeps, sets events, or retries work itself. The worker
    should pass the returned delay to bridge.wait_for_work(timeout=...), then
    re-check freeze_pending after either a wake or timeout. Reset only after
    the requested closed state is durably persisted.
    """

    _DELAYS_SECONDS = (1.0, 2.0, 4.0, 8.0, 16.0, 30.0)

    def __init__(self) -> None:
        self._consecutive_failures = 0

    @property
    def consecutive_failures(self) -> int:
        return self._consecutive_failures

    def record_failure(self) -> float:
        index = min(self._consecutive_failures, len(self._DELAYS_SECONDS) - 1)
        delay = self._DELAYS_SECONDS[index]
        self._consecutive_failures += 1
        return delay

    def record_durable_success(self) -> None:
        self._consecutive_failures = 0


class GuardianServiceControlBridge:
    """Python-only model of SCM/power/session callback intent.

    This bridge uses Python locks and threading.Event and is not guaranteed
    non-blocking. Do not call handle_control() directly from a native
    HandlerEx callback. A native handler must use lock-free/atomic signaling,
    report STOP_PENDING through SetServiceStatus for accepted stop controls,
    and return; the coordinator worker performs durable FREEZE and cleanup.
    """

    _FREEZE_COMPLETE_REASON_CODES = frozenset({
        "ALREADY_DISENGAGED",
        "SHUTDOWN_ALREADY_IN_PROGRESS",
        "ALREADY_FROZEN",
        "FROZEN_NOTIFICATION_DELIVERED",
    })

    _FREEZE_CONTROLS = frozenset({
        GuardianServiceControl.STOP,
        GuardianServiceControl.SHUTDOWN,
        GuardianServiceControl.POWER_SUSPEND,
        GuardianServiceControl.POWER_RESUME,
        GuardianServiceControl.SESSION_LOCK,
        GuardianServiceControl.SESSION_LOGOFF,
        GuardianServiceControl.SESSION_DISCONNECT,
        GuardianServiceControl.SESSION_UNLOCK,
        GuardianServiceControl.SESSION_LOGON,
    })

    def __init__(self, *, controller: GuardianController) -> None:
        if type(controller) is not GuardianController:
            raise TypeError("controller must be an exact GuardianController")
        self._controller = controller
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._freeze_pending = False
        self._stop_requested = False
        self._shutdown_requested = False

    def handle_control(self, control: GuardianServiceControl) -> ServiceControlResult:
        """Python callback simulation; not a native HandlerEx-safe implementation."""
        if type(control) is not GuardianServiceControl:
            return ServiceControlResult(
                ServiceControlDisposition.INVALID_CONTROL,
                "INVALID_SERVICE_CONTROL",
                False,
                self.stop_requested,
                self.shutdown_requested,
            )

        if control is GuardianServiceControl.PRESHUTDOWN:
            return ServiceControlResult(
                ServiceControlDisposition.NOT_ACCEPTED,
                "PRESHUTDOWN_NOT_ADVERTISED",
                False,
                self.stop_requested,
                self.shutdown_requested,
            )

        if control is GuardianServiceControl.INTERROGATE:
            return ServiceControlResult(
                ServiceControlDisposition.ACCEPTED,
                "STATUS_ONLY",
                False,
                self.stop_requested,
                self.shutdown_requested,
            )

        if control not in self._FREEZE_CONTROLS:
            return ServiceControlResult(
                ServiceControlDisposition.NOT_ACCEPTED,
                "CONTROL_NOT_SUPPORTED",
                False,
                self.stop_requested,
                self.shutdown_requested,
            )

        # Python-only callback simulation. STOP/SHUTDOWN set a one-way
        # process-lifetime stop latch; other events request ordinary FREEZE.
        if control in (GuardianServiceControl.STOP, GuardianServiceControl.SHUTDOWN):
            self._controller.signal_service_stop()
        else:
            self._controller.signal_emergency_freeze()
        with self._lock:
            self._freeze_pending = True
            if control is GuardianServiceControl.STOP:
                self._stop_requested = True
            elif control is GuardianServiceControl.SHUTDOWN:
                self._shutdown_requested = True
            self._wake.set()
            stop_requested = self._stop_requested
            shutdown_requested = self._shutdown_requested

        return ServiceControlResult(
            ServiceControlDisposition.ACCEPTED,
            "EMERGENCY_FREEZE_SIGNALED",
            True,
            stop_requested,
            shutdown_requested,
        )

    @property
    def stop_requested(self) -> bool:
        with self._lock:
            return self._stop_requested

    @property
    def shutdown_requested(self) -> bool:
        with self._lock:
            return self._shutdown_requested

    @property
    def freeze_pending(self) -> bool:
        """Whether the worker still owes durable FREEZE or peer-notification work."""
        with self._lock:
            return self._freeze_pending

    def wait_for_work(self, timeout: float | None = None) -> bool:
        """Wait on the service worker thread, never from an SCM callback."""
        if timeout is not None and (
            type(timeout) not in (int, float) or timeout < 0
        ):
            raise ValueError("timeout must be a non-negative number or None")
        return self._wake.wait(timeout)

    def closed_state_is_durable(self) -> bool:
        """Worker-thread check used before a service may report STOPPED."""
        return self._controller.closed_state_is_durable()

    def process_pending(self) -> ServiceWorkerResult:
        """Run normal durable FREEZE on the coordinator/worker thread."""
        with self._lock:
            freeze_pending = self._freeze_pending
            stop_requested = self._stop_requested
            shutdown_requested = self._shutdown_requested
            self._freeze_pending = False
            self._wake.clear()

        freeze_result = None
        if freeze_pending:
            try:
                freeze_result = self._controller.freeze()
                closed_state_is_durable = (
                    self._controller.closed_state_is_durable() is True
                )
            except Exception:
                # Do not lose an emergency request if either persistence or
                # its verification path fails. Keep it pending for bounded retry.
                with self._lock:
                    self._freeze_pending = True
                raise

            # Local FROZEN persistence and peer gate notification are separate
            # conditions. freeze() may return applied=True while the coordinator
            # is PENDING/UNAVAILABLE. Its reason code is an explicit completion
            # contract; unknown or unsuccessful outcomes remain pending.
            notification_completed = (
                freeze_result.reason_code in self._FREEZE_COMPLETE_REASON_CODES
            )
            if not closed_state_is_durable or not notification_completed:
                with self._lock:
                    self._freeze_pending = True

        return ServiceWorkerResult(
            freeze_result=freeze_result,
            stop_requested=stop_requested,
            shutdown_requested=shutdown_requested,
        )
