"""Deterministic fake SCM lifecycle/status model for Guardian.

This module models ServiceMain/status/control ordering without importing ctypes,
calling the Windows Service Control Manager, registering a service, or changing
machine state. It is test support and must never be used as a production host.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Final

from guardian.service_host_prototype import (
    GuardianServiceControl,
    GuardianServiceControlBridge,
    ServiceControlDisposition,
    ServiceControlResult,
    ServiceWorkerResult,
)


class ScmServiceState(Enum):
    STOPPED = "STOPPED"
    START_PENDING = "START_PENDING"
    RUNNING = "RUNNING"
    STOP_PENDING = "STOP_PENDING"


@dataclass(frozen=True, slots=True)
class ScmServiceStatus:
    state: ScmServiceState
    checkpoint: int
    wait_hint_ms: int
    controls_accepted: frozenset[str]
    win32_exit_code: int = 0
    service_specific_exit_code: int = 0

    def __post_init__(self) -> None:
        if type(self.state) is not ScmServiceState:
            raise TypeError("state must be an ScmServiceState")
        if type(self.checkpoint) is not int or self.checkpoint < 0:
            raise ValueError("checkpoint must be a non-negative integer")
        if type(self.wait_hint_ms) is not int or self.wait_hint_ms < 0:
            raise ValueError("wait_hint_ms must be a non-negative integer")
        if type(self.controls_accepted) is not frozenset or any(
            type(item) is not str for item in self.controls_accepted
        ):
            raise TypeError("controls_accepted must be a frozenset of strings")
        if type(self.win32_exit_code) is not int or self.win32_exit_code < 0:
            raise ValueError("win32_exit_code must be a non-negative integer")
        if (
            type(self.service_specific_exit_code) is not int
            or self.service_specific_exit_code < 0
        ):
            raise ValueError("service_specific_exit_code must be a non-negative integer")


class GuardianScmLifecycleModel:
    """Fake ServiceMain/status state machine around the non-installing bridge.

    The caller drives startup and cleanup explicitly. A successful fake cleanup
    flag is only a unit-test input, never real process/descendant evidence.
    """

    _ACCEPTED_CONTROLS: Final = frozenset({
        "STOP",
        "SHUTDOWN",
        "POWEREVENT",
        "SESSIONCHANGE",
    })
    _START_WAIT_HINT_MS: Final = 30_000
    _STOP_WAIT_HINT_MS: Final = 30_000

    def __init__(self, *, bridge: GuardianServiceControlBridge) -> None:
        if type(bridge) is not GuardianServiceControlBridge:
            raise TypeError("bridge must be an exact GuardianServiceControlBridge")
        self._bridge = bridge
        self._handler_registered = False
        self._service_main_started = False
        self._startup_failure_exit_code: int | None = None
        self._status = ScmServiceStatus(
            state=ScmServiceState.STOPPED,
            checkpoint=0,
            wait_hint_ms=0,
            controls_accepted=frozenset(),
        )
        self._history: list[ScmServiceStatus] = []
        self._handler_registered_at_first_report: bool | None = None

    @property
    def status(self) -> ScmServiceStatus:
        return self._status

    @property
    def history(self) -> tuple[ScmServiceStatus, ...]:
        return tuple(self._history)

    @property
    def handler_registered(self) -> bool:
        return self._handler_registered

    @property
    def handler_registered_at_first_report(self) -> bool | None:
        return self._handler_registered_at_first_report

    def _report(self, status: ScmServiceStatus) -> None:
        if not self._history:
            self._handler_registered_at_first_report = self._handler_registered
        self._status = status
        self._history.append(status)

    def service_main_enter(self) -> ScmServiceStatus:
        """Model ServiceMain: register handler before first status report."""
        if self._service_main_started:
            raise RuntimeError("ServiceMain model may be entered only once")
        self._service_main_started = True
        self._handler_registered = True
        status = ScmServiceStatus(
            state=ScmServiceState.START_PENDING,
            checkpoint=1,
            wait_hint_ms=self._START_WAIT_HINT_MS,
            controls_accepted=frozenset(),
        )
        self._report(status)
        return status

    def report_startup_progress(self) -> ScmServiceStatus:
        if self._status.state is not ScmServiceState.START_PENDING:
            raise RuntimeError("startup progress is valid only in START_PENDING")
        status = ScmServiceStatus(
            state=ScmServiceState.START_PENDING,
            checkpoint=self._status.checkpoint + 1,
            wait_hint_ms=self._START_WAIT_HINT_MS,
            controls_accepted=frozenset(),
        )
        self._report(status)
        return status

    def _guardian_closed_state_is_durable(self) -> bool:
        """Fail closed if Guardian cannot prove its current state is durable."""
        try:
            return self._bridge.closed_state_is_durable() is True
        except Exception:
            return False

    def complete_startup(
        self,
        *,
        success: bool,
        error_code: int = 0,
        cleanup_verified: bool | None = None,
    ) -> ScmServiceStatus:
        if self._status.state is not ScmServiceState.START_PENDING:
            raise RuntimeError("startup can complete only from START_PENDING")
        if type(success) is not bool:
            raise TypeError("success must be an exact bool")
        if type(error_code) is not int or error_code < 0:
            raise ValueError("error_code must be a non-negative integer")
        if success:
            if error_code != 0 or cleanup_verified is not None:
                raise ValueError("successful startup cannot carry failure cleanup data")
            status = ScmServiceStatus(
                state=ScmServiceState.RUNNING,
                checkpoint=0,
                wait_hint_ms=0,
                controls_accepted=self._ACCEPTED_CONTROLS,
            )
        else:
            if error_code == 0 or type(cleanup_verified) is not bool:
                raise ValueError(
                    "failed startup requires a nonzero error code and exact cleanup result"
                )
            self._startup_failure_exit_code = error_code
            if cleanup_verified and self._guardian_closed_state_is_durable():
                status = ScmServiceStatus(
                    state=ScmServiceState.STOPPED,
                    checkpoint=0,
                    wait_hint_ms=0,
                    controls_accepted=frozenset(),
                    win32_exit_code=error_code,
                )
                self._startup_failure_exit_code = None
            else:
                status = ScmServiceStatus(
                    state=ScmServiceState.STOP_PENDING,
                    checkpoint=1,
                    wait_hint_ms=self._STOP_WAIT_HINT_MS,
                    controls_accepted=frozenset(),
                )
        self._report(status)
        return status

    def complete_failed_startup_cleanup(
        self, *, cleanup_verified: bool
    ) -> ScmServiceStatus:
        if (
            self._status.state is not ScmServiceState.STOP_PENDING
            or self._startup_failure_exit_code is None
        ):
            raise RuntimeError("no failed-startup cleanup is pending")
        if type(cleanup_verified) is not bool:
            raise TypeError("cleanup_verified must be an exact bool")
        if cleanup_verified and self._guardian_closed_state_is_durable():
            status = ScmServiceStatus(
                state=ScmServiceState.STOPPED,
                checkpoint=0,
                wait_hint_ms=0,
                controls_accepted=frozenset(),
                win32_exit_code=self._startup_failure_exit_code,
            )
            self._startup_failure_exit_code = None
        else:
            status = ScmServiceStatus(
                state=ScmServiceState.STOP_PENDING,
                checkpoint=self._status.checkpoint + 1,
                wait_hint_ms=self._STOP_WAIT_HINT_MS,
                controls_accepted=frozenset(),
            )
        self._report(status)
        return status

    def handle_control(
        self, control: GuardianServiceControl
    ) -> ServiceControlResult:
        """Model HandlerEx: report STOP_PENDING for accepted stop controls, never cleanup."""
        if not self._handler_registered or self._status.state is not ScmServiceState.RUNNING:
            return ServiceControlResult(
                ServiceControlDisposition.NOT_ACCEPTED,
                "SERVICE_NOT_RUNNING",
                False,
                self._bridge.stop_requested,
                self._bridge.shutdown_requested,
            )
        result = self._bridge.handle_control(control)
        # Windows requires the handler to report a state change caused by
        # STOP/SHUTDOWN before returning. Keep durable FREEZE and cleanup on
        # the worker thread; this model's _report() represents SetServiceStatus.
        if result.disposition is ServiceControlDisposition.ACCEPTED:
            self._report_stop_pending_if_requested()
        return result

    def process_worker_controls(self) -> ServiceWorkerResult:
        """Run bridge persistence/notification on the worker, not callback thread."""
        if self._status.state not in (
            ScmServiceState.RUNNING,
            ScmServiceState.STOP_PENDING,
        ):
            raise RuntimeError("service worker cannot process controls in this state")
        # Reflect an already accepted STOP/SHUTDOWN before entering worker
        # persistence or peer notification, either of which may fail.
        self._report_stop_pending_if_requested()
        try:
            result = self._bridge.process_pending()
        except Exception:
            # A control may race with the pre-check. The bridge retains its
            # pending flags on worker failure, so re-check before propagating.
            self._report_stop_pending_if_requested()
            raise

        # Re-read the bridge flags even when processing succeeded: a
        # STOP/SHUTDOWN callback can arrive after process_pending() snapshots
        # its flags but before it returns.
        self._report_stop_pending_if_requested()
        return result

    def _report_stop_pending_if_requested(self) -> None:
        if (
            self._status.state is ScmServiceState.RUNNING
            and (self._bridge.stop_requested or self._bridge.shutdown_requested)
        ):
            self._report(
                ScmServiceStatus(
                    state=ScmServiceState.STOP_PENDING,
                    checkpoint=1,
                    wait_hint_ms=self._STOP_WAIT_HINT_MS,
                    controls_accepted=frozenset(),
                )
            )

    def report_stop_progress(self, *, wait_hint_ms: int = 30_000) -> ScmServiceStatus:
        if self._status.state is not ScmServiceState.STOP_PENDING:
            raise RuntimeError("stop progress is valid only in STOP_PENDING")
        if type(wait_hint_ms) is not int or wait_hint_ms <= 0:
            raise ValueError("wait_hint_ms must be a positive integer")
        status = ScmServiceStatus(
            state=ScmServiceState.STOP_PENDING,
            checkpoint=self._status.checkpoint + 1,
            wait_hint_ms=wait_hint_ms,
            controls_accepted=frozenset(),
        )
        self._report(status)
        return status

    def complete_stop(
        self, *, cleanup_verified: bool, error_code: int = 0
    ) -> ScmServiceStatus:
        """Report STOPPED only after durable closure, no pending FREEZE work and verified cleanup.

        cleanup_verified is an explicit fake test input, not a trusted evidence
        object and not a production authorization mechanism.
        """
        if self._status.state is not ScmServiceState.STOP_PENDING:
            raise RuntimeError("stop can complete only from STOP_PENDING")
        if self._startup_failure_exit_code is not None:
            raise RuntimeError(
                "failed-startup cleanup must use complete_failed_startup_cleanup"
            )
        if type(cleanup_verified) is not bool:
            raise TypeError("cleanup_verified must be an exact bool")
        if type(error_code) is not int or error_code < 0:
            raise ValueError("error_code must be a non-negative integer")
        if (
            not self._bridge.closed_state_is_durable()
            or self._bridge.freeze_pending
            or not cleanup_verified
        ):
            if error_code == 0:
                error_code = 1
            status = ScmServiceStatus(
                state=ScmServiceState.STOP_PENDING,
                checkpoint=self._status.checkpoint + 1,
                wait_hint_ms=self._STOP_WAIT_HINT_MS,
                controls_accepted=frozenset(),
                win32_exit_code=error_code,
            )
        else:
            if error_code != 0:
                raise ValueError("verified cleanup cannot carry an error code")
            status = ScmServiceStatus(
                state=ScmServiceState.STOPPED,
                checkpoint=0,
                wait_hint_ms=0,
                controls_accepted=frozenset(),
            )
        self._report(status)
        return status
