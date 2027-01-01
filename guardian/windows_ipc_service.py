"""Bounded Windows service-side host for one authenticated Executor pipe session.

This adapter is called by the approved Guardian Windows service runtime. It
never starts a service or installs itself. It creates the protected LOCAL pipe,
authenticates the exact AppContainer role using the existing Windows identity
adapter, serves a bounded message count, and revokes unused connection grants
on every disconnect/failure path.

The service host must supply the expected SIDs from protected provisioning.
This adapter does not accept caller-provided identity claims from the peer.
"""
from __future__ import annotations

import math
import re
from collections import OrderedDict, deque
import secrets
import threading
import time
from dataclasses import dataclass

from guardian.action_gateway import GuardianActionGateway
from guardian.session_policy import require_interactive_session_id
from guardian.contracts import GuardianState
from guardian.windows_ipc_control import GuardianIpcControlCoordinator
from ipc.multiplexer import (
    DEFAULT_MAX_CONNECTION_LIFETIME_SECONDS,
    AuthenticatedMessageMultiplexer,
)
from guardian.windows_identity import (
    WindowsPeerIdentityError,
    WindowsPipePeerExpectation,
    WindowsServicePeerExpectation,
    verify_current_process_service_identity,
)
from guardian.windows_ipc import (
    GuardianExecutorChannel,
    GuardianIpcHandshakeRejected,
    accept_guardian_executor_channel,
    create_guardian_executor_pipe,
)


_PIPE_NAME = re.compile(
    r"^\\\\\.\\pipe\\LOCAL\\JARVIS\.Guardian\.[A-Za-z0-9._-]{1,64}$"
)
_MAX_MESSAGES_PER_CONNECTION = 4096
_MAX_PIPE_BUFFER = 1024 * 1024
# Codes raised by the native pipe layer when a bounded wait expires. Matched
# exactly: a "<code>_DISCONNECT_FAILED:WIN32_n" variant is a teardown failure on
# an unauthenticated pipe and must stay in the generic rejection bucket.
_PIPE_TIMEOUT_CODES = frozenset(
    {"PIPE_CONNECT_TIMEOUT", "PIPE_READ_TIMEOUT", "PIPE_WRITE_TIMEOUT"}
)


class _PeerProcessAttemptLimiter:
    """Bound repeated pipe handshakes from one OS process instance.

    The per-process key is PID + creation FILETIME + session, never HELLO data.
    A second aggregate budget caps all untrusted process instances in the
    service window, preventing PID churn from multiplying the budget.
    """

    def __init__(
        self,
        *,
        max_attempts: int = 16,
        window_seconds: float = 60.0,
        max_entries: int = 1024,
        max_global_attempts: int = 64,
        clock=None,
    ) -> None:
        if type(max_attempts) is not int or not 1 <= max_attempts <= 1024:
            raise ValueError("max_attempts must be between 1 and 1024")
        if type(window_seconds) not in (int, float) or not 0 < window_seconds <= 3600:
            raise ValueError("window_seconds must be between 0 and 3600")
        if type(max_entries) is not int or not 1 <= max_entries <= 65536:
            raise ValueError("max_entries must be between 1 and 65536")
        if type(max_global_attempts) is not int or not 1 <= max_global_attempts <= 65536:
            raise ValueError("max_global_attempts must be between 1 and 65536")
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable or None")
        self._max_attempts = max_attempts
        self._window_seconds = float(window_seconds)
        self._max_entries = max_entries
        self._max_global_attempts = max_global_attempts
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._attempts = OrderedDict()
        self._global_attempts = deque()

    def allow_unidentified(self) -> bool:
        """Charge a global attempt when Windows cannot identify the pipe peer."""
        now = self._clock()
        with self._lock:
            cutoff = now - self._window_seconds
            while self._global_attempts and self._global_attempts[0] <= cutoff:
                self._global_attempts.popleft()
            if len(self._global_attempts) >= self._max_global_attempts:
                return False
            self._global_attempts.append(now)
            return True

    def allow(self, process_id: int, creation_time_100ns: int, session_id: int) -> bool:
        if type(process_id) is not int or process_id <= 0:
            raise ValueError("process_id must be positive")
        if type(creation_time_100ns) is not int or creation_time_100ns < 0:
            raise ValueError("creation_time_100ns must be nonnegative")
        if type(session_id) is not int or session_id < 0:
            raise ValueError("session_id must be nonnegative")
        key = (process_id, creation_time_100ns, session_id)
        now = self._clock()
        with self._lock:
            cutoff = now - self._window_seconds
            while self._global_attempts and self._global_attempts[0] <= cutoff:
                self._global_attempts.popleft()
            # Reject globally exhausted traffic before allocating a new PID key.
            if len(self._global_attempts) >= self._max_global_attempts:
                return False
            attempts = self._attempts.get(key)
            if attempts is None:
                attempts = deque()
                self._attempts[key] = attempts
            while attempts and attempts[0] <= cutoff:
                attempts.popleft()
            # Charge every identified untrusted connection attempt to the
            # aggregate window, including attempts already over their
            # per-process budget. Otherwise one process can retry forever
            # without ever consuming the global budget.
            self._global_attempts.append(now)
            if len(attempts) >= self._max_attempts:
                self._attempts.move_to_end(key)
                return False
            attempts.append(now)
            self._attempts.move_to_end(key)
            while len(self._attempts) > self._max_entries:
                self._attempts.popitem(last=False)
            return True


@dataclass(frozen=True, slots=True)
class GuardianIpcServiceResult:
    accepted: bool
    messages_processed: int
    reason_code: str

    def __post_init__(self) -> None:
        if type(self.accepted) is not bool:
            raise TypeError("accepted must be an exact bool")
        if type(self.messages_processed) is not int or not 0 <= self.messages_processed <= _MAX_MESSAGES_PER_CONNECTION:
            raise ValueError("messages_processed is out of range")
        if type(self.reason_code) is not str or not re.fullmatch(
            r"[A-Z][A-Z0-9_]{0,63}", self.reason_code
        ):
            raise ValueError("reason_code must be a bounded uppercase code")


@dataclass(frozen=True, slots=True)
class GuardianIpcServiceLoopResult:
    sessions_served: int
    last_result: GuardianIpcServiceResult | None
    stop_requested: bool

    def __post_init__(self) -> None:
        if type(self.sessions_served) is not int or self.sessions_served < 0:
            raise ValueError("sessions_served must be a non-negative integer")
        if self.last_result is not None and type(self.last_result) is not GuardianIpcServiceResult:
            raise TypeError("last_result must be a GuardianIpcServiceResult or None")
        if type(self.stop_requested) is not bool:
            raise TypeError("stop_requested must be an exact bool")


class GuardianExecutorPipeService:
    """Sequential authenticated-pipe host intended to run inside JARVISGuardian.

    Calls are serialized so this adapter never creates overlapping pipe
    instances or concurrent connections for the same Guardian/Executor role.
    Use serve_forever() from an already-authorized service thread, or call
    serve_next_connection() directly for bounded single-session orchestration.
    This class does not install or register a Windows service.
    """

    def __init__(
        self,
        *,
        pipe_name: str,
        guardian_service_sid: str,
        expected_executor: WindowsPipePeerExpectation,
        gateway: GuardianActionGateway,
        control_coordinator: GuardianIpcControlCoordinator | None = None,
        allow_action_only_compatibility: bool = False,
        input_buffer_bytes: int = 65536,
        output_buffer_bytes: int = 65536,
    ) -> None:
        if type(pipe_name) is not str or not _PIPE_NAME.fullmatch(pipe_name):
            raise ValueError("pipe_name must use the reserved LOCAL Guardian namespace")
        # Reuse strict SID value objects instead of trusting free-form strings.
        expected_guardian = WindowsServicePeerExpectation(guardian_service_sid)
        # Do not trust the configured service SID string alone. The live host
        # must actually run as that restricted virtual service account.
        verify_current_process_service_identity(expected_guardian)
        if type(expected_executor) is not WindowsPipePeerExpectation:
            raise TypeError("expected_executor must be an exact WindowsPipePeerExpectation")
        if expected_executor.process_id is None:
            raise ValueError("Guardian service requires the exact launched Executor process instance")
        if expected_executor.session_id is None:
            raise ValueError("Guardian service requires the Executor's verified Windows session ID")
        require_interactive_session_id(expected_executor.session_id)
        if type(gateway) is not GuardianActionGateway:
            raise TypeError("gateway must be an exact GuardianActionGateway")
        if type(allow_action_only_compatibility) is not bool:
            raise TypeError("allow_action_only_compatibility must be an exact bool")
        if control_coordinator is None and not allow_action_only_compatibility:
            raise ValueError("duplex control coordinator is required for the service host")
        for value, label in (
            (input_buffer_bytes, "input_buffer_bytes"),
            (output_buffer_bytes, "output_buffer_bytes"),
        ):
            if type(value) is not int or not 1024 <= value <= _MAX_PIPE_BUFFER:
                raise ValueError(f"{label} must be between 1 KiB and 1 MiB")

        self._pipe_name = pipe_name
        self._guardian_service_sid = guardian_service_sid
        self._expected_executor = expected_executor
        if control_coordinator is not None and type(control_coordinator) is not GuardianIpcControlCoordinator:
            raise TypeError("control_coordinator must be an exact GuardianIpcControlCoordinator")
        if control_coordinator is not None and not gateway.uses_control_coordinator(control_coordinator):
            raise ValueError("service control coordinator must be the controller's exact FREEZE/RESUME/SHUTDOWN adapter")
        self._gateway = gateway
        self._control_coordinator = control_coordinator
        self._allow_action_only_compatibility = allow_action_only_compatibility
        self._input_buffer_bytes = input_buffer_bytes
        self._output_buffer_bytes = output_buffer_bytes
        self._serve_lock = threading.Lock()
        self._fatal_shutdown = threading.Event()
        self._peer_attempt_limiter = _PeerProcessAttemptLimiter()

    @classmethod
    def for_managed_executor(
        cls,
        *,
        pipe_name: str,
        guardian_service_sid: str,
        executor_supervisor,
        executor_process,
        expected_appcontainer_sid: str,
        gateway: GuardianActionGateway,
        control_coordinator: GuardianIpcControlCoordinator | None = None,
        allow_action_only_compatibility: bool = False,
        input_buffer_bytes: int = 65536,
        output_buffer_bytes: int = 65536,
    ) -> "GuardianExecutorPipeService":
        """Bind the pipe service to the exact worker owned by the supervisor.

        expected_appcontainer_sid must come from Guardian's protected provisioning.
        The supervisor inspects the retained process handle and supplies the PID
        + creation FILETIME binding. The child is never allowed to supply these.
        """
        expectation_factory = getattr(
            executor_supervisor, "appcontainer_peer_expectation", None
        )
        if not callable(expectation_factory):
            raise TypeError("executor_supervisor must provide appcontainer_peer_expectation")
        expected = expectation_factory(
            executor_process,
            expected_appcontainer_sid=expected_appcontainer_sid,
        )
        if (
            type(expected) is not WindowsPipePeerExpectation
            or expected.process_id is None
            or expected.process_creation_time_100ns is None
            or expected.appcontainer_sid != expected_appcontainer_sid
        ):
            raise ValueError("supervisor did not return the exact provisioned Executor identity")
        return cls(
            pipe_name=pipe_name,
            guardian_service_sid=guardian_service_sid,
            expected_executor=expected,
            gateway=gateway,
            control_coordinator=control_coordinator,
            allow_action_only_compatibility=allow_action_only_compatibility,
            input_buffer_bytes=input_buffer_bytes,
            output_buffer_bytes=output_buffer_bytes,
        )

    def _admit_pipe_peer(
        self, process_id: int, creation_time_100ns: int, session_id: int
    ) -> bool:
        """Exempt only the exact supervised Executor; throttle every other peer."""
        expected = self._expected_executor
        if process_id == 0 and creation_time_100ns == 0 and session_id == 0:
            return self._peer_attempt_limiter.allow_unidentified()
        if (
            process_id == expected.process_id
            and creation_time_100ns == expected.process_creation_time_100ns
            and session_id == expected.session_id
        ):
            return True
        return self._peer_attempt_limiter.allow(
            process_id, creation_time_100ns, session_id
        )

    def _handle_multiplexed_action(self, channel, message):
        """Do not accept action traffic until this exact peer resumed."""
        if self._control_coordinator is None or not self._control_coordinator.action_gate_ready:
            return self._gateway.deny_peer_not_ready(channel, message)
        return self._gateway.handle_message(channel, message)

    def serve_forever(
        self,
        *,
        stop_event: threading.Event,
        retry_delay_seconds: float = 0.25,
        timeout_ms: int = 5000,
        max_messages: int = 512,
        receive_timeout_ms: int = 120000,
    ) -> GuardianIpcServiceLoopResult:
        """Continuously accept sequential authenticated sessions until stopped.

        The loop owns no SCM registration or installation. A service host may
        run it on its already-authorized Guardian service thread. Rejected
        peers and endpoint failures are rate-limited by a bounded retry delay.
        When a stop event is supplied, pending native connect/read waits poll it
        in short slices and cancel/drain the exact overlapped operation. Native
        stop latency and cancellation races still require owner-machine testing.
        """
        if not isinstance(stop_event, threading.Event):
            raise TypeError("stop_event must be a threading.Event")
        if (
            type(retry_delay_seconds) not in (int, float)
            or not math.isfinite(retry_delay_seconds)
            or retry_delay_seconds < 0.01
            or retry_delay_seconds > 5
        ):
            raise ValueError("retry_delay_seconds must be between 0.01 and 5")
        sessions_served = 0
        last_result = None
        while not stop_event.is_set() and not self._fatal_shutdown.is_set():
            last_result = self.serve_next_connection(
                timeout_ms=timeout_ms,
                max_messages=max_messages,
                receive_timeout_ms=receive_timeout_ms,
                stop_event=stop_event,
            )
            if last_result.accepted:
                sessions_served += 1
            if (
                stop_event.is_set()
                or last_result.reason_code == "SERVICE_STOP_REQUESTED"
            ):
                break
            if stop_event.wait(float(retry_delay_seconds)):
                break
        return GuardianIpcServiceLoopResult(
            sessions_served=sessions_served,
            last_result=last_result,
            stop_requested=stop_event.is_set(),
        )

    def serve_next_connection(
        self,
        *,
        timeout_ms: int = 5000,
        max_messages: int = 512,
        receive_timeout_ms: int = 120000,
        stop_event: threading.Event | None = None,
    ) -> GuardianIpcServiceResult:
        """Accept at most one client and serve a bounded number of messages.

        A timeout, disconnect, protocol error or handler failure ends the
        connection. The service must re-enter this method to create a fresh
        first-instance pipe. The pipe handle is transferred to the handshake
        function, which closes it on every failed-authentication path.
        """
        if type(timeout_ms) is not int or not 1 <= timeout_ms <= 120000:
            raise ValueError("timeout_ms must be between 1 and 120000")
        if type(max_messages) is not int or not 1 <= max_messages <= _MAX_MESSAGES_PER_CONNECTION:
            raise ValueError("max_messages is out of range")
        if type(receive_timeout_ms) is not int or not 1 <= receive_timeout_ms <= 120000:
            raise ValueError("receive_timeout_ms must be between 1 and 120000")
        if stop_event is not None and not isinstance(stop_event, threading.Event):
            raise TypeError("stop_event must be a threading.Event or None")
        if self._fatal_shutdown.is_set():
            return GuardianIpcServiceResult(False, 0, "SERVICE_FATAL_WORKER_DRAIN")

        # RT-52/O4: a stopping service must not publish a fresh endpoint. The
        # handshake receives stop_event and makes pending native connect/read
        # waits cancellable; owner-machine latency/race validation remains open.
        if stop_event is not None and stop_event.is_set():
            return GuardianIpcServiceResult(False, 0, "SERVICE_STOP_REQUESTED")

        if not self._serve_lock.acquire(blocking=False):
            return GuardianIpcServiceResult(False, 0, "SERVICE_SESSION_ALREADY_ACTIVE")
        if self._fatal_shutdown.is_set():
            self._serve_lock.release()
            return GuardianIpcServiceResult(False, 0, "SERVICE_FATAL_WORKER_DRAIN")

        pipe_handle: int | None = None
        channel: GuardianExecutorChannel | None = None
        multiplexer: AuthenticatedMessageMultiplexer | None = None
        accepted = False
        creating_endpoint = False
        processed = 0
        reason = "SESSION_ENDED"
        cleanup_failed = False
        try:
            creating_endpoint = True
            pipe_handle = create_guardian_executor_pipe(
                self._pipe_name,
                guardian_service_sid=self._guardian_service_sid,
                executor_user_sid=self._expected_executor.user_sid,
                executor_appcontainer_sid=self._expected_executor.appcontainer_sid,
                client_session_id=self._expected_executor.session_id,
                input_buffer_bytes=self._input_buffer_bytes,
                output_buffer_bytes=self._output_buffer_bytes,
            )
            creating_endpoint = False
            transferred_handle = pipe_handle
            pipe_handle = None
            handshake_options = {
                "expected_executor": self._expected_executor,
                "timeout_ms": timeout_ms,
                "preflight_admission": self._admit_pipe_peer,
            }
            if stop_event is not None:
                handshake_options["stop_event"] = stop_event
            channel = accept_guardian_executor_channel(
                transferred_handle, **handshake_options
            )
            if stop_event is not None and stop_event.is_set():
                raise WindowsPeerIdentityError("PIPE_SERVICE_STOP_REQUESTED")
            accepted = True
            if self._control_coordinator is None:
                # Explicitly opt-in compatibility path for isolated legacy tests.
                # The normal service host refuses to start without duplex control.
                if not self._allow_action_only_compatibility:
                    raise RuntimeError("DUPLEX_CONTROL_COORDINATOR_REQUIRED")
                reason = "MESSAGE_LIMIT_REACHED"
                while processed < max_messages:
                    self._gateway.serve_once(channel, timeout_ms=timeout_ms)
                    processed += 1
            else:
                multiplexer = AuthenticatedMessageMultiplexer(
                    channel,
                    inbound_handler=lambda message: self._handle_multiplexed_action(channel, message),
                    response_types={
                        "CONTROL_FREEZE": "CONTROL_FREEZE_ACK",
                        "CONTROL_RESUME": "CONTROL_RESUME_ACK",
                        "CONTROL_SHUTDOWN": "CONTROL_SHUTDOWN_ACK",
                    },
                    inbound_request_types={
                        "ACTION_AUTHORIZE": {"ACTION_AUTHORIZED", "ACTION_DENIED"},
                        "ACTION_EXECUTE": {"ACTION_STARTED", "ACTION_DENIED"},
                        "ACTION_ABORT": {"ACTION_ABORTED", "ACTION_DENIED"},
                        "ACTION_COMPLETE": {"ACTION_COMPLETED", "ACTION_DENIED"},
                    },
                    max_messages_per_connection=max_messages,
                    # ACTION_AUTHORIZE/EXECUTE/COMPLETE are causally ordered on
                    # this one authenticated connection; never race their handlers.
                    max_inbound_workers=1,
                    default_timeout_ms=timeout_ms,
                    receive_timeout_ms=receive_timeout_ms,
                    max_connection_lifetime_seconds=DEFAULT_MAX_CONNECTION_LIFETIME_SECONDS,
                )
                self._control_coordinator.attach(multiplexer)
                # A new authenticated Executor session never inherits the
                # previous peer's readiness. Re-freeze a RUNNING Guardian, or
                # explicitly synchronize the already-frozen/terminal state.
                snapshot = self._gateway.snapshot
                if snapshot.state is GuardianState.RUNNING:
                    freeze_result = self._gateway.freeze_for_new_executor_session()
                    if not freeze_result.applied:
                        raise RuntimeError("GUARDIAN_FREEZE_NOT_CONFIRMED")
                elif snapshot.state is GuardianState.FROZEN:
                    self._control_coordinator.notify_frozen(snapshot)
                elif snapshot.state in (GuardianState.DISENGAGING, GuardianState.DISENGAGED):
                    self._control_coordinator.begin_graceful_shutdown(
                        snapshot,
                        request_id=f"session-sync-{secrets.token_hex(8)}",
                    )
                synchronized = self._gateway.snapshot
                if snapshot.state is GuardianState.RUNNING:
                    if (
                        synchronized.state is not GuardianState.FROZEN
                        or synchronized.epoch <= snapshot.epoch
                        or synchronized.runtime_id != snapshot.runtime_id
                    ):
                        raise RuntimeError("GUARDIAN_FREEZE_STATE_NOT_CONFIRMED")
                elif (
                    synchronized.state is not snapshot.state
                    or synchronized.epoch != snapshot.epoch
                    or synchronized.runtime_id != snapshot.runtime_id
                ):
                    raise RuntimeError("GUARDIAN_SESSION_SYNC_STATE_CHANGED")
                reason = "SESSION_ENDED"
                # RT-51: the multiplexer enforces a per-read idle deadline. This
                # is only a backstop slightly beyond it, so it must also be an
                # IDLE deadline: restart it whenever the peer made progress.
                # A fixed deadline from session start would cut every active
                # session at ~receive_timeout+2 s and, because each new session
                # re-freezes a RUNNING Guardian, force a FREEZE/RESUME cycle.
                # Message volume stays bounded by max_messages_per_connection.
                idle_budget_seconds = receive_timeout_ms / 1000 + 2
                last_received = multiplexer.received_count
                deadline = time.monotonic() + idle_budget_seconds
                while True:
                    if multiplexer.wait_closed(timeout=0.1):
                        reason = multiplexer.close_reason
                        break
                    if stop_event is not None and stop_event.is_set():
                        reason = "SERVICE_STOP_REQUESTED"
                        multiplexer.close()
                        break
                    now = time.monotonic()
                    received = multiplexer.received_count
                    if received != last_received:
                        last_received = received
                        deadline = now + idle_budget_seconds
                    if now >= deadline:
                        reason = "SERVICE_WAIT_TIMEOUT"
                        multiplexer.close()
                        break
                processed = multiplexer.received_count
        except (WindowsPeerIdentityError, GuardianIpcHandshakeRejected) as error:
            # RT-50: the native pipe layer reports endpoint-creation failure
            # (the signature of a squatted first instance) and expired bounded
            # waits as WindowsPeerIdentityError, not OSError/TimeoutError. Keep
            # them distinguishable from an actually rejected peer so operators
            # and any future accept loop can tell squatting, idleness and a
            # hostile peer apart. All of these still fail closed.
            if getattr(error, "code", None) == "PIPE_SERVICE_STOP_REQUESTED":
                reason = "SERVICE_STOP_REQUESTED"
            elif creating_endpoint and isinstance(error, WindowsPeerIdentityError):
                reason = "ENDPOINT_CREATE_FAILED"
            elif getattr(error, "code", None) in _PIPE_TIMEOUT_CODES:
                reason = "CONNECTION_CLOSED_OR_TIMED_OUT"
            else:
                reason = "PEER_OR_HANDSHAKE_REJECTED"
        except (TimeoutError, OSError):
            reason = "CONNECTION_CLOSED_OR_TIMED_OUT"
        except Exception:
            # Storage, gateway or transport failures never become permission.
            reason = "SESSION_FAILED_CLOSED"
        finally:
            try:
                # Revoke the old connection before a queued handler can begin
                # another protected operation after transport teardown starts.
                if channel is not None:
                    connection = channel.executor_connection
                    if connection is not None:
                        try:
                            self._gateway.drop_connection(connection)
                        except Exception:
                            cleanup_failed = True
                            reason = "CONNECTION_GRANT_REVOCATION_FAILED"
                            # Keep the local Guardian gate shut if revocation
                            # itself could not be proven.
                            try:
                                self._gateway.freeze_for_new_executor_session()
                                snapshot = self._gateway.snapshot
                                if snapshot.state is GuardianState.RUNNING:
                                    reason = "GUARDIAN_FREEZE_AFTER_REVOCATION_FAILURE_FAILED"
                            except Exception:
                                reason = "GUARDIAN_FREEZE_AFTER_REVOCATION_FAILURE_FAILED"

                if multiplexer is not None:
                    if self._control_coordinator is not None:
                        try:
                            self._control_coordinator.detach(multiplexer)
                        except Exception:
                            cleanup_failed = True
                            reason = "CONTROL_COORDINATOR_DETACH_FAILED"
                    try:
                        multiplexer.close()
                    except Exception:
                        cleanup_failed = True
                        reason = "MULTIPLEXER_CLOSE_FAILED"
                    try:
                        processed = multiplexer.received_count
                    except Exception:
                        cleanup_failed = True
                        reason = "MULTIPLEXER_STATE_UNAVAILABLE"

                if channel is not None:
                    try:
                        channel.close()
                    except Exception:
                        cleanup_failed = True
                        reason = "CHANNEL_CLOSE_FAILED"
                elif pipe_handle is not None:
                    # Covers failures before ownership transfers to the handshake.
                    from guardian.windows_identity import close_guardian_named_pipe
                    try:
                        close_guardian_named_pipe(pipe_handle)
                    except Exception:
                        cleanup_failed = True
                        reason = "PIPE_CLOSE_FAILED"

                if multiplexer is not None:
                    try:
                        workers_stopped = multiplexer.wait_threads_stopped(timeout=5.0)
                    except Exception:
                        workers_stopped = False
                    if not workers_stopped:
                        cleanup_failed = True
                        reason = "INBOUND_WORKERS_DID_NOT_STOP"

                if cleanup_failed:
                    self._fatal_shutdown.set()
                    if stop_event is not None:
                        stop_event.set()
            finally:
                self._serve_lock.release()

        return GuardianIpcServiceResult(accepted, processed, reason)
