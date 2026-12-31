"""Concurrent request/response and peer-initiated message multiplexing.

The wrapped channel must already authenticate and integrity-protect messages.
This adapter adds bounded correlation and allowlisted dispatch, not policy.
"""
from __future__ import annotations

import math
import queue
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any


# Same contract as the frame codec in ipc.protocol: ASCII identifiers only.
_REQUEST_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


class MultiplexerRejected(RuntimeError):
    def __init__(self, code: str) -> None:
        if type(code) is not str or not code or len(code) > 64:
            raise ValueError("code must be a bounded non-empty string")
        self.code = code
        super().__init__(code)


@dataclass(slots=True)
class _PendingResponse:
    expected_types: frozenset[str]
    event: threading.Event
    response: Mapping[str, Any] | None = None
    error: BaseException | None = None


_STOP = object()
DEFAULT_MAX_CONNECTION_LIFETIME_SECONDS = 60 * 60


class AuthenticatedMessageMultiplexer:
    """One receive pump, serialized writes and bounded peer-request workers.

    Request IDs are never evicted during a connection. The connection is
    retired after max_requests_per_connection requests to bound replay state.
    A reconnect must establish a fresh authenticated channel/session.
    """

    def __init__(
        self,
        channel: Any,
        *,
        inbound_handler: Callable[[Mapping[str, Any]], Mapping[str, Any]],
        response_types: Mapping[str, Any],
        inbound_request_types: Mapping[str, Any] | None = None,
        max_pending: int = 32,
        max_inbound_queue: int = 32,
        max_inbound_workers: int = 4,
        max_requests_per_connection: int = 4096,
        max_messages_per_connection: int = 512,
        default_timeout_ms: int = 5000,
        receive_timeout_ms: int = 120000,
        max_connection_lifetime_seconds: int | float = DEFAULT_MAX_CONNECTION_LIFETIME_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not callable(getattr(channel, "send_message", None)) or not callable(
            getattr(channel, "receive_message", None)
        ):
            raise TypeError("channel must expose authenticated send/receive methods")
        if not callable(inbound_handler):
            raise TypeError("inbound_handler must be callable")
        self._response_types = self._type_map(response_types, "response_types", False)
        self._known_response_types = frozenset().union(*self._response_types.values())
        self._inbound_request_types = self._type_map(
            {} if inbound_request_types is None else inbound_request_types,
            "inbound_request_types", True,
        )
        if self._known_response_types.intersection(self._inbound_request_types):
            raise ValueError("a message type cannot be both a response and an inbound request")
        for name, value, maximum in (
            ("max_pending", max_pending, 1024),
            ("max_inbound_queue", max_inbound_queue, 1024),
            ("max_inbound_workers", max_inbound_workers, 16),
            ("max_requests_per_connection", max_requests_per_connection, 1_000_000),
            ("max_messages_per_connection", max_messages_per_connection, 1_000_000),
            ("default_timeout_ms", default_timeout_ms, 120000),
            ("receive_timeout_ms", receive_timeout_ms, 120000),
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError(f"{name} is out of range")
        if (
            type(max_connection_lifetime_seconds) not in (int, float)
            or not math.isfinite(max_connection_lifetime_seconds)
            or not 0 < max_connection_lifetime_seconds <= 24 * 60 * 60
        ):
            raise ValueError("max_connection_lifetime_seconds must be greater than 0 and at most 86400")
        if not callable(clock):
            raise TypeError("clock must be callable")
        started_at = clock()
        if type(started_at) not in (int, float) or not math.isfinite(started_at):
            raise ValueError("clock must return a finite number")
        self._channel = channel
        self._handler = inbound_handler
        self._max_pending = max_pending
        self._max_requests = max_requests_per_connection
        self._max_messages = max_messages_per_connection
        self._received_count = 0
        self._timeout = default_timeout_ms
        self._receive_timeout = receive_timeout_ms
        self._max_connection_lifetime = float(max_connection_lifetime_seconds)
        self._clock = clock
        self._started_at = float(started_at)
        self._lock = threading.RLock()
        self._write_lock = threading.Lock()
        self._pending: dict[str, _PendingResponse] = {}
        self._used_ids: set[tuple[str, str]] = set()
        self._sent_count = 0
        self._closed = False
        self._close_reason = "MULTIPLEXER_CLOSED"
        self._closed_event = threading.Event()
        self._inbound = queue.Queue(maxsize=max_inbound_queue)
        self._workers = [
            threading.Thread(target=self._worker_loop, name=f"jarvis-ipc-dispatch-{i}", daemon=True)
            for i in range(max_inbound_workers)
        ]
        self._reader = threading.Thread(target=self._reader_loop, name="jarvis-ipc-receive-pump", daemon=True)
        started_threads: list[threading.Thread] = []
        try:
            for worker in self._workers:
                worker.start()
                started_threads.append(worker)
            self._reader.start()
            started_threads.append(self._reader)
        except BaseException:
            # A partially-started pool must not leak idle daemon workers or a
            # receive thread after construction has failed.
            with self._lock:
                self._closed = True
                self._close_reason = "MULTIPLEXER_THREAD_START_FAILED"
            self._closed_event.set()
            if self._reader.is_alive() and self._reader not in started_threads:
                started_threads.append(self._reader)
            close_channel = getattr(self._channel, "close", None)
            if callable(close_channel):
                try:
                    close_channel()
                except Exception:
                    pass
            for thread in started_threads:
                if thread is not threading.current_thread():
                    thread.join(timeout=1.0)
            raise

    @staticmethod
    def _type_map(value: Mapping[str, Any], name: str, allow_empty: bool) -> dict[str, frozenset[str]]:
        if not isinstance(value, Mapping) or (not allow_empty and not value):
            raise ValueError(f"{name} must be a {'possibly empty' if allow_empty else 'non-empty'} mapping")
        result: dict[str, frozenset[str]] = {}
        for request_type, response_types in value.items():
            if type(request_type) is not str or not request_type:
                raise ValueError(f"{name} keys must be non-empty exact strings")
            candidates = (response_types,) if type(response_types) is str else response_types
            if not isinstance(candidates, (tuple, list, set, frozenset)) or not candidates:
                raise ValueError(f"{name} values must be response-type strings or non-empty collections")
            if any(type(item) is not str or not item for item in candidates):
                raise ValueError(f"{name} response types must be non-empty exact strings")
            result[request_type] = frozenset(candidates)
        return result

    @staticmethod
    def _expected_types(value: str | tuple[str, ...] | set[str] | frozenset[str]) -> frozenset[str]:
        candidates = (value,) if type(value) is str else value
        if not isinstance(candidates, (tuple, list, set, frozenset)) or not candidates:
            raise ValueError("expected_response_type must be a string or non-empty collection")
        if any(type(item) is not str or not item for item in candidates):
            raise ValueError("expected response types must be non-empty exact strings")
        return frozenset(candidates)

    @property
    def closed(self) -> bool:
        with self._lock:
            return self._closed

    @property
    def pending_count(self) -> int:
        with self._lock:
            return len(self._pending)

    @property
    def received_count(self) -> int:
        with self._lock:
            return self._received_count

    @property
    def close_reason(self) -> str:
        with self._lock:
            return self._close_reason

    def wait_closed(self, timeout: float | None = None) -> bool:
        if timeout is not None and (type(timeout) not in (int, float) or timeout < 0):
            raise ValueError("timeout must be None or a non-negative number")
        return self._closed_event.wait(timeout)

    def wait_threads_stopped(self, timeout: float | None = None) -> bool:
        """Wait for the reader and every inbound handler worker to exit.

        Closing the channel does not cancel Python handler code already running.
        Callers that may accept another authenticated session must verify that
        the previous session's threads have drained before reusing the service.
        """
        if timeout is not None and (
            type(timeout) not in (int, float)
            or not math.isfinite(timeout)
            or timeout < 0
        ):
            raise ValueError("timeout must be None or a finite non-negative number")
        deadline = None if timeout is None else time.monotonic() + float(timeout)
        current = threading.current_thread()
        threads = (self._reader, *self._workers)
        for thread in threads:
            if thread is current:
                continue
            remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
            if remaining == 0:
                break
            thread.join(remaining)
        return all(not thread.is_alive() for thread in threads if thread is not current)

    def request(
        self, message: Mapping[str, Any], *, expected_response_type: str | tuple[str, ...] | set[str] | frozenset[str],
        timeout_ms: int | None = None,
    ) -> Mapping[str, Any]:
        if not self._ensure_lifetime():
            raise MultiplexerRejected(self.close_reason)
        envelope = self._validate_envelope(message)
        expected_types = self._expected_types(expected_response_type)
        request_id, kind = envelope["request_id"], envelope["message_type"]
        request_key = (request_id, kind)
        if self._response_types.get(kind) != expected_types:
            raise MultiplexerRejected("UNEXPECTED_RESPONSE_CONTRACT")
        wait_ms = self._timeout if timeout_ms is None else timeout_ms
        if type(wait_ms) is not int or not 1 <= wait_ms <= 120000:
            raise ValueError("timeout_ms is out of range")
        pending = _PendingResponse(expected_types, threading.Event())
        with self._lock:
            if self._closed:
                raise MultiplexerRejected(self._close_reason)
            if request_key in self._used_ids:
                raise MultiplexerRejected("REQUEST_ID_REUSED")
            if request_id in self._pending:
                raise MultiplexerRejected("REQUEST_ID_ALREADY_PENDING")
            if self._sent_count >= self._max_requests:
                retire = True
            else:
                retire = False
                if len(self._pending) >= self._max_pending:
                    raise MultiplexerRejected("PENDING_LIMIT_REACHED")
                self._used_ids.add(request_key)
                self._sent_count += 1
                self._pending[request_id] = pending
        if retire:
            self._fail_closed("CONNECTION_REQUEST_LIMIT_REACHED")
            raise MultiplexerRejected("CONNECTION_REQUEST_LIMIT_REACHED")
        try:
            self._send(envelope, wait_ms)
        except BaseException as exc:
            if self.closed:
                raise MultiplexerRejected(self.close_reason) from exc
            self._fail_closed("SEND_FAILED")
            raise MultiplexerRejected("SEND_FAILED") from exc
        remaining_ms = self._remaining_lifetime_ms()
        if remaining_ms <= 0:
            self._fail_closed("CONNECTION_LIFETIME_EXPIRED")
            raise MultiplexerRejected(self.close_reason)
        if not pending.event.wait(min(wait_ms, remaining_ms) / 1000):
            if self._remaining_lifetime_ms() <= 0:
                self._fail_closed("CONNECTION_LIFETIME_EXPIRED")
                raise MultiplexerRejected(self.close_reason)
            self._fail_closed("RESPONSE_TIMEOUT")
            raise TimeoutError("authenticated IPC response timed out; channel closed")
        if pending.error is not None:
            raise MultiplexerRejected("RESPONSE_DISPATCH_FAILED") from pending.error
        if pending.response is None:
            raise MultiplexerRejected("RESPONSE_MISSING")
        return pending.response

    def _send(self, message: Mapping[str, Any], timeout_ms: int) -> None:
        # The underlying pipe/HMAC writer is not assumed thread-safe. Clamp
        # writes to the remaining absolute session lifetime as well.
        with self._write_lock:
            remaining_ms = self._remaining_lifetime_ms()
            if remaining_ms <= 0:
                self._fail_closed("CONNECTION_LIFETIME_EXPIRED")
                raise MultiplexerRejected(self.close_reason)
            with self._lock:
                if self._closed:
                    raise OSError(self._close_reason)
            self._channel.send_message(
                dict(message), timeout_ms=min(timeout_ms, remaining_ms)
            )

    def close(self) -> None:
        self._fail_closed("MULTIPLEXER_CLOSED")

    def _reader_loop(self) -> None:
        try:
            while True:
                with self._lock:
                    if self._closed:
                        return
                remaining_ms = self._remaining_lifetime_ms()
                if remaining_ms <= 0:
                    self._fail_closed("CONNECTION_LIFETIME_EXPIRED")
                    return
                # The absolute lifetime is independent of message activity.
                # Clamp each native read so an idle peer cannot keep the
                # authenticated channel alive beyond the session deadline.
                read_timeout_ms = min(self._receive_timeout, remaining_ms)
                try:
                    incoming = self._channel.receive_message(
                        timeout_ms=read_timeout_ms
                    )
                except TimeoutError:
                    # If the read was capped by the absolute deadline, its
                    # timeout is the session-expiry event. Do not depend on
                    # sub-millisecond float rounding from the native wait.
                    if (
                        remaining_ms <= self._receive_timeout
                        or self._remaining_lifetime_ms() <= 0
                    ):
                        self._fail_closed("CONNECTION_LIFETIME_EXPIRED")
                        return
                    raise
                # A frame that arrives at/after the deadline is not accepted,
                # even if the native read completed at the timeout boundary.
                if self._remaining_lifetime_ms() <= 0:
                    self._fail_closed("CONNECTION_LIFETIME_EXPIRED")
                    return
                envelope = self._validate_envelope(incoming)
                request_id, kind = envelope["request_id"], envelope["message_type"]
                with self._lock:
                    if self._closed:
                        return
                    self._received_count += 1
                    if self._received_count > self._max_messages:
                        raise MultiplexerRejected("CONNECTION_MESSAGE_LIMIT_REACHED")
                    pending = self._pending.get(request_id)
                    if pending is not None and kind in pending.expected_types:
                        pending.response = dict(envelope)
                        pending.event.set()
                        del self._pending[request_id]
                        continue
                    if kind in self._known_response_types:
                        if pending is None:
                            raise MultiplexerRejected("UNMATCHED_RESPONSE")
                        pending.error = MultiplexerRejected("RESPONSE_TYPE_MISMATCH")
                        pending.event.set()
                        raise MultiplexerRejected("RESPONSE_TYPE_MISMATCH")
                    if kind not in self._inbound_request_types:
                        raise MultiplexerRejected("INBOUND_MESSAGE_TYPE_NOT_ALLOWED")
                try:
                    self._inbound.put_nowait(dict(envelope))
                except queue.Full as exc:
                    raise MultiplexerRejected("INBOUND_QUEUE_LIMIT_REACHED") from exc
        except BaseException:
            self._fail_closed("RECEIVE_OR_DISPATCH_FAILED")

    def _worker_loop(self) -> None:
        while True:
            try:
                item = self._inbound.get(timeout=0.1)
            except queue.Empty:
                with self._lock:
                    if self._closed:
                        return
                continue
            if item is _STOP:
                self._inbound.task_done()
                return
            try:
                with self._lock:
                    if self._closed:
                        return
                # Do not dispatch work that was queued before, but only
                # scheduled after, the absolute session deadline.
                if not self._ensure_lifetime():
                    return
                request = self._validate_envelope(item)
                response = self._validate_envelope(self._handler(request))
                if response["request_id"] != request["request_id"]:
                    raise MultiplexerRejected("INBOUND_RESPONSE_ID_MISMATCH")
                if response["message_type"] not in self._inbound_request_types[request["message_type"]]:
                    raise MultiplexerRejected("INBOUND_RESPONSE_TYPE_MISMATCH")
                self._send(response, self._timeout)
            except BaseException:
                self._fail_closed("INBOUND_HANDLER_FAILED")
                return
            finally:
                self._inbound.task_done()

    @staticmethod
    def _validate_envelope(value: object) -> Mapping[str, Any]:
        if not isinstance(value, Mapping):
            raise MultiplexerRejected("MESSAGE_NOT_OBJECT")
        if set(value.keys()) != {"schema_version", "message_type", "request_id", "body"}:
            raise MultiplexerRejected("ENVELOPE_SCHEMA_MISMATCH")
        if type(value.get("schema_version")) is not int or value.get("schema_version") != 1:
            raise MultiplexerRejected("SCHEMA_VERSION_UNSUPPORTED")
        if type(value.get("message_type")) is not str or not value.get("message_type"):
            raise MultiplexerRejected("MESSAGE_TYPE_INVALID")
        request_id = value.get("request_id")
        if type(request_id) is not str or not _REQUEST_ID.fullmatch(request_id):
            raise MultiplexerRejected("REQUEST_ID_INVALID")
        if not isinstance(value.get("body"), Mapping):
            raise MultiplexerRejected("BODY_NOT_OBJECT")
        return value

    def _remaining_lifetime_ms(self) -> int:
        try:
            now = self._clock()
        except Exception:
            self._fail_closed("SESSION_CLOCK_FAILED")
            return 0
        if type(now) not in (int, float) or not math.isfinite(now):
            self._fail_closed("SESSION_CLOCK_FAILED")
            return 0
        remaining = self._max_connection_lifetime - (float(now) - self._started_at)
        if remaining <= 0:
            return 0
        return max(1, math.ceil(remaining * 1000))

    def _ensure_lifetime(self) -> bool:
        if self.closed:
            return False
        if self._remaining_lifetime_ms() <= 0:
            self._fail_closed("CONNECTION_LIFETIME_EXPIRED")
            return False
        return not self.closed

    def _fail_closed(self, reason: str) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._close_reason = reason
            self._closed_event.set()
            pending = tuple(self._pending.values())
            self._pending.clear()
            for item in pending:
                item.error = MultiplexerRejected(reason)
                item.event.set()
        try:
            self._channel.close()
        except Exception:
            pass
        for _ in self._workers:
            try:
                self._inbound.put_nowait(_STOP)
            except queue.Full:
                break
