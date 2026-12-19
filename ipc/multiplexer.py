"""Concurrent request/response and peer-initiated message multiplexing.

This adapter sits above an already authenticated, full-duplex channel. It
serializes no policy decisions: inbound requests are passed to a caller-owned
handler, and responses are correlated to the exact pending request. A timeout
or protocol mismatch closes the channel because the remote outcome is unknown.
"""
from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any


class MultiplexerRejected(RuntimeError):
    """Fail-closed authenticated-message dispatch error."""

    def __init__(self, code: str) -> None:
        if type(code) is not str or not code or len(code) > 64:
            raise ValueError("code must be a bounded non-empty string")
        self.code = code
        super().__init__(code)


@dataclass(slots=True)
class _PendingResponse:
    expected_type: str
    event: threading.Event
    response: Mapping[str, Any] | None = None
    error: BaseException | None = None


class AuthenticatedMessageMultiplexer:
    """One receive pump for correlated requests and peer-initiated requests.

    The wrapped channel must already provide authenticated, integrity-protected
    send_message()/receive_message() methods. The multiplexer does not
    authenticate peers, persist replay state, or make a timed-out operation
    safe to retry. Request IDs must be unique for the lifetime of a connection.
    """

    def __init__(
        self,
        channel: Any,
        *,
        inbound_handler: Callable[[Mapping[str, Any]], Mapping[str, Any]],
        response_types: Mapping[str, str],
        max_pending: int = 32,
        default_timeout_ms: int = 5000,
    ) -> None:
        if not callable(getattr(channel, "send_message", None)) or not callable(
            getattr(channel, "receive_message", None)
        ):
            raise TypeError("channel must expose authenticated send/receive methods")
        if not callable(inbound_handler):
            raise TypeError("inbound_handler must be callable")
        if not isinstance(response_types, Mapping) or not response_types:
            raise ValueError("response_types must be a non-empty mapping")
        normalized: dict[str, str] = {}
        for request_type, response_type in response_types.items():
            if (
                type(request_type) is not str or not request_type
                or type(response_type) is not str or not response_type
            ):
                raise ValueError("request and response types must be non-empty exact strings")
            normalized[request_type] = response_type
        if type(max_pending) is not int or not 1 <= max_pending <= 1024:
            raise ValueError("max_pending must be between 1 and 1024")
        if type(default_timeout_ms) is not int or not 1 <= default_timeout_ms <= 120000:
            raise ValueError("default_timeout_ms is out of range")

        self._channel = channel
        self._inbound_handler = inbound_handler
        self._response_types = normalized
        self._known_response_types = frozenset(normalized.values())        self._max_pending = max_pending
        self._default_timeout_ms = default_timeout_ms
        self._lock = threading.RLock()
        self._pending: dict[str, _PendingResponse] = {}
        self._used_request_ids: set[str] = set()
        self._closed = False
        self._close_reason = "MULTIPLEXER_CLOSED"
        self._reader = threading.Thread(
            target=self._reader_loop,
            name="jarvis-ipc-receive-pump",
            daemon=True,
        )
        self._reader.start()

    @property
    def closed(self) -> bool:
        with self._lock:
            return self._closed

    @property
    def pending_count(self) -> int:
        with self._lock:
            return len(self._pending)

    def request(
        self,
        message: Mapping[str, Any],
        *,
        expected_response_type: str,
        timeout_ms: int | None = None,
    ) -> Mapping[str, Any]:
        envelope = self._validate_envelope(message)
        if type(expected_response_type) is not str or not expected_response_type:
            raise ValueError("expected_response_type must be a non-empty string")
        request_id = envelope["request_id"]
        kind = envelope["message_type"]
        configured_response = self._response_types.get(kind)
        if configured_response != expected_response_type:
            raise MultiplexerRejected("UNEXPECTED_RESPONSE_CONTRACT")
        wait_ms = self._default_timeout_ms if timeout_ms is None else timeout_ms
        if type(wait_ms) is not int or not 1 <= wait_ms <= 120000:
            raise ValueError("timeout_ms is out of range")

        pending = _PendingResponse(expected_type=expected_response_type, event=threading.Event())
        with self._lock:
            if self._closed:
                raise MultiplexerRejected(self._close_reason)
            if request_id in self._used_request_ids:
                raise MultiplexerRejected("REQUEST_ID_REUSED")
            if len(self._pending) >= self._max_pending:
                raise MultiplexerRejected("PENDING_LIMIT_REACHED")
            self._used_request_ids.add(request_id)
            self._pending[request_id] = pending

        try:
            self._channel.send_message(dict(envelope), timeout_ms=wait_ms)
        except BaseException as exc:
            self._fail_closed("SEND_FAILED", exc)
            raise MultiplexerRejected("SEND_FAILED") from exc

        if not pending.event.wait(wait_ms / 1000):
            self._fail_closed("RESPONSE_TIMEOUT")
            raise TimeoutError("authenticated IPC response timed out; channel closed")
        if pending.error is not None:
            raise MultiplexerRejected("RESPONSE_DISPATCH_FAILED") from pending.error
        if pending.response is None:
            raise MultiplexerRejected("RESPONSE_MISSING")
        return pending.response

    def close(self) -> None:
        self._fail_closed("MULTIPLEXER_CLOSED")

    def _reader_loop(self) -> None:
        try:
            while True:
                with self._lock:
                    if self._closed:
                        return
                try:
                    incoming = self._channel.receive_message(
                        timeout_ms=self._default_timeout_ms
                    )
                except TimeoutError:
                    # Idle receive timeouts are not peer failure. A request's
                    # own deadline is enforced by request(), which closes the
                    # channel when its outcome becomes ambiguous.
                    continue
                envelope = self._validate_envelope(incoming)
                request_id = envelope["request_id"]
                with self._lock:
                    if self._closed:
                        return
                    pending = self._pending.get(request_id)
                    incoming_type = envelope["message_type"]
                    if incoming_type in self._known_response_types:
                        if pending is None:
                            raise MultiplexerRejected("UNMATCHED_RESPONSE")
                        if incoming_type != pending.expected_type:
                            pending.error = MultiplexerRejected("RESPONSE_TYPE_MISMATCH")
                            pending.event.set()
                            self._fail_closed("RESPONSE_TYPE_MISMATCH")
                            return
                        pending.response = dict(envelope)
                        pending.event.set()
                        del self._pending[request_id]
                        continue

                # A message whose type is not a response type is a
                # peer-initiated request. Request IDs may overlap across
                # directions; response type plus ID determines correlation.
                response = self._inbound_handler(envelope)
                response_envelope = self._validate_envelope(response)
                if response_envelope["request_id"] != request_id:
                    raise MultiplexerRejected("INBOUND_RESPONSE_ID_MISMATCH")
                self._channel.send_message(
                    dict(response_envelope),
                    timeout_ms=self._default_timeout_ms,
                )
        except BaseException as exc:
            self._fail_closed("RECEIVE_OR_DISPATCH_FAILED", exc)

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
        if (
            type(request_id) is not str or not 1 <= len(request_id) <= 128
            or any(not (c.isalnum() or c in "._:-") for c in request_id)
        ):
            raise MultiplexerRejected("REQUEST_ID_INVALID")
        if not isinstance(value.get("body"), Mapping):
            raise MultiplexerRejected("BODY_NOT_OBJECT")
        return value

    def _fail_closed(
        self,
        reason: str,
        error: BaseException | None = None,
    ) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._close_reason = reason
            pending = tuple(self._pending.values())
            self._pending.clear()
            for item in pending:
                item.error = error or MultiplexerRejected(reason)
                item.event.set()
        try:
            self._channel.close()
        except Exception:
            pass
