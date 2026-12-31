"""Concurrency and fail-closed tests for authenticated IPC multiplexing."""
import queue
import threading
import time
import unittest

from ipc.multiplexer import (
    DEFAULT_MAX_CONNECTION_LIFETIME_SECONDS,
    AuthenticatedMessageMultiplexer,
    MultiplexerRejected,
)


class _Endpoint:
    def __init__(self):
        self.incoming = queue.Queue()
        self.peer = None
        self.closed = False
        self.lock = threading.Lock()

    def send_message(self, message, *, timeout_ms=5000):
        with self.lock:
            if self.closed:
                raise OSError("closed")
            self.peer.incoming.put(dict(message), timeout=timeout_ms / 1000)

    def receive_message(self, *, timeout_ms=5000):
        try:
            item = self.incoming.get(timeout=timeout_ms / 1000)
        except queue.Empty:
            raise TimeoutError("empty")
        if item is _STOP:
            raise OSError("peer closed")
        return item

    def close(self):
        with self.lock:
            if self.closed:
                return
            self.closed = True
        self.incoming.put(_STOP)


_STOP = object()


class _ProgressLifetimeEndpoint:
    def __init__(self, clock):
        self.clock = clock
        self.timeouts = []
        self.sent = []
        self.incoming = queue.Queue()
        self.closed = False

    def send_message(self, message, *, timeout_ms=5000):
        self.sent.append(dict(message))
        self.incoming.put(dict(message))

    def receive_message(self, *, timeout_ms=5000):
        self.timeouts.append(timeout_ms)
        if len(self.timeouts) == 1:
            try:
                self.incoming.get(timeout=timeout_ms / 1000)
            except queue.Empty:
                raise TimeoutError("request was not sent")
            self.clock.advance(0.4)
            return _message("ACK", "progress-request")
        self.clock.advance(timeout_ms / 1000)
        raise TimeoutError("absolute lifetime elapsed")

    def close(self):
        self.closed = True


class _FakeClock:
    def __init__(self, value=100.0):
        self.value = value

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += seconds


class _LifetimeEndpoint:
    def __init__(self, clock):
        self.clock = clock
        self.timeouts = []
        self.closed = False

    def send_message(self, message, *, timeout_ms=5000):
        raise AssertionError("expired session must not send")

    def receive_message(self, *, timeout_ms=5000):
        self.timeouts.append(timeout_ms)
        self.clock.advance(timeout_ms / 1000)
        raise TimeoutError("bounded receive elapsed")

    def close(self):
        self.closed = True


def _pair():
    left, right = _Endpoint(), _Endpoint()
    left.peer, right.peer = right, left
    return left, right


def _message(kind, request_id, body=None):
    return {"schema_version": 1, "message_type": kind, "request_id": request_id,
            "body": {} if body is None else body}


class AuthenticatedMessageMultiplexerTests(unittest.TestCase):
    def test_default_absolute_session_lifetime_is_one_hour(self):
        self.assertEqual(DEFAULT_MAX_CONNECTION_LIFETIME_SECONDS, 3600)

    def test_absolute_lifetime_clamps_receive_and_closes_session(self):
        clock = _FakeClock()
        channel = _LifetimeEndpoint(clock)
        mux = AuthenticatedMessageMultiplexer(
            channel,
            inbound_handler=lambda message: _message("ACK", message["request_id"]),
            response_types={"REQUEST": "ACK"},
            receive_timeout_ms=120000,
            max_connection_lifetime_seconds=0.05,
            clock=clock,
        )
        try:
            self.assertTrue(mux.wait_closed(1))
            self.assertEqual(channel.timeouts, [50])
            self.assertEqual(mux.close_reason, "CONNECTION_LIFETIME_EXPIRED")
            self.assertTrue(channel.closed)
        finally:
            mux.close()

    def test_absolute_lifetime_is_not_refreshed_by_successful_message_progress(self):
        clock = _FakeClock()
        channel = _ProgressLifetimeEndpoint(clock)
        mux = AuthenticatedMessageMultiplexer(
            channel,
            inbound_handler=lambda message: _message("UNUSED", message["request_id"]),
            response_types={"REQUEST": "ACK"},
            receive_timeout_ms=120000,
            max_connection_lifetime_seconds=1.0,
            clock=clock,
        )
        try:
            response = mux.request(
                _message("REQUEST", "progress-request"),
                expected_response_type="ACK",
            )
            self.assertEqual(response["message_type"], "ACK")
            self.assertTrue(mux.wait_closed(1))
            self.assertEqual(channel.timeouts, [1000, 600])
            self.assertEqual(mux.close_reason, "CONNECTION_LIFETIME_EXPIRED")
            self.assertTrue(channel.closed)
        finally:
            mux.close()

    def test_expired_session_rejects_request_before_transport_send(self):
        clock = _FakeClock()
        left, right = _pair()
        mux = AuthenticatedMessageMultiplexer(
            left,
            inbound_handler=lambda message: _message("ACK", message["request_id"]),
            response_types={"REQUEST": "ACK"},
            max_connection_lifetime_seconds=5,
            clock=clock,
        )
        try:
            clock.advance(5)
            with self.assertRaisesRegex(
                MultiplexerRejected, "CONNECTION_LIFETIME_EXPIRED"
            ):
                mux.request(
                    _message("REQUEST", "after-expiry"),
                    expected_response_type="ACK",
                )
            self.assertTrue(mux.closed)
            self.assertEqual(mux.close_reason, "CONNECTION_LIFETIME_EXPIRED")
            self.assertTrue(right.incoming.empty())
        finally:
            mux.close()
            right.close()

    def test_absolute_session_lifetime_configuration_is_bounded(self):
        left, right = _pair()
        try:
            for invalid in (0, -1, 86401, float("inf"), float("nan"), True):
                with self.subTest(value=invalid):
                    with self.assertRaises(ValueError):
                        AuthenticatedMessageMultiplexer(
                            left,
                            inbound_handler=lambda message: _message("ACK", message["request_id"]),
                            response_types={"REQUEST": "ACK"},
                            max_connection_lifetime_seconds=invalid,
                        )
        finally:
            left.close()
            right.close()

    def test_configuration_rejects_response_and_inbound_request_type_overlap(self):
        left, right = _pair()
        with self.assertRaisesRegex(ValueError, "both a response and an inbound request"):
            AuthenticatedMessageMultiplexer(
                left,
                inbound_handler=lambda message: _message("NOTICE_ACK", message["request_id"]),
                response_types={"ACTION": "NOTICE"},
                inbound_request_types={"NOTICE": "NOTICE_ACK"},
            )
        left.close()
        right.close()

    def test_peer_initiated_request_is_dispatched_while_local_request_waits(self):
        guardian_wire, executor_wire = _pair()
        guardian = AuthenticatedMessageMultiplexer(
            guardian_wire,
            inbound_handler=lambda m: _message("ACTION_AUTHORIZED", m["request_id"], {"grant": "synthetic"}),
            response_types={"CONTROL_FREEZE": "CONTROL_FREEZE_ACK"},
            inbound_request_types={"ACTION_AUTHORIZE": "ACTION_AUTHORIZED"},
        )
        executor = AuthenticatedMessageMultiplexer(
            executor_wire,
            inbound_handler=lambda m: _message("CONTROL_FREEZE_ACK", m["request_id"], {"accepted": True}),
            response_types={"ACTION_AUTHORIZE": "ACTION_AUTHORIZED"},
            inbound_request_types={"CONTROL_FREEZE": "CONTROL_FREEZE_ACK"},
        )
        try:
            freeze_result = []
            thread = threading.Thread(target=lambda: freeze_result.append(guardian.request(
                _message("CONTROL_FREEZE", "same-id"), expected_response_type="CONTROL_FREEZE_ACK")))
            thread.start()
            action = executor.request(_message("ACTION_AUTHORIZE", "same-id"),
                                      expected_response_type="ACTION_AUTHORIZED")
            thread.join(1)
            self.assertFalse(thread.is_alive())
            self.assertEqual(action["body"]["grant"], "synthetic")
            self.assertTrue(freeze_result[0]["body"]["accepted"])
        finally:
            guardian.close()
            executor.close()

    def test_unmatched_response_is_rejected(self):
        left, right = _pair()
        mux = AuthenticatedMessageMultiplexer(left, inbound_handler=lambda m: _message("UNUSED_ACK", m["request_id"]),
            response_types={"REQUEST": "EXPECTED_ACK"}, default_timeout_ms=100)
        try:
            right.send_message(_message("EXPECTED_ACK", "not-pending"), timeout_ms=100)
            deadline = time.monotonic() + 1
            while not mux.closed and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertTrue(mux.closed)
        finally:
            mux.close()
            right.close()

    def test_same_logical_request_id_is_allowed_across_distinct_action_phases(self):
        left, right = _pair()
        mux = AuthenticatedMessageMultiplexer(
            left,
            inbound_handler=lambda m: _message("ACK", m["request_id"]),
            response_types={"ACTION_AUTHORIZE": "ACK", "ACTION_EXECUTE": "ACK"},
        )
        peer = AuthenticatedMessageMultiplexer(
            right,
            inbound_handler=lambda m: _message("ACK", m["request_id"]),
            response_types={"OTHER": "OTHER_ACK"},
            inbound_request_types={"ACTION_AUTHORIZE": "ACK", "ACTION_EXECUTE": "ACK"},
        )
        try:
            first = mux.request(_message("ACTION_AUTHORIZE", "logical-action-1"),
                                expected_response_type="ACK")
            second = mux.request(_message("ACTION_EXECUTE", "logical-action-1"),
                                 expected_response_type="ACK")
            self.assertEqual(first["request_id"], second["request_id"])
        finally:
            mux.close()
            peer.close()

    def test_rejects_reused_request_id(self):
        left, right = _pair()
        mux = AuthenticatedMessageMultiplexer(left, inbound_handler=lambda m: _message("RESPONSE", m["request_id"]),
            response_types={"REQUEST": "RESPONSE"})
        peer = AuthenticatedMessageMultiplexer(right, inbound_handler=lambda m: _message("RESPONSE", m["request_id"]),
            response_types={"REQUEST": "RESPONSE"}, inbound_request_types={"REQUEST": "RESPONSE"})
        try:
            mux.request(_message("REQUEST", "same"), expected_response_type="RESPONSE")
            with self.assertRaisesRegex(MultiplexerRejected, "REQUEST_ID_REUSED"):
                mux.request(_message("REQUEST", "same"), expected_response_type="RESPONSE")
        finally:
            mux.close()
            peer.close()

    def test_wrong_response_type_closes_channel(self):
        left, right = _pair()
        mux = AuthenticatedMessageMultiplexer(left, inbound_handler=lambda m: _message("UNUSED", m["request_id"]),
            response_types={"REQUEST": "EXPECTED"}, default_timeout_ms=100)
        peer = AuthenticatedMessageMultiplexer(right, inbound_handler=lambda m: _message("WRONG", m["request_id"]),
            response_types={"OTHER": "OTHER_ACK"}, inbound_request_types={"REQUEST": "WRONG"},
            default_timeout_ms=100)
        try:
            with self.assertRaises(MultiplexerRejected):
                mux.request(_message("REQUEST", "wrong-type"), expected_response_type="EXPECTED")
            self.assertTrue(mux.closed)
        finally:
            mux.close()
            peer.close()

    def test_timeout_closes_channel(self):
        left, right = _pair()
        mux = AuthenticatedMessageMultiplexer(left, inbound_handler=lambda m: _message("UNUSED", m["request_id"]),
            response_types={"REQUEST": "RESPONSE"}, default_timeout_ms=30)
        try:
            with self.assertRaises(TimeoutError):
                mux.request(_message("REQUEST", "timeout"), expected_response_type="RESPONSE", timeout_ms=30)
            self.assertTrue(mux.closed)
        finally:
            mux.close()
            right.close()

    def test_rejects_malformed_inbound_envelope_and_closes(self):
        left, right = _pair()
        mux = AuthenticatedMessageMultiplexer(left, inbound_handler=lambda m: _message("ACK", m["request_id"]),
            response_types={"REQUEST": "ACK"}, default_timeout_ms=100)
        try:
            right.send_message({"message_type": "BROKEN"}, timeout_ms=100)
            deadline = time.monotonic() + 1
            while not mux.closed and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertTrue(mux.closed)
        finally:
            mux.close()
            right.close()

    def test_pending_capacity_is_bounded(self):
        left, right = _pair()
        mux = AuthenticatedMessageMultiplexer(left, inbound_handler=lambda m: _message("ACK", m["request_id"]),
            response_types={"REQUEST": "ACK"}, max_pending=1, default_timeout_ms=100)
        try:
            result = []
            worker = threading.Thread(target=lambda: self._capture_error(mux, result))
            worker.start()
            deadline = time.monotonic() + 1
            while mux.pending_count == 0 and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertEqual(mux.pending_count, 1)
            with self.assertRaisesRegex(MultiplexerRejected, "PENDING_LIMIT_REACHED"):
                mux.request(_message("REQUEST", "second"), expected_response_type="ACK", timeout_ms=500)
            mux.close()
            worker.join(1)
            self.assertFalse(worker.is_alive())
            self.assertTrue(result)
        finally:
            mux.close()
            right.close()

    def test_unknown_peer_message_type_fails_closed(self):
        left, right = _pair()
        mux = AuthenticatedMessageMultiplexer(left, inbound_handler=lambda m: _message("ACK", m["request_id"]),
            response_types={"REQUEST": "ACK"})
        try:
            right.send_message(_message("UNLISTED_CONTROL", "unknown"))
            deadline = time.monotonic() + 1
            while not mux.closed and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertTrue(mux.closed)
        finally:
            mux.close()
            right.close()

    def test_slow_handler_does_not_block_receive_correlation(self):
        left, right = _pair()
        entered, release = threading.Event(), threading.Event()

        def handler(message):
            entered.set()
            release.wait(1)
            return _message("NOTICE_ACK", message["request_id"])

        mux = AuthenticatedMessageMultiplexer(left, inbound_handler=handler,
            response_types={"REQUEST": "RESPONSE"}, inbound_request_types={"NOTICE": "NOTICE_ACK"},
            default_timeout_ms=500)
        try:
            right.send_message(_message("NOTICE", "notice-1"))
            self.assertTrue(entered.wait(1))
            result = []
            thread = threading.Thread(target=lambda: result.append(mux.request(
                _message("REQUEST", "req-1"), expected_response_type="RESPONSE", timeout_ms=500)))
            thread.start()
            right.send_message(_message("RESPONSE", "req-1"))
            thread.join(0.5)
            self.assertFalse(thread.is_alive())
            self.assertEqual(result[0]["request_id"], "req-1")
        finally:
            release.set()
            mux.close()
            right.close()

    def test_connection_retires_at_bounded_request_count(self):
        left, right = _pair()
        mux = AuthenticatedMessageMultiplexer(left, inbound_handler=lambda m: _message("UNUSED", m["request_id"]),
            response_types={"REQUEST": "ACK"}, max_requests_per_connection=1, default_timeout_ms=100)
        peer = AuthenticatedMessageMultiplexer(right, inbound_handler=lambda m: _message("ACK", m["request_id"]),
            response_types={"OTHER": "OTHER_ACK"}, inbound_request_types={"REQUEST": "ACK"})
        try:
            mux.request(_message("REQUEST", "one"), expected_response_type="ACK")
            with self.assertRaisesRegex(MultiplexerRejected, "CONNECTION_REQUEST_LIMIT_REACHED"):
                mux.request(_message("REQUEST", "two"), expected_response_type="ACK")
            self.assertTrue(mux.closed)
        finally:
            mux.close()
            peer.close()

    def test_receive_deadline_is_terminal_not_an_idle_timeout(self):
        left, right = _pair()
        mux = AuthenticatedMessageMultiplexer(
            left,
            inbound_handler=lambda m: _message("ACK", m["request_id"]),
            response_types={"REQUEST": "ACK"},
            default_timeout_ms=100,
            receive_timeout_ms=20,
        )
        try:
            deadline = time.monotonic() + 1
            while not mux.closed and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertTrue(mux.closed)
        finally:
            mux.close()
            right.close()

    def test_alternative_response_types_are_explicitly_correlated(self):
        left, right = _pair()
        mux = AuthenticatedMessageMultiplexer(
            left,
            inbound_handler=lambda m: _message("UNUSED", m["request_id"]),
            response_types={"REQUEST": {"ACK", "DENIED"}},
            default_timeout_ms=200,
        )
        try:
            result = []
            thread = threading.Thread(target=lambda: result.append(mux.request(
                _message("REQUEST", "alternative"),
                expected_response_type={"ACK", "DENIED"},
                timeout_ms=200,
            )))
            thread.start()
            right.send_message(_message("DENIED", "alternative", {"reason": "FROZEN"}))
            thread.join(1)
            self.assertFalse(thread.is_alive())
            self.assertEqual(result[0]["message_type"], "DENIED")
        finally:
            mux.close()
            right.close()

    def test_slow_peer_handlers_cannot_overrun_bounded_dispatch_queue(self):
        left, right = _pair()
        entered = []
        entered_lock = threading.Lock()
        all_workers_entered = threading.Event()
        release = threading.Event()

        def slow_handler(message):
            with entered_lock:
                entered.append(message["request_id"])
                if len(entered) == 4:
                    all_workers_entered.set()
            release.wait(1)
            return _message("NOTICE_ACK", message["request_id"])

        mux = AuthenticatedMessageMultiplexer(
            left,
            inbound_handler=slow_handler,
            response_types={"REQUEST": "ACK"},
            inbound_request_types={"NOTICE": "NOTICE_ACK"},
            max_inbound_queue=1,
            default_timeout_ms=500,
        )
        try:
            for index in range(4):
                right.send_message(_message("NOTICE", f"active-{index}"))
                deadline = time.monotonic() + 1
                while len(entered) < index + 1 and time.monotonic() < deadline:
                    time.sleep(0.005)
                self.assertGreaterEqual(len(entered), index + 1)
            right.send_message(_message("NOTICE", "queued-1"))
            right.send_message(_message("NOTICE", "overflow-1"))
            deadline = time.monotonic() + 1
            while not mux.closed and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertTrue(mux.closed)
        finally:
            release.set()
            mux.close()
            right.close()

    def test_total_message_budget_is_enforced(self):
        left, right = _pair()
        mux = AuthenticatedMessageMultiplexer(
            left,
            inbound_handler=lambda m: _message("NOTICE_ACK", m["request_id"]),
            response_types={"REQUEST": "ACK"},
            inbound_request_types={"NOTICE": "NOTICE_ACK"},
            max_messages_per_connection=2,
            default_timeout_ms=200,
        )
        try:
            right.send_message(_message("NOTICE", "one"))
            right.send_message(_message("NOTICE", "two"))
            right.send_message(_message("NOTICE", "three"))
            deadline = time.monotonic() + 1
            while not mux.closed and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertTrue(mux.closed)
        finally:
            mux.close()
            right.close()

    @staticmethod
    def _capture_error(mux, result):
        try:
            mux.request(_message("REQUEST", "first"), expected_response_type="ACK", timeout_ms=1000)
        except Exception as exc:
            result.append(exc)


    def test_single_inbound_worker_preserves_request_order(self):
        left, right = _pair()
        entered = []
        first_started = threading.Event()
        second_started = threading.Event()
        release_first = threading.Event()

        def ordered_handler(message):
            request_id = message["request_id"]
            entered.append(request_id)
            if request_id == "ordered-first":
                first_started.set()
                release_first.wait(1)
            elif request_id == "ordered-second":
                second_started.set()
            return _message("NOTICE_ACK", request_id)

        mux = AuthenticatedMessageMultiplexer(
            left,
            inbound_handler=ordered_handler,
            response_types={"REQUEST": "ACK"},
            inbound_request_types={"NOTICE": "NOTICE_ACK"},
            max_inbound_queue=2,
            max_inbound_workers=1,
            default_timeout_ms=500,
        )
        try:
            right.send_message(_message("NOTICE", "ordered-first"))
            self.assertTrue(first_started.wait(1))
            right.send_message(_message("NOTICE", "ordered-second"))
            deadline = time.monotonic() + 1
            while mux.received_count < 2 and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertEqual(mux.received_count, 2)
            self.assertEqual(len(mux._workers), 1)
            self.assertFalse(second_started.wait(0.05))
            release_first.set()
            self.assertTrue(second_started.wait(1))
            deadline = time.monotonic() + 1
            while len(entered) < 2 and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertEqual(entered, ["ordered-first", "ordered-second"])
        finally:
            release_first.set()
            mux.close()
            right.close()


    def test_wait_threads_stopped_detects_and_drains_active_handler(self):
        left, right = _pair()
        entered = threading.Event()
        release = threading.Event()

        def blocking_handler(request):
            entered.set()
            self.assertTrue(release.wait(2))
            return _message("NOTICE_ACK", request["request_id"])

        mux = AuthenticatedMessageMultiplexer(
            left,
            inbound_handler=blocking_handler,
            response_types={"PING": "PONG"},
            inbound_request_types={"NOTICE": "NOTICE_ACK"},
            max_inbound_workers=1,
            default_timeout_ms=500,
        )
        try:
            right.send_message(_message("NOTICE", "blocked-handler"))
            self.assertTrue(entered.wait(1))
            mux.close()
            self.assertFalse(mux.wait_threads_stopped(timeout=0.02))
            release.set()
            self.assertTrue(mux.wait_threads_stopped(timeout=1))
        finally:
            release.set()
            mux.close()
            right.close()

    def test_constructor_failure_drains_workers_already_started(self):
        left, right = _pair()
        started = []
        original_start = threading.Thread.start

        def fail_second_start(thread):
            if not started:
                original_start(thread)
                started.append(thread)
                return
            raise OSError("synthetic thread-start failure")

        try:
            threading.Thread.start = fail_second_start
            with self.assertRaisesRegex(OSError, "synthetic thread-start failure"):
                AuthenticatedMessageMultiplexer(
                    left,
                    inbound_handler=lambda _message: None,
                    response_types={"PING": "PONG"},
                    max_inbound_workers=2,
                )
        finally:
            threading.Thread.start = original_start

        self.assertEqual(len(started), 1)
        self.assertFalse(started[0].is_alive())
        self.assertTrue(left.closed)
        right.close()


class RequestIdAlphabetTests(unittest.TestCase):
    def test_non_ascii_id_is_rejected_without_closing_the_session(self):
        endpoint = _Endpoint()
        endpoint.peer = _Endpoint()
        multiplexer = AuthenticatedMessageMultiplexer(
            endpoint,
            inbound_handler=lambda message: message,
            response_types={"PING": "PONG"},
        )
        self.addCleanup(multiplexer.close)

        for request_id in ("caf\u00e9", "id\u00b2", "\u4e2d"):
            with self.subTest(request_id=request_id):
                with self.assertRaises(MultiplexerRejected) as caught:
                    multiplexer.request(
                        _message("PING", request_id), expected_response_type="PONG"
                    )
                self.assertEqual(caught.exception.code, "REQUEST_ID_INVALID")
        self.assertFalse(multiplexer.closed)
        self.assertTrue(endpoint.peer.incoming.empty())


if __name__ == "__main__":
    unittest.main()
