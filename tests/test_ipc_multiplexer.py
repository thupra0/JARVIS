"""Concurrency and fail-closed tests for authenticated IPC multiplexing."""
import queue
import threading
import time
import unittest

from ipc.multiplexer import AuthenticatedMessageMultiplexer, MultiplexerRejected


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


def _pair():
    left, right = _Endpoint(), _Endpoint()
    left.peer, right.peer = right, left
    return left, right


def _message(kind, request_id, body=None):
    return {
        "schema_version": 1,
        "message_type": kind,
        "request_id": request_id,
        "body": {} if body is None else body,
    }


class AuthenticatedMessageMultiplexerTests(unittest.TestCase):
    def test_peer_initiated_request_is_dispatched_while_local_request_waits(self):
        guardian_wire, executor_wire = _pair()
        guardian = AuthenticatedMessageMultiplexer(
            guardian_wire,
            inbound_handler=lambda m: _message(
                "CONTROL_FREEZE_ACK", m["request_id"], {"accepted": True}
            ),
            response_types={"ACTION_AUTHORIZE": "ACTION_AUTHORIZED"},
        )
        executor = AuthenticatedMessageMultiplexer(
            executor_wire,
            inbound_handler=lambda m: _message(
                "ACTION_AUTHORIZED", m["request_id"], {"grant": "synthetic"}
            ),
            response_types={"CONTROL_FREEZE": "CONTROL_FREEZE_ACK"},
        )
        try:
            freeze_result = []
            thread = threading.Thread(
                target=lambda: freeze_result.append(
                    guardian.request(
                        _message("CONTROL_FREEZE", "freeze-1"),
                        expected_response_type="CONTROL_FREEZE_ACK",
                    )
                )
            )
            thread.start()
            action = executor.request(
                _message("ACTION_AUTHORIZE", "freeze-1"),
                expected_response_type="ACTION_AUTHORIZED",
            )
            thread.join(1)
            self.assertFalse(thread.is_alive())
            self.assertEqual(action["body"]["grant"], "synthetic")
            self.assertTrue(freeze_result[0]["body"]["accepted"])
        finally:
            guardian.close()
            executor.close()


    def test_unmatched_response_is_rejected(self):
        left, right = _pair()
        mux = AuthenticatedMessageMultiplexer(
            left,
            inbound_handler=lambda m: _message("UNUSED_ACK", m["request_id"]),
            response_types={"REQUEST": "EXPECTED_ACK"},
            default_timeout_ms=100,
        )
        try:
            right.send_message(_message("EXPECTED_ACK", "not-pending"), timeout_ms=100)
            deadline = time.monotonic() + 1
            while not mux.closed and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertTrue(mux.closed)
        finally:
            mux.close()
            right.close()

    def test_rejects_reused_request_id(self):
        left, right = _pair()
        mux = AuthenticatedMessageMultiplexer(
            left,
            inbound_handler=lambda m: _message("RESPONSE", m["request_id"]),
            response_types={"REQUEST": "RESPONSE"},
        )
        peer = AuthenticatedMessageMultiplexer(
            right,
            inbound_handler=lambda m: _message("RESPONSE", m["request_id"]),
            response_types={"REQUEST": "RESPONSE"},
        )
        try:
            mux.request(_message("REQUEST", "same"), expected_response_type="RESPONSE")
            with self.assertRaisesRegex(MultiplexerRejected, "REQUEST_ID_REUSED"):
                mux.request(_message("REQUEST", "same"), expected_response_type="RESPONSE")
        finally:
            mux.close()
            peer.close()

    def test_wrong_response_type_closes_channel(self):
        left, right = _pair()
        mux = AuthenticatedMessageMultiplexer(
            left,
            inbound_handler=lambda m: _message("UNUSED", m["request_id"]),
            response_types={"REQUEST": "EXPECTED"},
            default_timeout_ms=100,
        )
        peer = AuthenticatedMessageMultiplexer(
            right,
            inbound_handler=lambda m: _message("WRONG", m["request_id"]),
            response_types={"OTHER": "OTHER_ACK"},
            default_timeout_ms=100,
        )
        try:
            with self.assertRaises(MultiplexerRejected):
                mux.request(_message("REQUEST", "wrong-type"), expected_response_type="EXPECTED")
            self.assertTrue(mux.closed)
        finally:
            mux.close()
            peer.close()

    def test_timeout_closes_channel_and_fails_pending_requests(self):
        left, right = _pair()
        mux = AuthenticatedMessageMultiplexer(
            left,
            inbound_handler=lambda m: _message("UNUSED", m["request_id"]),
            response_types={"REQUEST": "RESPONSE"},
            default_timeout_ms=30,
        )
        try:
            with self.assertRaises(TimeoutError):
                mux.request(
                    _message("REQUEST", "timeout"),
                    expected_response_type="RESPONSE",
                    timeout_ms=30,
                )
            self.assertTrue(mux.closed)
        finally:
            mux.close()
            right.close()

    def test_rejects_malformed_inbound_envelope_and_closes(self):
        left, right = _pair()
        mux = AuthenticatedMessageMultiplexer(
            left,
            inbound_handler=lambda m: _message("ACK", m["request_id"]),
            response_types={"REQUEST": "ACK"},
            default_timeout_ms=100,
        )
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
        mux = AuthenticatedMessageMultiplexer(
            left,
            inbound_handler=lambda m: _message("ACK", m["request_id"]),
            response_types={"REQUEST": "ACK"},
            max_pending=1,
            default_timeout_ms=100,
        )
        try:
            result = []
            worker = threading.Thread(
                target=lambda: self._capture_timeout(mux, result)
            )
            worker.start()
            deadline = time.monotonic() + 1
            while mux.pending_count == 0 and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertEqual(mux.pending_count, 1)
            with self.assertRaisesRegex(MultiplexerRejected, "PENDING_LIMIT_REACHED"):
                mux.request(
                    _message("REQUEST", "second"),
                    expected_response_type="ACK",
                    timeout_ms=500,
                )
            mux.close()
            worker.join(1)
            self.assertFalse(worker.is_alive())
            self.assertTrue(result)
        finally:
            mux.close()
            right.close()

    @staticmethod
    def _capture_timeout(mux, result):
        try:
            mux.request(
                _message("REQUEST", "first"),
                expected_response_type="ACK",
                timeout_ms=1000,
            )
        except Exception as exc:
            result.append(exc)


if __name__ == "__main__":
    unittest.main()
