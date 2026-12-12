from __future__ import annotations

import struct
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from executor.authenticated_protocol import (
    AuthenticatedFrameRejected,
    AuthenticatedSession,
)


KEY = b"K" * 32
SESSION = b"S" * 16


def endpoint(local_id, peer_id, *, key=KEY, session=SESSION):
    return AuthenticatedSession(
        key=key, session_id=session, local_id=local_id, peer_id=peer_id
    )


def message(request_id="r-001"):
    return {
        "schema_version": 1,
        "message_type": "PING",
        "request_id": request_id,
        "body": {"purpose": "test"},
    }


class AuthenticatedProtocolTests(unittest.TestCase):
    def assert_code(self, code, callback):
        with self.assertRaises(AuthenticatedFrameRejected) as caught:
            callback()
        self.assertEqual(caught.exception.code, code)

    def test_local_and_peer_protocol_identities_are_read_only(self):
        session = endpoint("guardian", "executor")
        self.assertEqual(session.local_id, "guardian")
        self.assertEqual(session.peer_id, "executor")
        with self.assertRaises(AttributeError):
            session.local_id = "executor"
        with self.assertRaises(AttributeError):
            session.peer_id = "guardian"

    def test_round_trip_and_independent_directional_sequences(self):
        guardian = endpoint("guardian", "executor")
        executor = endpoint("executor", "guardian")
        decoded = executor.decode(guardian.encode(message()))
        self.assertEqual(decoded["request_id"], "r-001")
        reply = message("r-002")
        self.assertEqual(guardian.decode(executor.encode(reply))["request_id"], "r-002")

    def test_replay_is_rejected_without_advancing_sequence(self):
        sender = endpoint("guardian", "executor")
        receiver = endpoint("executor", "guardian")
        frame = sender.encode(message())
        receiver.decode(frame)
        self.assert_code("SEQUENCE_MISMATCH", lambda: receiver.decode(frame))
        self.assertEqual(receiver.next_receive_sequence, 1)

    def test_out_of_order_frame_is_rejected(self):
        sender = endpoint("guardian", "executor")
        receiver = endpoint("executor", "guardian")
        first = sender.encode(message("first"))
        second = sender.encode(message("second"))
        self.assert_code("SEQUENCE_MISMATCH", lambda: receiver.decode(second))
        self.assertEqual(receiver.next_receive_sequence, 0)
        self.assertEqual(receiver.decode(first)["request_id"], "first")
        self.assertEqual(receiver.decode(second)["request_id"], "second")

    def test_tampering_is_rejected_and_does_not_consume_sequence(self):
        sender = endpoint("guardian", "executor")
        receiver = endpoint("executor", "guardian")
        frame = bytearray(sender.encode(message()))
        frame[-1] ^= 1
        self.assert_code("AUTHENTICATION_FAILED", lambda: receiver.decode(bytes(frame)))
        self.assertEqual(receiver.next_receive_sequence, 0)

    def test_wrong_key_and_wrong_session_are_rejected(self):
        sender = endpoint("guardian", "executor")
        wrong_key = endpoint("executor", "guardian", key=b"Z" * 32)
        wrong_session = endpoint("executor", "guardian", session=b"T" * 16)
        frame = sender.encode(message())
        self.assert_code("AUTHENTICATION_FAILED", lambda: wrong_key.decode(frame))
        self.assert_code("SESSION_MISMATCH", lambda: wrong_session.decode(frame))

    def test_wrong_peer_is_rejected_before_payload_decode(self):
        sender = endpoint("guardian", "executor")
        wrong_peer = endpoint("executor", "impostor")
        self.assert_code("UNEXPECTED_PEER", lambda: wrong_peer.decode(sender.encode(message())))

    def test_frame_is_bound_to_intended_recipient_even_if_key_and_session_are_reused(self):
        sender = endpoint("guardian", "executor")
        wrong_recipient = endpoint("other-executor", "guardian")
        frame = sender.encode(message("recipient-bound"))
        self.assert_code("AUTHENTICATION_FAILED", lambda: wrong_recipient.decode(frame))
        self.assertEqual(wrong_recipient.next_receive_sequence, 0)

    def test_previous_authenticated_frame_version_is_rejected(self):
        sender = endpoint("guardian", "executor")
        receiver = endpoint("executor", "guardian")
        frame = bytearray(sender.encode(message("version-bound")))
        frame[4] = 1
        self.assert_code("UNSUPPORTED_VERSION", lambda: receiver.decode(bytes(frame)))
        self.assertEqual(receiver.next_receive_sequence, 0)

    def test_malformed_and_trailing_frames_are_rejected(self):
        receiver = endpoint("executor", "guardian")
        for frame in (b"", b"JXAU", b"X" * 200):
            with self.subTest(length=len(frame)):
                with self.assertRaises(AuthenticatedFrameRejected):
                    receiver.decode(frame)
        sender = endpoint("guardian", "executor")
        valid = sender.encode(message())
        self.assert_code(
            "FRAME_LENGTH_MISMATCH",
            lambda: receiver.decode(valid + b"x"),
        )
        self.assert_code(
            "FRAME_TOO_LARGE",
            lambda: receiver.decode(valid + (b"x" * 70_000)),
        )

    def test_exact_key_session_and_identity_contract(self):
        for kwargs in (
            {"key": b"short", "session_id": SESSION, "local_id": "a", "peer_id": "b"},
            {"key": KEY, "session_id": b"short", "local_id": "a", "peer_id": "b"},
            {"key": KEY, "session_id": SESSION, "local_id": "same", "peer_id": "same"},
            {"key": KEY, "session_id": SESSION, "local_id": "../bad", "peer_id": "b"},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    AuthenticatedSession(**kwargs)

    def test_invalid_inner_message_does_not_consume_send_sequence(self):
        sender = endpoint("guardian", "executor")
        with self.assertRaises(AuthenticatedFrameRejected):
            sender.encode({"not": "a protocol message"})
        self.assertEqual(sender.next_send_sequence, 0)


    def test_concurrent_sends_allocate_unique_ordered_sequences(self):
        sender = endpoint("guardian", "executor")
        receiver = endpoint("executor", "guardian")
        messages = [message(f"parallel-{index}") for index in range(128)]
        with ThreadPoolExecutor(max_workers=16) as pool:
            frames = list(pool.map(sender.encode, messages))

        header = struct.Struct(">4sBBQ16sB")
        ordered = sorted(frames, key=lambda frame: header.unpack(frame[:header.size])[3])
        decoded_ids = [receiver.decode(frame)["request_id"] for frame in ordered]
        self.assertEqual(set(decoded_ids), {item["request_id"] for item in messages})
        self.assertEqual(len(decoded_ids), len(set(decoded_ids)))
        self.assertEqual(sender.next_send_sequence, len(messages))
        self.assertEqual(receiver.next_receive_sequence, len(messages))

    def test_concurrent_replay_has_exactly_one_winner(self):
        sender = endpoint("guardian", "executor")
        receiver = endpoint("executor", "guardian")
        frame = sender.encode(message("single-use"))
        barrier = threading.Barrier(2)

        def attempt():
            barrier.wait(timeout=2)
            try:
                return ("accepted", receiver.decode(frame)["request_id"])
            except AuthenticatedFrameRejected as exc:
                return ("rejected", exc.code)

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _index: attempt(), range(2)))

        self.assertEqual(sum(result[0] == "accepted" for result in outcomes), 1)
        self.assertEqual(
            [result[1] for result in outcomes if result[0] == "rejected"],
            ["SEQUENCE_MISMATCH"],
        )
        self.assertEqual(receiver.next_receive_sequence, 1)

    def test_many_sequential_messages(self):
        sender = endpoint("guardian", "executor")
        receiver = endpoint("executor", "guardian")
        for index in range(250):
            decoded = receiver.decode(sender.encode(message(f"r-{index}")))
            self.assertEqual(decoded["request_id"], f"r-{index}")
        self.assertEqual(sender.next_send_sequence, 250)
        self.assertEqual(receiver.next_receive_sequence, 250)


if __name__ == "__main__":
    unittest.main()
