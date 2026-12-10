from __future__ import annotations

import random
import unittest

from executor.authenticated_protocol import (
    AuthenticatedFrameRejected,
    AuthenticatedSession,
)
from executor.protocol import FrameRejected, decode_frame, encode_frame


def message(request_id: str = "fuzz-1") -> dict:
    return {
        "schema_version": 1,
        "message_type": "STATUS_REQUEST",
        "request_id": request_id,
        "body": {"scope": "executor"},
    }


def session(local_id: str, peer_id: str) -> AuthenticatedSession:
    return AuthenticatedSession(
        key=b"K" * 32,
        session_id=b"S" * 16,
        local_id=local_id,
        peer_id=peer_id,
    )


class ExecutorProtocolFuzzRegressionTests(unittest.TestCase):
    """Deterministic malformed-input regression corpus; not a proof of safety."""

    def test_arbitrary_frame_bytes_never_escape_as_unexpected_exceptions(self):
        rng = random.Random(0x4A4152564953)
        corpus = [b"", b"JXFR", b"JXFR\x01\x00\xff\xff\xff\xff"]
        for _ in range(750):
            size = rng.randrange(0, 256)
            corpus.append(rng.randbytes(size))

        for index, candidate in enumerate(corpus):
            with self.subTest(index=index, size=len(candidate)):
                try:
                    decode_frame(candidate)
                except FrameRejected:
                    pass
                # A successful parse is also acceptable: fuzzing checks that
                # malformed input cannot trigger an unexpected exception.

    def test_authenticated_random_frames_fail_closed_without_advancing_state(self):
        rng = random.Random(0x4558454355544F52)
        receiver = session("executor", "guardian")
        for index in range(500):
            candidate = rng.randbytes(rng.randrange(0, 192))
            with self.subTest(index=index, size=len(candidate)):
                with self.assertRaises(AuthenticatedFrameRejected):
                    receiver.decode(candidate)
                self.assertEqual(receiver.next_receive_sequence, 0)

    def test_every_single_byte_mutation_of_valid_authenticated_frame_is_rejected(self):
        sender = session("guardian", "executor")
        original = sender.encode(message())
        for offset in range(len(original)):
            mutated = bytearray(original)
            mutated[offset] ^= 0x01
            receiver = session("executor", "guardian")
            with self.subTest(offset=offset):
                with self.assertRaises(AuthenticatedFrameRejected):
                    receiver.decode(bytes(mutated))
                self.assertEqual(receiver.next_receive_sequence, 0)

    def test_valid_frame_after_rejected_mutations_still_decodes(self):
        sender = session("guardian", "executor")
        receiver = session("executor", "guardian")
        valid = sender.encode(message("valid-after-fuzz"))
        corrupted = bytearray(valid)
        corrupted[-1] ^= 0x80
        with self.assertRaises(AuthenticatedFrameRejected):
            receiver.decode(bytes(corrupted))
        decoded = receiver.decode(valid)
        self.assertEqual(decoded["request_id"], "valid-after-fuzz")
        self.assertEqual(receiver.next_receive_sequence, 1)

    def test_protocol_encoder_output_survives_seeded_round_trips(self):
        rng = random.Random(0x50524F544F434F4C)
        for index in range(200):
            request_id = f"roundtrip-{index}"
            payload = {
                "schema_version": 1,
                "message_type": "STATUS_REQUEST",
                "request_id": request_id,
                "body": {
                    "count": rng.randrange(-1_000_000, 1_000_000),
                    "enabled": bool(rng.randrange(2)),
                    "labels": [f"item-{rng.randrange(1000)}" for _ in range(5)],
                },
            }
            with self.subTest(index=index):
                decoded = decode_frame(encode_frame(payload))
                self.assertEqual(decoded["request_id"], request_id)


if __name__ == "__main__":
    unittest.main()
