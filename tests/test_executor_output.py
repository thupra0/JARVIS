from __future__ import annotations

import unittest

from executor.output import BoundedOutputBuffer, OutputLimitExceeded


class BoundedOutputBufferTests(unittest.TestCase):
    def test_accepts_chunks_up_to_exact_limit(self):
        buffer = BoundedOutputBuffer(5)
        buffer.append(b"ab")
        buffer.append(b"cde")
        self.assertEqual(buffer.size_bytes, 5)
        self.assertEqual(buffer.snapshot(), b"abcde")
        self.assertFalse(buffer.exceeded)

    def test_zero_limit_accepts_only_empty_chunks(self):
        buffer = BoundedOutputBuffer(0)
        buffer.append(b"")
        self.assertEqual(buffer.snapshot(), b"")
        with self.assertRaises(OutputLimitExceeded):
            buffer.append(b"x")

    def test_overflow_is_rejected_without_partial_append(self):
        buffer = BoundedOutputBuffer(4)
        buffer.append(b"abc")
        with self.assertRaises(OutputLimitExceeded):
            buffer.append(b"de")
        self.assertEqual(buffer.snapshot(), b"abc")
        self.assertEqual(buffer.size_bytes, 3)
        self.assertTrue(buffer.exceeded)

    def test_overflow_is_latched(self):
        buffer = BoundedOutputBuffer(1)
        with self.assertRaises(OutputLimitExceeded):
            buffer.append(b"ab")
        with self.assertRaises(OutputLimitExceeded):
            buffer.append(b"")
        self.assertEqual(buffer.snapshot(), b"")

    def test_only_exact_bytes_are_accepted(self):
        buffer = BoundedOutputBuffer(10)
        for value in (bytearray(b"x"), memoryview(b"x"), "x", None):
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(TypeError):
                    buffer.append(value)

    def test_limit_requires_exact_bounded_integer(self):
        for value in (True, -1, 67_108_865, 1.0):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    BoundedOutputBuffer(value)

    def test_snapshot_is_immutable_and_independent(self):
        buffer = BoundedOutputBuffer(11)
        buffer.append(b"first")
        snapshot = buffer.snapshot()
        buffer.append(b"second")
        self.assertEqual(snapshot, b"first")
        self.assertEqual(buffer.snapshot(), b"firstsecond")


if __name__ == "__main__":
    unittest.main()
