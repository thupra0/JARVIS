"""Tests for the byte-CAS to Guardian monotonic-anchor protocol adapter."""
import unittest

from guardian.authenticated_sqlite import AnchorCheckpoint
from guardian.registry_anchor_adapter import (
    RegistryAnchorAdapterError,
    RegistryAnchorProtocolAdapter,
    _decode_checkpoint,
    _encode_checkpoint,
)


class FakeByteAnchorBackend:
    def __init__(self):
        self.record = None
        self.fail_read = False
        self.fail_write = False
        self.invalid_result = False
        self.before_cas = None
        self.writes = []

    def read_anchor(self):
        if self.fail_read:
            raise OSError("synthetic read failure")
        return self.record

    def compare_and_swap(self, expected, replacement):
        if self.fail_write:
            raise OSError("synthetic write failure")
        if self.before_cas is not None:
            callback, self.before_cas = self.before_cas, None
            callback(self)
        if self.invalid_result:
            return 1
        if self.record != expected:
            return False
        self.record = replacement
        self.writes.append((expected, replacement))
        return True


class RegistryAnchorProtocolAdapterTests(unittest.TestCase):
    def setUp(self):
        self.backend = FakeByteAnchorBackend()
        self.anchor = RegistryAnchorProtocolAdapter(self.backend)

    def test_fixed_width_record_round_trips_checkpoint(self):
        checkpoint = AnchorCheckpoint(counter=17, digest="a" * 64)
        self.assertEqual(
            _decode_checkpoint(_encode_checkpoint(checkpoint.counter, checkpoint.digest)),
            checkpoint,
        )

    def test_missing_anchor_reads_as_none(self):
        self.assertIsNone(self.anchor.read())

    def test_initialize_if_empty_writes_first_checkpoint(self):
        self.assertTrue(self.anchor.initialize_if_empty(counter=0, digest="b" * 64))
        self.assertEqual(self.anchor.read(), AnchorCheckpoint(0, "b" * 64))
        self.assertEqual(len(self.backend.writes), 1)

    def test_initialize_does_not_replace_existing_anchor(self):
        self.assertTrue(self.anchor.initialize_if_empty(counter=0, digest="b" * 64))
        self.assertFalse(self.anchor.initialize_if_empty(counter=0, digest="c" * 64))
        self.assertEqual(self.anchor.read(), AnchorCheckpoint(0, "b" * 64))
        self.assertEqual(len(self.backend.writes), 1)

    def test_advance_requires_exact_next_counter(self):
        self.assertTrue(self.anchor.initialize_if_empty(counter=4, digest="a" * 64))
        self.assertTrue(
            self.anchor.advance(expected_counter=4, new_counter=5, digest="b" * 64)
        )
        self.assertEqual(self.anchor.read(), AnchorCheckpoint(5, "b" * 64))

    def test_advance_rejects_stale_counter_without_write(self):
        self.assertTrue(self.anchor.initialize_if_empty(counter=4, digest="a" * 64))
        self.assertFalse(
            self.anchor.advance(expected_counter=3, new_counter=4, digest="b" * 64)
        )
        self.assertEqual(self.anchor.read(), AnchorCheckpoint(4, "a" * 64))
        self.assertEqual(len(self.backend.writes), 1)

    def test_advance_rejects_counter_skip_or_rewind(self):
        self.assertTrue(self.anchor.initialize_if_empty(counter=4, digest="a" * 64))
        for new_counter in (3, 4, 6):
            with self.subTest(new_counter=new_counter), self.assertRaises(ValueError):
                self.anchor.advance(
                    expected_counter=4, new_counter=new_counter, digest="b" * 64
                )
        self.assertEqual(self.anchor.read(), AnchorCheckpoint(4, "a" * 64))

    def test_advance_cas_does_not_overwrite_concurrent_writer(self):
        self.assertTrue(self.anchor.initialize_if_empty(counter=4, digest="a" * 64))

        def concurrent_advance(backend):
            backend.record = _encode_checkpoint(5, "c" * 64)

        self.backend.before_cas = concurrent_advance
        self.assertFalse(
            self.anchor.advance(expected_counter=4, new_counter=5, digest="b" * 64)
        )
        self.assertEqual(self.anchor.read(), AnchorCheckpoint(5, "c" * 64))

    def test_corrupt_or_unknown_record_fails_closed(self):
        for record in (b"", b"x" * 64, _MAGIC_BAD_RECORD()):
            with self.subTest(record=record):
                self.backend.record = record
                with self.assertRaises(RegistryAnchorAdapterError):
                    self.anchor.read()

    def test_backend_read_failure_is_wrapped(self):
        self.backend.fail_read = True
        with self.assertRaisesRegex(
            RegistryAnchorAdapterError, "ANCHOR_BACKEND_READ_FAILED"
        ):
            self.anchor.read()

    def test_backend_write_failure_is_wrapped(self):
        self.backend.fail_write = True
        with self.assertRaisesRegex(
            RegistryAnchorAdapterError, "ANCHOR_BACKEND_WRITE_FAILED"
        ):
            self.anchor.initialize_if_empty(counter=0, digest="a" * 64)

    def test_invalid_backend_result_fails_closed(self):
        self.backend.invalid_result = True
        with self.assertRaisesRegex(
            RegistryAnchorAdapterError, "ANCHOR_BACKEND_RESULT_INVALID"
        ):
            self.anchor.initialize_if_empty(counter=0, digest="a" * 64)

    def test_exact_integer_and_digest_types_are_required(self):
        for counter in (True, False, -1, 1.0, "1", 0x8000000000000000):
            with self.subTest(counter=counter), self.assertRaises(ValueError):
                self.anchor.initialize_if_empty(counter=counter, digest="a" * 64)
        for digest in ("A" * 64, "a" * 63, "a" * 64 + "0", None):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                self.anchor.initialize_if_empty(counter=0, digest=digest)


def _MAGIC_BAD_RECORD():
    return b"JARVIS-GUARDIAN-ANCHOR\\x00\\x02" + (0).to_bytes(8, "big") + bytes(32)


if __name__ == "__main__":
    unittest.main()
