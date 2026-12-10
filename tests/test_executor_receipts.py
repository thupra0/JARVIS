from __future__ import annotations

import hashlib
import unittest

from executor.protocol import decode_frame, encode_frame
from executor.receipts import (
    ExecutionReceipt,
    ReceiptStatus,
    create_execution_receipt,
    receipt_message,
)


def make_receipt(**overrides):
    values = dict(
        request_id="receipt-1",
        runtime_id="runtime-1",
        state_epoch=7,
        operation_id="fixture.inspect",
        action_digest="a" * 64,
        status=ReceiptStatus.SUCCEEDED,
        started_monotonic_ns=100,
        finished_monotonic_ns=150,
        output=b"private fixture content",
        evidence_complete=True,
    )
    values.update(overrides)
    return create_execution_receipt(**values)


class ExecutorReceiptTests(unittest.TestCase):
    def test_receipt_contains_output_length_and_digest_only(self):
        raw = b"super-secret-output"
        receipt = make_receipt(output=raw)
        self.assertEqual(receipt.output_bytes, len(raw))
        self.assertEqual(receipt.output_sha256, hashlib.sha256(raw).hexdigest())
        self.assertFalse(hasattr(receipt, "output"))
        self.assertNotIn(raw.decode(), repr(receipt))

    def test_receipt_message_is_protocol_compatible_and_redacted(self):
        raw = b"password=private-fixture"
        message = receipt_message(make_receipt(output=raw))
        frame = encode_frame(message)
        decoded = decode_frame(frame)
        self.assertEqual(decoded["message_type"], "EXECUTION_RECEIPT")
        self.assertEqual(decoded["body"]["output_bytes"], len(raw))
        self.assertEqual(
            decoded["body"]["output_sha256"], hashlib.sha256(raw).hexdigest()
        )
        self.assertNotIn("password=private-fixture", repr(decoded))
        self.assertNotIn("raw_output", decoded["body"])

    def test_empty_output_uses_empty_sha256(self):
        receipt = make_receipt(output=b"")
        self.assertEqual(receipt.output_bytes, 0)
        self.assertEqual(receipt.output_sha256, hashlib.sha256(b"").hexdigest())

    def test_receipt_is_immutable(self):
        receipt = make_receipt()
        with self.assertRaises(AttributeError):
            receipt.status = ReceiptStatus.DENIED

    def test_output_requires_exact_bytes(self):
        for output in (bytearray(b"x"), "x", memoryview(b"x")):
            with self.subTest(output=type(output).__name__):
                with self.assertRaises(TypeError):
                    make_receipt(output=output)

    def test_output_limit_is_enforced_before_hashing(self):
        with self.assertRaises(ValueError):
            ExecutionReceipt(
                request_id="receipt-1", runtime_id="runtime-1", state_epoch=7,
                operation_id="fixture.inspect", action_digest="a" * 64,
                status=ReceiptStatus.SUCCEEDED, started_monotonic_ns=100,
                finished_monotonic_ns=150, output_bytes=67_108_865,
                output_sha256=hashlib.sha256(b"").hexdigest(),
                evidence_complete=True,
            )

    def test_invalid_identity_epoch_and_digest_rejected(self):
        for changes in (
            {"request_id": "../bad"},
            {"runtime_id": "bad runtime"},
            {"state_epoch": True},
            {"state_epoch": -1},
            {"action_digest": "A" * 64},
            {"operation_id": "Fixture.Run"},
        ):
            with self.subTest(changes=changes):
                with self.assertRaises((TypeError, ValueError)):
                    make_receipt(**changes)

    def test_invalid_monotonic_time_order_rejected(self):
        with self.assertRaises(ValueError):
            make_receipt(started_monotonic_ns=200, finished_monotonic_ns=100)
        with self.assertRaises(ValueError):
            make_receipt(started_monotonic_ns=-1)

    def test_exact_boolean_required_for_evidence_flag(self):
        with self.assertRaises(TypeError):
            make_receipt(evidence_complete=1)

    def test_failure_receipts_require_safe_error_or_rejection_codes(self):
        with self.assertRaises(ValueError):
            make_receipt(status=ReceiptStatus.HANDLER_FAILED)
        failed = make_receipt(
            status=ReceiptStatus.HANDLER_FAILED, error_type="RuntimeError",
            output=b"",
        )
        self.assertEqual(failed.error_type, "RuntimeError")
        with self.assertRaises(ValueError):
            make_receipt(status=ReceiptStatus.DENIED, rejection_code="bad reason")

    def test_success_receipts_cannot_claim_failure_fields(self):
        with self.assertRaises(ValueError):
            make_receipt(rejection_code="AUTHORIZATION_REQUIRED")
        with self.assertRaises(ValueError):
            make_receipt(error_type="RuntimeError")

    def test_only_exact_receipt_can_be_converted_to_message(self):
        with self.assertRaises(TypeError):
            receipt_message(object())


if __name__ == "__main__":
    unittest.main()
