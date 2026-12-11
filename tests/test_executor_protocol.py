from __future__ import annotations

import json
import random
import struct
import unittest
from unittest.mock import patch

from executor.protocol import (
    FrameRejected,
    decode_frame,
    encode_frame,
    validate_message,
)


def message(*, request_id="req-001", body=None):
    return {
        "schema_version": 1,
        "message_type": "EXECUTE_PROPOSAL",
        "request_id": request_id,
        "body": {"operation_id": "fixture.inspect"} if body is None else body,
    }


def raw_frame(payload: bytes, *, magic=b"JXFR", version=1, flags=0, length=None):
    header = struct.pack(">4sBBI", magic, version, flags,
                         len(payload) if length is None else length)
    return header + payload


class ExecutorProtocolTests(unittest.TestCase):
    def assert_code(self, code, callback):
        with self.assertRaises(FrameRejected) as caught:
            callback()
        self.assertEqual(caught.exception.code, code)

    def test_round_trip_returns_immutable_nested_values(self):
        original = message(body={"parameters": {"count": 3, "enabled": True},
                                 "labels": ["one", "two"]})
        decoded = decode_frame(encode_frame(original))
        self.assertEqual(decoded["request_id"], "req-001")
        self.assertEqual(decoded["body"]["parameters"]["count"], 3)
        self.assertEqual(decoded["body"]["labels"], ("one", "two"))
        with self.assertRaises(TypeError):
            decoded["body"]["new"] = "value"
        with self.assertRaises(TypeError):
            decoded["body"]["parameters"]["count"] = 4

    def test_validate_message_returns_owned_deep_snapshot(self):
        original = message(
            body={"nested": {"items": ["before"], "count": 1}}
        )
        validated = validate_message(original)
        self.assertIsNot(validated, original)
        self.assertIsNot(validated["body"], original["body"])
        original["body"]["nested"]["items"][0] = "after"
        original["body"]["nested"]["count"] = 2
        original["body"]["new"] = "mutated"
        self.assertEqual(
            validated["body"],
            {"nested": {"items": ["before"], "count": 1}},
        )

    def test_encoding_is_deterministic_for_key_order(self):
        first = message(body={"a": 1, "b": 2})
        second = {"body": {"b": 2, "a": 1}, "request_id": "req-001",
                  "message_type": "EXECUTE_PROPOSAL", "schema_version": 1}
        self.assertEqual(encode_frame(first), encode_frame(second))

    def test_exact_top_level_schema_required(self):
        item = message()
        item["unexpected"] = True
        self.assert_code("MESSAGE_FIELDS_MISMATCH", lambda: encode_frame(item))

    def test_message_requires_exact_types_and_identifiers(self):
        for item, code in (
            (message(request_id="../bad"), "INVALID_REQUEST_ID"),
            (message(request_id=True), "INVALID_REQUEST_ID"),
            ({**message(), "schema_version": True}, "SCHEMA_VERSION_MISMATCH"),
            ({**message(), "message_type": "lowercase"}, "INVALID_MESSAGE_TYPE"),
            ({**message(), "body": []}, "BODY_MUST_BE_OBJECT"),
        ):
            with self.subTest(item=item):
                self.assert_code(code, lambda item=item: validate_message(item))

    def test_rejects_hostile_top_level_string_subclass_keys_before_comparison(self):
        class HostileKey(str):
            def __hash__(self):
                return str.__hash__(self)
            def __eq__(self, other):
                raise AssertionError("caller-controlled key equality executed")

        item = message()
        value = item.pop("schema_version")
        item[HostileKey("schema_version")] = value
        self.assert_code("INVALID_OBJECT_KEY", lambda: validate_message(item))

    def test_rejects_duplicate_json_object_keys(self):
        payload = b'{"schema_version":1,"message_type":"PING","request_id":"r","body":{"x":1,"x":2}}'
        self.assert_code("DUPLICATE_OBJECT_KEY", lambda: decode_frame(raw_frame(payload)))

    def test_rejects_nonfinite_and_floating_numbers(self):
        for token, code in (("NaN", "NONFINITE_NUMBER"),
                            ("Infinity", "NONFINITE_NUMBER"),
                            ("1.25", "FLOAT_NOT_SUPPORTED")):
            payload = (
                '{"schema_version":1,"message_type":"PING","request_id":"r","body":{"x":'
                + token + "}}"
            ).encode()
            with self.subTest(token=token):
                self.assert_code(code, lambda payload=payload: decode_frame(raw_frame(payload)))

    def test_rejects_malformed_utf8(self):
        self.assert_code("INVALID_JSON_PAYLOAD",
                         lambda: decode_frame(raw_frame(b"\xff")))

    def test_rejects_bad_magic_version_and_flags(self):
        payload = b'{"schema_version":1,"message_type":"PING","request_id":"r","body":{}}'
        for frame, code in (
            (raw_frame(payload, magic=b"NOPE"), "BAD_MAGIC"),
            (raw_frame(payload, version=2), "UNSUPPORTED_FRAME_VERSION"),
            (raw_frame(payload, flags=1), "UNSUPPORTED_FRAME_FLAGS"),
        ):
            with self.subTest(code=code):
                self.assert_code(code, lambda frame=frame: decode_frame(frame))

    def test_rejects_truncated_header_and_payload(self):
        self.assert_code("FRAME_HEADER_TRUNCATED", lambda: decode_frame(b"JXF"))
        payload = b'{"schema_version":1}'
        self.assert_code("FRAME_LENGTH_MISMATCH",
                         lambda: decode_frame(raw_frame(payload, length=len(payload) + 1)))

    def test_rejects_trailing_bytes(self):
        frame = encode_frame(message()) + b"extra"
        self.assert_code("FRAME_LENGTH_MISMATCH", lambda: decode_frame(frame))

    def test_rejects_oversized_declared_frame_before_payload_parse(self):
        frame = struct.pack(">4sBBI", b"JXFR", 1, 0, 65_537)
        self.assert_code("FRAME_TOO_LARGE", lambda: decode_frame(frame))

    def test_json_size_budget_matches_compact_encoder_for_escaped_and_unicode_text(self):
        for value in ('quote" slash\\ control\x00\n\t', "é😀\u2028"):
            with self.subTest(value=value):
                frame = encode_frame(message(body={"text": value}))
                payload = frame[10:]
                expected = json.dumps(
                    validate_message(message(body={"text": value})),
                    ensure_ascii=False,
                    allow_nan=False,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8", "strict")
                self.assertEqual(len(payload), len(expected))

    def test_oversized_payload_is_rejected_before_json_serialization(self):
        item = message(body={"large": ["x" * 8192 for _ in range(9)]})
        with patch(
            "executor.protocol.json.dumps",
            side_effect=AssertionError("oversized payload reached serializer"),
        ):
            self.assert_code("FRAME_TOO_LARGE", lambda: encode_frame(item))

    def test_rejects_oversized_encoded_payload(self):
        item = message(body={"large": ["x" * 8192 for _ in range(9)]})
        self.assert_code("FRAME_TOO_LARGE", lambda: encode_frame(item))

    def test_rejects_excessive_nesting(self):
        body = "leaf"
        for _ in range(18):
            body = {"nested": body}
        self.assert_code("NESTING_TOO_DEEP", lambda: encode_frame(message(body=body)))

    def test_rejects_excessive_total_json_nodes_even_when_each_container_is_small(self):
        value = "leaf"
        for _ in range(12):
            value = {"left": value, "right": value}
        self.assert_code(
            "TOO_MANY_ITEMS",
            lambda: encode_frame(message(body={"tree": value})),
        )

    def test_rejects_too_many_items_and_oversized_strings(self):
        self.assert_code("TOO_MANY_ITEMS",
                         lambda: encode_frame(message(body={"items": list(range(257))})))
        self.assert_code("STRING_TOO_LARGE",
                         lambda: encode_frame(message(body={"text": "x" * 8193})))

    def test_rejects_unpaired_surrogates(self):
        self.assert_code("INVALID_UTF8_TEXT",
                         lambda: encode_frame(message(body={"text": "\ud800"})))

    def test_rejects_unsupported_types_and_out_of_range_integers(self):
        for value, code in ((1.5, "FLOAT_NOT_SUPPORTED"),
                            (2**63, "INTEGER_OUT_OF_RANGE"),
                            (object(), "UNSUPPORTED_JSON_TYPE")):
            with self.subTest(value=type(value).__name__):
                self.assert_code(code, lambda value=value: encode_frame(message(body={"x": value})))

    def test_frame_requires_exact_bytes(self):
        self.assert_code("FRAME_MUST_BE_BYTES", lambda: decode_frame(bytearray(20)))

    def test_deterministic_randomized_round_trip_and_mutation(self):
        rng = random.Random(0x4A415256)
        seen = set()
        for index in range(200):
            request_id = f"req-{index:04d}"
            body = {
                "count": rng.randint(-(2**31), 2**31 - 1),
                "enabled": bool(rng.getrandbits(1)),
                "label": "".join(chr(rng.randint(32, 126)) for _ in range(rng.randint(1, 40))),
            }
            frame = encode_frame(message(request_id=request_id, body=body))
            decoded = decode_frame(frame)
            self.assertEqual(dict(decoded["body"]), body)
            self.assertNotIn(request_id, seen)
            seen.add(request_id)
        self.assertEqual(len(seen), 200)


if __name__ == "__main__":
    unittest.main()
