"""Shared, transport-neutral bounded JARVIS IPC frame codec.

Both Guardian and Executor import this module so the security authority does
not depend on an Executor-owned parser. It parses/serializes a strict envelope
only; it opens no pipe/socket and grants no action authority.
"""
from __future__ import annotations

import json
import re
import struct
from types import MappingProxyType
from typing import Mapping


_MAGIC = b"JXFR"
_VERSION = 1
_HEADER = struct.Struct(">4sBBI")
_MAX_FRAME_BYTES = 65_536
_MAX_DEPTH = 16
_MAX_ITEMS = 256
_MAX_TOTAL_NODES = 4_096
_MAX_STRING_CHARS = 8_192
_MAX_INTEGER = 0x7FFFFFFFFFFFFFFF
_MIN_INTEGER = -0x8000000000000000
_MESSAGE_TYPE = re.compile(r"^[A-Z][A-Z0-9_]{0,31}$")
_REQUEST_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_TOP_LEVEL_KEYS = frozenset({"schema_version", "message_type", "request_id", "body"})


class FrameRejected(ValueError):
    """Stable parser/encoder rejection code."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _reject_constant(_value: str):
    raise FrameRejected("NONFINITE_NUMBER")


def _parse_integer(value: str) -> int:
    number = int(value)
    if not _MIN_INTEGER <= number <= _MAX_INTEGER:
        raise FrameRejected("INTEGER_OUT_OF_RANGE")
    return number


def _reject_float(_value: str):
    raise FrameRejected("FLOAT_NOT_SUPPORTED")


def _json_string_size(value: str) -> int:
    """Return exact compact-JSON UTF-8 size for one already-validated string."""
    size = 2  # surrounding quotes
    try:
        for char in value:
            if char in ('"', "\\", "\b", "\f", "\n", "\r", "\t"):
                size += 2
            elif ord(char) < 0x20:
                size += 6  # \\u00XX
            else:
                size += len(char.encode("utf-8", "strict"))
    except UnicodeEncodeError:
        raise FrameRejected("INVALID_UTF8_TEXT") from None
    return size


def _charge_json_size(budget: list[int], amount: int) -> None:
    budget[0] += amount
    if budget[0] > _MAX_FRAME_BYTES:
        raise FrameRejected("FRAME_TOO_LARGE")


def _pairs_no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise FrameRejected("DUPLICATE_OBJECT_KEY")
        result[key] = value
    return result


def _validate_json_value(value, *, depth: int = 0, budget: list[int] | None = None) -> None:
    if budget is None:
        budget = [0]
    budget[0] += 1
    if budget[0] > _MAX_TOTAL_NODES:
        raise FrameRejected("TOO_MANY_ITEMS")
    if depth > _MAX_DEPTH:
        raise FrameRejected("NESTING_TOO_DEEP")
    if value is None or type(value) is bool:
        return
    if type(value) is int:
        if not _MIN_INTEGER <= value <= _MAX_INTEGER:
            raise FrameRejected("INTEGER_OUT_OF_RANGE")
        return
    if type(value) is float:
        raise FrameRejected("FLOAT_NOT_SUPPORTED")
    if type(value) is str:
        if len(value) > _MAX_STRING_CHARS:
            raise FrameRejected("STRING_TOO_LARGE")
        try:
            value.encode("utf-8", "strict")
        except UnicodeEncodeError:
            raise FrameRejected("INVALID_UTF8_TEXT") from None
        return
    if type(value) is list:
        if len(value) > _MAX_ITEMS:
            raise FrameRejected("TOO_MANY_ITEMS")
        for item in value:
            _validate_json_value(item, depth=depth + 1, budget=budget)
        return
    if type(value) is dict:
        if len(value) > _MAX_ITEMS:
            raise FrameRejected("TOO_MANY_ITEMS")
        for key, item in value.items():
            if type(key) is not str or not key or len(key) > 128:
                raise FrameRejected("INVALID_OBJECT_KEY")
            try:
                key.encode("utf-8", "strict")
            except UnicodeEncodeError:
                raise FrameRejected("INVALID_OBJECT_KEY") from None
            _validate_json_value(item, depth=depth + 1, budget=budget)
        return
    raise FrameRejected("UNSUPPORTED_JSON_TYPE")


def _freeze(value):
    if type(value) is dict:
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if type(value) is list:
        return tuple(_freeze(item) for item in value)
    return value


def _snapshot_json_value(
    value, *, depth: int = 0, budget: list[int] | None = None,
    size_budget: list[int] | None = None,
):
    """Copy exact built-in JSON values before validation/serialization.

    The encoder must serialize the same object graph it validated. A caller
    may mutate its original dict/list concurrently, so retain no references to
    caller-owned containers. Snapshot failures caused by concurrent mutation
    are rejected rather than leaking RuntimeError from the codec.
    """
    if budget is None:
        budget = [0]
    if size_budget is None:
        size_budget = [0]
    budget[0] += 1
    if budget[0] > _MAX_TOTAL_NODES:
        raise FrameRejected("TOO_MANY_ITEMS")
    if depth > _MAX_DEPTH:
        raise FrameRejected("NESTING_TOO_DEEP")
    if value is None:
        _charge_json_size(size_budget, 4)
        return value
    if type(value) is bool:
        _charge_json_size(size_budget, 4 if value else 5)
        return value
    if type(value) is int:
        if not _MIN_INTEGER <= value <= _MAX_INTEGER:
            raise FrameRejected("INTEGER_OUT_OF_RANGE")
        _charge_json_size(size_budget, len(str(value)))
        return value
    if type(value) is float:
        raise FrameRejected("FLOAT_NOT_SUPPORTED")
    if type(value) is str:
        if len(value) > _MAX_STRING_CHARS:
            raise FrameRejected("STRING_TOO_LARGE")
        _charge_json_size(size_budget, _json_string_size(value))
        return value
    if type(value) is list:
        if len(value) > _MAX_ITEMS:
            raise FrameRejected("TOO_MANY_ITEMS")
        try:
            items = tuple(value)
        except RuntimeError:
            raise FrameRejected("CONCURRENT_MUTATION") from None
        if len(items) > _MAX_ITEMS:
            raise FrameRejected("TOO_MANY_ITEMS")
        _charge_json_size(size_budget, 2 + max(0, len(items) - 1))
        return [
            _snapshot_json_value(
                item, depth=depth + 1, budget=budget, size_budget=size_budget
            )
            for item in items
        ]
    if type(value) is dict:
        if len(value) > _MAX_ITEMS:
            raise FrameRejected("TOO_MANY_ITEMS")
        try:
            items = tuple(value.items())
        except RuntimeError:
            raise FrameRejected("CONCURRENT_MUTATION") from None
        if len(items) > _MAX_ITEMS:
            raise FrameRejected("TOO_MANY_ITEMS")
        _charge_json_size(size_budget, 2 + max(0, len(items) - 1))
        snapshot = {}
        for key, item in items:
            if type(key) is not str or not key or len(key) > 128:
                raise FrameRejected("INVALID_OBJECT_KEY")
            _charge_json_size(size_budget, _json_string_size(key) + 1)
            snapshot[key] = _snapshot_json_value(
                item, depth=depth + 1, budget=budget, size_budget=size_budget
            )
        return snapshot
    raise FrameRejected("UNSUPPORTED_JSON_TYPE")


def validate_message(message: object) -> dict:
    if type(message) is not dict:
        raise FrameRejected("MESSAGE_MUST_BE_OBJECT")
    # Snapshot top-level keys before set/equality operations. A concurrent
    # mutation of the caller-owned dict is rejected rather than leaking an
    # iterator RuntimeError from the codec.
    try:
        top_level_keys = tuple(message.keys())
    except RuntimeError:
        raise FrameRejected("CONCURRENT_MUTATION") from None
    # Reject string subclasses before set/equality operations can dispatch
    # caller-controlled __hash__ or __eq__ implementations.
    if any(type(key) is not str for key in top_level_keys):
        raise FrameRejected("INVALID_OBJECT_KEY")
    if set(top_level_keys) != _TOP_LEVEL_KEYS:
        raise FrameRejected("MESSAGE_FIELDS_MISMATCH")
    # Snapshot after the small envelope check: validation and JSON
    # serialization operate on the same owned graph, not caller containers.
    message = _snapshot_json_value(message)
    # Re-check the snapshot itself in case the caller changed top-level keys
    # between the initial cheap envelope check and the deep copy.
    if set(message) != _TOP_LEVEL_KEYS:
        raise FrameRejected("MESSAGE_FIELDS_MISMATCH")
    if type(message["schema_version"]) is not int or message["schema_version"] != 1:
        raise FrameRejected("SCHEMA_VERSION_MISMATCH")
    if (
        type(message["message_type"]) is not str
        or not _MESSAGE_TYPE.fullmatch(message["message_type"])
    ):
        raise FrameRejected("INVALID_MESSAGE_TYPE")
    if (
        type(message["request_id"]) is not str
        or not _REQUEST_ID.fullmatch(message["request_id"])
    ):
        raise FrameRejected("INVALID_REQUEST_ID")
    if type(message["body"]) is not dict:
        raise FrameRejected("BODY_MUST_BE_OBJECT")
    _validate_json_value(message)
    return message


def encode_frame(message: dict) -> bytes:
    """Encode a strict envelope into one bounded version-1 frame."""
    validated = validate_message(message)
    try:
        payload = json.dumps(
            validated,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8", "strict")
    except (UnicodeError, TypeError, ValueError):
        raise FrameRejected("ENCODING_FAILED") from None
    if len(payload) > _MAX_FRAME_BYTES:
        raise FrameRejected("FRAME_TOO_LARGE")
    return _HEADER.pack(_MAGIC, _VERSION, 0, len(payload)) + payload


def decode_frame(frame: bytes) -> Mapping[str, object]:
    """Decode one exact frame; reject truncation, trailing bytes and ambiguity."""
    if type(frame) is not bytes:
        raise FrameRejected("FRAME_MUST_BE_BYTES")
    if len(frame) < _HEADER.size:
        raise FrameRejected("FRAME_HEADER_TRUNCATED")
    magic, version, flags, payload_length = _HEADER.unpack(frame[:_HEADER.size])
    if magic != _MAGIC:
        raise FrameRejected("BAD_MAGIC")
    if version != _VERSION:
        raise FrameRejected("UNSUPPORTED_FRAME_VERSION")
    if flags != 0:
        raise FrameRejected("UNSUPPORTED_FRAME_FLAGS")
    if payload_length > _MAX_FRAME_BYTES:
        raise FrameRejected("FRAME_TOO_LARGE")
    if len(frame) != _HEADER.size + payload_length:
        raise FrameRejected("FRAME_LENGTH_MISMATCH")
    try:
        payload_text = frame[_HEADER.size:].decode("utf-8", "strict")
        message = json.loads(
            payload_text,
            object_pairs_hook=_pairs_no_duplicates,
            parse_int=_parse_integer,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except FrameRejected:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError):
        raise FrameRejected("INVALID_JSON_PAYLOAD") from None
    validated = validate_message(message)
    return _freeze(validated)
