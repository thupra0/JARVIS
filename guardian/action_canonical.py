"""Guardian-side independent action canonicalization.

This module deliberately does not import Executor code. Guardian can rebuild
an action digest from a typed, independently validated description and compare
it with the digest presented in an ActionRequest. It does not authenticate IPC
or replace Guardian's trusted operation policy.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
import struct
import unicodedata


_IDENTIFIER = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_OPERATION_ID = re.compile(r"^[a-z][a-z0-9_.:-]{0,63}$")
_PARAMETER_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_RISKS = frozenset({"READ_ONLY", "MUTATING", "EXTERNAL_SIDE_EFFECT"})
_RETRIES = frozenset({"NEVER", "IDEMPOTENT", "RECONCILE_BEFORE_RETRY"})
_MAGIC = b"JARVIS-ACTION\x00\x01"


class GuardianCanonicalizationRejected(ValueError):
    """Stable failure while Guardian independently rebuilds an action digest."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class GuardianActionDescription:
    request_id: str
    runtime_id: str
    state_epoch: int
    operation_id: str
    schema_version: int
    timeout_ms: int
    max_output_bytes: int
    risk: str
    retry_policy: str
    requires_human_approval: bool
    parameters: tuple[tuple[str, str | int | bool], ...]


def _field(value: bytes) -> bytes:
    if len(value) > 1_048_576:
        raise GuardianCanonicalizationRejected("FIELD_TOO_LARGE")
    return struct.pack(">I", len(value)) + value


def guardian_action_canonical_bytes(
    action: GuardianActionDescription,
) -> bytes:
    if type(action) is not GuardianActionDescription:
        raise GuardianCanonicalizationRejected("INVALID_ACTION_DESCRIPTION")
    if type(action.request_id) is not str or not _IDENTIFIER.fullmatch(action.request_id):
        raise GuardianCanonicalizationRejected("INVALID_REQUEST_ID")
    if type(action.runtime_id) is not str or not _IDENTIFIER.fullmatch(action.runtime_id):
        raise GuardianCanonicalizationRejected("INVALID_RUNTIME_ID")
    if type(action.state_epoch) is not int or not 0 <= action.state_epoch <= 0x7FFFFFFFFFFFFFFF:
        raise GuardianCanonicalizationRejected("INVALID_STATE_EPOCH")
    if type(action.operation_id) is not str or not _OPERATION_ID.fullmatch(action.operation_id):
        raise GuardianCanonicalizationRejected("INVALID_OPERATION_ID")
    if type(action.schema_version) is not int or not 1 <= action.schema_version <= 65535:
        raise GuardianCanonicalizationRejected("INVALID_SCHEMA_VERSION")
    if type(action.timeout_ms) is not int or not 1 <= action.timeout_ms <= 3_600_000:
        raise GuardianCanonicalizationRejected("INVALID_TIMEOUT")
    if type(action.max_output_bytes) is not int or not 0 <= action.max_output_bytes <= 67_108_864:
        raise GuardianCanonicalizationRejected("INVALID_OUTPUT_LIMIT")
    if type(action.risk) is not str or action.risk not in _RISKS:
        raise GuardianCanonicalizationRejected("INVALID_RISK")
    if type(action.retry_policy) is not str or action.retry_policy not in _RETRIES:
        raise GuardianCanonicalizationRejected("INVALID_RETRY_POLICY")
    if type(action.requires_human_approval) is not bool:
        raise GuardianCanonicalizationRejected("INVALID_APPROVAL_FLAG")
    if type(action.parameters) is not tuple or len(action.parameters) > 64:
        raise GuardianCanonicalizationRejected("INVALID_PARAMETERS")

    parameters = []
    names = set()
    total_parameter_bytes = 0
    for pair in action.parameters:
        if type(pair) is not tuple or len(pair) != 2:
            raise GuardianCanonicalizationRejected("INVALID_PARAMETER_ENTRY")
        name, value = pair
        if type(name) is not str or not _PARAMETER_NAME.fullmatch(name):
            raise GuardianCanonicalizationRejected("INVALID_PARAMETER_NAME")
        if name in names:
            raise GuardianCanonicalizationRejected("DUPLICATE_PARAMETER")
        names.add(name)
        name_bytes = name.encode("ascii")
        if type(value) is str:
            if len(value) > 65_536 or any(
                unicodedata.category(char) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for char in value
            ):
                raise GuardianCanonicalizationRejected("INVALID_STRING_PARAMETER")
            try:
                value_bytes = value.encode("utf-8", "strict")
            except UnicodeEncodeError:
                raise GuardianCanonicalizationRejected("INVALID_STRING_PARAMETER") from None
            tag = b"S"
        elif type(value) is int:
            try:
                value_bytes = struct.pack(">q", value)
            except struct.error:
                raise GuardianCanonicalizationRejected("INVALID_INTEGER_PARAMETER") from None
            tag = b"I"
        elif type(value) is bool:
            value_bytes = b"\x01" if value else b"\x00"
            tag = b"B"
        else:
            raise GuardianCanonicalizationRejected("UNSUPPORTED_PARAMETER_TYPE")
        total_parameter_bytes += len(name_bytes) + len(value_bytes) + 2
        if total_parameter_bytes > 1_048_576:
            raise GuardianCanonicalizationRejected("PARAMETER_PAYLOAD_TOO_LARGE")
        parameters.append((name, tag, value_bytes))

    parameters.sort(key=lambda item: item[0])
    try:
        parts = [
            _MAGIC,
            _field(action.request_id.encode("ascii")),
            _field(action.runtime_id.encode("ascii")),
            struct.pack(">Q", action.state_epoch),
            _field(action.operation_id.encode("ascii")),
            struct.pack(">HII", action.schema_version,
                        action.timeout_ms, action.max_output_bytes),
            _field(action.risk.encode("ascii")),
            _field(action.retry_policy.encode("ascii")),
            b"\x01" if action.requires_human_approval else b"\x00",
            struct.pack(">H", len(parameters)),
        ]
        for name, tag, value_bytes in parameters:
            name_bytes = name.encode("ascii")
            parts.extend((struct.pack(">H", len(name_bytes)), name_bytes,
                          tag, _field(value_bytes)))
        result = b"".join(parts)
    except (UnicodeError, struct.error, OverflowError, TypeError, ValueError):
        raise GuardianCanonicalizationRejected("CANONICAL_ENCODING_FAILED") from None
    if len(result) > 1_048_576:
        raise GuardianCanonicalizationRejected("CANONICAL_ACTION_TOO_LARGE")
    return result


def guardian_action_digest(action: GuardianActionDescription) -> str:
    return hashlib.sha256(guardian_action_canonical_bytes(action)).hexdigest()
