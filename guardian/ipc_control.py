"""Transport-neutral Guardian emergency-control message contract.

This module defines strict FREEZE/RESUME/SHUTDOWN envelopes for a future
authenticated IPC adapter. It does not authenticate a peer, provide transport,
persist replay state, or prove that a peer performed the requested operation.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any


_IDENTIFIER = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_REASON_CODE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
_ACKNOWLEDGED = "ACKNOWLEDGED"
_SCHEMA_VERSION = 1


class GuardianControlRejected(ValueError):
    """Stable fail-closed control-envelope rejection."""

    def __init__(self, code: str) -> None:
        if type(code) is not str or not _REASON_CODE.fullmatch(code):
            raise ValueError("rejection code is invalid")
        self.code = code
        super().__init__(code)


class GuardianControlType(Enum):
    FREEZE = "CONTROL_FREEZE"
    FREEZE_ACK = "CONTROL_FREEZE_ACK"
    RESUME = "CONTROL_RESUME"
    RESUME_ACK = "CONTROL_RESUME_ACK"
    SHUTDOWN = "CONTROL_SHUTDOWN"
    SHUTDOWN_ACK = "CONTROL_SHUTDOWN_ACK"


_ACK_FOR = {
    GuardianControlType.FREEZE: GuardianControlType.FREEZE_ACK,
    GuardianControlType.RESUME: GuardianControlType.RESUME_ACK,
    GuardianControlType.SHUTDOWN: GuardianControlType.SHUTDOWN_ACK,
}
_REQUEST_TYPES = frozenset(_ACK_FOR)


@dataclass(frozen=True, slots=True)
class GuardianControlMessage:
    """Strict control message bound to one Guardian runtime and state epoch.

    request_id is a correlation key. The adapter must separately implement
    deduplication/idempotency across reconnects; this value alone does not do
    so. The authenticated transport must also enforce sequence/replay checks.
    An acknowledgement is a peer attestation only: in particular,
    SHUTDOWN_ACK never proves process termination or resource release.
    """

    message_type: GuardianControlType
    request_id: str
    runtime_id: str
    epoch: int
    body: Mapping[str, Any]

    def __post_init__(self) -> None:
        if type(self.message_type) is not GuardianControlType:
            raise TypeError("message_type must be an exact GuardianControlType")
        for value, name in (
            (self.request_id, "request_id"),
            (self.runtime_id, "runtime_id"),
        ):
            if type(value) is not str or not _IDENTIFIER.fullmatch(value):
                raise GuardianControlRejected(f"INVALID_{name.upper()}")
        if type(self.epoch) is not int or not 0 <= self.epoch <= 0x7FFFFFFFFFFFFFFF:
            raise GuardianControlRejected("INVALID_EPOCH")
        if type(self.body) is not dict:
            raise GuardianControlRejected("BODY_MUST_BE_OBJECT")

        body = dict(self.body)
        if self.message_type in (GuardianControlType.FREEZE, GuardianControlType.SHUTDOWN):
            if body:
                raise GuardianControlRejected("UNEXPECTED_BODY_FIELDS")
        elif self.message_type is GuardianControlType.RESUME:
            if set(body) != {"prior_frozen_epoch"}:
                raise GuardianControlRejected("RESUME_BODY_SCHEMA_MISMATCH")
            prior = body["prior_frozen_epoch"]
            if (
                type(prior) is not int
                or not 0 <= prior < self.epoch
                or self.epoch != prior + 1
            ):
                raise GuardianControlRejected("RESUME_EPOCH_MISMATCH")
        else:
            if set(body) != {"accepted", "reason_code"}:
                raise GuardianControlRejected("ACK_BODY_SCHEMA_MISMATCH")
            accepted = body["accepted"]
            reason = body["reason_code"]
            if type(accepted) is not bool:
                raise GuardianControlRejected("ACK_ACCEPTED_MUST_BE_BOOL")
            if type(reason) is not str or not _REASON_CODE.fullmatch(reason):
                raise GuardianControlRejected("ACK_REASON_INVALID")
            if accepted and reason != _ACKNOWLEDGED:
                raise GuardianControlRejected("ACK_REASON_CONTRADICTION")
            if not accepted and reason == _ACKNOWLEDGED:
                raise GuardianControlRejected("ACK_REASON_CONTRADICTION")

        object.__setattr__(self, "body", MappingProxyType(body))

    def to_wire(self) -> dict[str, Any]:
        """Return a fresh strict wire envelope for the authenticated codec."""
        return {
            "schema_version": _SCHEMA_VERSION,
            "message_type": self.message_type.value,
            "request_id": self.request_id,
            "body": {
                "runtime_id": self.runtime_id,
                "epoch": self.epoch,
                **dict(self.body),
            },
        }


def parse_guardian_control_message(value: object) -> GuardianControlMessage:
    """Parse an exact control envelope; unknown fields and versions are denied."""
    if not isinstance(value, Mapping):
        raise GuardianControlRejected("MESSAGE_MUST_BE_OBJECT")
    if set(value.keys()) != {"schema_version", "message_type", "request_id", "body"}:
        raise GuardianControlRejected("ENVELOPE_SCHEMA_MISMATCH")
    version = value.get("schema_version")
    if type(version) is not int or version != _SCHEMA_VERSION:
        raise GuardianControlRejected("UNSUPPORTED_SCHEMA_VERSION")
    raw_type = value.get("message_type")
    if type(raw_type) is not str:
        raise GuardianControlRejected("MESSAGE_TYPE_INVALID")
    try:
        message_type = GuardianControlType(raw_type)
    except ValueError:
        raise GuardianControlRejected("UNKNOWN_MESSAGE_TYPE") from None
    request_id = value.get("request_id")
    body = value.get("body")
    if not isinstance(body, Mapping):
        raise GuardianControlRejected("BODY_MUST_BE_OBJECT")
    if not {"runtime_id", "epoch"}.issubset(body.keys()):
        raise GuardianControlRejected("CONTROL_BINDING_MISSING")
    runtime_id = body.get("runtime_id")
    epoch = body.get("epoch")
    payload = dict(body)
    payload.pop("runtime_id", None)
    payload.pop("epoch", None)
    return GuardianControlMessage(
        message_type=message_type,
        request_id=request_id,
        runtime_id=runtime_id,
        epoch=epoch,
        body=payload,
    )


def make_guardian_control_ack(
    request: GuardianControlMessage,
    *,
    accepted: bool,
    reason_code: str,
) -> GuardianControlMessage:
    """Create the matching peer acknowledgement for a valid control request."""
    if type(request) is not GuardianControlMessage or request.message_type not in _REQUEST_TYPES:
        raise GuardianControlRejected("ACK_REQUEST_INVALID")
    ack_type = _ACK_FOR[request.message_type]
    return GuardianControlMessage(
        message_type=ack_type,
        request_id=request.request_id,
        runtime_id=request.runtime_id,
        epoch=request.epoch,
        body={"accepted": accepted, "reason_code": reason_code},
    )


def validate_guardian_control_ack(
    request: GuardianControlMessage,
    acknowledgement: GuardianControlMessage,
) -> None:
    """Require an accepted acknowledgement for the exact request/runtime/epoch."""
    if type(request) is not GuardianControlMessage or request.message_type not in _REQUEST_TYPES:
        raise GuardianControlRejected("ACK_REQUEST_INVALID")
    if type(acknowledgement) is not GuardianControlMessage:
        raise GuardianControlRejected("ACK_MESSAGE_INVALID")
    if acknowledgement.message_type is not _ACK_FOR[request.message_type]:
        raise GuardianControlRejected("ACK_TYPE_MISMATCH")
    if (
        acknowledgement.request_id != request.request_id
        or acknowledgement.runtime_id != request.runtime_id
        or acknowledgement.epoch != request.epoch
    ):
        raise GuardianControlRejected("ACK_CORRELATION_MISMATCH")
    if acknowledgement.body["accepted"] is not True:
        raise GuardianControlRejected(str(acknowledgement.body["reason_code"]))


def make_freeze_message(
    *, request_id: str, runtime_id: str, epoch: int
) -> GuardianControlMessage:
    return GuardianControlMessage(
        GuardianControlType.FREEZE, request_id, runtime_id, epoch, {}
    )


def make_resume_message(
    *, request_id: str, runtime_id: str, epoch: int, prior_frozen_epoch: int
) -> GuardianControlMessage:
    return GuardianControlMessage(
        GuardianControlType.RESUME,
        request_id,
        runtime_id,
        epoch,
        {"prior_frozen_epoch": prior_frozen_epoch},
    )


def make_shutdown_message(
    *, request_id: str, runtime_id: str, epoch: int
) -> GuardianControlMessage:
    return GuardianControlMessage(
        GuardianControlType.SHUTDOWN, request_id, runtime_id, epoch, {}
    )
