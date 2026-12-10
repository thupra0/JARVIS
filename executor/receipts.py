"""Redacted, immutable execution receipt contract for Guardian/HUB status views.

Receipts contain outcome metadata and output hashes only. They are not signed,
authenticated, durable, or authoritative evidence until a trusted Guardian
transport and audit store attest to them.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib
import re
import struct


_IDENTIFIER = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_OPERATION_ID = re.compile(r"^[a-z][a-z0-9_.:-]{0,63}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_REASON = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
_ERROR_TYPE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


class ReceiptStatus(Enum):
    SUCCEEDED = "SUCCEEDED"
    DENIED = "DENIED"
    CANCELLED = "CANCELLED"
    TIMED_OUT = "TIMED_OUT"
    OUTPUT_LIMIT_EXCEEDED = "OUTPUT_LIMIT_EXCEEDED"
    HANDLER_FAILED = "HANDLER_FAILED"


@dataclass(frozen=True, slots=True)
class ExecutionReceipt:
    request_id: str
    runtime_id: str
    state_epoch: int
    operation_id: str
    action_digest: str
    status: ReceiptStatus
    started_monotonic_ns: int
    finished_monotonic_ns: int
    output_bytes: int
    output_sha256: str
    evidence_complete: bool
    rejection_code: str | None = None
    error_type: str | None = None
    schema_version: int = 1

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != 1:
            raise ValueError("unsupported receipt schema version")
        if type(self.request_id) is not str or not _IDENTIFIER.fullmatch(self.request_id):
            raise ValueError("invalid receipt request ID")
        if type(self.runtime_id) is not str or not _IDENTIFIER.fullmatch(self.runtime_id):
            raise ValueError("invalid receipt runtime ID")
        if type(self.state_epoch) is not int or not 0 <= self.state_epoch <= 0x7FFFFFFFFFFFFFFF:
            raise ValueError("invalid receipt state epoch")
        if type(self.operation_id) is not str or not _OPERATION_ID.fullmatch(self.operation_id):
            raise ValueError("invalid receipt operation ID")
        if type(self.action_digest) is not str or not _DIGEST.fullmatch(self.action_digest):
            raise ValueError("invalid receipt action digest")
        if type(self.status) is not ReceiptStatus:
            raise TypeError("status must be an exact ReceiptStatus")
        if type(self.started_monotonic_ns) is not int or self.started_monotonic_ns < 0:
            raise ValueError("invalid receipt start time")
        if type(self.finished_monotonic_ns) is not int or self.finished_monotonic_ns < self.started_monotonic_ns:
            raise ValueError("invalid receipt finish time")
        if type(self.output_bytes) is not int or not 0 <= self.output_bytes <= 67_108_864:
            raise ValueError("invalid receipt output length")
        if type(self.output_sha256) is not str or not _DIGEST.fullmatch(self.output_sha256):
            raise ValueError("invalid receipt output digest")
        if self.output_bytes == 0 and self.output_sha256 != _EMPTY_SHA256:
            raise ValueError("empty receipt output must use the empty SHA-256 digest")
        if type(self.evidence_complete) is not bool:
            raise TypeError("evidence_complete must be an exact bool")
        if self.rejection_code is not None and (
            type(self.rejection_code) is not str or not _REASON.fullmatch(self.rejection_code)
        ):
            raise ValueError("invalid receipt rejection code")
        if self.error_type is not None and (
            type(self.error_type) is not str or not _ERROR_TYPE.fullmatch(self.error_type)
        ):
            raise ValueError("invalid receipt error type")
        if self.status is ReceiptStatus.SUCCEEDED and (
            self.rejection_code is not None or self.error_type is not None
        ):
            raise ValueError("successful receipts cannot carry failure fields")
        if self.status is ReceiptStatus.HANDLER_FAILED and self.error_type is None:
            raise ValueError("handler failure receipts require a safe error type")


def create_execution_receipt(
    *,
    request_id: str,
    runtime_id: str,
    state_epoch: int,
    operation_id: str,
    action_digest: str,
    status: ReceiptStatus,
    started_monotonic_ns: int,
    finished_monotonic_ns: int,
    output: bytes,
    evidence_complete: bool,
    rejection_code: str | None = None,
    error_type: str | None = None,
) -> ExecutionReceipt:
    """Create metadata-only receipt; raw output is never retained."""
    if type(output) is not bytes:
        raise TypeError("receipt output must be exact bytes")
    if len(output) > 67_108_864:
        raise ValueError("receipt output exceeds maximum")
    return ExecutionReceipt(
        request_id=request_id,
        runtime_id=runtime_id,
        state_epoch=state_epoch,
        operation_id=operation_id,
        action_digest=action_digest,
        status=status,
        started_monotonic_ns=started_monotonic_ns,
        finished_monotonic_ns=finished_monotonic_ns,
        output_bytes=len(output),
        output_sha256=hashlib.sha256(output).hexdigest(),
        evidence_complete=evidence_complete,
        rejection_code=rejection_code,
        error_type=error_type,
    )


def receipt_message(receipt: ExecutionReceipt) -> dict:
    """Return a bounded protocol envelope for a read-only status subscriber."""
    if type(receipt) is not ExecutionReceipt:
        raise TypeError("receipt must be an exact ExecutionReceipt")
    return {
        "schema_version": 1,
        "message_type": "EXECUTION_RECEIPT",
        "request_id": receipt.request_id,
        "body": {
            "runtime_id": receipt.runtime_id,
            "state_epoch": receipt.state_epoch,
            "operation_id": receipt.operation_id,
            "action_digest": receipt.action_digest,
            "status": receipt.status.value,
            "started_monotonic_ns": receipt.started_monotonic_ns,
            "finished_monotonic_ns": receipt.finished_monotonic_ns,
            "output_bytes": receipt.output_bytes,
            "output_sha256": receipt.output_sha256,
            "evidence_complete": receipt.evidence_complete,
            "rejection_code": receipt.rejection_code,
            "error_type": receipt.error_type,
        },
    }
