"""Deny-by-default Executor operation registry.

The registry validates proposal metadata and primitive parameters only. It
contains no dispatcher, IPC client, process launcher, filesystem or browser
operation. Guardian must independently validate and authorize every request.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import re
import unicodedata
from types import MappingProxyType
from typing import Mapping


_OPERATION_ID = re.compile(r"^[a-z][a-z0-9_.:-]{0,63}$")
_PARAMETER_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SAFE_POINT_ID = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")


class OperationRejected(ValueError):
    """Stable rejection code for a proposal that is not safe to dispatch."""

    def __init__(self, code: str) -> None:
        if type(code) is not str or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", code):
            raise ValueError("invalid rejection code")
        self.code = code
        super().__init__(code)


class ParameterKind(Enum):
    STRING = "STRING"
    INTEGER = "INTEGER"
    BOOLEAN = "BOOLEAN"


class OperationRisk(Enum):
    READ_ONLY = "READ_ONLY"
    MUTATING = "MUTATING"
    EXTERNAL_SIDE_EFFECT = "EXTERNAL_SIDE_EFFECT"


class RetryPolicy(Enum):
    NEVER = "NEVER"
    IDEMPOTENT = "IDEMPOTENT"
    RECONCILE_BEFORE_RETRY = "RECONCILE_BEFORE_RETRY"


class CancellationMode(Enum):
    COOPERATIVE = "COOPERATIVE"
    SAFE_POINT = "SAFE_POINT"
    CONTAINED_PROCESS = "CONTAINED_PROCESS"
    UNSUPPORTED = "UNSUPPORTED"


class CancellationEscalation(Enum):
    NONE = "NONE"
    TERMINATE_CONTAINED_JOB = "TERMINATE_CONTAINED_JOB"


@dataclass(frozen=True, slots=True)
class CancellationContract:
    """Per-operation FREEZE contract; metadata only, never a kill authority."""

    mode: CancellationMode
    max_safe_point_ms: int
    escalation: CancellationEscalation
    safe_point_ids: tuple[str, ...]
    terminal_evidence_required: bool = True
    outcome_unknown_on_timeout: bool = True
    rollback_claimed: bool = False

    def __post_init__(self) -> None:
        if type(self.mode) is not CancellationMode:
            raise TypeError("mode must be a CancellationMode")
        if type(self.escalation) is not CancellationEscalation:
            raise TypeError("escalation must be a CancellationEscalation")
        if type(self.safe_point_ids) is not tuple or not 1 <= len(self.safe_point_ids) <= 16:
            raise ValueError("safe_point_ids must contain 1 to 16 named checkpoints")
        if any(
            type(point) is not str or not _SAFE_POINT_ID.fullmatch(point)
            for point in self.safe_point_ids
        ):
            raise ValueError("safe_point_ids contain an invalid checkpoint name")
        if len(set(self.safe_point_ids)) != len(self.safe_point_ids):
            raise ValueError("safe_point_ids must be unique")
        if (
            type(self.max_safe_point_ms) is not int
            or not 1 <= self.max_safe_point_ms <= 3_600_000
        ):
            raise ValueError("max_safe_point_ms must be between 1 and 3,600,000")
        if type(self.terminal_evidence_required) is not bool or not self.terminal_evidence_required:
            raise ValueError("terminal evidence is mandatory for every operation")
        if type(self.outcome_unknown_on_timeout) is not bool or not self.outcome_unknown_on_timeout:
            raise ValueError("timeouts must preserve an outcome-unknown result")
        if type(self.rollback_claimed) is not bool or self.rollback_claimed:
            raise ValueError("operation cancellation cannot claim rollback")
        if (
            self.mode is CancellationMode.CONTAINED_PROCESS
            and self.escalation is not CancellationEscalation.TERMINATE_CONTAINED_JOB
        ):
            raise ValueError("contained-process mode requires contained-job escalation")
        if (
            self.escalation is CancellationEscalation.TERMINATE_CONTAINED_JOB
            and self.mode is not CancellationMode.CONTAINED_PROCESS
        ):
            raise ValueError("termination escalation requires contained-process mode")
        if self.mode is CancellationMode.UNSUPPORTED and self.escalation is not CancellationEscalation.NONE:
            raise ValueError("unsupported cancellation cannot declare escalation")


@dataclass(frozen=True, slots=True)
class ParameterRule:
    name: str
    kind: ParameterKind
    required: bool = True
    min_length: int = 0
    max_length: int = 1024
    min_integer: int = -(2**31)
    max_integer: int = 2**31 - 1

    def __post_init__(self) -> None:
        if type(self.name) is not str or not _PARAMETER_NAME.fullmatch(self.name):
            raise ValueError("invalid parameter name")
        if type(self.kind) is not ParameterKind:
            raise TypeError("kind must be a ParameterKind")
        if type(self.required) is not bool:
            raise TypeError("required must be an exact bool")
        for value, minimum, maximum, field in (
            (self.min_length, 0, 65_536, "min_length"),
            (self.max_length, 0, 65_536, "max_length"),
            (self.min_integer, -(2**63), 2**63 - 1, "min_integer"),
            (self.max_integer, -(2**63), 2**63 - 1, "max_integer"),
        ):
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError(f"{field} is out of range")
        if self.min_length > self.max_length:
            raise ValueError("min_length cannot exceed max_length")
        if self.min_integer > self.max_integer:
            raise ValueError("min_integer cannot exceed max_integer")


@dataclass(frozen=True, slots=True)
class OperationSpec:
    operation_id: str
    schema_version: int
    description: str
    risk: OperationRisk
    retry_policy: RetryPolicy
    requires_human_approval: bool
    max_timeout_ms: int
    max_output_bytes: int
    parameters: tuple[ParameterRule, ...] = ()
    max_parameter_bytes: int = 65_536
    cancellation: CancellationContract | None = None

    def __post_init__(self) -> None:
        if type(self.operation_id) is not str or not _OPERATION_ID.fullmatch(self.operation_id):
            raise ValueError("invalid operation_id")
        if type(self.schema_version) is not int or not 1 <= self.schema_version <= 65535:
            raise ValueError("schema_version must be between 1 and 65535")
        if (
            type(self.description) is not str
            or not self.description.strip()
            or len(self.description) > 256
            or any(unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in self.description)
        ):
            raise ValueError("description must be bounded plain text")
        try:
            self.description.encode("utf-8", "strict")
        except UnicodeEncodeError as exc:
            raise ValueError("description must be valid UTF-8 text") from exc
        if type(self.risk) is not OperationRisk:
            raise TypeError("risk must be an OperationRisk")
        if type(self.retry_policy) is not RetryPolicy:
            raise TypeError("retry_policy must be a RetryPolicy")
        if type(self.requires_human_approval) is not bool:
            raise TypeError("requires_human_approval must be an exact bool")
        if self.risk is not OperationRisk.READ_ONLY and not self.requires_human_approval:
            raise ValueError("mutating and external-side-effect operations require human approval")
        if (
            self.risk is not OperationRisk.READ_ONLY
            and self.retry_policy is RetryPolicy.IDEMPOTENT
        ):
            raise ValueError("mutating operations cannot use automatic idempotent retry")
        if type(self.max_timeout_ms) is not int or not 1 <= self.max_timeout_ms <= 3_600_000:
            raise ValueError("max_timeout_ms is out of range")
        if type(self.max_output_bytes) is not int or not 0 <= self.max_output_bytes <= 67_108_864:
            raise ValueError("max_output_bytes is out of range")
        if type(self.parameters) is not tuple:
            raise TypeError("parameters must be a tuple")
        if any(type(rule) is not ParameterRule for rule in self.parameters):
            raise TypeError("parameters must contain only exact ParameterRule values")
        names = [rule.name for rule in self.parameters]
        if len(names) > 64:
            raise ValueError("an operation may define at most 64 parameters")
        if len(names) != len(set(names)):
            raise ValueError("parameter names must be unique")
        if type(self.max_parameter_bytes) is not int or not 0 <= self.max_parameter_bytes <= 1_048_576:
            raise ValueError("max_parameter_bytes must be between 0 and 1,048,576")
        if self.cancellation is not None:
            if type(self.cancellation) is not CancellationContract:
                raise TypeError("cancellation must be an exact CancellationContract")
            if self.cancellation.max_safe_point_ms > self.max_timeout_ms:
                raise ValueError("cancellation safe-point limit cannot exceed operation timeout")


@dataclass(frozen=True, slots=True)
class OperationProposal:
    """Untrusted Core proposal; never a Guardian authorization."""

    operation_id: str
    schema_version: int
    parameters: Mapping[str, object]
    timeout_ms: int
    max_output_bytes: int


@dataclass(frozen=True, slots=True)
class ValidatedOperationProposal:
    """Validated primitive proposal, still awaiting Guardian policy and approval."""

    operation_id: str
    schema_version: int
    risk: OperationRisk
    retry_policy: RetryPolicy
    requires_human_approval: bool
    timeout_ms: int
    max_output_bytes: int
    parameters: tuple[tuple[str, str | int | bool], ...]
    cancellation: CancellationContract


class OperationRegistry:
    """Immutable explicit registry. An empty registry rejects every operation."""

    def __init__(self, specs: tuple[OperationSpec, ...] = ()) -> None:
        if type(specs) is not tuple:
            raise TypeError("specs must be a tuple")
        if any(type(spec) is not OperationSpec for spec in specs):
            raise TypeError("specs must contain only exact OperationSpec values")
        by_id: dict[str, OperationSpec] = {}
        for spec in specs:
            if spec.cancellation is None:
                raise ValueError("registered operations require an explicit cancellation contract")
            if spec.cancellation.mode is CancellationMode.UNSUPPORTED:
                raise ValueError("operations without a supported cancellation contract cannot be registered")
            if spec.operation_id in by_id:
                raise ValueError("duplicate operation_id")
            by_id[spec.operation_id] = spec
        self._specs = MappingProxyType(by_id)

    @property
    def operation_ids(self) -> frozenset[str]:
        return frozenset(self._specs)

    def get_spec(self, operation_id: str) -> OperationSpec | None:
        """Return the immutable spec for an exact operation ID, or None."""
        if type(operation_id) is not str:
            return None
        return self._specs.get(operation_id)

    def validate(self, proposal: OperationProposal) -> ValidatedOperationProposal:
        if type(proposal) is not OperationProposal:
            raise OperationRejected("INVALID_PROPOSAL_TYPE")
        if (
            type(proposal.operation_id) is not str
            or not _OPERATION_ID.fullmatch(proposal.operation_id)
        ):
            raise OperationRejected("INVALID_OPERATION_ID")
        spec = self._specs.get(proposal.operation_id)
        if spec is None:
            raise OperationRejected("OPERATION_NOT_REGISTERED")
        if type(proposal.schema_version) is not int or proposal.schema_version != spec.schema_version:
            raise OperationRejected("SCHEMA_VERSION_MISMATCH")
        if (
            type(proposal.timeout_ms) is not int
            or not 1 <= proposal.timeout_ms <= spec.max_timeout_ms
        ):
            raise OperationRejected("TIMEOUT_OUT_OF_RANGE")
        if (
            type(proposal.max_output_bytes) is not int
            or not 0 <= proposal.max_output_bytes <= spec.max_output_bytes
        ):
            raise OperationRejected("OUTPUT_LIMIT_OUT_OF_RANGE")
        if type(proposal.parameters) is not dict:
            raise OperationRejected("INVALID_PARAMETERS")
        # Snapshot the exact built-in dict once. Re-reading a caller-owned
        # mutable mapping during validation could observe inconsistent values.
        parameters = dict(proposal.parameters)
        if any(type(key) is not str for key in parameters):
            raise OperationRejected("INVALID_PARAMETER_NAME")

        rules = {rule.name: rule for rule in spec.parameters}
        if any(key not in rules for key in parameters):
            raise OperationRejected("UNKNOWN_PARAMETER")
        for name, rule in rules.items():
            if rule.required and name not in parameters:
                raise OperationRejected("REQUIRED_PARAMETER_MISSING")

        normalized: list[tuple[str, str | int | bool]] = []
        parameter_bytes = 0
        for name in sorted(parameters):
            rule = rules[name]
            value = parameters[name]
            if rule.kind is ParameterKind.STRING:
                if (
                    type(value) is not str
                    or not rule.min_length <= len(value) <= rule.max_length
                    or any(unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in value)
                ):
                    raise OperationRejected("STRING_PARAMETER_INVALID")
                try:
                    value.encode("utf-8", "strict")
                except UnicodeEncodeError:
                    raise OperationRejected("STRING_PARAMETER_INVALID") from None
            elif rule.kind is ParameterKind.INTEGER:
                if (
                    type(value) is not int
                    or not rule.min_integer <= value <= rule.max_integer
                ):
                    raise OperationRejected("INTEGER_PARAMETER_INVALID")
            elif rule.kind is ParameterKind.BOOLEAN:
                if type(value) is not bool:
                    raise OperationRejected("BOOLEAN_PARAMETER_INVALID")
            else:  # defensive against invalid enum-like objects
                raise OperationRejected("UNSUPPORTED_PARAMETER_KIND")
            parameter_bytes += len(name.encode("ascii")) + len(str(value).encode("utf-8")) + 2
            if parameter_bytes > spec.max_parameter_bytes:
                raise OperationRejected("PARAMETER_PAYLOAD_TOO_LARGE")
            normalized.append((name, value))

        return ValidatedOperationProposal(
            operation_id=spec.operation_id,
            schema_version=spec.schema_version,
            risk=spec.risk,
            retry_policy=spec.retry_policy,
            requires_human_approval=spec.requires_human_approval,
            timeout_ms=proposal.timeout_ms,
            max_output_bytes=proposal.max_output_bytes,
            parameters=tuple(normalized),
            cancellation=spec.cancellation,
        )


# The product's initial Executor registry intentionally contains no operations.
# Adding an operation requires a reviewed spec, Guardian policy and release gate.
DEFAULT_OPERATION_REGISTRY = OperationRegistry()
