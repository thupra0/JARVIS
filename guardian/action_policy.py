"""Guardian-owned deny-by-default operation registry and policy evaluator.

This policy validates action metadata independently of Executor. Its approval
callback must be a Guardian-controlled human-authentication/approval adapter;
a callback supplied by Core or Executor is not acceptable in production.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import re
import hmac
import unicodedata
from types import MappingProxyType
from typing import Callable

from guardian.action_canonical import GuardianActionDescription, guardian_action_digest
from guardian.contracts import (
    ActionRequest,
    AuthenticatedExecutorConnection,
    AuthorizationDecision,
    GuardianSnapshot,
)
from guardian.state import GuardianState


_OPERATION_ID = re.compile(r"^[a-z][a-z0-9_.:-]{0,63}$")
_PARAMETER_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_IDENTIFIER = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_RISKS = frozenset({"READ_ONLY", "MUTATING", "EXTERNAL_SIDE_EFFECT"})
_RETRIES = frozenset({"NEVER", "IDEMPOTENT", "RECONCILE_BEFORE_RETRY"})
_FREEZE_POLICIES = frozenset({
    "CANCEL_BEFORE_SIDE_EFFECT", "TERMINATE_AND_VERIFY",
    "FINISH_TO_SAFE_POINT", "OUTCOME_UNKNOWN",
})


class GuardianParameterKind(Enum):
    STRING = "STRING"
    INTEGER = "INTEGER"
    BOOLEAN = "BOOLEAN"


@dataclass(frozen=True, slots=True)
class GuardianParameterRule:
    name: str
    kind: GuardianParameterKind
    required: bool = True
    min_length: int = 0
    max_length: int = 1024
    min_integer: int = -(2**63)
    max_integer: int = 2**63 - 1

    def __post_init__(self) -> None:
        if type(self.name) is not str or not _PARAMETER_NAME.fullmatch(self.name):
            raise ValueError("invalid Guardian parameter name")
        if type(self.kind) is not GuardianParameterKind:
            raise TypeError("kind must be a GuardianParameterKind")
        if type(self.required) is not bool:
            raise TypeError("required must be an exact bool")
        for value, low, high, label in (
            (self.min_length, 0, 65_536, "min_length"),
            (self.max_length, 0, 65_536, "max_length"),
            (self.min_integer, -(2**63), 2**63 - 1, "min_integer"),
            (self.max_integer, -(2**63), 2**63 - 1, "max_integer"),
        ):
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f"{label} is out of range")
        if self.min_length > self.max_length:
            raise ValueError("min_length cannot exceed max_length")
        if self.min_integer > self.max_integer:
            raise ValueError("min_integer cannot exceed max_integer")


@dataclass(frozen=True, slots=True)
class GuardianOperationSpec:
    operation_id: str
    schema_version: int
    risk: str
    retry_policy: str
    requires_human_approval: bool
    max_timeout_ms: int
    max_output_bytes: int
    parameters: tuple[GuardianParameterRule, ...] = ()
    max_parameter_bytes: int = 65_536
    # Unclassified is the default and is deliberately not authorizable.
    freeze_policy: str = "OUTCOME_UNKNOWN"

    def __post_init__(self) -> None:
        if type(self.operation_id) is not str or not _OPERATION_ID.fullmatch(self.operation_id):
            raise ValueError("invalid Guardian operation ID")
        if type(self.schema_version) is not int or not 1 <= self.schema_version <= 65535:
            raise ValueError("invalid Guardian schema version")
        if type(self.risk) is not str or self.risk not in _RISKS:
            raise ValueError("invalid Guardian risk")
        if type(self.retry_policy) is not str or self.retry_policy not in _RETRIES:
            raise ValueError("invalid Guardian retry policy")
        if type(self.requires_human_approval) is not bool:
            raise TypeError("requires_human_approval must be an exact bool")
        if self.risk != "READ_ONLY" and not self.requires_human_approval:
            raise ValueError("side-effecting Guardian operations require human approval")
        if self.risk != "READ_ONLY" and self.retry_policy == "IDEMPOTENT":
            raise ValueError("side-effecting Guardian operations cannot auto-retry idempotently")
        if type(self.max_timeout_ms) is not int or not 1 <= self.max_timeout_ms <= 3_600_000:
            raise ValueError("max_timeout_ms is out of range")
        if type(self.max_output_bytes) is not int or not 0 <= self.max_output_bytes <= 67_108_864:
            raise ValueError("max_output_bytes is out of range")
        if type(self.max_parameter_bytes) is not int or not 0 <= self.max_parameter_bytes <= 1_048_576:
            raise ValueError("max_parameter_bytes is out of range")
        if type(self.freeze_policy) is not str or self.freeze_policy not in _FREEZE_POLICIES:
            raise ValueError("invalid Guardian FREEZE policy")
        if type(self.parameters) is not tuple or len(self.parameters) > 64:
            raise TypeError("parameters must be a tuple of at most 64 rules")
        if any(type(rule) is not GuardianParameterRule for rule in self.parameters):
            raise TypeError("parameters must contain exact GuardianParameterRule values")
        names = [rule.name for rule in self.parameters]
        if len(names) != len(set(names)):
            raise ValueError("Guardian parameter names must be unique")


class GuardianOperationRegistry:
    """Immutable Guardian-owned allowlist; empty by default."""

    def __init__(self, specs: tuple[GuardianOperationSpec, ...] = ()) -> None:
        if type(specs) is not tuple:
            raise TypeError("Guardian specs must be a tuple")
        if any(type(spec) is not GuardianOperationSpec for spec in specs):
            raise TypeError("Guardian registry requires exact GuardianOperationSpec values")
        by_id = {}
        for spec in specs:
            if spec.operation_id in by_id:
                raise ValueError("duplicate Guardian operation ID")
            by_id[spec.operation_id] = spec
        self._specs = MappingProxyType(by_id)

    @property
    def operation_ids(self) -> frozenset[str]:
        return frozenset(self._specs)

    def get(self, operation_id: str) -> GuardianOperationSpec | None:
        return self._specs.get(operation_id)


ApprovalVerifier = Callable[
    [GuardianSnapshot, AuthenticatedExecutorConnection, ActionRequest],
    AuthorizationDecision,
]


class GuardianActionPolicy:
    """Guardian-side complete-mediation policy for exact canonical actions."""

    def __init__(
        self,
        registry: GuardianOperationRegistry,
        *,
        allowed_executor_principals: frozenset[str],
        approval_verifier: ApprovalVerifier | None = None,
    ) -> None:
        if type(registry) is not GuardianOperationRegistry:
            raise TypeError("registry must be an exact GuardianOperationRegistry")
        if type(allowed_executor_principals) is not frozenset:
            raise TypeError("allowed_executor_principals must be a frozenset")
        if any(
            type(principal) is not str or not _IDENTIFIER.fullmatch(principal)
            for principal in allowed_executor_principals
        ):
            raise ValueError("invalid allowed Executor principal")
        if approval_verifier is not None and not callable(approval_verifier):
            raise TypeError("approval_verifier must be callable")
        self._registry = registry
        self._allowed_principals = allowed_executor_principals
        self._approval_verifier = approval_verifier

    @property
    def registry(self) -> GuardianOperationRegistry:
        """The immutable operation registry used by this policy."""
        return self._registry

    def authorize_action(
        self,
        snapshot: GuardianSnapshot,
        executor: AuthenticatedExecutorConnection,
        request: ActionRequest,
    ) -> AuthorizationDecision:
        """Return APPROVED only when Guardian-owned policy matches exactly."""
        try:
            if type(snapshot) is not GuardianSnapshot:
                return AuthorizationDecision.DENIED
            if type(executor) is not AuthenticatedExecutorConnection:
                return AuthorizationDecision.DENIED
            if type(request) is not ActionRequest:
                return AuthorizationDecision.DENIED
            action = request.canonical_action
            if type(action) is not GuardianActionDescription:
                return AuthorizationDecision.DENIED
            if (
                type(snapshot.state) is not GuardianState
                or type(snapshot.epoch) is not int
                or snapshot.epoch < 0
                or type(snapshot.action_gate_open) is not bool
                or type(snapshot.startup_recovery_required) is not bool
                or type(snapshot.interrupted_shutdown) is not bool
                or (
                    snapshot.runtime_id is not None
                    and (
                        type(snapshot.runtime_id) is not str
                        or not _IDENTIFIER.fullmatch(snapshot.runtime_id)
                    )
                )
                or snapshot.state is not GuardianState.RUNNING
                or snapshot.action_gate_open is not True
                or snapshot.startup_recovery_required
                or snapshot.interrupted_shutdown
            ):
                return AuthorizationDecision.DENIED
            if executor.principal_id not in self._allowed_principals:
                return AuthorizationDecision.DENIED
            if (
                action.request_id != request.request_id
                or action.operation_id != request.operation_id
                or action.runtime_id != (snapshot.runtime_id or "")
                or action.state_epoch != snapshot.epoch
            ):
                return AuthorizationDecision.DENIED
            if not hmac.compare_digest(
                guardian_action_digest(action), request.canonical_action_digest
            ):
                return AuthorizationDecision.DENIED

            spec = self._registry.get(action.operation_id)
            if spec is None or spec.freeze_policy != "CANCEL_BEFORE_SIDE_EFFECT":
                return AuthorizationDecision.DENIED
            if (
                action.schema_version != spec.schema_version
                or action.risk != spec.risk
                or action.retry_policy != spec.retry_policy
                or action.requires_human_approval is not spec.requires_human_approval
                or action.timeout_ms > spec.max_timeout_ms
                or action.max_output_bytes > spec.max_output_bytes
            ):
                return AuthorizationDecision.DENIED

            if type(action.parameters) is not tuple:
                return AuthorizationDecision.DENIED
            supplied = dict(action.parameters)
            if len(supplied) != len(action.parameters):
                return AuthorizationDecision.DENIED
            rules = {rule.name: rule for rule in spec.parameters}
            if any(name not in rules for name in supplied):
                return AuthorizationDecision.DENIED
            if any(rule.required and name not in supplied for name, rule in rules.items()):
                return AuthorizationDecision.DENIED

            total_bytes = 0
            for name, value in supplied.items():
                rule = rules[name]
                total_bytes += len(name.encode("ascii")) + 2
                if rule.kind is GuardianParameterKind.STRING:
                    if (
                        type(value) is not str
                        or not rule.min_length <= len(value) <= rule.max_length
                        or any(unicodedata.category(ch) in {"Cc", "Cf", "Cs"} for ch in value)
                    ):
                        return AuthorizationDecision.DENIED
                    encoded = value.encode("utf-8", "strict")
                    total_bytes += len(encoded)
                elif rule.kind is GuardianParameterKind.INTEGER:
                    if (
                        type(value) is not int
                        or not rule.min_integer <= value <= rule.max_integer
                    ):
                        return AuthorizationDecision.DENIED
                    total_bytes += len(str(value).encode("ascii"))
                elif rule.kind is GuardianParameterKind.BOOLEAN:
                    if type(value) is not bool:
                        return AuthorizationDecision.DENIED
                    total_bytes += 4 if value else 5
                else:
                    return AuthorizationDecision.DENIED
                if total_bytes > spec.max_parameter_bytes:
                    return AuthorizationDecision.DENIED

            if spec.requires_human_approval:
                if self._approval_verifier is None:
                    return AuthorizationDecision.DENIED
                decision = self._approval_verifier(snapshot, executor, request)
                if decision is not AuthorizationDecision.APPROVED:
                    return AuthorizationDecision.DENIED
            return AuthorizationDecision.APPROVED
        except Exception:
            return AuthorizationDecision.DENIED
