from __future__ import annotations

import unittest

from guardian.action_canonical import GuardianActionDescription, guardian_action_digest
from guardian.action_policy import (
    GuardianActionPolicy,
    GuardianOperationRegistry,
    GuardianOperationSpec,
    GuardianParameterKind,
    GuardianParameterRule,
)
from guardian.contracts import (
    ActionRequest,
    AuthenticatedExecutorConnection,
    AuthorizationDecision,
    GuardianSnapshot,
)
from guardian.state import GuardianState


def snapshot(*, state=GuardianState.RUNNING, epoch=4, gate=True,
             runtime="runtime-policy-1", recovering=False, interrupted=False):
    return GuardianSnapshot(
        state=state, epoch=epoch, revision=epoch, runtime_id=runtime,
        action_gate_open=gate, startup_recovery_required=recovering,
        interrupted_shutdown=interrupted, queued_request_ids=(),
    )


def read_spec(*, max_bytes=128):
    return GuardianOperationSpec(
        operation_id="fixture.read", schema_version=1, risk="READ_ONLY",
        retry_policy="IDEMPOTENT", requires_human_approval=False,
        max_timeout_ms=1000, max_output_bytes=256,
        parameters=(
            GuardianParameterRule("label", GuardianParameterKind.STRING,
                                  min_length=1, max_length=20),
            GuardianParameterRule("count", GuardianParameterKind.INTEGER,
                                  min_integer=1, max_integer=5),
            GuardianParameterRule("enabled", GuardianParameterKind.BOOLEAN,
                                  required=False),
        ),
        max_parameter_bytes=max_bytes,
        freeze_policy="CANCEL_BEFORE_SIDE_EFFECT",
    )


def write_spec():
    return GuardianOperationSpec(
        operation_id="fixture.write", schema_version=1, risk="MUTATING",
        retry_policy="NEVER", requires_human_approval=True,
        max_timeout_ms=1000, max_output_bytes=128,
        parameters=(GuardianParameterRule(
            "target", GuardianParameterKind.STRING, min_length=1, max_length=32
        ),),
        freeze_policy="CANCEL_BEFORE_SIDE_EFFECT",
    )


def make_request(*, operation_id="fixture.read", schema=1, epoch=4,
                 runtime="runtime-policy-1", risk="READ_ONLY",
                 retry="IDEMPOTENT", approval=False, timeout=100,
                 output=64, parameters=(("label", "safe"), ("count", 2))):
    action = GuardianActionDescription(
        request_id="policy-request-1", runtime_id=runtime, state_epoch=epoch,
        operation_id=operation_id, schema_version=schema,
        timeout_ms=timeout, max_output_bytes=output, risk=risk,
        retry_policy=retry, requires_human_approval=approval,
        parameters=parameters,
    )
    return ActionRequest(
        action.request_id, action.operation_id, guardian_action_digest(action), action
    )


class GuardianActionPolicyTests(unittest.TestCase):
    def setUp(self):
        self.executor = AuthenticatedExecutorConnection("executor-role", "conn-1")
        self.snapshot = snapshot()
        self.registry = GuardianOperationRegistry((read_spec(),))
        self.policy = GuardianActionPolicy(
            self.registry, allowed_executor_principals=frozenset({"executor-role"})
        )

    def test_empty_registry_denies_every_operation(self):
        policy = GuardianActionPolicy(
            GuardianOperationRegistry(), allowed_executor_principals=frozenset({"executor-role"})
        )
        self.assertEqual(
            policy.authorize_action(self.snapshot, self.executor, make_request()),
            AuthorizationDecision.DENIED,
        )

    def test_valid_read_only_action_is_approved(self):
        result = self.policy.authorize_action(
            self.snapshot, self.executor, make_request()
        )
        self.assertEqual(result, AuthorizationDecision.APPROVED)

    def test_policy_recomputes_action_digest_before_approval(self):
        valid = make_request()
        forged = ActionRequest(
            valid.request_id, valid.operation_id, "a" * 64, valid.canonical_action
        )
        self.assertEqual(
            self.policy.authorize_action(self.snapshot, self.executor, forged),
            AuthorizationDecision.DENIED,
        )

    def test_unknown_operation_is_denied(self):
        result = self.policy.authorize_action(
            self.snapshot, self.executor,
            make_request(operation_id="fixture.unknown"),
        )
        self.assertEqual(result, AuthorizationDecision.DENIED)

    def test_stale_epoch_or_runtime_is_denied(self):
        for request in (
            make_request(epoch=3),
            make_request(runtime="runtime-old"),
        ):
            with self.subTest(request=request.canonical_action):
                self.assertEqual(
                    self.policy.authorize_action(self.snapshot, self.executor, request),
                    AuthorizationDecision.DENIED,
                )

    def test_frozen_or_recovery_snapshot_is_denied(self):
        for snap in (
            snapshot(state=GuardianState.FROZEN, gate=False),
            snapshot(recovering=True),
            snapshot(interrupted=True),
        ):
            with self.subTest(snap=snap):
                self.assertEqual(
                    self.policy.authorize_action(snap, self.executor, make_request()),
                    AuthorizationDecision.DENIED,
                )

    def test_executor_principal_must_be_allowlisted(self):
        wrong = AuthenticatedExecutorConnection("other-role", "conn-1")
        self.assertEqual(
            self.policy.authorize_action(self.snapshot, wrong, make_request()),
            AuthorizationDecision.DENIED,
        )

    def test_schema_risk_retry_and_approval_metadata_must_match_trusted_spec(self):
        for request in (
            make_request(schema=2),
            make_request(risk="MUTATING"),
            make_request(retry="NEVER"),
            make_request(approval=True),
        ):
            with self.subTest(action=request.canonical_action):
                self.assertEqual(
                    self.policy.authorize_action(self.snapshot, self.executor, request),
                    AuthorizationDecision.DENIED,
                )

    def test_timeout_and_output_must_fit_trusted_limits(self):
        for request in (make_request(timeout=1001), make_request(output=257)):
            with self.subTest(action=request.canonical_action):
                self.assertEqual(
                    self.policy.authorize_action(self.snapshot, self.executor, request),
                    AuthorizationDecision.DENIED,
                )

    def test_required_unknown_and_wrongly_typed_parameters_are_denied(self):
        cases = (
            (("label", "safe"),),
            (("label", "safe"), ("count", 2), ("admin", True)),
            (("label", "safe"), ("count", True)),
            (("label", "safe"), ("count", 6)),
            (("label", ""), ("count", 2)),
            (("label", "x" * 21), ("count", 2)),
            (("label", "safe"), ("count", 2), ("enabled", 1)),
        )
        for parameters in cases:
            request = make_request(parameters=parameters)
            with self.subTest(parameters=parameters):
                self.assertEqual(
                    self.policy.authorize_action(self.snapshot, self.executor, request),
                    AuthorizationDecision.DENIED,
                )

    def test_unicode_format_controls_are_denied_even_if_caller_constructs_action(self):
        for value in ("bad\u202etext", "zero\u200bwidth"):
            action = GuardianActionDescription(
                request_id="policy-request-1", runtime_id="runtime-policy-1",
                state_epoch=4, operation_id="fixture.read", schema_version=1,
                timeout_ms=100, max_output_bytes=64, risk="READ_ONLY",
                retry_policy="IDEMPOTENT", requires_human_approval=False,
                parameters=(("label", value), ("count", 2)),
            )
            request = ActionRequest(
                action.request_id, action.operation_id, "a" * 64, action
            )
            self.assertEqual(
                self.policy.authorize_action(self.snapshot, self.executor, request),
                AuthorizationDecision.DENIED,
            )

    def test_aggregate_parameter_bytes_are_bounded_by_guardian_spec(self):
        small = GuardianOperationRegistry((read_spec(max_bytes=8),))
        policy = GuardianActionPolicy(
            small, allowed_executor_principals=frozenset({"executor-role"})
        )
        self.assertEqual(
            policy.authorize_action(self.snapshot, self.executor, make_request()),
            AuthorizationDecision.DENIED,
        )

    def test_unclassified_or_outcome_unknown_operation_is_never_authorized(self):
        spec = GuardianOperationSpec(
            operation_id="fixture.unknown", schema_version=1, risk="READ_ONLY",
            retry_policy="IDEMPOTENT", requires_human_approval=False,
            max_timeout_ms=1000, max_output_bytes=64,
        )
        registry = GuardianOperationRegistry((spec,))
        policy = GuardianActionPolicy(
            registry, allowed_executor_principals=frozenset({"executor-role"})
        )
        action = make_request(operation_id="fixture.unknown")
        self.assertEqual(
            policy.authorize_action(self.snapshot, self.executor, action),
            AuthorizationDecision.DENIED,
        )

    def test_unsupported_freeze_policies_are_denied_even_with_human_approval(self):
        for freeze_policy in ("TERMINATE_AND_VERIFY", "FINISH_TO_SAFE_POINT"):
            spec = GuardianOperationSpec(
                operation_id="fixture.write", schema_version=1, risk="MUTATING",
                retry_policy="NEVER", requires_human_approval=True,
                max_timeout_ms=1000, max_output_bytes=64,
                parameters=(GuardianParameterRule(
                    "target", GuardianParameterKind.STRING, min_length=1, max_length=32
                ),),
                freeze_policy=freeze_policy,
            )
            registry = GuardianOperationRegistry((spec,))
            policy = GuardianActionPolicy(
                registry,
                allowed_executor_principals=frozenset({"executor-role"}),
                approval_verifier=lambda *_: AuthorizationDecision.APPROVED,
            )
            action = make_request(
                operation_id="fixture.write", risk="MUTATING", retry="NEVER",
                approval=True, parameters=(("target", "fixture-file"),),
            )
            self.assertEqual(
                policy.authorize_action(self.snapshot, self.executor, action),
                AuthorizationDecision.DENIED,
                freeze_policy,
            )

    def test_invalid_freeze_policy_is_rejected_at_registry_construction(self):
        with self.assertRaisesRegex(ValueError, "FREEZE policy"):
            GuardianOperationSpec(
                operation_id="fixture.invalid", schema_version=1, risk="READ_ONLY",
                retry_policy="IDEMPOTENT", requires_human_approval=False,
                max_timeout_ms=1000, max_output_bytes=64,
                freeze_policy="CANCEL_WHENEVER",
            )

    def test_mutating_specs_require_human_approval_and_non_idempotent_retry(self):
        with self.assertRaises(ValueError):
            GuardianOperationSpec(
                "fixture.bad", 1, "MUTATING", "NEVER", False, 100, 100
            )
        with self.assertRaises(ValueError):
            GuardianOperationSpec(
                "fixture.bad", 1, "MUTATING", "IDEMPOTENT", True, 100, 100
            )

    def test_mutating_action_requires_guardian_approval_verifier(self):
        registry = GuardianOperationRegistry((write_spec(),))
        policy = GuardianActionPolicy(
            registry, allowed_executor_principals=frozenset({"executor-role"})
        )
        action = make_request(
            operation_id="fixture.write", risk="MUTATING", retry="NEVER",
            approval=True, parameters=(("target", "fixture-file"),),
        )
        self.assertEqual(
            policy.authorize_action(self.snapshot, self.executor, action),
            AuthorizationDecision.DENIED,
        )

    def test_mutating_action_uses_exact_guardian_approval_result(self):
        registry = GuardianOperationRegistry((write_spec(),))
        action = make_request(
            operation_id="fixture.write", risk="MUTATING", retry="NEVER",
            approval=True, parameters=(("target", "fixture-file"),),
        )
        for decision in (AuthorizationDecision.DENIED, True, "APPROVED", None):
            policy = GuardianActionPolicy(
                registry,
                allowed_executor_principals=frozenset({"executor-role"}),
                approval_verifier=lambda *args, decision=decision: decision,
            )
            self.assertEqual(
                policy.authorize_action(self.snapshot, self.executor, action),
                AuthorizationDecision.DENIED,
            )
        approved = GuardianActionPolicy(
            registry,
            allowed_executor_principals=frozenset({"executor-role"}),
            approval_verifier=lambda *args: AuthorizationDecision.APPROVED,
        )
        self.assertEqual(
            approved.authorize_action(self.snapshot, self.executor, action),
            AuthorizationDecision.APPROVED,
        )

    def test_approval_exception_fails_closed(self):
        registry = GuardianOperationRegistry((write_spec(),))
        action = make_request(
            operation_id="fixture.write", risk="MUTATING", retry="NEVER",
            approval=True, parameters=(("target", "fixture-file"),),
        )
        def broken(*args):
            raise RuntimeError("secret")
        policy = GuardianActionPolicy(
            registry, allowed_executor_principals=frozenset({"executor-role"}),
            approval_verifier=broken,
        )
        self.assertEqual(
            policy.authorize_action(self.snapshot, self.executor, action),
            AuthorizationDecision.DENIED,
        )

    def test_registry_is_empty_by_default_and_immutable(self):
        empty = GuardianOperationRegistry()
        self.assertEqual(empty.operation_ids, frozenset())
        with self.assertRaises(TypeError):
            empty._specs["fixture.read"] = read_spec()

    def test_registry_rejects_duplicate_and_subclass_specs(self):
        spec = read_spec()
        with self.assertRaises(ValueError):
            GuardianOperationRegistry((spec, spec))
        class ChildSpec(GuardianOperationSpec):
            pass
        with self.assertRaises(TypeError):
            GuardianOperationRegistry((ChildSpec(
                "fixture.child", 1, "READ_ONLY", "NEVER", False, 100, 100
            ),))


if __name__ == "__main__":
    unittest.main()
