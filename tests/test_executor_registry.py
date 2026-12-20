from __future__ import annotations

import unittest

from executor.registry import (
    DEFAULT_OPERATION_REGISTRY,
    CancellationContract,
    CancellationEscalation,
    CancellationMode,
    OperationProposal,
    OperationRegistry,
    OperationRejected,
    OperationRisk,
    OperationSpec,
    ParameterKind,
    ParameterRule,
    RetryPolicy,
)


def spec(*, operation_id: str = "fixture.inspect", parameters=None,
         timeout: int = 5000, output: int = 4096) -> OperationSpec:
    return OperationSpec(
        operation_id=operation_id,
        schema_version=1,
        description="Inspect a generated fixture",
        risk=OperationRisk.READ_ONLY,
        retry_policy=RetryPolicy.IDEMPOTENT,
        requires_human_approval=False,
        max_timeout_ms=timeout,
        max_output_bytes=output,
        cancellation=CancellationContract(
            mode=CancellationMode.COOPERATIVE,
            max_safe_point_ms=min(timeout, 1000),
            escalation=CancellationEscalation.NONE,
            safe_point_ids=("fixture_boundary",),
        ),
        parameters=(
            ParameterRule("path_token", ParameterKind.STRING, min_length=1, max_length=80),
            ParameterRule("limit", ParameterKind.INTEGER, min_integer=1, max_integer=20),
            ParameterRule("include_metadata", ParameterKind.BOOLEAN, required=False),
        ) if parameters is None else parameters,
    )


def proposal(*, operation_id: str = "fixture.inspect", version: int = 1,
             parameters=None, timeout: int = 1000, output: int = 512) -> OperationProposal:
    return OperationProposal(
        operation_id,
        version,
        {"path_token": "fixture-001", "limit": 5} if parameters is None else parameters,
        timeout,
        output,
    )


class ExecutorRegistryTests(unittest.TestCase):
    def assert_rejected(self, code: str, registry: OperationRegistry, item) -> None:
        with self.assertRaises(OperationRejected) as caught:
            registry.validate(item)
        self.assertEqual(caught.exception.code, code)

    def test_cancellation_contract_requires_named_unique_safe_points(self):
        with self.assertRaisesRegex(ValueError, "safe_point_ids"):
            CancellationContract(
                CancellationMode.COOPERATIVE, 100, CancellationEscalation.NONE, ()
            )
        with self.assertRaisesRegex(ValueError, "invalid checkpoint"):
            CancellationContract(
                CancellationMode.COOPERATIVE, 100, CancellationEscalation.NONE,
                ("not valid",),
            )
        with self.assertRaisesRegex(ValueError, "must be unique"):
            CancellationContract(
                CancellationMode.COOPERATIVE, 100, CancellationEscalation.NONE,
                ("checkpoint", "checkpoint"),
            )

    def test_operation_safe_point_limit_cannot_exceed_operation_timeout(self):
        base = spec(timeout=100)
        too_slow = CancellationContract(
            CancellationMode.COOPERATIVE, 101, CancellationEscalation.NONE,
            ("fixture_boundary",),
        )
        with self.assertRaisesRegex(ValueError, "cannot exceed operation timeout"):
            OperationSpec(
                base.operation_id, base.schema_version, base.description, base.risk,
                base.retry_policy, base.requires_human_approval, base.max_timeout_ms,
                base.max_output_bytes, base.parameters, cancellation=too_slow,
            )

    def test_validated_proposal_preserves_cancellation_contract(self):
        registered = spec()
        result = OperationRegistry((registered,)).validate(proposal())
        self.assertEqual(result.cancellation, registered.cancellation)

    def test_registry_requires_explicit_supported_cancellation_contract(self):
        base = spec()
        missing = OperationSpec(
            base.operation_id, base.schema_version, base.description, base.risk,
            base.retry_policy, base.requires_human_approval, base.max_timeout_ms,
            base.max_output_bytes, base.parameters,
        )
        with self.assertRaisesRegex(ValueError, "explicit cancellation contract"):
            OperationRegistry((missing,))

        unsupported = OperationSpec(
            base.operation_id, base.schema_version, base.description, base.risk,
            base.retry_policy, base.requires_human_approval, base.max_timeout_ms,
            base.max_output_bytes, base.parameters,
            cancellation=CancellationContract(
                CancellationMode.UNSUPPORTED, 100, CancellationEscalation.NONE, ("fixture_boundary",)
            ),
        )
        with self.assertRaisesRegex(ValueError, "without a supported cancellation"):
            OperationRegistry((unsupported,))

    def test_cancellation_contract_requires_terminal_evidence_and_unknown_timeout(self):
        with self.assertRaisesRegex(ValueError, "terminal evidence is mandatory"):
            CancellationContract(
                CancellationMode.COOPERATIVE, 100, CancellationEscalation.NONE, ("fixture_boundary",),
                terminal_evidence_required=False,
            )
        with self.assertRaisesRegex(ValueError, "outcome-unknown"):
            CancellationContract(
                CancellationMode.COOPERATIVE, 100, CancellationEscalation.NONE,
                ("fixture_boundary",), outcome_unknown_on_timeout=False,
            )
        with self.assertRaisesRegex(ValueError, "cannot claim rollback"):
            CancellationContract(
                CancellationMode.COOPERATIVE, 100, CancellationEscalation.NONE,
                ("fixture_boundary",), rollback_claimed=True,
            )

    def test_termination_escalation_requires_contained_process_mode(self):
        with self.assertRaisesRegex(ValueError, "requires contained-process mode"):
            CancellationContract(
                CancellationMode.COOPERATIVE, 100,
                CancellationEscalation.TERMINATE_CONTAINED_JOB, ("fixture_boundary",),
            )
        contained = CancellationContract(
            CancellationMode.CONTAINED_PROCESS, 100,
            CancellationEscalation.NONE, ("fixture_boundary",),
        )
        self.assertEqual(contained.mode, CancellationMode.CONTAINED_PROCESS)

        escalatable = CancellationContract(
            CancellationMode.CONTAINED_PROCESS, 100,
            CancellationEscalation.TERMINATE_CONTAINED_JOB, ("fixture_boundary",),
        )
        self.assertEqual(
            escalatable.escalation, CancellationEscalation.TERMINATE_CONTAINED_JOB
        )

    def test_proposal_subclasses_are_rejected(self):
        class ProposalChild(OperationProposal):
            pass
        item = ProposalChild(
            "fixture.inspect", 1,
            {"path_token": "fixture-001", "limit": 5}, 1000, 100
        )
        self.assert_rejected(
            "INVALID_PROPOSAL_TYPE", OperationRegistry((spec(),)), item
        )

    def test_operation_spec_subclasses_are_rejected(self):
        class SpecChild(OperationSpec):
            pass
        child = SpecChild(
            operation_id="fixture.child", schema_version=1,
            description="Child fixture", risk=OperationRisk.READ_ONLY,
            retry_policy=RetryPolicy.IDEMPOTENT, requires_human_approval=False,
            max_timeout_ms=100, max_output_bytes=100,
        )
        with self.assertRaises(TypeError):
            OperationRegistry((child,))

    def test_format_and_bidi_controls_are_rejected_in_text(self):
        registry = OperationRegistry((spec(),))
        for value in ("safe\u202eevil", "zero\u200bwidth"):
            with self.subTest(value=value):
                self.assert_rejected(
                    "STRING_PARAMETER_INVALID", registry,
                    proposal(parameters={"path_token": value, "limit": 1}),
                )

    def test_default_registry_is_empty_and_denies_all_operations(self):
        self.assertEqual(DEFAULT_OPERATION_REGISTRY.operation_ids, frozenset())
        self.assert_rejected(
            "OPERATION_NOT_REGISTERED",
            DEFAULT_OPERATION_REGISTRY,
            proposal(),
        )

    def test_valid_proposal_returns_sorted_immutable_parameter_pairs(self):
        registry = OperationRegistry((spec(),))
        result = registry.validate(proposal(parameters={
            "limit": 5,
            "path_token": "fixture-001",
            "include_metadata": True,
        }))
        self.assertEqual(result.operation_id, "fixture.inspect")
        self.assertEqual(result.parameters, (
            ("include_metadata", True),
            ("limit", 5),
            ("path_token", "fixture-001"),
        ))
        self.assertEqual(result.risk, OperationRisk.READ_ONLY)
        self.assertEqual(result.retry_policy, RetryPolicy.IDEMPOTENT)
        self.assertFalse(result.requires_human_approval)
        self.assertFalse(hasattr(result, "execute"))

    def test_optional_parameter_may_be_absent(self):
        result = OperationRegistry((spec(),)).validate(proposal())
        self.assertEqual(result.parameters, (("limit", 5), ("path_token", "fixture-001")))

    def test_unknown_operation_rejected(self):
        self.assert_rejected("OPERATION_NOT_REGISTERED", OperationRegistry((spec(),)),
                             proposal(operation_id="shell.run"))

    def test_invalid_operation_identifier_rejected(self):
        self.assert_rejected("INVALID_OPERATION_ID", OperationRegistry((spec(),)),
                             proposal(operation_id="../bad"))

    def test_schema_version_must_match_exactly(self):
        self.assert_rejected("SCHEMA_VERSION_MISMATCH", OperationRegistry((spec(),)),
                             proposal(version=2))
        self.assert_rejected("SCHEMA_VERSION_MISMATCH", OperationRegistry((spec(),)),
                             proposal(version=True))

    def test_timeout_bounds_and_exact_integer_enforced(self):
        registry = OperationRegistry((spec(timeout=1000),))
        for value in (0, -1, 1001, True, 1.5):
            with self.subTest(value=value):
                self.assert_rejected("TIMEOUT_OUT_OF_RANGE", registry, proposal(timeout=value))

    def test_output_bounds_and_exact_integer_enforced(self):
        registry = OperationRegistry((spec(output=512),))
        for value in (-1, 513, True, 1.5):
            with self.subTest(value=value):
                self.assert_rejected("OUTPUT_LIMIT_OUT_OF_RANGE", registry,
                                     proposal(output=value))

    def test_parameter_container_must_be_exact_dict(self):
        registry = OperationRegistry((spec(),))
        self.assert_rejected("INVALID_PARAMETERS", registry,
                             proposal(parameters=[("path_token", "x"), ("limit", 1)]))

    def test_unknown_parameter_rejected(self):
        registry = OperationRegistry((spec(),))
        self.assert_rejected("UNKNOWN_PARAMETER", registry,
                             proposal(parameters={"path_token": "x", "limit": 1, "admin": True}))

    def test_missing_required_parameter_rejected(self):
        registry = OperationRegistry((spec(),))
        self.assert_rejected("REQUIRED_PARAMETER_MISSING", registry,
                             proposal(parameters={"path_token": "x"}))

    def test_string_parameter_bounds_and_controls(self):
        registry = OperationRegistry((spec(),))
        for value in ("", "x" * 81, "bad\nvalue", "bad\x00value"):
            with self.subTest(value=value[:10]):
                self.assert_rejected("STRING_PARAMETER_INVALID", registry,
                                     proposal(parameters={"path_token": value, "limit": 1}))

    def test_integer_parameter_rejects_bool_and_out_of_range(self):
        registry = OperationRegistry((spec(),))
        for value in (True, 0, 21, 1.0):
            with self.subTest(value=value):
                self.assert_rejected("INTEGER_PARAMETER_INVALID", registry,
                                     proposal(parameters={"path_token": "x", "limit": value}))

    def test_boolean_parameter_requires_exact_bool(self):
        registry = OperationRegistry((spec(),))
        for value in (1, 0, "true", None):
            with self.subTest(value=value):
                self.assert_rejected("BOOLEAN_PARAMETER_INVALID", registry,
                                     proposal(parameters={
                                         "path_token": "x", "limit": 1,
                                         "include_metadata": value,
                                     }))

    def test_non_string_parameter_key_rejected(self):
        registry = OperationRegistry((spec(),))
        self.assert_rejected("INVALID_PARAMETER_NAME", registry,
                             proposal(parameters={"path_token": "x", "limit": 1, 3: "bad"}))

    def test_duplicate_operation_registration_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate operation_id"):
            OperationRegistry((spec(), spec()))

    def test_registry_requires_tuple_and_typed_specs(self):
        with self.assertRaises(TypeError):
            OperationRegistry([spec()])
        with self.assertRaises(TypeError):
            OperationRegistry((object(),))

    def test_spec_requires_typed_parameter_rules(self):
        with self.assertRaises(TypeError):
            spec(parameters=(object(),))

    def test_parameter_names_must_be_unique(self):
        rule = ParameterRule("same", ParameterKind.STRING)
        with self.assertRaisesRegex(ValueError, "unique"):
            spec(parameters=(rule, rule))

    def test_parameter_rule_rejects_invalid_name_and_kind(self):
        with self.assertRaisesRegex(ValueError, "parameter name"):
            ParameterRule("Bad-Name", ParameterKind.STRING)
        with self.assertRaises(TypeError):
            ParameterRule("name", "STRING")

    def test_parameter_rule_rejects_bool_as_integer_limit(self):
        with self.assertRaisesRegex(ValueError, "out of range"):
            ParameterRule("count", ParameterKind.INTEGER, min_integer=True)

    def test_parameter_rule_rejects_inverted_bounds(self):
        with self.assertRaisesRegex(ValueError, "min_length"):
            ParameterRule("name", ParameterKind.STRING, min_length=5, max_length=4)
        with self.assertRaisesRegex(ValueError, "min_integer"):
            ParameterRule("count", ParameterKind.INTEGER, min_integer=5, max_integer=4)

    def test_spec_rejects_invalid_policy_metadata(self):
        base = spec()
        with self.assertRaises(TypeError):
            OperationSpec(base.operation_id, 1, "x", "READ_ONLY", base.retry_policy,
                          False, 100, 10, ())
        with self.assertRaises(TypeError):
            OperationSpec(base.operation_id, 1, "x", base.risk, base.retry_policy,
                          1, 100, 10, ())
        with self.assertRaises(ValueError):
            OperationSpec("BAD", 1, "x", base.risk, base.retry_policy,
                          False, 100, 10, ())

    def test_proposal_type_rejected(self):
        self.assert_rejected("INVALID_PROPOSAL_TYPE", OperationRegistry((spec(),)), object())

    def test_registry_has_no_dispatch_or_execution_surface(self):
        registry = OperationRegistry((spec(),))
        self.assertFalse(hasattr(registry, "execute"))
        self.assertFalse(hasattr(registry, "dispatch"))
        self.assertEqual(registry.operation_ids, frozenset({"fixture.inspect"}))

    def test_human_approval_metadata_is_preserved(self):
        base = spec()
        guarded = OperationSpec(
            base.operation_id, base.schema_version, base.description,
            OperationRisk.MUTATING, RetryPolicy.RECONCILE_BEFORE_RETRY,
            True, base.max_timeout_ms, base.max_output_bytes, base.parameters,
            cancellation=base.cancellation,
        )
        result = OperationRegistry((guarded,)).validate(proposal())
        self.assertTrue(result.requires_human_approval)
        self.assertEqual(result.risk, OperationRisk.MUTATING)
        self.assertEqual(result.retry_policy, RetryPolicy.RECONCILE_BEFORE_RETRY)

    def test_mutating_operations_must_require_human_approval(self):
        base = spec()
        with self.assertRaisesRegex(ValueError, "require human approval"):
            OperationSpec(
                base.operation_id, base.schema_version, base.description,
                OperationRisk.MUTATING, RetryPolicy.NEVER,
                False, base.max_timeout_ms, base.max_output_bytes, base.parameters,
            )

    def test_mutating_operations_cannot_use_automatic_idempotent_retry(self):
        base = spec()
        with self.assertRaisesRegex(ValueError, "automatic idempotent retry"):
            OperationSpec(
                base.operation_id, base.schema_version, base.description,
                OperationRisk.EXTERNAL_SIDE_EFFECT, RetryPolicy.IDEMPOTENT,
                True, base.max_timeout_ms, base.max_output_bytes, base.parameters,
            )


    def test_parameter_payload_has_aggregate_byte_limit(self):
        base = spec()
        bounded = OperationSpec(
            base.operation_id, base.schema_version, base.description,
            base.risk, base.retry_policy, base.requires_human_approval,
            base.max_timeout_ms, base.max_output_bytes, base.parameters,
            max_parameter_bytes=10, cancellation=base.cancellation,
        )
        self.assert_rejected(
            "PARAMETER_PAYLOAD_TOO_LARGE",
            OperationRegistry((bounded,)),
            proposal(parameters={"path_token": "long-value", "limit": 1}),
        )

    def test_parameter_payload_limit_uses_utf8_bytes(self):
        base = spec(parameters=(
            ParameterRule("label", ParameterKind.STRING, min_length=1, max_length=8),
        ))
        bounded = OperationSpec(
            base.operation_id, base.schema_version, base.description,
            base.risk, base.retry_policy, base.requires_human_approval,
            base.max_timeout_ms, base.max_output_bytes, base.parameters,
            max_parameter_bytes=8, cancellation=base.cancellation,
        )
        self.assert_rejected(
            "PARAMETER_PAYLOAD_TOO_LARGE",
            OperationRegistry((bounded,)),
            proposal(parameters={"label": "éééé"}),
        )

    def test_invalid_unicode_surrogate_is_rejected(self):
        registry = OperationRegistry((spec(),))
        self.assert_rejected(
            "STRING_PARAMETER_INVALID",
            registry,
            proposal(parameters={"path_token": "\ud800", "limit": 1}),
        )

    def test_operation_schema_parameter_count_is_bounded(self):
        base = spec()
        many = tuple(
            ParameterRule(f"field_{index}", ParameterKind.STRING)
            for index in range(65)
        )
        with self.assertRaisesRegex(ValueError, "at most 64"):
            OperationSpec(
                base.operation_id, base.schema_version, base.description,
                base.risk, base.retry_policy, base.requires_human_approval,
                base.max_timeout_ms, base.max_output_bytes, many,
            )

    def test_parameter_payload_limit_requires_exact_bounded_integer(self):
        base = spec()
        for value in (True, -1, 1_048_577, 1.0):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "max_parameter_bytes"):
                    OperationSpec(
                        base.operation_id, base.schema_version, base.description,
                        base.risk, base.retry_policy, base.requires_human_approval,
                        base.max_timeout_ms, base.max_output_bytes, base.parameters,
                        max_parameter_bytes=value,
                    )


    def test_string_subclasses_are_rejected_at_registry_trust_boundaries(self):
        class HostileText(str):
            def __hash__(self):
                raise AssertionError("caller-controlled hash executed")

            def strip(self, *args, **kwargs):
                raise AssertionError("caller-controlled strip executed")

        with self.assertRaisesRegex(ValueError, "operation_id"):
            spec(operation_id=HostileText("fixture.inspect"))
        with self.assertRaisesRegex(ValueError, "parameter name"):
            ParameterRule(HostileText("path_token"), ParameterKind.STRING)
        with self.assertRaisesRegex(ValueError, "description"):
            OperationSpec(
                "fixture.inspect", 1, HostileText("safe description"),
                OperationRisk.READ_ONLY, RetryPolicy.IDEMPOTENT, False,
                100, 100,
            )

        registry = OperationRegistry((spec(),))
        self.assert_rejected(
            "INVALID_OPERATION_ID",
            registry,
            proposal(operation_id=HostileText("fixture.inspect")),
        )

    def test_operation_rejection_code_requires_exact_builtin_string(self):
        class TextChild(str):
            pass
        with self.assertRaisesRegex(ValueError, "invalid rejection code"):
            OperationRejected(TextChild("INVALID_OPERATION_ID"))

    def test_get_spec_returns_only_exact_registered_operation(self):
        registry = OperationRegistry((spec(),))
        self.assertEqual(registry.get_spec("fixture.inspect"), spec())
        self.assertIsNone(registry.get_spec("not.registered"))
        class HostileText(str):
            def __hash__(self):
                raise AssertionError("hostile hash must not run")
        self.assertIsNone(registry.get_spec(HostileText("fixture.inspect")))


if __name__ == "__main__":
    unittest.main()
