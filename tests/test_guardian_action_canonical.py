from __future__ import annotations

import unittest

from executor.canonical import ActionEnvelope, canonical_action_bytes, canonical_action_digest
from executor.registry import (
    CancellationContract, CancellationEscalation, CancellationMode,
    OperationProposal,
    OperationRegistry,
    OperationRisk,
    OperationSpec,
    ParameterKind,
    ParameterRule,
    RetryPolicy,
)
from guardian.action_canonical import (
    GuardianActionDescription,
    GuardianCanonicalizationRejected,
    guardian_action_canonical_bytes,
    guardian_action_digest,
)


def registry():
    return OperationRegistry((OperationSpec(
        operation_id="fixture.inspect", schema_version=2,
        description="Synthetic read-only fixture", risk=OperationRisk.READ_ONLY,
        retry_policy=RetryPolicy.IDEMPOTENT, requires_human_approval=False,
        max_timeout_ms=5000, max_output_bytes=4096,
        cancellation=CancellationContract(
            CancellationMode.COOPERATIVE, 1000, CancellationEscalation.NONE,
            ("canonical_boundary",),
        ),
        parameters=(
            ParameterRule("label", ParameterKind.STRING, min_length=1, max_length=80),
            ParameterRule("count", ParameterKind.INTEGER, min_integer=-10, max_integer=10),
            ParameterRule("enabled", ParameterKind.BOOLEAN),
        ),
    ),))


def proposal():
    return OperationProposal(
        "fixture.inspect", 2,
        {"label": "sample", "count": 3, "enabled": True},
        1000, 512,
    )


def guardian_description(*, parameters=(("label", "sample"), ("count", 3), ("enabled", True)),
                         request="req-001", runtime="runtime-001", epoch=7,
                         timeout=1000, output=512):
    return GuardianActionDescription(
        request, runtime, epoch, "fixture.inspect", 2, timeout, output,
        "READ_ONLY", "IDEMPOTENT", False, parameters,
    )


class GuardianActionCanonicalTests(unittest.TestCase):
    def test_guardian_recomputes_executor_digest_independently(self):
        validated = registry().validate(proposal())
        executor_envelope = ActionEnvelope("req-001", "runtime-001", 7, proposal())
        guardian = GuardianActionDescription(
            "req-001", "runtime-001", 7, validated.operation_id,
            validated.schema_version, validated.timeout_ms,
            validated.max_output_bytes, validated.risk.value,
            validated.retry_policy.value, validated.requires_human_approval,
            validated.parameters,
        )
        self.assertEqual(
            canonical_action_bytes(registry(), executor_envelope),
            guardian_action_canonical_bytes(guardian),
        )
        self.assertEqual(
            canonical_action_digest(registry(), executor_envelope),
            guardian_action_digest(guardian),
        )

    def test_parameter_order_is_irrelevant_on_guardian_side(self):
        a = guardian_description()
        b = guardian_description(parameters=(("enabled", True), ("label", "sample"), ("count", 3)))
        self.assertEqual(guardian_action_digest(a), guardian_action_digest(b))

    def test_digest_changes_when_any_bound_field_changes(self):
        base = guardian_action_digest(guardian_description())
        changed = (
            guardian_description(request="req-002"),
            guardian_description(runtime="runtime-002"),
            guardian_description(epoch=8),
            guardian_description(timeout=999),
            guardian_description(output=511),
            guardian_description(parameters=(("label", "changed"), ("count", 3), ("enabled", True))),
        )
        for item in changed:
            with self.subTest(item=item):
                self.assertNotEqual(base, guardian_action_digest(item))

    def test_invalid_envelope_and_epoch_fail_closed(self):
        for item in (
            object(),
            guardian_description(request="../bad"),
            guardian_description(runtime="bad runtime"),
            guardian_description(epoch=True),
            guardian_description(epoch=-1),
            guardian_description(epoch=2**63),
        ):
            with self.subTest(item=item):
                with self.assertRaises(GuardianCanonicalizationRejected):
                    guardian_action_canonical_bytes(item)

    def test_invalid_operation_and_schema_fail_closed(self):
        for item in (
            GuardianActionDescription("r", "rt", 1, "Shell.Run", 1, 10, 10,
                                      "READ_ONLY", "NEVER", False, ()),
            GuardianActionDescription("r", "rt", 1, "fixture.run", True, 10, 10,
                                      "READ_ONLY", "NEVER", False, ()),
        ):
            with self.assertRaises(GuardianCanonicalizationRejected):
                guardian_action_canonical_bytes(item)

    def test_exact_boolean_required(self):
        item = GuardianActionDescription("r", "rt", 1, "fixture.run", 1, 10, 10,
                                          "READ_ONLY", "NEVER", 1, ())
        with self.assertRaises(GuardianCanonicalizationRejected):
            guardian_action_canonical_bytes(item)

    def test_duplicate_parameter_rejected(self):
        item = guardian_description(parameters=(("label", "a"), ("label", "b")))
        with self.assertRaises(GuardianCanonicalizationRejected) as caught:
            guardian_action_canonical_bytes(item)
        self.assertEqual(caught.exception.code, "DUPLICATE_PARAMETER")

    def test_unsorted_parameters_are_canonicalized(self):
        item = guardian_description(parameters=(("enabled", True), ("count", 3), ("label", "sample")))
        expected = guardian_description()
        self.assertEqual(guardian_action_canonical_bytes(item), guardian_action_canonical_bytes(expected))

    def test_format_controls_and_surrogates_rejected(self):
        for value in ("bad\u202etext", "bad\u200btext", "bad\ud800"):
            item = guardian_description(parameters=(("label", value),))
            with self.subTest(value=repr(value)):
                with self.assertRaises(GuardianCanonicalizationRejected):
                    guardian_action_canonical_bytes(item)

    def test_unsupported_parameter_values_rejected(self):
        for value in (1.0, None, object()):
            item = guardian_description(parameters=(("label", value),))
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(GuardianCanonicalizationRejected):
                    guardian_action_canonical_bytes(item)

    def test_parameter_limit_and_name_validation(self):
        item = guardian_description(parameters=tuple((f"field_{i}", i) for i in range(65)))
        with self.assertRaises(GuardianCanonicalizationRejected):
            guardian_action_canonical_bytes(item)
        item = guardian_description(parameters=(("Bad-Name", "x"),))
        with self.assertRaises(GuardianCanonicalizationRejected):
            guardian_action_canonical_bytes(item)

    def test_guardian_has_no_executor_dependency(self):
        import ast
        from pathlib import Path
        path = Path(__file__).resolve().parents[1] / "guardian" / "action_canonical.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        imports = [
            node.module for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
        ]
        self.assertNotIn("executor.canonical", imports)
        self.assertNotIn("executor.registry", imports)


if __name__ == "__main__":
    unittest.main()
