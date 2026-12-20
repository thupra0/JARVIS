from __future__ import annotations

import unittest

from executor.canonical import (
    ActionEnvelope,
    CanonicalizationRejected,
    canonical_action_bytes,
    canonical_action_digest,
)
from executor.registry import (
    CancellationContract,
    CancellationEscalation,
    CancellationMode,
    OperationProposal,
    OperationRegistry,
    OperationRisk,
    OperationSpec,
    ParameterKind,
    ParameterRule,
    RetryPolicy,
)


def registry():
    return OperationRegistry((OperationSpec(
        operation_id="fixture.inspect",
        schema_version=2,
        description="Read-only synthetic fixture",
        risk=OperationRisk.READ_ONLY,
        retry_policy=RetryPolicy.IDEMPOTENT,
        requires_human_approval=False,
        max_timeout_ms=5000,
        max_output_bytes=4096,
        cancellation=CancellationContract(
            CancellationMode.COOPERATIVE, 5000, CancellationEscalation.NONE, ("fixture_boundary",)
        ),
        parameters=(
            ParameterRule("label", ParameterKind.STRING, min_length=1, max_length=80),
            ParameterRule("count", ParameterKind.INTEGER, min_integer=-10, max_integer=10),
            ParameterRule("enabled", ParameterKind.BOOLEAN),
        ),
    ),))


def envelope(*, request="req-001", runtime="runtime-001", epoch=7,
             parameters=None, timeout=1000, output=512):
    return ActionEnvelope(
        request,
        runtime,
        epoch,
        OperationProposal(
            "fixture.inspect", 2,
            {"label": "sample", "count": 3, "enabled": True}
            if parameters is None else parameters,
            timeout,
            output,
        ),
    )


class CanonicalActionTests(unittest.TestCase):
    def test_canonical_bytes_are_deterministic(self):
        item = envelope()
        self.assertEqual(
            canonical_action_bytes(registry(), item),
            canonical_action_bytes(registry(), item),
        )

    def test_parameter_insertion_order_does_not_change_digest(self):
        first = envelope(parameters={"label": "sample", "count": 3, "enabled": True})
        second = envelope(parameters={"enabled": True, "count": 3, "label": "sample"})
        self.assertEqual(
            canonical_action_digest(registry(), first),
            canonical_action_digest(registry(), second),
        )

    def test_digest_binds_request_id_runtime_and_epoch(self):
        base = canonical_action_digest(registry(), envelope())
        for changed in (
            envelope(request="req-002"),
            envelope(runtime="runtime-002"),
            envelope(epoch=8),
        ):
            with self.subTest(changed=changed):
                self.assertNotEqual(base, canonical_action_digest(registry(), changed))

    def test_digest_binds_every_execution_parameter(self):
        base = canonical_action_digest(registry(), envelope())
        changed = (
            envelope(parameters={"label": "different", "count": 3, "enabled": True}),
            envelope(parameters={"label": "sample", "count": 4, "enabled": True}),
            envelope(parameters={"label": "sample", "count": 3, "enabled": False}),
            envelope(timeout=999),
            envelope(output=511),
        )
        for item in changed:
            with self.subTest(item=item):
                self.assertNotEqual(base, canonical_action_digest(registry(), item))

    def test_string_integer_boolean_types_have_distinct_encoding(self):
        reg = OperationRegistry((OperationSpec(
            operation_id="fixture.value", schema_version=1, description="Typed fixture",
            risk=OperationRisk.READ_ONLY, retry_policy=RetryPolicy.IDEMPOTENT,
            requires_human_approval=False, max_timeout_ms=100, max_output_bytes=100,
            cancellation=CancellationContract(
                CancellationMode.COOPERATIVE, 100, CancellationEscalation.NONE, ("fixture_boundary",)
            ),
            parameters=(ParameterRule("value", ParameterKind.STRING, min_length=1, max_length=8),),
        ),))
        a = ActionEnvelope("r", "rt", 1, OperationProposal("fixture.value", 1, {"value": "1"}, 10, 10))
        b = canonical_action_bytes(reg, a)
        self.assertIn(b"\x00\x05valueS", b)
        self.assertNotEqual(b, b.replace(b"\x00\x05valueS", b"\x00\x05valueI", 1))

    def test_digest_fits_guardian_action_request_contract(self):
        from guardian.contracts import ActionRequest
        digest = canonical_action_digest(registry(), envelope())
        request = ActionRequest("req-001", "fixture.inspect", digest)
        self.assertEqual(request.request_id, "req-001")
        self.assertEqual(request.operation_id, "fixture.inspect")
        self.assertEqual(request.canonical_action_digest, digest)

    def test_digest_is_sha256_hex(self):
        digest = canonical_action_digest(registry(), envelope())
        self.assertEqual(len(digest), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in digest))

    def test_invalid_envelope_type_rejected(self):
        with self.assertRaises(CanonicalizationRejected) as caught:
            canonical_action_bytes(registry(), object())
        self.assertEqual(caught.exception.code, "INVALID_ENVELOPE")

    def test_invalid_identifiers_rejected(self):
        for item in (
            envelope(request="bad request"),
            envelope(runtime="../runtime"),
            envelope(request="x" * 129),
        ):
            with self.subTest(item=item):
                with self.assertRaises(CanonicalizationRejected):
                    canonical_action_bytes(registry(), item)

    def test_epoch_requires_exact_nonnegative_int(self):
        for epoch in (-1, True, 1.0, 2**63):
            with self.subTest(epoch=epoch):
                with self.assertRaises(CanonicalizationRejected):
                    canonical_action_bytes(registry(), envelope(epoch=epoch))

    def test_proposal_must_be_exact_type(self):
        class ProposalChild(OperationProposal):
            pass
        item = ActionEnvelope("r", "rt", 1, ProposalChild(
            "fixture.inspect", 2,
            {"label": "sample", "count": 3, "enabled": True}, 100, 100
        ))
        with self.assertRaises(CanonicalizationRejected) as caught:
            canonical_action_bytes(registry(), item)
        self.assertEqual(caught.exception.code, "INVALID_PROPOSAL")

    def test_unregistered_or_malformed_operation_fails_closed(self):
        item = ActionEnvelope("r", "rt", 1, OperationProposal(
            "shell.run", 1, {}, 10, 10
        ))
        with self.assertRaises(CanonicalizationRejected) as caught:
            canonical_action_bytes(registry(), item)
        self.assertEqual(caught.exception.code, "OPERATION_NOT_REGISTERED")

    def test_digest_binds_unicode_exactly_without_normalization(self):
        a = envelope(parameters={"label": "café", "count": 3, "enabled": True})
        b = envelope(parameters={"label": "cafe\u0301", "count": 3, "enabled": True})
        self.assertNotEqual(
            canonical_action_digest(registry(), a),
            canonical_action_digest(registry(), b),
        )

    def test_rejects_format_control_characters_in_parameters(self):
        for value in ("safe\u202eevil", "zero\u200bwidth"):
            with self.subTest(value=value):
                item = envelope(parameters={"label": value, "count": 3, "enabled": True})
                with self.assertRaises(CanonicalizationRejected):
                    canonical_action_bytes(registry(), item)

    def test_same_action_in_new_epoch_has_new_digest(self):
        self.assertNotEqual(
            canonical_action_digest(registry(), envelope(epoch=10)),
            canonical_action_digest(registry(), envelope(epoch=11)),
        )


    def test_registry_subclass_rejected_before_overridden_validation(self):
        calls = []

        class HostileRegistry(OperationRegistry):
            def validate(self, proposal):
                calls.append(proposal)
                raise AssertionError("hostile override must never execute")

        item = envelope()
        with self.assertRaises(CanonicalizationRejected) as caught:
            canonical_action_bytes(HostileRegistry(), item)
        self.assertEqual(caught.exception.code, "INVALID_REGISTRY")
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
