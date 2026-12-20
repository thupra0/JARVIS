from __future__ import annotations

import unittest

from executor.adapters import DEFAULT_ADAPTER_REGISTRY, OperationAdapter, OperationAdapterRegistry
from executor.dispatcher import DispatchStatus, InProcessDispatcher
from executor.registry import (
    CancellationContract,
    CancellationEscalation,
    CancellationMode,
    DEFAULT_OPERATION_REGISTRY,
    OperationProposal,
    OperationRegistry,
    OperationRisk,
    OperationSpec,
    ParameterKind,
    ParameterRule,
    RetryPolicy,
)


def spec(operation_id="fixture.inspect", version=1):
    return OperationSpec(
        operation_id=operation_id,
        schema_version=version,
        description="Read a synthetic in-memory fixture",
        risk=OperationRisk.READ_ONLY,
        retry_policy=RetryPolicy.IDEMPOTENT,
        requires_human_approval=False,
        max_timeout_ms=1000,
        max_output_bytes=64,
        cancellation=CancellationContract(
            CancellationMode.COOPERATIVE, 1000, CancellationEscalation.NONE, ("fixture_boundary",)
        ),
        parameters=(ParameterRule("record_id", ParameterKind.STRING, min_length=1, max_length=32),),
    )


class OperationAdapterRegistryTests(unittest.TestCase):
    def test_defaults_are_empty_and_deny_by_default(self):
        self.assertEqual(DEFAULT_OPERATION_REGISTRY.operation_ids, frozenset())
        self.assertEqual(DEFAULT_ADAPTER_REGISTRY.operation_ids, frozenset())
        self.assertEqual(DEFAULT_ADAPTER_REGISTRY.handlers_for(DEFAULT_OPERATION_REGISTRY), {})

    def test_exact_registry_and_schema_version_are_bound(self):
        operations = OperationRegistry((spec(version=3),))
        handler = lambda context, parameters: b"fixture"
        adapters = OperationAdapterRegistry(operations, (OperationAdapter("fixture.inspect", 3, handler),))
        self.assertEqual(adapters.operation_ids, frozenset({"fixture.inspect"}))
        self.assertIs(adapters.handlers_for(operations)["fixture.inspect"], handler)

    def test_handler_map_is_a_fresh_dictionary(self):
        operations = OperationRegistry((spec(),))
        adapters = OperationAdapterRegistry(
            operations, (OperationAdapter("fixture.inspect", 1, lambda context, parameters: b"x"),)
        )
        first = adapters.handlers_for(operations)
        second = adapters.handlers_for(operations)
        self.assertIsNot(first, second)
        first.clear()
        self.assertEqual(set(second), {"fixture.inspect"})
        self.assertEqual(adapters.operation_ids, frozenset({"fixture.inspect"}))

    def test_bindings_cannot_be_reused_with_a_different_registry_instance(self):
        first = OperationRegistry((spec(),))
        second = OperationRegistry((spec(),))
        adapters = OperationAdapterRegistry(
            first, (OperationAdapter("fixture.inspect", 1, lambda context, parameters: b"x"),)
        )
        with self.assertRaisesRegex(ValueError, "different operation registry"):
            adapters.handlers_for(second)

    def test_missing_adapter_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "requires exactly one adapter"):
            OperationAdapterRegistry(OperationRegistry((spec(),)), ())

    def test_unregistered_adapter_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "not registered"):
            OperationAdapterRegistry(
                OperationRegistry((spec(),)),
                (OperationAdapter("fixture.other", 1, lambda context, parameters: b"x"),),
            )

    def test_duplicate_adapter_is_rejected(self):
        operations = OperationRegistry((spec(),))
        handler = lambda context, parameters: b"x"
        with self.assertRaisesRegex(ValueError, "duplicate adapter"):
            OperationAdapterRegistry(
                operations,
                (OperationAdapter("fixture.inspect", 1, handler), OperationAdapter("fixture.inspect", 1, handler)),
            )

    def test_adapter_schema_must_match_registered_schema(self):
        with self.assertRaisesRegex(ValueError, "schema_version"):
            OperationAdapterRegistry(
                OperationRegistry((spec(version=2),)),
                (OperationAdapter("fixture.inspect", 1, lambda context, parameters: b"x"),),
            )

    def test_adapter_container_and_values_require_exact_types(self):
        operations = OperationRegistry((spec(),))
        adapter = OperationAdapter("fixture.inspect", 1, lambda context, parameters: b"x")
        with self.assertRaisesRegex(TypeError, "exact tuple"):
            OperationAdapterRegistry(operations, [adapter])
        class AdapterChild(OperationAdapter):
            pass
        with self.assertRaisesRegex(TypeError, "exact OperationAdapter"):
            OperationAdapterRegistry(operations, (AdapterChild("fixture.inspect", 1, adapter.handler),))

    def test_invalid_adapter_fields_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "operation_id"):
            OperationAdapter("../bad", 1, lambda context, parameters: b"x")
        for version in (True, 0, 65_536, 1.0):
            with self.subTest(version=version):
                with self.assertRaisesRegex(ValueError, "schema_version"):
                    OperationAdapter("fixture.inspect", version, lambda context, parameters: b"x")
        with self.assertRaisesRegex(TypeError, "callable"):
            OperationAdapter("fixture.inspect", 1, None)

    def test_adapter_registry_wires_exact_handlers_into_dispatcher(self):
        operations = OperationRegistry((spec(),))
        calls = []
        def handler(context, parameters):
            calls.append(parameters["record_id"])
            return b"synthetic-result"
        adapters = OperationAdapterRegistry(operations, (OperationAdapter("fixture.inspect", 1, handler),))
        dispatcher = InProcessDispatcher(operations, adapters.handlers_for(operations), authorizer=lambda proposal: True)
        result = dispatcher.dispatch(OperationProposal("fixture.inspect", 1, {"record_id": "fixture-001"}, 500, 64))
        self.assertEqual(result.status, DispatchStatus.SUCCEEDED)
        self.assertEqual(result.output, b"synthetic-result")
        self.assertEqual(calls, ["fixture-001"])


if __name__ == "__main__":
    unittest.main()
