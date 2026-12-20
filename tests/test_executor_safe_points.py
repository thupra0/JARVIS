from __future__ import annotations

import time
import unittest

from executor.dispatcher import DispatchStatus, InProcessDispatcher
from executor.registry import (
    CancellationContract,
    CancellationEscalation,
    CancellationMode,
    OperationProposal,
    OperationRegistry,
    OperationRisk,
    OperationSpec,
    RetryPolicy,
)


def make_dispatcher(handler, *, interval_ms=100):
    contract = CancellationContract(
        mode=CancellationMode.SAFE_POINT,
        max_safe_point_ms=interval_ms,
        escalation=CancellationEscalation.NONE,
        safe_point_ids=("read", "finish"),
    )
    spec = OperationSpec(
        operation_id="fixture.safe_point",
        schema_version=1,
        description="Exercise named cooperative safe points",
        risk=OperationRisk.READ_ONLY,
        retry_policy=RetryPolicy.IDEMPOTENT,
        requires_human_approval=False,
        max_timeout_ms=1000,
        max_output_bytes=16,
        cancellation=contract,
    )
    registry = OperationRegistry((spec,))
    return InProcessDispatcher(
        registry,
        {"fixture.safe_point": handler},
        authorizer=lambda proposal: True,
    )


def proposal():
    return OperationProposal("fixture.safe_point", 1, {}, 500, 16)


class ExecutorSafePointRuntimeTests(unittest.TestCase):
    def test_declared_safe_point_succeeds(self):
        def handler(context, parameters):
            context.safe_point("read")
            context.safe_point("finish")
            return b"ok"

        result = make_dispatcher(handler).dispatch(proposal())
        self.assertEqual(result.status, DispatchStatus.SUCCEEDED)
        self.assertEqual(result.output, b"ok")

    def test_undeclared_safe_point_fails_handler(self):
        def handler(context, parameters):
            context.safe_point("not-declared")
            return b"unreachable"

        result = make_dispatcher(handler).dispatch(proposal())
        self.assertEqual(result.status, DispatchStatus.HANDLER_FAILED)
        self.assertEqual(result.error_type, "ExecutionSafePointViolation")

    def test_safe_point_contract_requires_at_least_one_named_checkpoint(self):
        result = make_dispatcher(lambda context, parameters: b"no checkpoint").dispatch(proposal())
        self.assertEqual(result.status, DispatchStatus.HANDLER_FAILED)
        self.assertEqual(result.error_type, "ExecutionSafePointViolation")

    def test_every_declared_safe_point_is_required_before_success(self):
        def handler(context, parameters):
            context.safe_point("read")
            return b"missing finish checkpoint"

        result = make_dispatcher(handler).dispatch(proposal())
        self.assertEqual(result.status, DispatchStatus.HANDLER_FAILED)
        self.assertEqual(result.error_type, "ExecutionSafePointViolation")

    def test_late_safe_point_is_reported_as_timeout(self):
        def handler(context, parameters):
            context.safe_point("read")
            time.sleep(0.03)
            context.safe_point("finish")
            return b"unreachable"

        result = make_dispatcher(handler, interval_ms=10).dispatch(proposal())
        self.assertEqual(result.status, DispatchStatus.TIMED_OUT)

    def test_handler_cannot_swallow_safe_point_contract_violation(self):
        def handler(context, parameters):
            try:
                context.safe_point("not-declared")
            except Exception:
                pass
            return b"should not be accepted"

        result = make_dispatcher(handler).dispatch(proposal())
        self.assertEqual(result.status, DispatchStatus.HANDLER_FAILED)
        self.assertEqual(result.error_type, "ExecutionSafePointViolation")


if __name__ == "__main__":
    unittest.main()
