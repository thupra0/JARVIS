from __future__ import annotations

import threading
import unittest

from executor.admission import TokenBucket
from executor.dispatcher import DispatchStatus, InProcessDispatcher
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


class FakeClock:
    def __init__(self, value=0.0):
        self.value = value

    def __call__(self):
        return self.value


class TokenBucketTests(unittest.TestCase):
    def test_burst_capacity_is_enforced(self):
        clock = FakeClock()
        bucket = TokenBucket(rate_per_second=2, burst_capacity=3, clock=clock)
        self.assertEqual([bucket.try_acquire() for _ in range(4)],
                         [True, True, True, False])

    def test_tokens_refill_at_configured_rate(self):
        clock = FakeClock()
        bucket = TokenBucket(rate_per_second=2, burst_capacity=1, clock=clock)
        self.assertTrue(bucket.try_acquire())
        self.assertFalse(bucket.try_acquire())
        clock.value = 0.5
        self.assertTrue(bucket.try_acquire())
        self.assertFalse(bucket.try_acquire())

    def test_refill_is_capped_at_burst_capacity(self):
        clock = FakeClock()
        bucket = TokenBucket(rate_per_second=1, burst_capacity=2, clock=clock)
        clock.value = 100
        self.assertTrue(bucket.try_acquire())
        self.assertTrue(bucket.try_acquire())
        self.assertFalse(bucket.try_acquire())

    def test_clock_regression_fails_closed(self):
        clock = FakeClock(10)
        bucket = TokenBucket(rate_per_second=1, burst_capacity=2, clock=clock)
        self.assertTrue(bucket.try_acquire())
        clock.value = 9
        self.assertFalse(bucket.try_acquire())
        clock.value = 11
        self.assertTrue(bucket.try_acquire())

    def test_clock_exception_fails_closed_after_initialization(self):
        calls = []
        def clock():
            calls.append(True)
            if len(calls) > 1:
                raise RuntimeError("clock failure")
            return 0.0
        bucket = TokenBucket(clock=clock)
        self.assertFalse(bucket.try_acquire())

    def test_invalid_initial_clock_is_rejected(self):
        for value in (-1, True, float("nan"), float("inf"), 10**1000):
            with self.subTest(value=str(value)[:20]):
                with self.assertRaises(ValueError):
                    TokenBucket(clock=lambda value=value: value)

    def test_invalid_rate_and_capacity_are_rejected(self):
        for rate in (0, -1, True, float("nan"), float("inf"), 10**1000):
            with self.subTest(rate=str(rate)[:20]):
                with self.assertRaises(ValueError):
                    TokenBucket(rate_per_second=rate)
        for capacity in (0, -1, True, 1.5, 4097):
            with self.subTest(capacity=capacity):
                with self.assertRaises(ValueError):
                    TokenBucket(burst_capacity=capacity)

    def test_concurrent_acquisition_never_exceeds_burst(self):
        bucket = TokenBucket(rate_per_second=1, burst_capacity=10, clock=lambda: 0.0)
        results = []
        lock = threading.Lock()
        def take():
            result = bucket.try_acquire()
            with lock:
                results.append(result)
        threads = [threading.Thread(target=take) for _ in range(100)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(1)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(sum(results), 10)


def dispatcher(*, clock, burst, authorize):
    spec = OperationSpec(
        operation_id="fixture.echo", schema_version=1, description="Echo fixture",
        risk=OperationRisk.READ_ONLY, retry_policy=RetryPolicy.IDEMPOTENT,
        requires_human_approval=False, max_timeout_ms=1000, max_output_bytes=16,
        cancellation=CancellationContract(
            CancellationMode.COOPERATIVE, 1000, CancellationEscalation.NONE, ("fixture_boundary",)
        ),
        parameters=(ParameterRule("value", ParameterKind.STRING, min_length=1, max_length=8),),
    )
    return InProcessDispatcher(
        OperationRegistry((spec,)),
        {"fixture.echo": lambda ctx, params: b"ok"},
        authorizer=authorize,
        rate_per_second=1,
        burst_capacity=burst,
        admission_clock=clock,
    )


class DispatcherAdmissionTests(unittest.TestCase):
    def proposal(self):
        return OperationProposal("fixture.echo", 1, {"value": "x"}, 100, 8)

    def test_rate_limit_rejects_before_authorizer(self):
        calls = []
        d = dispatcher(clock=lambda: 0.0, burst=1,
                       authorize=lambda p: calls.append(True) or True)
        self.assertEqual(d.dispatch(self.proposal()).status, DispatchStatus.SUCCEEDED)
        result = d.dispatch(self.proposal())
        self.assertEqual(result.status, DispatchStatus.DENIED)
        self.assertEqual(result.rejection_code, "RATE_LIMITED")
        self.assertEqual(calls, [True])

    def test_invalid_requests_also_consume_admission_budget(self):
        d = dispatcher(clock=lambda: 0.0, burst=1, authorize=lambda _: True)
        bad = OperationProposal("unknown", 1, {}, 1, 0)
        self.assertEqual(d.dispatch(bad).rejection_code, "OPERATION_NOT_REGISTERED")
        result = d.dispatch(self.proposal())
        self.assertEqual(result.rejection_code, "RATE_LIMITED")

    def test_admission_refills_before_next_request(self):
        clock = FakeClock()
        d = dispatcher(clock=clock, burst=1, authorize=lambda _: True)
        self.assertEqual(d.dispatch(self.proposal()).status, DispatchStatus.SUCCEEDED)
        clock.value = 1.0
        self.assertEqual(d.dispatch(self.proposal()).status, DispatchStatus.SUCCEEDED)



class TokenBucketConcurrencyTests(unittest.TestCase):
    def test_concurrent_callers_are_not_refused_while_tokens_remain(self):
        now = [0.0]
        first_read = threading.Event()
        second_done = threading.Event()

        def clock():
            if threading.current_thread().name == "first":
                reading = now[0]
                first_read.set()
                second_done.wait(0.5)
                return reading
            return now[0]

        bucket = TokenBucket(rate_per_second=1, burst_capacity=10, clock=clock)
        results = {}

        def acquire(name):
            results[name] = bucket.try_acquire()
            if name == "second":
                second_done.set()

        first = threading.Thread(target=acquire, args=("first",), name="first")
        first.start()
        self.assertTrue(first_read.wait(1))
        now[0] = 1.0
        second = threading.Thread(target=acquire, args=("second",), name="second")
        second.start()
        first.join(2)
        second.join(2)

        self.assertEqual(results, {"first": True, "second": True})


if __name__ == "__main__":
    unittest.main()
