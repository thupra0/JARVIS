"""Deterministic abuse and concurrency tests for Guardian's token bucket."""
import threading
import unittest

from guardian.rate_limit import TokenBucket


class FakeClock:
    def __init__(self, value=100.0):
        self.value = value

    def __call__(self):
        return self.value


class TokenBucketTests(unittest.TestCase):
    def test_allows_bounded_initial_burst(self):
        bucket = TokenBucket(capacity=3, refill_interval_seconds=1.0, clock=FakeClock())
        self.assertTrue(bucket.try_acquire())
        self.assertTrue(bucket.try_acquire())
        self.assertTrue(bucket.try_acquire())
        self.assertFalse(bucket.try_acquire())

    def test_refills_fractionally_without_sleeping(self):
        clock = FakeClock()
        bucket = TokenBucket(capacity=2, refill_interval_seconds=2.0, clock=clock)
        self.assertTrue(bucket.try_acquire())
        self.assertTrue(bucket.try_acquire())
        self.assertFalse(bucket.try_acquire())
        clock.value += 1.0
        self.assertFalse(bucket.try_acquire())
        clock.value += 1.0
        self.assertTrue(bucket.try_acquire())

    def test_refill_is_capped_at_capacity(self):
        clock = FakeClock()
        bucket = TokenBucket(capacity=2, refill_interval_seconds=1.0, clock=clock)
        self.assertTrue(bucket.try_acquire())
        clock.value += 1000.0
        self.assertTrue(bucket.try_acquire())
        self.assertTrue(bucket.try_acquire())
        self.assertFalse(bucket.try_acquire())

    def test_clock_regression_never_creates_tokens(self):
        clock = FakeClock()
        bucket = TokenBucket(capacity=1, refill_interval_seconds=1.0, clock=clock)
        self.assertTrue(bucket.try_acquire())
        clock.value -= 50.0
        self.assertFalse(bucket.try_acquire())
        clock.value = 101.0
        self.assertTrue(bucket.try_acquire())

    def test_invalid_configuration_is_rejected(self):
        for capacity in (0, -1, 1025, True, 1.0):
            with self.subTest(capacity=capacity):
                with self.assertRaises(ValueError):
                    TokenBucket(
                        capacity=capacity,
                        refill_interval_seconds=1.0,
                        clock=FakeClock(),
                    )
        for interval in (0, -1, float("inf"), float("nan"), 3601, True):
            with self.subTest(interval=interval):
                with self.assertRaises(ValueError):
                    TokenBucket(
                        capacity=1,
                        refill_interval_seconds=interval,
                        clock=FakeClock(),
                    )

    def test_invalid_clock_output_fails_closed(self):
        bucket = TokenBucket(
            capacity=1, refill_interval_seconds=1.0, clock=lambda: 1.0
        )
        bucket._clock = lambda: float("nan")
        with self.assertRaisesRegex(RuntimeError, "RATE_LIMIT_CLOCK_INVALID"):
            bucket.try_acquire()

    def test_concurrent_consumption_never_exceeds_burst(self):
        bucket = TokenBucket(
            capacity=4, refill_interval_seconds=60.0, clock=FakeClock()
        )
        barrier = threading.Barrier(24)
        results = []
        result_lock = threading.Lock()

        def consume():
            barrier.wait()
            value = bucket.try_acquire()
            with result_lock:
                results.append(value)

        threads = [threading.Thread(target=consume) for _ in range(24)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=3)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(sum(results), 4)


if __name__ == "__main__":
    unittest.main()
