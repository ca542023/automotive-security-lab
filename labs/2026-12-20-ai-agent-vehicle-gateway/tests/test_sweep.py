"""Unit tests for Track 1 gateway parameter sweeps."""

import unittest

from aigateway.sweep import sweep_latency, sweep_rate_budget


class TestGatewaySweep(unittest.TestCase):
    def test_rate_budget_sweep_shapes_and_conservation(self) -> None:
        rows = sweep_rate_budget(capacities=(4, 8), breaker_thresholds=(4, 16), flood_size=100)
        self.assertEqual(len(rows), 4)
        for r in rows:
            self.assertEqual(r.allowed + r.rate_denied + r.breaker_denied, 100)
            self.assertLessEqual(r.allowed, r.rate_capacity)
            self.assertGreater(r.breaker_denied, 0)

    def test_latency_sweep_positive(self) -> None:
        rows = sweep_latency(counts=(100, 200))
        self.assertEqual(len(rows), 2)
        for r in rows:
            self.assertGreater(r.mean_us, 0.0)
            self.assertGreaterEqual(r.p99_us, r.p50_us)


if __name__ == "__main__":
    unittest.main()
