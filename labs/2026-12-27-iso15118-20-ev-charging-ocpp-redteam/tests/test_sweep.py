"""Unit tests for the EV charging guardrail parameter sweeps (evcharge/sweep.py)."""

from __future__ import annotations

import unittest

from evcharge.sweep import (
    benchmark_guard_latency,
    sweep_boot_field_cap,
    sweep_overcurrent_tolerance,
    sweep_pnc_freshness,
    sweep_pnc_required_fields,
    sweep_profile_limit_cap,
    sweep_resume_window,
)


class TestSweeps(unittest.TestCase):
    def test_pnc_freshness_crossover(self) -> None:
        rows = sweep_pnc_freshness()
        self.assertEqual(len(rows), 20)
        self.assertEqual(sorted({r.max_age_s for r in rows}), [5.0, 30.0, 60.0, 300.0])
        for r in rows:
            self.assertTrue(r.vulnerable_accepted)  # vulnerable has no freshness check
            self.assertEqual(r.hardened_accepted, r.age_s <= r.max_age_s)
        # Default 30 s window: 10 s accepted, 45 s and 600 s blocked as stale.
        by_key = {(r.max_age_s, r.age_s): r for r in rows}
        self.assertTrue(by_key[(30.0, 10.0)].hardened_accepted)
        self.assertFalse(by_key[(30.0, 45.0)].hardened_accepted)
        self.assertEqual(by_key[(30.0, 45.0)].hardened_reason, "stale_signature")
        # Monotonic in the window size.
        counts = [sum(r.hardened_accepted for r in rows if r.max_age_s == w) for w in (5.0, 30.0, 60.0, 300.0)]
        self.assertEqual(counts, [1, 2, 3, 4])

    def test_pnc_required_field_subsets(self) -> None:
        rows = sweep_pnc_required_fields()
        self.assertEqual(len(rows), 32)  # all subsets of 5 fields
        accepted = [r for r in rows if r.hardened_accepted]
        self.assertEqual(len(accepted), 1)
        self.assertEqual(accepted[0].signed_fields,
                         ("challenge", "evccid", "session_id", "station_id", "timestamp"))
        self.assertEqual(accepted[0].missing_fields, ())
        self.assertTrue(all(r.vulnerable_accepted for r in rows))
        # Dropping station_id is blocked for station_id_mismatch; any other missing field is caught first.
        for r in rows:
            if r.signed_fields == ("challenge", "evccid", "session_id", "timestamp"):
                self.assertFalse(r.hardened_accepted)
                self.assertEqual(r.hardened_reason, "missing_signed_fields")

    def test_profile_limit_cap_crossover(self) -> None:
        rows = sweep_profile_limit_cap()
        self.assertEqual(len(rows), 28)
        corrupt_labels = {r.limit_label for r in rows if r.vulnerable_corrupt}
        self.assertEqual(corrupt_labels, {"1.797e308", "inf"})
        by_key = {(r.max_limit_w, r.limit_label): r for r in rows}
        self.assertTrue(by_key[(350_000.0, "350kW")].hardened_accepted)
        self.assertFalse(by_key[(350_000.0, "1MW")].hardened_accepted)
        self.assertEqual(by_key[(350_000.0, "1MW")].hardened_reason, "out_of_range_limit")
        self.assertEqual(by_key[(1_000_000.0, "1.797e308")].hardened_reason, "non_finite_limit")
        self.assertFalse(by_key[(10_000_000.0, "inf")].hardened_accepted)
        for r in rows:
            if r.limit_label in ("1.797e308", "inf"):
                self.assertFalse(r.hardened_accepted)

    def test_boot_field_cap_crossover(self) -> None:
        rows = sweep_boot_field_cap()
        self.assertEqual(len(rows), 24)
        by_key = {(r.max_boot_field_len, r.vendor_len): r for r in rows}
        self.assertTrue(by_key[(512, 512)].hardened_accepted)
        self.assertFalse(by_key[(512, 1024)].hardened_accepted)
        self.assertEqual(by_key[(512, 1024)].hardened_reason, "field_length_exceeds_cap")
        self.assertTrue(by_key[(64, 64)].hardened_accepted)
        self.assertFalse(by_key[(64, 256)].hardened_accepted)
        # Vulnerable buffer = 512 bytes: overflow only above it.
        for r in rows:
            self.assertEqual(r.vulnerable_overflow, r.vendor_len > 512)
        counts = [sum(r.hardened_accepted for r in rows if r.max_boot_field_len == c) for c in (64, 256, 512, 1024)]
        self.assertEqual(counts, [2, 3, 4, 5])

    def test_resume_window_crossover(self) -> None:
        rows = sweep_resume_window()
        self.assertEqual(len(rows), 20)
        by_key = {(r.max_resume_age_s, r.age_s): r for r in rows}
        self.assertTrue(by_key[(600.0, 600.0)].hardened_accepted)
        self.assertFalse(by_key[(600.0, 1800.0)].hardened_accepted)
        self.assertEqual(by_key[(600.0, 1800.0)].hardened_reason, "stale_resume")
        for r in rows:
            self.assertTrue(r.vulnerable_accepted)
            self.assertFalse(r.replay_no_mtls_hardened_accepted)  # replay is blocked at every age
            self.assertTrue(r.replay_no_mtls_vulnerable_accepted)

    def test_overcurrent_tolerance_crossover(self) -> None:
        rows = sweep_overcurrent_tolerance()
        self.assertEqual(len(rows), 20)
        by_key = {(r.tolerance, r.ratio): r for r in rows}
        self.assertTrue(by_key[(0.05, 1.05)].hardened_accepted)
        self.assertFalse(by_key[(0.05, 1.10)].hardened_accepted)
        self.assertEqual(by_key[(0.05, 1.10)].hardened_reason, "present_exceeds_ev_requested")
        self.assertFalse(by_key[(0.0, 1.05)].hardened_accepted)
        self.assertTrue(by_key[(0.25, 1.10)].hardened_accepted)
        self.assertFalse(by_key[(0.25, 1.5)].hardened_accepted)
        self.assertTrue(all(r.vulnerable_accepted for r in rows))

    def test_guard_latency_benchmark(self) -> None:
        rows = benchmark_guard_latency(n=50, repeats=1)
        self.assertEqual(len(rows), 2)
        self.assertEqual({r.guard for r in rows}, {"pnc_context_binding", "ocpp_profile_limit_guard"})
        for r in rows:
            self.assertEqual(r.iterations, 50)
            self.assertGreater(r.mean_us, 0.0)
            self.assertLessEqual(r.p50_us, r.p99_us)
            self.assertGreaterEqual(r.p95_us, r.p50_us)


if __name__ == "__main__":
    unittest.main()
