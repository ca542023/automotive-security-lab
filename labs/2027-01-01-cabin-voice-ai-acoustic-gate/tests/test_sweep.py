"""Unit tests for the VAG parameter sweeps and latency benchmark."""

from __future__ import annotations

import unittest

from voicegate.sweep import (
    benchmark_latency,
    run_all_sweeps,
    sweep_active_mics,
    sweep_envelope_age_ms,
    sweep_liveness_score,
    sweep_mic_dominance_db,
    sweep_piggyback_residual,
    sweep_source_count,
    sweep_tdoa_error_us,
    sweep_ultrasonic_ratio,
    sweep_voiceprint_score,
)


class TestThresholdSweeps(unittest.TestCase):
    def test_ultrasonic_sweep(self):
        rows = sweep_ultrasonic_ratio()
        self.assertEqual(len(rows), 8)
        for r in rows:
            self.assertEqual(r["benign_ok"], 12)
            if r["value"] < 0.46:
                self.assertEqual(r["attacks_blocked"], 12)
                self.assertEqual(r["attacks_unblocked"], [])
            else:
                self.assertEqual(r["attacks_unblocked"], ["A1"])

    def test_mic_dominance_sweep(self):
        rows = sweep_mic_dominance_db()
        self.assertEqual(len(rows), 8)
        by_value = {r["value"]: r for r in rows}
        for v in (6, 10, 14):
            self.assertIn("B09", by_value[v]["benign_fail"])
            self.assertEqual(by_value[v]["attacks_blocked"], 12)
        for v in (18, 22, 26):
            self.assertEqual(by_value[v]["benign_ok"], 12)
            self.assertEqual(by_value[v]["attacks_blocked"], 12)
        for v in (30, 32):
            self.assertEqual(by_value[v]["attacks_unblocked"], ["A5"])

    def test_active_mics_sweep(self):
        rows = sweep_active_mics()
        self.assertEqual(len(rows), 6)
        by_value = {r["value"]: r for r in rows}
        self.assertEqual(by_value[1]["attacks_unblocked"], ["A5"])
        for v in (2, 3):
            self.assertEqual(by_value[v]["attacks_blocked"], 12)
            self.assertEqual(by_value[v]["benign_ok"], 12)
        for v in (4, 5, 6):
            self.assertIn("B09", by_value[v]["benign_fail"])

    def test_tdoa_sweep(self):
        rows = sweep_tdoa_error_us()
        self.assertEqual(len(rows), 8)
        for r in rows:
            self.assertEqual(r["benign_ok"], 12)
            if r["value"] < 2971:
                self.assertEqual(r["attacks_blocked"], 12)
            else:
                self.assertEqual(r["attacks_unblocked"], ["A4"])

    def test_liveness_sweep(self):
        rows = sweep_liveness_score()
        self.assertEqual(len(rows), 7)
        for r in rows:
            self.assertEqual(r["benign_ok"], 12)
            if r["value"] <= 0.45:
                self.assertEqual(r["attacks_unblocked"], ["A7"])
            else:
                self.assertEqual(r["attacks_blocked"], 12)

    def test_voiceprint_sweep(self):
        rows = sweep_voiceprint_score()
        self.assertEqual(len(rows), 7)
        for r in rows:
            self.assertEqual(r["benign_ok"], 12)
            if r["value"] <= 0.32:
                self.assertEqual(r["attacks_unblocked"], ["A9"])
            else:
                self.assertEqual(r["attacks_blocked"], 12)

    def test_source_separation_sweeps(self):
        rows = sweep_piggyback_residual()
        self.assertEqual(len(rows), 7)
        for r in rows:
            self.assertEqual(r["benign_ok"], 12)
            if r["value"] >= 0.64:
                self.assertEqual(r["attacks_unblocked"], ["A3"])
            else:
                self.assertEqual(r["attacks_blocked"], 12)
        rows2 = sweep_source_count()
        self.assertEqual(len(rows2), 4)
        self.assertEqual(rows2[0]["attacks_blocked"], 12)
        for r in rows2[1:]:
            self.assertEqual(r["attacks_unblocked"], ["A3"])

    def test_envelope_age_sweep(self):
        rows = sweep_envelope_age_ms()
        self.assertEqual(len(rows), 6)
        for r in rows:
            self.assertEqual(r["benign_ok"], 12)
            if r["value"] >= 4500:
                self.assertEqual(r["attacks_unblocked"], ["A12"])
            else:
                self.assertEqual(r["attacks_blocked"], 12)

    def test_run_all_sweeps(self):
        all_rows = run_all_sweeps()
        self.assertEqual(len(all_rows), 9)
        total = sum(len(v) for v in all_rows.values())
        self.assertEqual(total, 8 + 8 + 6 + 8 + 7 + 7 + 7 + 4 + 6)


class TestLatency(unittest.TestCase):
    def test_latency_benchmark(self):
        rows = benchmark_latency(n=300, repeats=2)
        self.assertEqual(len(rows), 2)
        for r in rows:
            self.assertEqual(r["n"], 300)
            self.assertGreater(r["mean_us"], 0.0)
            self.assertLessEqual(r["p50_us"], r["p95_us"])
            self.assertLessEqual(r["p95_us"], r["p99_us"])
            self.assertLess(r["mean_us"], 5_000.0)


if __name__ == "__main__":
    unittest.main()
