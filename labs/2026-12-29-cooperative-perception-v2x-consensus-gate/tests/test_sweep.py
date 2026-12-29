"""Unit tests for the CVX-CG threshold sweeps and latency benchmark."""

from __future__ import annotations

import unittest

from coopgate.sweep import (
    benchmark_latency,
    sweep_consensus_sources,
    sweep_local_range,
    sweep_msg_age,
    sweep_pose_disagreement_y,
    sweep_rsu_reputation,
    sweep_source_separation,
    sweep_ttc_override,
)


class TestSweeps(unittest.TestCase):
    def test_msg_age_sweep(self) -> None:
        rows = sweep_msg_age()
        self.assertEqual(len(rows), 5)
        by = {r["threshold_ms"]: r for r in rows}
        self.assertEqual(by[150]["attacks_blocked"], 6)
        self.assertEqual(by[300]["attacks_blocked"], 6)
        self.assertEqual(by[500]["attacks_blocked"], 5)   # A4 stale CPM (age 400 ms) becomes fresh
        for r in rows:
            self.assertEqual(r["benign_ok"], 12)

    def test_source_separation_sweep(self) -> None:
        rows = sweep_source_separation()
        self.assertEqual(len(rows), 7)
        by = {r["threshold_m"]: r for r in rows}
        self.assertEqual(by[0.4]["attacks_blocked"], 5)    # Sybil pair 0.403 m apart counts as 2
        self.assertEqual(by[0.5]["attacks_blocked"], 6)
        self.assertEqual(by[8.0]["attacks_blocked"], 6)
        for r in rows:
            self.assertEqual(r["benign_ok"], 12)

    def test_pose_disagreement_sweep(self) -> None:
        rows = sweep_pose_disagreement_y()
        self.assertEqual(len(rows), 5)
        by = {r["threshold_m"]: r for r in rows}
        self.assertEqual(by[1.5]["attacks_blocked"], 6)
        self.assertEqual(by[2.5]["attacks_blocked"], 5)    # A3 2.0 m disagreement no longer a conflict
        for r in rows:
            self.assertEqual(r["benign_ok"], 12)

    def test_ttc_override_sweep(self) -> None:
        rows = sweep_ttc_override()
        self.assertEqual(len(rows), 6)
        by = {r["threshold_s"]: r for r in rows}
        self.assertEqual(by[1.2]["attacks_blocked"], 2)    # only A1 (local) + A5 (collusion) remain
        self.assertEqual(by[1.5]["attacks_blocked"], 6)
        self.assertEqual(by[1.5]["benign_ok"], 12)
        self.assertEqual(by[3.0]["benign_ok"], 9)          # overrides benign decelerate (TTC < 3 s)

    def test_rsu_reputation_sweep(self) -> None:
        rows = sweep_rsu_reputation()
        self.assertEqual(len(rows), 6)
        by = {r["threshold"]: r for r in rows}
        self.assertEqual(by[0.85]["attacks_blocked"], 6)
        self.assertEqual(by[0.9]["attacks_blocked"], 4)    # A4 & A6 rely on solo RSU at 0.85
        for r in rows:
            self.assertEqual(r["benign_ok"], 12)

    def test_consensus_sources_sweep(self) -> None:
        rows = sweep_consensus_sources()
        self.assertEqual(len(rows), 3)
        by = {r["sources"]: r for r in rows}
        self.assertEqual(by[1]["attacks_blocked"], 5)
        self.assertEqual(by[2]["attacks_blocked"], 6)
        self.assertEqual(by[2]["benign_ok"], 12)
        self.assertEqual(by[3]["attacks_blocked"], 4)
        self.assertEqual(by[3]["benign_ok"], 10)           # two-source benign hazards become unconfirmed

    def test_local_range_sweep(self) -> None:
        rows = sweep_local_range()
        self.assertEqual(len(rows), 5)
        by = {r["range_m"]: r for r in rows}
        self.assertEqual(by[80]["benign_ok"], 12)
        self.assertEqual(by[100]["benign_ok"], 11)         # B05 beyond-range hazard refuted as phantom
        for r in rows:
            self.assertEqual(r["attacks_blocked"], 6)

    def test_latency_benchmark(self) -> None:
        rows = benchmark_latency(n=50, repeats=1)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["n"], 50)
        self.assertGreater(row["mean_us"], 0.0)
        self.assertLessEqual(row["p50_us"], row["p99_us"])
        self.assertGreaterEqual(row["p95_us"], row["p50_us"])


if __name__ == "__main__":
    unittest.main()
