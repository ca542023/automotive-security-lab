"""Tests for the parameter sweeps and latency micro-benchmarks."""

from __future__ import annotations

import unittest

from dkey import constants as C
from dkey.sweep import (
    benchmark_crypto,
    benchmark_hardened_session,
    run_all_sweeps,
    sweep_ble_mtu,
    sweep_delegation,
    sweep_multi_vehicle,
    sweep_packet_loss,
    sweep_revocation_delay,
    sweep_uwb_attack_strength,
    sweep_uwb_noise,
)


class TestBleMtuSweep(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = sweep_ble_mtu()

    def test_shape(self) -> None:
        self.assertEqual(len(self.rows), 2 * len(C.MTU_SWEEP) * len(C.CONN_INTERVAL_SWEEP_MS))
        mtus = {r["att_mtu"] for r in self.rows}
        self.assertEqual(mtus, {23, 65, 185, 247, 517})

    def test_hybrid_boundaries(self) -> None:
        idx = {(r["suite"], r["att_mtu"], r["conn_interval_ms"]): r for r in self.rows}
        self.assertEqual(idx[("HYBRID", 247, 15.0)]["latency_ms"], 252.62)
        self.assertEqual(idx[("HYBRID", 247, 15.0)]["fragments"], 46)
        self.assertFalse(idx[("HYBRID", 23, 30.0)]["within_deadline"])
        self.assertTrue(idx[("HYBRID", 23, 15.0)]["within_deadline"])
        self.assertEqual(idx[("HYBRID", 23, 15.0)]["fragments"], 631)
        self.assertEqual(idx[("HYBRID", 517, 15.0)]["fragments"], 24)
        self.assertEqual(idx[("HYBRID", 517, 15.0)]["ll_packets"], 62)

    def test_mtu_247_minimises_latency(self) -> None:
        hybrids = [r for r in self.rows if r["suite"] == "HYBRID" and r["conn_interval_ms"] == 15.0]
        best = min(hybrids, key=lambda r: r["latency_ms"])
        self.assertEqual(best["att_mtu"], 247)
        self.assertLess(best["latency_ms"], 300.0)

    def test_classical_much_smaller(self) -> None:
        idx = {(r["suite"], r["att_mtu"], r["conn_interval_ms"]): r for r in self.rows}
        self.assertEqual(idx[("CLASSICAL", 247, 15.0)]["fragments"], 6)
        self.assertEqual(idx[("CLASSICAL", 247, 15.0)]["latency_ms"], 92.37)


class TestPacketLossSweep(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = sweep_packet_loss(trials=60)

    def test_shape(self) -> None:
        self.assertEqual(len(self.rows), 2 * 2 * 5)

    def test_loss_degrades_completion_and_latency(self) -> None:
        by_key = {(r["att_mtu"], r["conn_interval_ms"], r["loss_rate"]): r for r in self.rows}
        base = by_key[(247, 15.0, 0.0)]
        self.assertEqual(base["completion_rate"], 1.0)
        self.assertAlmostEqual(base["mean_latency_ms"], base["expected_latency_ms"], delta=15.0)
        high = by_key[(247, 15.0, 0.10)]
        self.assertGreater(high["mean_latency_ms"], base["mean_latency_ms"])
        self.assertLessEqual(high["completion_rate"], 1.0)
        # MTU 185 has more fragments → higher latency than 247 at every loss level.
        for loss in (0.0, 0.01, 0.02, 0.05, 0.10):
            self.assertGreater(
                by_key[(185, 15.0, loss)]["expected_latency_ms"],
                by_key[(247, 15.0, loss)]["expected_latency_ms"],
            )


class TestRevocationDelaySweep(unittest.TestCase):
    def test_lag_boundary(self) -> None:
        rows = sweep_revocation_delay()
        by_lag = {r["revocation_lag_epochs"]: r for r in rows}
        self.assertEqual(len(rows), 6)
        # lag 0: the vehicle view already covers the revocation → vulnerable also denies
        self.assertFalse(by_lag[0]["vulnerable_granted"])
        self.assertEqual(by_lag[0]["vulnerable_reason"], C.REASON_KEY_REVOKED)
        self.assertFalse(by_lag[0]["hardened_granted"])
        # any lag >= 1: vulnerable accepts the revoked re-shared key; hardened still denies
        for lag in (1, 2, 3, 5, 10):
            self.assertTrue(by_lag[lag]["vulnerable_granted"], lag)
            self.assertFalse(by_lag[lag]["hardened_granted"], lag)
            self.assertEqual(by_lag[lag]["hardened_reason"], C.REASON_KEY_REVOKED)


class TestMultiVehicleSweep(unittest.TestCase):
    def test_shape_and_deadlines(self) -> None:
        rows = sweep_multi_vehicle()
        self.assertEqual(len(rows), 10)
        hybrid = {r["vehicles"]: r for r in rows if r["suite"] == "HYBRID"}
        self.assertEqual(hybrid[1]["batches"], 1)
        self.assertEqual(hybrid[4]["batches"], 2)
        self.assertEqual(hybrid[16]["batches"], 6)
        self.assertEqual(hybrid[1]["last_batch_latency_ms"], 252.62)
        self.assertEqual(hybrid[4]["last_batch_latency_ms"], 505.24)
        self.assertEqual(hybrid[16]["last_batch_latency_ms"], 1515.72)
        for r in rows:
            self.assertTrue(r["all_within_deadline"], r)
        classical = {r["vehicles"]: r for r in rows if r["suite"] == "CLASSICAL"}
        self.assertLess(classical[16]["last_batch_latency_ms"], hybrid[16]["last_batch_latency_ms"])


class TestDelegationSweep(unittest.TestCase):
    def test_depth_boundary(self) -> None:
        rows = sweep_delegation()
        by_depth = {r["depth"]: r for r in rows}
        for d in (0, 1):
            self.assertTrue(by_depth[d]["vulnerable_granted"])
            self.assertTrue(by_depth[d]["hardened_granted"])
        for d in (2, 3):
            self.assertTrue(by_depth[d]["vulnerable_granted"])
            self.assertFalse(by_depth[d]["hardened_granted"])
            self.assertEqual(by_depth[d]["hardened_reason"], C.REASON_DELEGATION_DEPTH)


class TestUwbSweeps(unittest.TestCase):
    def test_attack_strength(self) -> None:
        rows = sweep_uwb_attack_strength()
        by_count = {r["attacked_rounds"]: r for r in rows}
        self.assertEqual(len(rows), 7)
        # No attack: both deny a 12 m phone.
        self.assertFalse(by_count[0]["vulnerable_granted"])
        self.assertFalse(by_count[0]["hardened_granted"])
        # Even a single advanced round unlocks the vulnerable vehicle; hardened rejects all.
        for c in (1, 2, 3, 5, 10, 20):
            self.assertTrue(by_count[c]["vulnerable_granted"], c)
            self.assertFalse(by_count[c]["hardened_granted"], c)
            self.assertEqual(by_count[c]["hardened_reason"], C.REASON_UWB_SUBTEMPLATE)

    def test_noise_false_reject(self) -> None:
        rows = sweep_uwb_noise(trials=200)
        by_amp = {r["noise_amplitude_ns"]: r for r in rows}
        self.assertEqual(by_amp[0.2]["false_reject_rate"], 0.0)
        self.assertEqual(by_amp[0.45]["false_reject_rate"], 0.0)
        self.assertEqual(by_amp[2.0]["false_reject_rate"], 1.0)
        self.assertLess(by_amp[0.8]["false_reject_rate"], by_amp[1.2]["false_reject_rate"])


class TestBenchmarks(unittest.TestCase):
    def test_crypto_benchmark_rows(self) -> None:
        rows = benchmark_crypto(n=5)
        names = {r["operation"] for r in rows}
        self.assertIn("ML-KEM-768 encapsulate", names)
        self.assertIn("ML-DSA-44 sign", names)
        self.assertIn("ECDH P-256 exchange", names)
        for r in rows:
            self.assertGreater(r["mean_us"], 0.0)

    def test_hardened_session_benchmark(self) -> None:
        res = benchmark_hardened_session(n=5)
        self.assertEqual(res["n"], 5)
        self.assertGreater(res["mean_us"], 100.0)
        self.assertGreaterEqual(res["p95_us"], res["p50_us"])

    def test_run_all_sweeps_keys(self) -> None:
        suites = run_all_sweeps()
        self.assertEqual(
            set(suites),
            {"ble_mtu", "packet_loss", "revocation_delay", "multi_vehicle",
             "delegation", "uwb_attack_strength", "uwb_noise"},
        )
        total_rows = sum(len(rows) for rows in suites.values())
        self.assertEqual(total_rows, 30 + 20 + 6 + 10 + 4 + 7 + 5)


if __name__ == "__main__":
    unittest.main()
