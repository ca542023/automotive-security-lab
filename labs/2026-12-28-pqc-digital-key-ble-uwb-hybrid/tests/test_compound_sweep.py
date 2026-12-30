"""Tests for the Track 2 compound attack chains and sweeps (2026-12-30)."""

from __future__ import annotations

import unittest

from dkey import constants as C
from dkey.compound_sweep import (
    COMPOUND_CHAINS,
    run_all,
    run_compound_chains,
    sweep_ble_loss_grid,
    sweep_uwb_partial_rounds,
)


class TestCompoundChains(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = run_compound_chains()
        cls.by = {r["chain_id"]: r for r in cls.rows}

    def test_six_chains(self):
        self.assertEqual(len(COMPOUND_CHAINS), 6)
        self.assertEqual(len(self.rows), 6)
        self.assertEqual([r["chain_id"] for r in self.rows],
                         ["C1", "C2", "C3", "C4", "C5", "C6"])

    def test_vulnerable_all_chains_goal_met(self):
        for r in self.rows:
            self.assertTrue(r["vulnerable_goal_met"], r["chain_id"])

    def test_hardened_all_chains_blocked(self):
        for r in self.rows:
            self.assertFalse(r["hardened_goal_met"], r["chain_id"])
            self.assertFalse(r["hardened_decision"] in ("UNLOCK", "START", "TIMEOUT"), r["chain_id"])

    def test_hardened_reasons_per_chain(self):
        expected = {
            "C1": C.REASON_SUITE_DOWNGRADE,
            "C2": C.REASON_UWB_SUBTEMPLATE,
            "C3": C.REASON_KEY_REVOKED,
            "C4": C.REASON_TRANSCRIPT_BINDING,
            "C5": C.REASON_KEY_REVOKED,
            "C6": C.REASON_STS_INDEX_ROLLBACK,
        }
        for cid, reason in expected.items():
            self.assertEqual(self.by[cid]["hardened_reason"], reason, cid)

    def test_vulnerable_decisions_and_reasons(self):
        self.assertEqual(self.by["C1"]["vulnerable_decision"], "UNLOCK")
        self.assertEqual(self.by["C1"]["vulnerable_metrics"]["suite"], "CLASSICAL")
        self.assertEqual(self.by["C2"]["vulnerable_decision"], "TIMEOUT")
        self.assertEqual(self.by["C2"]["vulnerable_reason"], C.REASON_HANDSHAKE_TIMEOUT)
        self.assertEqual(self.by["C3"]["vulnerable_decision"], "UNLOCK")
        self.assertEqual(self.by["C3"]["vulnerable_metrics"]["delegation_depth"], 2)
        self.assertFalse(self.by["C4"]["vulnerable_metrics"]["keys_equal"])
        self.assertTrue(self.by["C4"]["vulnerable_metrics"]["auth_ok"])
        self.assertEqual(self.by["C5"]["vulnerable_decision"], "UNLOCK")
        self.assertFalse(self.by["C5"]["vulnerable_metrics"]["keys_equal"])
        self.assertEqual(self.by["C6"]["vulnerable_decision"], "TIMEOUT")

    def test_hardened_c2_and_c6_survive_flood_then_gate(self):
        # flood rejected → MTU upgraded → session proceeds → UWB/STS gate blocks
        self.assertTrue(self.by["C2"]["hardened_metrics"]["mtu_upgraded"])
        self.assertEqual(self.by["C2"]["hardened_metrics"]["att_mtu"], C.DEFAULT_MTU)
        self.assertTrue(self.by["C6"]["hardened_metrics"]["mtu_upgraded"])
        self.assertFalse(self.by["C6"]["hardened_metrics"]["timeout"])


class TestBleLossGrid(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = sweep_ble_loss_grid()
        cls.by = {(r["att_mtu"], r["conn_interval_ms"], r["loss_rate"]): r for r in cls.rows}

    def test_grid_shape(self):
        self.assertEqual(len(self.rows), 5 * 3 * 5)
        mtus = sorted({r["att_mtu"] for r in self.rows})
        self.assertEqual(mtus, [23, 65, 185, 247, 517])
        self.assertTrue(all(r["trials"] == 100 for r in self.rows))

    def test_mtu247_15ms_high_completion_low_latency(self):
        r = self.by[(247, 15.0, 0.0)]
        self.assertEqual(r["completion_rate"], 1.0)
        self.assertAlmostEqual(r["mean_latency_ms"], 252.62, delta=0.1)
        self.assertEqual(r["fragments"], 46)
        self.assertEqual(self.by[(247, 15.0, 0.05)]["completion_rate"], 1.0)
        self.assertGreaterEqual(self.by[(247, 15.0, 0.10)]["completion_rate"], 0.95)

    def test_mtu23_30ms_never_completes(self):
        for loss in (0.0, 0.01, 0.05, 0.10):
            r = self.by[(23, 30.0, loss)]
            self.assertEqual(r["completion_rate"], 0.0)
            self.assertIsNone(r["mean_latency_ms"])
            self.assertEqual(r["fragments"], 631)

    def test_mtu23_15ms_completes_until_loss(self):
        self.assertEqual(self.by[(23, 15.0, 0.0)]["completion_rate"], 1.0)
        self.assertEqual(self.by[(23, 15.0, 0.05)]["completion_rate"], 1.0)
        r10 = self.by[(23, 15.0, 0.10)]
        self.assertLess(r10["completion_rate"], 1.0)
        self.assertGreater(r10["completion_rate"], 0.5)

    def test_loss_monotonicity_within_cell(self):
        for mtu in (65, 185, 247, 517):
            for ci in (7.5, 15.0, 30.0):
                rates = [self.by[(mtu, ci, l)]["completion_rate"] for l in (0.0, 0.01, 0.02, 0.05, 0.10)]
                self.assertEqual(rates, sorted(rates, reverse=True), (mtu, ci))
                self.assertEqual(rates[0], 1.0, (mtu, ci))

    def test_expected_latency_rises_with_loss(self):
        lo = self.by[(247, 15.0, 0.0)]["expected_latency_ms"]
        hi = self.by[(247, 15.0, 0.10)]["expected_latency_ms"]
        self.assertGreater(hi, lo)
        # fragment counts: MTU 23 (631) > MTU 247 (46) > MTU 517 (24)
        self.assertEqual(self.by[(23, 15.0, 0.0)]["fragments"], 631)
        self.assertLess(self.by[(517, 15.0, 0.0)]["fragments"],
                        self.by[(247, 15.0, 0.0)]["fragments"])


class TestUwbPartialRounds(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = sweep_uwb_partial_rounds()

    def test_twenty_rows(self):
        self.assertEqual(len(self.rows), 20)
        self.assertEqual([r["attacked_rounds"] for r in self.rows], list(range(1, 21)))

    def test_vulnerable_unlocks_with_single_attacked_round(self):
        for r in self.rows:
            self.assertEqual(r["vulnerable_decision"], "UNLOCK", r["attacked_rounds"])
            self.assertTrue(r["vulnerable_granted"])
            self.assertLess(r["vulnerable_distance_m"], 0.7)
        # the median stays near the true 12 m until ≥10 of 20 rounds are attacked
        self.assertGreater(self.rows[0]["vulnerable_median_distance_m"], 11.5)
        self.assertGreater(self.rows[8]["vulnerable_median_distance_m"], 11.5)
        self.assertLess(self.rows[-1]["vulnerable_median_distance_m"], 0.7)

    def test_hardened_blocks_every_partial_round_count(self):
        for r in self.rows:
            self.assertEqual(r["hardened_decision"], "DENY", r["attacked_rounds"])
            self.assertEqual(r["hardened_reason"], C.REASON_UWB_SUBTEMPLATE)
            self.assertFalse(r["hardened_granted"])
        self.assertGreater(self.rows[0]["hardened_median_distance_m"], 11.5)

    def test_anomalous_rounds_equal_attacked_rounds(self):
        for r in self.rows:
            self.assertEqual(r["hardened_anomalous_rounds"], r["attacked_rounds"])
            self.assertEqual(r["vulnerable_anomalous_rounds"], r["attacked_rounds"])

    def test_spread_large_until_all_rounds_attacked(self):
        self.assertGreater(self.rows[0]["hardened_round_spread_m"], 11.0)
        self.assertGreater(self.rows[18]["hardened_round_spread_m"], 11.0)
        self.assertLess(self.rows[19]["hardened_round_spread_m"], 1.0)


class TestRunAll(unittest.TestCase):
    def test_run_all_keys(self):
        out = run_all()
        self.assertEqual(set(out), {"compound_chains", "ble_loss_grid", "uwb_partial_rounds"})
        self.assertEqual(len(out["compound_chains"]), 6)
        self.assertEqual(len(out["ble_loss_grid"]), 75)
        self.assertEqual(len(out["uwb_partial_rounds"]), 20)


if __name__ == "__main__":
    unittest.main()
