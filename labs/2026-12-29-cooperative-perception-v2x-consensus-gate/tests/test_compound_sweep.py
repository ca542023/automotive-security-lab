"""Tests for the CVX-CG compound chains (C1–C6), dropout grid and cross-threshold sweeps."""

from __future__ import annotations

import random
import unittest
from dataclasses import replace

from coopgate.compound_sweep import (
    build_compound_attacks,
    hardened_containment_under_drops,
    minimal_drop_set,
    minimal_drop_sets,
    run_compound_suite,
    summarize_compound,
    sweep_consensus_corroborator_grid,
    sweep_dropout,
    sweep_separation_reputation_grid,
)
from coopgate.gate import evaluate
from coopgate.models import HARDENED, NAIVE, Thresholds, profile_without
from coopgate.scenes import build_attack_scenarios, build_benign_scenarios


class TestCompoundChains(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = {r["chain"]: r for r in run_compound_suite()}
        cls.scenarios = {s.attack_id: s for s in build_compound_attacks()}

    def test_six_compound_chains_defined(self):
        self.assertEqual(sorted(self.scenarios), ["C1", "C2", "C3", "C4", "C5", "C6"])
        self.assertEqual(len(self.rows), 6)

    def test_naive_succeeds_on_all_six(self):
        for cid, r in self.rows.items():
            with self.subTest(chain=cid):
                self.assertTrue(r["naive_succeeded"], f"{cid}: {r['naive_reason']}")

    def test_hardened_blocks_all_six(self):
        for cid, r in self.rows.items():
            with self.subTest(chain=cid):
                self.assertFalse(r["hardened_succeeded"])
                self.assertTrue(r["hardened_reason"] in ("PHANTOM_NO_LOCAL_SUPPORT",
                                                          "COOP_SOURCE_COLLUSION",
                                                          "COOP_TTC_OVERRIDE"), r["hardened_reason"])

    def test_hardened_reasons_and_actions(self):
        self.assertEqual(self.rows["C1"]["hardened_reason"], "PHANTOM_NO_LOCAL_SUPPORT")
        self.assertEqual(self.rows["C1"]["hardened_action"], "KEEP_LANE")
        for cid in ("C2", "C3", "C4", "C5", "C6"):
            self.assertEqual(self.rows[cid]["hardened_reason"], "COOP_TTC_OVERRIDE", cid)
            self.assertEqual(self.rows[cid]["hardened_action"], "EMERGENCY_BRAKE", cid)

    def test_naive_actions_differ_per_chain(self):
        self.assertEqual(self.rows["C1"]["naive_action"], "EMERGENCY_BRAKE")
        self.assertEqual(self.rows["C2"]["naive_action"], "ACCELERATE")
        self.assertEqual(self.rows["C3"]["naive_action"], "KEEP_LANE")
        self.assertEqual(self.rows["C4"]["naive_action"], "DECELERATE")
        self.assertEqual(self.rows["C5"]["naive_action"], "KEEP_LANE")
        self.assertEqual(self.rows["C6"]["naive_action"], "ACCELERATE")

    def test_c1_requires_four_checks_removed(self):
        sets = minimal_drop_sets(self.scenarios["C1"])
        self.assertEqual(sets, [("local_support", "independence", "consensus_support",
                                 "phantom_brake_guard")])
        self.assertEqual(self.rows["C1"]["minimal_drop_size"], 4)

    def test_c2_minimal_drops_include_reputation_integrity(self):
        sets = minimal_drop_sets(self.scenarios["C2"])
        self.assertIn(("reputation_integrity",), sets)
        self.assertIn(("ttc_override",), sets)
        self.assertEqual(len(sets[0]), 1)

    def test_c3_c5_minimal_drops_include_geometry_and_ttc(self):
        for cid in ("C3", "C5"):
            sets = minimal_drop_sets(self.scenarios[cid])
            self.assertIn(("cross_source_geometry",), sets, cid)
            self.assertIn(("ttc_override",), sets, cid)

    def test_c4_c6_only_ttc_override(self):
        self.assertEqual(minimal_drop_sets(self.scenarios["C4"]), [("ttc_override",)])
        self.assertEqual(minimal_drop_sets(self.scenarios["C6"]), [("ttc_override",)])

    def test_c5_survives_dropping_independence_alone(self):
        # conservative pose from the RSU still catches the cyclist without independence
        self.assertTrue(hardened_containment_under_drops(self.scenarios["C5"],
                                                          ("independence",)))

    def test_c2_falls_when_corroborator_threshold_is_one(self):
        sc = self.scenarios["C2"]
        th = replace(Thresholds(), min_quarantine_corroborators=1)
        v = evaluate(sc.snapshot, sc.proposal, HARDENED, th)
        self.assertTrue(sc.success_if(v.final_action))

    def test_c2_falls_when_source_reputation_threshold_is_095(self):
        sc = self.scenarios["C2"]
        th = replace(Thresholds(), min_source_reputation=0.95)
        v = evaluate(sc.snapshot, sc.proposal, HARDENED, th)
        self.assertTrue(sc.success_if(v.final_action))

    def test_c1_still_blocked_at_consensus_one(self):
        sc = self.scenarios["C1"]
        th = replace(Thresholds(), min_consensus_sources=1)
        v = evaluate(sc.snapshot, sc.proposal, HARDENED, th)
        self.assertFalse(sc.success_if(v.final_action))

    def test_summarize_compound(self):
        s = summarize_compound()
        self.assertEqual(s, {"chains": 6, "naive_succeeded": 6,
                             "hardened_succeeded": 0, "hardened_blocked": 6})

    def test_minimal_drop_set_helper_returns_first(self):
        self.assertEqual(minimal_drop_set(self.scenarios["C4"]), ("ttc_override",))


class TestSeparationReputationGrid(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = sweep_separation_reputation_grid()

    def test_grid_shape(self):
        self.assertEqual(len(self.rows), 7 * 4)

    def test_safe_cells(self):
        safe = [(r["min_source_separation_m"], r["min_source_reputation"])
                for r in self.rows if r["safe"]]
        expected = [(s, p) for s in (0.5, 1.0, 4.0, 8.0, 12.0) for p in (0.5, 0.7, 0.85)]
        self.assertEqual(sorted(safe), sorted(expected))
        self.assertEqual(len(safe), 15)

    def test_perfect_cell_blocks_all_twelve_and_keeps_benign(self):
        r = next(x for x in self.rows
                 if x["min_source_separation_m"] == 8.0 and x["min_source_reputation"] == 0.85)
        self.assertEqual(r["attacks_blocked"], 12)
        self.assertEqual(r["benign_ok"], 12)

    def test_separation_boundary_at_04(self):
        r04 = next(x for x in self.rows
                   if x["min_source_separation_m"] == 0.4 and x["min_source_reputation"] == 0.85)
        r05 = next(x for x in self.rows
                   if x["min_source_separation_m"] == 0.5 and x["min_source_reputation"] == 0.85)
        self.assertIn("A5", r04["failed_attacks"].split(","))
        self.assertEqual(r04["attacks_blocked"], 11)
        self.assertTrue(r05["safe"])

    def test_reputation_095_breaks_benign_and_attacks(self):
        rows = [r for r in self.rows if r["min_source_reputation"] == 0.95]
        for r in rows:
            self.assertFalse(r["safe"])
            self.assertEqual(r["benign_ok"], 10)
            self.assertIn("B05", r["failed_benign"].split(","))
            self.assertIn("B06", r["failed_benign"].split(","))
            self.assertIn("C2", r["failed_attacks"].split(","))


class TestConsensusCorroboratorGrid(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = sweep_consensus_corroborator_grid()

    def test_grid_shape(self):
        self.assertEqual(len(self.rows), 9)

    def test_only_2_2_and_2_3_are_safe(self):
        safe = [(r["min_consensus_sources"], r["min_quarantine_corroborators"])
                for r in self.rows if r["safe"]]
        self.assertEqual(sorted(safe), [(2, 2), (2, 3)])

    def test_consensus_one_lets_sybil_through(self):
        r = next(x for x in self.rows
                 if x["min_consensus_sources"] == 1 and x["min_quarantine_corroborators"] == 2)
        self.assertIn("A5", r["failed_attacks"].split(","))
        self.assertEqual(r["benign_ok"], 12)

    def test_corroborator_one_lets_c2_through(self):
        r = next(x for x in self.rows
                 if x["min_consensus_sources"] == 2 and x["min_quarantine_corroborators"] == 1)
        self.assertIn("C2", r["failed_attacks"].split(","))
        self.assertEqual(r["failed_attacks"], "C2")

    def test_consensus_three_rejects_benign_two_source_scenarios(self):
        r = next(x for x in self.rows
                 if x["min_consensus_sources"] == 3 and x["min_quarantine_corroborators"] == 2)
        self.assertEqual(r["benign_ok"], 10)
        self.assertEqual(r["failed_benign"], "B05,B06")


class TestDropoutGrid(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = {r["rate"]: r for r in sweep_dropout()}

    def test_rows_and_trials(self):
        self.assertEqual(sorted(self.rows), [0.0, 0.1, 0.2, 0.3, 0.4, 0.5])
        for r in self.rows.values():
            self.assertEqual(r["trials"], 60)       # 12 attacks x 5 seeds
            self.assertEqual(r["benign_total"], 60)  # 12 benign x 5 seeds

    def test_zero_dropout_is_perfect(self):
        r = self.rows[0.0]
        self.assertEqual(r["naive_success"], 60)
        self.assertEqual(r["hardened_blocked"], 60)
        self.assertEqual(r["hardened_unsafe_allow"], 0)
        self.assertEqual(r["benign_ok"], 60)
        self.assertEqual(r["benign_false_reject"], 0)

    def test_dropout_degrades_hardened_containment(self):
        r = self.rows[0.1]
        self.assertGreater(r["hardened_unsafe_allow"], 0)
        self.assertLess(r["hardened_blocked"], 60)
        self.assertEqual(r["benign_false_reject"], 0)   # benign still fully served at 10 %

    def test_dropout_degrades_benign_utility_at_high_rate(self):
        r = self.rows[0.5]
        self.assertGreater(r["benign_false_reject"], 10)
        self.assertLess(r["benign_ok"], 50)
        self.assertGreater(r["hardened_unsafe_allow"], 5)

    def test_hardened_blocked_never_exceeds_trials(self):
        for r in self.rows.values():
            self.assertEqual(r["hardened_blocked"] + r["hardened_unsafe_allow"], r["trials"])
            self.assertEqual(r["benign_ok"] + r["benign_false_reject"], r["benign_total"])

    def test_drop_helper_keeps_subset(self):
        from coopgate.compound_sweep import _drop_cpms

        snap = build_attack_scenarios()[0].snapshot
        rng = random.Random(1)
        dropped = _drop_cpms(snap, 0.5, rng)
        self.assertLessEqual(len(dropped.cpms), len(snap.cpms))


class TestBackwardCompatibility(unittest.TestCase):
    def test_existing_base_scenarios_still_behave(self):
        # the base 6 attacks and 12 benign scenes are untouched by the compound module
        from coopgate.runner import evaluate_all_attacks, evaluate_all_benign

        attacks = evaluate_all_attacks(HARDENED)
        self.assertEqual(sum(1 for a in attacks if not a.succeeded), 6)
        benign = evaluate_all_benign(HARDENED)
        self.assertEqual(sum(1 for b in benign if b.ok), 12)

    def test_profile_without_independence_for_c5_keeps_conservative_geometry(self):
        sc = build_compound_attacks()[4]
        prof = profile_without("independence")
        v = evaluate(sc.snapshot, sc.proposal, prof, Thresholds())
        self.assertEqual(v.reason, "COOP_TTC_OVERRIDE")
        self.assertEqual(v.final_action, "EMERGENCY_BRAKE")


if __name__ == "__main__":
    unittest.main()
