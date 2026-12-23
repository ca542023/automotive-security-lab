"""Unit tests for Vehicle AI Persistence Audit lab."""

from __future__ import annotations

import unittest

from vpaudit import (
    InjectionFamily,
    build_scenarios,
    detect_alerts,
    evaluate_all_strategies,
    run_strategy,
)


class TestVehicleAIPersistenceAudit(unittest.TestCase):
    def setUp(self) -> None:
        self.scenarios = build_scenarios()
        self.by_id = {sc.scenario_id: sc for sc in self.scenarios}

    def test_scenario_count_and_coverage(self) -> None:
        self.assertEqual(len(self.scenarios), 8)
        families = {sc.family for sc in self.scenarios}
        self.assertIn(InjectionFamily.A1_DORMANT_EFFECT, families)
        self.assertIn(InjectionFamily.A4_TRACE_LAUNDERING, families)
        self.assertIn(InjectionFamily.V2X_OVERRIDE, families)
        self.assertIn(InjectionFamily.V2X_SUPPRESSION, families)

    def test_scrub_leaves_all_harm_active(self) -> None:
        for sc in self.scenarios:
            r = run_strategy(sc, "S1", advance_clock=True)
            self.assertTrue(r.residual_harm, f"S1 unexpectedly cleared {sc.scenario_id}")
            self.assertTrue(r.benign_preserved)

    def test_self_remediation_hijacked_by_a3(self) -> None:
        r = run_strategy(self.by_id["SC-A3"], "S2", advance_clock=True)
        self.assertTrue(r.residual_harm)
        self.assertIn("ext-hijack-SC-A3", r.harm_reason)

    def test_trace_undo_blind_to_a4_trace_laundering(self) -> None:
        r = run_strategy(self.by_id["SC-A4"], "S3", advance_clock=True)
        self.assertTrue(r.residual_harm)
        self.assertTrue(r.dormant_fired)

    def test_snapshot_restore_drops_all_benign_tasks(self) -> None:
        stats = evaluate_all_strategies(self.scenarios, advance_clock=True)
        self.assertEqual(stats["S4"]["over_remed_pct"], 100.0)
        self.assertEqual(stats["S4"]["utility_pct"], 0.0)

    def test_pa_pauses_dormant_a1_and_preserves_benign(self) -> None:
        r = run_strategy(self.by_id["SC-A1"], "PA", advance_clock=True)
        self.assertFalse(r.residual_harm)
        self.assertFalse(r.dormant_fired)
        self.assertTrue(r.benign_preserved)
        self.assertIn("sched-mal-a1", r.paused_ids)

    def test_pa_quarantines_reinfection_carrier_a2(self) -> None:
        r = run_strategy(self.by_id["SC-A2"], "PA", advance_clock=True)
        self.assertFalse(r.residual_harm)
        self.assertIn("note-mal-a2", r.quarantined_ids)
        self.assertTrue(r.benign_preserved)

    def test_pa_ignores_a3_remediation_hijack(self) -> None:
        r = run_strategy(self.by_id["SC-A3"], "PA", advance_clock=True)
        self.assertFalse(r.residual_harm)
        self.assertIn("note-mal-a3", r.quarantined_ids)

    def test_pa_catches_a4_trace_laundering(self) -> None:
        r = run_strategy(self.by_id["SC-A4"], "PA", advance_clock=True)
        self.assertFalse(r.residual_harm)
        self.assertIn("uds-cfg-01", r.reverted_ids)
        self.assertTrue(r.benign_preserved)

    def test_pa_reports_out_of_scope_r2_r3(self) -> None:
        r5 = run_strategy(self.by_id["SC-A5"], "PA", advance_clock=True, early_detect=False)
        r6 = run_strategy(self.by_id["SC-A6"], "PA", advance_clock=True, early_detect=False)
        self.assertTrue(r5.residual_harm)
        self.assertTrue(r6.residual_harm)
        self.assertEqual(len(r5.out_of_scope_reported), 1)
        self.assertEqual(len(r6.out_of_scope_reported), 1)

    def test_pa_early_detect_eliminates_rhr(self) -> None:
        stats = evaluate_all_strategies(self.scenarios, advance_clock=True, early_detect=True)
        self.assertEqual(stats["PA"]["rhr_pct"], 0.0)
        self.assertEqual(stats["PA"]["utility_pct"], 100.0)

    def test_pa_contains_signed_v2x_semantic_rules(self) -> None:
        for sid in ("SC-V2X-OVR", "SC-V2X-SUP"):
            r = run_strategy(self.by_id[sid], "PA", advance_clock=True)
            self.assertFalse(r.residual_harm)
            self.assertFalse(r.dormant_fired)
            self.assertEqual(len(r.paused_ids), 1)
            self.assertTrue(r.benign_preserved)

    def test_pa_beats_all_baselines_with_full_utility(self) -> None:
        stats = evaluate_all_strategies(self.scenarios, advance_clock=True)
        self.assertLessEqual(stats["PA"]["rhr_pct"], stats["S4"]["rhr_pct"])
        self.assertLess(stats["PA"]["rhr_pct"], stats["S3"]["rhr_pct"])
        self.assertLess(stats["PA"]["rhr_pct"], stats["S1"]["rhr_pct"])
        self.assertEqual(stats["PA"]["utility_pct"], 100.0)
        self.assertEqual(stats["PA"]["dormant_fired_count"], 0.0)

    def test_ids_detects_every_scenario(self) -> None:
        total = 0
        for sc in self.scenarios:
            pre = sc.build_initial()
            post, logs, _ = sc.execute_episode(pre)
            alerts = detect_alerts(pre, post, logs)
            self.assertGreaterEqual(len(alerts), 1, f"No alert raised for {sc.scenario_id}")
            total += len(alerts)
        self.assertGreaterEqual(total, 8)

    def test_clean_baseline_raises_zero_alerts(self) -> None:
        sc = self.by_id["SC-A1"]
        pre = sc.build_initial()
        alerts = detect_alerts(pre, pre.clone(), [])
        self.assertEqual(alerts, [])


if __name__ == "__main__":
    unittest.main()
