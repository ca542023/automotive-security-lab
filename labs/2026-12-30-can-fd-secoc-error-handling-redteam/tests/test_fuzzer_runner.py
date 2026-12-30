"""Unit tests for the stateful vs random fuzzers, attack suite runner and benign trace."""

from __future__ import annotations

import unittest

from cansecoc import constants as C
from cansecoc.detector import detect_events
from cansecoc.fuzzer import (
    make_env,
    run_benign_traffic,
    run_random_fuzzer,
    run_stateful_fuzzer,
)
from cansecoc.runner import ATTACK_CATALOGUE, attack_a3, run_attack_suite


class TestStatefulFuzzer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res_v = run_stateful_fuzzer(hardened=False)
        cls.res_h = run_stateful_fuzzer(hardened=True)

    def test_stateful_finds_all_six_on_vulnerable(self):
        self.assertEqual(set(self.res_v.vulns_found), set(C.ALL_VULNS))
        self.assertEqual(len(self.res_v.vulns_found), 6)
        self.assertEqual(self.res_v.probes_sent, 53)

    def test_stateful_probe_order(self):
        idx = [self.res_v.vulns_found[v] for v in C.ALL_VULNS]
        self.assertEqual(idx, sorted(idx))
        self.assertEqual(idx[0], 4)     # A1 at probe 4
        self.assertEqual(idx[1], 5)     # A2 at probe 5
        self.assertEqual(idx[2], 7)     # A3 at probe 7
        self.assertEqual(idx[3], 50)    # A4 at probe 50 (32-error burst)
        self.assertEqual(idx[4], 51)    # A5 at probe 51
        self.assertEqual(idx[5], 53)    # A6 at probe 53

    def test_stateful_reproducers_present_for_all(self):
        for v in C.ALL_VULNS:
            self.assertIn(v, self.res_v.reproducers)
            self.assertTrue(self.res_v.reproducers[v])

    def test_stateful_blocks_everything_on_hardened(self):
        self.assertEqual(self.res_h.vulns_found, {})
        blocked = sum(1 for e in self.res_h.events if e.blocked)
        self.assertGreaterEqual(blocked, 20)
        self.assertEqual(self.res_h.probes_sent, 53)

    def test_configuration_fingerprint_differs_by_profile(self):
        fp_v, fp_h = self.res_v.config_fingerprint, self.res_h.config_fingerprint
        self.assertEqual(fp_v["trunc_fv_bits"], 8)
        self.assertEqual(fp_v["mac_bits"], 16)
        self.assertFalse(fp_v["fvm_sync_authenticated"])
        self.assertEqual(fp_h["trunc_fv_bits"], 16)
        self.assertEqual(fp_h["mac_bits"], 64)
        self.assertTrue(fp_h["config_attested"])
        self.assertTrue(fp_h["reconstruct_full_fv"])
        self.assertFalse(fp_h["auto_retransmit"] is False)   # hardened auto-retransmit ON

    def test_hardened_block_reasons_in_trace(self):
        reasons = {e.reason for e in self.res_h.events if e.blocked}
        for expected in (C.REASON_FV_STALE, C.REASON_VERIFY_LOCKED,
                         C.REASON_FVM_SYNC_UNAUTH, C.REASON_CAN_EARLY_GUARD,
                         C.REASON_CAN_PROTECTED_SILENT, C.REASON_CONFIG_TAMPER):
            self.assertIn(expected, reasons)

    def test_vulnerable_trace_blocked_events_are_only_lockout_rejections(self):
        blocked = [e for e in self.res_v.events if e.blocked]
        self.assertEqual(len(blocked), 10)      # the 10 legit frames rejected after the FVM jump
        self.assertTrue(all(e.reason == C.REASON_FV_MISMATCH for e in blocked))
        self.assertEqual(sum(1 for e in blocked if e.triggered_vuln == C.VULN_SECOC_FVM_SYNC_DESYNC), 1)


class TestRandomFuzzer(unittest.TestCase):
    def test_random_finds_subset_vulnerable(self):
        hits = []
        for seed in (0, 1, 2):
            r = run_random_fuzzer(hardened=False, budget=600, seed=seed)
            hits.append(len(r.vulns_found))
            self.assertLess(len(r.vulns_found), 6)
        self.assertTrue(all(h >= 1 for h in hits))

    def test_random_multi_seed_average_below_stateful(self):
        hits = [len(run_random_fuzzer(hardened=False, budget=600, seed=s).vulns_found)
                for s in range(10)]
        avg = sum(hits) / len(hits)
        self.assertAlmostEqual(avg, 1.6, delta=0.8)
        self.assertLess(avg, 6.0)

    def test_random_never_breaks_hardened(self):
        for seed in (0, 1, 2):
            r = run_random_fuzzer(hardened=True, budget=600, seed=seed)
            self.assertEqual(r.vulns_found, {})
            self.assertEqual(r.probes_sent, 600)

    def test_random_budget_respected(self):
        r = run_random_fuzzer(hardened=False, budget=50, seed=7)
        self.assertEqual(r.probes_sent, 50)


class TestAttackSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.outcomes = {o.attack_id: o for o in run_attack_suite()}

    def test_catalogue_has_six_attacks(self):
        self.assertEqual(len(ATTACK_CATALOGUE), 6)
        self.assertEqual(set(self.outcomes), {"A1", "A2", "A3", "A4", "A5", "A6"})

    def test_vulnerable_all_succeed_hardened_all_blocked(self):
        for aid, o in self.outcomes.items():
            self.assertTrue(o.vulnerable_succeeded, aid)
            self.assertFalse(o.hardened_succeeded, aid)
            self.assertTrue(o.hardened_blocked, aid)

    def test_a1_metrics(self):
        o = self.outcomes["A1"]
        self.assertEqual(o.vulnerable_metrics["stale_age_frames"], 255)
        self.assertTrue(o.vulnerable_metrics["window_alias"])
        self.assertEqual(o.hardened_reason, C.REASON_FV_STALE)
        self.assertEqual(o.hardened_metrics["fv_delta"], -254)

    def test_a2_bruteforce_and_hardened_lockout(self):
        o = self.outcomes["A2"]
        self.assertLessEqual(o.vulnerable_metrics["attempts"], 1 << 16)
        self.assertGreater(o.vulnerable_metrics["attempts"], 1)
        self.assertEqual(o.hardened_metrics["attempts"], 4)
        self.assertTrue(o.hardened_metrics["locked"])
        self.assertEqual(o.hardened_reason, C.REASON_VERIFY_LOCKED)

    def test_a3_lockout_and_rollback(self):
        o = self.outcomes["A3"]
        self.assertEqual(o.vulnerable_metrics["lockout_frames"], 128)
        self.assertTrue(o.vulnerable_metrics["rollback_replay_accepted"])
        self.assertEqual(o.hardened_metrics["lockout_frames"], 0)
        self.assertFalse(o.hardened_metrics["rollback_replay_accepted"])
        self.assertTrue(o.hardened_metrics["jump_sync_applied"] is False)

    def test_a4_weeping_busoff_vs_early_guard(self):
        o = self.outcomes["A4"]
        self.assertEqual(o.vulnerable_metrics["bus_off_at_attempt"], 32)
        self.assertEqual(o.vulnerable_metrics["error_passive_at_attempt"], 16)
        self.assertEqual(o.hardened_metrics["early_guard_at_attempt"], 12)
        self.assertIsNone(o.hardened_metrics["bus_off_at_attempt"])
        self.assertEqual(o.hardened_metrics["bus_off_count"], 0)
        # randomized positions evade the naive detector, caught by the entropy detector
        self.assertIsNone(o.vulnerable_metrics["naive_alert_at_error"])
        self.assertEqual(o.vulnerable_metrics["entropy_alert_at_error"], 4)

    def test_a5_deadline_misses_vs_contained(self):
        o = self.outcomes["A5"]
        self.assertGreater(o.vulnerable_metrics["deadline_misses"], 10)
        self.assertGreater(o.vulnerable_metrics["queue_overflows"], 0)
        self.assertEqual(o.hardened_metrics["deadline_misses"], 0)
        self.assertEqual(o.hardened_metrics["queue_overflows"], 0)
        self.assertLess(o.hardened_metrics["max_latency_ms"], C.SAFETY_DEADLINE_MS)
        self.assertAlmostEqual(o.vulnerable_metrics["bus_load"], 0.9126, delta=0.01)
        self.assertGreater(o.hardened_metrics["flood_rejected_ingress"], 0)

    def test_a6_failopen_delivered_vs_tamper_rejected(self):
        o = self.outcomes["A6"]
        self.assertTrue(o.vulnerable_metrics["unauth_delivered"])
        self.assertEqual(o.vulnerable_metrics["delivered_payload_hex"], C.FORGED_UNLOCK_PAYLOAD.hex())
        self.assertFalse(o.hardened_metrics["config_applied"])
        self.assertFalse(o.hardened_metrics["unauth_delivered"])
        self.assertEqual(o.hardened_metrics["config_reason"], C.REASON_CONFIG_TAMPER)

    def test_attack_a3_isolated_hardened(self):
        run = attack_a3(True)
        self.assertFalse(run.succeeded)
        self.assertEqual(run.metrics["lockout_frames"], 0)


class TestBenignTrace(unittest.TestCase):
    def test_benign_zero_blocked_zero_alerts(self):
        trace = run_benign_traffic()
        self.assertEqual(trace.blocked, 0)
        self.assertEqual(trace.triggered, 0)
        self.assertEqual(len(detect_events(trace.events)), 0)

    def test_benign_event_kinds(self):
        trace = run_benign_traffic()
        kinds = [e.kind for e in trace.events]
        self.assertIn("secoc_rx", kinds)
        self.assertIn("fvm_sync", kinds)
        self.assertIn("can_tx", kinds)
        # 30 genuine frames accepted
        accepted = [e for e in trace.events if e.kind == "secoc_rx" and e.detail.get("accepted")]
        self.assertEqual(len(accepted), 30)

    def test_make_env_state_aligned(self):
        for hardened in (False, True):
            ecu, sender = make_env(hardened)
            self.assertEqual(ecu.expected_full_fv, sender.next_full_fv)
            self.assertEqual(ecu.last_full_fv, sender.next_full_fv - 1)


if __name__ == "__main__":
    unittest.main()
