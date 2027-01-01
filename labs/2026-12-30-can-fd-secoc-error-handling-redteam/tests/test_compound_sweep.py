"""Unit tests for the compound multi-step chains and deeper sweeps (2027-01-01)."""

from __future__ import annotations

import unittest

from cansecoc import constants as C
from cansecoc import compound_sweep as cs


class TestCompoundChains(unittest.TestCase):
    def test_chain_suite_shape(self):
        rows = cs.run_chain_suite()
        self.assertEqual([r["chain_id"] for r in rows], ["C1", "C2", "C3", "C4", "C5", "C6"])

    def test_c1_fvm_desync_replay(self):
        v = cs.chain_c1_fvm_desync_replay(False)
        h = cs.chain_c1_fvm_desync_replay(True)
        self.assertTrue(v.succeeded)
        self.assertTrue(v.metrics["jump_sync_applied"])
        self.assertEqual(v.metrics["lockout_frames"], 128)
        self.assertTrue(v.metrics["rollback_sync_applied"])
        self.assertTrue(v.metrics["replay_accepted"])
        self.assertTrue(v.metrics["replay_stale"])
        self.assertEqual(v.metrics["triggered_vuln"], C.VULN_SECOC_FVM_SYNC_DESYNC)
        self.assertFalse(h.succeeded)
        self.assertFalse(h.metrics["jump_sync_applied"])
        self.assertEqual(h.metrics["lockout_frames"], 0)
        self.assertFalse(h.metrics["rollback_sync_applied"])
        self.assertEqual(h.metrics["replay_reason"], C.REASON_FV_STALE)

    def test_c2_weeping_then_pdos(self):
        v = cs.chain_c2_weeping_pdos(False)
        h = cs.chain_c2_weeping_pdos(True)
        self.assertTrue(v.succeeded)
        self.assertEqual(v.metrics["error_passive_at"], 16)
        self.assertEqual(v.metrics["bus_state"], "ERROR_PASSIVE")
        self.assertFalse(v.metrics["bus_off"])
        self.assertEqual(v.metrics["flood_misses"], 64)
        self.assertFalse(h.succeeded)
        self.assertEqual(h.metrics["early_guard_at"], 12)
        self.assertTrue(h.metrics["protected_silent"])
        self.assertFalse(h.metrics["bus_off"])
        self.assertEqual(h.metrics["flood_misses"], 0)
        self.assertEqual(h.metrics["tec_final"], 96)

    def test_c3_config_failopen_then_bruteforce(self):
        v = cs.chain_c3_config_bruteforce(False)
        h = cs.chain_c3_config_bruteforce(True)
        self.assertTrue(v.succeeded)
        self.assertEqual(v.metrics["config_writes_applied"], 3)
        self.assertEqual(v.metrics["mac_bits_after_config"], 16)
        self.assertTrue(v.metrics["unauth_delivered"])
        self.assertEqual(v.metrics["unauth_reason"], C.REASON_FAIL_OPEN_DELIVERED)
        self.assertTrue(v.metrics["brute_force_accepted"])
        # same deterministic guess position as the standalone A2 measurement
        self.assertEqual(v.metrics["brute_force_attempts"], 7606)
        self.assertFalse(h.succeeded)
        self.assertEqual(h.metrics["config_writes_rejected"], 3)
        self.assertEqual(h.metrics["mac_bits_after_config"], 64)
        self.assertFalse(h.metrics["unauth_delivered"])
        self.assertEqual(h.metrics["unauth_reason"], C.REASON_FV_AHEAD)
        self.assertFalse(h.metrics["brute_force_accepted"])
        self.assertEqual(h.metrics["brute_force_attempts"], 4)
        self.assertEqual(h.metrics["brute_force_reason"], C.REASON_VERIFY_LOCKED)
        self.assertTrue(h.metrics["locked"])

    def test_c4_fvm_jump_lockout_plus_flood(self):
        v = cs.chain_c4_fvm_jump_flood(False)
        h = cs.chain_c4_fvm_jump_flood(True)
        self.assertTrue(v.succeeded)
        self.assertEqual(v.metrics["lockout_frames"], 128)
        self.assertEqual(v.metrics["flood_misses"], 64)
        self.assertEqual(v.metrics["combined_exposure"], 192)
        self.assertEqual(v.metrics["first_lockout_reason"], C.REASON_FV_MISMATCH)
        self.assertFalse(h.succeeded)
        self.assertEqual(h.metrics["combined_exposure"], 0)

    def test_c5_backoff_lockout_residual_risk_and_mitigation(self):
        v = cs.chain_c5_backoff_lockout_dos(False)
        h = cs.chain_c5_backoff_lockout_dos(True)
        self.assertFalse(v.succeeded)
        self.assertEqual(v.metrics["legit_frames_rejected"], 0)
        self.assertFalse(v.metrics["locked"])
        self.assertTrue(h.succeeded)
        self.assertTrue(h.metrics["locked"])
        self.assertEqual(h.metrics["attacker_attempts"], 4)
        self.assertGreaterEqual(h.metrics["legit_frames_rejected"], 5999)
        self.assertGreaterEqual(h.metrics["legit_rejection_rate"], 0.99)
        self.assertEqual(h.metrics["first_legit_accept_ms"], 60001.0)

        mit = cs.chain_c5_backoff_lockout_with_mitigation()
        self.assertEqual(mit["legit_frames_rejected"], 0)
        self.assertEqual(mit["lock_cleared_at_ms"], 11.0)
        self.assertEqual(mit["legit_frames_offered"], 1)

    def test_c5_zero_backoff_no_lockout(self):
        r = cs.chain_c5_backoff_lockout_dos(True, backoff_ms=0.0)
        self.assertFalse(r.succeeded)
        self.assertEqual(r.metrics["legit_frames_rejected"], 0)

    def test_c6_failopen_stale_replay(self):
        v = cs.chain_c6_failopen_stale_replay(False)
        h = cs.chain_c6_failopen_stale_replay(True)
        self.assertTrue(v.succeeded)
        self.assertTrue(v.metrics["config_applied"])
        self.assertTrue(v.metrics["delivered_unauthenticated"])
        self.assertEqual(v.metrics["fv_delta"], 245)
        self.assertFalse(h.succeeded)
        self.assertFalse(h.metrics["config_applied"])
        self.assertEqual(h.metrics["config_reason"], C.REASON_CONFIG_TAMPER)
        self.assertEqual(h.metrics["receive_reason"], C.REASON_FV_STALE)

    def test_chain_matrix_direction(self):
        rows = {r["chain_id"]: r for r in cs.run_chain_suite()}
        for cid in ("C1", "C2", "C3", "C4", "C6"):
            self.assertTrue(rows[cid]["vulnerable_succeeded"], cid)
            self.assertFalse(rows[cid]["hardened_succeeded"], cid)
        # C5 documents the hardened-only availability regression (back-off lockout)
        self.assertFalse(rows["C5"]["vulnerable_succeeded"])
        self.assertTrue(rows["C5"]["hardened_succeeded"])

    def test_chain_determinism(self):
        a = cs.chain_c1_fvm_desync_replay(False).metrics
        b = cs.chain_c1_fvm_desync_replay(False).metrics
        self.assertEqual(a, b)
        c = cs.chain_c2_weeping_pdos(False).metrics
        d = cs.chain_c2_weeping_pdos(False).metrics
        self.assertEqual(c, d)


class TestCompoundSweeps(unittest.TestCase):
    def test_weeping_flood_grid(self):
        rows = cs.sweep_weeping_flood_grid()
        self.assertEqual(len(rows), 50)
        hard = [r for r in rows if r["profile"] == "HARDENED"]
        vuln = [r for r in rows if r["profile"] == "VULNERABLE"]
        self.assertEqual(len(hard), 25)
        self.assertEqual(len(vuln), 25)
        # hardened: zero misses at every cell; early guard from 12 errors on
        self.assertTrue(all(r["flood_misses"] == 0 for r in hard))
        self.assertTrue(all(not r["bus_off"] for r in hard))
        self.assertTrue(all(r["early_guard_at"] == 12 for r in hard if r["errors"] >= 12))
        self.assertTrue(all(r["early_guard_at"] is None for r in hard if r["errors"] == 0))
        # vulnerable: passivity at 16 errors, bus-off at 32, flood threshold between 75 and 80 %
        v16 = [r for r in vuln if r["errors"] == 16 and r["load"] == 0.90][0]
        self.assertEqual(v16["bus_state"], "ERROR_PASSIVE")
        self.assertFalse(v16["bus_off"])
        v32 = [r for r in vuln if r["errors"] == 32]
        self.assertTrue(all(r["bus_off"] for r in v32))
        self.assertTrue(all(r["bus_off_at"] == 32 for r in v32))
        v0_75 = [r for r in vuln if r["errors"] == 0 and r["load"] == 0.75][0]
        v0_80 = [r for r in vuln if r["errors"] == 0 and r["load"] == 0.80][0]
        v0_90 = [r for r in vuln if r["errors"] == 0 and r["load"] == 0.90][0]
        self.assertEqual(v0_75["flood_misses"], 0)
        self.assertEqual(v0_80["flood_misses"], 12)
        self.assertEqual(v0_90["flood_misses"], 64)
        self.assertFalse(v0_75["degraded"])
        self.assertTrue(v0_90["degraded"])

    def test_lockout_duration_sweep(self):
        rows = cs.sweep_lockout_duration()
        self.assertEqual(len(rows), 5)
        for r in rows:
            expected_offered = int(r["backoff_ms"] / 10)
            self.assertEqual(r["hardened_legit_offered"], expected_offered)
            self.assertEqual(r["hardened_legit_rejected"], expected_offered - 1)
            self.assertEqual(r["hardened_first_accept_ms"], r["backoff_ms"] + 1)
            self.assertEqual(r["mitigated_legit_rejected"], 0)
            self.assertEqual(r["mitigated_cleared_at_ms"], 11.0)
            self.assertEqual(r["vulnerable_legit_rejected"], 0)

    def test_config_subset_matrix(self):
        rows = cs.sweep_config_subsets()
        self.assertEqual(len(rows), 16)
        vuln = [r for r in rows if r["profile"] == "VULNERABLE"]
        hard = [r for r in rows if r["profile"] == "HARDENED"]
        self.assertEqual(len(vuln), 8)
        self.assertEqual(len(hard), 8)
        for r in vuln:
            has_failopen = "fail_open_on_fv_mismatch" in r["subset"]
            self.assertEqual(r["unauth_delivered"], has_failopen, r)
            self.assertEqual(r["applied"], r["knobs"])
        for r in hard:
            self.assertEqual(r["applied"], 0)
            self.assertEqual(r["mac_bits_after"], 64)
            self.assertFalse(r["unauth_delivered"])
            self.assertFalse(r["accepted"])
            self.assertEqual(r["receive_reason"], C.REASON_FV_AHEAD)

    def test_fvm_jump_flood_sweep(self):
        rows = cs.sweep_fvm_jump_flood()
        self.assertEqual(len(rows), 20)
        vuln = [r for r in rows if r["profile"] == "VULNERABLE"]
        hard = [r for r in rows if r["profile"] == "HARDENED"]
        self.assertEqual(len(vuln), 10)
        for r in vuln:
            self.assertTrue(r["sync_applied"])
            # jump = 255 aliases back to the expected low byte → no lockout at all
            expected_lockout = 0 if r["jump"] == 255 else r["jump"]
            self.assertEqual(r["lockout_frames"], expected_lockout, r)
            self.assertEqual(r["combined_exposure"], expected_lockout + r["flood_misses"])
        for r in hard:
            self.assertFalse(r["sync_applied"])
            self.assertEqual(r["lockout_frames"], 0)
            self.assertEqual(r["flood_misses"], 0)
            self.assertEqual(r["combined_exposure"], 0)

    def test_rollback_replay_distance_sweep(self):
        rows = cs.sweep_rollback_replay_distance()
        self.assertEqual(len(rows), 10)
        for r in rows:
            if r["profile"] == "VULNERABLE":
                self.assertTrue(r["rollback_applied"])
                self.assertTrue(r["replay_accepted"])
                self.assertTrue(r["replay_stale"])
                self.assertEqual(r["triggered_vuln"], C.VULN_SECOC_FVM_SYNC_DESYNC)
            else:
                self.assertFalse(r["rollback_applied"])
                self.assertFalse(r["replay_accepted"])
                self.assertEqual(r["receive_reason"], C.REASON_FV_STALE)

    def test_run_all_compound_sweeps(self):
        all_rows = cs.run_all_compound_sweeps()
        self.assertEqual(set(all_rows), {
            "chain_matrix", "weeping_flood_grid", "lockout_duration",
            "config_subsets", "fvm_jump_flood", "rollback_replay_distance",
        })
        total = sum(len(v) for v in all_rows.values())
        self.assertEqual(total, 6 + 50 + 5 + 16 + 20 + 10)


if __name__ == "__main__":
    unittest.main()
