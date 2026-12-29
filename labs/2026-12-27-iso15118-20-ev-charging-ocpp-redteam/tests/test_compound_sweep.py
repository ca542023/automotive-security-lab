"""Unit tests for EV charging compound sweeps (evcharge/compound_sweep.py)."""

from __future__ import annotations

import unittest

from evcharge.compound_sweep import (
    multi_seed_fuzzer_curves,
    run_all_chains,
    run_chain,
    sweep_race_window,
)
from evcharge.constants import (
    ALL_VULNS,
    VULN_OCPP_PROFILE_FLOAT_OVERFLOW,
    VULN_OCPP_STOP_RACE_CONTINUATION,
    VULN_OCPP_UNAUTH_WS_IMPERSONATION,
    VULN_PNC_RELAY_UNBOUND,
    VULN_SDP_HIJACK_DOWNGRADE,
    VULN_SESSION_RESUME_REPLAY,
)


class TestChainedAttacks(unittest.TestCase):
    def test_all_chains_vulnerable_succeed_hardened_contained(self) -> None:
        chains = run_all_chains()
        self.assertEqual(len(chains), 6)
        self.assertEqual([c.chain_id for c in chains], ["C1", "C2", "C3", "C4", "C5", "C6"])
        for c in chains:
            self.assertTrue(c.vulnerable_succeeded, c.chain_id)
            self.assertGreaterEqual(len(c.vulnerable_vulns), 1, c.chain_id)
            self.assertTrue(c.hardened_contained, c.chain_id)
            self.assertEqual(c.hardened_vulns, (), c.chain_id)
            self.assertIsNotNone(c.hardened_first_block_code, c.chain_id)

    def test_chain_vuln_sets_and_first_blocks(self) -> None:
        c1 = run_chain("C1")
        self.assertEqual(set(c1.vulnerable_vulns),
                         {VULN_SDP_HIJACK_DOWNGRADE, VULN_PNC_RELAY_UNBOUND})
        self.assertEqual(c1.hardened_first_block_code, "SDP_TLS_REQUIRED")
        self.assertEqual(c1.hardened_blocks, 5)
        self.assertIn("power=200.0kW", c1.vulnerable_impact)

        c2 = run_chain("C2")
        self.assertEqual(set(c2.vulnerable_vulns),
                         {VULN_PNC_RELAY_UNBOUND, VULN_SESSION_RESUME_REPLAY})
        self.assertEqual(c2.hardened_first_block_code, "PNC_CONTEXT_BINDING_REQUIRED")

        c3 = run_chain("C3")
        self.assertEqual(set(c3.vulnerable_vulns), {VULN_OCPP_UNAUTH_WS_IMPERSONATION})
        self.assertEqual(c3.hardened_first_block_code, "WS_401_UNAUTHORIZED")
        self.assertIn("firmware_write=True", c3.vulnerable_impact)

        c4 = run_chain("C4")
        self.assertEqual(set(c4.vulnerable_vulns),
                         {VULN_OCPP_UNAUTH_WS_IMPERSONATION, VULN_OCPP_PROFILE_FLOAT_OVERFLOW})
        self.assertEqual(c4.hardened_first_block_code, "WS_401_UNAUTHORIZED")
        self.assertIn("restart_failures=1", c4.vulnerable_impact)

        c5 = run_chain("C5")
        self.assertEqual(set(c5.vulnerable_vulns),
                         {VULN_OCPP_UNAUTH_WS_IMPERSONATION, VULN_OCPP_STOP_RACE_CONTINUATION})
        self.assertEqual(c5.hardened_first_block_code, "WS_401_UNAUTHORIZED")
        self.assertIn("restarts_after_stop=2", c5.vulnerable_impact)

        # C6: authenticated WS passes, but the finite-limit guard still blocks the PDoS
        c6 = run_chain("C6")
        self.assertEqual(set(c6.vulnerable_vulns), {VULN_OCPP_PROFILE_FLOAT_OVERFLOW})
        self.assertEqual(c6.hardened_first_block_label, "profile_float")
        self.assertEqual(c6.hardened_first_block_code, "PROFILE_REJECTED")
        self.assertEqual(c6.hardened_blocks, 1)
        self.assertEqual(c6.hardened_total, 3)

    def test_unknown_chain_raises(self) -> None:
        with self.assertRaises(KeyError):
            run_chain("C99")


class TestRaceWindowSweep(unittest.TestCase):
    def test_race_window_rows_and_boundary(self) -> None:
        rows = sweep_race_window()
        self.assertEqual(len(rows), 55)  # 5 settle windows × 11 delays
        self.assertEqual(sorted({r.settle_ms for r in rows}), [50, 100, 250, 500, 1000])
        for r in rows:
            self.assertEqual(r.window_open, r.delay_ms < r.settle_ms)
            # vulnerable restarts iff the event arrives inside the stop settle window
            self.assertEqual(r.vulnerable_bcb_restarted, r.window_open)
            self.assertEqual(r.vulnerable_auth_restarted, r.window_open)
            # hardened stop latch blocks both vectors at every delay
            self.assertFalse(r.hardened_bcb_restarted)
            self.assertFalse(r.hardened_auth_restarted)
            self.assertEqual(r.hardened_bcb_code, "STOP_LATCHED")
            self.assertEqual(r.hardened_auth_code, "STOP_LATCHED")

    def test_race_window_counts(self) -> None:
        rows = sweep_race_window()
        self.assertEqual(sum(1 for r in rows if r.window_open), 30)
        self.assertEqual(sum(1 for r in rows if r.vulnerable_bcb_restarted), 30)
        by = {r.settle_ms: [x for x in rows if x.settle_ms == r.settle_ms] for r in rows}
        self.assertEqual(sum(x.vulnerable_bcb_restarted for x in by[250]), 6)
        self.assertEqual(sum(x.vulnerable_bcb_restarted for x in by[1000]), 10)


class TestFuzzerCurves(unittest.TestCase):
    def test_fuzzer_curves(self) -> None:
        c = multi_seed_fuzzer_curves(seeds=range(10), budget=300, checkpoints=(16, 100, 300))
        self.assertEqual(c["stateful_probes"], 16)
        self.assertEqual(c["stateful_probes_to_full"], 15)
        self.assertEqual(c["stateful_first_probe"], {
            VULN_SDP_HIJACK_DOWNGRADE: 1,
            VULN_PNC_RELAY_UNBOUND: 4,
            VULN_SESSION_RESUME_REPLAY: 7,
            VULN_OCPP_UNAUTH_WS_IMPERSONATION: 9,
            VULN_OCPP_STOP_RACE_CONTINUATION: 12,
            VULN_OCPP_PROFILE_FLOAT_OVERFLOW: 15,
        })
        self.assertEqual([(x["probes"], x["vulns"]) for x in c["stateful_curve"][:6]],
                         [(1, 1), (4, 2), (7, 3), (9, 4), (12, 5), (15, 6)])
        self.assertTrue(all(x["probes"] <= 16 for x in c["stateful_curve"]))

        curve = c["random_curve"]
        self.assertEqual([r["budget"] for r in curve], [16, 100, 300])
        # random coverage is non-decreasing and far below stateful at every budget
        means = [r["mean_vulns"] for r in curve]
        self.assertEqual(means, sorted(means))
        self.assertLess(means[-1], 3.0)
        self.assertLess(means[-1] * 2, 6)
        # SDP downgrade is the only flaw the blind fuzzer reliably finds; stateful-only flaws stay 0
        last = curve[-1]
        self.assertGreater(last["detection_rate"][VULN_SDP_HIJACK_DOWNGRADE], 0.9)
        self.assertEqual(last["detection_rate"][VULN_PNC_RELAY_UNBOUND], 0.0)
        self.assertEqual(last["detection_rate"][VULN_SESSION_RESUME_REPLAY], 0.0)
        self.assertEqual(last["detection_rate"][VULN_OCPP_PROFILE_FLOAT_OVERFLOW], 0.0)
        self.assertEqual(len(c["random_seed_rows"]), 10)
        self.assertEqual(set(c["random_seed_rows"][0]["first_probe"]), set(ALL_VULNS))
        self.assertIsNotNone(c["random_mean_first_probe_when_found"][VULN_SDP_HIJACK_DOWNGRADE])
        self.assertLess(c["random_mean_at_budget"], 2.0)


if __name__ == "__main__":
    unittest.main()
