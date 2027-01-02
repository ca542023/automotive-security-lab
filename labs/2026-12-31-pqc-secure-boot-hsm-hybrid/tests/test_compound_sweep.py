"""Unit tests for compound multi-step chains C1–C6 and grids of the secure-boot lab."""

from __future__ import annotations

import unittest

from sboot import constants as C
from sboot.attacks import run_attack_suite, run_benign_suite
from sboot.compound_sweep import (
    grid_accel_image,
    grid_dos_burst_budget,
    grid_hbs_size_verify,
    run_all_chains,
    run_all_compound_sweeps,
    run_chain,
)


class TestCompoundChains(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.chains = {c.chain_id: c for c in run_all_chains()}

    def test_six_chains_all_vulnerable_succeed_hardened_blocked(self):
        self.assertEqual(list(self.chains), ["C1", "C2", "C3", "C4", "C5", "C6"])
        for cid, ch in self.chains.items():
            self.assertTrue(ch.vulnerable_succeeded, cid)
            self.assertTrue(ch.hardened_blocked, cid)
            self.assertFalse(
                any(s.result.booted for s in ch.hardened_steps) if cid in ("C1", "C2", "C4", "C6")
                else False, cid)

    def test_c1_downgrade_then_unsigned_tail(self):
        c = self.chains["C1"]
        self.assertEqual(len(c.vulnerable_steps), 2)
        self.assertEqual(c.vulnerable_steps[0].result.suite, C.SUITE_CLASSICAL)
        self.assertEqual(c.vulnerable_steps[1].result.booted_image_len
                         - c.vulnerable_steps[1].result.declared_image_size, 512)
        self.assertEqual(len(c.hardened_steps), 1)
        self.assertEqual(c.hardened_steps[0].result.reason, C.REASON_SUITE_DOWNGRADE)

    def test_c2_rollback_then_fallback_below_floor(self):
        c = self.chains["C2"]
        self.assertEqual(c.vulnerable_steps[1].result.svn, 11)
        self.assertEqual(c.metrics["vulnerable"]["otp_floor"], 13)
        self.assertEqual(c.vulnerable_steps[1].result.slot, 0)
        self.assertEqual(c.hardened_steps[0].result.reason, C.REASON_ANTI_ROLLBACK)

    def test_c3_verify_flood_then_unbound_manifest(self):
        c = self.chains["C3"]
        v1, v2 = c.vulnerable_steps
        self.assertGreater(v1.result.elapsed_ms, C.BOOT_BUDGET_MS)
        self.assertEqual(v1.result.reason, C.REASON_BOOT_BUDGET)
        self.assertTrue(c.metrics["vulnerable"]["dos_hit"])
        self.assertEqual(v2.result.attempts, 2)
        self.assertEqual(v2.result.slot, 1)
        self.assertTrue(v2.result.booted)
        h1 = c.hardened_steps[0]
        self.assertEqual(h1.result.attempts, 1)
        self.assertEqual(h1.result.reason, C.REASON_CLASSICAL_SIG_INVALID)
        self.assertLess(h1.result.elapsed_ms, 5.0)
        self.assertFalse(c.metrics["hardened"]["dos_hit"])

    def test_c4_hbs_reuse_forged_rollback(self):
        c = self.chains["C4"]
        self.assertEqual(c.vulnerable_steps[1].result.svn, 10)
        self.assertEqual(c.vulnerable_steps[1].result.suite, C.SUITE_HBS_LMS)
        self.assertEqual(c.metrics["vulnerable"]["otp_floor"], 12)
        self.assertEqual(c.hardened_steps[0].result.reason, C.REASON_HBS_INDEX_REUSED)

    def test_c5_manifest_dos_then_tail(self):
        c = self.chains["C5"]
        self.assertTrue(c.metrics["vulnerable"]["dos_hit"])
        self.assertEqual(c.metrics["vulnerable"]["tail_bytes"], 512)
        self.assertEqual(c.hardened_steps[0].result.reason, C.REASON_MANIFEST_TOO_LARGE)
        self.assertEqual(c.hardened_steps[1].result.reason, C.REASON_MANIFEST_LENGTH_MISMATCH)

    def test_c6_classical_rollback_fallback_triple(self):
        c = self.chains["C6"]
        self.assertEqual(c.vulnerable_steps[1].result.suite, C.SUITE_CLASSICAL)
        self.assertEqual(c.vulnerable_steps[1].result.svn, 11)
        self.assertEqual(c.metrics["vulnerable"]["fallback_suite"], "CLASSICAL")
        self.assertEqual(c.hardened_steps[0].result.reason, C.REASON_SUITE_DOWNGRADE)

    def test_run_chain_unknown_raises(self):
        with self.assertRaises(KeyError):
            run_chain("C9")

    def test_existing_attack_and_benign_suites_regression(self):
        outcomes = run_attack_suite()
        self.assertEqual(len(outcomes), 8)
        self.assertTrue(all(o.vulnerable_succeeded for o in outcomes))
        self.assertTrue(all(o.hardened_blocked for o in outcomes))
        benign = run_benign_suite()
        self.assertEqual(len(benign), 8)
        self.assertTrue(all(ok for _b, _r, ok in benign))


class TestGrids(unittest.TestCase):
    def test_grid_accel_image_shape_and_trends(self):
        rows = grid_accel_image()
        self.assertEqual(len(rows), 70)
        d44 = [r for r in rows if r["suite"] == C.SUITE_NAMES[C.SUITE_HYBRID_D44]]
        # more acceleration shrinks total latency at a fixed size
        f1 = next(r for r in d44 if r["factor"] == 1 and r["image_kib"] == 1536)
        f64 = next(r for r in d44 if r["factor"] == 64 and r["image_kib"] == 1536)
        self.assertGreater(f1["total_ms"], C.BOOT_BUDGET_MS)
        self.assertLess(f64["total_ms"], C.BOOT_BUDGET_MS)
        # x64 acceleration fits even a 4 MiB D44 image inside 100 ms
        big = next(r for r in d44 if r["factor"] == 64 and r["image_kib"] == 4096)
        self.assertTrue(big["within_100ms"])
        # max_image_mib grows with acceleration
        m1 = next(r for r in d44 if r["factor"] == 1 and r["image_kib"] == 64)["max_image_mib_100ms"]
        m64 = next(r for r in d44 if r["factor"] == 64 and r["image_kib"] == 64)["max_image_mib_100ms"]
        self.assertGreater(m64, m1)

    def test_grid_dos_burst_budget(self):
        rows = grid_dos_burst_budget()
        self.assertEqual(len(rows), 40)
        at100 = {(r["profile"], r["retries"]): r for r in rows if r["budget_ms"] == 100}
        self.assertFalse(at100[("VULNERABLE", 4)]["exceeds_budget"])
        self.assertEqual(at100[("VULNERABLE", 4)]["elapsed_ms"], 82.2)
        self.assertTrue(at100[("VULNERABLE", 6)]["exceeds_budget"])
        self.assertEqual(at100[("VULNERABLE", 6)]["reason"], C.REASON_BOOT_BUDGET)
        self.assertEqual(at100[("VULNERABLE", 6)]["elapsed_ms"], 123.3)
        self.assertTrue(at100[("VULNERABLE", 8)]["exceeds_budget"])
        for k in (1, 2, 4, 6, 8):
            r = at100[("HARDENED", k)]
            self.assertEqual(r["attempts"], 1)
            self.assertEqual(r["verify_attempts"], 1)
            self.assertEqual(r["elapsed_ms"], 2.05)
            self.assertEqual(r["reason"], C.REASON_CLASSICAL_SIG_INVALID)
            self.assertTrue(r["within_budget"])
        # smaller budget flips retry-2 vulnerable into budget exceeded (41.1 ms > 30)
        at30 = {(r["profile"], r["retries"]): r for r in rows if r["budget_ms"] == 30}
        self.assertTrue(at30[("VULNERABLE", 2)]["exceeds_budget"])
        self.assertTrue(at30[("HARDENED", 2)]["within_budget"])

    def test_grid_hbs_size_verify(self):
        rows = grid_hbs_size_verify()
        self.assertEqual(len(rows), 30)
        hw = {(r["height"], r["w"]): r for r in rows if r["engine"] == "HSM_SHA_ECC"}
        self.assertEqual(hw[(10, 8)]["sig_bytes"], 1452)
        self.assertAlmostEqual(hw[(10, 8)]["verify_ms"], 1.264, places=3)
        self.assertTrue(hw[(10, 8)]["within_100ms_64k"])
        self.assertNotIn((10, 16), {})
        self.assertGreater(hw[(10, 16)]["verify_ms"], 100.0)
        self.assertFalse(hw[(10, 16)]["within_100ms_64k"])
        # higher Winternitz w -> smaller signature but more chain hashing
        self.assertLess(hw[(20, 8)]["sig_bytes"], hw[(20, 4)]["sig_bytes"])
        self.assertGreater(hw[(20, 8)]["verify_ms"], hw[(20, 4)]["verify_ms"])
        # every LMS parameter set in the grid still fits the 8 KiB header bound
        self.assertTrue(all(r["fits_8k_header"] for r in rows))
        self.assertEqual(hw[(20, 8)]["hash_calls"], 4355)

    def test_run_all_compound_sweeps(self):
        out = run_all_compound_sweeps()
        self.assertEqual(set(out), {"chains", "grid_accel_image",
                                    "grid_dos_burst_budget", "grid_hbs_size_verify"})
        self.assertEqual(len(out["chains"]), 6)
        total_rows = (len(out["grid_accel_image"]) + len(out["grid_dos_burst_budget"])
                      + len(out["grid_hbs_size_verify"]))
        self.assertEqual(total_rows, 140)


if __name__ == "__main__":
    unittest.main()
