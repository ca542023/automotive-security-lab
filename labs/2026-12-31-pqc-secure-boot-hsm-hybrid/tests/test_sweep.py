"""Unit tests for the parameter sweeps and benchmarks of the secure-boot lab."""

from __future__ import annotations

import unittest

from sboot import constants as C
from sboot.sweep import (
    attack_latency_table,
    benchmark_real_crypto,
    latency_model,
    sweep_accel_ratio,
    sweep_boot_budget_dos,
    sweep_chain_depth,
    sweep_counter_bits,
    sweep_hbs_parameters,
    sweep_image_size,
    sweep_manifest_suites,
    sweep_trial_policy,
    sweep_version_policy,
)


class TestLatencyModel(unittest.TestCase):
    def test_hash_dominates_for_large_image_on_hsm(self):
        r = latency_model(6042 * 1024, C.SUITE_HYBRID_D44, C.ENGINES["HSM_SHA_ECC"])
        self.assertGreater(r["hash_share"], 0.5)
        self.assertTrue(r["within_100ms"])
        self.assertFalse(r["within_30ms"])

    def test_small_image_hybrid_verify_dominates(self):
        r = latency_model(64 * 1024, C.SUITE_HYBRID_D44, C.ENGINES["HSM_SHA_ECC"])
        self.assertLess(r["hash_share"], 0.05)
        self.assertAlmostEqual(r["total_ms"], 14.648, places=2)

    def test_classical_is_cheaper_than_hybrid_and_hbs_model_is_cheapest(self):
        eng = C.ENGINES["HSM_SHA_ECC"]
        c = latency_model(64 * 1024, C.SUITE_CLASSICAL, eng)["total_ms"]
        h44 = latency_model(64 * 1024, C.SUITE_HYBRID_D44, eng)["total_ms"]
        h65 = latency_model(64 * 1024, C.SUITE_HYBRID_D65, eng)["total_ms"]
        hbs = latency_model(64 * 1024, C.SUITE_HBS_LMS, eng)["total_ms"]
        # modelled LMS H10/W8 verify (~4.3k SHA-256 compressions) is cheaper on an
        # accelerated hash than an ECDSA P-256 verify (2.0 ms) on this engine model
        self.assertLess(hbs, c)
        self.assertLess(c, h44)
        self.assertLess(h44, h65)

    def test_latency_model_rejects_unknown_suite(self):
        with self.assertRaises(ValueError):
            latency_model(1024, 0x99, C.ENGINES["HSM_SHA_ECC"])


class TestImageSizeSweep(unittest.TestCase):
    def test_row_count_and_monotonicity(self):
        rows = sweep_image_size()
        self.assertEqual(len(rows), 10 * 4 * 2)
        for ename in ("SW_NOACCEL", "HSM_SHA_ECC"):
            for suite in C.SUITE_NAMES.values():
                sub = [r for r in rows if r["engine"] == ename and r["suite"] == suite]
                totals = [r["total_ms"] for r in sub]
                self.assertEqual(totals, sorted(totals))

    def test_sw_noaccel_limits(self):
        rows = sweep_image_size(sizes_kib=(64, 1536), engines=("SW_NOACCEL",))
        h44_64 = next(r for r in rows if r["image_kib"] == 64
                      and r["suite"] == C.SUITE_NAMES[C.SUITE_HYBRID_D44])
        h44_1536 = next(r for r in rows if r["image_kib"] == 1536
                        and r["suite"] == C.SUITE_NAMES[C.SUITE_HYBRID_D44])
        self.assertTrue(h44_64["within_100ms"])
        self.assertAlmostEqual(h44_64["total_ms"], 53.411, places=2)
        self.assertFalse(h44_1536["within_100ms"])

    def test_nothing_fits_10ms_with_hybrid_at_64k(self):
        rows = sweep_image_size(sizes_kib=(64,), engines=("HSM_SHA_ECC",))
        h44 = next(r for r in rows if r["suite"] == C.SUITE_NAMES[C.SUITE_HYBRID_D44])
        c = next(r for r in rows if r["suite"] == C.SUITE_NAMES[C.SUITE_CLASSICAL])
        self.assertFalse(h44["within_10ms"])
        self.assertTrue(c["within_10ms"])


class TestAccelSweep(unittest.TestCase):
    def test_total_decreases_with_factor(self):
        rows = [r for r in sweep_accel_ratio() if r["suite"].endswith("ML-DSA-44")]
        totals = [r["total_ms"] for r in rows]
        self.assertEqual(totals, sorted(totals, reverse=True))
        self.assertEqual(len(rows), 7)

    def test_crossing_points(self):
        rows = {r["factor"]: r for r in sweep_accel_ratio()
                if r["suite"].endswith("ML-DSA-44")}
        self.assertFalse(rows[1]["within_100ms"])
        self.assertTrue(rows[2]["within_100ms"])
        self.assertTrue(rows[32]["within_10ms"])
        self.assertGreater(rows[64]["max_image_mib_100ms"], rows[1]["max_image_mib_100ms"])

    def test_max_image_formula_at_factor_1(self):
        rows = {r["factor"]: r for r in sweep_accel_ratio()
                if r["suite"].endswith("ML-DSA-44")}
        # (100 - 47.9 - 0.05) ms * 12 MB/s = 0.62 MiB
        self.assertAlmostEqual(rows[1]["max_image_mib_100ms"], 0.62, places=2)


class TestChainDepthSweep(unittest.TestCase):
    def test_depth_linearity(self):
        rows = sweep_chain_depth()
        self.assertEqual(len(rows), 8)
        d44 = [r for r in rows if r["suite"].endswith("ML-DSA-44")]
        for i in range(1, len(d44)):
            step = d44[i]["total_ms"] - d44[i - 1]["total_ms"]
            self.assertAlmostEqual(step, d44[i]["stage_ms"], places=3)

    def test_depth_4_within_budget_d65(self):
        rows = sweep_chain_depth()
        d65_4 = next(r for r in rows if r["depth"] == 4 and r["suite"].endswith("ML-DSA-65"))
        self.assertAlmostEqual(d65_4["total_ms"], 89.796, places=2)
        self.assertTrue(d65_4["within_100ms"])
        d65_2 = next(r for r in rows if r["depth"] == 2 and r["suite"].endswith("ML-DSA-65"))
        self.assertFalse(d65_2["within_30ms"])


class TestVersionAndTrialSweeps(unittest.TestCase):
    def test_rollback_floor_enforced_only_on_hardened(self):
        rows = {r["svn"]: r for r in sweep_version_policy()}
        self.assertEqual(len(rows), 5)
        for svn in (10, 11):
            self.assertTrue(rows[svn]["vuln_booted"])
            self.assertFalse(rows[svn]["hardened_booted"])
            self.assertEqual(rows[svn]["hardened_reason"], C.REASON_ANTI_ROLLBACK)
        for svn in (12, 13, 14):
            self.assertTrue(rows[svn]["hardened_booted"])

    def test_counter_bits(self):
        rows = sweep_counter_bits()
        self.assertEqual([r["max_increments"] for r in rows], [256, 65536, 16777216, 4294967296])
        self.assertEqual([r["counter_bits"] for r in rows], [8, 16, 24, 32])

    def test_trial_policy_rows(self):
        rows = sweep_trial_policy()
        self.assertEqual(len(rows), 8)
        by = {(r["confirm"], r["prior_attempts"], r["fallback_present"]): r for r in rows}
        self.assertTrue(by[(True, 0, True)]["booted"])
        self.assertEqual(by[(False, 0, True)]["status"], C.STATUS_SAFE_STATE)
        self.assertEqual(by[(False, 0, True)]["reason"], "TRIAL_UNCONFIRMED")
        ok_fb = by[(False, 1, True)]
        self.assertTrue(ok_fb["booted"])
        self.assertEqual((ok_fb["slot"], ok_fb["svn"]), (0, 12))
        rec = by[(False, 1, False)]
        self.assertFalse(rec["booted"])
        self.assertEqual(rec["status"], C.STATUS_RECOVERY)
        self.assertEqual(rec["reason"], C.REASON_TRIAL_EXHAUSTED)


class TestHbsAndManifestTables(unittest.TestCase):
    def test_hbs_table_sizes(self):
        rows = {r["name"]: r for r in sweep_hbs_parameters()}
        self.assertEqual(len(rows), 16)
        self.assertEqual(rows["LMS_SHA256_M32_H10_W8"]["sig_bytes"], 1452)
        self.assertEqual(rows["LMS_SHA256_M32_H20_W8"]["sig_bytes"], 1772)
        self.assertEqual(rows["LMS_SHA256_M32_H10_W4"]["sig_bytes"], 2508)
        self.assertEqual(rows["LMS_SHA256_M32_H25_W1"]["sig_bytes"], 9324)
        self.assertEqual(rows["HSS_SHA256_H10_W8_L2"]["sig_bytes"], 2964)
        self.assertEqual(rows["XMSS-SHA2_10_256"]["sig_bytes"], 2500)
        self.assertEqual(rows["XMSS-SHA2_20_192"]["sig_bytes"], 1732)

    def test_hbs_verification_cost_ordering(self):
        rows = {r["name"]: r for r in sweep_hbs_parameters()}
        self.assertGreater(rows["LMS_SHA256_M32_H10_W8"]["verify_ms_hw"],
                           rows["LMS_SHA256_M32_H10_W4"]["verify_ms_hw"])
        self.assertGreater(rows["XMSS-SHA2_10_256"]["verify_ms_hw"],
                           rows["LMS_SHA256_M32_H10_W8"]["verify_ms_hw"])
        self.assertGreater(rows["HSS_SHA256_H10_W8_L2"]["verify_hash_calls"],
                           rows["LMS_SHA256_M32_H10_W8"]["verify_hash_calls"])

    def test_only_huge_hbs_profiles_exceed_8k_header(self):
        rows = sweep_hbs_parameters()
        not_fit = [r["name"] for r in rows if not r["fits_8k_header"]]
        self.assertEqual(sorted(not_fit), ["LMS_SHA256_M32_H25_W1", "XMSSMT-SHA2_60/3_256"])

    def test_manifest_suite_sizes(self):
        rows = sweep_manifest_suites()
        by = {r["profile"].split(" ")[0]: r for r in rows}
        self.assertEqual(by["CLASSICAL_ECDSA_P256"]["manifest_bytes"], 124)
        self.assertEqual(by["HYBRID_D44"]["manifest_bytes"], 2544)
        self.assertEqual(by["HYBRID_D65"]["manifest_bytes"], 3433)
        self.assertEqual(by["HYBRID_D87"]["manifest_bytes"], 4751)
        self.assertTrue(all(r["fits_8k"] for r in rows))


class TestBootBudgetDosSweep(unittest.TestCase):
    def test_legacy_crosses_100ms_at_five_attempts(self):
        rows = sweep_boot_budget_dos()
        self.assertEqual(len(rows), 6)
        by = {r["attempts"]: r for r in rows}
        self.assertFalse(by[4]["legacy_exceeds_100ms"])
        self.assertTrue(by[5]["legacy_exceeds_100ms"])
        self.assertTrue(by[6]["legacy_exceeds_100ms"])

    def test_hardened_fast_fail_constant_and_within_budget(self):
        rows = sweep_boot_budget_dos()
        for r in rows:
            self.assertAlmostEqual(r["hardened_fastfail_ms"], 2.05, places=2)
            self.assertTrue(r["hardened_within_100ms"])


class TestBenchmarks(unittest.TestCase):
    def test_real_crypto_benchmark_keys_and_positivity(self):
        bm = benchmark_real_crypto(n=5)
        for k in ("ecdsa_sign_ms", "ecdsa_verify_ms", "mldsa44_sign_ms", "mldsa44_verify_ms",
                  "mldsa65_sign_ms", "mldsa65_verify_ms", "hybrid44_sign_ms",
                  "hybrid44_verify_ms", "hybrid65_verify_ms"):
            self.assertIn(k, bm)
            self.assertGreater(bm[k], 0.0)
        self.assertGreater(bm["hybrid44_verify_ms"], bm["ecdsa_verify_ms"])
        self.assertGreater(bm["mldsa44_sign_ms"], bm["mldsa44_verify_ms"])

    def test_attack_latency_table(self):
        rows = attack_latency_table()
        self.assertEqual(len(rows), 8)
        self.assertTrue(all(r["vuln_succeeded"] for r in rows))
        self.assertTrue(all(r["hardened_blocked"] for r in rows))


if __name__ == "__main__":
    unittest.main()
