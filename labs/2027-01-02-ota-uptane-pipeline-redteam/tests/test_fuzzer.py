"""Unit tests for stateful vs blind-random OTA red-team fuzzers."""

from __future__ import annotations

import unittest

from otaredteam import constants as C
from otaredteam.fuzzer import (
    _attack_attributed,
    primary_vuln,
    run_random_fuzzer,
    run_stateful_fuzzer,
)
from otaredteam.models import UpdateResult


class TestStatefulFuzzer(unittest.TestCase):
    def test_stateful_vulnerable_finds_all_six(self):
        res = run_stateful_fuzzer(hardened=False)
        self.assertEqual(res.probes_sent, 7)
        self.assertEqual(len(res.vulns_found), 6)
        self.assertEqual(set(res.vulns_found), set(C.ALL_VULNS))
        self.assertEqual(sorted(res.vulns_found.values()), [2, 3, 4, 5, 6, 7])

    def test_stateful_hardened_finds_none(self):
        res = run_stateful_fuzzer(hardened=True)
        self.assertEqual(res.vulns_found, {})
        self.assertEqual(res.probes_sent, 13)
        self.assertEqual(res.blocked_attempts, 12)
        self.assertEqual(res.accepted_attempts, 0)

    def test_fingerprint_is_read(self):
        res = run_stateful_fuzzer(hardened=False)
        fp = res.target_fingerprint
        self.assertEqual(fp["hw_id"], C.ECU_HW_ID)
        self.assertEqual(fp["hw_type"], C.ECU_HW_TYPE)
        self.assertEqual(fp["installed_release"], 3)
        self.assertEqual(fp["thresholds"]["image_targets"], 2)
        self.assertIn("FINGERPRINT", res.reproducers)

    def test_stateful_reproducers_record_violations(self):
        res = run_stateful_fuzzer(hardened=False)
        for v in C.ALL_VULNS:
            self.assertIn(v, res.reproducers)
            self.assertIn("violations=", res.reproducers[v])


class TestRandomFuzzer(unittest.TestCase):
    def test_random_is_deterministic(self):
        a = run_random_fuzzer(False, budget=80, seed=7)
        b = run_random_fuzzer(False, budget=80, seed=7)
        self.assertEqual(a.vulns_found, b.vulns_found)
        self.assertEqual(a.probes_sent, 80)
        self.assertEqual(b.probes_sent, 80)

    def test_random_prefix_monotonic(self):
        short = run_random_fuzzer(False, budget=100, seed=3)
        long = run_random_fuzzer(False, budget=600, seed=3)
        self.assertTrue(set(short.vulns_found).issubset(set(long.vulns_found)))

    def test_random_weaker_than_stateful_over_10_seeds(self):
        hits = [len(run_random_fuzzer(False, budget=600, seed=s).vulns_found)
                for s in range(10)]
        mean_hits = sum(hits) / len(hits)
        self.assertLess(mean_hits, 4.0)
        self.assertGreaterEqual(mean_hits, 0.5)
        # rollback replay (V3) is the one surface blind archive replay reliably finds
        v3_seeds = 0
        for s in range(10):
            r = run_random_fuzzer(False, budget=600, seed=s)
            if C.VULN_ROLLBACK in r.vulns_found:
                v3_seeds += 1
        self.assertEqual(v3_seeds, 10)
        # stateful finds all six in 7 probes
        self.assertEqual(len(run_stateful_fuzzer(False).vulns_found), 6)

    def test_random_hardened_finds_none(self):
        r = run_random_fuzzer(True, budget=150, seed=42)
        self.assertEqual(r.vulns_found, {})
        self.assertGreater(r.blocked_attempts, 0)


class TestAttributionHelpers(unittest.TestCase):
    def test_primary_vuln_uses_first_mapped_violation(self):
        res = UpdateResult(True, C.REASON_OK, ("metadata_monotonic", "snapshot_consistency",
                                               "release_rollback_floor"))
        self.assertEqual(primary_vuln(res), C.VULN_ROLLBACK)
        res2 = UpdateResult(True, C.REASON_OK, ("signature_threshold",))
        self.assertIsNone(primary_vuln(res2))

    def test_endless_data_requires_real_harm(self):
        # installed but small: cap violation without harm -> not attributed
        res = UpdateResult(True, C.REASON_OK, ("download_cap",),
                           metrics={"installed_size": 4096})
        self.assertIsNone(_attack_attributed(res))
        # installed oversized -> attributed
        res2 = UpdateResult(True, C.REASON_OK, ("download_cap",),
                            metrics={"installed_size": C.MAX_IMAGE_BYTES + 1})
        self.assertEqual(_attack_attributed(res2), C.VULN_ENDLESS_DATA)
        # storage exhausted -> attributed
        res3 = UpdateResult(False, C.STORAGE_EXHAUSTED, ("download_cap",))
        self.assertEqual(_attack_attributed(res3), C.VULN_ENDLESS_DATA)


if __name__ == "__main__":
    unittest.main()
