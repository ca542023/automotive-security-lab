"""Unit tests for parameter sweeps, ablation and pure-Python benchmarks."""

from __future__ import annotations

import unittest

from otaredteam import constants as C
from otaredteam.sweep import (
    ablation_minimal_drop_sets,
    benchmark_verification,
    run_all_sweeps,
)


class TestSweeps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sweeps = run_all_sweeps()

    def test_row_counts(self):
        s = self.sweeps
        counts = {k: len(v) for k, v in s.items()}
        self.assertEqual(counts, {
            "version_replay": 12, "expiry_age": 20, "release_delta": 18,
            "signature_count": 6, "timeserver_skew": 20, "download_cap": 14,
            "endless_extra": 18, "cross_match_matrix": 12, "health_fallback": 4,
        })
        self.assertEqual(sum(counts.values()), 124)

    def test_version_replay(self):
        rows = self.sweeps["version_replay"]
        for r in rows:
            if r["replay_distance"] >= 1:
                if r["profile"] == "VULNERABLE":
                    self.assertTrue(r["installed"])
                    self.assertIn("metadata_monotonic", r["violations"])
                else:
                    self.assertFalse(r["installed"])
                    self.assertEqual(r["reason"], C.TIMESTAMP_ROLLBACK)
            elif r["replay_distance"] in (-1, 0):
                self.assertTrue(r["installed"], r["profile"])

    def test_expiry_age(self):
        rows = self.sweeps["expiry_age"]
        hard = {r["expiry_offset_days"]: r for r in rows if r["profile"] == "HARDENED"}
        vuln = {r["expiry_offset_days"]: r for r in rows if r["profile"] == "VULNERABLE"}
        for off in (-90, -60, -30, -7, -1, 0):
            self.assertFalse(hard[off]["installed"], off)
            self.assertEqual(hard[off]["reason"], C.TIMESTAMP_EXPIRED)
            self.assertTrue(vuln[off]["installed"], off)
        for off in (1, 7, 30, 90):
            self.assertTrue(hard[off]["installed"], off)
            self.assertTrue(vuln[off]["installed"], off)

    def test_release_delta(self):
        rows = self.sweeps["release_delta"]
        for r in rows:
            if r["profile"] == "HARDENED":
                if r["release_delta"] < 0:
                    self.assertFalse(r["installed"])
                    self.assertEqual(r["reason"], C.RELEASE_COUNTER_ROLLBACK)
                else:
                    self.assertTrue(r["installed"], r["release_delta"])
            else:
                self.assertTrue(r["installed"], r["release_delta"])

    def test_signature_count(self):
        rows = {(r["profile"], r["valid_image_targets_sigs"]): r
                for r in self.sweeps["signature_count"]}
        self.assertFalse(rows[("HARDENED", 0)]["installed"])
        self.assertFalse(rows[("HARDENED", 1)]["installed"])
        self.assertTrue(rows[("HARDENED", 2)]["installed"])
        self.assertFalse(rows[("VULNERABLE", 0)]["installed"])
        self.assertTrue(rows[("VULNERABLE", 1)]["installed"])
        self.assertIn("signature_threshold", rows[("VULNERABLE", 1)]["violations"])

    def test_timeserver_skew(self):
        hard = {r["time_offset_s"]: r for r in self.sweeps["timeserver_skew"]
                if r["profile"] == "HARDENED"}
        self.assertTrue(hard[-300]["installed"])
        self.assertFalse(hard[-301]["installed"])
        self.assertTrue(hard[7 * C.DAY]["installed"])
        self.assertFalse(hard[7 * C.DAY + 1]["installed"])

    def test_download_cap(self):
        hard = {r["image_kib"]: r for r in self.sweeps["download_cap"]
                if r["profile"] == "HARDENED"}
        vuln = {r["image_kib"]: r for r in self.sweeps["download_cap"]
                if r["profile"] == "VULNERABLE"}
        self.assertTrue(hard[4096]["installed"])
        self.assertFalse(hard[4097]["installed"])
        self.assertEqual(hard[4097]["reason"], C.IMAGE_OVERSIZE)
        for kib in (4097, 6144, 8192, 16384):
            self.assertTrue(vuln[kib]["installed"])
            self.assertEqual(vuln[kib]["installed_size"], kib * 1024)

    def test_endless_extra(self):
        hard = {r["extra_kib"]: r for r in self.sweeps["endless_extra"]
                if r["profile"] == "HARDENED"}
        vuln = {r["extra_kib"]: r for r in self.sweeps["endless_extra"]
                if r["profile"] == "VULNERABLE"}
        self.assertTrue(hard[0]["installed"])
        self.assertTrue(vuln[0]["installed"])
        for extra in (1024, 4096, 16320):
            self.assertFalse(hard[extra]["installed"])
            self.assertEqual(hard[extra]["reason"], C.STREAM_CAP_EXCEEDED)
            self.assertTrue(vuln[extra]["installed"])   # fills storage, no exhaustion yet
        for extra in (20480, 32768, 65536):
            self.assertEqual(vuln[extra]["reason"], C.STORAGE_EXHAUSTED)
            self.assertEqual(hard[extra]["reason"], C.STREAM_CAP_EXCEEDED)
            self.assertEqual(hard[extra]["bytes_read"], 64 * 1024)

    def test_cross_match_matrix(self):
        hard = {r["mismatch"]: r for r in self.sweeps["cross_match_matrix"]
                if r["profile"] == "HARDENED"}
        vuln = {r["mismatch"]: r for r in self.sweeps["cross_match_matrix"]
                if r["profile"] == "VULNERABLE"}
        self.assertTrue(hard["match"]["installed"])
        for name in ("missing_in_image", "hash_mismatch", "length_mismatch",
                     "custom_bundle_mismatch", "custom_release_mismatch"):
            self.assertFalse(hard[name]["installed"], name)
            self.assertEqual(hard[name]["failed_check"], "cross_repo_match")
            self.assertTrue(vuln[name]["installed"], name)

    def test_health_fallback(self):
        rows = {(r["profile"], r["health_ok"]): r for r in self.sweeps["health_fallback"]}
        self.assertEqual(rows[("HARDENED", False)]["reason"], C.HEALTH_ROLLED_BACK)
        self.assertTrue(rows[("HARDENED", False)]["rolled_back"])
        self.assertEqual(rows[("HARDENED", False)]["release_after"], 3)
        self.assertEqual(rows[("VULNERABLE", False)]["reason"], C.HEALTH_FAIL_NO_ROLLBACK)
        self.assertFalse(rows[("VULNERABLE", False)]["rolled_back"])
        self.assertEqual(rows[("HARDENED", True)]["slot_after"], "A")
        self.assertEqual(rows[("VULNERABLE", True)]["slot_before"],
                         rows[("VULNERABLE", True)]["slot_after"])


class TestAblation(unittest.TestCase):
    def test_singleton_drop_sets(self):
        rows = {r["probe_id"]: r for r in ablation_minimal_drop_sets(2)}
        expected = {
            "A1": ["cross_repo_match"],
            "A2": ["snapshot_consistency"],
            "A3a": ["release_rollback_floor"],
            "A4a": ["freshness_expiry"],
            "A4b": ["timeserver_binding"],
            "A5a": ["download_cap"],
            "A5b": ["download_cap"],
            "A6a": ["hardware_binding"],
            "A6b": ["hardware_binding"],
        }
        for probe, checks in expected.items():
            self.assertTrue(rows[probe]["hardened_blocked"], probe)
            self.assertEqual(rows[probe]["minimal_drop_sets"], [checks], probe)
            self.assertEqual(rows[probe]["min_drop_size"], 1, probe)
        # A3b is layered: needs 3 simultaneous check drops
        self.assertTrue(rows["A3b"]["hardened_blocked"])
        self.assertIsNone(rows["A3b"]["min_drop_size"])


class TestBenchmarks(unittest.TestCase):
    def test_benchmark_sanity(self):
        rows = {r["benchmark"]: r for r in benchmark_verification(n=30, repeats=1)}
        full4 = rows["FULL_HARDENED_UPDATE_4KiB"]["mean_us"]
        full64 = rows["FULL_HARDENED_UPDATE_64KiB"]["mean_us"]
        meta = rows["METADATA_ONLY_HARDENED"]["mean_us"]
        self.assertGreater(full4, meta)
        self.assertGreater(full64, full4)
        self.assertLess(rows["TIMESERVER_SIG_VERIFY"]["mean_us"], 50.0)
        self.assertLess(rows["SHA256_4KiB"]["mean_us"], rows["SHA256_64KiB"]["mean_us"])
        self.assertLess(rows["SHA256_64KiB"]["mean_us"], rows["SHA256_1024KiB"]["mean_us"])
        self.assertGreater(rows["SHA256_64KiB"]["mb_s"], 100.0)


if __name__ == "__main__":
    unittest.main()
