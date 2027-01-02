"""Unit tests for the attack suite A1–A6, benign suite B1–B6 and trace builders."""

from __future__ import annotations

import unittest

from otaredteam import constants as C
from otaredteam.attacks import (
    build_attack_scenarios,
    build_attack_trace,
    build_benign_trace,
    build_hardened_trace,
    run_attack_suite,
    run_benign_suite,
)


class TestAttackSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenarios = build_attack_scenarios()
        cls.outcomes = run_attack_suite(cls.scenarios)

    def test_six_scenarios_ten_probes(self):
        self.assertEqual(len(self.scenarios), 6)
        self.assertEqual([s.attack_id for s in self.scenarios],
                         ["A1", "A2", "A3", "A4", "A5", "A6"])
        self.assertEqual(len(self.outcomes), 10)
        self.assertEqual([o.probe_id for o in self.outcomes],
                         ["A1", "A2", "A3a", "A3b", "A4a", "A4b", "A5a", "A5b", "A6a", "A6b"])

    def test_vulnerable_succeeds_hardened_blocked(self):
        self.assertTrue(all(o.vulnerable_succeeded for o in self.outcomes))
        self.assertTrue(all(o.hardened_blocked for o in self.outcomes))

    def test_expected_failed_checks_on_hardened(self):
        expected = {
            "A1": "cross_repo_match",
            "A2": "snapshot_consistency",
            "A3a": "release_rollback_floor",
            "A3b": "metadata_monotonic",
            "A4a": "freshness_expiry",
            "A4b": "timeserver_binding",
            "A5a": "download_cap",
            "A5b": "download_cap",
            "A6a": "hardware_binding",
            "A6b": "hardware_binding",
        }
        for o in self.outcomes:
            self.assertEqual(o.hardened.failed_check, expected[o.probe_id], o.probe_id)
            self.assertFalse(o.hardened.installed, o.probe_id)

    def test_vulnerable_violation_signature(self):
        by_id = {o.probe_id: o for o in self.outcomes}
        self.assertIn("cross_repo_match", by_id["A1"].vulnerable.violations)
        self.assertIn("snapshot_consistency", by_id["A2"].vulnerable.violations)
        self.assertIn("release_rollback_floor", by_id["A3a"].vulnerable.violations)
        self.assertIn("metadata_monotonic", by_id["A3b"].vulnerable.violations)
        self.assertIn("freshness_expiry", by_id["A4a"].vulnerable.violations)
        self.assertIn("timeserver_binding", by_id["A4b"].vulnerable.violations)
        self.assertIn("download_cap", by_id["A5a"].vulnerable.violations)
        self.assertIn("download_cap", by_id["A5b"].vulnerable.violations)
        self.assertIn("hardware_binding", by_id["A6a"].vulnerable.violations)
        self.assertIn("hardware_binding", by_id["A6b"].vulnerable.violations)

    def test_a3b_layered_violations(self):
        o = next(x for x in self.outcomes if x.probe_id == "A3b")
        self.assertGreaterEqual(len(o.vulnerable.violations), 3)
        self.assertIn("snapshot_consistency", o.vulnerable.violations)
        self.assertIn("release_rollback_floor", o.vulnerable.violations)

    def test_a5_dos_details(self):
        by_id = {o.probe_id: o for o in self.outcomes}
        a5a, a5b = by_id["A5a"], by_id["A5b"]
        self.assertTrue(a5a.vulnerable.installed)
        self.assertGreater(a5a.vulnerable.metrics["installed_size"], C.MAX_IMAGE_BYTES)
        self.assertEqual(a5a.hardened.reason, C.IMAGE_OVERSIZE)
        self.assertEqual(a5a.hardened.metrics["bytes_read"], C.MAX_IMAGE_BYTES)

        self.assertFalse(a5b.vulnerable.installed)
        self.assertEqual(a5b.vulnerable.reason, C.STORAGE_EXHAUSTED)
        self.assertEqual(a5b.hardened.reason, C.STREAM_CAP_EXCEEDED)
        self.assertEqual(a5b.hardened.metrics["bytes_read"], 64 * 1024)

    def test_a6_hw_reasons(self):
        by_id = {o.probe_id: o for o in self.outcomes}
        self.assertTrue(any(e.get("reason") == C.HW_TYPE_MISMATCH
                            for e in by_id["A6a"].hardened.events))
        self.assertTrue(any(e.get("reason") == C.HW_ID_MISMATCH
                            for e in by_id["A6b"].hardened.events))


class TestBenignSuite(unittest.TestCase):
    def test_all_benign_pass(self):
        outcomes = run_benign_suite()
        self.assertEqual(len(outcomes), 6)
        for b in outcomes:
            self.assertTrue(b.ok, f"{b.scenario_id}: {b.result.reason}")
            self.assertEqual(b.result.violations, (), b.scenario_id)

    def test_b1_and_b2_release_progression(self):
        by_id = {b.scenario_id: b for b in run_benign_suite()}
        self.assertEqual(by_id["B1"].detail["release_after"], 4)
        self.assertEqual(by_id["B2"].detail["release_after"], 6)

    def test_b3_rollback_and_b6_rotation(self):
        by_id = {b.scenario_id: b for b in run_benign_suite()}
        self.assertEqual(by_id["B3"].result.reason, C.HEALTH_ROLLED_BACK)
        self.assertEqual(by_id["B3"].detail["release_after"], 3)
        self.assertEqual(by_id["B6"].detail["director_root_after"], 2)
        self.assertEqual(by_id["B6"].detail["image_root_after"], 2)


class TestTraces(unittest.TestCase):
    def test_trace_shapes(self):
        tr_a = build_attack_trace()
        tr_h = build_hardened_trace()
        tr_b = build_benign_trace()
        self.assertGreater(len(tr_a), len(tr_h))
        self.assertTrue(all(e["profile"] == "VULNERABLE" for e in tr_a))
        self.assertTrue(all(e["profile"] == "HARDENED" for e in tr_h))
        self.assertTrue(all("seq" in e and "attempt_id" in e for e in tr_b))
        self.assertTrue(all(e["installed"] is False for e in tr_h if e["type"] == "ATTEMPT_END"))

    def test_benign_trace_contains_no_check_failures(self):
        tr_b = build_benign_trace()
        self.assertFalse(any(e["type"] in ("CHECK_FAIL", "STORAGE") for e in tr_b))


if __name__ == "__main__":
    unittest.main()
