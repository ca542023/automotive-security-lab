"""Unit tests for the 22-rule OTA pipeline IDS and CLI exit codes."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

from otaredteam import constants as C
from otaredteam.attacks import build_attack_trace, build_benign_trace, build_hardened_trace
from otaredteam.detector import detect_events

LAB_DIR = Path(__file__).resolve().parents[1]


class TestRuleCatalogue(unittest.TestCase):
    def test_rule_catalogue_complete_and_unique(self):
        self.assertEqual(len(C.RULES), 22)
        self.assertEqual(len(set(C.RULES)), 22)
        for r in C.RULES:
            self.assertIn(r, C.RULE_SEVERITY)


class TestTraceDetection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alerts_v = detect_events(build_attack_trace())
        cls.alerts_h = detect_events(build_hardened_trace())
        cls.alerts_b = detect_events(build_benign_trace())

    def test_vulnerable_trace_alerts(self):
        rules = {a.rule_id for a in self.alerts_v}
        self.assertEqual(len(rules), 16)
        self.assertEqual(len(self.alerts_v), 35)
        for must in ("OTA_DIRECTOR_IMAGE_MISMATCH", "OTA_TARGETS_REF_MISMATCH",
                     "OTA_RELEASE_COUNTER_ROLLBACK", "OTA_METADATA_EXPIRED",
                     "OTA_TIME_SIGNATURE_INVALID", "OTA_IMAGE_OVERSIZE",
                     "OTA_STREAM_CAP_EXCEEDED", "OTA_STORAGE_EXHAUSTED",
                     "OTA_HW_TYPE_MISMATCH", "OTA_HW_ID_MISMATCH",
                     "OTA_INSTALLED_WITH_VIOLATION"):
            self.assertIn(must, rules)

    def test_hardened_trace_alerts_on_blocked_attempts(self):
        rules = {a.rule_id for a in self.alerts_h}
        self.assertEqual(len(rules), 10)
        self.assertEqual(len(self.alerts_h), 10)
        self.assertNotIn("OTA_INSTALLED_WITH_VIOLATION", rules)
        self.assertNotIn("OTA_STORAGE_EXHAUSTED", rules)

    def test_benign_trace_is_alert_free(self):
        self.assertEqual(self.alerts_b, [])

    def test_alert_fields(self):
        a = self.alerts_v[0]
        self.assertIn(a.severity, ("high", "critical"))
        self.assertTrue(a.source)
        self.assertTrue(a.summary)
        self.assertGreater(a.seq, 0)
        self.assertTrue(a.attempt_id)


class TestRemainingRulesViaSyntheticEvents(unittest.TestCase):
    """The 6 rules not exercised by the stateful attack traces (covered here)."""

    def _rule_for(self, event: dict) -> set[str]:
        return {a.rule_id for a in detect_events([event])}

    def test_all_22_rules_covered_by_traces_plus_synthetic(self):
        fired = {a.rule_id for a in detect_events(build_attack_trace())}
        fired |= {a.rule_id for a in detect_events(build_hardened_trace())}
        synthetic = [
            {"type": "CHECK_FAIL", "check": "image_digest", "reason": C.IMAGE_DIGEST_MISMATCH,
             "enforced": True, "source": "DOWNLOAD"},
            {"type": "CHECK_FAIL", "check": "root_pin_rotation", "reason": C.ROOT_ANCHOR_MISMATCH,
             "enforced": True, "source": "director", "version": 1, "trusted": 0},
            {"type": "CHECK_FAIL", "check": "root_pin_rotation", "reason": C.ROOT_ROTATION_INCOMPLETE,
             "enforced": True, "source": "director", "version": 2, "trusted": 1},
            {"type": "CHECK_FAIL", "check": "metadata_monotonic", "reason": C.ROOT_VERSION_ROLLBACK,
             "enforced": True, "source": "director", "role": "root", "version": 1, "trusted": 2},
            {"type": "CHECK_FAIL", "check": "signature_threshold",
             "reason": "TARGETS_SIG_INSUFFICIENT", "enforced": True, "source": "image",
             "role": "targets", "valid": 1, "required": 2},
            {"type": "CHECK_FAIL", "check": "snapshot_consistency", "reason": C.SNAPSHOT_REF_MISMATCH,
             "enforced": True, "source": "director", "role": "snapshot"},
        ]
        for ev in synthetic:
            fired |= self._rule_for(ev)
        self.assertEqual(fired, set(C.RULES))

    def test_individual_synthetic_rules(self):
        self.assertEqual(self._rule_for({
            "type": "CHECK_FAIL", "check": "image_digest", "reason": C.IMAGE_DIGEST_MISMATCH,
            "enforced": True, "source": "DOWNLOAD"}),
            {"OTA_IMAGE_DIGEST_MISMATCH"})
        self.assertEqual(self._rule_for({
            "type": "CHECK_FAIL", "check": "root_pin_rotation",
            "reason": C.ROOT_ANCHOR_MISMATCH, "enforced": True, "source": "director"}),
            {"OTA_ROOT_ANCHOR_MISMATCH"})
        self.assertEqual(self._rule_for({
            "type": "CHECK_FAIL", "check": "root_pin_rotation",
            "reason": C.ROOT_ROTATION_INCOMPLETE, "enforced": True, "source": "director"}),
            {"OTA_ROOT_ROTATION_INCOMPLETE"})
        self.assertEqual(self._rule_for({
            "type": "CHECK_FAIL", "check": "metadata_monotonic",
            "reason": C.ROOT_VERSION_ROLLBACK, "enforced": True, "source": "director",
            "role": "root"}),
            {"OTA_ROOT_VERSION_ROLLBACK"})
        self.assertEqual(self._rule_for({
            "type": "CHECK_FAIL", "check": "signature_threshold",
            "reason": "TARGETS_SIG_INSUFFICIENT", "enforced": True, "source": "image",
            "role": "targets"}),
            {"OTA_SIGNATURE_SHORTFALL"})
        self.assertEqual(self._rule_for({
            "type": "CHECK_FAIL", "check": "snapshot_consistency",
            "reason": C.SNAPSHOT_REF_MISMATCH, "enforced": True, "source": "director",
            "role": "snapshot"}),
            {"OTA_SNAPSHOT_REF_MISMATCH"})

    def test_timeserver_event_can_trigger_two_rules(self):
        rules = self._rule_for({
            "type": "CHECK_FAIL", "check": "timeserver_binding",
            "reason": C.TIME_ROLLBACK, "enforced": True, "source": "TIMESERVER",
            "sig_ok": False, "time_rollback": True})
        self.assertEqual(rules, {"OTA_TIME_SIGNATURE_INVALID", "OTA_TIME_ROLLBACK"})

    def test_install_violation_and_storage_events(self):
        self.assertEqual(self._rule_for({
            "type": "INSTALL", "ok": True, "violations": ["cross_repo_match"],
            "filename": "x.img", "release": 4, "source": "ECU"}),
            {"OTA_INSTALLED_WITH_VIOLATION"})
        self.assertEqual(self._rule_for({
            "type": "INSTALL", "ok": True, "violations": [], "source": "ECU"}), set())
        self.assertEqual(self._rule_for({
            "type": "STORAGE", "reason": C.STORAGE_EXHAUSTED, "bytes_written": 21037056,
            "storage_cap": C.ECU_STORAGE_CAP, "source": "DOWNLOAD"}),
            {"OTA_STORAGE_EXHAUSTED"})


class TestDetectCli(unittest.TestCase):
    def _run(self, mode: str):
        return subprocess.run([sys.executable, "detect.py", mode], cwd=LAB_DIR,
                              capture_output=True, text=True)

    def test_exit_codes(self):
        p_attack = self._run("attack")
        self.assertEqual(p_attack.returncode, 2)
        self.assertIn("alerts=35", p_attack.stdout)
        p_hard = self._run("hardened")
        self.assertEqual(p_hard.returncode, 2)
        self.assertIn("alerts=10", p_hard.stdout)
        p_benign = self._run("benign")
        self.assertEqual(p_benign.returncode, 0)
        self.assertIn("alerts=0", p_benign.stdout)


if __name__ == "__main__":
    unittest.main()
