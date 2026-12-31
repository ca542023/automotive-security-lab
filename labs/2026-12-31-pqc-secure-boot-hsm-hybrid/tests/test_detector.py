"""Unit tests for the 18-rule secure-boot telemetry IDS."""

from __future__ import annotations

import unittest

from sboot import constants as C
from sboot.attacks import build_attack_trace, build_benign_trace, build_hardened_trace
from sboot.detector import Alert, BootIdsDetector, detect_events


def _rules(alerts):
    return {a.rule_id for a in alerts}


class TestDetectorTraces(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.attack_trace = build_attack_trace()
        cls.hardened_trace = build_hardened_trace()
        cls.benign_trace = build_benign_trace()
        cls.attack_alerts = BootIdsDetector().inspect(cls.attack_trace)
        cls.hardened_alerts = BootIdsDetector().inspect(cls.hardened_trace)
        cls.benign_alerts = BootIdsDetector().inspect(cls.benign_trace)

    def test_rule_catalogue_has_18_unique_rules(self):
        cat = BootIdsDetector.rule_catalogue()
        self.assertEqual(len(cat), 18)
        self.assertEqual(len(set(cat)), 18)
        self.assertIn("BOOT_SUITE_CLASSICAL_ACCEPTED", cat)
        self.assertIn("BOOT_UNSIGNED_PAYLOAD_EXECUTED", cat)

    def test_benign_trace_is_alert_free(self):
        self.assertGreater(len(self.benign_trace), 40)
        self.assertEqual(self.benign_alerts, [])

    def test_attack_trace_alerts(self):
        self.assertGreaterEqual(len(self.attack_alerts), 10)
        self.assertGreaterEqual(len(_rules(self.attack_alerts)), 8)

    def test_hardened_trace_alerts(self):
        self.assertGreaterEqual(len(self.hardened_alerts), 8)
        self.assertGreaterEqual(len(_rules(self.hardened_alerts)), 8)

    def test_attack_trace_specific_rules(self):
        rules = _rules(self.attack_alerts)
        for r in (
            "BOOT_SUITE_CLASSICAL_ACCEPTED",
            "BOOT_SUITE_DOWNGRADE_ATTEMPT",
            "BOOT_MANIFEST_UNBOUND",
            "BOOT_IMAGE_LENGTH_MISMATCH",
            "BOOT_UNSIGNED_PAYLOAD_EXECUTED",
            "BOOT_FLOOR_FROM_WRITABLE_STATE",
            "BOOT_HBS_INDEX_REUSE",
            "BOOT_BUDGET_EXCEEDED",
            "BOOT_VERIFY_RETRY_FLOOD",
            "BOOT_MANIFEST_OVERSIZE",
        ):
            self.assertIn(r, rules)

    def test_hardened_trace_specific_rules(self):
        rules = _rules(self.hardened_alerts)
        for r in (
            "BOOT_SUITE_DOWNGRADE_ATTEMPT",
            "BOOT_ANTI_ROLLBACK_VIOLATION",
            "BOOT_MANIFEST_UNBOUND",
            "BOOT_TARGET_MISMATCH",
            "BOOT_IMAGE_LENGTH_MISMATCH",
            "BOOT_MANIFEST_OVERSIZE",
            "BOOT_HBS_INDEX_REUSE",
            "BOOT_FALLBACK_BELOW_FLOOR",
            "BOOT_TRIAL_ATTEMPTS_EXCEEDED",
        ):
            self.assertIn(r, rules)

    def test_hardened_has_no_unsigned_payload_or_classical_alert(self):
        rules = _rules(self.hardened_alerts)
        self.assertNotIn("BOOT_UNSIGNED_PAYLOAD_EXECUTED", rules)
        self.assertNotIn("BOOT_SUITE_CLASSICAL_ACCEPTED", rules)
        self.assertNotIn("BOOT_BUDGET_EXCEEDED", rules)

    def test_alert_is_deduplicated_per_boot_and_rule(self):
        alerts = self.attack_alerts
        keys = [(a.boot_id, a.rule_id) for a in alerts]
        self.assertEqual(len(keys), len(set(keys)))

    def test_alert_fields_are_populated(self):
        a = self.attack_alerts[0]
        self.assertIsInstance(a, Alert)
        self.assertTrue(a.rule_id)
        self.assertTrue(a.severity)
        self.assertGreater(a.seq, 0)
        self.assertTrue(a.boot_id)
        self.assertTrue(a.reason)

    def test_union_of_attack_and_hardened_covers_14_rules(self):
        union = _rules(self.attack_alerts) | _rules(self.hardened_alerts)
        self.assertGreaterEqual(len(union), 14)
        missing = set(C.RULES) - union
        # these four are exercised by synthetic-event unit tests below
        self.assertEqual(missing, {
            "BOOT_IMAGE_DIGEST_MISMATCH", "BOOT_PQC_LEG_MISSING",
            "BOOT_SIG_RECORD_COUNT_ANOMALY", "BOOT_TOCTOU_DIGEST_CHANGE",
        })

    def test_detect_events_helper(self):
        self.assertEqual(detect_events(self.benign_trace), [])


class TestSyntheticRules(unittest.TestCase):
    def _one(self, events):
        base = {"seq": 0, "boot_id": "T1", "profile": "HARDENED"}
        seq = [dict(base, seq=i + 1, **e) for i, e in enumerate(events)]
        return _rules(detect_events(seq))

    def test_image_digest_mismatch_rule(self):
        rules = self._one([
            {"type": "VERIFY_FAIL", "reason": C.REASON_IMAGE_DIGEST_MISMATCH,
             "slot": 0, "role": "active"},
            {"type": "BOOT_DECISION", "status": "SAFE_STATE", "reason": C.REASON_IMAGE_DIGEST_MISMATCH,
             "booted": False, "elapsed_ms": 1.0, "budget_ms": 100.0, "verify_attempts": 1},
        ])
        self.assertIn("BOOT_IMAGE_DIGEST_MISMATCH", rules)

    def test_pqc_leg_missing_rule(self):
        rules = self._one([
            {"type": "ROM_POLICY", "allowed_suites": sorted(C.OTP_ALLOWED_SUITES),
             "hbs_last_index": -1},
            {"type": "MANIFEST_PARSE", "suite_id": C.SUITE_HYBRID_D44, "has_pqc_leg": False,
             "manifest_bytes": 124, "sig_records": 1, "fields_bound": True,
             "image_size": 100, "actual_len": 100},
        ])
        self.assertIn("BOOT_PQC_LEG_MISSING", rules)

    def test_sig_record_count_rule(self):
        rules = self._one([
            {"type": "ROM_POLICY", "allowed_suites": sorted(C.OTP_ALLOWED_SUITES),
             "hbs_last_index": -1},
            {"type": "MANIFEST_PARSE", "suite_id": C.SUITE_HYBRID_D44, "has_pqc_leg": True,
             "manifest_bytes": 3000, "sig_records": 2, "fields_bound": True,
             "image_size": 100, "actual_len": 100},
        ])
        self.assertIn("BOOT_SIG_RECORD_COUNT_ANOMALY", rules)

    def test_toctou_rule(self):
        rules = self._one([
            {"type": "TOCTOU", "digest_ok": False, "rehashed": True},
        ])
        self.assertIn("BOOT_TOCTOU_DIGEST_CHANGE", rules)

    def test_no_alert_for_consistent_hardened_boot(self):
        rules = self._one([
            {"type": "ROM_POLICY", "allowed_suites": sorted(C.OTP_ALLOWED_SUITES),
             "hbs_last_index": -1},
            {"type": "MANIFEST_PARSE", "suite_id": C.SUITE_HYBRID_D44, "has_pqc_leg": True,
             "manifest_bytes": 2544, "sig_records": 1, "fields_bound": True,
             "image_size": 100, "actual_len": 100},
            {"type": "VERIFY", "leg": "ECDSA-P256", "ok": True, "order": "first"},
            {"type": "VERIFY", "leg": "ML-DSA-44", "ok": True, "order": "second"},
            {"type": "ROLLBACK_CHECK", "svn": 12, "floor": 12, "floor_source": "OTP_MONOTONIC",
             "ok": True, "role": "active"},
            {"type": "BOOT_DECISION", "status": "BOOT_OK", "reason": "BOOT_OK", "booted": True,
             "suite_id": C.SUITE_HYBRID_D44, "elapsed_ms": 14.6, "budget_ms": 100.0,
             "verify_attempts": 1, "booted_len": 100, "declared_len": 100},
        ])
        self.assertEqual(rules, set())

    def test_detector_reset_clears_state(self):
        d = BootIdsDetector()
        d.inspect(build_attack_trace())
        d.reset()
        self.assertEqual(d.inspect(build_benign_trace()), [])


if __name__ == "__main__":
    unittest.main()
