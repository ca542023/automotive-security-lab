"""Tests for the 6 attack PoCs, telemetry traces and the 16-rule Digital Key IDS."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

from dkey import constants as C
from dkey.attacks import (
    benign_session_summaries,
    build_attack_trace,
    build_benign_trace,
    build_hardened_trace,
    run_attack_suite,
)
from dkey.detector import DigitalKeyIdsDetector

LAB_ROOT = Path(__file__).resolve().parents[1]


class TestAttackSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.outcomes = run_attack_suite()
        cls.by_id = {o.attack_id: o for o in cls.outcomes}

    def test_six_attacks(self) -> None:
        self.assertEqual([o.attack_id for o in self.outcomes], ["A1", "A2", "A3", "A4", "A5", "A6"])

    def test_all_succeed_on_vulnerable(self) -> None:
        for o in self.outcomes:
            self.assertTrue(o.vulnerable_succeeded, f"{o.attack_id} should succeed on VULNERABLE")

    def test_all_blocked_on_hardened(self) -> None:
        for o in self.outcomes:
            self.assertFalse(o.hardened_succeeded, f"{o.attack_id} should be blocked on HARDENED")
            self.assertTrue(o.hardened_blocked)

    def test_specific_hardened_reasons(self) -> None:
        reasons = {o.attack_id: o.hardened_reason for o in self.outcomes}
        self.assertEqual(reasons["A1"], C.REASON_SUITE_DOWNGRADE)
        self.assertEqual(reasons["A2"], C.REASON_UWB_SUBTEMPLATE)
        self.assertEqual(reasons["A4"], C.REASON_KEY_REVOKED)
        self.assertEqual(reasons["A5"], C.REASON_TRANSCRIPT_BINDING)
        self.assertEqual(reasons["A6"], C.REASON_STS_INDEX_ROLLBACK)
        # A3 is a DoS: hardened rejects the flood, upgrades MTU and still unlocks in time.
        a3h = self.by_id["A3"].hardened_metrics
        self.assertFalse(a3h["timeout"])
        self.assertTrue(a3h["mtu_upgraded"])
        self.assertEqual(a3h["decision"], "UNLOCK")
        self.assertLess(a3h["latency_ms"], C.UNLOCK_DEADLINE_MS)

    def test_attack_metrics(self) -> None:
        a1v = self.by_id["A1"].vulnerable_metrics
        self.assertEqual(a1v["suite"], "CLASSICAL")
        self.assertEqual(a1v["payload_bytes"], 515)
        a2v = self.by_id["A2"].vulnerable_metrics
        self.assertAlmostEqual(a2v["true_distance_m"], 12.0)
        self.assertLess(a2v["decision_distance_m"], 1.0)
        self.assertGreater(a2v["median_distance_m"], 10.0)
        self.assertEqual(a2v["anomalous_rounds"], 3)
        a3v = self.by_id["A3"].vulnerable_metrics
        self.assertEqual(a3v["decision"], "TIMEOUT")
        self.assertEqual(a3v["att_mtu"], 23)
        self.assertEqual(a3v["fragments"], 631)
        a5v = self.by_id["A5"].vulnerable_metrics
        self.assertFalse(a5v["keys_equal"])
        self.assertTrue(a5v["auth_ok"])
        a6h = self.by_id["A6"].hardened_metrics
        self.assertFalse(a6h["sts_digest_match"])
        self.assertEqual(a6h["session2_decision"], "DENY")


class TestBenignTraffic(unittest.TestCase):
    def test_benign_sessions_all_granted(self) -> None:
        summaries = benign_session_summaries()
        self.assertEqual(len(summaries), 8)
        for s in summaries:
            self.assertTrue(s["granted"], s)
            self.assertEqual(s["suite"], "HYBRID")
            self.assertLess(s["latency_ms"], C.UNLOCK_DEADLINE_MS)

    def test_benign_trace_zero_alerts(self) -> None:
        trace = build_benign_trace()
        self.assertGreater(len(trace), 150)
        alerts = DigitalKeyIdsDetector().inspect(trace)
        self.assertEqual(alerts, [])


class TestDetector(unittest.TestCase):
    def test_rule_catalogue(self) -> None:
        self.assertEqual(len(C.RULES), 16)
        self.assertEqual(len(set(C.RULES)), 16)
        self.assertEqual(DigitalKeyIdsDetector.rule_catalogue(), C.RULES)

    def test_attack_trace_fires_all_rules(self) -> None:
        trace = build_attack_trace()
        alerts = DigitalKeyIdsDetector().inspect(trace)
        self.assertGreaterEqual(len(alerts), 28)
        fired = {a.rule_id for a in alerts}
        self.assertEqual(fired, set(C.RULES))

    def test_hardened_trace_alerts(self) -> None:
        trace = build_hardened_trace()
        alerts = DigitalKeyIdsDetector().inspect(trace)
        fired = {a.rule_id for a in alerts}
        self.assertGreaterEqual(len(fired), 12)
        self.assertIn("DKEY_UWB_STS_SUBTEMPLATE_MISMATCH", fired)
        self.assertIn("DKEY_TRANSCRIPT_HASH_MISMATCH", fired)
        self.assertIn("DKEY_KEY_REVOKED_USE", fired)
        self.assertNotIn("DKEY_CLASSICAL_SUITE_ACCEPTED", fired)
        self.assertNotIn("DKEY_BLE_HANDSHAKE_TIMEOUT", fired)

    def test_synthetic_rule_triggers(self) -> None:
        det = DigitalKeyIdsDetector()
        evs = [
            {"seq": 0, "type": "SUITE", "session_id": "s", "key_id": "k",
             "suite_offered": C.SUITE_BOTH, "suite_negotiated": "CLASSICAL"},
            {"seq": 1, "type": "BLE_TRANSPORT", "session_id": "s", "key_id": "k",
             "declared_total": 65535, "duplicate_fragments": 3, "fragment_count": 500,
             "timeout": True},
            {"seq": 2, "type": "KEY_CHECK", "session_id": "s", "key_id": "k",
             "revoked": True, "key_revoked_epoch": 42, "vehicle_revocation_epoch": 41,
             "delegation_depth": 2},
            {"seq": 3, "type": "AUTH", "session_id": "s", "key_id": "k",
             "transcript_bound": False, "transcript_match": False, "auth_ok": True},
            {"seq": 4, "type": "UWB_ROUND", "session_id": "s", "key_id": "k", "round_index": 0,
             "advance_ns": 30.0, "subtemplate_corr": 0.5, "sync_divergence_ns": 25.0},
            {"seq": 5, "type": "UWB_SUMMARY", "session_id": "s", "key_id": "k",
             "sts_index_start": 0, "sts_digest_match": True, "round_spread_m": 3.0},
        ]
        alerts = det.inspect(evs)
        fired = {a.rule_id for a in alerts}
        for rule in (
            "DKEY_SUITE_DOWNGRADE", "DKEY_BLE_ARTIFACT_OVERSIZE", "DKEY_BLE_FRAGMENT_DUPLICATE",
            "DKEY_BLE_FRAGMENT_FLOOD", "DKEY_BLE_HANDSHAKE_TIMEOUT", "DKEY_KEY_REVOKED_USE",
            "DKEY_REVOCATION_EPOCH_STALE", "DKEY_DELEGATION_DEPTH_EXCEEDED",
            "DKEY_AUTH_TRANSCRIPT_UNBOUND", "DKEY_TRANSCRIPT_HASH_MISMATCH",
            "DKEY_UWB_TOF_ADVANCE", "DKEY_UWB_STS_SUBTEMPLATE_MISMATCH",
            "DKEY_UWB_TOF_SYNC_DIVERGENCE", "DKEY_UWB_DISTANCE_SPREAD",
        ):
            self.assertIn(rule, fired)
        # Second session with the same STS index start → replay rule fires.
        alerts2 = det.inspect([
            {"seq": 6, "type": "UWB_SUMMARY", "session_id": "s2", "key_id": "k",
             "sts_index_start": 0, "sts_digest_match": True, "round_spread_m": 0.1},
        ])
        self.assertIn("DKEY_STS_INDEX_REPLAY_OR_DIGEST_MISMATCH", {a.rule_id for a in alerts2})

    def test_cli_exit_codes(self) -> None:
        for mode, expected in (("attack", 2), ("hardened", 2), ("benign", 0)):
            proc = subprocess.run(
                [sys.executable, "detect.py", "--mode", mode],
                cwd=LAB_ROOT, capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(proc.returncode, expected, f"{mode}: {proc.stdout}\n{proc.stderr}")
            if expected == 0:
                self.assertIn("OK: 0 alerts", proc.stdout)
            else:
                self.assertIn("DETECTED:", proc.stdout)


if __name__ == "__main__":
    unittest.main()
