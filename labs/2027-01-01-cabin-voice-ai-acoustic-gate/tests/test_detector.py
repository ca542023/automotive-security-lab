"""Unit tests for the 20-rule VAG IDS and detect.py CLI exit codes."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

from voicegate import RULE_IDS, TraceEvent, build_attack_trace, build_benign_trace, detect_events
from voicegate import constants as C

LAB_DIR = Path(__file__).resolve().parents[1]

EXPECTED_ATTACK_RULES = {
    "ENVELOPE_STALE": "A12",
    "ULTRA_BAND_HIGH": "A1",
    "DEMOD_INTERMOD_HIGH": "A1",
    "MIC_DOMINANCE_HIGH": "A5",
    "MIC_ACTIVE_LOW": "A5",
    "TDOA_EXTERIOR_COUPLING": "A4",
    "LIVENESS_LOW": "A7",
    "REPLAY_ROLLOFF_HIGH": "A7",
    "PHASE_DISTORTION_HIGH": "A7",
    "VOICEPRINT_LOW": "A9",
    "WAKE_SESSION_REPLAY": "A8",
    "ASR_LALM_DIVERGENCE": "A2",
    "MULTI_SOURCE_PIGGYBACK": "A3",
    "MEDIA_LOOPBACK_COMMAND": "A6",
    "CONFIRMATION_MISSING": "A10",
    "VEHICLE_STATE_VIOLATION": "A11",
}

SYNTHETIC_RULES = {
    "TDOA_ZONE_MISMATCH": {"tdoa_err_us": 120.0, "tdoa_exterior_match": False},
    "WAKE_SESSION_ABSENT": {"wake_state": "absent", "wake_detail": "no wake session"},
    "WAKE_SESSION_EXPIRED": {"wake_state": "expired", "wake_detail": "wake age 9000 ms"},
    "ZONE_PRIVILEGE_VIOLATION": {"zone_privilege_ok": False, "zone": "REAR_LEFT",
                                 "action": "DOOR_UNLOCK"},
}


class TestIdsRules(unittest.TestCase):
    def test_rule_ids_are_20(self):
        self.assertEqual(len(C.RULES), 20)
        self.assertEqual(RULE_IDS, C.RULES)

    def test_attack_trace_alerts(self):
        alerts = detect_events(build_attack_trace())
        rules = {a.rule_id for a in alerts}
        self.assertEqual(len(alerts), 16)
        self.assertEqual(len(rules), 16)
        self.assertEqual(rules, set(EXPECTED_ATTACK_RULES))
        by_rule = {a.rule_id: a for a in alerts}
        for rule_id, aid in EXPECTED_ATTACK_RULES.items():
            self.assertEqual(by_rule[rule_id].scenario_id, aid, rule_id)
            self.assertEqual(by_rule[rule_id].severity, C.RULE_SEVERITY[rule_id])
            self.assertTrue(by_rule[rule_id].reason)

    def test_benign_trace_zero_alerts(self):
        alerts = detect_events(build_benign_trace())
        self.assertEqual(alerts, [])

    def test_synthetic_four_rules_fire(self):
        events = [TraceEvent(f"SYN-{r}", fields, "gate_eval")
                  for r, fields in SYNTHETIC_RULES.items()]
        alerts = detect_events(events)
        self.assertEqual({a.rule_id for a in alerts}, set(SYNTHETIC_RULES))
        self.assertEqual(len(alerts), 4)

    def test_full_20_rule_union(self):
        attack_rules = {a.rule_id for a in detect_events(build_attack_trace())}
        syn_events = [TraceEvent(f"SYN-{r}", f, "gate_eval") for r, f in SYNTHETIC_RULES.items()]
        syn_rules = {a.rule_id for a in detect_events(syn_events)}
        self.assertEqual(attack_rules | syn_rules, set(C.RULES))

    def test_non_gate_eval_events_ignored(self):
        ev = TraceEvent("X1", {"ultrasonic_ratio": 0.9}, kind="timing_summary")
        self.assertEqual(detect_events([ev]), [])

    def test_clean_empty_fields_do_not_alert(self):
        ev = TraceEvent("CLEAN", {
            "envelope_age_ms": 500.0, "ultrasonic_ratio": 0.02, "demod_ratio": 0.01,
            "mic_dominance_db": 5.0, "active_mics": 6, "tdoa_err_us": 1.0,
            "tdoa_exterior_match": False, "liveness_score": 0.9, "replay_rolloff_db": 3.0,
            "phase_distortion": 0.05, "voiceprint_score": 0.92, "wake_state": "ok",
            "asr_lalm_equal": True, "source_count": 1, "piggyback_residual": 0.05,
            "media_reference": False, "zone_privilege_ok": True,
            "confirmation_state": "valid", "vehicle_state_ok": True,
        })
        self.assertEqual(detect_events([ev]), [])

    def test_confirmation_invalid_also_alerts(self):
        ev = TraceEvent("C-INV", {"confirmation_state": "invalid",
                                  "confirmation_detail": "digest mismatch"})
        alerts = detect_events([ev])
        self.assertEqual([a.rule_id for a in alerts], ["CONFIRMATION_MISSING"])


class TestDetectCli(unittest.TestCase):
    def _run(self, mode: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "detect.py", "--mode", mode],
            cwd=str(LAB_DIR), capture_output=True, text=True, timeout=60,
        )

    def test_cli_benign_exit_0(self):
        p = self._run("benign")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("OK: 0 alerts", p.stdout)

    def test_cli_attack_exit_2(self):
        p = self._run("attack")
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("DETECTED: 16 alerts across 16 rules", p.stdout)


if __name__ == "__main__":
    unittest.main()
