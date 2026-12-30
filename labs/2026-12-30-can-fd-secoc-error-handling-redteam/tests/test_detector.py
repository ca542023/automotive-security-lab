"""Unit tests for the 21-rule IDS over CAN-FD / SecOC red-team telemetry."""

from __future__ import annotations

import os
import subprocess
import sys
import unittest

from cansecoc import constants as C
from cansecoc.detector import detect_events
from cansecoc.fuzzer import run_benign_traffic, run_stateful_fuzzer
from cansecoc.models import EcuEvent
from cansecoc.runner import run_attack_suite

LAB_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _rules(events):
    return {a.rule_id for a in detect_events(events)}


class TestRuleCoverage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = run_stateful_fuzzer(hardened=False)
        cls.h = run_stateful_fuzzer(hardened=True)
        cls.outcomes = {o.attack_id: o for o in run_attack_suite()}

    def test_total_rule_count(self):
        self.assertEqual(len(C.RULES), 21)
        self.assertEqual(len(set(C.RULES)), 21)

    def test_all_21_rules_fired_across_vulnerable_and_hardened_traces(self):
        fired = _rules(self.v.events) | _rules(self.h.events)
        self.assertEqual(fired, set(C.RULES))

    def test_vulnerable_trace_rule_set(self):
        expected = {
            "SECOC_FV_TRUNC_SHORT", "SECOC_FV_REPLAY", "SECOC_FV_ACCEPTANCE_SKIP",
            "SECOC_MAC_BRUTE_FORCE", "SECOC_MAC_TRUNC_SHORT", "SECOC_FAIL_OPEN_DELIVERED",
            "SECOC_CONFIG_MUTATION", "SECOC_FVM_SYNC_UNAUTH", "SECOC_FVM_SYNC_JUMP",
            "SECOC_FVM_SYNC_ROLLBACK", "SECOC_FV_LOCKOUT", "CAN_TEC_RAPID_AUGMENT",
            "CAN_ERROR_POSITION_RANDOMIZED", "CAN_ERROR_PASSIVE", "CAN_BUS_OFF",
            "CAN_AUTO_RETRANSMIT_DISABLED", "SECOC_QUEUE_OVERFLOW",
            "SECOC_FLOOD_AND_DEADLINE_MISS",
        }
        self.assertEqual(_rules(self.v.events), expected)

    def test_hardened_trace_rule_set(self):
        expected = {
            "SECOC_FV_REPLAY", "SECOC_VERIFY_LOCKDOWN", "SECOC_CONFIG_TAMPER_REJECTED",
            "SECOC_FVM_SYNC_UNAUTH", "SECOC_FVM_SYNC_JUMP", "SECOC_FVM_SYNC_ROLLBACK",
            "CAN_ERROR_POSITION_RANDOMIZED", "CAN_TEC_RAPID_AUGMENT", "CAN_TEC_EARLY_GUARD",
            "SECOC_FLOOD_AND_DEADLINE_MISS",
        }
        self.assertEqual(_rules(self.h.events), expected)

    def test_benign_zero_alerts(self):
        trace = run_benign_traffic()
        self.assertEqual(detect_events(trace.events), [])

    def test_per_attack_rule_mapping(self):
        o = self.outcomes
        self.assertIn("SECOC_FV_REPLAY", _rules(o["A1"].vulnerable_events))
        self.assertIn("SECOC_FV_ACCEPTANCE_SKIP", _rules(o["A1"].vulnerable_events))
        self.assertIn("SECOC_FV_REPLAY", _rules(o["A1"].hardened_events))

        self.assertIn("SECOC_MAC_BRUTE_FORCE", _rules(o["A2"].vulnerable_events))
        self.assertIn("SECOC_MAC_TRUNC_SHORT", _rules(o["A2"].vulnerable_events))
        self.assertIn("SECOC_VERIFY_LOCKDOWN", _rules(o["A2"].hardened_events))

        self.assertIn("SECOC_FVM_SYNC_UNAUTH", _rules(o["A3"].vulnerable_events))
        self.assertIn("SECOC_FVM_SYNC_JUMP", _rules(o["A3"].vulnerable_events))
        self.assertIn("SECOC_FVM_SYNC_ROLLBACK", _rules(o["A3"].vulnerable_events))
        self.assertIn("SECOC_FV_LOCKOUT", _rules(o["A3"].vulnerable_events))
        self.assertIn("SECOC_FVM_SYNC_UNAUTH", _rules(o["A3"].hardened_events))

        self.assertIn("CAN_BUS_OFF", _rules(o["A4"].vulnerable_events))
        self.assertIn("CAN_ERROR_PASSIVE", _rules(o["A4"].vulnerable_events))
        self.assertIn("CAN_TEC_RAPID_AUGMENT", _rules(o["A4"].vulnerable_events))
        self.assertIn("CAN_ERROR_POSITION_RANDOMIZED", _rules(o["A4"].vulnerable_events))
        self.assertIn("CAN_AUTO_RETRANSMIT_DISABLED", _rules(o["A4"].vulnerable_events))
        self.assertIn("CAN_TEC_EARLY_GUARD", _rules(o["A4"].hardened_events))
        self.assertNotIn("CAN_BUS_OFF", _rules(o["A4"].hardened_events))

        self.assertIn("SECOC_QUEUE_OVERFLOW", _rules(o["A5"].vulnerable_events))
        self.assertIn("SECOC_FLOOD_AND_DEADLINE_MISS", _rules(o["A5"].vulnerable_events))
        self.assertIn("SECOC_FLOOD_AND_DEADLINE_MISS", _rules(o["A5"].hardened_events))
        self.assertNotIn("SECOC_QUEUE_OVERFLOW", _rules(o["A5"].hardened_events))

        self.assertIn("SECOC_CONFIG_MUTATION", _rules(o["A6"].vulnerable_events))
        self.assertIn("SECOC_FAIL_OPEN_DELIVERED", _rules(o["A6"].vulnerable_events))
        self.assertIn("SECOC_CONFIG_TAMPER_REJECTED", _rules(o["A6"].hardened_events))
        self.assertNotIn("SECOC_FAIL_OPEN_DELIVERED", _rules(o["A6"].hardened_events))

    def test_alert_severity_present_and_critical_on_impact(self):
        alerts = detect_events(self.v.events)
        by_rule = {}
        for a in alerts:
            by_rule.setdefault(a.rule_id, a)
        self.assertEqual(by_rule["SECOC_FAIL_OPEN_DELIVERED"].severity, "CRITICAL")
        self.assertEqual(by_rule["CAN_BUS_OFF"].severity, "CRITICAL")
        self.assertEqual(by_rule["SECOC_FLOOD_AND_DEADLINE_MISS"].severity, "CRITICAL")
        self.assertEqual(by_rule["SECOC_MAC_BRUTE_FORCE"].severity, "CRITICAL")


class TestSyntheticRules(unittest.TestCase):
    """Rules that are easier to isolate with single crafted EcuEvents."""

    def test_fv_lockout_fires_exactly_on_streak_three(self):
        events = [
            EcuEvent("secoc_rx", "ECU-SENDER", {"trunc_fv_bits": 16, "mac_bits": 64,
                                               "fv_mismatch_streak": n, "accepted": False},
                     blocked=True, reason=C.REASON_FV_MISMATCH)
            for n in (1, 2, 3, 4)
        ]
        alerts = [a for a in detect_events(events) if a.rule_id == "SECOC_FV_LOCKOUT"]
        self.assertEqual(len(alerts), 1)

    def test_verify_lockdown_rule(self):
        ev = EcuEvent("secoc_rx", "ECU", {"trunc_fv_bits": 16, "mac_bits": 64,
                                         "verify_locked": True, "verify_failures": 4},
                      blocked=True, reason=C.REASON_VERIFY_LOCKED)
        rules = _rules([ev])
        self.assertIn("SECOC_VERIFY_LOCKDOWN", rules)

    def test_queue_overflow_and_deadline_miss_events(self):
        events = [
            EcuEvent("queue", "ECU", {"action": "queue_overflow", "t_ms": 1.0,
                                      "queue_capacity": 8, "reserve_safety_slots": 0}),
            EcuEvent("queue", "ECU", {"action": "deadline_miss", "t_ms": 2.0, "latency_ms": None,
                                      "miss_reason": "queue_overflow", "deadline_ms": 5.0,
                                      "frame_id": C.SAFETY_FRAME_ID}),
        ]
        rules = _rules(events)
        self.assertEqual(rules, {"SECOC_QUEUE_OVERFLOW", "SECOC_FLOOD_AND_DEADLINE_MISS"})

    def test_config_rules(self):
        applied = EcuEvent("config", "DIAG", {"field": "fail_open_on_fv_mismatch", "applied": True,
                                              "old_value": False, "new_value": True,
                                              "config_digest_before": "a" * 64,
                                              "config_digest_after": "b" * 64})
        rejected = EcuEvent("config", "DIAG", {"field": "fail_open_on_fv_mismatch", "applied": False,
                                               "new_value": True, "tamper_rejected": True},
                            blocked=True, reason=C.REASON_CONFIG_TAMPER)
        self.assertEqual(_rules([applied]), {"SECOC_CONFIG_MUTATION"})
        self.assertEqual(_rules([rejected]), {"SECOC_CONFIG_TAMPER_REJECTED"})

    def test_early_guard_and_autoretransmit_rules(self):
        ev = EcuEvent("can_tx", "ECU", {
            "action": "tx_bit_error", "error_position": 5, "tec_after": 96, "tec_reached": 96,
            "errors_in_200ms": 12, "early_guard": True, "auto_retransmit": True,
            "state_transition": None, "bus_off": False,
        }, blocked=True, reason=C.REASON_CAN_EARLY_GUARD)
        rules = _rules([ev])
        self.assertIn("CAN_TEC_EARLY_GUARD", rules)
        self.assertNotIn("CAN_AUTO_RETRANSMIT_DISABLED", rules)


class TestDetectCli(unittest.TestCase):
    def _run(self, mode: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, os.path.join(LAB_DIR, "detect.py"), mode],
            cwd=LAB_DIR, capture_output=True, text=True, timeout=120,
        )

    def test_detect_attack_exit_2(self):
        p = self._run("attack")
        self.assertEqual(p.returncode, 2)
        self.assertIn("mode=attack", p.stdout)

    def test_detect_hardened_exit_2(self):
        p = self._run("hardened")
        self.assertEqual(p.returncode, 2)
        self.assertIn("mode=hardened", p.stdout)

    def test_detect_benign_exit_0(self):
        p = self._run("benign")
        self.assertEqual(p.returncode, 0)
        self.assertIn("alerts=0", p.stdout)


if __name__ == "__main__":
    unittest.main()
