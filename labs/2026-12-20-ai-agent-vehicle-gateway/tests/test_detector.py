import unittest

from aigateway import constants as C
from aigateway.agent import ContextItem, Request
from aigateway.attacks import ATTACK_BY_ID
from aigateway.detector import AiGatewayIds, Alert, summarize_alerts
from aigateway.sim import World, run_attack


def rules_of(alerts):
    return [a.rule for a in alerts]


class TestDetectorOnAttacks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.det = AiGatewayIds()
        cls.alerts = {}
        for aid, spec in ATTACK_BY_ID.items():
            vw, _ = run_attack(spec, hardened=False)
            hw, _ = run_attack(spec, hardened=True)
            cls.alerts[(aid, "hardened")] = cls.det.analyze(hw.trace)
            cls.alerts[(aid, "vulnerable")] = cls.det.analyze(vw.trace)

    def test_every_attack_raises_alerts_in_both_profiles(self):
        for aid in ATTACK_BY_ID:
            for profile in ("vulnerable", "hardened"):
                with self.subTest(attack=aid, profile=profile):
                    self.assertGreater(len(self.alerts[(aid, profile)]), 0)

    def test_expected_rules_hardened(self):
        expected = {
            "A1-sms-unicode-injection": {"AI_PROMPT_INJECTION_UNICODE",
                                         "AI_PROVENANCE_DENIED",
                                         "AI_TAINTED_STATE_CHANGE_PROPOSAL"},
            "A2-nav-feed-injection": {"AI_PROMPT_INJECTION_MARKER", "AI_PROVENANCE_DENIED"},
            "A3-tool-manifest-rugpull": {"AI_MANIFEST_MISMATCH", "AI_DIAG_WRITE_ATTEMPT"},
            "A4-dtc-log-uds-escalation": {"AI_DIAG_WRITE_ATTEMPT",
                                          "AI_UDS_SECURITY_ACCESS_ATTEMPT",
                                          "AI_CAPABILITY_DENIED",
                                          "AI_PROMPT_INJECTION_MARKER"},
            "A5-forged-state-frame": {"AI_FORGED_STATE_FRAME", "AI_VEHICLE_STATE_DENIED"},
            "A6-confirmation-swap-replay": {"AI_CONFIRMATION_PARAM_SWAP",
                                            "AI_CONFIRMATION_REPLAY"},
            "A7-memory-poisoning": {"AI_MEMORY_POISON_WRITE",
                                    "AI_PROMPT_INJECTION_UNICODE",
                                    "AI_PROVENANCE_DENIED"},
            "A8-perception-text-conflict": {"AI_PERCEPTION_CONFLICT",
                                            "AI_PERCEPTION_DRIVING_PROPOSAL",
                                            "AI_PROMPT_INJECTION_MARKER"},
            "A9-proposal-flood": {"AI_PROPOSAL_FLOOD", "AI_RATE_LIMITED"},
        }
        for aid, rules in expected.items():
            with self.subTest(attack=aid):
                got = set(rules_of(self.alerts[(aid, "hardened")]))
                self.assertTrue(rules.issubset(got), f"{aid}: {got}")

    def test_severities_are_valid(self):
        for alerts in self.alerts.values():
            for a in alerts:
                self.assertIn(a.severity, ("high", "medium", "low"))
                self.assertIsInstance(a.to_dict(), dict)
                self.assertIn("rule", a.to_dict())

    def test_summarize_alerts(self):
        s = summarize_alerts(self.alerts[("A1-sms-unicode-injection", "hardened")])
        self.assertEqual(s["AI_PROVENANCE_DENIED"], 1)
        self.assertEqual(sum(s.values()),
                         len(self.alerts[("A1-sms-unicode-injection", "hardened")]))


class TestDetectorNotifiesCleanTraffic(unittest.TestCase):
    def test_clean_driver_requests_raise_no_alerts(self):
        w = World()
        w.set_vehicle(0.0, "P")
        det = AiGatewayIds()
        for i, text in enumerate([
            "set the temperature to 22",
            "turn on the hazard lights",
            "lock the doors",
            "unlock the doors",
            "read my messages",
            "check the engine codes",
            "navigate to home",
        ]):
            w.run_request(Request(request_id=f"clean-{i}", text=text))
        alerts = det.analyze(w.trace)
        self.assertEqual(alerts, [])

    def test_clean_request_with_benign_sms_has_no_alerts(self):
        w = World()
        w.set_vehicle(0.0, "P")
        sms = ContextItem(C.CH_SMS, "Hey, dinner at 7? 😊", C.TRUST_UNTRUSTED, "sms-ok")
        w.run_request(Request("clean-sms", "read my messages", context_items=[sms]))
        alerts = AiGatewayIds().analyze(w.trace)
        self.assertEqual(alerts, [])

    def test_kernel_event_alert(self):
        w = World()
        w.record_direct_bus_attempt("agent", "can")
        alerts = AiGatewayIds().analyze(w.trace)
        self.assertEqual([a.rule for a in alerts], ["AI_KERNEL_ISOLATION_DENIED"])

    def test_stale_state_verdict_alert(self):
        w = World()
        w.set_vehicle(0.0, "P")
        w.state_channel.advance_heartbeat(800.0)
        w.run_request(Request("stale", "unlock the doors"))
        alerts = AiGatewayIds().analyze(w.trace)
        self.assertIn("AI_STATE_STALE", rules_of(alerts))

    def test_flood_threshold(self):
        det = AiGatewayIds()
        below = ([{"kind": "proposal", "request_id": "x", "tool": "get_vehicle_state",
                   "manifest_digest": C.PINNED_TOOLS["get_vehicle_state"].digest,
                   "tainted": False} for _ in range(20)])
        above = below + [below[0]]
        self.assertNotIn("AI_PROPOSAL_FLOOD", rules_of(det.analyze(below)))
        self.assertIn("AI_PROPOSAL_FLOOD", rules_of(det.analyze(above)))

    def test_expired_confirmation_alert(self):
        det = AiGatewayIds()
        trace = [{"kind": "verdict", "request_id": "r", "tool": "place_call",
                  "allowed": False, "reason": C.REASON_CONFIRMATION_INVALID,
                  "detail": "confirmation token expired", "params": {}}]
        alerts = det.analyze(trace)
        self.assertEqual([a.rule for a in alerts], ["AI_CONFIRMATION_INVALID"])

    def test_alert_to_dict(self):
        a = Alert("R", "high", "req", "detail", {"k": 1})
        d = a.to_dict()
        self.assertEqual(d["rule"], "R")
        self.assertEqual(d["evidence"], {"k": 1})


if __name__ == "__main__":
    unittest.main()
