"""Unit tests for 10-rule UDS Red-Team IDS."""

import unittest

from udsredteam import (
    EcuProfile,
    SafetyEnvelope,
    SimulatedUdsEcu,
    StatefulRedTeamFuzzer,
    TraceEvent,
    UdsRedTeamDetector,
    VehicleSafetyContext,
)


class TestDetector(unittest.TestCase):
    def test_clean_traffic_produces_zero_alerts(self) -> None:
        ecu = SimulatedUdsEcu(profile=EcuProfile.HARDENED)
        trace = []
        for req in (b"\x22\xf1\x90", b"\x3e\x00", b"\x22\xf1\x90"):
            resp = ecu.process_uds(req)
            trace.append(TraceEvent(ecu.tick, req, None, resp))
        alerts = UdsRedTeamDetector().analyze(trace)
        self.assertEqual(len(alerts), 0)

    def test_attack_trace_triggers_multiple_rules(self) -> None:
        ecu = SimulatedUdsEcu(profile=EcuProfile.VULNERABLE)
        env = SafetyEnvelope(VehicleSafetyContext(speed_kmh=0.0, gear="P", bench_mode=True))
        rep = StatefulRedTeamFuzzer(seed=2026).run(ecu, env)
        alerts = UdsRedTeamDetector().analyze(rep.trace)
        rules = {a.rule_id for a in alerts}
        self.assertIn("REDTEAM_0X27_SINGLE_BYTE_PROBE", rules)
        self.assertIn("REDTEAM_0X38_LEN_WRAP_PROBE", rules)
        self.assertIn("REDTEAM_STACK_BOUNDARY_PROBE", rules)
        self.assertIn("REDTEAM_UNAUTH_PRIVILEGED_SVC", rules)
        self.assertIn("REDTEAM_SESSION_LOCK_BYPASS_SEQ", rules)
        self.assertIn("REDTEAM_ISOTP_LEN_DESYNC", rules)
        self.assertIn("REDTEAM_SID_ENUMERATION_BURST", rules)

    def test_driving_attempt_triggers_safety_alert(self) -> None:
        ecu = SimulatedUdsEcu(profile=EcuProfile.VULNERABLE)
        env = SafetyEnvelope(VehicleSafetyContext(speed_kmh=70.0, gear="D", bench_mode=False))
        rep = StatefulRedTeamFuzzer(seed=2026).run(ecu, env)
        alerts = UdsRedTeamDetector().analyze(rep.trace)
        rules = {a.rule_id for a in alerts}
        self.assertIn("REDTEAM_SAFETY_CRITICAL_IN_DRIVE", rules)


if __name__ == "__main__":
    unittest.main()
