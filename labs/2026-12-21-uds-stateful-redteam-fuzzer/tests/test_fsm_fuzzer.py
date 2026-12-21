"""Unit tests for FSM learner, RandomByteFuzzer baseline, and StatefulRedTeamFuzzer."""

import unittest

from udsredteam import (
    ALL_VULN_CLASSES,
    EcuProfile,
    RandomByteFuzzer,
    SafetyEnvelope,
    SimulatedUdsEcu,
    StatefulRedTeamFuzzer,
    VehicleSafetyContext,
)


class TestFuzzerAndFsm(unittest.TestCase):
    def test_stateful_fuzzer_finds_all_six_vulns_on_vulnerable_ecu(self) -> None:
        ecu = SimulatedUdsEcu(profile=EcuProfile.VULNERABLE)
        env = SafetyEnvelope(VehicleSafetyContext(speed_kmh=0.0, gear="P", bench_mode=True))
        rep = StatefulRedTeamFuzzer(seed=2026).run(ecu, env)
        self.assertEqual(rep.unique_vuln_classes, set(ALL_VULN_CLASSES))
        self.assertGreaterEqual(rep.states_discovered, 3)
        self.assertLessEqual(rep.requests_sent, 30)

    def test_stateful_fuzzer_finds_zero_vulns_on_hardened_ecu(self) -> None:
        ecu = SimulatedUdsEcu(profile=EcuProfile.HARDENED)
        env = SafetyEnvelope(VehicleSafetyContext(speed_kmh=0.0, gear="P", bench_mode=True))
        rep = StatefulRedTeamFuzzer(seed=2026).run(ecu, env)
        self.assertEqual(len(rep.findings), 0)
        self.assertEqual(ecu.crash_count, 0)

    def test_stateful_outperforms_random_baseline(self) -> None:
        ecu_r = SimulatedUdsEcu(profile=EcuProfile.VULNERABLE)
        env_r = SafetyEnvelope(VehicleSafetyContext(speed_kmh=0.0, gear="P", bench_mode=True))
        rep_r = RandomByteFuzzer(seed=42).run(ecu_r, env_r, budget=300)

        ecu_s = SimulatedUdsEcu(profile=EcuProfile.VULNERABLE)
        env_s = SafetyEnvelope(VehicleSafetyContext(speed_kmh=0.0, gear="P", bench_mode=True))
        rep_s = StatefulRedTeamFuzzer(seed=2026).run(ecu_s, env_s)

        self.assertGreater(len(rep_s.unique_vuln_classes), len(rep_r.unique_vuln_classes))
        self.assertGreater(rep_s.states_discovered, rep_r.states_discovered)

    def test_driving_mode_triggers_safety_envelope(self) -> None:
        ecu = SimulatedUdsEcu(profile=EcuProfile.VULNERABLE)
        env = SafetyEnvelope(VehicleSafetyContext(speed_kmh=60.0, gear="D", bench_mode=False))
        rep = StatefulRedTeamFuzzer(seed=2026).run(ecu, env)
        self.assertGreaterEqual(rep.safety_blocked, 3)


if __name__ == "__main__":
    unittest.main()
