"""Demo runner: Baseline Random Fuzzer vs State-Aware Red Team Fuzzer + Safety Envelope + IDS."""

from __future__ import annotations

from udsredteam import (
    EcuProfile,
    RandomByteFuzzer,
    SafetyEnvelope,
    SimulatedUdsEcu,
    StatefulRedTeamFuzzer,
    UdsRedTeamDetector,
    VehicleSafetyContext,
)


def main() -> None:
    print("=== 1. Baseline RandomByteFuzzer (300 requests, Bench/Parked) ===")
    ecu_rand = SimulatedUdsEcu(profile=EcuProfile.VULNERABLE)
    env_rand = SafetyEnvelope(VehicleSafetyContext(speed_kmh=0.0, gear="P", bench_mode=True))
    rep_rand = RandomByteFuzzer(seed=42).run(ecu_rand, env_rand, budget=300)
    print(
        f"  sent={rep_rand.requests_sent}  states={rep_rand.states_discovered}  "
        f"coverage={rep_rand.state_sid_coverage}  vulns={len(rep_rand.unique_vuln_classes)}/6 -> {sorted(rep_rand.unique_vuln_classes)}"
    )

    print("\n=== 2. StatefulRedTeamFuzzer on VULNERABLE ECU (Bench/Parked) ===")
    ecu_vuln = SimulatedUdsEcu(profile=EcuProfile.VULNERABLE)
    env_vuln = SafetyEnvelope(VehicleSafetyContext(speed_kmh=0.0, gear="P", bench_mode=True))
    rep_vuln = StatefulRedTeamFuzzer(seed=2026).run(ecu_vuln, env_vuln)
    print(
        f"  sent={rep_vuln.requests_sent}  states={rep_vuln.states_discovered}  "
        f"coverage={rep_vuln.state_sid_coverage}  vulns={len(rep_vuln.unique_vuln_classes)}/6"
    )
    for f in rep_vuln.findings:
        seq_hex = " -> ".join(step.hex() for step in f.reproducer)
        print(f"    - [{f.vuln_class}] {f.severity} | oob={f.oob_bytes}B | repro={seq_hex}")

    print("\n=== 3. StatefulRedTeamFuzzer on HARDENED ECU (Bench/Parked) ===")
    ecu_hard = SimulatedUdsEcu(profile=EcuProfile.HARDENED)
    env_hard = SafetyEnvelope(VehicleSafetyContext(speed_kmh=0.0, gear="P", bench_mode=True))
    rep_hard = StatefulRedTeamFuzzer(seed=2026).run(ecu_hard, env_hard)
    print(
        f"  sent={rep_hard.requests_sent}  crashes={ecu_hard.crash_count}  "
        f"vulns={len(rep_hard.unique_vuln_classes)}/6"
    )

    print("\n=== 4. Safety Envelope while Driving (60 km/h, Gear D) ===")
    ecu_drv = SimulatedUdsEcu(profile=EcuProfile.VULNERABLE)
    env_drv = SafetyEnvelope(VehicleSafetyContext(speed_kmh=60.0, gear="D", bench_mode=False))
    rep_drv = StatefulRedTeamFuzzer(seed=2026).run(ecu_drv, env_drv)
    print(
        f"  sent={rep_drv.requests_sent}  safety_blocked={rep_drv.safety_blocked}  "
        f"crashes={ecu_drv.crash_count}"
    )

    print("\n=== 5. UDS Red-Team IDS Detection ===")
    detector = UdsRedTeamDetector()
    alerts_vuln = detector.analyze(rep_vuln.trace)
    alerts_hard = detector.analyze(rep_hard.trace)
    print(f"  Vulnerable trace alerts: {len(alerts_vuln)} ({len({a.rule_id for a in alerts_vuln})} unique rules)")
    print(f"  Hardened trace alerts:   {len(alerts_hard)} ({len({a.rule_id for a in alerts_hard})} unique rules)")


if __name__ == "__main__":
    main()
