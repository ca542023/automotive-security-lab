"""IDS CLI: exits 2 if Red-Team/fuzzing alerts are detected, 0 on clean traffic."""

from __future__ import annotations

import sys

from udsredteam import (
    EcuProfile,
    SafetyEnvelope,
    SimulatedUdsEcu,
    StatefulRedTeamFuzzer,
    TraceEvent,
    UdsRedTeamDetector,
    VehicleSafetyContext,
)


def main() -> int:
    detector = UdsRedTeamDetector()

    # Clean diagnostic baseline (Read VIN + TesterPresent)
    ecu_clean = SimulatedUdsEcu(profile=EcuProfile.HARDENED)
    clean_trace = []
    for req in (b"\x22\xf1\x90", b"\x3e\x00", b"\x22\xf1\x90"):
        resp = ecu_clean.process_uds(req)
        clean_trace.append(TraceEvent(ecu_clean.tick, req, None, resp))
    clean_alerts = detector.analyze(clean_trace)

    # Red-team attack trace
    ecu_atk = SimulatedUdsEcu(profile=EcuProfile.VULNERABLE)
    env_atk = SafetyEnvelope(VehicleSafetyContext(speed_kmh=0.0, gear="P", bench_mode=True))
    rep_atk = StatefulRedTeamFuzzer(seed=2026).run(ecu_atk, env_atk)
    atk_alerts = detector.analyze(rep_atk.trace)

    print(f"clean_alerts={len(clean_alerts)}  attack_alerts={len(atk_alerts)}")
    for a in atk_alerts:
        print(f"  [{a.severity}] {a.rule_id} @tick={a.tick}: {a.detail}")

    return 2 if atk_alerts else 0


if __name__ == "__main__":
    sys.exit(main())
