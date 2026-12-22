"""Multi-seed efficiency and budget sweep for UDS Stateful Red-Team Fuzzer."""

from __future__ import annotations

import json
import statistics
import time

from .fuzzer import RandomByteFuzzer, StatefulRedTeamFuzzer
from .safety_envelope import SafetyEnvelope, VehicleSafetyContext
from .target_ecu import EcuProfile, SimulatedUdsEcu


def run_random_budget_sweep(
    budgets: tuple[int, ...] = (25, 100, 300, 600),
    seeds: range = range(10),
) -> list[dict]:
    rows: list[dict] = []
    for budget in budgets:
        vulns_found = []
        states_found = []
        for seed in seeds:
            ecu = SimulatedUdsEcu(profile=EcuProfile.VULNERABLE)
            env = SafetyEnvelope(VehicleSafetyContext(speed_kmh=0.0, gear="P", bench_mode=True))
            rep = RandomByteFuzzer(seed=seed).run(ecu, env, budget=budget)
            vulns_found.append(len(rep.unique_vuln_classes))
            states_found.append(rep.states_discovered)
        rows.append(
            {
                "fuzzer": "RandomByteFuzzer",
                "budget": budget,
                "seeds": len(seeds),
                "mean_vulns": round(statistics.mean(vulns_found), 2),
                "max_vulns": max(vulns_found),
                "mean_states": round(statistics.mean(states_found), 2),
            }
        )
    return rows


def run_stateful_seed_sweep(seeds: range = range(10)) -> dict:
    sent_list = []
    vulns_found = []
    states_found = []
    elapsed_ms = []
    for seed in seeds:
        ecu = SimulatedUdsEcu(profile=EcuProfile.VULNERABLE)
        env = SafetyEnvelope(VehicleSafetyContext(speed_kmh=0.0, gear="P", bench_mode=True))
        t0 = time.perf_counter()
        rep = StatefulRedTeamFuzzer(seed=seed).run(ecu, env)
        elapsed_ms.append((time.perf_counter() - t0) * 1000.0)
        sent_list.append(rep.requests_sent)
        vulns_found.append(len(rep.unique_vuln_classes))
        states_found.append(rep.states_discovered)
    return {
        "fuzzer": "StatefulRedTeamFuzzer",
        "seeds": len(seeds),
        "mean_sent": round(statistics.mean(sent_list), 2),
        "mean_vulns": round(statistics.mean(vulns_found), 2),
        "min_vulns": min(vulns_found),
        "mean_states": round(statistics.mean(states_found), 2),
        "mean_elapsed_ms": round(statistics.mean(elapsed_ms), 3),
    }


def main() -> None:
    result = {
        "random_sweep": run_random_budget_sweep(),
        "stateful_sweep": run_stateful_seed_sweep(),
    }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
