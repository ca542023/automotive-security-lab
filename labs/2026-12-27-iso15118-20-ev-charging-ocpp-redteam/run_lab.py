"""CLI demo: Random vs Stateful EV charging red teaming, Vulnerable vs Hardened, IDS."""

from __future__ import annotations

from evcharge.constants import ALL_VULNS
from evcharge.detector import detect_events
from evcharge.fuzzer import run_benign_session, run_random_fuzzer, run_stateful_fuzzer
from evcharge.sweep import (
    benchmark_guard_latency,
    sweep_boot_field_cap,
    sweep_overcurrent_tolerance,
    sweep_pnc_freshness,
    sweep_pnc_required_fields,
    sweep_profile_limit_cap,
    sweep_resume_window,
)
from evcharge.targets import ChargingStation, OcppNode


def _new_targets(hardened: bool) -> tuple[ChargingStation, OcppNode]:
    return ChargingStation(hardened=hardened), OcppNode(hardened=hardened)


def main() -> None:
    print("=== Track 3: EV Charging (ISO 15118-20 Plug & Charge / V2G · OCPP 2.0.1) Stateful Red Teaming ===\n")

    # 1. Multi-seed random fuzzer vs vulnerable target
    rand_hits = []
    for seed in range(10):
        evse, ocpp = _new_targets(hardened=False)
        res_r = run_random_fuzzer(evse, ocpp, budget=600, seed=seed)
        rand_hits.append(len(res_r.vulns_found))
    avg_rand = sum(rand_hits) / len(rand_hits)
    print(f"[RandomEvChargingFuzzer | 10 seeds x 600 probes] avg vulns found: {avg_rand:.2f} / {len(ALL_VULNS)} "
          f"(per-seed {rand_hits})")

    # 2. Stateful red-team fuzzer vs vulnerable target
    evse, ocpp = _new_targets(hardened=False)
    res_s = run_stateful_fuzzer(evse, ocpp)
    print(f"\n[StatefulEvChargingRedTeamFuzzer | VULNERABLE] probes={res_s.probes_sent}, "
          f"found={len(res_s.vulns_found)} / {len(ALL_VULNS)}")
    for v in ALL_VULNS:
        idx = res_s.vulns_found.get(v)
        print(f"  - {v}: probe #{idx} | {res_s.reproducers.get(v, 'NOT FOUND')}")
    print(f"  impact: billing_contract={evse.billing_contract}, charging_power_kw={evse.charging_power_kw}, "
          f"heap_overflow={ocpp.heap_overflow}, firmware_write={ocpp.firmware_write}, "
          f"profile_db_corrupt={ocpp.profile_db_corrupt}, restart_failures={ocpp.restart_failures}, "
          f"final_state={ocpp.state}")

    # 3. Stateful red-team fuzzer vs hardened target
    h_evse, h_ocpp = _new_targets(hardened=True)
    res_h = run_stateful_fuzzer(h_evse, h_ocpp)
    print(f"\n[StatefulEvChargingRedTeamFuzzer | HARDENED] probes={res_h.probes_sent}, "
          f"found={len(res_h.vulns_found)} / {len(ALL_VULNS)}")
    print(f"  blocked={sum(1 for e in res_h.events if e.blocked)}/{res_h.probes_sent}, "
          f"billing_contract={h_evse.billing_contract}, charging_power_kw={h_evse.charging_power_kw}, "
          f"heap_overflow={h_ocpp.heap_overflow}, profile_db_corrupt={h_ocpp.profile_db_corrupt}, "
          f"final_state={h_ocpp.state}, stopped_latched={h_ocpp.stopped_latched}")

    # 4. Benign baseline (legitimate session against hardened target)
    benign = run_benign_session(ChargingStation(hardened=True), OcppNode(hardened=True))
    b_alerts = detect_events(benign.events)
    print(f"\n[BENIGN baseline | hardened] probes={benign.probes_sent}, blocked={benign.blocked}, "
          f"triggered={benign.triggered}, IDS alerts={len(b_alerts)}")

    # 5. IDS evaluation
    alerts_v = detect_events(res_s.events)
    alerts_h = detect_events(res_h.events)
    rules_v = sorted({a.rule_id for a in alerts_v})
    rules_h = sorted({a.rule_id for a in alerts_h})
    print(f"\n[IDS] vulnerable trace: {len(alerts_v)} alerts / {len(rules_v)} rules | "
          f"hardened trace: {len(alerts_h)} alerts / {len(rules_h)} rules | benign: {len(b_alerts)}")
    for a in alerts_v:
        print(f"  [{a.severity}] {a.rule_id} ({a.peer_ip}) — {a.summary}")

    # 6. Sweep summary
    print("\n[Sweeps]")
    fresh = sweep_pnc_freshness()
    print(f"  PnC freshness {len(fresh)} rows | PnC field subsets {len(sweep_pnc_required_fields())} rows | "
          f"profile cap {len(sweep_profile_limit_cap())} rows | boot cap {len(sweep_boot_field_cap())} rows | "
          f"resume window {len(sweep_resume_window())} rows | overcurrent {len(sweep_overcurrent_tolerance())} rows")

    # 7. Guard latency
    lat = benchmark_guard_latency(n=1000, repeats=1)
    print("\n[Guard latency | n=1,000 pure Python]")
    for r in lat:
        print(f"  {r.guard:<26} mean={r.mean_us:.2f} us p50={r.p50_us:.2f} p95={r.p95_us:.2f} p99={r.p99_us:.2f}")


if __name__ == "__main__":
    main()
