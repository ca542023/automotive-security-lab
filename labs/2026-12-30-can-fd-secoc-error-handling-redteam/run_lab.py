"""CLI demo: CAN-FD / AUTOSAR SecOC configuration-aware & error-handling red teaming.

Covers: Random vs Stateful fuzzer (multi-seed), VULNERABLE vs HARDENED per attack,
benign baseline, 21-rule IDS, parameter sweeps and hardened-path latency benchmarks.
"""

from __future__ import annotations

from cansecoc import sweep
from cansecoc.constants import ALL_VULNS, RULES, VULN_SHORT
from cansecoc.detector import detect_events
from cansecoc.fuzzer import run_benign_traffic, run_random_fuzzer, run_stateful_fuzzer
from cansecoc.runner import run_attack_suite


def main() -> None:
    print("=== Track 3: CAN-FD / AUTOSAR SecOC Configuration-Aware & Error-Handling Red Teaming ===")
    print("    (CAST-SecOC · WeepingCAN · CANOX/Scan-Then-Strike · Cho&Shin · ERACAN · CANDIDS/TAC-IDS)\n")

    # 1. Random fuzzer, 10 seeds × 600 probes
    rand_hits = []
    per_vuln: dict[str, int] = {v: 0 for v in ALL_VULNS}
    for seed in range(10):
        r = run_random_fuzzer(hardened=False, budget=600, seed=seed)
        rand_hits.append(len(r.vulns_found))
        for v in r.vulns_found:
            per_vuln[v] += 1
    avg_rand = sum(rand_hits) / len(rand_hits)
    print(f"[RandomSecOcFuzzer | 10 seeds x 600 probes = 6,000] avg vulns found: "
          f"{avg_rand:.2f} / {len(ALL_VULNS)} (per-seed {rand_hits})")
    print("  per-vuln hit rate: " + ", ".join(
        f"{VULN_SHORT[v]}={per_vuln[v]}/10" for v in ALL_VULNS))

    # 2. Stateful configuration-aware fuzzer — VULNERABLE
    res_v = run_stateful_fuzzer(hardened=False)
    print(f"\n[StatefulSecOcRedTeamFuzzer | VULNERABLE] probes={res_v.probes_sent}, "
          f"found={len(res_v.vulns_found)} / {len(ALL_VULNS)}")
    for v in ALL_VULNS:
        print(f"  - {v}: probe #{res_v.vulns_found.get(v)} | {res_v.reproducers.get(v, 'NOT FOUND')}")
    print(f"  config fingerprint: {res_v.config_fingerprint}")

    # 3. Stateful configuration-aware fuzzer — HARDENED
    res_h = run_stateful_fuzzer(hardened=True)
    blocked = sum(1 for e in res_h.events if e.blocked)
    print(f"\n[StatefulSecOcRedTeamFuzzer | HARDENED] probes={res_h.probes_sent}, "
          f"found={len(res_h.vulns_found)} / {len(ALL_VULNS)}, blocked events={blocked}")
    print(f"  config fingerprint: {res_h.config_fingerprint}")

    # 4. Per-attack isolation (VULNERABLE vs HARDENED)
    print("\n[Attack suite | isolated VULNERABLE vs HARDENED]")
    outcomes = run_attack_suite()
    for o in outcomes:
        print(f"  {o.attack_id} {o.vuln}")
        print(f"     VULNERABLE success={o.vulnerable_succeeded} reason={o.vulnerable_reason}")
        print(f"     HARDENED   success={o.hardened_succeeded} reason={o.hardened_reason}")
        keys = ("trunc_fv_bits", "acceptance_window", "fv_delta", "stale_age_frames", "accepted",
                "mac_bits", "attempts", "locked", "lockout_frames", "rollback_replay_accepted",
                "bus_off_at_attempt", "early_guard_at_attempt", "err", "deadline_misses",
                "miss_rate", "queue_overflows", "max_latency_ms", "bus_load",
                "config_applied", "unauth_delivered", "naive_alert_at_error",
                "entropy_alert_at_error")
        vm = {k: o.vulnerable_metrics.get(k) for k in keys if k in o.vulnerable_metrics}
        hm = {k: o.hardened_metrics.get(k) for k in keys if k in o.hardened_metrics}
        print(f"     V-metrics {vm}")
        print(f"     H-metrics {hm}")

    # 5. Benign baseline
    benign = run_benign_traffic()
    b_alerts = detect_events(benign.events)
    print(f"\n[BENIGN baseline | hardened] events={benign.probes_sent}, blocked={benign.blocked}, "
          f"triggered={benign.triggered}, IDS alerts={len(b_alerts)}")

    # 6. IDS evaluation
    alerts_v = detect_events(res_v.events)
    alerts_h = detect_events(res_h.events)
    rules_v = sorted({a.rule_id for a in alerts_v})
    rules_h = sorted({a.rule_id for a in alerts_h})
    print(f"\n[IDS | {len(RULES)} rules] vulnerable trace: {len(alerts_v)} alerts / {len(rules_v)} rules | "
          f"hardened trace: {len(alerts_h)} alerts / {len(rules_h)} rules | benign: {len(b_alerts)}")
    print("  rules fired (vulnerable trace): " + ", ".join(rules_v))
    print("  rules fired (hardened trace):   " + ", ".join(rules_h))
    print("  rules NOT in either trace (covered by unit tests): "
          + ", ".join(sorted(set(RULES) - set(rules_v) - set(rules_h))))

    # 7. Sweeps summary
    print("\n[Sweeps]")
    s = sweep.run_all_sweeps()
    for k, rows in s.items():
        print(f"  {k}: {len(rows)} rows")
    print("  -- trunc_fv_bits (vulnerable replay alias horizon):")
    for row in s["trunc_fv_bits"]:
        if row["profile"] == "VULNERABLE":
            print(f"     {row['trunc_fv_bits']:>2} bits → {row['full_space_frames']:>5} frames "
                  f"({row['stale_age_frames']} stale) → accepted={row['replay_accepted']} "
                  f"reason={row['reason']}")
    print("  -- mac_bits:")
    for row in s["mac_bits"]:
        print(f"     {row['mac_bits']:>2} bits → expected {row['expected_attempts']:.3g} attempts "
              f"({row['expected_online_time_s']:.3g} s @400µs) measured={row['vulnerable_measured_attempts']} "
              f"hardened_max={row['hardened_max_attempts']}")
    print("  -- fvm_sync_jump (vulnerable lockout frames):")
    print("     " + ", ".join(f"{r['jump']}→{r['vulnerable_lockout_frames']}" for r in s["fvm_sync_jump"]))
    print("  -- fvm_sync_rollback:")
    for row in s["fvm_sync_rollback"]:
        print(f"     -{row['rollback_frames']:>3} → vuln replay accepted={row['vulnerable_replay_accepted']} "
              f"({row['vulnerable_replay_reason']}) | hardened={row['hardened_replay_accepted']} "
              f"({row['hardened_replay_reason']})")
    print("  -- weeping_busoff:")
    for row in s["weeping_busoff"]:
        print(f"     {row['profile']:<10} pool={row['position_pool']:>2} → bus_off={row['bus_off_reached']} "
              f"at={row['bus_off_at_attempt']} passive={row['error_passive_at_attempt']} "
              f"guard={row['early_guard_at_attempt']} naive={row['naive_alert_at_error']} "
              f"entropy={row['entropy_alert_at_error']}")
    print("  -- fault_confinement_config:")
    for row in s["fault_confinement_config"]:
        print(f"     retransmit={row['auto_retransmit']} early_guard={row['tec_early_guard']} → "
              f"bus_off_at={row['bus_off_at_attempt']} retransmissions={row['retransmissions_total']} "
              f"early_guard_at={row['early_guard_at_attempt']}")
    print("  -- bus_load:")
    for row in s["bus_load"]:
        print(f"     load={row['flood_load_target']:.2f} ({row['flood_rate_fps']:.0f} fps) → "
              f"vuln misses={row['vulnerable_misses']:>3}/100 overflows={row['vulnerable_overflows']:>3} "
              f"max_lat={row['vulnerable_max_latency_ms']} | hardened misses={row['hardened_misses']} "
              f"max_lat={row['hardened_max_latency_ms']} ingress_rejected={row['hardened_ingress_rejected']}")
    print("  -- verify_capacity (critical bus load = frame_time/verify_us):")
    for row in s["verify_capacity"]:
        if row["flood_load_target"] in (0.80, 0.90):
            print(f"     verify_us={row['verify_us']:.0f} critical_load={row['critical_bus_load']} "
                  f"load={row['flood_load_target']:.2f} ρ={row['verify_utilization']} "
                  f"misses={row['misses']} ({row['miss_rate']:.0%})")
    print("  -- queue_capacity:")
    for row in s["queue_capacity"]:
        print(f"     cap={row['queue_capacity']:>2} load={row['flood_load_target']:.2f} → "
              f"misses={row['vulnerable_misses']} max_lat={row['vulnerable_max_latency_ms']} "
              f"overflows={row['vulnerable_overflows']}")
    print("  -- config_failopen:")
    for row in s["config_failopen"]:
        print(f"     {row['field']}:={row['new_value']} → vuln applied={row['vulnerable_applied']} "
              f"unauth_delivered={row['vulnerable_unauth_delivered']} | hardened applied="
              f"{row['hardened_applied']} ({row['hardened_reason']})")

    # 8. Guard latency (± pure-Python reference)
    lat = sweep.benchmark_guard_latency(n=2000, repeats=3)
    print("\n[Latency | pure Python, n=2,000 x 3 repeats]")
    for r in lat:
        print(f"  {r['guard']:<28} mean={r['mean_us']:>6.2f} µs p50={r['p50_us']:>6.2f} "
              f"p95={r['p95_us']:>6.2f} p99={r['p99_us']:>6.2f}")


if __name__ == "__main__":
    main()
