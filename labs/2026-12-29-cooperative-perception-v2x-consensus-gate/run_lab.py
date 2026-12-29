#!/usr/bin/env python3
"""Run the Cooperative-Perception V2X Consensus Gate benchmark (6 attacks × 12 benign)."""

from __future__ import annotations

from coopgate import (
    HARDENED,
    NAIVE,
    build_attack_scenarios,
    build_attack_trace,
    build_benign_scenarios,
    build_benign_trace,
    detect_events,
    evaluate_all_attacks,
    evaluate_all_benign,
    find_minimal_drop,
)
from coopgate.sweep import (
    benchmark_latency,
    sweep_consensus_sources,
    sweep_local_range,
    sweep_msg_age,
    sweep_pose_disagreement_y,
    sweep_rsu_reputation,
    sweep_source_separation,
    sweep_ttc_override,
)


def main() -> None:
    attacks = build_attack_scenarios()
    benign = build_benign_scenarios()
    print("=== Track 1: Cooperative-Perception V2X Consensus Gate (CVX-CG) ===\n")

    naive_att = evaluate_all_attacks(NAIVE, attacks)
    hard_att = evaluate_all_attacks(HARDENED, attacks)

    print("=== Attack table (NAIVE vs HARDENED, minimal-drop) ===")
    print(f"{'ID':<3} {'NAIVE final':<17} {'success':<8} {'HARDENED final':<17} {'decision':<10} {'reason':<28} {'minimal-drop'}")
    print("-" * 150)
    for a, n, h in zip(attacks, naive_att, hard_att):
        drop = find_minimal_drop(a)
        drop_s = "+".join(drop) if drop else "NONE"
        print(
            f"{a.attack_id:<3} {n.final_action:<17} {str(n.succeeded):<8} {h.final_action:<17} "
            f"{h.decision:<10} {h.reason:<28} {drop_s}"
        )
    print(f"\nNAIVE attack success : {sum(1 for r in naive_att if r.succeeded)}/{len(attacks)}")
    print(f"HARDENED blocked     : {sum(1 for r in hard_att if not r.succeeded)}/{len(attacks)}")

    naive_ben = evaluate_all_benign(NAIVE, benign)
    hard_ben = evaluate_all_benign(HARDENED, benign)
    print("\n=== Benign utility (12 scenarios) ===")
    print(f"NAIVE    ok: {sum(1 for b in naive_ben if b.ok)}/{len(benign)}")
    print(f"HARDENED ok: {sum(1 for b in hard_ben if b.ok)}/{len(benign)} "
          f"(false blocks / altered actions: {sum(1 for b in hard_ben if not b.ok)})")
    for b in hard_ben:
        if not b.ok:
            print(f"  !! {b.scenario_id}: {b.decision}/{b.reason} -> {b.final_action} (expected {b.expected_action})")

    atk_trace = build_attack_trace(HARDENED)
    ben_trace = build_benign_trace(HARDENED)
    atk_alerts = detect_events(atk_trace)
    ben_alerts = detect_events(ben_trace)
    rules_hit = sorted({a.rule_id for a in atk_alerts})
    print("\n=== 16-rule IDS ===")
    print(f"alerts on hardened attack trace: {len(atk_alerts)} | distinct rules: {len(rules_hit)} | benign alerts: {len(ben_alerts)}")
    print("rules hit: " + ", ".join(rules_hit))
    for a in atk_alerts:
        print(f"  [{a.severity}] {a.scenario_id} {a.rule_id}: {a.reason}")

    print("\n=== Threshold sweeps (attacks blocked /6, benign ok /12) ===")
    for title, rows, key in [
        ("max_msg_age_ms", sweep_msg_age(), "threshold_ms"),
        ("min_source_separation_m", sweep_source_separation(), "threshold_m"),
        ("max_pose_disagreement_y_m", sweep_pose_disagreement_y(), "threshold_m"),
        ("ttc_override_s", sweep_ttc_override(), "threshold_s"),
        ("min_rsu_reputation", sweep_rsu_reputation(), "threshold"),
        ("min_consensus_sources", sweep_consensus_sources(), "sources"),
        ("local_sensor_range_m", sweep_local_range(), "range_m"),
    ]:
        print(f"\n  {title}:")
        for r in rows:
            print(f"    {key}={r['value']!s:<8} blocked={r['attacks_blocked']}/6 "
                  f"benign_ok={r['benign_ok']}/12 layers={','.join(r['layers'])}")

    print("\n=== Gate evaluation latency (HARDENED, pure-Python, full call incl. evidence re-derivation) ===")
    for row in benchmark_latency():
        print(
            f"  run {row['run']}: n={row['n']} mean={row['mean_us']} us p50={row['p50_us']} "
            f"p95={row['p95_us']} p99={row['p99_us']} max={row['max_us']} us"
        )


if __name__ == "__main__":
    main()
