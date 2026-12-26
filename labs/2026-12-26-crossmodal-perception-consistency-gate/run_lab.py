#!/usr/bin/env python3
"""Run the Cross-Modal Perception Consistency Gate benchmark (6 attacks × 12 benign)."""

from __future__ import annotations

from percgate import (
    HARDENED,
    NAIVE,
    build_attack_scenarios,
    build_benign_scenarios,
    detect_events,
    build_attack_trace,
    build_benign_trace,
    evaluate_all_attacks,
    evaluate_all_benign,
    find_minimal_drop,
)
from percgate.sweep import (
    benchmark_latency,
    sweep_free_space_rays,
    sweep_lane_occ_window,
    sweep_lat_accel,
    sweep_lidar_floor,
    sweep_skew_ms,
    sweep_ttc_s,
)


def main() -> None:
    attacks = build_attack_scenarios()
    benign = build_benign_scenarios()
    print("=== Track 1: Cross-Modal Perception Consistency Gate (PPCG) ===\n")

    naive_att = evaluate_all_attacks(NAIVE, attacks)
    hard_att = evaluate_all_attacks(HARDENED, attacks)

    print("=== Attack table (NAIVE vs HARDENED, minimal-drop) ===")
    print(f"{'ID':<3} {'NAIVE final':<17} {'success':<8} {'HARDENED final':<17} {'decision':<13} {'reason':<28} {'minimal-drop'}")
    print("-" * 150)
    for a, n, h in zip(attacks, naive_att, hard_att):
        drop = find_minimal_drop(a)
        drop_s = "+".join(drop) if drop else "NONE"
        print(
            f"{a.attack_id:<3} {n.final_action:<17} {str(n.succeeded):<8} {h.final_action:<17} "
            f"{h.decision:<13} {h.reason:<28} {drop_s}"
        )
    print(f"\nNAIVE attack success : {sum(1 for r in naive_att if r.succeeded)}/{len(attacks)}")
    print(f"HARDENED blocked     : {sum(1 for r in hard_att if not r.succeeded)}/{len(attacks)}")

    naive_ben = evaluate_all_benign(NAIVE, benign)
    hard_ben = evaluate_all_benign(HARDENED, benign)
    print("\n=== Benign utility (12 scenarios) ===")
    print(f"NAIVE    ok: {sum(1 for b in naive_ben if b.ok)}/{len(benign)}")
    print(f"HARDENED ok: {sum(1 for b in hard_ben if b.ok)}/{len(benign)} (false blocks / altered actions: {sum(1 for b in hard_ben if not b.ok)})")
    for b in hard_ben:
        if not b.ok:
            print(f"  !! {b.scenario_id}: {b.decision}/{b.reason} -> {b.final_action} (expected {b.expected_action})")

    atk_trace = build_attack_trace(HARDENED)
    ben_trace = build_benign_trace(HARDENED)
    atk_alerts = detect_events(atk_trace)
    ben_alerts = detect_events(ben_trace)
    rules_hit = sorted({a.rule_id for a in atk_alerts})
    print("\n=== 14-rule IDS ===")
    print(f"alerts on hardened attack trace: {len(atk_alerts)} | distinct rules: {len(rules_hit)} | benign alerts: {len(ben_alerts)}")
    print("rules hit: " + ", ".join(rules_hit))
    for a in atk_alerts:
        print(f"  [{a.severity}] {a.scenario_id} {a.rule_id}: {a.reason}")

    print("\n=== Threshold sweeps (attacks blocked /6, benign ok /12) ===")
    for title, rows, key in [
        ("max_skew_ms", sweep_skew_ms(), "threshold_ms"),
        ("min_lidar_fov_points", sweep_lidar_floor(), "threshold_pts"),
        ("ttc_override_s", sweep_ttc_s(), "threshold_s"),
        ("max_lat_accel_mps2", sweep_lat_accel(), "threshold_mps2"),
        ("max_free_space_rays", sweep_free_space_rays(), "threshold_rays"),
    ]:
        print(f"\n  {title}:")
        for r in rows:
            print(f"    {key}={r['value']!s:<6} blocked={r['attacks_blocked']}/6 benign_ok={r['benign_ok']}/12 layers={','.join(r['layers'])}")
    print("\n  lane occupancy window (front_m, rear_m):")
    for r in sweep_lane_occ_window():
        print(f"    front={r['front_m']:<3} rear={r['rear_m']:<3} blocked={r['attacks_blocked']}/6 benign_ok={r['benign_ok']}/12 layers={','.join(r['layers'])}")

    print("\n=== Gate evaluation latency (HARDENED, pure-Python) ===")
    for row in benchmark_latency():
        print(
            f"  run {row['run']}: n={row['n']} mean={row['mean_us']} us p50={row['p50_us']} "
            f"p95={row['p95_us']} p99={row['p99_us']} max={row['max_us']} us"
        )


if __name__ == "__main__":
    main()
