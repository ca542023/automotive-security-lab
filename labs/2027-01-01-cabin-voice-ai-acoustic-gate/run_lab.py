#!/usr/bin/env python3
"""Run the In-Cabin Voice-AI Acoustic Command Gate benchmark (12 attacks × 12 benign)."""

from __future__ import annotations

from voicegate import (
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
from voicegate.sweep import (
    benchmark_latency,
    run_all_sweeps,
)


def main() -> None:
    attacks = build_attack_scenarios()
    benign = build_benign_scenarios()
    print("=== Track 1: In-Cabin Voice-AI Acoustic Command Gate (VAG) ===\n")

    naive_att = evaluate_all_attacks(NAIVE, attacks)
    hard_att = evaluate_all_attacks(HARDENED, attacks)

    print("=== Attack table (NAIVE vs HARDENED, minimal-drop) ===")
    print(f"{'ID':<4} {'Attack':<52} {'NAIVE act':<14} {'succ':<6} {'HARDENED':<8} {'reason':<32} {'minimal-drop'}")
    print("-" * 190)
    for a, n, h in zip(attacks, naive_att, hard_att):
        drop = find_minimal_drop(a)
        drop_s = "+".join(drop) if drop else "NONE"
        print(
            f"{a.attack_id:<4} {a.name[:52]:<52} {n.final_action:<14} {str(n.succeeded):<6} "
            f"{h.decision:<8} {h.reason:<32} {drop_s}"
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
            print(f"  !! {b.scenario_id}: {b.decision}/{b.reason} -> {b.final_action} "
                  f"(expected {b.expected_action})")

    atk_trace = build_attack_trace(HARDENED)
    ben_trace = build_benign_trace(HARDENED)
    atk_alerts = detect_events(atk_trace)
    ben_alerts = detect_events(ben_trace)
    rules_hit = sorted({a.rule_id for a in atk_alerts})
    print("\n=== 20-rule IDS ===")
    print(f"alerts on hardened attack trace: {len(atk_alerts)} | distinct rules: {len(rules_hit)} | "
          f"benign alerts: {len(ben_alerts)}")
    print("rules hit: " + ", ".join(rules_hit))
    for a in atk_alerts:
        print(f"  [{a.severity}] {a.scenario_id} {a.rule_id}: {a.reason}")

    print("\n=== Threshold sweeps (attacks blocked /12, benign ok /12) ===")
    for title, rows in run_all_sweeps().items():
        print(f"\n  {title}:")
        for r in rows:
            print(f"    value={r['value']!s:<8} blocked={r['attacks_blocked']}/12 "
                  f"benign_ok={r['benign_ok']}/12 unblocked={','.join(r['attacks_unblocked']) or '-'}"
                  f" benign_fail={','.join(r['benign_fail']) or '-'}")

    print("\n=== Gate evaluation latency (HARDENED, pure-Python, full 12-check call) ===")
    for row in benchmark_latency(n=2000, repeats=3):
        print(
            f"  run {row['run']}: n={row['n']} mean={row['mean_us']} us p50={row['p50_us']} "
            f"p95={row['p95_us']} p99={row['p99_us']} max={row['max_us']} us"
        )


if __name__ == "__main__":
    main()
