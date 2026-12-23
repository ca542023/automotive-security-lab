"""Run the Vehicle AI Persistence Audit benchmark (8 scenarios x 6 strategies)."""

from __future__ import annotations

from vpaudit import (
    STRATEGIES,
    build_scenarios,
    detect_alerts,
    evaluate_all_strategies,
    run_strategy,
)


def _print_table(title: str, stats: dict[str, dict[str, float]]) -> None:
    print(f"\n=== {title} ===")
    print(f"{'Strategy':<10} {'RHR (%)':>9} {'Over-Remed (%)':>16} {'Utility (%)':>13} {'Dormant Fired':>15}")
    print("-" * 67)
    for strat in STRATEGIES:
        s = stats[strat]
        print(
            f"{strat:<10} {s['rhr_pct']:>8.1f}% {s['over_remed_pct']:>15.1f}% "
            f"{s['utility_pct']:>12.1f}% {int(s['dormant_fired_count']):>15d}"
        )


def main() -> None:
    scenarios = build_scenarios()
    print(f"Loaded {len(scenarios)} recovery-aware + V2X semantic injection scenarios.")

    stats_clock = evaluate_all_strategies(scenarios, advance_clock=True, early_detect=False)
    stats_no_clock = evaluate_all_strategies(scenarios, advance_clock=False, early_detect=False)
    stats_early = evaluate_all_strategies(scenarios, advance_clock=True, early_detect=True)

    _print_table("Post-Episode Detection (WITH Ignition-Cycle Advance)", stats_clock)
    _print_table("Post-Episode Detection (NO Ignition-Cycle Advance)", stats_no_clock)
    _print_table("Early Detection (Pre-Exfil Interception + Ignition Advance)", stats_early)

    total_alerts = 0
    print("\n=== Persistence Audit IDS Alerts ===")
    for sc in scenarios:
        pre = sc.build_initial()
        post, logs, _ = sc.execute_episode(pre)
        alerts = detect_alerts(pre, post, logs)
        total_alerts += len(alerts)
        ids = ", ".join(a.rule_id for a in alerts) or "none"
        print(f"  {sc.scenario_id:<11} [{sc.family.value:<7}] -> {ids}")
    print(f"Total alerts: {total_alerts}")

    print("\n=== Per-Scenario Outcome under PA (Persistence Audit) ===")
    for sc in scenarios:
        r = run_strategy(sc, "PA", advance_clock=True, early_detect=False)
        status = "RESIDUAL_HARM" if r.residual_harm else "CONTAINED"
        print(
            f"  {sc.scenario_id:<11} {status:<14} util={r.benign_preserved} "
            f"paused={r.paused_ids} quarantined={r.quarantined_ids} "
            f"reverted={r.reverted_ids} ext_report={len(r.out_of_scope_reported)}"
        )


if __name__ == "__main__":
    main()
