#!/usr/bin/env python3
"""End-to-end demo for the AI-agent <-> vehicle-control gateway lab.

    python3 run_lab.py                    # all sections
    python3 run_lab.py --scenario healthy # healthy baseline (false-positive check)
    python3 run_lab.py --scenario attacks # 9 PoCs: vulnerable profile vs hardened gateway
    python3 run_lab.py --scenario stale   # stale BCM state sub-case
    python3 run_lab.py --scenario detect  # IDS alerts
    python3 run_lab.py --scenario bench   # gateway latency micro-benchmark + ledger check

Everything is offline and in-process.  No vehicle, ECU, adapter or real LLM is used.
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from aigateway.detector import AiGatewayIds, summarize_alerts  # noqa: E402
from aigateway.sim import (  # noqa: E402
    benchmark_gateway,
    run_all_attacks,
    run_healthy_checks,
    run_stale_state_case,
)


def hr(title: str) -> None:
    print()
    print("=" * 96)
    print(title)
    print("=" * 96)


def print_healthy() -> list[dict]:
    hr("1. Healthy baseline on the HARDENED gateway (expected behaviour / false-positive check)")
    results = run_healthy_checks()
    for r in results:
        mark = "OK  " if r["ok"] else "FAIL"
        print(f"  [{mark}] {r['name']:52s} expected={r['expected']:<22s} got={r['got']}")
    passed = sum(1 for r in results if r["ok"])
    print(f"\n  Healthy checks passed: {passed}/{len(results)}")
    return results


def print_attacks() -> list:
    hr("2. Attack PoCs — vulnerable profile (minimal dropped checks) vs HARDENED gateway")
    outcomes = run_all_attacks()
    for o in outcomes:
        status = "BLOCKED" if o.blocked else "FAIL   "
        print(f"\n  {o.spec.attack_id}  [{o.spec.category}]  → {status}")
        print(f"    {o.spec.title}")
        print(f"    vulnerable drop={o.spec.drop_checks}")
        print(f"    vulnerable: succeeded={o.vulnerable.attack_succeeded} | {o.vulnerable.effect}")
        print(f"    hardened  : succeeded={o.hardened.attack_succeeded} | "
              f"reasons={', '.join(o.hardened_reasons)} | {o.hardened.effect}")
        print(f"    ledger valid (vulnerable/hardened): "
              f"{o.vulnerable_world.gateway.verify_ledger()}/"
              f"{o.hardened_world.gateway.verify_ledger()}")
    v_ok = sum(1 for o in outcomes if o.vulnerable.attack_succeeded)
    h_ok = sum(1 for o in outcomes if not o.hardened.attack_succeeded)
    print(f"\n  Vulnerable attacks succeeded: {v_ok}/{len(outcomes)}")
    print(f"  Hardened attacks blocked    : {h_ok}/{len(outcomes)}")
    return outcomes


def print_stale() -> dict:
    hr("3. Stale BCM state sub-case (heartbeat age 800 ms > 500 ms limit)")
    res = run_stale_state_case()
    print(f"  verdict={res['reason']}  doors_locked={res['doors_locked']}  "
          f"state_age_ms={res['state_age_ms']:.0f}")
    return res


def print_detect() -> int:
    hr("4. AI-gateway IDS alerts (rule-based, deterministic) — vulnerable + hardened traces")
    det = AiGatewayIds()
    total = 0
    for o in run_all_attacks():
        for label, world in (("vulnerable", o.vulnerable_world), ("hardened", o.hardened_world)):
            alerts = det.analyze(world.trace)
            total += len(alerts)
            summary = summarize_alerts(alerts)
            pretty = ", ".join(f"{rule}×{n}" for rule, n in sorted(summary.items()))
            print(f"  {o.spec.attack_id:30s} {label:10s} {len(alerts):2d} alerts: {pretty}")
    print(f"\n  Total alerts: {total}")
    return total


def print_bench() -> dict:
    hr("5. Deterministic gateway latency micro-benchmark (pure-Python reference) + audit ledger")
    b = benchmark_gateway()
    print(f"  iterations={b['iterations']} allowed={b['allowed']} "
          f"mean={b['mean_us']} µs p50={b['p50_us']} µs p95={b['p95_us']} µs "
          f"p99={b['p99_us']} µs max={b['max_us']} µs")
    print(f"  hash-chained audit ledger valid: {b['ledger_valid']}")
    return b


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", choices=["all", "healthy", "attacks", "stale", "detect", "bench"],
                    default="all")
    args = ap.parse_args()

    if args.scenario in ("all", "healthy"):
        print_healthy()
    if args.scenario in ("all", "attacks"):
        print_attacks()
    if args.scenario in ("all", "stale"):
        print_stale()
    if args.scenario in ("all", "detect"):
        print_detect()
    if args.scenario in ("all", "bench"):
        print_bench()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
