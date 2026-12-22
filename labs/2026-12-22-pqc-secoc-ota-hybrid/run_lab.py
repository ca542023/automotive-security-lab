#!/usr/bin/env python3
"""Run PQC Hybrid OTA & SecOC lab: attacks, IDS, and bus overhead benchmark."""

from __future__ import annotations

import json

from pqc_ota.attacks import run_all_attacks
from pqc_ota.detector import detect_alerts
from pqc_ota.sim import benchmark_bus_overhead


def main() -> None:
    attacks = run_all_attacks()
    all_events = []
    print("=== PQC OTA & SecOC Attack PoC Results ===")
    for a in attacks:
        all_events.extend(a.get("events", []))
        if a["id"] == "A5_HSM_PQC_VERIFY_FLOOD":
            print(
                f"{a['id']}: vuln_mldsa_calls={a['vuln_mldsa_calls']} "
                f"vs hard_mldsa_calls={a['hard_mldsa_calls']} (last={a['hard_reason']})"
            )
        else:
            print(
                f"{a['id']}: vuln={a['vuln_accepted']}({a['vuln_reason']}) "
                f"| hard={a['hard_accepted']}({a['hard_reason']})"
            )

    alerts = detect_alerts(all_events)
    print(f"\n=== IDS Alerts ({len(alerts)}) ===")
    for al in alerts:
        print(f"  [{al.severity}] {al.rule}: {al.detail}")

    bench = benchmark_bus_overhead()
    print("\n=== Bus Overhead & Latency Benchmark ===")
    print(json.dumps(bench, indent=2))


if __name__ == "__main__":
    main()
