#!/usr/bin/env python3
"""CLI IDS check for the EV charging lab.

Usage:
  python3 detect.py attack     # stateful red-team trace vs vulnerable target -> exit 2
  python3 detect.py hardened   # stateful red-team trace vs hardened target  -> exit 2 (blocked attempts still alert)
  python3 detect.py benign     # legitimate charging session vs hardened target -> exit 0
"""

from __future__ import annotations

import sys

from evcharge.detector import detect_events
from evcharge.fuzzer import run_benign_session, run_stateful_fuzzer
from evcharge.targets import ChargingStation, OcppNode


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "attack"
    if mode == "benign":
        trace = run_benign_session(ChargingStation(hardened=True), OcppNode(hardened=True))
        alerts = detect_events(trace.events)
    elif mode == "hardened":
        res = run_stateful_fuzzer(ChargingStation(hardened=True), OcppNode(hardened=True))
        alerts = detect_events(res.events)
    else:
        res = run_stateful_fuzzer(ChargingStation(hardened=False), OcppNode(hardened=False))
        alerts = detect_events(res.events)

    rules = sorted({a.rule_id for a in alerts})
    print(f"mode={mode} alerts={len(alerts)} rules={len(rules)}")
    for a in alerts:
        print(f"  [{a.severity}] {a.rule_id} {a.peer_ip} — {a.summary}")
    return 2 if alerts else 0


if __name__ == "__main__":
    raise SystemExit(main())
