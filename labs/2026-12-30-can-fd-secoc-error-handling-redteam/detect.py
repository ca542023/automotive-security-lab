#!/usr/bin/env python3
"""CLI IDS check for the CAN-FD / SecOC configuration-aware red-team lab.

Usage:
  python3 detect.py attack     # stateful red-team trace vs vulnerable ECU -> exit 2
  python3 detect.py hardened   # stateful red-team trace vs hardened ECU  -> exit 2 (blocked attempts still alert)
  python3 detect.py benign     # legitimate traffic vs hardened ECU       -> exit 0
"""

from __future__ import annotations

import sys

from cansecoc.detector import detect_events
from cansecoc.fuzzer import run_benign_traffic, run_stateful_fuzzer


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "attack"
    if mode == "benign":
        trace = run_benign_traffic()
        alerts = detect_events(trace.events)
    elif mode == "hardened":
        res = run_stateful_fuzzer(hardened=True)
        alerts = detect_events(res.events)
    else:
        res = run_stateful_fuzzer(hardened=False)
        alerts = detect_events(res.events)

    rules = sorted({a.rule_id for a in alerts})
    print(f"mode={mode} alerts={len(alerts)} rules={len(rules)}")
    for a in alerts:
        print(f"  [{a.severity}] {a.rule_id} {a.source} — {a.summary}")
    return 2 if alerts else 0


if __name__ == "__main__":
    raise SystemExit(main())
