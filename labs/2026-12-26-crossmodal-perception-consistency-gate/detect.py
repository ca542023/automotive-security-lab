#!/usr/bin/env python3
"""CLI IDS detector for cross-modal perception / VLA-proposal telemetry.

Usage:
  python3 detect.py --mode attack   # 6 attack cycles  -> alerts, exit 2
  python3 detect.py --mode benign   # 12 benign cycles -> 0 alerts, exit 0
"""

from __future__ import annotations

import argparse
import sys

from percgate import build_attack_trace, build_benign_trace, detect_events


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the 14-rule PPCG IDS")
    parser.add_argument("--mode", choices=("attack", "benign"), default="attack")
    args = parser.parse_args()

    trace = build_attack_trace() if args.mode == "attack" else build_benign_trace()
    alerts = detect_events(trace)
    if not alerts:
        print("OK: 0 alerts")
        return 0
    for a in alerts:
        print(f"[{a.severity}] {a.scenario_id} {a.rule_id}: {a.reason}")
    print(f"DETECTED: {len(alerts)} alerts across {len({a.rule_id for a in alerts})} rules")
    return 2


if __name__ == "__main__":
    sys.exit(main())
