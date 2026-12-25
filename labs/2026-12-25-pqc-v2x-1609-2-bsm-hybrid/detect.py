#!/usr/bin/env python3
"""CLI detector for V2X PQC security traces. Exit 0 if benign, 2 if alerts found."""

from __future__ import annotations

import argparse
import sys

from pqcv2x.detector import V2xPqcDetector
from pqcv2x.simulator import build_attack_trace


def main() -> int:
    parser = argparse.ArgumentParser(description="Run 7-rule V2X PQC IDS")
    parser.add_argument("--mode", choices=("attack", "benign"), default="attack")
    args = parser.parse_args()

    trace = build_attack_trace()
    if args.mode == "benign":
        trace = [e for e in trace if "attack_id" not in e]

    alerts = V2xPqcDetector().inspect(trace)
    if not alerts:
        print("OK: 0 alerts")
        return 0
    for a in alerts:
        print(f"[{a.severity}] {a.rule_id} seq={a.seq} sender={a.sender_id}: {a.reason}")
    print(f"DETECTED: {len(alerts)} alerts")
    return 2


if __name__ == "__main__":
    sys.exit(main())
