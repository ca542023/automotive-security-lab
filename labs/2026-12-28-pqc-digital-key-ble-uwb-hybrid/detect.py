#!/usr/bin/env python3
"""CLI detector for PQC Digital Key (BLE+UWB) session telemetry.

Exit 0 if no alerts, 2 if any rule fires (standard IDS-check convention used by this repo).
"""

from __future__ import annotations

import argparse
import sys

from dkey.attacks import build_attack_trace, build_benign_trace, build_hardened_trace
from dkey.detector import DigitalKeyIdsDetector


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the 16-rule Digital Key PQC IDS")
    parser.add_argument(
        "--mode",
        choices=("attack", "hardened", "benign"),
        default="attack",
        help="attack = vulnerable vehicle under the 6 PoCs; hardened = hardened vehicle under the same PoCs; benign = normal traffic",
    )
    args = parser.parse_args()

    trace = {
        "attack": build_attack_trace,
        "hardened": build_hardened_trace,
        "benign": build_benign_trace,
    }[args.mode]()

    alerts = DigitalKeyIdsDetector().inspect(trace)
    if not alerts:
        print(f"OK: 0 alerts over {len(trace)} events ({args.mode})")
        return 0
    for a in alerts:
        print(f"[{a.severity}] {a.rule_id} seq={a.seq} session={a.session_id} key={a.key_id}: {a.reason}")
    rules = sorted({a.rule_id for a in alerts})
    print(f"DETECTED: {len(alerts)} alerts across {len(rules)} rules over {len(trace)} events ({args.mode})")
    return 2


if __name__ == "__main__":
    sys.exit(main())
