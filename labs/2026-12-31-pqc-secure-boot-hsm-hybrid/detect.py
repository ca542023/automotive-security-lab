#!/usr/bin/env python3
"""CLI detector for PQC hybrid secure-boot telemetry (18-rule IDS).

Exit 0 if no alerts, 2 if any rule fires (standard IDS-check convention of this repo).
"""

from __future__ import annotations

import argparse
import sys

from sboot.attacks import build_attack_trace, build_benign_trace, build_hardened_trace
from sboot.detector import BootIdsDetector


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the 18-rule secure-boot IDS")
    parser.add_argument(
        "--mode",
        choices=("attack", "hardened", "benign"),
        default="attack",
        help="attack = legacy bootloader under A1-A6; hardened = hardened bootloader "
             "under the same attacks; benign = normal boots",
    )
    args = parser.parse_args()
    trace = {
        "attack": build_attack_trace,
        "hardened": build_hardened_trace,
        "benign": build_benign_trace,
    }[args.mode]()
    alerts = BootIdsDetector().inspect(trace)
    if not alerts:
        print(f"OK: 0 alerts over {len(trace)} events ({args.mode})")
        return 0
    for a in alerts:
        print(f"[{a.severity}] {a.rule_id} seq={a.seq} boot={a.boot_id}: {a.reason}")
    rules = sorted({a.rule_id for a in alerts})
    print(f"DETECTED: {len(alerts)} alerts across {len(rules)} rules over {len(trace)} events "
          f"({args.mode})")
    return 2


if __name__ == "__main__":
    sys.exit(main())
