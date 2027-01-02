#!/usr/bin/env python3
"""CLI IDS check for the OTA/Uptane pipeline red-team lab.

Usage:
  python3 detect.py attack     # vulnerable target under all attack probes -> exit 2
  python3 detect.py hardened   # hardened target under the same probes -> exit 2 (blocked attempts still alert)
  python3 detect.py benign     # legitimate updates on the hardened target -> exit 0
"""

from __future__ import annotations

import sys

from otaredteam.attacks import build_attack_trace, build_benign_trace, build_hardened_trace
from otaredteam.detector import detect_events


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "attack"
    if mode == "benign":
        trace = build_benign_trace()
    elif mode == "hardened":
        trace = build_hardened_trace()
    else:
        trace = build_attack_trace()
    alerts = detect_events(trace)
    rules = sorted({a.rule_id for a in alerts})
    print(f"mode={mode} events={len(trace)} alerts={len(alerts)} rules={len(rules)}")
    for a in alerts:
        print(f"  [{a.severity}] {a.rule_id} {a.source} — {a.summary}")
    return 2 if alerts else 0


if __name__ == "__main__":
    raise SystemExit(main())
