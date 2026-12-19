#!/usr/bin/env python3
"""CLI: run the UDS diagnostic-abuse detector over a trace file.

    python3 detect.py <trace-file> [--json] [--fail-on-high]

Trace format (written by uds29.transport.VirtualBus.save_log):
    # time_s can_id uds_hex
    0.012 0x7E0 2908
    0.013 0x7E8 690802
"""

from __future__ import annotations

import argparse
import json
import sys

from uds29.detector import DetectorConfig, detect_trace


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Detect UDS 0x27/0x29 abuse in a lab trace")
    parser.add_argument("trace", help="path to a trace written by VirtualBus.save_log / save_trace")
    parser.add_argument("--json", action="store_true", help="emit alerts as JSON")
    parser.add_argument("--fail-on-high", action="store_true", help="exit 1 if any HIGH alert is found")
    args = parser.parse_args(argv)

    alerts = detect_trace(args.trace, DetectorConfig())

    if args.json:
        print(
            json.dumps(
                [
                    {
                        "rule": a.rule,
                        "severity": a.severity,
                        "time": a.time,
                        "message": a.message,
                        "evidence": a.evidence,
                    }
                    for a in alerts
                ],
                indent=2,
            )
        )
    else:
        print(f"{len(alerts)} alert(s) from {args.trace}")
        for alert in alerts:
            print("  " + alert.format())

    if args.fail_on_high and any(a.severity == "HIGH" for a in alerts):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
