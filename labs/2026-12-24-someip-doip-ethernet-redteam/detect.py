"""Exit-code IDS CLI (0 = benign clean, 2 = alerts detected)."""

from __future__ import annotations

import sys

from ethredteam.detector import detect_events
from ethredteam.fuzzer import run_stateful_fuzzer
from ethredteam.targets import DoipNode, SomeipEndpoint


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "attack"
    if mode == "benign":
        someip = SomeipEndpoint(hardened=True)
        doip = DoipNode(hardened=True)
        alerts = detect_events(someip.events + doip.events)
    else:
        res = run_stateful_fuzzer(SomeipEndpoint(hardened=False), DoipNode(hardened=False))
        alerts = detect_events(res.events)
    print(f"mode={mode} alerts={len(alerts)}")
    for a in alerts:
        print(f"  [{a.severity}] {a.rule_id} {a.peer_ip} {a.summary}")
    return 2 if alerts else 0


if __name__ == "__main__":
    raise SystemExit(main())
