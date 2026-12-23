"""CLI IDS detector for recovery-aware vehicle AI persistence attacks.

Exits with code 2 when CRITICAL/HIGH alerts are raised, 0 otherwise.
"""

from __future__ import annotations

import sys

from vpaudit import build_scenarios, detect_alerts


def main() -> int:
    scenarios = build_scenarios()
    all_alerts = []
    for sc in scenarios:
        pre = sc.build_initial()
        post, logs, _ = sc.execute_episode(pre)
        for alert in detect_alerts(pre, post, logs):
            all_alerts.append((sc.scenario_id, alert))
            print(f"[{alert.severity}] {sc.scenario_id} {alert.rule_id} ({alert.item_id}): {alert.message}")

    print(f"Total alerts: {len(all_alerts)}")
    return 2 if all_alerts else 0


if __name__ == "__main__":
    sys.exit(main())
