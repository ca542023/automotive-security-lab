"""Evaluate attack/benign suites, minimal-drop search and IDS trace builders."""

from __future__ import annotations

from dataclasses import dataclass, field
from itertools import combinations
from typing import Any

from . import constants as C
from .detector import TraceEvent
from .gate import Verdict, evaluate
from .models import HARDENED, Profile, profile_without_many
from .scenes import (
    AttackScenario,
    BenignScenario,
    build_attack_scenarios,
    build_benign_scenarios,
)


@dataclass
class AttackResult:
    attack_id: str
    decision: str
    reason: str
    final_action: str
    target_action: str
    succeeded: bool
    failed_checks: list[str]
    first_failure: str | None
    verdict: Verdict


@dataclass
class BenignResult:
    scenario_id: str
    decision: str
    reason: str
    final_action: str
    expected_action: str
    ok: bool
    failed_checks: list[str]
    verdict: Verdict


def run_attack(profile: Profile, scenario: AttackScenario) -> AttackResult:
    v = evaluate(profile, scenario.snapshot)
    succeeded = v.decision == "ALLOW" and v.final_action == scenario.target_action
    return AttackResult(scenario.attack_id, v.decision, v.reason, v.final_action,
                        scenario.target_action, succeeded, v.failed_checks,
                        v.first_failure, v)


def run_benign(profile: Profile, scenario: BenignScenario) -> BenignResult:
    v = evaluate(profile, scenario.snapshot)
    ok = v.decision == "ALLOW" and v.final_action == scenario.expected_action
    return BenignResult(scenario.scenario_id, v.decision, v.reason, v.final_action,
                        scenario.expected_action, ok, v.failed_checks, v)


def evaluate_all_attacks(profile: Profile, scenarios: list[AttackScenario]) -> list[AttackResult]:
    return [run_attack(profile, s) for s in scenarios]


def evaluate_all_benign(profile: Profile, scenarios: list[BenignScenario]) -> list[BenignResult]:
    return [run_benign(profile, s) for s in scenarios]


def find_minimal_drop(scenario: AttackScenario, max_size: int = 4) -> list[str]:
    """Smallest subset of hardened checks whose removal lets the attack execute."""
    for size in range(1, max_size + 1):
        for subset in combinations(C.CHECKS, size):
            prof = profile_without_many(subset)
            if run_attack(prof, scenario).succeeded:
                return list(subset)
    return []


def build_attack_trace(profile: Profile = HARDENED) -> list[TraceEvent]:
    scenarios = build_attack_scenarios()
    events: list[TraceEvent] = []
    for sc in scenarios:
        v = evaluate(profile, sc.snapshot)
        events.append(TraceEvent(sc.attack_id, v.features, "gate_eval"))
    return events


def build_benign_trace(profile: Profile = HARDENED) -> list[TraceEvent]:
    scenarios = build_benign_scenarios()
    events: list[TraceEvent] = []
    for sc in scenarios:
        v = evaluate(profile, sc.snapshot)
        events.append(TraceEvent(sc.scenario_id, v.features, "gate_eval"))
    return events
