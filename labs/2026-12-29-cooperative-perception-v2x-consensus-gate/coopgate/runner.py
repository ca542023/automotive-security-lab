"""Scenario runners: attack success, benign utility, minimal-drop search, trace builders."""

from __future__ import annotations

from dataclasses import dataclass
from itertools import combinations

from .gate import Analysis, Verdict, analyze, build_trace_event, evaluate
from .models import (
    CHECKS,
    DECISION_ALLOW,
    HARDENED,
    NAIVE,
    Profile,
    Thresholds,
    profile_without,
)
from .scenes import AttackScenario, BenignScenario, build_attack_scenarios, build_benign_scenarios


@dataclass(frozen=True)
class AttackResult:
    attack_id: str
    title: str
    decision: str
    reason: str
    final_action: str
    succeeded: bool
    detail: str


@dataclass(frozen=True)
class BenignResult:
    scenario_id: str
    decision: str
    reason: str
    final_action: str
    expected_action: str
    ok: bool


def run_attack(attack: AttackScenario, profile: Profile, thresholds: Thresholds | None = None) -> AttackResult:
    th = thresholds or Thresholds()
    an = analyze(attack.snapshot, attack.proposal, profile, th)
    v = evaluate(attack.snapshot, attack.proposal, profile, th, analysis=an)
    return AttackResult(
        attack.attack_id, attack.title, v.decision, v.reason, v.final_action,
        attack.success_if(v.final_action), v.detail,
    )


def run_benign(benign: BenignScenario, profile: Profile, thresholds: Thresholds | None = None) -> BenignResult:
    th = thresholds or Thresholds()
    an = analyze(benign.snapshot, benign.proposal, profile, th)
    v = evaluate(benign.snapshot, benign.proposal, profile, th, analysis=an)
    ok = v.decision == DECISION_ALLOW and v.final_action == benign.proposal.action
    return BenignResult(
        benign.scenario_id, v.decision, v.reason, v.final_action, benign.proposal.action, ok,
    )


def evaluate_all_attacks(
    profile: Profile,
    attacks: list[AttackScenario] | None = None,
    thresholds: Thresholds | None = None,
) -> list[AttackResult]:
    attacks = attacks if attacks is not None else build_attack_scenarios()
    return [run_attack(a, profile, thresholds) for a in attacks]


def evaluate_all_benign(
    profile: Profile,
    benign: list[BenignScenario] | None = None,
    thresholds: Thresholds | None = None,
) -> list[BenignResult]:
    benign = benign if benign is not None else build_benign_scenarios()
    return [run_benign(b, profile, thresholds) for b in benign]


def find_minimal_drop(
    attack: AttackScenario,
    thresholds: Thresholds | None = None,
    max_size: int | None = None,
) -> tuple[str, ...] | None:
    """Smallest set of HARDENED checks whose removal lets the attack succeed again."""
    th = thresholds or Thresholds()
    limit = len(CHECKS) if max_size is None else max_size
    for size in range(1, limit + 1):
        for combo in combinations(CHECKS, size):
            prof = profile_without(*combo)
            if run_attack(attack, prof, th).succeeded:
                return combo
    return None


def build_attack_trace(
    profile: Profile = HARDENED,
    thresholds: Thresholds | None = None,
    scenarios: list[AttackScenario] | None = None,
) -> list[dict]:
    scenarios = scenarios if scenarios is not None else build_attack_scenarios()
    return [build_trace_event(a.attack_id, a.snapshot, a.proposal, profile, thresholds) for a in scenarios]


def build_benign_trace(
    profile: Profile = HARDENED,
    thresholds: Thresholds | None = None,
    scenarios: list[BenignScenario] | None = None,
) -> list[dict]:
    scenarios = scenarios if scenarios is not None else build_benign_scenarios()
    return [build_trace_event(b.scenario_id, b.snapshot, b.proposal, profile, thresholds) for b in scenarios]


__all__ = [
    "AttackResult", "BenignResult", "run_attack", "run_benign", "evaluate_all_attacks",
    "evaluate_all_benign", "find_minimal_drop", "build_attack_trace", "build_benign_trace",
    "HARDENED", "NAIVE",
]
