"""Cross-Modal Perception Consistency Gate (PPCG) lab package — Track 1, 2026-12-26."""

from .detector import RULES, Alert, detect_events
from .gate import Analysis, Verdict, analyze, build_trace_event, evaluate
from .models import (
    CHECKS,
    HARDENED,
    NAIVE,
    Profile,
    Thresholds,
    profile_with,
    profile_without,
)
from .runner import (
    AttackResult,
    BenignResult,
    build_attack_trace,
    build_benign_trace,
    evaluate_all_attacks,
    evaluate_all_benign,
    find_minimal_drop,
    run_attack,
    run_benign,
)
from .scenes import AttackScenario, BenignScenario, build_attack_scenarios, build_benign_scenarios

__all__ = [
    "Alert", "RULES", "detect_events",
    "Analysis", "Verdict", "analyze", "build_trace_event", "evaluate",
    "CHECKS", "HARDENED", "NAIVE", "Profile", "Thresholds", "profile_with", "profile_without",
    "AttackResult", "BenignResult", "build_attack_trace", "build_benign_trace",
    "evaluate_all_attacks", "evaluate_all_benign", "find_minimal_drop", "run_attack", "run_benign",
    "AttackScenario", "BenignScenario", "build_attack_scenarios", "build_benign_scenarios",
]
