"""Cooperative-Perception V2X Consensus Gate (CVX-CG) — Track 1 lab, 2026-12-29."""

from .detector import Alert, RULES, detect_events
from .gate import Analysis, CpmStatus, ObjectView, Verdict, analyze, build_trace_event, ego_sees, evaluate, sender_covers
from .models import (
    ACTIONS,
    CHECKS,
    CoopProposal,
    CoopSnapshot,
    CpmMessage,
    EgoState,
    FusedObject,
    HARDENED,
    LocalTrack,
    NAIVE,
    OcclusionZone,
    Profile,
    ReputationEvent,
    SharedObject,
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
from .scenes import (
    AttackScenario,
    BenignScenario,
    build_attack_scenarios,
    build_benign_scenarios,
)

__all__ = [
    "ACTIONS", "CHECKS", "CoopProposal", "CoopSnapshot", "CpmMessage", "EgoState",
    "FusedObject", "HARDENED", "LocalTrack", "NAIVE", "OcclusionZone", "Profile",
    "ReputationEvent", "SharedObject", "Thresholds", "profile_with", "profile_without",
    "Alert", "RULES", "detect_events", "Analysis", "CpmStatus", "ObjectView", "Verdict",
    "analyze", "build_trace_event", "ego_sees", "evaluate", "sender_covers",
    "AttackResult", "BenignResult", "build_attack_trace", "build_benign_trace",
    "evaluate_all_attacks", "evaluate_all_benign", "find_minimal_drop", "run_attack",
    "run_benign", "AttackScenario", "BenignScenario", "build_attack_scenarios",
    "build_benign_scenarios",
]
