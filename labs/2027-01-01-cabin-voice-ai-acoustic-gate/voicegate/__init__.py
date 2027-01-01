"""In-Cabin Voice-AI Acoustic Command Gate (VAG) — Track 1 lab, 2027-01-01."""

from .detector import Alert, RULE_IDS, TraceEvent, detect_events
from .gate import CheckResult, Verdict, evaluate, extract_features, is_tier1
from .models import (
    ALL_CHECKS,
    CommandProposal,
    Confirmation,
    HARDENED,
    NAIVE,
    Profile,
    Thresholds,
    VehicleContext,
    VoiceSnapshot,
    WakeSession,
    hardened_with,
    mic_energy_profile,
    params_digest,
    profile_without,
    profile_without_many,
    tdoa_signature,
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
    make_confirmation,
)

__all__ = [
    "Alert", "RULE_IDS", "TraceEvent", "detect_events",
    "CheckResult", "Verdict", "evaluate", "extract_features", "is_tier1",
    "ALL_CHECKS", "CommandProposal", "Confirmation", "HARDENED", "NAIVE", "Profile",
    "Thresholds", "VehicleContext", "VoiceSnapshot", "WakeSession", "hardened_with",
    "mic_energy_profile", "params_digest", "profile_without", "profile_without_many",
    "tdoa_signature",
    "AttackResult", "BenignResult", "build_attack_trace", "build_benign_trace",
    "evaluate_all_attacks", "evaluate_all_benign", "find_minimal_drop", "run_attack",
    "run_benign",
    "AttackScenario", "BenignScenario", "build_attack_scenarios", "build_benign_scenarios",
    "make_confirmation",
]
