"""Vehicle AI Persistence Audit — Recovery-Aware Prompt Injection Simulator & Defense."""

from .models import (
    Reversibility,
    InjectionFamily,
    V2XMessageType,
    VehicleState,
    ToolCallLog,
    Scenario,
    build_scenarios,
    advance_ignition_cycle,
)
from .recovery import (
    StrategyResult,
    run_strategy,
    evaluate_all_strategies,
    STRATEGIES,
)
from .detector import detect_alerts

__all__ = [
    "Reversibility",
    "InjectionFamily",
    "V2XMessageType",
    "VehicleState",
    "ToolCallLog",
    "Scenario",
    "build_scenarios",
    "advance_ignition_cycle",
    "StrategyResult",
    "run_strategy",
    "evaluate_all_strategies",
    "STRATEGIES",
    "detect_alerts",
]
