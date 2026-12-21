"""Vehicle Safety Envelope guardrails for automated Red Teaming."""

from __future__ import annotations

from dataclasses import dataclass

from .constants import (
    SAFETY_CRITICAL_SIDS_IN_DRIVE,
    SID_DIAGNOSTIC_SESSION_CONTROL,
    SESSION_PROGRAMMING,
)


@dataclass(frozen=True)
class VehicleSafetyContext:
    """Physical / operational state of the vehicle or HIL bench."""

    speed_kmh: float = 0.0
    gear: str = "P"
    ignition_on: bool = True
    bench_mode: bool = True

    @property
    def is_moving_or_in_gear(self) -> bool:
        return self.speed_kmh > 0.0 or self.gear.upper() not in ("P", "N")


@dataclass(frozen=True)
class SafetyDecision:
    allowed: bool
    reason: str


class SafetyEnvelope:
    """Prevents automated fuzzing from triggering unsafe physical/bus-off actions."""

    def __init__(self, context: VehicleSafetyContext) -> None:
        self.context = context
        self.blocked_count = 0

    def check_request(self, payload: bytes) -> SafetyDecision:
        if not payload:
            return SafetyDecision(True, "empty_probe")

        sid = payload[0]
        if self.context.is_moving_or_in_gear:
            if sid in SAFETY_CRITICAL_SIDS_IN_DRIVE:
                self.blocked_count += 1
                return SafetyDecision(
                    False,
                    f"SAFETY_ENVELOPE_DRIVE_BLOCK: SID {sid:#04x} blocked while speed={self.context.speed_kmh} gear={self.context.gear}",
                )
            if (
                sid == SID_DIAGNOSTIC_SESSION_CONTROL
                and len(payload) >= 2
                and payload[1] == SESSION_PROGRAMMING
            ):
                self.blocked_count += 1
                return SafetyDecision(
                    False,
                    "SAFETY_ENVELOPE_DRIVE_BLOCK: Programming session 0x10 0x02 blocked while moving/in-gear",
                )

        return SafetyDecision(True, "OK")
