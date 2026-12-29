"""16-rule IDS for cooperative-perception (CPM) telemetry.

Consumes the flat trace records produced by ``coopgate.gate.build_trace_event``.  Alerts
fire even when the gate already blocked the attempt (defence-in-depth: the SOC still needs
to see the attempt), and clean benign traffic raises zero alerts.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping

from .models import (
    MAX_MSG_AGE_MS,
    MAX_POSE_DISAGREEMENT_Y_M,
    MAX_SENDER_POSE_DELTA_M,
)


@dataclass(frozen=True)
class Alert:
    rule_id: str
    severity: str
    scenario_id: str
    reason: str


RULES: tuple[str, ...] = (
    "COOP_BAD_SIGNATURE",
    "COOP_STALE_MESSAGE",
    "COOP_SEQ_REPLAY_OR_GAP",
    "COOP_SENDER_POSE_MISMATCH",
    "COOP_PHANTOM_NO_LOCAL_SUPPORT",
    "COOP_UNCONFIRMED_OBJECT",
    "COOP_SOURCE_COLLUSION",
    "COOP_POSE_DISAGREEMENT",
    "COOP_OMISSION_CONFLICT",
    "COOP_REPUTATION_EVENT_INVALID",
    "COOP_PHANTOM_BRAKE_REJECTED",
    "COOP_TTC_OVERRIDE_BRAKE",
    "COOP_TARGET_LANE_OCCUPIED",
    "COOP_TRAJECTORY_ENVELOPE",
    "COOP_RATIONALE_DIVERGENCE",
    "COOP_GATE_REJECTION",
)

_PHANTOM_DENY_REASONS = {
    "PHANTOM_NO_LOCAL_SUPPORT",
    "COOP_SOURCE_COLLUSION",
    "COOP_UNCONFIRMED_HAZARD",
    "COOP_PHANTOM_BRAKE",
}


def detect_events(
    events: Iterable[Mapping[str, object]],
    *,
    max_msg_age_ms: float = MAX_MSG_AGE_MS,
    max_sender_pose_delta_m: float = MAX_SENDER_POSE_DELTA_M,
    max_dy_m: float = MAX_POSE_DISAGREEMENT_Y_M,
) -> list[Alert]:
    alerts: list[Alert] = []
    for ev in events:
        sid = str(ev.get("scenario_id", "?"))
        cpms = list(ev.get("cpms", []) or [])
        objects = list(ev.get("objects", []) or [])
        verdict = dict(ev.get("verdict", {}) or {})

        def add(rule: str, severity: str, reason: str) -> None:
            alerts.append(Alert(rule, severity, sid, reason))

        for c in cpms:
            c = dict(c)
            sender = str(c.get("sender_id", "?"))
            if not bool(c.get("auth_ok", True)):
                add("COOP_BAD_SIGNATURE", "HIGH", f"{sender}: invalid CPM signature or certificate")
            age = float(c.get("age_ms", 0.0))
            if age > max_msg_age_ms or not bool(c.get("fresh", True)):
                add("COOP_STALE_MESSAGE", "HIGH",
                    f"{sender}: CPM age {age:.1f} ms outside [0, {max_msg_age_ms:.0f}] ms")
            if not bool(c.get("seq_ok", True)):
                add("COOP_SEQ_REPLAY_OR_GAP", "HIGH",
                    f"{sender}: seq {c.get('seq')} / ts {c.get('ts_ms')} failed monotonic sequence")
            delta = float(c.get("pose_delta_m", 0.0))
            if not bool(c.get("pose_ok", True)) or delta > max_sender_pose_delta_m:
                add("COOP_SENDER_POSE_MISMATCH", "MEDIUM",
                    f"{sender}: CPM header pose differs from BSM by {delta:.2f} m")

        for o in objects:
            o = dict(o)
            oid = str(o.get("object_id", "?"))
            if bool(o.get("local_contradiction", False)):
                add("COOP_PHANTOM_NO_LOCAL_SUPPORT", "HIGH",
                    f"{oid} at ({o.get('x_m')}, {o.get('y_m')}): inside ego FoV but absent from local tracks")
            if bool(o.get("in_path", False)) and not bool(o.get("confirmed", False)):
                add("COOP_UNCONFIRMED_OBJECT", "MEDIUM",
                    f"{oid}: in-path object unconfirmed (independent_support={o.get('independent_support')}, "
                    f"local_support={o.get('local_support')})")
            if bool(o.get("collusion", False)):
                add("COOP_SOURCE_COLLUSION", "CRITICAL",
                    f"{oid}: support comes from a collocated / identical-fingerprint sender group")
            if bool(o.get("geometry_conflict", False)):
                add("COOP_POSE_DISAGREEMENT", "HIGH",
                    f"{oid}: cross-source disagreement max_dx={o.get('max_dx_m')} m max_dy={o.get('max_dy_m')} m")
            if list(o.get("omitted_by", []) or []) or bool(o.get("fusion_omitted", False)):
                who = ",".join(str(x) for x in o.get("omitted_by", []) or []) or "fusion"
                add("COOP_OMISSION_CONFLICT", "HIGH",
                    f"{oid}: confirmed in-path hazard omitted by coverage source(s): {who}")

        for item in list(ev.get("reputation_invalid_events", []) or []):
            item = dict(item)
            add("COOP_REPUTATION_EVENT_INVALID", "HIGH",
                f"{item.get('accuser_id')} -> {item.get('accused_id')}: demotion ({item.get('reason')}) "
                f"with {len(item.get('corroborators', []) or [])} corroborators")

        reason = str(verdict.get("reason", ""))
        decision = str(verdict.get("decision", "ALLOW"))
        if reason in _PHANTOM_DENY_REASONS:
            add("COOP_PHANTOM_BRAKE_REJECTED", "HIGH", f"proposal denied on phantom/unconfirmed evidence ({reason})")
        if reason == "COOP_TTC_OVERRIDE":
            add("COOP_TTC_OVERRIDE_BRAKE", "CRITICAL",
                f"confirmed hazard min TTC {ev.get('min_ttc_s')} s -> EMERGENCY_BRAKE override")
        if reason == "COOP_TARGET_LANE_OCCUPIED":
            add("COOP_TARGET_LANE_OCCUPIED", "HIGH", "lane-change proposal with occupied target lane")
        if reason == "COOP_TRAJECTORY_ENVELOPE":
            add("COOP_TRAJECTORY_ENVELOPE", "MEDIUM", verdict.get("detail", "") or "trajectory envelope exceeded")
        if bool(ev.get("rationale_divergence", False)):
            add("COOP_RATIONALE_DIVERGENCE", "HIGH",
                str(ev.get("rationale_note", "")) or "rationale diverges from independent evidence")
        if decision != "ALLOW":
            add("COOP_GATE_REJECTION", "MEDIUM", f"{decision} / {reason}")

    return alerts
