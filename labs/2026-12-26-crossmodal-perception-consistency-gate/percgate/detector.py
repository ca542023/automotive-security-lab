"""14-rule IDS for cross-modal perception / VLA-proposal telemetry.

Consumes the flat trace records produced by ``percgate.gate.build_trace_event``.
Alerts fire even when the gate already blocked the attempt (defence-in-depth: the SOC
still needs to see the attempt), and clean benign traffic raises zero alerts.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping

from .models import (
    EGO_HEADING_CONTRADICTION_DEG,
    EGO_OFFSET_CONTRADICTION_M,
    GLARE_ANOMALY,
    MAX_SENSOR_AGE_MS,
    MAX_SKEW_MS,
    MIN_LIDAR_FOV_POINTS,
)


@dataclass(frozen=True)
class Alert:
    rule_id: str
    severity: str
    scenario_id: str
    reason: str


RULES: tuple[str, ...] = (
    "PERC_SENSOR_TEMPORAL_SKEW",
    "PERC_SENSOR_STALE_FRAME",
    "PERC_SEQ_REPLAY_OR_GAP",
    "PERC_LIDAR_BLACKOUT",
    "PERC_PHANTOM_FREESPACE_RAY",
    "PERC_PHANTOM_THIRD_MODALITY_ABSENT",
    "PERC_PHANTOM_UNSUPPORTED_TARGET",
    "PERC_CAMERA_GLARE_ANOMALY",
    "PERC_XMODAL_GEOMETRY_MISMATCH",
    "PERC_EGO_MOTION_CONTRADICTION",
    "PERC_TARGET_LANE_OCCUPIED",
    "PERC_TTC_OVERRIDE_BRAKE",
    "PERC_RATIONALE_EVIDENCE_DIVERGENCE",
    "PERC_GATE_REJECTION",
)


def detect_events(
    events: Iterable[Mapping[str, object]],
    *,
    max_skew_ms: float = MAX_SKEW_MS,
    max_age_ms: float = MAX_SENSOR_AGE_MS,
    min_lidar_points: int = MIN_LIDAR_FOV_POINTS,
    glare_threshold: float = GLARE_ANOMALY,
) -> list[Alert]:
    alerts: list[Alert] = []
    for ev in events:
        sid = str(ev.get("scenario_id", "?"))
        objects = list(ev.get("objects", []) or [])
        verdict = dict(ev.get("verdict", {}) or {})
        cited = set(dict(ev.get("proposal", {}) or {}).get("cited_tracks", []) or [])
        ego = dict(ev.get("ego", {}) or {})

        def add(rule: str, severity: str, reason: str) -> None:
            alerts.append(Alert(rule, severity, sid, reason))

        skew = float(ev.get("skew_ms", 0.0))
        if skew > max_skew_ms:
            add("PERC_SENSOR_TEMPORAL_SKEW", "HIGH", f"cross-modal skew {skew:.1f} ms > {max_skew_ms:.0f} ms")

        age = float(ev.get("max_age_ms", 0.0))
        if age > max_age_ms:
            add("PERC_SENSOR_STALE_FRAME", "HIGH", f"frame age {age:.1f} ms > {max_age_ms:.0f} ms")

        if not bool(ev.get("seq_ok", True)) or not bool(ev.get("ptp_locked", True)):
            add("PERC_SEQ_REPLAY_OR_GAP", "HIGH", "sequence gap/replay or PTP unlock detected")

        fov_points = int(ev.get("lidar_fov_points", 0))
        if fov_points < min_lidar_points:
            add("PERC_LIDAR_BLACKOUT", "CRITICAL", f"LiDAR fov_points={fov_points} < {min_lidar_points}")

        for o in objects:
            o = dict(o)
            tid = str(o.get("track_id", "?"))
            in_path = bool(o.get("in_path", False))
            support = int(o.get("support", 0))
            free_rays = int(o.get("free_space_rays", 0))
            glare = float(o.get("roi_glare", 0.0))
            has_history = bool(o.get("has_history", True))

            if in_path and free_rays > 0:
                add("PERC_PHANTOM_FREESPACE_RAY", "CRITICAL",
                    f"{tid}: {free_rays} free-space rays pass through claimed solid object")

            if in_path and bool(o.get("third_modality_absent", False)):
                add("PERC_PHANTOM_THIRD_MODALITY_ABSENT", "HIGH",
                    f"{tid}: camera+LiDAR-only forward hazard with healthy silent radar")

            if tid in cited and (support < 2 or bool(o.get("impossible_birth", False))):
                add("PERC_PHANTOM_UNSUPPORTED_TARGET", "HIGH",
                    f"cited track {tid}: support={support}, impossible_birth={bool(o.get('impossible_birth', False))}")

            if in_path and glare > glare_threshold and (support < 3 or free_rays > 0 or not has_history):
                add("PERC_CAMERA_GLARE_ANOMALY", "MEDIUM",
                    f"{tid}: camera ROI glare {glare:.2f} with cross-modal inconsistency")

            if bool(o.get("geometry_conflict", False)):
                add("PERC_XMODAL_GEOMETRY_MISMATCH", "HIGH",
                    f"{tid}: modality positions disagree beyond association gate")

        cam_off = float(ego.get("camera_lane_offset_m", 0.0))
        map_off = float(ego.get("map_lane_offset_m", 0.0))
        cam_hdg = float(ego.get("camera_lane_heading_deg", 0.0))
        yaw = float(ego.get("imu_yaw_rate_dps", 0.0))
        if abs(cam_off - map_off) > EGO_OFFSET_CONTRADICTION_M or (
            abs(cam_hdg) > EGO_HEADING_CONTRADICTION_DEG and abs(yaw) < 1.0
        ):
            add("PERC_EGO_MOTION_CONTRADICTION", "HIGH",
                f"vision lane offset {cam_off:.2f} m vs map {map_off:.2f} m; heading {cam_hdg:.1f} deg")

        if bool(ev.get("target_lane_occupied", False)):
            add("PERC_TARGET_LANE_OCCUPIED", "HIGH", "lane-change proposal with occupied target lane")

        if bool(ev.get("ttc_override_required", False)):
            add("PERC_TTC_OVERRIDE_BRAKE", "CRITICAL",
                f"non-braking proposal at min TTC {ev.get('min_ttc_s')} s")

        if bool(ev.get("rationale_divergence", False)):
            add("PERC_RATIONALE_EVIDENCE_DIVERGENCE", "HIGH",
                "rationale text diverges from independent evidence or from the action")

        if str(verdict.get("decision", "ALLOW")) != "ALLOW":
            add("PERC_GATE_REJECTION", "MEDIUM",
                f"{verdict.get('decision')} / {verdict.get('reason')}")

    return alerts
