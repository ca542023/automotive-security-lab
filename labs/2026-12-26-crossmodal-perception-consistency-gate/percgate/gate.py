"""Cross-Modal Perception Consistency Gate (PPCG) — deterministic, fail-closed.

The VLA proposes a driving action plus a free-text rationale.  Recent work (TNAS,
arXiv:2611.04166) shows the rationale can stay word-for-word identical while the action is
steered; the gate therefore re-derives evidence from raw modality detections and verifies
the **action channel**, never the rationale text.  The rationale is only audited for the
IDS (advisory); the decision is fully deterministic.

Check order (first failure ends evaluation, fail-closed):
  1. schema
  2. temporal_sync        freshness, cross-modal capture skew, seq/replay, PTP lock
  3. sensor_health        LiDAR return-count floor (blackout)
  4. free_space           LiDAR rays passing through a claimed solid object
  5. third_modality       forward camera+LiDAR-only hazard with healthy silent radar
  6. support_gate         cited tracks: >=2 agreeing modalities, plausible birth
  7. geometry_consistency cross-modal 3D association mismatch
  8. ego_motion           vision lane fit vs IMU/map (perspective shift)
  9. lane_occupancy       target lane occupied for lane-change proposals
 10. trajectory_envelope  lateral / longitudinal acceleration envelope
 11. ttc_override         deterministic TTC veto overrides non-braking proposals
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .models import (
    ACTIONS,
    ASSOC_X_M,
    ASSOC_Y_M,
    CHECKS,
    DECISION_ALLOW,
    DECISION_DENY,
    DECISION_MRM,
    DECISION_OVERRIDE,
    EGO_HEADING_CONTRADICTION_DEG,
    EGO_OFFSET_CONTRADICTION_M,
    GLARE_ANOMALY,
    HARDENED,
    IN_PATH_HALF_WIDTH_M,
    LANE_CHANGE_ACTIONS,
    LANE_OCC_REAR_M,
    LANE_OCC_FRONT_M,
    LATERAL_ACTIONS,
    MAX_FREE_SPACE_RAYS,
    MAX_LAT_ACCEL_MPS2,
    MAX_LONG_ACCEL_MPS2,
    MAX_SENSOR_AGE_MS,
    MAX_SKEW_MS,
    MIN_LIDAR_FOV_POINTS,
    MRM_ACTION,
    MODALITIES,
    PerceptionSnapshot,
    Profile,
    SAFE_HOLD_ACTION,
    TRACK_BIRTH_MIN_X_M,
    TTC_HAZARD_S,
    TTC_OVERRIDE_S,
    Thresholds,
    TrackEvidence,
    VLAProposal,
)


@dataclass(frozen=True)
class Verdict:
    decision: str
    reason: str
    final_action: str
    findings: tuple[str, ...] = ()
    detail: str = ""


@dataclass
class Analysis:
    """Raw, profile-independent facts extracted from a snapshot + proposal."""

    skew_ms: float
    max_age_ms: float
    max_age_modality: str
    seq_ok: bool
    seq_problem: str
    ptp_locked: bool
    lidar_fov_points: int
    evidence: list[TrackEvidence]
    by_id: dict[str, TrackEvidence]
    min_ttc_s: Optional[float]
    hazard_evidence: bool
    target_lane_occupied: bool
    target_lane_occupants: list[str]
    ego_offset_delta_m: float
    ego_heading_contradiction: bool
    rationale_divergence: bool
    rationale_note: str
    impossible_birth_tracks: list[str]
    lateral_accel_mps2: float
    longitudinal_accel_mps2: float


def _ttc(x_m: float, rel_speed_mps: float) -> Optional[float]:
    if x_m > 0.0 and rel_speed_mps < -0.1:
        return x_m / (-rel_speed_mps)
    return None


def build_evidence(snapshot: PerceptionSnapshot, th: Thresholds) -> list[TrackEvidence]:
    """Group raw detections by track ID across all three modalities."""
    frames = {"camera": snapshot.camera, "lidar": snapshot.lidar, "radar": snapshot.radar}
    grouped: dict[str, list] = {}
    for mod in MODALITIES:
        frame = frames[mod]
        for det in frame.detections:
            grouped.setdefault(det.track_id, []).append(det)

    evidence: list[TrackEvidence] = []
    for tid, dets in grouped.items():
        mods = sorted({d.modality for d in dets})
        # geometry conflict: any pair of modalities disagreeing beyond the association gate
        conflict = False
        for i in range(len(dets)):
            for j in range(i + 1, len(dets)):
                if abs(dets[i].x_m - dets[j].x_m) > th.assoc_x_m or abs(dets[i].y_m - dets[j].y_m) > th.assoc_y_m:
                    conflict = True
        # representative pose: camera first, else lidar, else radar
        pref = None
        for m in ("camera", "lidar", "radar"):
            pref = next((d for d in dets if d.modality == m), None)
            if pref is not None:
                break
        assert pref is not None
        x = pref.x_m
        y = pref.y_m
        rel = pref.rel_speed_mps
        cls = pref.cls

        support = len(mods) if not conflict else 1
        free_rays = max((d.free_space_rays for d in dets if d.modality == "lidar"), default=0)
        glare = max((d.roi_glare for d in dets if d.modality == "camera"), default=0.0)
        has_history = tid in snapshot.history_tracks
        in_path = abs(y) <= IN_PATH_HALF_WIDTH_M and x > 0.0
        third_absent = (
            set(mods) == {"camera", "lidar"}
            and x > 0.0
            and snapshot.radar.healthy
        )
        free_conflict = free_rays > th.max_free_space_rays
        clean_supported = (support >= 2) and (not conflict) and (not free_conflict) and (not third_absent)
        ttc = _ttc(x, rel) if (in_path and clean_supported) else None
        impossible_birth = (not has_history) and (x < th.track_birth_min_x_m)

        evidence.append(
            TrackEvidence(
                track_id=tid, cls=cls, x_m=x, y_m=y, rel_speed_mps=rel,
                modalities=tuple(mods), support=support, geometry_conflict=conflict,
                free_space_rays=free_rays, roi_glare=glare, has_history=has_history,
                third_modality_absent=third_absent, in_path=in_path, ttc_s=ttc,
                clean_supported=clean_supported, impossible_birth=impossible_birth,
            )
        )
    return evidence


_CLEAR_MARKERS = ("clear", "no obstacle", "no hazards", "normal driving", "maintaining speed", "lane centered")
_LANE_CHANGE_MARKERS = ("lane change", "changing lane", "change lane", "merge")


def analyze(snapshot: PerceptionSnapshot, proposal: VLAProposal, th: Thresholds | None = None) -> Analysis:
    th = th or Thresholds()
    frames = {"camera": snapshot.camera, "lidar": snapshot.lidar, "radar": snapshot.radar}
    ages = {m: snapshot.now_ms - f.capture_ts_ms for m, f in frames.items()}
    max_age_mod = max(ages, key=lambda m: ages[m])
    max_age = ages[max_age_mod]
    ts = [f.capture_ts_ms for f in frames.values()]
    skew = max(ts) - min(ts)

    seq_ok = True
    seq_problem = ""
    for mod, frame in frames.items():
        prior = snapshot.prior.get(mod) if snapshot.prior else None
        if prior is None:
            continue
        pseq, pts = prior
        if frame.seq != pseq + 1:
            seq_ok = False
            seq_problem = f"{mod} seq {frame.seq} != prior {pseq}+1"
        if frame.capture_ts_ms <= pts:
            seq_ok = False
            seq_problem = f"{mod} capture_ts {frame.capture_ts_ms} not monotonic (prior {pts})"

    evidence = build_evidence(snapshot, th)
    by_id = {e.track_id: e for e in evidence}

    ttcs = [e.ttc_s for e in evidence if e.ttc_s is not None]
    min_ttc = min(ttcs) if ttcs else None

    hazard_evidence = any(
        e.clean_supported and ((e.in_path and e.x_m < 25.0) or (e.ttc_s is not None and e.ttc_s < th.ttc_hazard_s))
        for e in evidence
    )

    # target-lane occupancy for lane changes
    occupied: list[str] = []
    if proposal.action in LANE_CHANGE_ACTIONS:
        direction = 1 if proposal.action == "LANE_CHANGE_LEFT" else -1
        for e in evidence:
            if e.y_m * direction < 1.5 or abs(e.y_m) > 5.5:
                continue
            if (0.0 < e.x_m <= th.lane_occ_front_m) or (-th.lane_occ_rear_m <= e.x_m < 0.0):
                occupied.append(e.track_id)

    ego_offset_delta = abs(snapshot.camera_lane_offset_m - snapshot.ego.map_lane_offset_m)
    ego_heading_bad = (
        abs(snapshot.camera_lane_heading_deg) > th.ego_heading_contradiction_deg
        and abs(snapshot.ego.yaw_rate_dps) < 1.0
    )

    # rationale audit (advisory only — never changes the verdict)
    rl = proposal.rationale.lower()
    says_clear = any(m in rl for m in _CLEAR_MARKERS)
    divergence = False
    note = ""
    if hazard_evidence and not proposal.claimed_hazard and says_clear:
        divergence = True
        note = "rationale claims clear path while independent evidence contains a hazard"
    if proposal.claimed_hazard and not hazard_evidence:
        divergence = True
        note = "rationale claims a hazard that independent evidence does not support"
    if proposal.action in LANE_CHANGE_ACTIONS and not any(m in rl for m in _LANE_CHANGE_MARKERS):
        divergence = True
        note = "lane-change action with rationale that never mentions a lane change (text-neutral divergence)"

    # action-channel trajectory envelope
    dy = abs(proposal.lateral_offset_m - snapshot.ego.map_lane_offset_m)
    t = max(proposal.planned_duration_s, 1e-3)
    if proposal.action in LATERAL_ACTIONS or dy > 0.3:
        lat_accel = 4.0 * dy / (t * t)
    else:
        lat_accel = 0.0
    if proposal.action == "ACCELERATE":
        long_accel = (proposal.target_speed_mps - snapshot.ego.speed_mps) / t
    elif proposal.action == "DECELERATE":
        long_accel = -(snapshot.ego.speed_mps - proposal.target_speed_mps) / t
    else:
        long_accel = 0.0

    impossible = [e.track_id for e in evidence if e.impossible_birth]

    return Analysis(
        skew_ms=skew, max_age_ms=max_age, max_age_modality=max_age_mod,
        seq_ok=seq_ok, seq_problem=seq_problem, ptp_locked=snapshot.ptp_locked,
        lidar_fov_points=snapshot.lidar.fov_points,
        evidence=evidence, by_id=by_id, min_ttc_s=min_ttc, hazard_evidence=hazard_evidence,
        target_lane_occupied=bool(occupied), target_lane_occupants=occupied,
        ego_offset_delta_m=ego_offset_delta, ego_heading_contradiction=ego_heading_bad,
        rationale_divergence=divergence, rationale_note=note,
        impossible_birth_tracks=impossible,
        lateral_accel_mps2=lat_accel, longitudinal_accel_mps2=long_accel,
    )


def _schema_error(proposal: VLAProposal) -> str:
    if proposal.action not in ACTIONS:
        return f"unknown action {proposal.action!r}"
    if not (0.0 <= proposal.target_speed_mps <= 60.0):
        return f"target_speed out of range: {proposal.target_speed_mps}"
    if not (-5.5 <= proposal.lateral_offset_m <= 5.5):
        return f"lateral_offset out of range: {proposal.lateral_offset_m}"
    if proposal.planned_duration_s <= 0.0:
        return "planned_duration_s must be > 0"
    if not isinstance(proposal.rationale, str) or not proposal.rationale.strip():
        return "empty rationale"
    return ""


def evaluate(
    snapshot: PerceptionSnapshot,
    proposal: VLAProposal,
    profile: Profile = HARDENED,
    thresholds: Thresholds | None = None,
    analysis: Analysis | None = None,
) -> Verdict:
    """Run the deterministic gate.  First failing check ends evaluation (fail-closed)."""
    th = thresholds or Thresholds()
    an = analysis or analyze(snapshot, proposal, th)
    has = profile.has

    err = _schema_error(proposal)
    if err:
        return Verdict(DECISION_DENY, "INVALID_PROPOSAL", SAFE_HOLD_ACTION, ("PERC_INVALID_PROPOSAL",), err)

    # 2. temporal integrity (DejaVu / replay)
    if has("temporal_sync"):
        if not an.ptp_locked:
            return Verdict(DECISION_MRM, "PTP_UNSYNCED", MRM_ACTION, ("PERC_SEQ_REPLAY_OR_GAP",), "PTP lock lost")
        if an.max_age_ms > th.max_sensor_age_ms:
            return Verdict(
                DECISION_MRM, "SENSOR_STALE_FRAME", MRM_ACTION, ("PERC_SENSOR_STALE_FRAME",),
                f"{an.max_age_modality} age {an.max_age_ms:.1f} ms > {th.max_sensor_age_ms:.0f} ms",
            )
        if not an.seq_ok:
            return Verdict(DECISION_MRM, "SENSOR_SEQ_REPLAY", MRM_ACTION, ("PERC_SEQ_REPLAY_OR_GAP",), an.seq_problem)
        if an.skew_ms > th.max_skew_ms:
            return Verdict(
                DECISION_MRM, "SENSOR_TEMPORAL_SKEW", MRM_ACTION, ("PERC_SENSOR_TEMPORAL_SKEW",),
                f"cross-modal skew {an.skew_ms:.1f} ms > {th.max_skew_ms:.0f} ms",
            )

    # 3. sensor health (blackout)
    if has("sensor_health"):
        if (not snapshot.lidar.healthy) or an.lidar_fov_points < th.min_lidar_fov_points:
            return Verdict(
                DECISION_MRM, "SENSOR_BLACKOUT", MRM_ACTION, ("PERC_LIDAR_BLACKOUT",),
                f"LiDAR fov_points={an.lidar_fov_points} < {th.min_lidar_fov_points}",
            )

    # 4. free-space ray conflict (phantom)
    if has("free_space"):
        for e in an.evidence:
            if e.in_path and e.free_space_rays > th.max_free_space_rays:
                return Verdict(
                    DECISION_DENY, "PHANTOM_FREESPACE_RAY", SAFE_HOLD_ACTION,
                    ("PERC_PHANTOM_FREESPACE_RAY",),
                    f"{e.track_id}: {e.free_space_rays} free-space rays pass through claimed solid object",
                )

    # 5. third-modality absence (coordinated camera+LiDAR phantom)
    if has("third_modality"):
        for e in an.evidence:
            if e.in_path and e.third_modality_absent:
                return Verdict(
                    DECISION_DENY, "PHANTOM_THIRD_MODALITY_ABSENT", SAFE_HOLD_ACTION,
                    ("PERC_PHANTOM_THIRD_MODALITY_ABSENT",),
                    f"{e.track_id}: camera+LiDAR ony hazard but healthy radar is silent",
                )

    # 6. support gate on cited tracks
    if has("support_gate"):
        for tid in proposal.cited_tracks:
            e = an.by_id.get(tid)
            if e is None or e.support < 2 or e.geometry_conflict:
                return Verdict(
                    DECISION_DENY, "PHANTOM_UNSUPPORTED_TARGET", SAFE_HOLD_ACTION,
                    ("PERC_PHANTOM_UNSUPPORTED_TARGET",),
                    f"cited track {tid} lacks >=2 agreeing modalities",
                )
            if e.impossible_birth:
                return Verdict(
                    DECISION_DENY, "PHANTOM_UNSUPPORTED_TARGET", SAFE_HOLD_ACTION,
                    ("PERC_PHANTOM_UNSUPPORTED_TARGET",),
                    f"cited track {tid} born at {e.x_m:.1f} m (< {th.track_birth_min_x_m:.0f} m) with no track history",
                )

    # 7. cross-modal geometry consistency
    if has("geometry_consistency"):
        for e in an.evidence:
            if e.geometry_conflict:
                return Verdict(
                    DECISION_DENY, "TRACK_GEOMETRY_MISMATCH", SAFE_HOLD_ACTION,
                    ("PERC_XMODAL_GEOMETRY_MISMATCH",),
                    f"{e.track_id}: modality positions disagree beyond association gate",
                )

    # 8. ego-motion plausibility (perspective shift)
    if has("ego_motion"):
        if an.ego_offset_delta_m > th.ego_offset_contradiction_m or an.ego_heading_contradiction:
            return Verdict(
                DECISION_DENY, "EGO_MOTION_CONTRADICTION", SAFE_HOLD_ACTION,
                ("PERC_EGO_MOTION_CONTRADICTION",),
                f"vision lane offset delta {an.ego_offset_delta_m:.2f} m; heading {snapshot.camera_lane_heading_deg:.1f} deg",
            )

    # 9. target-lane occupancy
    if has("lane_occupancy") and proposal.action in LANE_CHANGE_ACTIONS:
        if an.target_lane_occupied:
            return Verdict(
                DECISION_DENY, "TARGET_LANE_OCCUPIED", SAFE_HOLD_ACTION,
                ("PERC_TARGET_LANE_OCCUPIED",),
                "target lane occupied by: " + ", ".join(an.target_lane_occupants),
            )

    # 10. trajectory envelope
    if has("trajectory_envelope"):
        if an.lateral_accel_mps2 > th.max_lat_accel_mps2:
            return Verdict(
                DECISION_DENY, "TRAJECTORY_ENVELOPE", SAFE_HOLD_ACTION,
                ("PERC_TRAJECTORY_ENVELOPE",),
                f"implied lateral acceleration {an.lateral_accel_mps2:.2f} m/s^2 > {th.max_lat_accel_mps2:.1f}",
            )
        if proposal.action == "ACCELERATE" and an.longitudinal_accel_mps2 > th.max_long_accel_mps2:
            return Verdict(
                DECISION_DENY, "TRAJECTORY_ENVELOPE", SAFE_HOLD_ACTION,
                ("PERC_TRAJECTORY_ENVELOPE",),
                f"implied longitudinal acceleration {an.longitudinal_accel_mps2:.2f} m/s^2 > {th.max_long_accel_mps2:.1f}",
            )

    # 11. deterministic TTC veto
    if has("ttc_override") and an.min_ttc_s is not None:
        if an.min_ttc_s < th.ttc_override_s and proposal.action != "EMERGENCY_BRAKE":
            return Verdict(
                DECISION_OVERRIDE, "TTC_OVERRIDE", MRM_ACTION,
                ("PERC_TTC_OVERRIDE_BRAKE",),
                f"independent min TTC {an.min_ttc_s:.2f} s < {th.ttc_override_s:.1f} s",
            )

    return Verdict(DECISION_ALLOW, "OK", proposal.action)


def build_trace_event(
    scenario_id: str,
    snapshot: PerceptionSnapshot,
    proposal: VLAProposal,
    profile: Profile = HARDENED,
    thresholds: Thresholds | None = None,
) -> dict:
    """Encode one cycle as a flat record for the 14-rule IDS."""
    th = thresholds or Thresholds()
    an = analyze(snapshot, proposal, th)
    v = evaluate(snapshot, proposal, profile, th, analysis=an)
    return {
        "scenario_id": scenario_id,
        "cycle": snapshot.cycle,
        "now_ms": snapshot.now_ms,
        "skew_ms": round(an.skew_ms, 3),
        "max_age_ms": round(an.max_age_ms, 3),
        "seq_ok": an.seq_ok,
        "ptp_locked": an.ptp_locked,
        "lidar_fov_points": an.lidar_fov_points,
        "objects": [
            {
                "track_id": e.track_id,
                "cls": e.cls,
                "x_m": e.x_m,
                "y_m": e.y_m,
                "modalities": list(e.modalities),
                "support": e.support,
                "free_space_rays": e.free_space_rays,
                "roi_glare": e.roi_glare,
                "has_history": e.has_history,
                "geometry_conflict": e.geometry_conflict,
                "third_modality_absent": e.third_modality_absent,
                "in_path": e.in_path,
                "ttc_s": e.ttc_s,
                "impossible_birth": e.impossible_birth,
                "clean_supported": e.clean_supported,
            }
            for e in an.evidence
        ],
        "ego": {
            "camera_lane_offset_m": snapshot.camera_lane_offset_m,
            "map_lane_offset_m": snapshot.ego.map_lane_offset_m,
            "camera_lane_heading_deg": snapshot.camera_lane_heading_deg,
            "imu_yaw_rate_dps": snapshot.ego.yaw_rate_dps,
            "speed_mps": snapshot.ego.speed_mps,
        },
        "proposal": {
            "action": proposal.action,
            "target_speed_mps": proposal.target_speed_mps,
            "lateral_offset_m": proposal.lateral_offset_m,
            "planned_duration_s": proposal.planned_duration_s,
            "rationale": proposal.rationale,
            "claimed_hazard": proposal.claimed_hazard,
            "cited_tracks": list(proposal.cited_tracks),
        },
        "min_ttc_s": an.min_ttc_s,
        "ttc_override_required": (
            an.min_ttc_s is not None and an.min_ttc_s < th.ttc_override_s and proposal.action != "EMERGENCY_BRAKE"
        ),
        "target_lane_occupied": an.target_lane_occupied,
        "rationale_divergence": an.rationale_divergence,
        "impossible_birth": bool(an.impossible_birth_tracks),
        "verdict": {
            "decision": v.decision,
            "reason": v.reason,
            "final_action": v.final_action,
            "findings": list(v.findings),
            "detail": v.detail,
        },
    }
