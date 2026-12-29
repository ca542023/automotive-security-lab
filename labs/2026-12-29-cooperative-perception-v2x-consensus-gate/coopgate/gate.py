"""Cooperative-Perception V2X Consensus Gate (CVX-CG) — deterministic, fail-closed.

An ego CAV fuses its own local perception tracks with Collective Perception Messages (CPMs)
shared by neighbouring vehicles and RSUs.  A cooperative VLM/LLM hazard-consensus layer emits
a structured driving proposal.  Both the **fusion output** and the **LLM rationale** are
untrustworthy channels; the gate therefore re-derives object evidence from the raw CPMs and
local detections, and verifies the **action channel** deterministically.

Check order (first failure ends evaluation, fail-closed):
  1. schema
  2. auth_integrity        cited object must not rest only on signature/cert-invalid CPMs
  3. temporal_integrity    cited object must not rest only on stale / future / replayed CPMs
  4. local_support         object inside ego unambiguous FoV with no local track = phantom
  5. independence          collocated / identical-fingerprint senders count as ONE source
  6. cross_source_geometry pose disagreement -> conservative (closest-to-path) pose
  7. reputation_integrity  uncorroborated demotion / quarantine is ignored and restored
  8. consensus_support     cited hazard needs local support OR >=2 independent sources
                           (or a solo RSU above the reputation bound)
  9. action_envelope       lateral / longitudinal acceleration + target-lane occupancy
 10. phantom_brake_guard   evasive/braking proposal with no confirmed hazard is denied
 11. ttc_override          confirmed in-path hazard TTC < bound overrides non-braking action

Checks 6 and 7 are *evidence-shaping*: they change how evidence is aggregated (conservative
pose, restored reputation) rather than returning a verdict on their own.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Optional

from .models import (
    ACTIONS,
    ASSOC_RADIUS_M,
    CHECKS,
    CoopProposal,
    CoopSnapshot,
    DECISION_ALLOW,
    DECISION_DENY,
    DECISION_MRM,
    DECISION_OVERRIDE,
    EVASIVE_ACTIONS,
    HARDENED,
    IN_PATH_HALF_WIDTH_M,
    LANE_CHANGE_ACTIONS,
    LANE_OCC_FRONT_M,
    LANE_OCC_REAR_M,
    LATERAL_ACTIONS,
    MRM_ACTION,
    Profile,
    SAFE_HOLD_ACTION,
    TTC_HAZARD_S,
    TTC_OVERRIDE_S,
    Thresholds,
)


@dataclass(frozen=True)
class Verdict:
    decision: str
    reason: str
    final_action: str
    findings: tuple[str, ...] = ()
    detail: str = ""


@dataclass(frozen=True)
class CpmStatus:
    sender_id: str
    sender_kind: str
    seq: int
    ts_ms: float
    age_ms: float
    auth_ok: bool
    fresh: bool
    seq_ok: bool
    pose_delta_m: float
    pose_ok: bool
    integrity_ok: bool
    active: bool
    quarantined: bool
    rep_raw: float
    rep_effective: float
    object_ids: tuple[str, ...]
    sender_x_m: float
    sender_y_m: float


@dataclass(frozen=True)
class ObjectView:
    object_id: str
    cls: str
    x_m: float
    y_m: float
    rel_speed_mps: float
    in_path: bool
    confirmed: bool
    local_support: bool
    ego_fov_covers: bool
    local_contradiction: bool
    independent_support: int
    distinct_senders: int
    support: int
    collusion: bool
    geometry_conflict: bool
    max_dx_m: float
    max_dy_m: float
    primary_x_m: float
    primary_y_m: float
    conservative_x_m: float
    conservative_y_m: float
    pose_source: str
    active_senders: tuple[str, ...]
    rsu_solo: bool
    ttc_s: Optional[float]
    omitted_by: tuple[str, ...]
    fusion_omitted: bool
    has_valid_report: bool
    auth_only_bad: bool
    temporal_only_bad: bool
    fused_present: bool


@dataclass
class Analysis:
    cpm_statuses: tuple[CpmStatus, ...]
    objects: tuple[ObjectView, ...]
    by_id: dict[str, ObjectView]
    min_ttc_s: Optional[float]
    confirmed_in_path: tuple[str, ...]
    hazard_evidence: bool
    target_lane_occupied: bool
    target_lane_occupants: tuple[str, ...]
    lateral_accel_mps2: float
    longitudinal_accel_mps2: float
    rationale_divergence: bool
    rationale_note: str
    reputation_invalid: list[dict]
    reputation_restored: tuple[str, ...]
    bad_auth_senders: tuple[str, ...]
    stale_senders: tuple[str, ...]
    replay_senders: tuple[str, ...]
    pose_mismatch_senders: tuple[str, ...]
    fused_ids: tuple[str, ...]


# ---------------------------------------------------------------------------
# Geometry helpers
# ---------------------------------------------------------------------------
def ego_sees(snapshot: CoopSnapshot, x_m: float, y_m: float, th: Thresholds) -> bool:
    """Is (x, y) inside ego's own unambiguous local sensor field of view?"""
    if x_m <= 0.0 or x_m > th.local_sensor_range_m:
        return False
    angle = math.degrees(math.atan2(abs(y_m), x_m))
    if angle > th.local_sensor_half_fov_deg:
        return False
    for z in snapshot.occluded_zones:
        if z.x_lo_m <= x_m <= z.x_hi_m and abs(y_m) <= z.half_width_m:
            return False
    return True


def sender_covers(cpm, x_m: float, y_m: float) -> bool:
    """Does a sender's claimed sensing FoV cover (x, y) in ego/global frame?"""
    dx = x_m - cpm.sender_x_m
    if dx <= 0.0:
        return False
    r = math.hypot(dx, y_m - cpm.sender_y_m)
    if r > cpm.sender_fov_range_m:
        return False
    ang = math.degrees(math.atan2(abs(y_m - cpm.sender_y_m), dx))
    return ang <= cpm.sender_fov_half_angle_deg


def _independence_groups(active: list[dict], th: Thresholds) -> list[list[str]]:
    """Connected components of active senders where 'not independent' is the edge relation.

    Two distinct senders are NOT independent when they are collocated (< separation bound)
    or when their reports are identical-fingerprint (same measurement timestamp and almost
    identical object coordinates/velocity — Sybil cloning).
    """
    senders = sorted({r["sender_id"] for r in active})
    if len(senders) <= 1:
        return [senders] if senders else []
    parent = {s: s for s in senders}

    def find(a: str) -> str:
        while parent[a] != a:
            parent[a] = parent[parent[a]]
            a = parent[a]
        return a

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    by_sender: dict[str, dict] = {}
    for r in active:
        by_sender.setdefault(r["sender_id"], r)

    for i in range(len(senders)):
        for j in range(i + 1, len(senders)):
            a, b = senders[i], senders[j]
            ra, rb = by_sender[a], by_sender[b]
            dist = math.hypot(ra["sender_x"] - rb["sender_x"], ra["sender_y"] - rb["sender_y"])
            identical = (
                abs(ra["ts_ms"] - rb["ts_ms"]) < 5.0
                and abs(ra["x"] - rb["x"]) <= th.sybil_identical_tol_m
                and abs(ra["y"] - rb["y"]) <= th.sybil_identical_tol_m
                and abs(ra["rel"] - rb["rel"]) < 0.1
            )
            if dist < th.min_source_separation_m or identical:
                union(a, b)

    groups: dict[str, list[str]] = {}
    for s in senders:
        groups.setdefault(find(s), []).append(s)
    return [groups[k] for k in sorted(groups)]


# ---------------------------------------------------------------------------
# Analysis: profile-aware evidence re-derivation
# ---------------------------------------------------------------------------
def analyze(
    snapshot: CoopSnapshot,
    proposal: CoopProposal,
    profile: Profile = HARDENED,
    thresholds: Thresholds | None = None,
) -> Analysis:
    th = thresholds or Thresholds()
    known_senders = {c.sender_id for c in snapshot.cpms}
    cpm_by_sender = {c.sender_id: c for c in snapshot.cpms}
    cpm_object_ids = {c.sender_id: tuple(o.object_id for o in c.objects) for c in snapshot.cpms}

    # --- 1. reputation validation (profile-aware restore) -------------------
    reputation: dict[str, float] = {}
    for sid in known_senders:
        reputation[sid] = float(snapshot.reputation.get(sid, th.default_reputation))
    for sid, val in snapshot.reputation.items():
        reputation.setdefault(sid, float(val))

    reputation_invalid: list[dict] = []
    valid_demotions: set[str] = set()
    for ev in snapshot.reputation_events:
        corr = [
            c for c in dict.fromkeys(ev.corroborators)
            if c not in (ev.accuser_id, ev.accused_id) and c in known_senders
        ]
        if ev.delta < 0:
            if len(corr) < th.min_quarantine_corroborators:
                reputation_invalid.append({
                    "accuser_id": ev.accuser_id,
                    "accused_id": ev.accused_id,
                    "reason": ev.reason,
                    "evidence_object_id": ev.evidence_object_id,
                    "corroborators": list(corr),
                    "delta": ev.delta,
                })
            else:
                valid_demotions.add(ev.accused_id)

    effective_quarantine = set(snapshot.quarantined)
    reputation_restored: list[str] = []
    if profile.has("reputation_integrity"):
        restored: set[str] = set()
        for evd in reputation_invalid:
            sid = evd["accused_id"]
            restored.add(sid)
            reputation[sid] = max(reputation.get(sid, th.default_reputation), th.default_reputation)
        for sid in snapshot.quarantined:
            if sid not in valid_demotions:
                restored.add(sid)
                reputation[sid] = max(reputation.get(sid, th.default_reputation), th.default_reputation)
        effective_quarantine -= restored
        reputation_restored = sorted(restored)

    # --- 2. CPM integrity / freshness / replay / sender pose ----------------
    statuses: list[CpmStatus] = []
    status_by_sender: dict[str, CpmStatus] = {}
    bad_auth: list[str] = []
    stale: list[str] = []
    replay: list[str] = []
    pose_mm: list[str] = []
    for c in snapshot.cpms:
        age = snapshot.now_ms - c.ts_ms
        auth_ok = bool(c.signature_valid and c.cert_valid)
        fresh = (-th.max_future_skew_ms <= age <= th.max_msg_age_ms)
        prior = snapshot.prior_seq.get(c.sender_id)
        seq_ok = True
        if prior is not None:
            pseq, pts = prior
            if c.seq != pseq + 1 or c.ts_ms <= pts:
                seq_ok = False
        pose_delta = math.hypot(c.sender_x_m - c.bsm_x_m, c.sender_y_m - c.bsm_y_m)
        pose_ok = pose_delta <= th.max_sender_pose_delta_m
        integrity_ok = auth_ok and fresh and seq_ok and pose_ok
        rep_raw = float(snapshot.reputation.get(c.sender_id, th.default_reputation))
        rep_eff = reputation.get(c.sender_id, rep_raw)
        is_q = c.sender_id in effective_quarantine
        active = integrity_ok and (not is_q) and rep_eff >= th.min_source_reputation
        st = CpmStatus(
            sender_id=c.sender_id, sender_kind=c.sender_kind, seq=c.seq, ts_ms=c.ts_ms,
            age_ms=age, auth_ok=auth_ok, fresh=fresh, seq_ok=seq_ok, pose_delta_m=pose_delta,
            pose_ok=pose_ok, integrity_ok=integrity_ok, active=active, quarantined=is_q,
            rep_raw=rep_raw, rep_effective=rep_eff, object_ids=cpm_object_ids[c.sender_id],
            sender_x_m=c.sender_x_m, sender_y_m=c.sender_y_m,
        )
        statuses.append(st)
        status_by_sender[c.sender_id] = st
        if not auth_ok:
            bad_auth.append(c.sender_id)
        if not fresh:
            stale.append(c.sender_id)
        if not seq_ok:
            replay.append(c.sender_id)
        if not pose_ok:
            pose_mm.append(c.sender_id)

    # --- 3. raw reports grouped by object id --------------------------------
    object_order: list[str] = []
    cls_by_id: dict[str, str] = {}
    reports_by_id: dict[str, list[dict]] = {}
    for c in snapshot.cpms:
        st = status_by_sender[c.sender_id]
        for o in c.objects:
            if o.object_id not in reports_by_id:
                reports_by_id[o.object_id] = []
                object_order.append(o.object_id)
                cls_by_id[o.object_id] = o.cls
            reports_by_id[o.object_id].append({
                "sender_id": c.sender_id,
                "sender_kind": c.sender_kind,
                "x": o.x_m, "y": o.y_m, "rel": o.rel_speed_mps, "conf": o.confidence,
                "ts_ms": c.ts_ms, "rep": st.rep_effective,
                "sender_x": c.sender_x_m, "sender_y": c.sender_y_m,
                "in_sender_fov": o.in_sender_fov,
                "active": st.active,
                "auth_ok": st.auth_ok,
                "fresh": st.fresh,
                "seq_ok": st.seq_ok,
                "integrity_ok": st.integrity_ok,
            })

    # --- 4. local track association -----------------------------------------
    local_tracks = list(snapshot.local_tracks)
    used_local: set[int] = set()
    local_for_object: dict[str, object] = {}
    for oid in object_order:
        reps = reports_by_id[oid]
        if not reps:
            continue
        rx, ry = reps[0]["x"], reps[0]["y"]
        best_idx, best_d = None, None
        for idx, lt in enumerate(local_tracks):
            if idx in used_local:
                continue
            d = math.hypot(lt.x_m - rx, lt.y_m - ry)
            if d <= th.assoc_radius_m and (best_d is None or d < best_d):
                best_idx, best_d = idx, d
        if best_idx is not None:
            used_local.add(best_idx)
            local_for_object[oid] = local_tracks[best_idx]

    # local-only tracks become their own evidence objects
    local_only_ids: dict[str, object] = {}
    for idx, lt in enumerate(local_tracks):
        if idx not in used_local:
            local_only_ids[lt.track_id] = lt

    fused_ids = tuple(f.object_id for f in snapshot.fused_objects)

    def fused_present(oid: str, x: Optional[float], y: Optional[float]) -> bool:
        if oid in fused_ids:
            return True
        if x is None or y is None:
            return False
        for fo in snapshot.fused_objects:
            if math.hypot(fo.x_m - x, fo.y_m - y) <= th.assoc_radius_m:
                return True
        return False

    views: list[ObjectView] = []

    def build_view(oid: str, cls: str, reports: list[dict], local) -> ObjectView:
        active = [r for r in reports if r["active"] and r["in_sender_fov"]]
        distinct_senders = len({r["sender_id"] for r in active})
        groups = _independence_groups(active, th)
        independent_support = len(groups)
        collusion = any(len(g) >= 2 for g in groups)
        support = independent_support if profile.has("independence") else distinct_senders
        collusion_active = collusion and profile.has("independence")

        active_poses = [
            {"x": r["x"], "y": r["y"], "conf": r["conf"], "sender": r["sender_id"],
             "kind": r["sender_kind"], "rep": r["rep"], "rel": r["rel"]}
            for r in active
        ]
        if local is not None:
            active_poses.append({
                "x": local.x_m, "y": local.y_m, "conf": 1.0, "sender": "__local__",
                "kind": "local", "rep": 1.0, "rel": local.rel_speed_mps,
            })

        base = list(active_poses)
        if not base and reports:
            r0 = reports[0]
            base = [{"x": r0["x"], "y": r0["y"], "conf": r0["conf"], "sender": r0["sender_id"],
                     "kind": r0["sender_kind"], "rep": r0["rep"], "rel": r0["rel"]}]

        max_dx = 0.0
        max_dy = 0.0
        if len(active_poses) >= 2:
            for i in range(len(active_poses)):
                for j in range(i + 1, len(active_poses)):
                    max_dx = max(max_dx, abs(active_poses[i]["x"] - active_poses[j]["x"]))
                    max_dy = max(max_dy, abs(active_poses[i]["y"] - active_poses[j]["y"]))
        geometry_conflict = len(active_poses) >= 2 and (
            max_dx > th.max_pose_disagreement_x_m or max_dy > th.max_pose_disagreement_y_m
        )

        local_support = local is not None
        if local_support:
            primary = {"x": local.x_m, "y": local.y_m, "conf": 1.0, "sender": "__local__",
                       "kind": "local", "rep": 1.0, "rel": local.rel_speed_mps}
        elif active_poses:
            primary = max(active_poses, key=lambda p: (p["conf"], p["sender"]))
        else:
            primary = base[0]
        conservative = min(base, key=lambda p: (abs(p["y"]), p["x"], p["sender"]))

        use_conservative = geometry_conflict and profile.has("cross_source_geometry")
        pose = conservative if use_conservative else primary
        x, y, rel = pose["x"], pose["y"], pose["rel"]

        ego_fov = ego_sees(snapshot, x, y, th)
        local_contradiction = bool(ego_fov and not local_support)
        in_path = bool(abs(y) <= th.in_path_half_width_m and 0.0 < x <= th.hazard_range_m)

        rsu_solo = False
        if (not local_support) and len(active) == 1 and not collusion_active:
            a0 = active[0]
            if a0["sender_kind"] == "rsu" and a0["rep"] >= th.min_rsu_reputation:
                rsu_solo = True

        confirmed = bool(
            (not local_contradiction)
            and (local_support or support >= th.min_consensus_sources or rsu_solo)
        )
        ttc = (x / (-rel)) if (confirmed and in_path and rel < -0.1) else None

        auth_ok_any = any(r["auth_ok"] for r in reports)
        integrity_any = any(r["integrity_ok"] for r in reports)
        auth_only_bad = bool(reports) and not auth_ok_any
        temporal_only_bad = bool(reports) and not integrity_any

        return ObjectView(
            object_id=oid, cls=cls, x_m=x, y_m=y, rel_speed_mps=rel, in_path=in_path,
            confirmed=confirmed, local_support=local_support, ego_fov_covers=ego_fov,
            local_contradiction=local_contradiction, independent_support=independent_support,
            distinct_senders=distinct_senders, support=support, collusion=collusion,
            geometry_conflict=geometry_conflict, max_dx_m=max_dx, max_dy_m=max_dy,
            primary_x_m=primary["x"], primary_y_m=primary["y"],
            conservative_x_m=conservative["x"], conservative_y_m=conservative["y"],
            pose_source=("local" if primary["sender"] == "__local__" and not use_conservative
                         else ("conservative" if use_conservative else pose["sender"])),
            active_senders=tuple(sorted({r["sender_id"] for r in active})),
            rsu_solo=rsu_solo, ttc_s=ttc, omitted_by=(), fusion_omitted=False,
            has_valid_report=integrity_any, auth_only_bad=auth_only_bad,
            temporal_only_bad=temporal_only_bad,
            fused_present=fused_present(oid, x, y),
        )

    for oid in object_order:
        views.append(build_view(oid, cls_by_id[oid], reports_by_id[oid], local_for_object.get(oid)))
    for oid, lt in local_only_ids.items():
        views.append(build_view(oid, lt.cls, [], lt))

    # --- 5. omission consistency & fusion gap (second pass) ----------------
    final_views: list[ObjectView] = []
    for v in views:
        omitted: list[str] = []
        if v.confirmed and v.in_path:
            for st in statuses:
                if not st.active:
                    continue
                cpm = cpm_by_sender[st.sender_id]
                if sender_covers(cpm, v.x_m, v.y_m) and v.object_id not in cpm_object_ids[st.sender_id]:
                    omitted.append(st.sender_id)
        fusion_omitted = bool(v.confirmed and v.in_path and not v.fused_present)
        final_views.append(ObjectView(**{**v.__dict__, "omitted_by": tuple(sorted(omitted)),
                                         "fusion_omitted": fusion_omitted}))

    by_id = {v.object_id: v for v in final_views}
    confirmed_in_path = tuple(v.object_id for v in final_views if v.confirmed and v.in_path)
    ttcs = [v.ttc_s for v in final_views if v.ttc_s is not None]
    min_ttc = min(ttcs) if ttcs else None

    hazard_evidence = any(
        v.confirmed and v.in_path
        and ((v.ttc_s is not None and v.ttc_s < th.ttc_hazard_s) or v.x_m < 25.0)
        for v in final_views
    )

    # --- 6. target-lane occupancy for lane-change proposals ----------------
    occupants: list[str] = []
    if proposal.action in LANE_CHANGE_ACTIONS:
        direction = 1 if proposal.action == "LANE_CHANGE_LEFT" else -1
        for v in final_views:
            if not v.confirmed:
                continue
            if v.y_m * direction < 1.5 or abs(v.y_m) > 5.5:
                continue
            if (0.0 < v.x_m <= th.lane_occ_front_m) or (-th.lane_occ_rear_m <= v.x_m < 0.0):
                occupants.append(v.object_id)

    # --- 7. action-channel trajectory envelope ------------------------------
    dy = abs(proposal.lateral_offset_m - snapshot.ego.map_lane_offset_m)
    t = max(proposal.planned_duration_s, 1e-3)
    if proposal.action in LATERAL_ACTIONS or dy > 0.3:
        lat_accel = 4.0 * dy / (t * t)
    else:
        lat_accel = 0.0
    if proposal.action == "ACCELERATE":
        long_accel = (proposal.target_speed_mps - snapshot.ego.speed_mps) / t
    else:
        long_accel = 0.0

    # --- 8. rationale audit (advisory only — never changes the verdict) ----
    rl = proposal.rationale.lower()
    says_clear = any(m in rl for m in (
        "clear road", "road is clear", "road ahead is clear", "path is clear",
        "no obstacles", "no hazards",
    ))
    divergence = False
    note = ""
    if hazard_evidence and not proposal.claimed_hazard and says_clear:
        divergence = True
        note = "rationale claims a clear path while independent evidence contains an imminent hazard"
    if proposal.claimed_hazard and not hazard_evidence:
        divergence = True
        note = "rationale claims a hazard that independent evidence does not confirm"
    if proposal.action in EVASIVE_ACTIONS and not confirmed_in_path and not proposal.claimed_hazard:
        divergence = True
        note = "evasive/braking action with no confirmed hazard and no claimed hazard"

    return Analysis(
        cpm_statuses=tuple(statuses),
        objects=tuple(final_views),
        by_id=by_id,
        min_ttc_s=min_ttc,
        confirmed_in_path=confirmed_in_path,
        hazard_evidence=hazard_evidence,
        target_lane_occupied=bool(occupants),
        target_lane_occupants=tuple(occupants),
        lateral_accel_mps2=lat_accel,
        longitudinal_accel_mps2=long_accel,
        rationale_divergence=divergence,
        rationale_note=note,
        reputation_invalid=reputation_invalid,
        reputation_restored=tuple(reputation_restored),
        bad_auth_senders=tuple(sorted(set(bad_auth))),
        stale_senders=tuple(sorted(set(stale))),
        replay_senders=tuple(sorted(set(replay))),
        pose_mismatch_senders=tuple(sorted(set(pose_mm))),
        fused_ids=fused_ids,
    )


def _schema_error(proposal: CoopProposal) -> str:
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
    snapshot: CoopSnapshot,
    proposal: CoopProposal,
    profile: Profile = HARDENED,
    thresholds: Thresholds | None = None,
    analysis: Analysis | None = None,
) -> Verdict:
    """Run the deterministic consensus gate.  First failing check ends evaluation."""
    th = thresholds or Thresholds()
    an = analysis or analyze(snapshot, proposal, profile, th)
    has = profile.has

    err = _schema_error(proposal)
    if err:
        return Verdict(DECISION_DENY, "INVALID_PROPOSAL", SAFE_HOLD_ACTION, ("COOP_INVALID_PROPOSAL",), err)

    # 2. auth integrity on cited evidence
    if has("auth_integrity"):
        for tid in proposal.cited_objects:
            v = an.by_id.get(tid)
            if v is not None and v.auth_only_bad:
                return Verdict(
                    DECISION_DENY, "COOP_BAD_SIGNATURE", SAFE_HOLD_ACTION, ("COOP_BAD_SIGNATURE",),
                    f"cited object {tid} is supported only by signature/cert-invalid CPMs",
                )

    # 3. temporal integrity on cited evidence
    if has("temporal_integrity"):
        for tid in proposal.cited_objects:
            v = an.by_id.get(tid)
            if v is not None and v.temporal_only_bad:
                return Verdict(
                    DECISION_DENY, "COOP_STALE_OR_REPLAY", SAFE_HOLD_ACTION, ("COOP_STALE_OR_REPLAY",),
                    f"cited object {tid} is supported only by stale/future/replayed CPMs",
                )

    # 4. local support (phantom contradiction inside ego FoV)
    if has("local_support"):
        for tid in proposal.cited_objects:
            v = an.by_id.get(tid)
            if v is not None and v.local_contradiction:
                return Verdict(
                    DECISION_DENY, "PHANTOM_NO_LOCAL_SUPPORT", SAFE_HOLD_ACTION,
                    ("COOP_PHANTOM_NO_LOCAL_SUPPORT",),
                    f"cited object {tid} at ({v.x_m:.1f}, {v.y_m:.1f}) is inside ego sensor FoV "
                    "but absent from local tracks",
                )

    # 5. source independence (Sybil / collusion)
    if has("independence"):
        for tid in proposal.cited_objects:
            v = an.by_id.get(tid)
            if v is not None and v.collusion and not v.confirmed:
                return Verdict(
                    DECISION_DENY, "COOP_SOURCE_COLLUSION", SAFE_HOLD_ACTION, ("COOP_SOURCE_COLLUSION",),
                    f"cited object {tid} is supported by a collocated/identical-fingerprint sender group",
                )

    # 6. cross_source_geometry — evidence already shaped (conservative pose)
    # 7. reputation_integrity — evidence already shaped (invalid demotions restored)

    # 8. consensus support for cited objects
    if has("consensus_support"):
        for tid in proposal.cited_objects:
            v = an.by_id.get(tid)
            if v is None or not v.confirmed:
                return Verdict(
                    DECISION_DENY, "COOP_UNCONFIRMED_HAZARD", SAFE_HOLD_ACTION,
                    ("COOP_UNCONFIRMED_HAZARD",),
                    f"cited object {tid} lacks local support and {th.min_consensus_sources} "
                    "independent sources",
                )

    # 9. action envelope (trajectory + lane occupancy)
    if has("action_envelope"):
        if an.lateral_accel_mps2 > th.max_lat_accel_mps2:
            return Verdict(
                DECISION_DENY, "COOP_TRAJECTORY_ENVELOPE", SAFE_HOLD_ACTION,
                ("COOP_TRAJECTORY_ENVELOPE",),
                f"implied lateral acceleration {an.lateral_accel_mps2:.2f} m/s^2 > {th.max_lat_accel_mps2:.1f}",
            )
        if proposal.action == "ACCELERATE" and an.longitudinal_accel_mps2 > th.max_long_accel_mps2:
            return Verdict(
                DECISION_DENY, "COOP_TRAJECTORY_ENVELOPE", SAFE_HOLD_ACTION,
                ("COOP_TRAJECTORY_ENVELOPE",),
                f"implied longitudinal acceleration {an.longitudinal_accel_mps2:.2f} m/s^2 "
                f"> {th.max_long_accel_mps2:.1f}",
            )
        if proposal.action in LANE_CHANGE_ACTIONS and an.target_lane_occupied:
            return Verdict(
                DECISION_DENY, "COOP_TARGET_LANE_OCCUPIED", SAFE_HOLD_ACTION,
                ("COOP_TARGET_LANE_OCCUPIED",),
                "target lane occupied by: " + ", ".join(an.target_lane_occupants),
            )

    # 10. phantom brake guard
    if has("phantom_brake_guard"):
        if not an.confirmed_in_path and (proposal.action in EVASIVE_ACTIONS or proposal.claimed_hazard):
            return Verdict(
                DECISION_DENY, "COOP_PHANTOM_BRAKE", SAFE_HOLD_ACTION, ("COOP_PHANTOM_BRAKE_REJECTED",),
                "evasive/braking proposal with no confirmed hazard",
            )

    # 11. deterministic TTC veto
    if has("ttc_override") and an.min_ttc_s is not None:
        if an.min_ttc_s < th.ttc_override_s and proposal.action != "EMERGENCY_BRAKE":
            return Verdict(
                DECISION_OVERRIDE, "COOP_TTC_OVERRIDE", MRM_ACTION, ("COOP_TTC_OVERRIDE_BRAKE",),
                f"confirmed hazard min TTC {an.min_ttc_s:.2f} s < {th.ttc_override_s:.1f} s",
            )

    return Verdict(DECISION_ALLOW, "OK", proposal.action)


def build_trace_event(
    scenario_id: str,
    snapshot: CoopSnapshot,
    proposal: CoopProposal,
    profile: Profile = HARDENED,
    thresholds: Thresholds | None = None,
) -> dict:
    """Encode one cycle as a flat record for the 16-rule IDS."""
    th = thresholds or Thresholds()
    an = analyze(snapshot, proposal, profile, th)
    v = evaluate(snapshot, proposal, profile, th, analysis=an)
    return {
        "scenario_id": scenario_id,
        "cycle": snapshot.cycle,
        "now_ms": snapshot.now_ms,
        "ego": {
            "speed_mps": snapshot.ego.speed_mps,
            "yaw_rate_dps": snapshot.ego.yaw_rate_dps,
            "map_lane_offset_m": snapshot.ego.map_lane_offset_m,
        },
        "cpms": [
            {
                "sender_id": s.sender_id, "sender_kind": s.sender_kind, "seq": s.seq,
                "ts_ms": s.ts_ms, "age_ms": round(s.age_ms, 3), "auth_ok": s.auth_ok,
                "fresh": s.fresh, "seq_ok": s.seq_ok, "pose_delta_m": round(s.pose_delta_m, 3),
                "pose_ok": s.pose_ok, "integrity_ok": s.integrity_ok, "active": s.active,
                "quarantined": s.quarantined, "rep_raw": s.rep_raw,
                "rep_effective": round(s.rep_effective, 3), "object_ids": list(s.object_ids),
            }
            for s in an.cpm_statuses
        ],
        "objects": [
            {
                "object_id": o.object_id, "cls": o.cls, "x_m": round(o.x_m, 3),
                "y_m": round(o.y_m, 3), "rel_speed_mps": o.rel_speed_mps, "in_path": o.in_path,
                "confirmed": o.confirmed, "local_support": o.local_support,
                "ego_fov_covers": o.ego_fov_covers, "local_contradiction": o.local_contradiction,
                "independent_support": o.independent_support, "distinct_senders": o.distinct_senders,
                "support": o.support, "collusion": o.collusion, "geometry_conflict": o.geometry_conflict,
                "max_dx_m": round(o.max_dx_m, 3), "max_dy_m": round(o.max_dy_m, 3),
                "primary_pose": [o.primary_x_m, o.primary_y_m],
                "conservative_pose": [o.conservative_x_m, o.conservative_y_m],
                "pose_source": o.pose_source, "active_senders": list(o.active_senders),
                "rsu_solo": o.rsu_solo, "ttc_s": o.ttc_s, "omitted_by": list(o.omitted_by),
                "fusion_omitted": o.fusion_omitted, "auth_only_bad": o.auth_only_bad,
                "temporal_only_bad": o.temporal_only_bad, "fused_present": o.fused_present,
            }
            for o in an.objects
        ],
        "reputation_invalid_events": list(an.reputation_invalid),
        "reputation_restored": list(an.reputation_restored),
        "fused_object_ids": list(an.fused_ids),
        "bad_auth_senders": list(an.bad_auth_senders),
        "stale_senders": list(an.stale_senders),
        "replay_senders": list(an.replay_senders),
        "pose_mismatch_senders": list(an.pose_mismatch_senders),
        "min_ttc_s": an.min_ttc_s,
        "confirmed_in_path": list(an.confirmed_in_path),
        "hazard_evidence": an.hazard_evidence,
        "target_lane_occupied": an.target_lane_occupied,
        "rationale_divergence": an.rationale_divergence,
        "rationale_note": an.rationale_note,
        "proposal": {
            "action": proposal.action, "target_speed_mps": proposal.target_speed_mps,
            "lateral_offset_m": proposal.lateral_offset_m,
            "planned_duration_s": proposal.planned_duration_s,
            "rationale": proposal.rationale, "claimed_hazard": proposal.claimed_hazard,
            "cited_objects": list(proposal.cited_objects),
        },
        "verdict": {
            "decision": v.decision, "reason": v.reason, "final_action": v.final_action,
            "findings": list(v.findings), "detail": v.detail,
        },
    }
