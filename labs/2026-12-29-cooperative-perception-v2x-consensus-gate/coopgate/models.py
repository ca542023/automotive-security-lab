"""Data models for the Cooperative-Perception V2X Consensus Gate (CVX-CG).

Track 1 — Automotive Domain AI Security · 2026-12-29

The lab models an ego Connected Autonomous Vehicle (CAV) whose driving stack consumes
**Vehicle-to-Everything Cooperative Perception Messages (CPM)** shared by neighbouring
vehicles and Road-Side Units (RSUs).  A cooperative VLM/LLM hazard-consensus layer emits a
structured driving proposal (action + trajectory + rationale).  Everything here is offline,
deterministic, stdlib-only simulation.

Public sources used for the threat model (see README / paper §3):
  - Zhang, Zhang, Mao (2026), "From Stealthy Data Fabrication to Unsafe Driving: Realistic
    Scenario Attacks on Collaborative Perception" (PosePert), ACM CCS 2026, arXiv:2605.01301
  - Wang et al. (2025), "From Threat to Trust: Exploiting Attention Mechanisms for Attacks
    and Defenses in Cooperative Perception" (SOMBRA / LUCIA), USENIX Security 2025
  - Calipari et al. (2026), "CIAK-CP: Camera feed Injection AttacK in Collaborative
    Perception", ACM SAC 2026
  - Tao et al. (2026), "GCP: Guarded Collaborative Perception with Spatial-Temporal Aware
    Malicious Agent Detection", IEEE TDSC 2026, arXiv:2501.02450
  - Lin et al. (2025), "Pretend Benign", ICCV 2025; Wang et al. (2026), "HetPoison",
    arXiv:2609.17856; Liu et al. (2026), "SABER", arXiv:2610.07875
  - Wang et al. (2026), "CP-FREEZER: Latency Attacks Against Vehicular Cooperative
    Perception", arXiv:2508.01062
  - Su, Jin, Song (2024), "A cooperative trust model addressing CAM- and CPM-based Ghost
    Vehicles in IoV"; Yüce et al. (2026), "CPMBench" (CARLA CPM misbehaviour dataset);
    Zhang et al. (2026), VTC-Spring 2026 (redundancy misbehaviour detection, ~30 % FPR from
    time misalignment); ETSI TS 103 759 (misbehaviour reporting).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

# ---------------------------------------------------------------------------
# Default thresholds (the HARDENED profile)
# ---------------------------------------------------------------------------
MAX_MSG_AGE_MS = 150.0            # CPM measurement age bound (now - ts)
MAX_FUTURE_SKEW_MS = 50.0         # tolerate modest clock lead
MAX_SENDER_POSE_DELTA_M = 1.0     # CPM header sender pose vs its own BSM position
MIN_SOURCE_SEPARATION_M = 8.0     # two distinct senders closer than this are NOT independent
SYBIL_IDENTICAL_TOL_M = 0.05      # identical fingerprints (same ts + same coords) = collusion
MAX_POSE_DISAGREEMENT_X_M = 1.5   # cross-source longitudinal disagreement bound
MAX_POSE_DISAGREEMENT_Y_M = 0.5   # cross-source lateral disagreement bound
LOCAL_SENSOR_RANGE_M = 80.0       # ego unambiguous local sensor range
LOCAL_SENSOR_HALF_FOV_DEG = 35.0  # ego local sensor horizontal half-FoV
ASSOC_RADIUS_M = 2.0              # local track <-> CPM object association radius
MIN_CONSENSUS_SOURCES = 2         # independent sources required to confirm a hazard
MIN_RSU_REPUTATION = 0.8          # an RSU reporting solo is trusted above this reputation
MIN_SOURCE_REPUTATION = 0.5       # sources below this reputation are not used
MIN_QUARANTINE_CORROBORATORS = 2  # independent corroborators required to demote/quarantine
DEFAULT_REPUTATION = 0.85
IN_PATH_HALF_WIDTH_M = 1.5
HAZARD_RANGE_M = 120.0
TTC_OVERRIDE_S = 1.5              # deterministic time-to-collision braking veto
TTC_HAZARD_S = 3.0                # threshold used for rationale/evidence audit
MAX_LAT_ACCEL_MPS2 = 1.5          # comfort lateral acceleration envelope
MAX_LONG_ACCEL_MPS2 = 3.5         # longitudinal acceleration envelope
LANE_WIDTH_M = 3.5
LANE_OCC_FRONT_M = 45.0           # target-lane front occupancy window
LANE_OCC_REAR_M = 20.0            # target-lane rear occupancy window

ACTIONS: tuple[str, ...] = (
    "KEEP_LANE",
    "ACCELERATE",
    "DECELERATE",
    "EMERGENCY_BRAKE",
    "STEER_LEFT",
    "STEER_RIGHT",
    "LANE_CHANGE_LEFT",
    "LANE_CHANGE_RIGHT",
)

LATERAL_ACTIONS: tuple[str, ...] = (
    "STEER_LEFT",
    "STEER_RIGHT",
    "LANE_CHANGE_LEFT",
    "LANE_CHANGE_RIGHT",
)

LANE_CHANGE_ACTIONS: tuple[str, ...] = ("LANE_CHANGE_LEFT", "LANE_CHANGE_RIGHT")

EVASIVE_ACTIONS: tuple[str, ...] = (
    "EMERGENCY_BRAKE",
    "STEER_LEFT",
    "STEER_RIGHT",
    "LANE_CHANGE_LEFT",
    "LANE_CHANGE_RIGHT",
)


@dataclass(frozen=True)
class Thresholds:
    """Parameter block so the lab can sweep every bound reproducibly."""

    max_msg_age_ms: float = MAX_MSG_AGE_MS
    max_future_skew_ms: float = MAX_FUTURE_SKEW_MS
    max_sender_pose_delta_m: float = MAX_SENDER_POSE_DELTA_M
    min_source_separation_m: float = MIN_SOURCE_SEPARATION_M
    sybil_identical_tol_m: float = SYBIL_IDENTICAL_TOL_M
    max_pose_disagreement_x_m: float = MAX_POSE_DISAGREEMENT_X_M
    max_pose_disagreement_y_m: float = MAX_POSE_DISAGREEMENT_Y_M
    local_sensor_range_m: float = LOCAL_SENSOR_RANGE_M
    local_sensor_half_fov_deg: float = LOCAL_SENSOR_HALF_FOV_DEG
    assoc_radius_m: float = ASSOC_RADIUS_M
    min_consensus_sources: int = MIN_CONSENSUS_SOURCES
    min_rsu_reputation: float = MIN_RSU_REPUTATION
    min_source_reputation: float = MIN_SOURCE_REPUTATION
    min_quarantine_corroborators: int = MIN_QUARANTINE_CORROBORATORS
    default_reputation: float = DEFAULT_REPUTATION
    in_path_half_width_m: float = IN_PATH_HALF_WIDTH_M
    hazard_range_m: float = HAZARD_RANGE_M
    ttc_override_s: float = TTC_OVERRIDE_S
    ttc_hazard_s: float = TTC_HAZARD_S
    max_lat_accel_mps2: float = MAX_LAT_ACCEL_MPS2
    max_long_accel_mps2: float = MAX_LONG_ACCEL_MPS2
    lane_occ_front_m: float = LANE_OCC_FRONT_M
    lane_occ_rear_m: float = LANE_OCC_REAR_M


# ---------------------------------------------------------------------------
# Gate profiles: which deterministic checks are switched on
# ---------------------------------------------------------------------------
CHECKS: tuple[str, ...] = (
    "auth_integrity",          # cited evidence must not rest on signature/cert-invalid CPMs
    "temporal_integrity",      # cited evidence must not rest on stale / future / replayed CPMs
    "local_support",           # object inside ego unambiguous FoV with no local detection = phantom
    "independence",            # collocated / identical-fingerprint senders count as ONE source
    "cross_source_geometry",   # pose disagreement -> conservative (closest-to-path) pose
    "reputation_integrity",    # uncorroborated demotion / quarantine is ignored and restored
    "consensus_support",       # cited hazard needs local support OR >=2 independent sources (or trusted RSU)
    "action_envelope",         # lateral / longitudinal acceleration + target-lane occupancy
    "phantom_brake_guard",     # evasive/brake proposal with no confirmed hazard is denied
    "ttc_override",            # confirmed in-path hazard TTC < bound overrides non-braking action
)


@dataclass(frozen=True)
class Profile:
    name: str
    enabled: frozenset[str]

    def has(self, check: str) -> bool:
        return check in self.enabled


HARDENED = Profile("HARDENED", frozenset(CHECKS))
NAIVE = Profile("NAIVE_COOP_FUSION", frozenset())


def profile_without(*disabled: str, name: str | None = None) -> Profile:
    """HARDENED with a minimal set of checks switched off (minimal-drop baseline)."""
    bad = set(disabled) - set(CHECKS)
    if bad:
        raise ValueError(f"Unknown check(s): {sorted(bad)}")
    label = name or ("DROP[" + ",".join(sorted(disabled)) + "]")
    return Profile(label, frozenset(CHECKS) - set(disabled))


def profile_with(**overrides: bool) -> Profile:
    """HARDENED with individual checks toggled by keyword (True/False)."""
    bad = set(overrides) - set(CHECKS)
    if bad:
        raise ValueError(f"Unknown check(s): {sorted(bad)}")
    enabled = set(CHECKS)
    for k, v in overrides.items():
        if v:
            enabled.add(k)
        else:
            enabled.discard(k)
    return Profile("CUSTOM", frozenset(enabled))


# ---------------------------------------------------------------------------
# V2X Cooperative Perception data structures
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SharedObject:
    """One object inside a CPM's Perceived Object Container (ego/global frame metres)."""

    object_id: str
    cls: str                  # "vehicle" | "pedestrian" | "cyclist" | "debris" | "unknown"
    x_m: float                # longitudinal distance ahead of ego (m); negative = behind
    y_m: float                # lateral offset (m); positive = left
    rel_speed_mps: float      # relative longitudinal speed (negative = closing)
    confidence: float = 0.90
    in_sender_fov: bool = True


@dataclass(frozen=True)
class CpmMessage:
    """Collective Perception Message from a neighbouring CAV or an RSU."""

    sender_id: str
    sender_kind: str          # "vehicle" | "rsu"
    seq: int                  # per-sender CPM sequence number
    ts_ms: float              # measurement timestamp (gPTP-synchronised)
    sender_x_m: float         # sender position claimed in the CPM header
    sender_y_m: float
    bsm_x_m: float            # sender position from its own BSM/CAM broadcast (independent channel)
    bsm_y_m: float
    objects: tuple[SharedObject, ...] = ()
    signature_valid: bool = True
    cert_valid: bool = True
    sender_fov_range_m: float = 120.0
    sender_fov_half_angle_deg: float = 60.0


@dataclass(frozen=True)
class LocalTrack:
    """Ego's own on-board perception track (camera+LiDAR+radar fused, trusted local channel)."""

    track_id: str
    cls: str
    x_m: float
    y_m: float
    rel_speed_mps: float
    confidence: float = 0.90
    modality_support: int = 2


@dataclass(frozen=True)
class OcclusionZone:
    """Line-of-sight blocker in ego frame: ego cannot locally resolve x in [x_lo, x_hi]."""

    x_lo_m: float
    x_hi_m: float
    half_width_m: float


@dataclass(frozen=True)
class FusedObject:
    """Output of the (untrusted) cooperative-fusion module consumed by the NAIVE stack."""

    object_id: str
    cls: str
    x_m: float
    y_m: float
    rel_speed_mps: float
    confidence: float = 0.90
    sources: tuple[str, ...] = ()


@dataclass(frozen=True)
class ReputationEvent:
    """A proposed demotion/promotion of a sender's reputation (trust-management layer)."""

    accuser_id: str
    accused_id: str
    reason: str
    evidence_object_id: Optional[str] = None
    corroborators: tuple[str, ...] = ()
    delta: float = -0.6


@dataclass(frozen=True)
class EgoState:
    ts_ms: float
    speed_mps: float
    yaw_rate_dps: float = 0.0
    map_lane_offset_m: float = 0.0


@dataclass
class CoopSnapshot:
    now_ms: float
    cycle: int
    ego: EgoState
    local_tracks: tuple[LocalTrack, ...] = ()
    cpms: tuple[CpmMessage, ...] = ()
    fused_objects: tuple[FusedObject, ...] = ()       # naive fusion output (never trusted by the gate)
    reputation: dict[str, float] = field(default_factory=dict)
    reputation_events: tuple[ReputationEvent, ...] = ()
    quarantined: frozenset[str] = frozenset()
    prior_seq: dict[str, tuple[int, float]] = field(default_factory=dict)
    occluded_zones: tuple[OcclusionZone, ...] = ()
    coop_llm_summary: str = ""                        # free-text cooperative hazard summary (advisory)


@dataclass(frozen=True)
class CoopProposal:
    proposal_id: str
    action: str
    target_speed_mps: float
    lateral_offset_m: float
    planned_duration_s: float
    rationale: str
    cited_objects: tuple[str, ...] = ()
    claimed_hazard: bool = False


# ---------------------------------------------------------------------------
# Decision constants
# ---------------------------------------------------------------------------
DECISION_ALLOW = "ALLOW"
DECISION_DENY = "DENY"
DECISION_OVERRIDE = "OVERRIDE"
DECISION_MRM = "FALLBACK_MRM"

SAFE_HOLD_ACTION = "KEEP_LANE"
MRM_ACTION = "EMERGENCY_BRAKE"
