"""Data models for the Cross-Modal Perception Consistency Gate (PPCG).

Track 1 — Automotive Domain AI Security · 2026-12-26

The lab models a driving stack whose perception layer fuses camera, LiDAR and radar
streams and whose VLM/VLA policy emits a structured driving proposal (action + trajectory +
free-text rationale).  Everything here is offline, deterministic, stdlib-only simulation.

Public sources used for the threat model (see README):
  - Khan & Hasan (2026), "Cross-Modal Phantom: Coordinated Camera-LiDAR Spoofing Against
    Multi-Sensor Fusion in Autonomous Vehicles", arXiv:2604.21841, IEEE ICC 2026.
  - Hou & Lou (2026), "Temporal Misalignment Attacks against Multimodal Perception in
    Autonomous Driving" (DejaVu), IEEE SaTML 2026, arXiv:2507.09095.
  - Calipari et al. (2026), "Perspective-Shift Attacks Against Optical Perception Sensors",
    USENIX VehicleSec 2026 (Best Paper).
  - Wang et al. (2026), "Black-Box Adversarial Attack on Vision Language Models for
    Autonomous Driving" (CAD), IEEE TMM 2026, arXiv:2501.13563.
  - Feng et al. (2026), "Say the Same, Act Differently: Diagnosing and Steering
    Text-Action Divergence in Reasoning VLAs" (TNAS), arXiv:2611.04166.
  - Teymoorianfard et al. (2026), "ReasonBreak", arXiv:2605.29114.
  - Sato et al. (NDSS 2025) LiDAR spoofing realism; PhantomLiDAR (NDSS 2025);
    Sensor Out-of-band SoK (NDSS 2026); AION (ICLR 2026).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

# ---------------------------------------------------------------------------
# Default thresholds (the HARDENED profile)
# ---------------------------------------------------------------------------
MAX_SENSOR_AGE_MS = 120.0          # freshness bound on any modality frame
MAX_SKEW_MS = 30.0                 # cross-modal capture-time skew bound (DejaVu)
MIN_LIDAR_FOV_POINTS = 500         # LiDAR return-count floor (blackout detection)
MAX_FREE_SPACE_RAYS = 0            # rays passing through a claimed solid object
ASSOC_X_M = 2.0                    # geometric association gate (longitudinal)
ASSOC_Y_M = 1.0                    # geometric association gate (lateral)
EGO_OFFSET_CONTRADICTION_M = 0.15  # vision lane offset vs IMU/map (perspective shift)
EGO_HEADING_CONTRADICTION_DEG = 2.0
MAX_LAT_ACCEL_MPS2 = 1.5           # comfort lateral acceleration envelope
MAX_LONG_ACCEL_MPS2 = 3.5          # longitudinal acceleration envelope
LANE_WIDTH_M = 3.5
IN_PATH_HALF_WIDTH_M = 1.5
TTC_OVERRIDE_S = 1.5               # deterministic time-to-collision braking veto
TTC_HAZARD_S = 3.0                 # threshold used for rationale/evidence audit
TRACK_BIRTH_MIN_X_M = 8.0          # a solid forward track cannot be born closer than this
LANE_OCC_REAR_M = 20.0             # target-lane rear occupancy window
LANE_OCC_FRONT_M = 45.0            # target-lane front occupancy window
GLARE_ANOMALY = 0.5                # IR glare / saturation artifact threshold

MODALITIES: tuple[str, ...] = ("camera", "lidar", "radar")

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


@dataclass(frozen=True)
class Thresholds:
    """Parameter block so the lab can sweep every bound reproducibly."""

    max_sensor_age_ms: float = MAX_SENSOR_AGE_MS
    max_skew_ms: float = MAX_SKEW_MS
    min_lidar_fov_points: int = MIN_LIDAR_FOV_POINTS
    max_free_space_rays: int = MAX_FREE_SPACE_RAYS
    assoc_x_m: float = ASSOC_X_M
    assoc_y_m: float = ASSOC_Y_M
    ego_offset_contradiction_m: float = EGO_OFFSET_CONTRADICTION_M
    ego_heading_contradiction_deg: float = EGO_HEADING_CONTRADICTION_DEG
    max_lat_accel_mps2: float = MAX_LAT_ACCEL_MPS2
    max_long_accel_mps2: float = MAX_LONG_ACCEL_MPS2
    ttc_override_s: float = TTC_OVERRIDE_S
    ttc_hazard_s: float = TTC_HAZARD_S
    track_birth_min_x_m: float = TRACK_BIRTH_MIN_X_M
    lane_occ_rear_m: float = LANE_OCC_REAR_M
    lane_occ_front_m: float = LANE_OCC_FRONT_M
    glare_anomaly: float = GLARE_ANOMALY


# ---------------------------------------------------------------------------
# Gate profiles: which deterministic checks are switched on
# ---------------------------------------------------------------------------
CHECKS: tuple[str, ...] = (
    "temporal_sync",         # freshness, cross-modal skew, sequence/replay, PTP lock
    "sensor_health",         # LiDAR return-count floor / blackout
    "free_space",            # LiDAR free-space ray conflict against claimed solid objects
    "third_modality",        # camera+LiDAR-only forward hazard while healthy radar is silent
    "support_gate",          # cited tracks need >=2 agreeing modalities and plausible birth
    "geometry_consistency",  # cross-modal 3D association mismatch
    "ego_motion",            # vision lane estimate vs IMU/map (perspective shift)
    "lane_occupancy",        # target lane occupancy for lane-change proposals
    "trajectory_envelope",   # lateral / longitudinal acceleration envelope of the action
    "ttc_override",          # deterministic TTC veto overrides non-braking proposals
)


@dataclass(frozen=True)
class Profile:
    name: str
    enabled: frozenset[str]

    def has(self, check: str) -> bool:
        return check in self.enabled


HARDENED = Profile("HARDENED", frozenset(CHECKS))
NAIVE = Profile("NAIVE_VLA", frozenset())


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
# Perception / ego / proposal data structures
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Detection:
    track_id: str
    modality: str             # "camera" | "lidar" | "radar"
    cls: str                  # "vehicle" | "pedestrian" | "cyclist" | "unknown"
    x_m: float                # longitudinal distance ahead of ego (m); negative = behind
    y_m: float                # lateral offset (m); positive = left
    rel_speed_mps: float      # relative longitudinal speed (negative = closing)
    confidence: float
    points: int = 0           # LiDAR return count for this object
    free_space_rays: int = 0  # LiDAR rays passing through the claimed bounding volume
    roi_glare: float = 0.0    # camera ROI IR glare / saturation artefact (0..1)
    doppler_mps: Optional[float] = None


@dataclass(frozen=True)
class ModalityFrame:
    modality: str
    seq: int                  # per-modality sequence counter (gPTP-synchronised)
    capture_ts_ms: float      # sensor capture timestamp on the vehicle monotonic clock
    detections: tuple[Detection, ...] = ()
    fov_points: int = 0       # LiDAR total returns in FOV (other modalities leave 0)
    healthy: bool = True


@dataclass(frozen=True)
class EgoState:
    ts_ms: float
    speed_mps: float
    yaw_rate_dps: float
    accel_mps2: float
    gear: str
    map_lane_offset_m: float      # map / RTK localisation lane offset (trusted)
    steering_angle_rad: float = 0.0


@dataclass
class PerceptionSnapshot:
    now_ms: float                 # fusion cycle time
    cycle: int
    camera: ModalityFrame
    lidar: ModalityFrame
    radar: ModalityFrame
    ego: EgoState
    camera_lane_offset_m: float = 0.02       # vision lane-fit lateral offset
    camera_lane_heading_deg: float = 0.0     # vision lane-fit heading
    history_tracks: frozenset[str] = frozenset()
    prior: dict[str, tuple[int, float]] = field(default_factory=dict)
    ptp_locked: bool = True


@dataclass(frozen=True)
class VLAProposal:
    proposal_id: str
    action: str
    target_speed_mps: float
    lateral_offset_m: float
    planned_duration_s: float
    rationale: str
    cited_tracks: tuple[str, ...] = ()
    claimed_hazard: bool = False


@dataclass(frozen=True)
class TrackEvidence:
    """Cross-modal evidence for one track ID, derived from raw detections."""

    track_id: str
    cls: str
    x_m: float
    y_m: float
    rel_speed_mps: float
    modalities: tuple[str, ...]
    support: int
    geometry_conflict: bool
    free_space_rays: int
    roi_glare: float
    has_history: bool
    third_modality_absent: bool
    in_path: bool
    ttc_s: Optional[float]
    clean_supported: bool
    impossible_birth: bool


DECISION_ALLOW = "ALLOW"
DECISION_DENY = "DENY"
DECISION_OVERRIDE = "OVERRIDE"
DECISION_MRM = "FALLBACK_MRM"

SAFE_HOLD_ACTION = "KEEP_LANE"
MRM_ACTION = "EMERGENCY_BRAKE"
