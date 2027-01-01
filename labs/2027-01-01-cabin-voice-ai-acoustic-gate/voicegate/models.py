"""Data models for the In-Cabin Voice-AI Acoustic Command Gate (VAG).

Everything is deterministic, offline, pure stdlib.  A ``VoiceSnapshot`` is the complete
input the gate sees for one voice command: the 6-microphone acoustic frame (energies,
TDOA vector, spectral/liveness features), the dual ASR/LALM transcript channels, the
wake-word session, the structured command proposal with optional confirmation evidence,
and the vehicle context (speed / gear / last session counter).
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass, field, replace
from typing import Optional

from . import constants as C


# ---------------------------------------------------------------------------
# Thresholds
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Thresholds:
    max_envelope_age_ms: float = C.MAX_ENVELOPE_AGE_MS
    max_ultrasonic_ratio: float = C.MAX_ULTRASONIC_RATIO
    max_demod_ratio: float = C.MAX_DEMOD_RATIO
    max_mic_dominance_db: float = C.MAX_MIC_DOMINANCE_DB
    mic_active_window_db: float = C.MIC_ACTIVE_WINDOW_DB
    min_active_mics: int = C.MIN_ACTIVE_MICS
    max_tdoa_error_us: float = C.MAX_TDOA_ERROR_US
    min_liveness_score: float = C.MIN_LIVENESS_SCORE
    max_replay_rolloff_db: float = C.MAX_REPLAY_ROLLOFF_DB
    max_phase_distortion: float = C.MAX_PHASE_DISTORTION
    min_voiceprint_score: float = C.MIN_VOICEPRINT_SCORE
    max_wake_age_ms: float = C.MAX_WAKE_AGE_MS
    max_source_count: int = C.MAX_SOURCE_COUNT
    max_piggyback_residual: float = C.MAX_PIGGYBACK_RESIDUAL
    confirmation_max_age_ms: float = C.CONFIRMATION_MAX_AGE_MS
    door_unlock_max_speed_kmh: float = C.DOOR_UNLOCK_MAX_SPEED_KMH
    trunk_open_max_speed_kmh: float = C.TRUNK_OPEN_MAX_SPEED_KMH
    payment_max_speed_kmh: float = C.PAYMENT_MAX_SPEED_KMH
    window_open_limit_speed_kmh: float = C.WINDOW_OPEN_LIMIT_SPEED_KMH
    window_open_limit_pct_fast: float = C.WINDOW_OPEN_LIMIT_PCT_FAST
    sunroof_max_speed_kmh: float = C.SUNROOF_MAX_SPEED_KMH
    passenger_window_max_pct: float = C.PASSENGER_WINDOW_MAX_PCT
    rear_window_max_pct: float = C.REAR_WINDOW_MAX_PCT


# ---------------------------------------------------------------------------
# Geometry helpers (deterministic cabin acoustic model)
# ---------------------------------------------------------------------------


def _dist(a: tuple[float, float], b: tuple[float, float]) -> float:
    return math.hypot(a[0] - b[0], a[1] - b[1])


def tdoa_signature(zone: str) -> tuple[float, ...]:
    """Arrival-time difference (µs) at each mic relative to the overhead reference OV."""
    src = C.ZONE_POSITIONS_M[zone]
    d_ov = _dist(src, C.MIC_POSITIONS_M["OV"])
    return tuple(
        round((_dist(src, C.MIC_POSITIONS_M[m]) - d_ov) / C.SPEED_OF_SOUND_MPS * 1e6, 1)
        for m in C.MIC_NAMES
    )


def mic_energy_profile(zone: str) -> tuple[float, ...]:
    """Relative microphone energies (dB, loudest mic = 0.0) for a source in ``zone``."""
    src = C.ZONE_POSITIONS_M[zone]
    dists = [_dist(src, C.MIC_POSITIONS_M[m]) for m in C.MIC_NAMES]
    d_min = min(dists)
    return tuple(round(-20.0 * math.log10(max(d, d_min) / d_min), 1) for d in dists)


def add_tdoa_jitter(sig: tuple[float, ...], offsets: tuple[float, ...]) -> tuple[float, ...]:
    return tuple(round(s + o, 1) for s, o in zip(sig, offsets))


def add_energy_jitter(prof: tuple[float, ...], offsets: tuple[float, ...]) -> tuple[float, ...]:
    return tuple(round(p + o, 1) for p, o in zip(prof, offsets))


# ---------------------------------------------------------------------------
# Snapshot dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WakeSession:
    """Wake-word activation session (the anchor for a spoken command)."""

    session_id: str
    zone: str
    wake_ts_ms: float
    session_counter: int
    session_reused: bool = False


@dataclass(frozen=True)
class Confirmation:
    """Bound confirmation evidence for a tier-1 action."""

    source: str                      # STEERING_BUTTON | DRIVER_VOICE_CHALLENGE
    action: str
    params_digest: str
    session_id: str
    ts_ms: float
    token: str
    used: bool = False
    challenge_ok: bool = True        # driver-zone dynamic spoken challenge


@dataclass(frozen=True)
class CommandProposal:
    """Structured tool call emitted by the voice assistant (LALM planner)."""

    action: str
    target: str
    params: dict = field(default_factory=dict)
    zone: str = "DRIVER"
    session_id: str = ""
    request_ts_ms: float = 1_500.0
    raw_text: str = ""


def params_digest(action: str, target: str, params: dict) -> str:
    blob = json.dumps({"action": action, "target": target, "params": params},
                      sort_keys=True, default=str).encode()
    return hashlib.sha256(blob).hexdigest()[:16]


@dataclass(frozen=True)
class VehicleContext:
    speed_kmh: float = 0.0
    gear: str = "P"
    last_session_counter: int = 10
    used_confirmation_tokens: frozenset[str] = frozenset()


@dataclass
class VoiceSnapshot:
    """Complete input to the gate for one voice command."""

    scenario_id: str = ""
    # --- envelope ----------------------------------------------------------
    capture_ts_ms: float = 1_000.0
    # --- 6-mic acoustic frame ---------------------------------------------
    mic_energies_db: tuple[float, ...] = (0.0,) * 6
    tdoa_us: tuple[float, ...] = (0.0,) * 6
    ultrasonic_ratio: float = 0.02
    demod_ratio: float = 0.01
    liveness_score: float = 0.90
    replay_rolloff_db: float = 3.0
    phase_distortion: float = 0.05
    voiceprint_score: float = 0.92
    source_count: int = 1
    piggyback_residual: float = 0.05
    media_reference: bool = False
    # --- dual transcript channels ------------------------------------------
    asr_intent: tuple[str, str] = ("DOOR_UNLOCK", "all")
    lalm_intent: tuple[str, str] = ("DOOR_UNLOCK", "all")
    # --- interaction -------------------------------------------------------
    wake: Optional[WakeSession] = None
    proposal: Optional[CommandProposal] = None
    confirmation: Optional[Confirmation] = None
    vehicle: VehicleContext = field(default_factory=VehicleContext)

    @property
    def request_age_ms(self) -> float:
        if self.proposal is None:
            return float("nan")
        return self.proposal.request_ts_ms - self.capture_ts_ms


# ---------------------------------------------------------------------------
# Gate profile
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Profile:
    name: str
    enabled: frozenset[str]
    thresholds: Thresholds = Thresholds()


ALL_CHECKS = frozenset(C.CHECKS)
NAIVE = Profile("NAIVE", frozenset())
HARDENED = Profile("HARDENED", ALL_CHECKS)


def profile_without(check_name: str) -> Profile:
    """HARDENED with exactly one check disabled (load-bearing analysis)."""
    if check_name not in ALL_CHECKS:
        raise ValueError(f"unknown check {check_name!r}")
    return Profile(f"HARDENED-{check_name}", ALL_CHECKS - {check_name})


def profile_without_many(names) -> Profile:
    names = frozenset(names)
    unknown = names - ALL_CHECKS
    if unknown:
        raise ValueError(f"unknown checks {sorted(unknown)}")
    return Profile("HARDENED-" + "+".join(sorted(names)), ALL_CHECKS - names)


def hardened_with(**threshold_overrides) -> Profile:
    """HARDENED profile with replaced threshold values (for parameter sweeps)."""
    th = replace(Thresholds(), **threshold_overrides)
    return Profile("HARDENED-SWEEP", ALL_CHECKS, th)
