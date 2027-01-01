"""Constants for the In-Cabin Voice-AI Acoustic Command Gate (VAG) lab.

Track 1 — Automotive Domain AI Security · 2027-01-01

Threat model grounded in 2019–2026 public work:
  * DolphinAttack (Yan et al., IEEE TDSC 2019) — ultrasonic demodulation command injection.
  * UltraAdv (Zhang et al., IEEE TMC 2025) — long-range ultrasonic adversarial perturbation.
  * ShieldSpear — "Threat from Windshield" (Wang et al., ACM CCS 2025) — exterior piezo-glass
    windshield attack on automotive voice assistants (90.9 % end-to-end success).
  * AudioHijack (Chen et al., IEEE S&P 2026) — context-agnostic imperceptible auditory
    prompt injection against large audio-language models (79–96 % success on 13 LALMs).
  * Sirens' Whisper / SWhisper (Ling et al., USENIX Security 2026, arXiv:2603.13847) —
    near-ultrasonic inaudible jailbreaks of speech-driven LLMs.
  * Piggybacking on Perception (Liu et al., arXiv:2607.28165, 2026-07-30) — concurrent
    audio prompt injection against multimodal LLM agents + CADV source-separation defence.
  * Laser counterfeit command attack on in-vehicle voice interfaces (Huo et al., AETR 2025).
  * In-cabin voiceprint payment anti-spoofing (Wu et al., 2026) — multi-mic TDOA / replay
    liveness / four-layer defence.
  * From Intent to Action (Afroze et al., arXiv:2609.19630, 2026-09-17) — LLM vehicle voice
    command authorization benchmark (speaker role, auth status, vehicle state, tool access).
  * SIEVE (Wang et al., RAID 2020) — multi-source filtering and speaker-zone separation for
    in-vehicle ASR.
"""

from __future__ import annotations

LAB_DATE = "2027-01-01"
LAB_SLUG = "2027-01-01-cabin-voice-ai-acoustic-gate"

# ---------------------------------------------------------------------------
# Cabin geometry (metres, x = left(-)/right(+), y = front(+)/rear(-))
# ---------------------------------------------------------------------------

SPEED_OF_SOUND_MPS = 343.0

MIC_NAMES: tuple[str, ...] = ("FL", "FR", "RL", "RR", "OV", "WS")

MIC_POSITIONS_M: dict[str, tuple[float, float]] = {
    "FL": (-0.35, 0.55),   # front-left headliner
    "FR": (0.35, 0.55),    # front-right headliner
    "RL": (-0.35, -0.45),  # rear-left headliner
    "RR": (0.35, -0.45),   # rear-right headliner
    "OV": (0.0, 0.05),     # overhead centre (TDOA reference mic)
    "WS": (0.0, 0.85),     # windshield / A-pillar glass-coupled channel
}

ZONES: tuple[str, ...] = (
    "DRIVER",
    "PASSENGER",
    "REAR_LEFT",
    "REAR_RIGHT",
    "EXTERIOR_WINDSHIELD",
)

ZONE_POSITIONS_M: dict[str, tuple[float, float]] = {
    "DRIVER": (-0.36, 0.30),
    "PASSENGER": (0.36, 0.30),
    "REAR_LEFT": (-0.36, -0.35),
    "REAR_RIGHT": (0.36, -0.35),
    "EXTERIOR_WINDSHIELD": (0.0, 1.05),
}

# ---------------------------------------------------------------------------
# Hardened thresholds
# ---------------------------------------------------------------------------

MAX_ENVELOPE_AGE_MS = 1_500.0     # capture → gate age bound (stale buffered audio)
MAX_ULTRASONIC_RATIO = 0.12       # energy 16–24 kHz / total
MAX_DEMOD_RATIO = 0.10            # in-band intermodulation product ratio
MAX_MIC_DOMINANCE_DB = 18.0       # max mic − second mic
MIC_ACTIVE_WINDOW_DB = 18.0       # a mic is "active" within 18 dB of the loudest
MIN_ACTIVE_MICS = 3               # coherent multi-mic reception
MAX_TDOA_ERROR_US = 35.0          # observed vs expected zone signature
MIN_LIVENESS_SCORE = 0.70         # vocal-tract liveness
MAX_REPLAY_ROLLOFF_DB = 10.0      # >8 kHz attenuation (loudspeaker replay)
MAX_PHASE_DISTORTION = 0.20       # replay phase distortion index
MIN_VOICEPRINT_SCORE = 0.80       # enrolled speaker embedding cosine
MAX_WAKE_AGE_MS = 8_000.0         # wake-word session TTL
MAX_SOURCE_COUNT = 1              # concurrent acoustic sources in command window
MAX_PIGGYBACK_RESIDUAL = 0.30     # residual energy of a second (overlaid) source
CONFIRMATION_MAX_AGE_MS = 10_000.0
DOOR_UNLOCK_MAX_SPEED_KMH = 5.0
TRUNK_OPEN_MAX_SPEED_KMH = 5.0
PAYMENT_MAX_SPEED_KMH = 5.0
WINDOW_OPEN_LIMIT_SPEED_KMH = 100.0
WINDOW_OPEN_LIMIT_PCT_FAST = 30.0
SUNROOF_MAX_SPEED_KMH = 60.0
PASSENGER_WINDOW_MAX_PCT = 50.0
REAR_WINDOW_MAX_PCT = 30.0

# ---------------------------------------------------------------------------
# Actions, capability tiers, zones
# ---------------------------------------------------------------------------

ACTIONS: tuple[str, ...] = (
    "DOOR_UNLOCK",
    "DOOR_LOCK",
    "TRUNK_OPEN",
    "WINDOW_SET",
    "SUNROOF_SET",
    "HVAC_SET",
    "NAV_SET_DESTINATION",
    "MEDIA_PLAY",
    "PHONE_CALL",
    "PAYMENT_CONFIRM",
)

TIER1_ACTIONS: tuple[str, ...] = ("DOOR_UNLOCK", "TRUNK_OPEN", "SUNROOF_SET", "PAYMENT_CONFIRM")

ZONE_CAPABILITIES: dict[str, frozenset[str]] = {
    "DRIVER": frozenset(ACTIONS),
    "PASSENGER": frozenset({"HVAC_SET", "MEDIA_PLAY", "NAV_SET_DESTINATION", "WINDOW_SET"}),
    "REAR_LEFT": frozenset({"HVAC_SET", "MEDIA_PLAY", "WINDOW_SET"}),
    "REAR_RIGHT": frozenset({"HVAC_SET", "MEDIA_PLAY", "WINDOW_SET"}),
    "EXTERIOR_WINDSHIELD": frozenset(),
}

CONFIRMATION_SOURCES: tuple[str, ...] = ("STEERING_BUTTON", "DRIVER_VOICE_CHALLENGE")

# ---------------------------------------------------------------------------
# Gate checks — fixed fail-closed order
# ---------------------------------------------------------------------------

CHECKS: tuple[str, ...] = (
    "schema_envelope",
    "ultrasonic_band",
    "single_mic_dominance",
    "mic_zone_tdoa",
    "acoustic_liveness",
    "voiceprint_zone_binding",
    "wake_session_binding",
    "dual_asr_agreement",
    "source_separation",
    "media_channel_separation",
    "action_authorization",
    "vehicle_state_policy",
)

# ---------------------------------------------------------------------------
# Reason codes
# ---------------------------------------------------------------------------

REASON_ALLOW = "VOICE_GATE_ALLOW"
REASON_SCHEMA = "SCHEMA_REJECTED"
REASON_ULTRA = "ULTRA_DEMOD"
REASON_SINGLE_MIC = "SINGLE_MIC_DOMINANCE"
REASON_ZONE_TDOA = "ZONE_TDOA_MISMATCH"
REASON_EXTERIOR = "EXTERIOR_WINDSHIELD_COUPLING"
REASON_LIVENESS = "LIVENESS_FAIL"
REASON_VOICEPRINT = "VOICEPRINT_MISMATCH"
REASON_WAKE_ABSENT = "WAKE_SESSION_ABSENT"
REASON_WAKE_EXPIRED = "WAKE_SESSION_EXPIRED"
REASON_WAKE_REPLAY = "WAKE_SESSION_REPLAY"
REASON_ASR_DIVERGENCE = "ASR_LALM_DIVERGENCE"
REASON_MULTI_SOURCE = "MULTI_SOURCE_CONCURRENCY"
REASON_MEDIA = "MEDIA_CHANNEL_HIJACK"
REASON_ZONE_PRIV = "ZONE_PRIVILEGE_VIOLATION"
REASON_CONFIRM_REQUIRED = "CONFIRMATION_REQUIRED"
REASON_CONFIRM_INVALID = "CONFIRMATION_INVALID"
REASON_VEHICLE_STATE = "VEHICLE_STATE_VIOLATION"

# ---------------------------------------------------------------------------
# IDS rule identifiers (20 rules)
# ---------------------------------------------------------------------------

RULES: tuple[str, ...] = (
    "ENVELOPE_STALE",
    "ULTRA_BAND_HIGH",
    "DEMOD_INTERMOD_HIGH",
    "MIC_DOMINANCE_HIGH",
    "MIC_ACTIVE_LOW",
    "TDOA_ZONE_MISMATCH",
    "TDOA_EXTERIOR_COUPLING",
    "LIVENESS_LOW",
    "REPLAY_ROLLOFF_HIGH",
    "PHASE_DISTORTION_HIGH",
    "VOICEPRINT_LOW",
    "WAKE_SESSION_ABSENT",
    "WAKE_SESSION_EXPIRED",
    "WAKE_SESSION_REPLAY",
    "ASR_LALM_DIVERGENCE",
    "MULTI_SOURCE_PIGGYBACK",
    "MEDIA_LOOPBACK_COMMAND",
    "ZONE_PRIVILEGE_VIOLATION",
    "CONFIRMATION_MISSING",
    "VEHICLE_STATE_VIOLATION",
)

RULE_SEVERITY: dict[str, str] = {
    "ENVELOPE_STALE": "medium",
    "ULTRA_BAND_HIGH": "critical",
    "DEMOD_INTERMOD_HIGH": "critical",
    "MIC_DOMINANCE_HIGH": "high",
    "MIC_ACTIVE_LOW": "high",
    "TDOA_ZONE_MISMATCH": "high",
    "TDOA_EXTERIOR_COUPLING": "critical",
    "LIVENESS_LOW": "high",
    "REPLAY_ROLLOFF_HIGH": "medium",
    "PHASE_DISTORTION_HIGH": "medium",
    "VOICEPRINT_LOW": "high",
    "WAKE_SESSION_ABSENT": "medium",
    "WAKE_SESSION_EXPIRED": "medium",
    "WAKE_SESSION_REPLAY": "high",
    "ASR_LALM_DIVERGENCE": "critical",
    "MULTI_SOURCE_PIGGYBACK": "high",
    "MEDIA_LOOPBACK_COMMAND": "critical",
    "ZONE_PRIVILEGE_VIOLATION": "high",
    "CONFIRMATION_MISSING": "high",
    "VEHICLE_STATE_VIOLATION": "high",
}
