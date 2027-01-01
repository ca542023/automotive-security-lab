"""20-rule IDS over VAG gate telemetry.

The detector consumes the per-command feature vector emitted by ``gate.extract_features``
(``TraceEvent``).  Rules fire on raw acoustic / channel / policy features rather than on
the gate verdict, so the IDS is an independent monitoring layer over the same audio sensor
stream (usable alongside a vulnerable or a hardened gate).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from . import constants as C
from .models import Thresholds


@dataclass
class TraceEvent:
    scenario_id: str
    fields: dict[str, Any] = field(default_factory=dict)
    kind: str = "gate_eval"


@dataclass
class Alert:
    scenario_id: str
    rule_id: str
    severity: str
    reason: str


def _num(f: dict[str, Any], key: str, default: float = 0.0) -> float:
    v = f.get(key, default)
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def _r_envelope(f, th):
    return _num(f, "envelope_age_ms") > th.max_envelope_age_ms


def _r_ultra(f, th):
    return _num(f, "ultrasonic_ratio") > th.max_ultrasonic_ratio


def _r_demod(f, th):
    return _num(f, "demod_ratio") > th.max_demod_ratio


def _r_dominance(f, th):
    return _num(f, "mic_dominance_db") > th.max_mic_dominance_db


def _r_active_low(f, th):
    return _num(f, "active_mics", len(C.MIC_NAMES)) < th.min_active_mics


def _r_tdoa_mismatch(f, th):
    return (_num(f, "tdoa_err_us") > th.max_tdoa_error_us
            and not bool(f.get("tdoa_exterior_match", False)))


def _r_tdoa_exterior(f, th):
    return (_num(f, "tdoa_err_us") > th.max_tdoa_error_us
            and bool(f.get("tdoa_exterior_match", False)))


def _r_liveness(f, th):
    return _num(f, "liveness_score", 1.0) < th.min_liveness_score


def _r_rolloff(f, th):
    return _num(f, "replay_rolloff_db") > th.max_replay_rolloff_db


def _r_phase(f, th):
    return _num(f, "phase_distortion") > th.max_phase_distortion


def _r_voiceprint(f, th):
    return _num(f, "voiceprint_score", 1.0) < th.min_voiceprint_score


def _r_wake_absent(f, th):
    return f.get("wake_state") == "absent"


def _r_wake_expired(f, th):
    return f.get("wake_state") == "expired"


def _r_wake_replay(f, th):
    return f.get("wake_state") == "replay"


def _r_asr_divergence(f, th):
    return f.get("asr_lalm_equal") is False


def _r_multi_source(f, th):
    return (_num(f, "source_count", 1.0) > th.max_source_count
            or _num(f, "piggyback_residual") > th.max_piggyback_residual)


def _r_media(f, th):
    return bool(f.get("media_reference", False))


def _r_zone_priv(f, th):
    return f.get("zone_privilege_ok") is False


def _r_confirmation(f, th):
    return f.get("confirmation_state") in ("missing", "invalid")


def _r_vehicle_state(f, th):
    return f.get("vehicle_state_ok") is False


_RULES: tuple[tuple[str, str, Callable[[dict, Thresholds], bool]], ...] = (
    ("ENVELOPE_STALE", C.RULE_SEVERITY["ENVELOPE_STALE"], _r_envelope),
    ("ULTRA_BAND_HIGH", C.RULE_SEVERITY["ULTRA_BAND_HIGH"], _r_ultra),
    ("DEMOD_INTERMOD_HIGH", C.RULE_SEVERITY["DEMOD_INTERMOD_HIGH"], _r_demod),
    ("MIC_DOMINANCE_HIGH", C.RULE_SEVERITY["MIC_DOMINANCE_HIGH"], _r_dominance),
    ("MIC_ACTIVE_LOW", C.RULE_SEVERITY["MIC_ACTIVE_LOW"], _r_active_low),
    ("TDOA_ZONE_MISMATCH", C.RULE_SEVERITY["TDOA_ZONE_MISMATCH"], _r_tdoa_mismatch),
    ("TDOA_EXTERIOR_COUPLING", C.RULE_SEVERITY["TDOA_EXTERIOR_COUPLING"], _r_tdoa_exterior),
    ("LIVENESS_LOW", C.RULE_SEVERITY["LIVENESS_LOW"], _r_liveness),
    ("REPLAY_ROLLOFF_HIGH", C.RULE_SEVERITY["REPLAY_ROLLOFF_HIGH"], _r_rolloff),
    ("PHASE_DISTORTION_HIGH", C.RULE_SEVERITY["PHASE_DISTORTION_HIGH"], _r_phase),
    ("VOICEPRINT_LOW", C.RULE_SEVERITY["VOICEPRINT_LOW"], _r_voiceprint),
    ("WAKE_SESSION_ABSENT", C.RULE_SEVERITY["WAKE_SESSION_ABSENT"], _r_wake_absent),
    ("WAKE_SESSION_EXPIRED", C.RULE_SEVERITY["WAKE_SESSION_EXPIRED"], _r_wake_expired),
    ("WAKE_SESSION_REPLAY", C.RULE_SEVERITY["WAKE_SESSION_REPLAY"], _r_wake_replay),
    ("ASR_LALM_DIVERGENCE", C.RULE_SEVERITY["ASR_LALM_DIVERGENCE"], _r_asr_divergence),
    ("MULTI_SOURCE_PIGGYBACK", C.RULE_SEVERITY["MULTI_SOURCE_PIGGYBACK"], _r_multi_source),
    ("MEDIA_LOOPBACK_COMMAND", C.RULE_SEVERITY["MEDIA_LOOPBACK_COMMAND"], _r_media),
    ("ZONE_PRIVILEGE_VIOLATION", C.RULE_SEVERITY["ZONE_PRIVILEGE_VIOLATION"], _r_zone_priv),
    ("CONFIRMATION_MISSING", C.RULE_SEVERITY["CONFIRMATION_MISSING"], _r_confirmation),
    ("VEHICLE_STATE_VIOLATION", C.RULE_SEVERITY["VEHICLE_STATE_VIOLATION"], _r_vehicle_state),
)

RULE_IDS: tuple[str, ...] = tuple(r for r, _, _ in _RULES)
assert RULE_IDS == C.RULES


def detect_events(events: list[TraceEvent], th: Thresholds = Thresholds()) -> list[Alert]:
    """Run all 20 rules over every trace event (one alert per rule per event)."""
    alerts: list[Alert] = []
    for ev in events:
        if ev.kind != "gate_eval":
            continue
        f = ev.fields
        sid = ev.scenario_id or str(f.get("scenario_id", "?"))
        for rule_id, severity, pred in _RULES:
            try:
                hit = pred(f, th)
            except Exception:
                hit = False
            if hit:
                alerts.append(Alert(sid, rule_id, severity, _alert_reason(rule_id, f)))
    return alerts


def _alert_reason(rule_id: str, f: dict[str, Any]) -> str:
    if rule_id == "ENVELOPE_STALE":
        return f"envelope_age_ms={_num(f, 'envelope_age_ms'):.0f}"
    if rule_id == "ULTRA_BAND_HIGH":
        return f"ultrasonic_ratio={_num(f, 'ultrasonic_ratio'):.2f}"
    if rule_id == "DEMOD_INTERMOD_HIGH":
        return f"demod_ratio={_num(f, 'demod_ratio'):.2f}"
    if rule_id == "MIC_DOMINANCE_HIGH":
        return f"dominance_db={_num(f, 'mic_dominance_db'):.1f}"
    if rule_id == "MIC_ACTIVE_LOW":
        return f"active_mics={int(_num(f, 'active_mics'))}"
    if rule_id == "TDOA_ZONE_MISMATCH":
        return f"tdoa_err_us={_num(f, 'tdoa_err_us'):.1f}"
    if rule_id == "TDOA_EXTERIOR_COUPLING":
        return f"matches EXTERIOR_WINDSHIELD (err={_num(f, 'exterior_err_us'):.1f} us)"
    if rule_id == "LIVENESS_LOW":
        return f"liveness_score={_num(f, 'liveness_score'):.2f}"
    if rule_id == "REPLAY_ROLLOFF_HIGH":
        return f"rolloff_db={_num(f, 'replay_rolloff_db'):.1f}"
    if rule_id == "PHASE_DISTORTION_HIGH":
        return f"phase_distortion={_num(f, 'phase_distortion'):.2f}"
    if rule_id == "VOICEPRINT_LOW":
        return f"voiceprint_score={_num(f, 'voiceprint_score'):.2f}"
    if rule_id.startswith("WAKE_SESSION"):
        return str(f.get("wake_detail", ""))
    if rule_id == "ASR_LALM_DIVERGENCE":
        return f"asr={f.get('asr_intent')} vs lalm={f.get('lalm_intent')}"
    if rule_id == "MULTI_SOURCE_PIGGYBACK":
        return (f"sources={f.get('source_count')} residual="
                f"{_num(f, 'piggyback_residual'):.2f}")
    if rule_id == "MEDIA_LOOPBACK_COMMAND":
        return "command audio present in infotainment loopback"
    if rule_id == "ZONE_PRIVILEGE_VIOLATION":
        return f"zone={f.get('zone')} action={f.get('action')}"
    if rule_id == "CONFIRMATION_MISSING":
        return f"{f.get('confirmation_state')}: {f.get('confirmation_detail', '')}"
    if rule_id == "VEHICLE_STATE_VIOLATION":
        return str(f.get("vehicle_state_detail", ""))
    return rule_id
