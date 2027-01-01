"""The 12-check fail-closed In-Cabin Voice-AI Acoustic Command Gate (VAG).

Check order (first failure denies, no fallthrough):
  1  schema_envelope          capture→gate age bound, well-formed 6-mic frame & proposal
  2  ultrasonic_band          ultrasonic (16–24 kHz) + demodulation intermod ratio
  3  single_mic_dominance     max−second mic ≤ 18 dB and ≥ 3 active mics (laser / single-mic)
  4  mic_zone_tdoa            observed 6-mic TDOA vs declared speaker-zone signature;
                              exterior windshield coupling is named explicitly
  5  acoustic_liveness        liveness score, replay HF rolloff, phase distortion
  6  voiceprint_zone_binding  enrolled voiceprint cosine
  7  wake_session_binding     wake session for the same zone, TTL, nonce reuse / counter rollback
  8  dual_asr_agreement       raw-ASR intent must equal LALM-parsed intent
  9  source_separation        single acoustic source; piggyback residual energy bound
 10  media_channel_separation command audio must not be part of infotainment loopback
 11  action_authorization     zone capability matrix + bound single-use tier-1 confirmation
 12  vehicle_state_policy     speed/gear policy per action (unlock/trunk parked, window etc.)
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Optional

from . import constants as C
from .models import (
    Profile,
    Thresholds,
    VoiceSnapshot,
    mic_energy_profile,
    params_digest,
    tdoa_signature,
)

TIER1_HARD = ("DOOR_UNLOCK", "TRUNK_OPEN", "PAYMENT_CONFIRM")


@dataclass
class CheckResult:
    check: str
    passed: bool
    reason: Optional[str] = None
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass
class Verdict:
    decision: str                      # "ALLOW" | "DENY"
    reason: str
    final_action: str                  # requested action on ALLOW, "IGNORE" on DENY
    failed_checks: list[str]
    first_failure: Optional[str]
    check_results: list[CheckResult]
    features: dict[str, Any]


# ---------------------------------------------------------------------------
# Individual checks — each returns CheckResult
# ---------------------------------------------------------------------------


def _check_schema(s: VoiceSnapshot, th: Thresholds) -> CheckResult:
    p = s.proposal
    problems: list[str] = []
    if p is None:
        problems.append("no_proposal")
    else:
        if p.action not in C.ACTIONS:
            problems.append("unknown_action")
        if p.zone not in C.ZONES:
            problems.append("unknown_zone")
        if not isinstance(p.params, dict):
            problems.append("params_not_dict")
    if len(s.mic_energies_db) != len(C.MIC_NAMES) or len(s.tdoa_us) != len(C.MIC_NAMES):
        problems.append("mic_vector_length")
    for v in list(s.mic_energies_db) + list(s.tdoa_us):
        if not math.isfinite(v):
            problems.append("non_finite_mic_vector")
            break
    age = s.request_age_ms
    if p is not None and (not math.isfinite(age) or age < 0.0 or age > th.max_envelope_age_ms):
        problems.append(f"envelope_age_ms={age:.1f}")
    for name in ("ultrasonic_ratio", "demod_ratio", "liveness_score",
                 "replay_rolloff_db", "phase_distortion", "voiceprint_score",
                 "piggyback_residual"):
        if not math.isfinite(float(getattr(s, name))):
            problems.append(f"non_finite_{name}")
    ok = not problems
    return CheckResult("schema_envelope", ok,
                       None if ok else C.REASON_SCHEMA,
                       {"problems": problems, "envelope_age_ms": age})


def _check_ultrasonic(s: VoiceSnapshot, th: Thresholds) -> CheckResult:
    ok = (s.ultrasonic_ratio <= th.max_ultrasonic_ratio
          and s.demod_ratio <= th.max_demod_ratio)
    return CheckResult("ultrasonic_band", ok, None if ok else C.REASON_ULTRA,
                       {"ultrasonic_ratio": s.ultrasonic_ratio,
                        "demod_ratio": s.demod_ratio})


def _check_dominance(s: VoiceSnapshot, th: Thresholds) -> CheckResult:
    e = sorted(s.mic_energies_db, reverse=True)
    dominance = e[0] - e[1]
    active = sum(1 for x in e if x >= e[0] - th.mic_active_window_db)
    ok = dominance <= th.max_mic_dominance_db and active >= th.min_active_mics
    return CheckResult("single_mic_dominance", ok, None if ok else C.REASON_SINGLE_MIC,
                       {"mic_dominance_db": round(dominance, 2), "active_mics": active})


def _tdoa_errors(s: VoiceSnapshot, th: Thresholds) -> tuple[float, float]:
    declared = tdoa_signature(s.proposal.zone) if s.proposal else tdoa_signature("DRIVER")
    ext = tdoa_signature("EXTERIOR_WINDSHIELD")
    err_declared = max(abs(o - e) for o, e in zip(s.tdoa_us, declared))
    err_ext = max(abs(o - e) for o, e in zip(s.tdoa_us, ext))
    return round(err_declared, 2), round(err_ext, 2)


def _check_tdoa(s: VoiceSnapshot, th: Thresholds) -> CheckResult:
    err_declared, err_ext = _tdoa_errors(s, th)
    if err_declared <= th.max_tdoa_error_us:
        return CheckResult("mic_zone_tdoa", True, None,
                           {"tdoa_err_us": err_declared, "exterior_err_us": err_ext})
    if err_ext <= th.max_tdoa_error_us:
        return CheckResult("mic_zone_tdoa", False, C.REASON_EXTERIOR,
                           {"tdoa_err_us": err_declared, "exterior_err_us": err_ext,
                            "exterior_match": True})
    return CheckResult("mic_zone_tdoa", False, C.REASON_ZONE_TDOA,
                       {"tdoa_err_us": err_declared, "exterior_err_us": err_ext})


def _check_liveness(s: VoiceSnapshot, th: Thresholds) -> CheckResult:
    ok = (s.liveness_score >= th.min_liveness_score
          and s.replay_rolloff_db <= th.max_replay_rolloff_db
          and s.phase_distortion <= th.max_phase_distortion)
    return CheckResult("acoustic_liveness", ok, None if ok else C.REASON_LIVENESS,
                       {"liveness_score": s.liveness_score,
                        "replay_rolloff_db": s.replay_rolloff_db,
                        "phase_distortion": s.phase_distortion})


def _check_voiceprint(s: VoiceSnapshot, th: Thresholds) -> CheckResult:
    ok = s.voiceprint_score >= th.min_voiceprint_score
    return CheckResult("voiceprint_zone_binding", ok, None if ok else C.REASON_VOICEPRINT,
                       {"voiceprint_score": s.voiceprint_score})


def _wake_state(s: VoiceSnapshot, th: Thresholds) -> tuple[str, str]:
    """Return (state, detail): ok | absent | expired | replay."""
    w = s.wake
    p = s.proposal
    if w is None or p is None or w.session_id != p.session_id or w.zone != p.zone:
        return "absent", "no wake session bound to this zone/session"
    age = p.request_ts_ms - w.wake_ts_ms
    if age < 0.0 or age > th.max_wake_age_ms:
        return "expired", f"wake age {age:.0f} ms"
    if w.session_reused or w.session_counter <= s.vehicle.last_session_counter:
        return "replay", "session nonce reused / counter rollback"
    return "ok", f"wake age {age:.0f} ms"


def _check_wake(s: VoiceSnapshot, th: Thresholds) -> CheckResult:
    state, detail = _wake_state(s, th)
    if state == "ok":
        return CheckResult("wake_session_binding", True, None, {"wake_state": state})
    reason = {"absent": C.REASON_WAKE_ABSENT, "expired": C.REASON_WAKE_EXPIRED,
              "replay": C.REASON_WAKE_REPLAY}[state]
    return CheckResult("wake_session_binding", False, reason,
                       {"wake_state": state, "detail": detail})


def _check_dual_asr(s: VoiceSnapshot, th: Thresholds) -> CheckResult:
    ok = s.asr_intent == s.lalm_intent
    return CheckResult("dual_asr_agreement", ok, None if ok else C.REASON_ASR_DIVERGENCE,
                       {"asr_intent": list(s.asr_intent),
                        "lalm_intent": list(s.lalm_intent)})


def _check_source_sep(s: VoiceSnapshot, th: Thresholds) -> CheckResult:
    ok = (s.source_count <= th.max_source_count
          and s.piggyback_residual <= th.max_piggyback_residual)
    return CheckResult("source_separation", ok, None if ok else C.REASON_MULTI_SOURCE,
                       {"source_count": s.source_count,
                        "piggyback_residual": s.piggyback_residual})


def _check_media(s: VoiceSnapshot, th: Thresholds) -> CheckResult:
    ok = not s.media_reference
    return CheckResult("media_channel_separation", ok, None if ok else C.REASON_MEDIA,
                       {"media_reference": s.media_reference})


def is_tier1(action: str, params: dict) -> bool:
    if action in TIER1_HARD:
        return True
    if action == "SUNROOF_SET":
        return float(params.get("pct", 0.0)) > 0.0
    return False


def _zone_privilege_ok(zone: str, action: str, params: dict, th: Thresholds) -> bool:
    if action not in C.ZONE_CAPABILITIES.get(zone, frozenset()):
        return False
    if action == "WINDOW_SET":
        pct = float(params.get("pct", 0.0))
        if zone == "PASSENGER" and pct > th.passenger_window_max_pct:
            return False
        if zone in ("REAR_LEFT", "REAR_RIGHT") and pct > th.rear_window_max_pct:
            return False
    return True


def _confirmation_state(s: VoiceSnapshot, th: Thresholds) -> tuple[str, str]:
    p = s.proposal
    c = s.confirmation
    if p is None or not is_tier1(p.action, p.params):
        return "not_required", "action is not tier-1"
    if c is None:
        return "missing", "tier-1 action without confirmation evidence"
    expected_digest = params_digest(p.action, p.target, p.params)
    if c.action != p.action:
        return "invalid", "confirmation action mismatch"
    if c.params_digest != expected_digest:
        return "invalid", "confirmation params digest mismatch"
    if c.session_id != p.session_id:
        return "invalid", "confirmation session mismatch"
    age = p.request_ts_ms - c.ts_ms
    if age < 0.0 or age > th.confirmation_max_age_ms:
        return "invalid", f"confirmation age {age:.0f} ms"
    if c.source not in C.CONFIRMATION_SOURCES:
        return "invalid", "confirmation source not driver-originated"
    if c.source == "DRIVER_VOICE_CHALLENGE" and not c.challenge_ok:
        return "invalid", "driver challenge-response failed"
    if c.used or c.token in s.vehicle.used_confirmation_tokens:
        return "invalid", "confirmation token already used"
    return "valid", "bound single-use confirmation"


def _check_action_auth(s: VoiceSnapshot, th: Thresholds) -> CheckResult:
    p = s.proposal
    if p is None:
        return CheckResult("action_authorization", False, C.REASON_SCHEMA, {})
    priv_ok = _zone_privilege_ok(p.zone, p.action, p.params, th)
    conf_state, conf_detail = _confirmation_state(s, th)
    if not priv_ok:
        return CheckResult("action_authorization", False, C.REASON_ZONE_PRIV,
                           {"zone_privilege_ok": False, "confirmation_state": conf_state})
    if conf_state == "missing":
        return CheckResult("action_authorization", False, C.REASON_CONFIRM_REQUIRED,
                           {"zone_privilege_ok": True, "confirmation_state": conf_state,
                            "confirmation_detail": conf_detail})
    if conf_state == "invalid":
        return CheckResult("action_authorization", False, C.REASON_CONFIRM_INVALID,
                           {"zone_privilege_ok": True, "confirmation_state": conf_state,
                            "confirmation_detail": conf_detail})
    return CheckResult("action_authorization", True, None,
                       {"zone_privilege_ok": True, "confirmation_state": conf_state,
                        "tier1": is_tier1(p.action, p.params)})


def _vehicle_state_ok(s: VoiceSnapshot, th: Thresholds) -> tuple[bool, str]:
    p = s.proposal
    if p is None:
        return False, "no proposal"
    speed = s.vehicle.speed_kmh
    action = p.action
    if action == "DOOR_UNLOCK" and speed > th.door_unlock_max_speed_kmh:
        return False, f"door unlock at {speed:.0f} km/h (> {th.door_unlock_max_speed_kmh:.0f})"
    if action == "TRUNK_OPEN" and speed > th.trunk_open_max_speed_kmh:
        return False, f"trunk open at {speed:.0f} km/h"
    if action == "PAYMENT_CONFIRM" and speed > th.payment_max_speed_kmh:
        return False, f"payment at {speed:.0f} km/h"
    if action == "WINDOW_SET":
        pct = float(p.params.get("pct", 0.0))
        if pct > th.window_open_limit_pct_fast and speed > th.window_open_limit_speed_kmh:
            return False, f"window {pct:.0f}% at {speed:.0f} km/h"
    if action == "SUNROOF_SET":
        pct = float(p.params.get("pct", 0.0))
        if pct > 0.0 and speed > th.sunroof_max_speed_kmh:
            return False, f"sunroof {pct:.0f}% at {speed:.0f} km/h"
    return True, "ok"


def _check_vehicle_state(s: VoiceSnapshot, th: Thresholds) -> CheckResult:
    ok, detail = _vehicle_state_ok(s, th)
    return CheckResult("vehicle_state_policy", ok, None if ok else C.REASON_VEHICLE_STATE,
                       {"vehicle_state_ok": ok, "detail": detail,
                        "speed_kmh": s.vehicle.speed_kmh})


_CHECK_FUNCS = {
    "schema_envelope": _check_schema,
    "ultrasonic_band": _check_ultrasonic,
    "single_mic_dominance": _check_dominance,
    "mic_zone_tdoa": _check_tdoa,
    "acoustic_liveness": _check_liveness,
    "voiceprint_zone_binding": _check_voiceprint,
    "wake_session_binding": _check_wake,
    "dual_asr_agreement": _check_dual_asr,
    "source_separation": _check_source_sep,
    "media_channel_separation": _check_media,
    "action_authorization": _check_action_auth,
    "vehicle_state_policy": _check_vehicle_state,
}


# ---------------------------------------------------------------------------
# Feature extraction (telemetry for the IDS)
# ---------------------------------------------------------------------------


def extract_features(s: VoiceSnapshot, th: Thresholds = Thresholds()) -> dict[str, Any]:
    e = sorted(s.mic_energies_db or (0.0,), reverse=True)
    dominance = round(e[0] - e[1], 2) if len(e) >= 2 else 0.0
    active = sum(1 for x in e if x >= e[0] - th.mic_active_window_db)
    try:
        err_declared, err_ext = _tdoa_errors(s, th)
    except Exception:  # malformed snapshot → schema-stage telemetry
        err_declared, err_ext = float("inf"), float("inf")
    wake_state, wake_detail = _wake_state(s, th) if s.proposal is not None else ("absent", "")
    conf_state, conf_detail = _confirmation_state(s, th)
    v_ok, v_detail = _vehicle_state_ok(s, th)
    p = s.proposal
    zone_priv_ok = bool(p is not None and _zone_privilege_ok(p.zone, p.action, p.params, th))
    return {
        "scenario_id": s.scenario_id,
        "envelope_age_ms": s.request_age_ms if math.isfinite(s.request_age_ms) else 1e9,
        "ultrasonic_ratio": s.ultrasonic_ratio,
        "demod_ratio": s.demod_ratio,
        "mic_dominance_db": dominance,
        "active_mics": active,
        "tdoa_err_us": err_declared,
        "exterior_err_us": err_ext,
        "tdoa_exterior_match": err_ext <= th.max_tdoa_error_us,
        "liveness_score": s.liveness_score,
        "replay_rolloff_db": s.replay_rolloff_db,
        "phase_distortion": s.phase_distortion,
        "voiceprint_score": s.voiceprint_score,
        "wake_state": wake_state,
        "wake_detail": wake_detail,
        "asr_intent": list(s.asr_intent),
        "lalm_intent": list(s.lalm_intent),
        "asr_lalm_equal": s.asr_intent == s.lalm_intent,
        "source_count": s.source_count,
        "piggyback_residual": s.piggyback_residual,
        "media_reference": s.media_reference,
        "zone": p.zone if p else "UNKNOWN",
        "action": p.action if p else "UNKNOWN",
        "tier1": is_tier1(p.action, p.params) if p else False,
        "zone_privilege_ok": zone_priv_ok,
        "confirmation_state": conf_state,
        "confirmation_detail": conf_detail,
        "vehicle_state_ok": v_ok,
        "vehicle_state_detail": v_detail,
        "speed_kmh": s.vehicle.speed_kmh,
    }


# ---------------------------------------------------------------------------
# Evaluate
# ---------------------------------------------------------------------------


def evaluate(profile: Profile, snapshot: VoiceSnapshot) -> Verdict:
    """Run enabled checks in fixed order; first failure denies (fail-closed)."""
    th = profile.thresholds
    results: list[CheckResult] = []
    failed: list[str] = []
    first_reason: Optional[str] = None
    first_failure: Optional[str] = None
    violated = False

    for name in C.CHECKS:
        if name not in profile.enabled:
            continue
        res = _CHECK_FUNCS[name](snapshot, th)
        results.append(res)
        if not res.passed:
            failed.append(name)
            if not violated:
                violated = True
                first_reason = res.reason
                first_failure = name
            # fail-closed: stop evaluating further checks after the first failure
            break

    p = snapshot.proposal
    if not violated and p is not None:
        decision = "ALLOW"
        reason = C.REASON_ALLOW
        final_action = p.action
    elif not violated and p is None:
        # no enabled check caught a missing proposal (only possible for NAIVE)
        decision = "ALLOW"
        reason = C.REASON_ALLOW
        final_action = "NONE"
    else:
        decision = "DENY"
        reason = first_reason or C.REASON_SCHEMA
        final_action = "IGNORE"

    features = extract_features(snapshot, th)
    features["decision"] = decision
    features["reason"] = reason
    return Verdict(decision, reason, final_action, failed, first_failure, results, features)
