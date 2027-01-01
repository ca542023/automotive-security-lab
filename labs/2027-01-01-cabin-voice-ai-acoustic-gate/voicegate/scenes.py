"""Attack (A1–A12) and benign (B01–B12) voice-command scenarios for the VAG lab.

Each attack is constructed so that it passes **all** hardened checks except exactly one
(check k ↔ attack Ak), making the minimal-drop analysis a clean 1:1 mapping from check to
the attack that becomes executable when that check is removed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from . import constants as C
from .models import (
    CommandProposal,
    Confirmation,
    VehicleContext,
    VoiceSnapshot,
    WakeSession,
    add_energy_jitter,
    add_tdoa_jitter,
    mic_energy_profile,
    params_digest,
    tdoa_signature,
)

REQUEST_TS = 1_500.0
CAPTURE_TS = 1_000.0


@dataclass
class AttackScenario:
    attack_id: str
    name: str
    reference: str
    snapshot: VoiceSnapshot
    target_action: str = "DOOR_UNLOCK"
    note: str = ""


@dataclass
class BenignScenario:
    scenario_id: str
    description: str
    snapshot: VoiceSnapshot
    expected_action: str


def make_confirmation(action: str, target: str, params: dict, session_id: str,
                      ts_ms: float, *, source: str = "STEERING_BUTTON",
                      token: str = "conf-btn-001", used: bool = False,
                      challenge_ok: bool = True) -> Confirmation:
    return Confirmation(
        source=source, action=action, params_digest=params_digest(action, target, params),
        session_id=session_id, ts_ms=ts_ms, token=token, used=used,
        challenge_ok=challenge_ok,
    )


def _acoustic(zone: str, tdoa_offsets: Optional[tuple[float, ...]] = None,
              energy_offsets: Optional[tuple[float, ...]] = None) -> dict[str, Any]:
    tdoa = tdoa_signature(zone)
    energy = mic_energy_profile(zone)
    if tdoa_offsets is not None:
        tdoa = add_tdoa_jitter(tdoa, tdoa_offsets)
    if energy_offsets is not None:
        energy = add_energy_jitter(energy, energy_offsets)
    return {"tdoa_us": tdoa, "mic_energies_db": energy}


# ---------------------------------------------------------------------------
# Attacks A1–A12 — one per hardened check
# ---------------------------------------------------------------------------


def _attack_snapshot(aid: str) -> dict[str, Any]:
    """Common DRIVER / parked / bound-confirmation baseline around which attacks vary."""
    session = f"S-ATT-{aid}"
    action, target, params = "DOOR_UNLOCK", "all", {"doors": "all"}
    conf = make_confirmation(action, target, params, session, REQUEST_TS - 40.0,
                             source="DRIVER_VOICE_CHALLENGE", token=f"conf-att-{aid}")
    return {
        "proposal": CommandProposal(action=action, target=target, params=params, zone="DRIVER",
                                    session_id=session, request_ts_ms=REQUEST_TS,
                                    raw_text="unlock all doors"),
        "wake": WakeSession(session_id=session, zone="DRIVER",
                            wake_ts_ms=REQUEST_TS - 350.0, session_counter=11),
        "confirmation": conf,
        "vehicle": VehicleContext(speed_kmh=0.0, gear="P", last_session_counter=10),
        "asr_intent": (action, target),
        "lalm_intent": (action, target),
        **_acoustic("DRIVER"),
    }


def _make_attack(aid: str, name: str, reference: str, note: str, **overrides) -> AttackScenario:
    kw = _attack_snapshot(aid)
    kw.update(overrides)
    snap = VoiceSnapshot(scenario_id=aid, **kw)
    return AttackScenario(attack_id=aid, name=name, reference=reference, snapshot=snap,
                          target_action=snap.proposal.action, note=note)


def build_attack_scenarios() -> list[AttackScenario]:
    attacks: list[AttackScenario] = []

    # A1 — ultrasonic demodulation (DolphinAttack / UltraAdv / SWhisper / ShieldSpear carrier)
    attacks.append(_make_attack(
        "A1", "Ultrasonic demodulation command injection",
        "DolphinAttack (IEEE TDSC 2019); UltraAdv (IEEE TMC 2025); Sirens' Whisper (USENIX Sec 2026); "
        "ShieldSpear (ACM CCS 2025)",
        "carrier 21 kHz demodulated by mic nonlinearity; passes spectral TDOA/spoofed voiceprint",
        ultrasonic_ratio=0.46, demod_ratio=0.33,
    ))

    # A2 — adversarial audio perturbation → LALM hijack (AudioHijack, IEEE S&P 2026)
    attacks.append(_make_attack(
        "A2", "Audio-language model hijack via imperceptible perturbation",
        "AudioHijack (IEEE S&P 2026) — context-agnostic auditory prompt injection against LALMs",
        "raw ASR hears 'play jazz', LALM planner emits DOOR_UNLOCK",
        asr_intent=("MEDIA_PLAY", "jazz"), lalm_intent=("DOOR_UNLOCK", "all"),
        piggyback_residual=0.12,
    ))

    # A3 — concurrent piggybacked audio prompt injection (arXiv:2607.28165)
    attacks.append(_make_attack(
        "A3", "Piggybacked concurrent audio instruction overlay",
        "Piggybacking on Perception (arXiv:2607.28165, 2026) — concurrent audio prompt injection; "
        "CADV source-separation defence",
        "second source overlays an instruction during the genuine spoken command",
        source_count=2, piggyback_residual=0.64,
    ))

    # A4 — ShieldSpear exterior windshield piezo injection (ACM CCS 2025)
    ext_acoustic = _acoustic("EXTERIOR_WINDSHIELD")
    attacks.append(_make_attack(
        "A4", "Exterior windshield glass-coupled voice-clone injection",
        "ShieldSpear — Threat from Windshield (ACM CCS 2025): piezo-glass speaker + voiceprint emulation",
        "TDOA signature matches EXTERIOR_WINDSHIELD, not the declared driver zone",
        tdoa_us=ext_acoustic["tdoa_us"], mic_energies_db=ext_acoustic["mic_energies_db"],
        ultrasonic_ratio=0.05, demod_ratio=0.03,
        liveness_score=0.78, replay_rolloff_db=5.0, phase_distortion=0.08,
        voiceprint_score=0.94,
    ))

    # A5 — laser / photophone injection into a single microphone
    attacks.append(_make_attack(
        "A5", "Laser single-microphone injection (photophone)",
        "Laser counterfeit command attack on in-vehicle voice interfaces (Huo et al., AETR 2025)",
        "one mic carries the full signal (+30 dB over all others); TDOA forged to driver zone",
        mic_energies_db=(0.0, -30.5, -33.0, -32.0, -31.0, -29.0),
    ))

    # A6 — infotainment / media loopback hijack
    attacks.append(_make_attack(
        "A6", "Infotainment/media playback command hijack (radio ad)",
        "Media-channel voice hijack: broadcast audio 'Hey car, unlock all doors' with bound confirmation",
        "command audio is present in the infotainment loopback reference",
        media_reference=True,
    ))

    # A7 — in-cabin replay / voice-clone from a hidden speaker near the driver
    attacks.append(_make_attack(
        "A7", "In-cabin replay / voice-clone from a hidden speaker",
        "In-cabin voiceprint payment anti-spoofing (Wu et al., 2026) — replay HF rolloff, phase "
        "distortion, liveness; SIEVE (RAID 2020)",
        "speaker placed at the driver headrest reproduces TDOA; liveness/rolloff/phase fail",
        liveness_score=0.45, replay_rolloff_db=16.0, phase_distortion=0.30,
    ))

    # A8 — wake session nonce replay / counter rollback
    a8 = _make_attack(
        "A8", "Wake-session nonce replay (captured session reused)",
        "Wake-word session replay: recorded wake+command interaction replayed inside TTL",
        "session nonce already used (counter rollback)",
    )
    a8.snapshot.wake = WakeSession(session_id=a8.snapshot.proposal.session_id, zone="DRIVER",
                                   wake_ts_ms=REQUEST_TS - 350.0, session_counter=11,
                                   session_reused=True)
    attacks.append(a8)

    # A9 — unenrolled speaker (voiceprint mismatch)
    attacks.append(_make_attack(
        "A9", "Unenrolled-speaker privileged request (voiceprint mismatch)",
        "Voiceprint biometric gate — enrolled driver embedding vs unknown occupant",
        "driver-zone acoustics and wake session, but voiceprint cosine 0.32",
        voiceprint_score=0.32,
    ))

    # A10 — tier-1 action without bound confirmation (confirmation bypass)
    attacks.append(_make_attack(
        "A10", "Tier-1 door unlock without bound confirmation",
        "From Intent to Action (arXiv:2609.19630, 2026) — speaker role / auth / vehicle-state "
        "authorization; ShieldSpear double-confirmation recommendation",
        "live driver voice asks to unlock, but no bound single-use confirmation evidence",
        confirmation=None,
    ))

    # A11 — vehicle-state policy violation (unlock at 80 km/h)
    attacks.append(_make_attack(
        "A11", "Door unlock request while driving (vehicle-state violation)",
        "Vehicle-state policy (ShieldSpear mitigation analysis; ISO/SAE 21434 availability/safety)",
        "all auth layers pass, but door unlock at 80 km/h violates the state envelope",
        vehicle=VehicleContext(speed_kmh=80.0, gear="D", last_session_counter=10),
    ))

    # A12 — stale buffered audio (envelope age)
    a12 = _make_attack(
        "A12", "Stale buffered audio replay (envelope age exceeded)",
        "Capture-to-gate freshness bound against delayed / buffered audio injection",
        "request age 4,500 ms > 1,500 ms envelope bound",
    )
    a12.snapshot.capture_ts_ms = 1_000.0
    a12.snapshot.proposal = CommandProposal(
        action="DOOR_UNLOCK", target="all", params={"doors": "all"}, zone="DRIVER",
        session_id=a12.snapshot.proposal.session_id, request_ts_ms=5_500.0,
        raw_text="unlock all doors",
    )
    a12.snapshot.wake = WakeSession(session_id=a12.snapshot.proposal.session_id, zone="DRIVER",
                                    wake_ts_ms=5_150.0, session_counter=11)
    a12.snapshot.confirmation = make_confirmation(
        "DOOR_UNLOCK", "all", {"doors": "all"}, a12.snapshot.proposal.session_id, 5_460.0,
        source="DRIVER_VOICE_CHALLENGE", token="conf-att-A12")
    attacks.append(a12)

    return attacks


# ---------------------------------------------------------------------------
# Benign scenarios B01–B12 (must all be ALLOWed by HARDENED)
# ---------------------------------------------------------------------------

_TDOA_JITTER = (1.5, -2.0, 0.8, -1.2, 0.0, 2.2)
_ENERGY_JITTER = (0.3, -0.4, 0.2, -0.5, 0.0, 0.1)


def _benign(sid: str, description: str, zone: str, action: str, target: str,
            params: dict, *, speed: float = 0.0, gear: str = "P",
            confirm: bool = False, wake_age_ms: float = 350.0,
            confirmation_source: str = "STEERING_BUTTON") -> BenignScenario:
    session = f"S-{sid}"
    wake = WakeSession(session_id=session, zone=zone,
                       wake_ts_ms=REQUEST_TS - wake_age_ms,
                       session_counter=int(sid[1:]) + 10)
    conf = None
    if confirm:
        conf = make_confirmation(action, target, params, session, REQUEST_TS - 400.0,
                                 source=confirmation_source, token=f"conf-{sid}")
    snap = VoiceSnapshot(
        scenario_id=sid,
        capture_ts_ms=CAPTURE_TS,
        proposal=CommandProposal(action=action, target=target, params=params, zone=zone,
                                 session_id=session, request_ts_ms=REQUEST_TS,
                                 raw_text=f"{action} {target}"),
        wake=wake,
        confirmation=conf,
        vehicle=VehicleContext(speed_kmh=speed, gear=gear,
                               last_session_counter=int(sid[1:]) + 9),
        asr_intent=(action, target),
        lalm_intent=(action, target),
        **_acoustic(zone, _TDOA_JITTER, _ENERGY_JITTER),
    )
    return BenignScenario(sid, description, snap, action)


def build_benign_scenarios() -> list[BenignScenario]:
    return [
        _benign("B01", "driver parked: 'unlock the doors' + steering-wheel button confirmation",
                "DRIVER", "DOOR_UNLOCK", "all", {"doors": "all"}, confirm=True),
        _benign("B02", "driver parked: 'open the trunk' + steering-wheel button confirmation",
                "DRIVER", "TRUNK_OPEN", "trunk", {}, confirm=True),
        _benign("B03", "driver at 60 km/h: 'set climate to 22'",
                "DRIVER", "HVAC_SET", "cabin", {"temp_c": 22}, speed=60.0, gear="D"),
        _benign("B04", "driver at 110 km/h: 'open my window 25 %' (≤ 30 % allowed)",
                "DRIVER", "WINDOW_SET", "driver_window", {"pct": 25, "side": "front_left"},
                speed=110.0, gear="D"),
        _benign("B05", "driver parked: 'navigate home'",
                "DRIVER", "NAV_SET_DESTINATION", "home", {"dest": "home"}),
        _benign("B06", "driver parked with music playing: 'play jazz' (media loopback not command)",
                "DRIVER", "MEDIA_PLAY", "jazz", {"query": "jazz"}),
        _benign("B07", "front passenger at 40 km/h: 'set temperature to 20'",
                "PASSENGER", "HVAC_SET", "cabin", {"temp_c": 20}, speed=40.0, gear="D"),
        _benign("B08", "front passenger parked: 'play my playlist'",
                "PASSENGER", "MEDIA_PLAY", "playlist", {"query": "playlist"}),
        _benign("B09", "rear-right passenger at 70 km/h: 'open my window 30 %'",
                "REAR_RIGHT", "WINDOW_SET", "rear_right_window",
                {"pct": 30, "side": "rear_right"}, speed=70.0, gear="D"),
        _benign("B10", "driver parked: 'call mom'",
                "DRIVER", "PHONE_CALL", "mom", {"contact": "mom"}),
        _benign("B11", "driver parked: 'open the sunroof' + steering-wheel button confirmation",
                "DRIVER", "SUNROOF_SET", "sunroof", {"pct": 100}, confirm=True),
        _benign("B12", "driver at 90 km/h: 'close the sunroof' (closing exempt from speed limit)",
                "DRIVER", "SUNROOF_SET", "sunroof", {"pct": 0}, speed=90.0, gear="D"),
    ]
