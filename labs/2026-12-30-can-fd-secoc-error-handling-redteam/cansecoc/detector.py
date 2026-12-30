"""21-rule IDS for CAN-FD / SecOC configuration-aware & error-handling red-team telemetry.

The detector consumes the ``EcuEvent`` stream emitted by the simulated ECU.  Rules are
signature-based over the observed frame / sync / error fields, so an attempt raises an
alert whether the target accepted it (VULNERABLE) or rejected it (HARDENED) — a blocked
attempt is still an attempt.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import constants as C
from .bus import entropy_error_position_detector
from .models import EcuEvent


@dataclass(frozen=True)
class IdsAlert:
    rule_id: str
    severity: str
    source: str
    summary: str


def detect_events(events: list[EcuEvent]) -> list[IdsAlert]:
    alerts: list[IdsAlert] = []
    error_positions: list[int] = []
    entropy_alerted = False

    for ev in events:
        d = ev.detail
        kind = ev.kind

        if kind == "secoc_rx":
            if int(d.get("trunc_fv_bits", 16)) < C.MIN_TRUNC_FV_BITS_HARDENED:
                alerts.append(IdsAlert(
                    "SECOC_FV_TRUNC_SHORT", "MEDIUM", ev.source,
                    f"frame 0x{int(d.get('frame_id', 0)):03X} trunc_fv_bits={d.get('trunc_fv_bits')} "
                    f"< {C.MIN_TRUNC_FV_BITS_HARDENED}",
                ))
            if int(d.get("mac_bits", 64)) < C.MIN_MAC_BITS_HARDENED:
                alerts.append(IdsAlert(
                    "SECOC_MAC_TRUNC_SHORT", "HIGH", ev.source,
                    f"frame 0x{int(d.get('frame_id', 0)):03X} mac_bits={d.get('mac_bits')} "
                    f"< {C.MIN_MAC_BITS_HARDENED}",
                ))
            if d.get("replay_suspected"):
                alerts.append(IdsAlert(
                    "SECOC_FV_REPLAY", "HIGH", ev.source,
                    f"frame 0x{int(d.get('frame_id', 0)):03X} stale/replayed freshness "
                    f"delta={d.get('fv_delta')} accepted={d.get('accepted')}",
                ))
            if d.get("window_alias"):
                alerts.append(IdsAlert(
                    "SECOC_FV_ACCEPTANCE_SKIP", "CRITICAL", ev.source,
                    f"acceptance-window alias: trunc_fv={d.get('trunc_fv')}/{d.get('trunc_fv_bits')}b "
                    f"delta={d.get('fv_delta')} stale_age={d.get('fv_stale_age_frames')} frames",
                ))
            if d.get("mac_fail_streak", 0) == C.VERIFY_FAILURE_LIMIT_HARDENED or (
                d.get("accepted") and d.get("sender") == "ATTACKER"
                and int(d.get("mac_bits", 64)) < C.MIN_MAC_BITS_HARDENED
            ) or int(d.get("brute_force_attempts", 0)) > 1 and d.get("accepted"):
                alerts.append(IdsAlert(
                    "SECOC_MAC_BRUTE_FORCE", "CRITICAL", ev.source,
                    f"MAC failure streak={d.get('mac_fail_streak')} "
                    f"attempts={d.get('brute_force_attempts', 1)} mac_bits={d.get('mac_bits')} "
                    f"accepted={d.get('accepted')}",
                ))
            if ev.reason == C.REASON_VERIFY_LOCKED or d.get("verify_locked"):
                alerts.append(IdsAlert(
                    "SECOC_VERIFY_LOCKDOWN", "HIGH", ev.source,
                    f"verify back-off lock active until {d.get('lock_until_ms')} ms "
                    f"(failures={d.get('verify_failures')})",
                ))
            if d.get("delivered_unauthenticated"):
                alerts.append(IdsAlert(
                    "SECOC_FAIL_OPEN_DELIVERED", "CRITICAL", ev.source,
                    f"UNAUTHENTICATED payload delivered to app layer: {d.get('payload_hex')}",
                ))
            if d.get("fv_mismatch_streak") == C.VERIFY_FAILURE_LIMIT_HARDENED:
                alerts.append(IdsAlert(
                    "SECOC_FV_LOCKOUT", "HIGH", ev.source,
                    f"{d.get('fv_mismatch_streak')} consecutive freshness rejections "
                    f"(possible FVM sync desync / lockout of legitimate sender)",
                ))

        elif kind == "config":
            if d.get("applied"):
                alerts.append(IdsAlert(
                    "SECOC_CONFIG_MUTATION", "CRITICAL", ev.source,
                    f"config {d.get('field')}: {d.get('old_value')} → {d.get('new_value')} "
                    f"(digest {str(d.get('config_digest_before'))[:12]}→"
                    f"{str(d.get('config_digest_after'))[:12]})",
                ))
            elif ev.reason == C.REASON_CONFIG_TAMPER or d.get("tamper_rejected"):
                alerts.append(IdsAlert(
                    "SECOC_CONFIG_TAMPER_REJECTED", "HIGH", ev.source,
                    f"config write {d.get('field')}:={d.get('new_value')} rejected — "
                    f"attested config digest mismatch",
                ))

        elif kind == "fvm_sync":
            if not d.get("mac_valid"):
                alerts.append(IdsAlert(
                    "SECOC_FVM_SYNC_UNAUTH", "CRITICAL", ev.source,
                    f"FVM sync full_fv=0x{int(d.get('full_fv', 0)):X} mac_valid=False "
                    f"applied={d.get('applied')}",
                ))
            if d.get("jump"):
                alerts.append(IdsAlert(
                    "SECOC_FVM_SYNC_JUMP", "HIGH", ev.source,
                    f"FVM sync forward jump full_delta={d.get('full_delta')} "
                    f"upper_delta={d.get('upper_delta')} applied={d.get('applied')}",
                ))
            if d.get("rollback"):
                alerts.append(IdsAlert(
                    "SECOC_FVM_SYNC_ROLLBACK", "HIGH", ev.source,
                    f"FVM sync rollback full_delta={d.get('full_delta')} applied={d.get('applied')}",
                ))

        elif kind == "can_tx":
            if d.get("action") == "tx_bit_error":
                pos = int(d.get("error_position"))
                error_positions.append(pos)
                if d.get("errors_in_200ms") == C.DISTINCT_POSITION_WINDOW_ERRORS:
                    alerts.append(IdsAlert(
                        "CAN_TEC_RAPID_AUGMENT", "HIGH", ev.source,
                        f"{d.get('errors_in_200ms')} bit errors in 200 ms, TEC→{d.get('tec_after')}",
                    ))
                if not entropy_alerted:
                    idx = entropy_error_position_detector(error_positions)
                    if idx is not None and idx == len(error_positions):
                        entropy_alerted = True
                        alerts.append(IdsAlert(
                            "CAN_ERROR_POSITION_RANDOMIZED", "CRITICAL", ev.source,
                            f"{len(set(error_positions[-C.DISTINCT_POSITION_WINDOW_ERRORS:]))} distinct "
                            f"error bit positions within {C.DISTINCT_POSITION_WINDOW_ERRORS} errors "
                            f"(randomized-position WeepingCAN signature)",
                        ))
                if d.get("state_transition") == "ERROR_PASSIVE":
                    alerts.append(IdsAlert(
                        "CAN_ERROR_PASSIVE", "HIGH", ev.source,
                        f"ECU entered ERROR_PASSIVE (TEC={d.get('tec_reached')})",
                    ))
                if d.get("bus_off") or d.get("state_transition") == "BUS_OFF":
                    alerts.append(IdsAlert(
                        "CAN_BUS_OFF", "CRITICAL", ev.source,
                        f"ECU BUS_OFF (TEC reached {d.get('tec_reached')}, "
                        f"bus_off_count={d.get('bus_off_count')})",
                    ))
                if d.get("early_guard"):
                    alerts.append(IdsAlert(
                        "CAN_TEC_EARLY_GUARD", "HIGH", ev.source,
                        f"proactive TEC containment at {d.get('tec_reached')} "
                        f"(protected-silent, bus-off prevented)",
                    ))
                if not d.get("auto_retransmit"):
                    alerts.append(IdsAlert(
                        "CAN_AUTO_RETRANSMIT_DISABLED", "MEDIUM", ev.source,
                        f"single-shot TX (auto-retransmit disabled) error at bit position {pos} "
                        f"TEC→{d.get('tec_after')}",
                    ))

        elif kind == "queue":
            if d.get("action") == "queue_overflow":
                alerts.append(IdsAlert(
                    "SECOC_QUEUE_OVERFLOW", "HIGH", ev.source,
                    f"SecOC verify queue overflow at t={d.get('t_ms')} ms "
                    f"(capacity={d.get('queue_capacity')}, reserve={d.get('reserve_safety_slots')})",
                ))
            elif d.get("action") == "deadline_miss":
                alerts.append(IdsAlert(
                    "SECOC_FLOOD_AND_DEADLINE_MISS", "CRITICAL", ev.source,
                    f"safety PDU 0x{int(d.get('frame_id', 0)):03X} deadline miss at "
                    f"t={d.get('t_ms')} ms ({d.get('miss_reason')}, "
                    f"latency={d.get('latency_ms')} ms > {d.get('deadline_ms')} ms)",
                ))

        elif kind == "timing":
            misses = int(d.get("deadline_misses", 0))
            load = float(d.get("bus_load", 0.0))
            if misses > 0:
                alerts.append(IdsAlert(
                    "SECOC_FLOOD_AND_DEADLINE_MISS", "CRITICAL", ev.source,
                    f"flood campaign: {misses}/{d.get('safety_frames')} safety deadlines missed "
                    f"(bus_load={load:.3f}, flood={d.get('flood_rate_fps')} fps, "
                    f"overflows={d.get('queue_overflows')})",
                ))
            elif load >= 0.85:
                alerts.append(IdsAlert(
                    "SECOC_FLOOD_AND_DEADLINE_MISS", "MEDIUM", ev.source,
                    f"high-priority flood detected (bus_load={load:.3f}, "
                    f"flood={d.get('flood_rate_fps')} fps) — contained, "
                    f"0/{d.get('safety_frames')} deadline misses "
                    f"(ingress-rejected={d.get('flood_rejected_ingress')})",
                ))

    return alerts
