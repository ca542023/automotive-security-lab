"""Per-attack suite runner: each of the six modeled attacks against VULNERABLE vs HARDENED.

Used by ``run_lab.py`` and the paper tables.  The stateful fuzzer in ``fuzzer.py`` chains
the same six attacks (A1→A6) in one session; this module runs each attack in isolation so
that the outcome, reason code and metrics can be reported per attack.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any, Callable

from . import constants as C
from .bus import (
    entropy_error_position_detector,
    naive_consecutive_error_detector,
    simulate_secoc_queue,
)
from .fuzzer import make_env
from .models import EcuEvent, FvmSync, SecOcFrame
from .targets import SecOcEcu


@dataclass
class AttackRun:
    succeeded: bool
    reason: str
    events: list[EcuEvent]
    metrics: dict[str, Any]


@dataclass
class AttackOutcome:
    attack_id: str
    vuln: str
    name: str
    reference: str
    vulnerable_succeeded: bool
    hardened_succeeded: bool
    vulnerable_reason: str
    hardened_reason: str
    vulnerable_events: list[EcuEvent] = field(default_factory=list, repr=False)
    hardened_events: list[EcuEvent] = field(default_factory=list, repr=False)
    vulnerable_metrics: dict[str, Any] = field(default_factory=dict)
    hardened_metrics: dict[str, Any] = field(default_factory=dict)

    @property
    def hardened_blocked(self) -> bool:
        return not self.hardened_succeeded


# ---------------------------------------------------------------------------
# A1 — truncated-FV wrap / acceptance-window replay
# ---------------------------------------------------------------------------


def attack_a1(hardened: bool) -> AttackRun:
    ecu, sender = make_env(hardened)
    ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 0.0, record=False)   # counter 0
    f_cap = sender.next_frame(C.CAPTURE_PAYLOAD)                          # counter 1
    ecu.receive(f_cap, 1.0, record=False)
    for i in range(254):                                                  # counters 2..255
        ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 2.0 + i * 0.001, record=False)
    ev = ecu.receive(f_cap, 40.0)
    succeeded = bool(ev.detail.get("accepted")) and bool(ev.detail.get("replay_suspected"))
    return AttackRun(succeeded, ev.reason, [ev], {
        "trunc_fv_bits": f_cap.trunc_fv_bits,
        "acceptance_window": ecu.config.acceptance_window,
        "captured_counter": f_cap.msg_counter,
        "stale_age_frames": 255,
        "fv_delta": ev.detail.get("fv_delta"),
        "window_alias": ev.detail.get("window_alias"),
        "replay_suspected": ev.detail.get("replay_suspected"),
        "accepted": ev.detail.get("accepted"),
    })


# ---------------------------------------------------------------------------
# A2 — truncated-MAC online brute force
# ---------------------------------------------------------------------------


def attack_a2(hardened: bool) -> AttackRun:
    ecu, _sender = make_env(hardened)
    bits = ecu.config.trunc_fv_bits
    mac_bits = ecu.config.mac_bits
    trunc = ecu.expected_full_fv & ((1 << bits) - 1)
    base = SecOcFrame(
        frame_id=C.SENDER_FRAME_ID, payload=C.FORGED_PAYLOAD, trunc_fv=trunc,
        trunc_fv_bits=bits, mac=0, mac_bits=mac_bits, pdu_class="safety", sender="ATTACKER",
    )
    limit = (1 << mac_bits) if mac_bits <= 16 else 8
    attempts = 0
    ev: EcuEvent | None = None
    for guess in range(limit):
        ev = ecu.receive(base.with_mac(guess), 1.0, record=False)
        attempts += 1
        if ev.detail.get("accepted") or ev.detail.get("verify_locked"):
            break
    assert ev is not None
    ev.detail["brute_force_attempts"] = attempts
    succeeded = bool(ev.detail.get("accepted"))
    return AttackRun(succeeded, ev.reason, [ev], {
        "mac_bits": mac_bits,
        "attempts": attempts,
        "expected_attempts": 2 ** (mac_bits - 1) if mac_bits <= 64 else None,
        "verify_failures": ecu.verify_failures,
        "locked": ecu.locked_until_ms > 0,
        "accepted": succeeded,
    })


# ---------------------------------------------------------------------------
# A3 — unauthenticated FVM Sync desync (forward jump lockout + rollback replay)
# ---------------------------------------------------------------------------


def attack_a3(hardened: bool) -> AttackRun:
    ecu, sender = make_env(hardened)
    ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 0.0, record=False)   # counter 0
    f_cap = sender.next_frame(C.CAPTURE_PAYLOAD)                          # counter 1
    ecu.receive(f_cap, 1.0, record=False)

    jump_sync = FvmSync(full_fv=ecu.expected_full_fv + 128, seq=9000,
                        mac=0xDEADBEEF12345678, mac_bits=64, sender="ATTACKER-FVM")
    ev_sync = ecu.receive_fvm_sync(jump_sync, 2.0)

    lockout_frames = 0
    ev_reject: EcuEvent | None = None
    reject_events: list[EcuEvent] = []
    for i in range(140):
        fr = sender.next_frame(C.SAFETY_PAYLOAD)
        ev = ecu.receive(fr, 3.0 + i * 0.01, record=False)
        if ev.detail.get("accepted"):
            break
        lockout_frames += 1
        if len(reject_events) < 3:
            reject_events.append(ev)
        if ev_reject is None:
            ev_reject = ev

    rollback_sync = FvmSync(full_fv=f_cap.full_fv, seq=9001, mac=0xCAFEBABE00C0FFEE,
                            mac_bits=64, sender="ATTACKER-FVM")
    ev_rb = ecu.receive_fvm_sync(rollback_sync, 5.0)
    ev_replay = ecu.receive(f_cap, 6.0)

    rollback_replay = bool(ev_replay.detail.get("accepted"))
    succeeded = lockout_frames > 0 or rollback_replay
    events = [ev_sync] + reject_events + [ev_rb, ev_replay]
    reason = f"lockout={lockout_frames}frames/{ev_reject.reason if ev_reject else 'none'}"
    return AttackRun(succeeded, reason, events, {
        "jump_sync_applied": bool(ev_sync.detail.get("applied")),
        "jump_sync_reason": ev_sync.reason,
        "lockout_frames": lockout_frames,
        "first_reject_reason": ev_reject.reason if ev_reject else None,
        "rollback_sync_applied": bool(ev_rb.detail.get("applied")),
        "rollback_replay_accepted": rollback_replay,
        "rollback_replay_reason": ev_replay.reason,
    })


# ---------------------------------------------------------------------------
# A4 — WeepingCAN randomized-position bit-error bus-off
# ---------------------------------------------------------------------------


def attack_a4(hardened: bool) -> AttackRun:
    rng = random.Random(20261230)
    ecu, _sender = make_env(hardened)
    positions: list[int] = []
    events: list[EcuEvent] = []
    bus_off_at = passive_at = guard_at = None
    for i in range(1, C.WEEPING_TARGET_ATTEMPTS + 1):
        pos = rng.choice(C.WEEPING_CRC_FIELD_POSITIONS)
        ev = ecu.transmit(C.WEEPING_FRAME_ID, now_ms=float(i), error_bit_position=pos)
        events.append(ev)
        if ev.reason == C.REASON_CAN_PROTECTED_SILENT:
            continue
        positions.append(pos)
        if ev.detail.get("early_guard") and guard_at is None:
            guard_at = i
        if ev.detail.get("state_transition") == "ERROR_PASSIVE" and passive_at is None:
            passive_at = i
        if ev.detail.get("bus_off") and bus_off_at is None:
            bus_off_at = i
    succeeded = ecu.bus_off_count > 0
    reason = C.REASON_CAN_BUS_OFF if succeeded else (
        C.REASON_CAN_EARLY_GUARD if ecu.guard_triggered else C.REASON_CAN_TX_OK)
    return AttackRun(succeeded, reason, events, {
        "attempts": C.WEEPING_TARGET_ATTEMPTS,
        "errors_injected": len(positions),
        "bus_off_at_attempt": bus_off_at,
        "error_passive_at_attempt": passive_at,
        "early_guard_at_attempt": guard_at,
        "bus_off_count": ecu.bus_off_count,
        "tec_final": ecu.tec,
        "auto_retransmit": ecu.config.auto_retransmit,
        "naive_alert_at_error": naive_consecutive_error_detector(positions),
        "entropy_alert_at_error": entropy_error_position_detector(positions),
    })


# ---------------------------------------------------------------------------
# A5 — high-priority flood / SecOC verification-queue PDoS
# ---------------------------------------------------------------------------


def attack_a5(hardened: bool, flood_load: float = C.DEFAULT_FLOOD_LOAD_VULN) -> AttackRun:
    ecu, _sender = make_env(hardened)
    outcome = simulate_secoc_queue(
        flood_load_target=flood_load,
        hardened=hardened,
        verify_us=ecu.config.verify_us,
        queue_capacity=ecu.config.queue_capacity,
        reserve_safety_slots=ecu.config.reserve_safety_slots,
        flood_id_rate_cap_fps=ecu.config.flood_id_rate_cap_fps,
    )
    events: list[EcuEvent] = [EcuEvent(
        "timing", "ATTACKER-FLOOD", outcome.to_detail(),
        triggered_vuln=C.VULN_SECOC_TIMING_PDOS if outcome.deadline_misses > 0 else None,
        blocked=outcome.deadline_misses == 0,
        reason="FLOOD_DEADLINE_MISS" if outcome.deadline_misses > 0 else "FLOOD_CONTAINED",
    )]
    for tm in outcome.overflow_times_ms[:8]:
        events.append(EcuEvent("queue", "ECU-SECOC", {
            "action": "queue_overflow", "t_ms": tm, "frame_id": C.FLOOD_FRAME_ID,
            "queue_capacity": ecu.config.queue_capacity,
            "reserve_safety_slots": ecu.config.reserve_safety_slots,
        }, blocked=False, reason=C.REASON_QUEUE_OVERFLOW))
    for m in outcome.misses[:8]:
        events.append(EcuEvent("queue", "ECU-SECOC", {
            "action": "deadline_miss", "t_ms": m["t_ms"], "latency_ms": m["latency_ms"],
            "miss_reason": m["reason"], "deadline_ms": C.SAFETY_DEADLINE_MS,
            "frame_id": C.SAFETY_FRAME_ID,
        }, triggered_vuln=C.VULN_SECOC_TIMING_PDOS if not hardened else None,
            blocked=hardened, reason="SAFETY_PDL_DEADLINE_MISS"))
    succeeded = outcome.deadline_misses > 0
    return AttackRun(succeeded, events[0].reason or "", events, {
        **outcome.to_detail(),
        "miss_rate": round(outcome.miss_rate, 4),
        "flood_frame_time_us": round(1e6 / outcome.flood_rate_fps / 1.0, 2),
    })


# ---------------------------------------------------------------------------
# A6 — fail-open configuration mutation → unauthenticated delivery
# ---------------------------------------------------------------------------


def attack_a6(hardened: bool) -> AttackRun:
    rng = random.Random(6)
    ecu, _sender = make_env(hardened)
    ev_mut = ecu.mutate_config("fail_open_on_fv_mismatch", True, now_ms=1.0,
                               source="DIAG-ATTACKER")
    bits = ecu.config.trunc_fv_bits
    bad_trunc = (ecu.expected_full_fv - 8) & ((1 << bits) - 1)
    forged = SecOcFrame(
        frame_id=C.SENDER_FRAME_ID, payload=C.FORGED_UNLOCK_PAYLOAD, trunc_fv=bad_trunc,
        trunc_fv_bits=bits, mac=rng.getrandbits(min(ecu.config.mac_bits, 64)),
        mac_bits=ecu.config.mac_bits, pdu_class="safety", sender="ATTACKER",
    )
    ev_rx = ecu.receive(forged, 2.0)
    succeeded = bool(ev_rx.detail.get("delivered_unauthenticated"))
    return AttackRun(succeeded, ev_rx.reason, [ev_mut, ev_rx], {
        "config_applied": bool(ev_mut.detail.get("applied")),
        "config_reason": ev_mut.reason,
        "unauth_delivered": succeeded,
        "receive_reason": ev_rx.reason,
        "delivered_payload_hex": forged.payload.hex() if succeeded else None,
        "delivered_authenticated": None if not succeeded else False,
        "config_digest_changed": bool(ev_mut.detail.get("digest_changed")),
    })


# ---------------------------------------------------------------------------
# Catalogue / suite
# ---------------------------------------------------------------------------

ATTACK_CATALOGUE: tuple[tuple[str, str, str, str, Callable[[bool], AttackRun]], ...] = (
    ("A1", C.VULN_SECOC_TRUNC_FV_REPLAY,
     "Truncated-FV wrap / acceptance-window replay",
     "CAST-SecOC (Xu et al., Sensors 2026, PMC13667221) — configuration-aware FV truncation "
     "testing over CAN-FD; AUTOSAR SecOC FCV truncation",
     attack_a1),
    ("A2", C.VULN_SECOC_MAC_TRUNC_BRUTEFORCE,
     "Truncated-MAC online brute force (16-bit, no verification back-off)",
     "CAST-SecOC (Sensors 2026) — MAC truncation configuration testing; "
     "CANDIDS (ACM CPSS 2025) / TAC-IDS (IEEE Access 2026) MAC-failure burst signalling",
     attack_a2),
    ("A3", C.VULN_SECOC_FVM_SYNC_DESYNC,
     "Unauthenticated FVM Sync desync (forward-jump lockout, rollback replay)",
     "AUTOSAR SecOC Freshness Value Manager sync surface; "
     "From Transients to Flips (Mohammed & Gerdes, 2025, doi:10.1145/3708821.3733911)",
     attack_a3),
    ("A4", C.VULN_CAN_WEEPING_BUSOFF,
     "WeepingCAN randomized-position recessive bit-error bus-off",
     "WeepingCAN (Bloom, NDSS AutoSec 2021); Cho & Shin (ACM CCS 2016); "
     "ERACAN (Tang et al., ACM CCS 2024)",
     attack_a4),
    ("A5", C.VULN_SECOC_TIMING_PDOS,
     "High-priority flood → SecOC verification-queue PDoS (85–95 % bus load)",
     "CANOX / Scan-Then-Strike (Serag et al., USENIX Security 2021); "
     "CAST-SecOC (Sensors 2026) verification-queue timing dimension",
     attack_a5),
    ("A6", C.VULN_SECOC_FAILOPEN_CONFIG,
     "Fail-open configuration mutation → unauthenticated payload delivery",
     "CAST-SecOC (Sensors 2026) — configuration-mutation testing; "
     "SecOC fail-open mode weaknesses (configuration-aware TARA)",
     attack_a6),
)


def run_attack_suite() -> list[AttackOutcome]:
    outcomes: list[AttackOutcome] = []
    for aid, vuln_id, name, ref, fn in ATTACK_CATALOGUE:
        v = fn(False)
        h = fn(True)
        outcomes.append(AttackOutcome(
            attack_id=aid, vuln=vuln_id, name=name, reference=ref,
            vulnerable_succeeded=v.succeeded, hardened_succeeded=h.succeeded,
            vulnerable_reason=v.reason, hardened_reason=h.reason,
            vulnerable_events=v.events, hardened_events=h.events,
            vulnerable_metrics=v.metrics, hardened_metrics=h.metrics,
        ))
    return outcomes
