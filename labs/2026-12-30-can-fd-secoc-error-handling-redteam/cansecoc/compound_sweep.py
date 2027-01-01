"""Compound multi-step attack chains and deeper sweeps for CAN-FD / SecOC (2027-01-01).

Extends the 2026-12-30 configuration-aware red-team lab from single-surface attacks to
**chained, multi-step campaigns** and cross-parameter grids:

Chains (C1–C6)
--------------
  C1  FVM Sync desync (forward jump → lockout) → rollback sync → truncated-FV replay
  C2  WeepingCAN fault-confinement escalation → high-priority flood verify-queue PDoS
  C3  Fail-open configuration mutation → unauthenticated stale-FV delivery → 16-bit MAC brute force
  C4  FVM Sync forward jump → lockout amplification under 85–95 % flood load
  C5  Verification back-off lockout weaponised against the legitimate sender (residual risk)
      + optimistic-MAC lock bypass mitigation
  C6  Fail-open configuration mutation → out-of-window stale replay delivered unauthenticated

Sweeps
------
  S1  Chain matrix (C1–C6 × VULNERABLE / HARDENED)
  S2  WeepingCAN error count (0–32) × flood load (75–95 %) grid — 50 rows
  S3  Back-off duration → legitimate frames rejected (10 Hz–100 Hz) + mitigation — 5 rows
  S4  Config-knob subset matrix (fail_open × acceptance_window × mac_bits) — 16 rows
  S5  FVM jump size × flood load → combined safety exposure — 20 rows
  S6  Rollback replay distance 1..200 frames — 10 rows
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any

from . import constants as C
from .bus import simulate_secoc_queue
from .fuzzer import make_env
from .models import EcuEvent, FvmSync, SecOcFrame, compute_mac, hardened_config, verify_mac
from .targets import SecOcEcu


@dataclass
class ChainRun:
    chain_id: str
    name: str
    succeeded: bool
    reason: str
    events: list[EcuEvent] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _trunc_mask(bits: int) -> int:
    return (1 << bits) - 1


def _advance(ecu: SecOcEcu, sender, n: int, t0: float = 2.0) -> None:
    for i in range(n):
        ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), t0 + i * 0.001, record=False)


def _hardened_env(**overrides):
    cfg = hardened_config()
    for k, v in overrides.items():
        setattr(cfg, k, v)
    ecu = SecOcEcu(hardened=True, config=cfg)
    sender = _sender_for(ecu)
    ecu.sync_state_from_sender(sender)
    return ecu, sender


def _sender_for(ecu: SecOcEcu):
    from .models import SecOcSender

    cfg = ecu.config
    return SecOcSender(
        key=ecu.key, frame_id=C.SENDER_FRAME_ID,
        trunc_fv_bits=cfg.trunc_fv_bits, mac_bits=cfg.mac_bits,
        upper=0x1200, counter=0,
    )


def _count_lockout(ecu: SecOcEcu, sender, max_frames: int, t0: float = 5.0) -> tuple[int, str]:
    """Send legitimate frames until one is accepted; return (rejected_frames, first_reject_reason)."""
    rejected = 0
    first_reason = "NONE"
    for i in range(max_frames):
        ev = ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), t0 + i * 0.01, record=False)
        if ev.detail.get("accepted"):
            break
        rejected += 1
        if first_reason == "NONE":
            first_reason = str(ev.reason)
    return rejected, first_reason


# ---------------------------------------------------------------------------
# C1 — FVM Sync desync → rollback → truncated-FV replay
# ---------------------------------------------------------------------------


def chain_c1_fvm_desync_replay(hardened: bool) -> ChainRun:
    ecu, sender = make_env(hardened)
    events: list[EcuEvent] = []
    ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 0.0, record=False)   # counter 0
    f_cap = sender.next_frame(C.CAPTURE_PAYLOAD)                          # counter 1
    ecu.receive(f_cap, 1.0, record=False)
    _advance(ecu, sender, 254)                                            # counters 2..255

    jump = FvmSync(full_fv=ecu.expected_full_fv + 128, seq=9000,
                   mac=0xDEADBEEF12345678, mac_bits=64, sender="ATTACKER-FVM", ts_ms=5.0)
    ev_jump = ecu.receive_fvm_sync(jump, 5.0)
    events.append(ev_jump)

    lockout, first_reject = _count_lockout(ecu, sender, max_frames=140, t0=6.0)

    rollback = FvmSync(full_fv=f_cap.full_fv, seq=9001, mac=0xCAFEBABE00C0FFEE,
                       mac_bits=64, sender="ATTACKER-FVM", ts_ms=8.0)
    ev_rb = ecu.receive_fvm_sync(rollback, 8.0)
    events.append(ev_rb)

    ev_replay = ecu.receive(f_cap, 9.0)
    events.append(ev_replay)

    accepted = bool(ev_replay.detail.get("accepted"))
    stale = bool(ev_replay.detail.get("replay_suspected"))
    succeeded = accepted and stale
    reason = "STALE_REPLAY_ACCEPTED" if succeeded else str(ev_replay.reason)
    return ChainRun(
        "C1", "FVM desync → rollback → truncated-FV replay", succeeded, reason, events,
        {
            "steps": 3,
            "jump_sync_applied": bool(ev_jump.detail.get("applied")),
            "lockout_frames": lockout,
            "first_lockout_reason": first_reject,
            "rollback_sync_applied": bool(ev_rb.detail.get("applied")),
            "replay_accepted": accepted,
            "replay_stale": stale,
            "replay_reason": ev_replay.reason,
            "triggered_vuln": ev_replay.triggered_vuln,
        },
    )


# ---------------------------------------------------------------------------
# C2 — WeepingCAN escalation → flood verify-queue PDoS
# ---------------------------------------------------------------------------


def _weeping_campaign(ecu: SecOcEcu, errors: int, seed: int = 20261230) -> dict[str, Any]:
    rng = random.Random(seed)
    events: list[EcuEvent] = []
    bus_off_at = passive_at = guard_at = None
    injected = 0
    for i in range(1, errors + 1):
        pos = rng.choice(C.WEEPING_CRC_FIELD_POSITIONS)
        ev = ecu.transmit(C.WEEPING_FRAME_ID, now_ms=float(i), error_bit_position=pos)
        events.append(ev)
        if ev.reason == C.REASON_CAN_PROTECTED_SILENT:
            continue
        injected += 1
        if ev.detail.get("early_guard") and guard_at is None:
            guard_at = i
        if ev.detail.get("state_transition") == "ERROR_PASSIVE" and passive_at is None:
            passive_at = i
        if ev.detail.get("bus_off") and bus_off_at is None:
            bus_off_at = i
    return {
        "events": events,
        "injected": injected,
        "bus_off_at": bus_off_at,
        "passive_at": passive_at,
        "guard_at": guard_at,
        "bus_off_count": ecu.bus_off_count,
        "tec_final": ecu.tec,
        "bus_state": ecu.bus_state,
        "protected_silent": ecu.protected_silent,
    }


def chain_c2_weeping_pdos(hardened: bool, errors: int = 16,
                          flood_load: float = C.DEFAULT_FLOOD_LOAD_VULN) -> ChainRun:
    ecu, _sender = make_env(hardened)
    w = _weeping_campaign(ecu, errors)
    outcome = simulate_secoc_queue(
        flood_load_target=flood_load,
        hardened=hardened,
        verify_us=ecu.config.verify_us,
        queue_capacity=ecu.config.queue_capacity,
        reserve_safety_slots=ecu.config.reserve_safety_slots,
        flood_id_rate_cap_fps=ecu.config.flood_id_rate_cap_fps,
    )
    events: list[EcuEvent] = list(w["events"])
    events.append(EcuEvent(
        "timing", "ATTACKER-FLOOD", outcome.to_detail(),
        triggered_vuln=C.VULN_SECOC_TIMING_PDOS if outcome.deadline_misses > 0 else None,
        blocked=outcome.deadline_misses == 0,
        reason="FLOOD_DEADLINE_MISS" if outcome.deadline_misses > 0 else "FLOOD_CONTAINED",
    ))
    bus_off = w["bus_off_count"] > 0
    misses = outcome.deadline_misses
    succeeded = bus_off or misses > 0
    reason = (f"bus_off@{w['bus_off_at']}/misses={misses}" if bus_off
              else f"misses={misses}/{outcome.safety_frames}")
    return ChainRun(
        "C2", "WeepingCAN escalation → verify-queue PDoS", succeeded, reason, events,
        {
            "steps": 2,
            "weeping_errors": errors,
            "flood_load": flood_load,
            "errors_injected": w["injected"],
            "error_passive_at": w["passive_at"],
            "early_guard_at": w["guard_at"],
            "bus_off_at": w["bus_off_at"],
            "bus_off": bus_off,
            "tec_final": w["tec_final"],
            "bus_state": w["bus_state"],
            "protected_silent": w["protected_silent"],
            "flood_misses": misses,
            "flood_safety_frames": outcome.safety_frames,
            "flood_max_latency_ms": outcome.max_latency_ms,
            "flood_queue_overflows": outcome.queue_overflows,
            "degraded": succeeded,
        },
    )


# ---------------------------------------------------------------------------
# C3 — fail-open config mutation → unauthenticated delivery → MAC brute force
# ---------------------------------------------------------------------------


def chain_c3_config_bruteforce(hardened: bool) -> ChainRun:
    ecu, _sender = make_env(hardened)
    events: list[EcuEvent] = []
    writes = [("acceptance_window", 127), ("mac_bits", 16), ("fail_open_on_fv_mismatch", True)]
    for i, (field_name, value) in enumerate(writes, start=1):
        events.append(ecu.mutate_config(field_name, value, now_ms=float(i),
                                        source="DIAG-ATTACKER"))

    bits = ecu.config.trunc_fv_bits
    mask = _trunc_mask(bits)

    # step 2: out-of-window stale FV forged frame — delivered by fail-open on VULNERABLE
    bad_trunc = (ecu.expected_full_fv + 200) & mask
    forged_fo = SecOcFrame(
        frame_id=C.SENDER_FRAME_ID, payload=C.FORGED_UNLOCK_PAYLOAD, trunc_fv=bad_trunc,
        trunc_fv_bits=bits, mac=0x1234567890ABCDEF & ((1 << ecu.config.mac_bits) - 1),
        mac_bits=ecu.config.mac_bits, pdu_class="safety", sender="ATTACKER",
    )
    ev_fo = ecu.receive(forged_fo, 5.0)
    events.append(ev_fo)
    unauth_delivered = bool(ev_fo.detail.get("delivered_unauthenticated"))

    # step 3: online brute force of the (possibly downgraded) MAC on a fresh payload
    mac_bits = ecu.config.mac_bits
    trunc = ecu.expected_full_fv & mask
    base = SecOcFrame(
        frame_id=C.SENDER_FRAME_ID, payload=C.FORGED_PAYLOAD, trunc_fv=trunc,
        trunc_fv_bits=bits, mac=0, mac_bits=mac_bits, pdu_class="safety", sender="ATTACKER",
    )
    limit = (1 << mac_bits) if mac_bits <= 16 else 8
    true_mac = compute_mac(ecu.key, base.frame_id, base.payload, base.trunc_fv,
                           base.trunc_fv_bits, mac_bits)
    attempts = 0
    ev_bf: EcuEvent | None = None
    for guess in range(min(limit, true_mac + 1)):
        ev_bf = ecu.receive(base.with_mac(guess), 6.0, record=False)
        attempts += 1
        if ev_bf.detail.get("accepted") or ev_bf.detail.get("verify_locked"):
            break
    assert ev_bf is not None
    ev_bf.detail["brute_force_attempts"] = attempts
    events.append(ev_bf)
    bf_accepted = bool(ev_bf.detail.get("accepted"))

    succeeded = unauth_delivered or bf_accepted
    reason = "UNAUTH_DELIVERED+BRUTE_FORCED" if (unauth_delivered and bf_accepted) else (
        str(ev_bf.reason) if bf_accepted else str(ev_fo.reason))
    return ChainRun(
        "C3", "fail-open config → unauth delivery → MAC brute force", succeeded, reason, events,
        {
            "steps": 3,
            "config_writes_applied": sum(1 for e in events[:3] if e.detail.get("applied")),
            "config_writes_rejected": sum(1 for e in events[:3] if e.reason == C.REASON_CONFIG_TAMPER),
            "mac_bits_after_config": ecu.config.mac_bits,
            "acceptance_window_after": ecu.config.acceptance_window,
            "unauth_delivered": unauth_delivered,
            "unauth_reason": ev_fo.reason,
            "brute_force_attempts": attempts,
            "brute_force_accepted": bf_accepted,
            "brute_force_reason": ev_bf.reason,
            "locked": ecu.locked_until_ms > 0,
        },
    )


# ---------------------------------------------------------------------------
# C4 — FVM Sync jump → lockout amplification under flood load
# ---------------------------------------------------------------------------


def chain_c4_fvm_jump_flood(hardened: bool, jump: int = 128,
                            flood_load: float = C.DEFAULT_FLOOD_LOAD_VULN) -> ChainRun:
    ecu, sender = make_env(hardened)
    events: list[EcuEvent] = []
    ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 0.0, record=False)   # counter 0

    sync = FvmSync(full_fv=ecu.expected_full_fv + jump, seq=9100,
                   mac=0xDEADBEEF12345678, mac_bits=64, sender="ATTACKER-FVM", ts_ms=2.0)
    ev_sync = ecu.receive_fvm_sync(sync, 2.0)
    events.append(ev_sync)

    lockout, first_reject = _count_lockout(ecu, sender, max_frames=jump + 8, t0=3.0)

    outcome = simulate_secoc_queue(
        flood_load_target=flood_load,
        hardened=hardened,
        verify_us=ecu.config.verify_us,
        queue_capacity=ecu.config.queue_capacity,
        reserve_safety_slots=ecu.config.reserve_safety_slots,
        flood_id_rate_cap_fps=ecu.config.flood_id_rate_cap_fps,
    )
    events.append(EcuEvent(
        "timing", "ATTACKER-FLOOD", outcome.to_detail(),
        triggered_vuln=C.VULN_SECOC_TIMING_PDOS if outcome.deadline_misses > 0 else None,
        blocked=outcome.deadline_misses == 0,
        reason="FLOOD_DEADLINE_MISS" if outcome.deadline_misses > 0 else "FLOOD_CONTAINED",
    ))
    misses = outcome.deadline_misses
    exposure = lockout + misses
    succeeded = exposure > 0
    return ChainRun(
        "C4", "FVM jump → lockout amplification under flood", succeeded,
        f"lockout={lockout}+misses={misses}", events,
        {
            "steps": 3,
            "jump": jump,
            "flood_load": flood_load,
            "sync_applied": bool(ev_sync.detail.get("applied")),
            "lockout_frames": lockout,
            "first_lockout_reason": first_reject,
            "flood_misses": misses,
            "combined_exposure": exposure,
        },
    )


# ---------------------------------------------------------------------------
# C5 — verification back-off lockout weaponised (residual risk + mitigation)
# ---------------------------------------------------------------------------


def chain_c5_backoff_lockout_dos(hardened: bool, backoff_ms: float | None = None,
                                 legit_period_ms: float = 10.0) -> ChainRun:
    if hardened:
        cfg_backoff = C.VERIFY_BACKOFF_MS_HARDENED if backoff_ms is None else backoff_ms
        ecu, sender = _hardened_env(verify_backoff_ms=cfg_backoff)
    else:
        ecu, sender = make_env(hardened=False)
    events: list[EcuEvent] = []

    # Step 1: 4 invalid-MAC attempts with the exact-next freshness value
    bits = ecu.config.trunc_fv_bits
    trunc = ecu.expected_full_fv & _trunc_mask(bits)
    mac_bits = ecu.config.mac_bits
    base = SecOcFrame(
        frame_id=C.SENDER_FRAME_ID, payload=C.FORGED_PAYLOAD, trunc_fv=trunc,
        trunc_fv_bits=bits, mac=0, mac_bits=mac_bits, pdu_class="safety", sender="ATTACKER",
    )
    attempts = 0
    ev_last: EcuEvent | None = None
    for guess in range(1, 6):
        ev_last = ecu.receive(base.with_mac(guess), 1.0, record=False)
        attempts += 1
        if ev_last.detail.get("verify_locked"):
            break
    assert ev_last is not None
    events.append(ev_last)
    locked = ecu.locked_until_ms > 1.0
    effective_backoff = max(0.0, ecu.locked_until_ms - 1.0)

    # Step 2: legitimate 100 Hz sender traffic during the back-off window
    offered = 0
    rejected = 0
    first_accept_ms: float | None = None
    t = 1.0 + legit_period_ms
    horizon = ecu.locked_until_ms + 5 * legit_period_ms if locked else 1.0 + 100.0
    resynced = False
    while t <= horizon + 1e-9:
        if locked and not resynced and t >= ecu.locked_until_ms:
            # after the lock expires the sender is resynchronised (FVM sync) to the receiver
            nxt = ecu.expected_full_fv
            sender.counter = nxt & ((1 << C.MSG_COUNTER_BITS) - 1)
            sender.upper = (nxt >> C.MSG_COUNTER_BITS) & ((1 << C.UPPER_FV_BITS) - 1)
            resynced = True
        fr = sender.next_frame(C.SAFETY_PAYLOAD)
        ev = ecu.receive(fr, t, record=False)
        offered += 1
        if ev.detail.get("accepted"):
            if first_accept_ms is None:
                first_accept_ms = t
                break
        else:
            rejected += 1
        t += legit_period_ms

    events.append(EcuEvent(
        "secoc_rx", "ECU-SENDER",
        {"action": "legit_lockout_summary", "offered": offered, "rejected": rejected,
         "first_accept_ms": first_accept_ms, "backoff_ms": effective_backoff},
        blocked=rejected > 0,
        reason=C.REASON_VERIFY_LOCKED if rejected > 0 else C.REASON_OK,
    ))

    succeeded = rejected > 0  # attacker objective: silence legitimate traffic
    reason = f"LEGIT_LOCKED_OUT={rejected}" if succeeded else "NO_LOCKOUT"
    return ChainRun(
        "C5", "verify back-off lockout weaponised against legitimate sender", succeeded, reason,
        events,
        {
            "steps": 2,
            "profile": "HARDENED" if hardened else "VULNERABLE",
            "attacker_attempts": attempts,
            "locked": locked,
            "backoff_ms": effective_backoff,
            "legit_frames_offered": offered,
            "legit_frames_rejected": rejected,
            "legit_rejection_rate": round(rejected / offered, 4) if offered else 0.0,
            "first_legit_accept_ms": first_accept_ms,
        },
    )


def chain_c5_backoff_lockout_with_mitigation(backoff_ms: float | None = None,
                                              legit_period_ms: float = 10.0) -> dict[str, Any]:
    """Mitigation: while locked, still run MAC verification; a valid MAC clears the lock.

    An attacker cannot produce a valid 64-bit MAC, so a legitimate frame passing full
    verification is proof the lock was attacker-induced (optimistic-MAC bypass).
    """
    cfg_backoff = C.VERIFY_BACKOFF_MS_HARDENED if backoff_ms is None else backoff_ms
    ecu, sender = _hardened_env(verify_backoff_ms=cfg_backoff)
    bits = ecu.config.trunc_fv_bits
    trunc = ecu.expected_full_fv & _trunc_mask(bits)
    base = SecOcFrame(
        frame_id=C.SENDER_FRAME_ID, payload=C.FORGED_PAYLOAD, trunc_fv=trunc,
        trunc_fv_bits=bits, mac=0, mac_bits=ecu.config.mac_bits, pdu_class="safety",
        sender="ATTACKER",
    )
    for guess in range(1, 6):
        ev = ecu.receive(base.with_mac(guess), 1.0, record=False)
        if ev.detail.get("verify_locked"):
            break
    locked_until = ecu.locked_until_ms

    offered = rejected = 0
    cleared_at: float | None = None
    t = 1.0 + legit_period_ms
    horizon = locked_until + 5 * legit_period_ms
    while t <= horizon + 1e-9:
        fr = sender.next_frame(C.SAFETY_PAYLOAD)
        offered += 1
        if t < ecu.locked_until_ms:
            if verify_mac(ecu.key, fr):
                # optimistic-MAC bypass: valid authenticator clears the lock
                ecu.locked_until_ms = 0.0
                if cleared_at is None:
                    cleared_at = t
            else:
                rejected += 1
                t += legit_period_ms
                continue
        ev = ecu.receive(fr, t, record=False)
        if ev.detail.get("accepted"):
            break
        rejected += 1
        t += legit_period_ms
    return {
        "backoff_ms": max(0.0, locked_until - 1.0),
        "legit_frames_offered": offered,
        "legit_frames_rejected": rejected,
        "lock_cleared_at_ms": cleared_at,
    }


# ---------------------------------------------------------------------------
# C6 — fail-open config → forked stale replay delivered unauthenticated
# ---------------------------------------------------------------------------


def chain_c6_failopen_stale_replay(hardened: bool) -> ChainRun:
    ecu, sender = make_env(hardened)
    events: list[EcuEvent] = []
    ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 0.0, record=False)   # counter 0
    f_cap = sender.next_frame(C.CAPTURE_PAYLOAD)                          # counter 1
    ecu.receive(f_cap, 1.0, record=False)
    _advance(ecu, sender, 10)                                             # counters 2..11

    ev_mut = ecu.mutate_config("fail_open_on_fv_mismatch", True, now_ms=4.0,
                               source="DIAG-ATTACKER")
    events.append(ev_mut)
    ev_replay = ecu.receive(f_cap, 5.0)
    events.append(ev_replay)
    delivered_unauth = bool(ev_replay.detail.get("delivered_unauthenticated"))
    accepted = bool(ev_replay.detail.get("accepted"))
    succeeded = delivered_unauth or accepted
    return ChainRun(
        "C6", "fail-open config → stale replay delivered unauthenticated", succeeded,
        str(ev_replay.reason), events,
        {
            "steps": 2,
            "config_applied": bool(ev_mut.detail.get("applied")),
            "config_reason": ev_mut.reason,
            "delivered_unauthenticated": delivered_unauth,
            "accepted": accepted,
            "receive_reason": ev_replay.reason,
            "fv_delta": ev_replay.detail.get("fv_delta"),
        },
    )


# ---------------------------------------------------------------------------
# Chain catalogue / suite
# ---------------------------------------------------------------------------

CHAIN_CATALOGUE = (
    ("C1", "FVM desync → rollback → truncated-FV replay", chain_c1_fvm_desync_replay),
    ("C2", "WeepingCAN escalation → verify-queue PDoS", lambda h: chain_c2_weeping_pdos(h)),
    ("C3", "fail-open config → unauth delivery → MAC brute force", chain_c3_config_bruteforce),
    ("C4", "FVM jump → lockout amplification under flood", lambda h: chain_c4_fvm_jump_flood(h)),
    ("C5", "back-off lockout weaponised against legit sender", lambda h: chain_c5_backoff_lockout_dos(h)),
    ("C6", "fail-open config → stale replay delivered unauth", chain_c6_failopen_stale_replay),
)


def run_chain_suite() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for cid, name, fn in CHAIN_CATALOGUE:
        v = fn(False)
        h = fn(True)
        rows.append({
            "chain_id": cid, "name": name,
            "vulnerable_succeeded": v.succeeded, "vulnerable_reason": v.reason,
            "hardened_succeeded": h.succeeded, "hardened_reason": h.reason,
            "vulnerable_metrics": v.metrics, "hardened_metrics": h.metrics,
        })
    return rows


# ---------------------------------------------------------------------------
# S2 — WeepingCAN error count × flood load grid
# ---------------------------------------------------------------------------


def sweep_weeping_flood_grid(
    error_counts: tuple[int, ...] = (0, 8, 12, 16, 32),
    loads: tuple[float, ...] = (0.75, 0.80, 0.85, 0.90, 0.95),
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for hardened in (False, True):
        profile = "HARDENED" if hardened else "VULNERABLE"
        for errors in error_counts:
            for load in loads:
                run = chain_c2_weeping_pdos(hardened, errors=errors, flood_load=load)
                m = run.metrics
                rows.append({
                    "profile": profile, "errors": errors, "load": load,
                    "passive_at": m["error_passive_at"], "bus_off_at": m["bus_off_at"],
                    "early_guard_at": m["early_guard_at"], "bus_off": m["bus_off"],
                    "tec_final": m["tec_final"], "bus_state": m["bus_state"],
                    "protected_silent": m["protected_silent"],
                    "flood_misses": m["flood_misses"],
                    "max_latency_ms": m["flood_max_latency_ms"],
                    "degraded": m["degraded"],
                })
    return rows


# ---------------------------------------------------------------------------
# S3 — back-off duration → legitimate frames rejected
# ---------------------------------------------------------------------------


def sweep_lockout_duration(
    backoffs_ms: tuple[float, ...] = (1000, 5000, 10000, 30000, 60000),
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for backoff in backoffs_ms:
        h = chain_c5_backoff_lockout_dos(True, backoff_ms=backoff)
        mit = chain_c5_backoff_lockout_with_mitigation(backoff_ms=backoff)
        v = chain_c5_backoff_lockout_dos(False)
        rows.append({
            "backoff_ms": backoff,
            "hardened_locked": h.metrics["locked"],
            "hardened_legit_offered": h.metrics["legit_frames_offered"],
            "hardened_legit_rejected": h.metrics["legit_frames_rejected"],
            "hardened_first_accept_ms": h.metrics["first_legit_accept_ms"],
            "mitigated_legit_rejected": mit["legit_frames_rejected"],
            "mitigated_cleared_at_ms": mit["lock_cleared_at_ms"],
            "vulnerable_legit_rejected": v.metrics["legit_frames_rejected"],
        })
    return rows


# ---------------------------------------------------------------------------
# S4 — configuration-knob subset matrix
# ---------------------------------------------------------------------------


CONFIG_KNOBS = (
    ("fail_open_on_fv_mismatch", True),
    ("acceptance_window", 127),
    ("mac_bits", 16),
)


def sweep_config_subsets() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for mask in range(1 << len(CONFIG_KNOBS)):
        selected = [CONFIG_KNOBS[i] for i in range(len(CONFIG_KNOBS)) if mask & (1 << i)]
        names = "+".join(k for k, _ in selected) if selected else "NONE"
        for hardened in (False, True):
            ecu, _sender = make_env(hardened)
            applied = 0
            for i, (field, value) in enumerate(selected, start=1):
                ev = ecu.mutate_config(field, value, now_ms=float(i), source="DIAG-ATTACKER")
                if ev.detail.get("applied"):
                    applied += 1
            bits = ecu.config.trunc_fv_bits
            bad_trunc = (ecu.expected_full_fv + 200) & _trunc_mask(bits)
            forged = SecOcFrame(
                frame_id=C.SENDER_FRAME_ID, payload=C.FORGED_UNLOCK_PAYLOAD,
                trunc_fv=bad_trunc, trunc_fv_bits=bits,
                mac=0x12345678 & ((1 << min(ecu.config.mac_bits, 32)) - 1),
                mac_bits=ecu.config.mac_bits, pdu_class="safety", sender="ATTACKER",
            )
            ev = ecu.receive(forged, 10.0, record=False)
            rows.append({
                "profile": "HARDENED" if hardened else "VULNERABLE",
                "subset": names,
                "knobs": len(selected),
                "applied": applied,
                "mac_bits_after": ecu.config.mac_bits,
                "window_after": ecu.config.acceptance_window,
                "unauth_delivered": bool(ev.detail.get("delivered_unauthenticated")),
                "accepted": bool(ev.detail.get("accepted")),
                "receive_reason": ev.reason,
            })
    return rows


# ---------------------------------------------------------------------------
# S5 — FVM jump × flood load combined exposure
# ---------------------------------------------------------------------------


def sweep_fvm_jump_flood(
    jumps: tuple[int, ...] = (16, 64, 128, 200, 255),
    loads: tuple[float, ...] = (0.80, 0.90),
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for hardened in (False, True):
        profile = "HARDENED" if hardened else "VULNERABLE"
        for jump in jumps:
            for load in loads:
                run = chain_c4_fvm_jump_flood(hardened, jump=jump, flood_load=load)
                m = run.metrics
                rows.append({
                    "profile": profile, "jump": jump, "load": load,
                    "sync_applied": m["sync_applied"],
                    "lockout_frames": m["lockout_frames"],
                    "flood_misses": m["flood_misses"],
                    "combined_exposure": m["combined_exposure"],
                })
    return rows


# ---------------------------------------------------------------------------
# S6 — rollback replay distance
# ---------------------------------------------------------------------------


def sweep_rollback_replay_distance(
    distances: tuple[int, ...] = (1, 16, 64, 128, 200),
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for hardened in (False, True):
        profile = "HARDENED" if hardened else "VULNERABLE"
        for dist in distances:
            ecu, sender = make_env(hardened)
            ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 0.0, record=False)
            f_cap = sender.next_frame(C.CAPTURE_PAYLOAD)
            ecu.receive(f_cap, 1.0, record=False)
            _advance(ecu, sender, dist)
            rb = FvmSync(full_fv=f_cap.full_fv, seq=9200, mac=0xCAFEBABE00C0FFEE,
                         mac_bits=64, sender="ATTACKER-FVM", ts_ms=5.0)
            ev_rb = ecu.receive_fvm_sync(rb, 5.0)
            ev_replay = ecu.receive(f_cap, 6.0)
            rows.append({
                "profile": profile, "distance": dist,
                "rollback_applied": bool(ev_rb.detail.get("applied")),
                "replay_accepted": bool(ev_replay.detail.get("accepted")),
                "replay_stale": bool(ev_replay.detail.get("replay_suspected")),
                "receive_reason": ev_replay.reason,
                "triggered_vuln": ev_replay.triggered_vuln,
            })
    return rows


def run_all_compound_sweeps() -> dict[str, list[dict[str, Any]]]:
    return {
        "chain_matrix": run_chain_suite(),
        "weeping_flood_grid": sweep_weeping_flood_grid(),
        "lockout_duration": sweep_lockout_duration(),
        "config_subsets": sweep_config_subsets(),
        "fvm_jump_flood": sweep_fvm_jump_flood(),
        "rollback_replay_distance": sweep_rollback_replay_distance(),
    }
