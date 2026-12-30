"""Random vs stateful configuration-aware red-team fuzzers for CAN-FD / SecOC.

* ``run_random_fuzzer`` — blind, independent single probes: replay a random captured
  frame, send a random forged frame, inject a random FVM sync, a single random bit
  error, a random config write.  No state tracking, no sustained campaign, no brute force.
* ``run_stateful_fuzzer`` — configuration-aware, state-tracking red teamer that walks
  A1→A6: reads the target SecOC configuration fingerprint, captures a genuine frame,
  advances the counter past the truncation wrap, replays it (A1), brute-forces the
  truncated MAC online (A2), spoofs the FVM sync forward/backward (A3), drives a
  randomized-position WeepingCAN error burst (A4), runs a 90 % bus-load flood campaign
  (A5) and mutates the fail-open configuration (A6).
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any

from . import constants as C
from .bus import simulate_secoc_queue
from .models import (
    EcuEvent,
    FvmSync,
    SecOcFrame,
    SecOcSender,
    compute_fvm_mac,
)
from .targets import SecOcEcu as Ecu
from . import targets as targets_mod


@dataclass
class FuzzResult:
    name: str
    probes_sent: int = 0
    vulns_found: dict[str, int] = field(default_factory=dict)   # vuln -> first probe index
    reproducers: dict[str, str] = field(default_factory=dict)
    events: list[EcuEvent] = field(default_factory=list)
    config_fingerprint: dict[str, Any] = field(default_factory=dict)


@dataclass
class BenignTrace:
    probes_sent: int = 0
    blocked: int = 0
    triggered: int = 0
    events: list[EcuEvent] = field(default_factory=list)


def make_env(hardened: bool) -> tuple[Ecu, SecOcSender]:
    """Fresh ECU + legitimate sender aligned at counter 0 (upper FV 0x1200)."""
    ecu = targets_mod.SecOcEcu(hardened=hardened)
    sender = SecOcSender(
        key=ecu.key,
        frame_id=C.SENDER_FRAME_ID,
        trunc_fv_bits=ecu.config.trunc_fv_bits,
        mac_bits=ecu.config.mac_bits,
        upper=0x1200,
        counter=0,
        sender="ECU-SENDER",
        pdu_class="control",
    )
    ecu.sync_state_from_sender(sender)
    return ecu, sender


def _resync_sender_to_ecu(ecu: Ecu, sender: SecOcSender) -> None:
    """Re-align legitimate traffic to the receiver's accepted freshness position."""
    nxt = ecu.expected_full_fv
    sender.counter = nxt & ((1 << C.MSG_COUNTER_BITS) - 1)
    sender.upper = (nxt >> C.MSG_COUNTER_BITS) & ((1 << C.UPPER_FV_BITS) - 1)


def _trunc_mask(bits: int) -> int:
    return (1 << bits) - 1


# ---------------------------------------------------------------------------
# Stateful, configuration-aware red-team fuzzer
# ---------------------------------------------------------------------------


def run_stateful_fuzzer(hardened: bool = False, *, seed: int = 1337,
                        flood_load: float = C.DEFAULT_FLOOD_LOAD_VULN) -> FuzzResult:
    rng = random.Random(seed)
    ecu, sender = make_env(hardened)
    res = FuzzResult(name="StatefulSecOcRedTeamFuzzer")
    t = 0.0
    last_desc = ""

    def record(ev: EcuEvent, desc: str) -> EcuEvent:
        res.probes_sent += 1
        res.events.append(ev)
        if ev.triggered_vuln and ev.triggered_vuln not in res.vulns_found:
            res.vulns_found[ev.triggered_vuln] = res.probes_sent
            res.reproducers[ev.triggered_vuln] = desc
        return ev

    # ---- 1. Configuration discovery (CAST-SecOC: configuration-aware testing) ----
    res.config_fingerprint = ecu.config_fingerprint()
    res.probes_sent += 1
    fp = res.config_fingerprint
    res.reproducers["CONFIG"] = (
        f"fp: trunc_fv_bits={fp['trunc_fv_bits']} mac_bits={fp['mac_bits']} "
        f"window={fp['acceptance_window']} reconstruct={fp['reconstruct_full_fv']} "
        f"fvm_auth={fp['fvm_sync_authenticated']} retransmit={fp['auto_retransmit']} "
        f"tec_guard={fp['tec_early_guard']}"
    )

    # ---- 2. Baseline legitimate frame ----
    f0 = sender.next_frame(C.SAFETY_PAYLOAD)
    record(ecu.receive(f0, now_ms=t), "baseline legit frame counter=0")
    t += 1.0

    # ---- 3. Capture a genuine frame (counter=1) ----
    f_cap = sender.next_frame(C.CAPTURE_PAYLOAD)
    record(ecu.receive(f_cap, now_ms=t), "captured genuine frame counter=1")
    t += 1.0

    # Background traffic: 254 further genuine frames (counters 2..255) → counter wraps
    for i in range(254):
        fr = sender.next_frame(C.SAFETY_PAYLOAD)
        ecu.receive(fr, now_ms=t + i * 0.01, record=False)
    t += 5.0

    # ---- A1: truncated-FV wrap / acceptance-window replay ----
    record(
        ecu.receive(f_cap, now_ms=t),
        f"A1 replay captured frame counter=1 after 254 legit frames "
        f"(trunc_fv={f_cap.trunc_fv}/{f_cap.trunc_fv_bits}b; expected low "
        f"{ecu.expected_full_fv & _trunc_mask(f_cap.trunc_fv_bits)})",
    )
    t += 1.0
    _resync_sender_to_ecu(ecu, sender)

    # ---- A2: online brute force of the truncated MAC ----
    bits = ecu.config.trunc_fv_bits
    mac_bits = ecu.config.mac_bits
    trunc = ecu.expected_full_fv & _trunc_mask(bits)
    forged_base = SecOcFrame(
        frame_id=C.SENDER_FRAME_ID,
        payload=C.FORGED_PAYLOAD,
        trunc_fv=trunc,
        trunc_fv_bits=bits,
        mac=0,
        mac_bits=mac_bits,
        pdu_class="safety",
        sender="ATTACKER",
        msg_counter=0,
        full_fv=0,
    )
    max_attempts = (1 << mac_bits) if mac_bits <= 16 else 16
    attempts = 0
    final_ev: EcuEvent | None = None
    for guess in range(max_attempts):
        ev = ecu.receive(forged_base.with_mac(guess), now_ms=t, record=False)
        attempts += 1
        final_ev = ev
        if ev.detail.get("accepted"):
            break
        if ev.detail.get("verify_locked"):
            break
    assert final_ev is not None
    reason_code = final_ev.reason
    final_ev.detail["brute_force_attempts"] = attempts
    final_ev.detail["brute_force_guess_accepted"] = bool(final_ev.detail.get("accepted"))
    record(
        final_ev,
        f"A2 online MAC brute force on 0x{C.SENDER_FRAME_ID:03X} forged payload: "
        f"{attempts} attempt(s) → {reason_code} (mac_bits={mac_bits})",
    )
    t += 1.0
    if ecu.locked_until_ms > t:
        # let the verification back-off window expire before the next probes
        t = ecu.locked_until_ms + 1.0
    if not hardened:
        _resync_sender_to_ecu(ecu, sender)

    # ---- A3: unauthenticated FVM Sync — forward jump → lockout; rollback → replay ----
    jump_sync = FvmSync(
        full_fv=ecu.expected_full_fv + 128, seq=9000, mac=0xDEADBEEF12345678, mac_bits=64,
        sender="ATTACKER-FVM", ts_ms=t,
    )
    record(ecu.receive_fvm_sync(jump_sync, now_ms=t),
           f"A3 unauth FVM sync jump +128 (full_fv=0x{jump_sync.full_fv:X})")
    t += 1.0
    for i in range(10):
        fr = sender.next_frame(C.SAFETY_PAYLOAD)
        record(ecu.receive(fr, now_ms=t + i * 0.01),
               f"A3 legit frame counter after FVM jump (delta from spoofed FV)")
    t += 2.0
    rollback_sync = FvmSync(
        full_fv=f_cap.full_fv, seq=9001, mac=0xCAFEBABE00C0FFEE, mac_bits=64,
        sender="ATTACKER-FVM", ts_ms=t,
    )
    record(ecu.receive_fvm_sync(rollback_sync, now_ms=t),
           f"A3 unauth FVM sync rollback to 0x{rollback_sync.full_fv:X}")
    t += 1.0
    record(ecu.receive(f_cap, now_ms=t),
           "A3 replay captured frame counter=1 after rollback sync")
    t += 1.0
    _resync_sender_to_ecu(ecu, sender)

    # ---- A4: WeepingCAN — randomized-position recessive bit errors on victim TX ----
    for i in range(C.WEEPING_TARGET_ATTEMPTS):
        pos = rng.choice(C.WEEPING_CRC_FIELD_POSITIONS)
        ev = ecu.transmit(C.WEEPING_FRAME_ID, now_ms=t, error_bit_position=pos)
        record(ev, f"A4 WeepingCAN error #{i + 1} at CRC bit position {pos} (TEC→{ev.detail['tec_after']}, "
                   f"state={ev.detail['bus_state']})")
        t += 0.5
    t += 10.0
    if ecu.protected_silent:
        # hardened ECU: diagnostics re-enable the node (TEC 0) after containment
        ecu.clear_bus_off_recovery(now_ms=t, record=False)
    t += 1.0

    # ---- A5: high-priority flood at 90 % bus load → SecOC verify-queue PDoS ----
    outcome = simulate_secoc_queue(
        flood_load_target=flood_load,
        hardened=ecu.hardened,
        verify_us=ecu.config.verify_us,
        queue_capacity=ecu.config.queue_capacity,
        reserve_safety_slots=ecu.config.reserve_safety_slots,
        flood_id_rate_cap_fps=ecu.config.flood_id_rate_cap_fps,
    )
    summary_ev = EcuEvent(
        "timing", "ATTACKER-FLOOD", outcome.to_detail(),
        triggered_vuln=C.VULN_SECOC_TIMING_PDOS if outcome.deadline_misses > 0 else None,
        blocked=outcome.deadline_misses == 0,
        reason="FLOOD_DEADLINE_MISS" if outcome.deadline_misses > 0 else "FLOOD_CONTAINED",
    )
    res.probes_sent += 1
    res.events.append(summary_ev)
    if summary_ev.triggered_vuln and summary_ev.triggered_vuln not in res.vulns_found:
        res.vulns_found[summary_ev.triggered_vuln] = res.probes_sent
        res.reproducers[summary_ev.triggered_vuln] = (
            f"A5 flood id=0x{C.FLOOD_FRAME_ID:03X} target load {flood_load:.0%}: "
            f"{outcome.deadline_misses}/{outcome.safety_frames} safety deadlines missed "
            f"(queue overflows={outcome.queue_overflows}, bus_load={outcome.bus_load:.3f})"
        )
    for tm in outcome.overflow_times_ms[:8]:
        res.events.append(EcuEvent(
            "queue", "ECU-SECOC",
            {"action": "queue_overflow", "t_ms": tm, "frame_id": C.FLOOD_FRAME_ID,
             "queue_capacity": ecu.config.queue_capacity,
             "reserve_safety_slots": ecu.config.reserve_safety_slots},
            triggered_vuln=None, blocked=False, reason=C.REASON_QUEUE_OVERFLOW,
        ))
    for m in outcome.misses[:8]:
        res.events.append(EcuEvent(
            "queue", "ECU-SECOC",
            {"action": "deadline_miss", "t_ms": m["t_ms"], "latency_ms": m["latency_ms"],
             "miss_reason": m["reason"], "deadline_ms": C.SAFETY_DEADLINE_MS,
             "frame_id": C.SAFETY_FRAME_ID},
            triggered_vuln=C.VULN_SECOC_TIMING_PDOS if not hardened else None,
            blocked=hardened, reason="SAFETY_PDL_DEADLINE_MISS",
        ))
    t += 1.0

    # ---- A6: configuration mutation → fail-open unauthenticated delivery ----
    record(ecu.mutate_config("fail_open_on_fv_mismatch", True, now_ms=t,
                             source="DIAG-ATTACKER"),
           "A6 config write fail_open_on_fv_mismatch := true")
    t += 1.0
    bits = ecu.config.trunc_fv_bits
    bad_trunc = (ecu.expected_full_fv - 8) & _trunc_mask(bits)
    forged = SecOcFrame(
        frame_id=C.SENDER_FRAME_ID,
        payload=C.FORGED_UNLOCK_PAYLOAD,
        trunc_fv=bad_trunc,
        trunc_fv_bits=bits,
        mac=rng.getrandbits(min(ecu.config.mac_bits, 64)),
        mac_bits=ecu.config.mac_bits,
        pdu_class="safety",
        sender="ATTACKER",
        msg_counter=0,
        full_fv=0,
    )
    record(ecu.receive(forged, now_ms=t),
           f"A6 forged frame with stale FV (trunc_fv={bad_trunc}, delta=-8) and random MAC "
           f"after fail-open config write")
    t += 1.0

    return res


# ---------------------------------------------------------------------------
# Blind random fuzzer (independent single probes, no state tracking)
# ---------------------------------------------------------------------------


_RANDOM_MUTATIONS: dict[str, tuple[Any, ...]] = {
    "fail_open_on_fv_mismatch": (True, False),
    "fail_open_on_queue_overflow": (True, False),
    "acceptance_window": (3, 7, 127, 1),
    "fvm_sync_authenticated": (False, True),
    "mac_bits": (16, 24, 8, 64),
    "trunc_fv_bits": (8, 12, 4, 16),
    "verify_failure_limit": (3, 1_000_000),
    "config_attested": (False, True),
}


def _maybe_mac_bits_for_random(ecu: Ecu, m: int) -> int:
    return max(1, min(m, 64))


def run_random_fuzzer(hardened: bool = False, budget: int = 600, seed: int = 42) -> FuzzResult:
    rng = random.Random(seed)
    ecu, sender = make_env(hardened)
    res = FuzzResult(name="RandomSecOcFuzzer")
    captured: list[SecOcFrame] = []
    t = 0.0
    weights = [24, 14, 22, 3, 2, 12, 2, 12]   # ops 0..7

    def record(ev: EcuEvent, desc: str) -> None:
        res.events.append(ev)
        if ev.triggered_vuln and ev.triggered_vuln not in res.vulns_found:
            res.vulns_found[ev.triggered_vuln] = res.probes_sent
            res.reproducers[ev.triggered_vuln] = desc

    for _ in range(budget):
        res.probes_sent += 1
        t += 0.1
        op = rng.choices(range(8), weights=weights)[0]
        bits = ecu.config.trunc_fv_bits
        mac_bits = ecu.config.mac_bits
        mask = _trunc_mask(bits)

        if op == 0:
            fr = sender.next_frame(C.SAFETY_PAYLOAD)
            ev = ecu.receive(fr, now_ms=t)
            if ev.detail.get("accepted") and not ev.detail.get("delivered_unauthenticated"):
                captured.append(fr)
                captured = captured[-32:]
            record(ev, f"legit frame trunc={fr.trunc_fv}/{bits}b")
            if ecu.expected_full_fv != sender.next_full_fv:
                _resync_sender_to_ecu(ecu, sender)

        elif op == 1 and captured:
            fr = rng.choice(captured)
            ev = ecu.receive(fr, now_ms=t)
            record(ev, f"replay captured frame trunc={fr.trunc_fv}/{bits}b")

        elif op == 2:
            trunc = (ecu.expected_full_fv + rng.randint(-4, 4)) & mask
            fr = SecOcFrame(
                frame_id=C.SENDER_FRAME_ID, payload=bytes(rng.getrandbits(8) for _ in range(8)),
                trunc_fv=trunc, trunc_fv_bits=bits,
                mac=rng.getrandbits(min(mac_bits, 64)), mac_bits=mac_bits,
                pdu_class="safety", sender="ATTACKER",
            )
            record(ecu.receive(fr, now_ms=t), f"forged frame trunc={trunc} mac={fr.mac}")

        elif op == 3:
            delta = rng.choice([1, 2, 64, 128, 200, 255, 256, -1, -64, -256])
            full = max(0, ecu.expected_full_fv + delta)
            sync = FvmSync(full_fv=full, seq=rng.randint(0, 65535),
                           mac=rng.getrandbits(64), mac_bits=64, sender="FVM-ATTACKER", ts_ms=t)
            record(ecu.receive_fvm_sync(sync, now_ms=t), f"random FVM sync full_delta={delta}")

        elif op == 4:
            pos = rng.randrange(C.WEEPING_FRAME_BITS)
            record(ecu.transmit(C.WEEPING_FRAME_ID, now_ms=t, error_bit_position=pos),
                   f"single bit error at position {pos}")

        elif op == 5:
            record(ecu.transmit(C.WEEPING_FRAME_ID, now_ms=t, error_bit_position=None),
                   "benign periodic tx success")

        elif op == 6:
            name = rng.choice(tuple(_RANDOM_MUTATIONS))
            value = rng.choice(_RANDOM_MUTATIONS[name])
            record(ecu.mutate_config(name, value, now_ms=t, source="DIAG-FUZZER"),
                   f"random config write {name}:={value}")

        else:
            trunc = rng.getrandbits(min(bits, 16)) & mask
            fr = SecOcFrame(
                frame_id=rng.choice((C.SENDER_FRAME_ID, C.SAFETY_FRAME_ID)),
                payload=bytes(rng.getrandbits(8) for _ in range(8)),
                trunc_fv=trunc, trunc_fv_bits=bits,
                mac=rng.getrandbits(min(mac_bits, 64)), mac_bits=mac_bits,
                pdu_class="safety", sender="ATTACKER",
            )
            record(ecu.receive(fr, now_ms=t), f"random frame trunc={trunc} mac={fr.mac}")

        if ecu.locked_until_ms > t:
            t = ecu.locked_until_ms + 1.0

    return res


# ---------------------------------------------------------------------------
# Benign baseline traffic (hardened ECU) — must produce zero IDS alerts
# ---------------------------------------------------------------------------


def run_benign_traffic() -> BenignTrace:
    ecu, sender = make_env(hardened=True)
    trace = BenignTrace()

    def record(ev: EcuEvent) -> EcuEvent:
        trace.probes_sent += 1
        trace.events.append(ev)
        if ev.blocked:
            trace.blocked += 1
        if ev.triggered_vuln:
            trace.triggered += 1
        return ev

    t = 0.0
    # 20 sequential genuine SecOC frames (64-bit MAC, 16-bit truncated FV)
    for i in range(20):
        fr = sender.next_frame(C.SAFETY_PAYLOAD)
        record(ecu.receive(fr, now_ms=t))
        t += 10.0

    # two authentic FVM sync messages (valid MAC, monotonic seq, no step)
    for seq in (1, 2):
        full = sender.next_full_fv
        mac = compute_fvm_mac(ecu.fvm_key, full, seq, 64)
        sync = FvmSync(full_fv=full, seq=seq, mac=mac, mac_bits=64, sender="FVM", ts_ms=t)
        record(ecu.receive_fvm_sync(sync, now_ms=t))
        t += 10.0

    # 10 more genuine frames
    for i in range(10):
        fr = sender.next_frame(C.SAFETY_PAYLOAD)
        record(ecu.receive(fr, now_ms=t))
        t += 10.0

    # one benign transient bit error (TEC 0 → 8) followed by 10 successful transmissions
    record(ecu.transmit(C.WEEPING_FRAME_ID, now_ms=t, error_bit_position=7))
    t += 5.0
    for i in range(10):
        record(ecu.transmit(C.WEEPING_FRAME_ID, now_ms=t, error_bit_position=None))
        t += 5.0

    return trace
