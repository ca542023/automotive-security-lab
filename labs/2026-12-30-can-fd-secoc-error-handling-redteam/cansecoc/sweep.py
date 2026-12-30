"""Parameter sweeps and latency micro-benchmarks for the CAN-FD / SecOC red-team lab.

Sweeps
------
1. Truncated-FV width (4 / 6 / 8 / 12 bits) → replay alias horizon and vulnerable vs hardened.
2. Acceptance-window width (1..127) → boundary replay acceptance.
3. Truncated-MAC width (8..64 bits) → online brute-force cost vs hardened back-off lockout.
4. FVM Sync jump (forward 1..255) and rollback (−1..−1024) → lockout frames / replay.
5. WeepingCAN position pool size (1..17) × profile → bus-off, naive vs entropy detector.
6. Fault-confinement configuration (auto-retransmit × early guard) → bus-off & stealth.
7. Bus load (50–95 %) → vulnerable vs hardened safety-PDU deadline misses.
8. Verification capacity (verify_us 100–600 µs × load 70–95 %) → critical load.
9. Verification queue capacity (2..32) at 85 % / 90 % load.
10. Configuration fail-open mutations → vulnerable applies, hardened rejects.
"""

from __future__ import annotations

import random
import statistics
import time

from . import constants as C
from .bus import (
    entropy_error_position_detector,
    frame_time_us,
    naive_consecutive_error_detector,
    simulate_secoc_queue,
)
from .models import FvmSync, SecOcFrame, SecOcSender, compute_mac, hardened_config, vulnerable_config
from .targets import SecOcEcu


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _vuln_env(**overrides):
    cfg = vulnerable_config()
    for k, v in overrides.items():
        setattr(cfg, k, v)
    ecu = SecOcEcu(hardened=False, config=cfg)
    sender = SecOcSender(
        key=ecu.key, frame_id=C.SENDER_FRAME_ID,
        trunc_fv_bits=cfg.trunc_fv_bits, mac_bits=cfg.mac_bits,
        upper=0x1200, counter=0,
    )
    ecu.sync_state_from_sender(sender)
    return ecu, sender


def _hardened_env(**overrides):
    cfg = hardened_config()
    for k, v in overrides.items():
        setattr(cfg, k, v)
    ecu = SecOcEcu(hardened=True, config=cfg)
    sender = SecOcSender(
        key=ecu.key, frame_id=C.SENDER_FRAME_ID,
        trunc_fv_bits=cfg.trunc_fv_bits, mac_bits=cfg.mac_bits,
        upper=0x1200, counter=0,
    )
    ecu.sync_state_from_sender(sender)
    return ecu, sender


# ---------------------------------------------------------------------------
# 1. Truncated-FV width → replay alias horizon
# ---------------------------------------------------------------------------


def sweep_trunc_fv_bits(bits_list: tuple[int, ...] = (4, 6, 8, 12)) -> list[dict]:
    rows: list[dict] = []
    for bits in bits_list:
        ecu, sender = _vuln_env(trunc_fv_bits=bits)
        f_cap = sender.next_frame(C.CAPTURE_PAYLOAD)
        ecu.receive(f_cap, 0.0, record=False)
        advance = (1 << bits) - 2
        for i in range(advance):
            ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 1.0 + i * 0.001, record=False)
        ev = ecu.receive(f_cap, 50.0, record=False)
        rows.append({
            "profile": "VULNERABLE",
            "trunc_fv_bits": bits,
            "full_space_frames": 1 << bits,
            "advance_frames": advance,
            "stale_age_frames": advance + 1,
            "replay_accepted": bool(ev.detail.get("accepted")),
            "window_alias": bool(ev.detail.get("window_alias")),
            "fv_delta": ev.detail.get("fv_delta"),
            "reason": ev.reason,
        })
        # hardened: a truncated frame (any width < 16) is rejected on policy
        h_ecu, h_sender = _hardened_env()
        trunc = f_cap.trunc_fv & ((1 << bits) - 1)
        mac = compute_mac(h_ecu.key, C.SENDER_FRAME_ID, C.CAPTURE_PAYLOAD, trunc, bits, 64)
        hf = SecOcFrame(frame_id=C.SENDER_FRAME_ID, payload=C.CAPTURE_PAYLOAD, trunc_fv=trunc,
                        trunc_fv_bits=bits, mac=mac, mac_bits=64, sender="ECU-SENDER",
                        msg_counter=1, full_fv=f_cap.full_fv)
        hev = h_ecu.receive(hf, 0.0, record=False)
        rows.append({
            "profile": "HARDENED",
            "trunc_fv_bits": bits,
            "full_space_frames": 1 << bits,
            "advance_frames": 0,
            "stale_age_frames": 0,
            "replay_accepted": bool(hev.detail.get("accepted")),
            "window_alias": bool(hev.detail.get("window_alias")),
            "fv_delta": hev.detail.get("fv_delta"),
            "reason": hev.reason,
        })
    # hardened 16-bit reference row: full-FV reconstruction rejects the 254-frame-stale replay
    h_ecu, h_sender = _hardened_env()
    f_cap = h_sender.next_frame(C.CAPTURE_PAYLOAD)
    h_ecu.receive(f_cap, 0.0, record=False)
    for i in range(254):
        h_ecu.receive(h_sender.next_frame(C.SAFETY_PAYLOAD), 1.0 + i * 0.001, record=False)
    hev = h_ecu.receive(f_cap, 50.0, record=False)
    rows.append({
        "profile": "HARDENED",
        "trunc_fv_bits": 16,
        "full_space_frames": 1 << 16,
        "advance_frames": 254,
        "stale_age_frames": 255,
        "replay_accepted": bool(hev.detail.get("accepted")),
        "window_alias": bool(hev.detail.get("window_alias")),
        "fv_delta": hev.detail.get("fv_delta"),
        "reason": hev.reason,
    })
    return rows


# ---------------------------------------------------------------------------
# 2. Acceptance-window width → boundary replay
# ---------------------------------------------------------------------------


def sweep_acceptance_window(windows: tuple[int, ...] = (1, 3, 7, 15, 31, 127)) -> list[dict]:
    rows: list[dict] = []
    for w in windows:
        for boundary in ("accept", "reject"):
            ecu, sender = _vuln_env(acceptance_window=w)
            f_cap = sender.next_frame(C.CAPTURE_PAYLOAD)
            ecu.receive(f_cap, 0.0, record=False)
            advance = (255 - w) if boundary == "accept" else (254 - w)
            for i in range(advance):
                ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 1.0 + i * 0.001, record=False)
            ev = ecu.receive(f_cap, 50.0, record=False)
            rows.append({
                "window": w,
                "boundary": boundary,
                "advance_frames": advance,
                "alias_age_frames": advance + 1,
                "fv_delta": ev.detail.get("fv_delta"),
                "accepted": bool(ev.detail.get("accepted")),
                "reason": ev.reason,
            })
    return rows


# ---------------------------------------------------------------------------
# 3. Truncated-MAC width → online brute force cost
# ---------------------------------------------------------------------------


def _measure_bruteforce(mac_bits: int) -> int | None:
    ecu, _sender = _vuln_env(mac_bits=mac_bits)
    trunc = ecu.expected_full_fv & ((1 << ecu.config.trunc_fv_bits) - 1)
    base = SecOcFrame(frame_id=C.SENDER_FRAME_ID, payload=C.FORGED_PAYLOAD, trunc_fv=trunc,
                      trunc_fv_bits=ecu.config.trunc_fv_bits, mac=0, mac_bits=mac_bits,
                      pdu_class="safety", sender="ATTACKER")
    for guess in range(1 << mac_bits):
        ev = ecu.receive(base.with_mac(guess), 0.0, record=False)
        if ev.detail.get("accepted"):
            return guess + 1
    return None


def sweep_mac_bits(bits_list: tuple[int, ...] = (8, 16, 24, 32, 48, 64),
                   verify_us: float = C.VERIFY_US_DEFAULT) -> list[dict]:
    rows: list[dict] = []
    for bits in bits_list:
        expected_attempts = 2 ** (bits - 1)
        expected_seconds = expected_attempts * verify_us / 1e6
        measured = _measure_bruteforce(bits) if bits <= 16 else None
        hardened_max_attempts = C.VERIFY_FAILURE_LIMIT_HARDENED + 1   # 3 evaluated + 1 locked
        rows.append({
            "mac_bits": bits,
            "expected_attempts": expected_attempts,
            "worst_case_attempts": 1 << bits,
            "expected_online_time_s": round(expected_seconds, 4),
            "vulnerable_measured_attempts": measured,
            "vulnerable_online_feasible": expected_seconds < 60.0,
            "hardened_max_attempts": hardened_max_attempts,
            "hardened_success_prob": round(hardened_max_attempts / (1 << bits), 12),
        })
    return rows


# ---------------------------------------------------------------------------
# 4. FVM Sync jump / rollback
# ---------------------------------------------------------------------------


def sweep_fvm_sync_jump(jumps: tuple[int, ...] = (1, 2, 4, 8, 16, 64, 128, 200, 255)) -> list[dict]:
    rows: list[dict] = []
    for jump in jumps:
        row: dict = {"jump": jump}
        for label, hardened in (("vulnerable", False), ("hardened", True)):
            ecu, sender = _vuln_env() if not hardened else _hardened_env()
            ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 0.0, record=False)
            sync = FvmSync(full_fv=ecu.expected_full_fv + jump, seq=9000,
                           mac=0xDEADBEEF12345678, mac_bits=64, sender="ATTACKER-FVM")
            sev = ecu.receive_fvm_sync(sync, 1.0, record=False)
            rejected = 0
            accepted_at = None
            for i in range(300):
                fr = sender.next_frame(C.SAFETY_PAYLOAD)
                ev = ecu.receive(fr, 2.0 + i * 0.01, record=False)
                if ev.detail.get("accepted"):
                    accepted_at = i
                    break
                rejected += 1
            row[f"{label}_sync_applied"] = bool(sev.detail.get("applied"))
            row[f"{label}_sync_reason"] = sev.reason
            row[f"{label}_lockout_frames"] = rejected
            row[f"{label}_legit_accepted_after"] = accepted_at
        rows.append(row)
    return rows


def sweep_fvm_sync_rollback(rollbacks: tuple[int, ...] = (1, 16, 64, 128, 200)) -> list[dict]:
    rows: list[dict] = []
    for rb in rollbacks:
        row: dict = {"rollback_frames": rb}
        for label, hardened in (("vulnerable", False), ("hardened", True)):
            ecu, sender = _vuln_env() if not hardened else _hardened_env()
            frames: list[SecOcFrame] = []
            f_cap = sender.next_frame(C.CAPTURE_PAYLOAD)      # counter 1
            frames.append(f_cap)
            ecu.receive(f_cap, 0.0, record=False)
            for i in range(200):
                fr = sender.next_frame(C.SAFETY_PAYLOAD)       # counters 2..201
                frames.append(fr)
                ecu.receive(fr, 1.0 + i * 0.001, record=False)
            # expected next counter is 202; the frame captured rb counts earlier is stale
            stale_frame = frames[(202 - rb) - 1]
            target = ecu.expected_full_fv - rb
            sync = FvmSync(full_fv=target, seq=9001, mac=0xCAFEBABE00C0FFEE, mac_bits=64,
                           sender="ATTACKER-FVM")
            sev = ecu.receive_fvm_sync(sync, 10.0, record=False)
            rev = ecu.receive(stale_frame, 11.0, record=False)
            row[f"{label}_sync_applied"] = bool(sev.detail.get("applied"))
            row[f"{label}_sync_reason"] = sev.reason
            row[f"{label}_replay_accepted"] = bool(rev.detail.get("accepted"))
            row[f"{label}_replay_reason"] = rev.reason
            row[f"{label}_stale_age_frames"] = rb - 1
        rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# 5. WeepingCAN position pool → bus-off & detector evasion
# ---------------------------------------------------------------------------


def sweep_weeping_busoff(
    pools: tuple[int, ...] = (1, 2, 4, 8, 17),
    attempts: int = 40,
) -> list[dict]:
    rows: list[dict] = []
    for hardened in (False, True):
        for pool in pools:
            rng = random.Random(20261230 + pool)
            ecu, _sender = _vuln_env() if not hardened else _hardened_env()
            positions: list[int] = []
            bus_off_at = None
            passive_at = None
            guard_at = None
            blocked_after_guard = 0
            for i in range(1, attempts + 1):
                pos = rng.choice(C.WEEPING_CRC_FIELD_POSITIONS[:pool])
                ev = ecu.transmit(C.WEEPING_FRAME_ID, now_ms=float(i), error_bit_position=pos)
                if ev.reason == C.REASON_CAN_PROTECTED_SILENT:
                    blocked_after_guard += 1
                    continue
                positions.append(pos)
                if ev.detail.get("early_guard") and guard_at is None:
                    guard_at = i
                if ev.detail.get("state_transition") == "ERROR_PASSIVE" and passive_at is None:
                    passive_at = i
                if ev.detail.get("bus_off") and bus_off_at is None:
                    bus_off_at = i
            rows.append({
                "profile": "HARDENED" if hardened else "VULNERABLE",
                "position_pool": pool,
                "errors_injected": len(positions),
                "attempts_blocked_after_guard": blocked_after_guard,
                "bus_off_reached": bus_off_at is not None,
                "bus_off_at_attempt": bus_off_at,
                "error_passive_at_attempt": passive_at,
                "early_guard_at_attempt": guard_at,
                "tec_final": ecu.tec,
                "bus_off_count": ecu.bus_off_count,
                "naive_alert_at_error": naive_consecutive_error_detector(positions),
                "entropy_alert_at_error": entropy_error_position_detector(positions),
            })
    return rows


# ---------------------------------------------------------------------------
# 6. Fault-confinement configuration matrix (auto-retransmit × early guard)
# ---------------------------------------------------------------------------


def sweep_fault_confinement_config(attempts: int = 40) -> list[dict]:
    rows: list[dict] = []
    for auto_retransmit in (False, True):
        for early_guard in (False, True):
            rng = random.Random(777)
            cfg = vulnerable_config()
            cfg.auto_retransmit = auto_retransmit
            cfg.tec_early_guard = early_guard
            ecu = SecOcEcu(hardened=False, config=cfg)
            ecu.sync_state_from_sender(SecOcSender(trunc_fv_bits=cfg.trunc_fv_bits,
                                                   mac_bits=cfg.mac_bits))
            positions: list[int] = []
            bus_off_at = passive_at = guard_at = None
            retransmissions = 0
            dropped = 0
            for i in range(1, attempts + 1):
                pos = rng.choice(C.WEEPING_CRC_FIELD_POSITIONS)
                ev = ecu.transmit(C.WEEPING_FRAME_ID, now_ms=float(i), error_bit_position=pos)
                if ev.reason == C.REASON_CAN_PROTECTED_SILENT:
                    continue
                positions.append(pos)
                retransmissions += int(ev.detail.get("retransmissions", 0))
                dropped += 1 if ev.detail.get("frame_dropped_single_shot") else 0
                if ev.detail.get("early_guard") and guard_at is None:
                    guard_at = i
                if ev.detail.get("state_transition") == "ERROR_PASSIVE" and passive_at is None:
                    passive_at = i
                if ev.detail.get("bus_off") and bus_off_at is None:
                    bus_off_at = i
            rows.append({
                "auto_retransmit": auto_retransmit,
                "tec_early_guard": early_guard,
                "errors_injected": len(positions),
                "retransmissions_total": retransmissions,
                "frames_dropped_single_shot": dropped,
                "bus_off_at_attempt": bus_off_at,
                "error_passive_at_attempt": passive_at,
                "early_guard_at_attempt": guard_at,
                "naive_alert_at_error": naive_consecutive_error_detector(positions),
                "entropy_alert_at_error": entropy_error_position_detector(positions),
            })
    return rows


# ---------------------------------------------------------------------------
# 7. Bus load → safety-PDU deadline misses (vulnerable vs hardened)
# ---------------------------------------------------------------------------


def sweep_bus_load(
    loads: tuple[float, ...] = (0.50, 0.60, 0.70, 0.75, 0.80, 0.85, 0.90, 0.95),
) -> list[dict]:
    rows: list[dict] = []
    for load in loads:
        v = simulate_secoc_queue(load, hardened=False)
        h = simulate_secoc_queue(load, hardened=True, reserve_safety_slots=C.RESERVED_SAFETY_SLOTS_HARDENED,
                                 flood_id_rate_cap_fps=C.FLOOD_ID_RATE_CAP_FPS_HARDENED)
        rows.append({
            "flood_load_target": load,
            "bus_load": v.bus_load,
            "flood_rate_fps": v.flood_rate_fps,
            "verify_service_fps": v.verify_service_fps,
            "vulnerable_misses": v.deadline_misses,
            "vulnerable_miss_rate": round(v.miss_rate, 3),
            "vulnerable_overflows": v.queue_overflows,
            "vulnerable_max_latency_ms": v.max_latency_ms,
            "vulnerable_mean_latency_ms": v.mean_latency_ms,
            "hardened_misses": h.deadline_misses,
            "hardened_max_latency_ms": h.max_latency_ms,
            "hardened_mean_latency_ms": h.mean_latency_ms,
            "hardened_ingress_rejected": h.flood_rejected_ingress,
            "hardened_queue_policy_dropped": h.flood_dropped_policy,
        })
    return rows


# ---------------------------------------------------------------------------
# 8. Verification capacity (verify_us × load)
# ---------------------------------------------------------------------------


def sweep_verify_capacity(
    verify_us_list: tuple[float, ...] = (100.0, 200.0, 400.0, 600.0),
    loads: tuple[float, ...] = (0.70, 0.80, 0.85, 0.90, 0.95),
) -> list[dict]:
    rows: list[dict] = []
    c_flood = frame_time_us(C.FLOOD_FRAME_PAYLOAD_LEN)
    for vu in verify_us_list:
        for load in loads:
            v = simulate_secoc_queue(load, hardened=False, verify_us=vu)
            rho = v.flood_rate_fps * vu / 1e6
            rows.append({
                "verify_us": vu,
                "verify_service_fps": round(1e6 / vu, 1),
                "flood_load_target": load,
                "flood_rate_fps": v.flood_rate_fps,
                "verify_utilization": round(rho, 3),
                "saturated": rho >= 1.0,
                "critical_bus_load": round(c_flood / vu, 3),   # load where verify util = 1
                "misses": v.deadline_misses,
                "miss_rate": round(v.miss_rate, 3),
                "overflows": v.queue_overflows,
            })
    return rows


# ---------------------------------------------------------------------------
# 9. Verification queue capacity at 85 % / 90 % load
# ---------------------------------------------------------------------------


def sweep_queue_capacity(
    capacities: tuple[int, ...] = (2, 4, 8, 16, 32),
    loads: tuple[float, ...] = (0.85, 0.90),
) -> list[dict]:
    rows: list[dict] = []
    for cap in capacities:
        for load in loads:
            v = simulate_secoc_queue(load, hardened=False, queue_capacity=cap)
            rows.append({
                "queue_capacity": cap,
                "flood_load_target": load,
                "vulnerable_misses": v.deadline_misses,
                "vulnerable_miss_rate": round(v.miss_rate, 3),
                "vulnerable_overflows": v.queue_overflows,
                "vulnerable_max_latency_ms": v.max_latency_ms,
            })
    return rows


# ---------------------------------------------------------------------------
# 10. Configuration fail-open mutation matrix
# ---------------------------------------------------------------------------


def sweep_config_failopen() -> list[dict]:
    mutations = [
        ("fail_open_on_fv_mismatch", True, True),
        ("fail_open_on_queue_overflow", True, None),
        ("acceptance_window", 127, True),
        ("fvm_sync_authenticated", False, None),
        ("mac_bits", 16, True),
        ("trunc_fv_bits", 8, True),
        ("config_attested", False, None),
    ]
    rows: list[dict] = []
    for field_name, value, test_receive in mutations:
        row: dict = {"field": field_name, "new_value": value}
        # vulnerable
        v_ecu, _ = _vuln_env()
        digest_before = v_ecu.config.digest()
        mev = v_ecu.mutate_config(field_name, value, now_ms=0.0, record=False)
        row["vulnerable_applied"] = bool(mev.detail.get("applied"))
        row["vulnerable_digest_changed"] = v_ecu.config.digest() != digest_before
        row["vulnerable_reason"] = mev.reason
        # hardened
        h_ecu, _ = _hardened_env()
        hev = h_ecu.mutate_config(field_name, value, now_ms=0.0, record=False)
        row["hardened_applied"] = bool(hev.detail.get("applied"))
        row["hardened_reason"] = hev.reason
        # consequence probe: forged stale-FV, invalid-MAC frame after the mutation
        if test_receive:
            for label, ecu in (("vulnerable", v_ecu), ("hardened", h_ecu)):
                bits = ecu.config.trunc_fv_bits
                trunc = (ecu.expected_full_fv - 8) & ((1 << bits) - 1)
                forged = SecOcFrame(frame_id=C.SENDER_FRAME_ID, payload=C.FORGED_UNLOCK_PAYLOAD,
                                    trunc_fv=trunc, trunc_fv_bits=bits,
                                    mac=0x12345678, mac_bits=ecu.config.mac_bits,
                                    pdu_class="safety", sender="ATTACKER")
                ev = ecu.receive(forged, 1.0, record=False)
                row[f"{label}_unauth_delivered"] = bool(ev.detail.get("delivered_unauthenticated"))
                row[f"{label}_receive_reason"] = ev.reason
        else:
            row["vulnerable_unauth_delivered"] = None
            row["hardened_unauth_delivered"] = None
            row["vulnerable_receive_reason"] = None
            row["hardened_receive_reason"] = None
        rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# Latency micro-benchmarks (pure Python, hardened receive path)
# ---------------------------------------------------------------------------


def _pct(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(q * (len(sorted_vals) - 1)))
    return sorted_vals[idx]


def benchmark_guard_latency(n: int = 2000, repeats: int = 3) -> list[dict]:
    """Micro-benchmarks (µs) of the hardened SecOC verification path components."""
    rows: list[dict] = []

    def run_bench(label: str, fn) -> None:
        samples: list[float] = []
        for _ in range(n):
            t0 = time.perf_counter()
            fn()
            samples.append((time.perf_counter() - t0) * 1e6)
        samples.sort()
        rows.append({
            "guard": label,
            "n": n,
            "repeats": repeats,
            "mean_us": round(statistics.fmean(samples), 2),
            "p50_us": round(_pct(samples, 0.50), 2),
            "p95_us": round(_pct(samples, 0.95), 2),
            "p99_us": round(_pct(samples, 0.99), 2),
        })

    # fresh hardened ECU + sequential genuine frames in a ring buffer
    big_sender = SecOcSender(key=C.SECOC_KEY, frame_id=C.SENDER_FRAME_ID,
                             trunc_fv_bits=C.DEFAULT_TRUNC_FV_BITS_HARDENED,
                             mac_bits=C.DEFAULT_MAC_BITS_HARDENED, upper=0x1200, counter=0)
    b_ecu = SecOcEcu(hardened=True)
    b_ecu.sync_state_from_sender(big_sender)
    ring = [big_sender.next_frame(C.SAFETY_PAYLOAD) for _ in range(n + 16)]
    ring_pos = {"i": 0}

    def receive_next_seq() -> None:
        i = ring_pos["i"]
        b_ecu.receive(ring[i], float(i), record=False)
        ring_pos["i"] = i + 1

    run_bench("hardened_receive_full", receive_next_seq)

    # single-frame verification components (stateless reads on a fixed frame)
    frame = ring[-1]
    fvm_sync_full = ring[-1].full_fv
    from .models import compute_fvm_mac, verify_fvm_mac, verify_mac

    def verify_mac_64() -> None:
        verify_mac(b_ecu.key, frame)

    run_bench("mac_verify_64bit", verify_mac_64)

    sync_valid = FvmSync(full_fv=fvm_sync_full, seq=5, mac=compute_fvm_mac(b_ecu.fvm_key, fvm_sync_full, 5, 64),
                         mac_bits=64, sender="FVM")

    def fvm_verify() -> None:
        verify_fvm_mac(b_ecu.fvm_key, sync_valid)

    run_bench("fvm_sync_verify", fvm_verify)

    cfg = b_ecu.config

    def config_digest() -> None:
        cfg.digest()

    run_bench("config_digest_attestation", config_digest)

    # TEC early-guard check on a scratch ECU (no error state mutate)
    scratch = SecOcEcu(hardened=True)

    def tec_guard_check() -> None:
        # simulate TEC decision arithmetic without mutating state
        tec = 88 + C.TEC_ERROR_PENALTY
        _ = tec >= scratch.config.tec_early_threshold

    run_bench("tec_early_guard_check", tec_guard_check)

    # vulnerable receive for comparison
    v_ecu, v_sender = _vuln_env()
    v_ring = [v_sender.next_frame(C.SAFETY_PAYLOAD) for _ in range(n + 16)]
    v_pos = {"i": 0}

    def vuln_receive_next() -> None:
        i = v_pos["i"]
        v_ecu.receive(v_ring[i], float(i), record=False)
        v_pos["i"] = i + 1

    run_bench("vulnerable_receive_full", vuln_receive_next)

    return rows


def run_all_sweeps() -> dict[str, list[dict]]:
    return {
        "trunc_fv_bits": sweep_trunc_fv_bits(),
        "acceptance_window": sweep_acceptance_window(),
        "mac_bits": sweep_mac_bits(),
        "fvm_sync_jump": sweep_fvm_sync_jump(),
        "fvm_sync_rollback": sweep_fvm_sync_rollback(),
        "weeping_busoff": sweep_weeping_busoff(),
        "fault_confinement_config": sweep_fault_confinement_config(),
        "bus_load": sweep_bus_load(),
        "verify_capacity": sweep_verify_capacity(),
        "queue_capacity": sweep_queue_capacity(),
        "config_failopen": sweep_config_failopen(),
    }
