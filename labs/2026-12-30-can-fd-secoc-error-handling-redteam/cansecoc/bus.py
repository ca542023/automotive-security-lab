"""CAN-FD bus timing and SecOC verification-queue simulator (timing DoS, A5).

All offline / in-process:
  * ``frame_time_us`` — CAN-FD frame duration (500 kbit/s arbitration, 2 Mbit/s data).
  * ``simulate_secoc_queue`` — deterministic discrete-event model of a 1 s flood
    campaign against a receiver SecOC verification queue, reporting bus load, safety-PDU
    end-to-end latency, verification-queue overflow and deadline misses for the
    VULNERABLE (single FIFO queue, no admission control) vs HARDENED (per-ID ingress
    token bucket, reserved safety slots, safety-first verification) receiver.
"""

from __future__ import annotations

import heapq
from dataclasses import dataclass, field
from typing import Any

from . import constants as C


# ---------------------------------------------------------------------------
# CAN-FD frame timing
# ---------------------------------------------------------------------------


def frame_time_us(
    payload_len: int,
    *,
    arb_bitrate: int = C.ARB_BITRATE_BPS,
    data_bitrate: int = C.DATA_BITRATE_BPS,
    extended_id: bool = False,
    brs: bool = True,
    stuff_factor: float = C.STUFF_FACTOR,
) -> float:
    """CAN-FD frame duration in microseconds (nominal arbitration + data phase + IFS)."""
    if payload_len < 0 or payload_len > 64:
        raise ValueError("CAN-FD payload length must be 0..64 bytes")
    arb_bits = C.frame_bits_arbitration(extended_id)
    crc_bits = 17 if payload_len <= 16 else 21
    data_bits = 1 + payload_len * 8 * stuff_factor + crc_bits   # ESI + data+stuffing + CRC
    if brs:
        return arb_bits / arb_bitrate * 1e6 + data_bits / data_bitrate * 1e6
    return (arb_bits + data_bits) / arb_bitrate * 1e6


def max_frames_per_second(payload_len: int) -> float:
    """Theoretical frame rate at 100 % bus load for a given CAN-FD payload length."""
    return 1e6 / frame_time_us(payload_len)


# ---------------------------------------------------------------------------
# SecOC verification-queue timing simulator (A5)
# ---------------------------------------------------------------------------


@dataclass
class TimingOutcome:
    flood_load_target: float
    hardened: bool
    duration_ms: float
    bus_load: float
    flood_rate_fps: float
    flood_frames_offered: int
    flood_frames_verified: int
    flood_admitted_ingress: int
    flood_rejected_ingress: int
    flood_dropped_policy: int
    safety_frames: int
    safety_completed: int
    safety_dropped: int
    deadline_misses: int
    queue_overflows: int
    max_latency_ms: float
    mean_latency_ms: float | None
    p95_latency_ms: float | None
    verify_service_fps: float
    misses: list[dict[str, Any]] = field(default_factory=list)
    overflow_times_ms: list[float] = field(default_factory=list)

    @property
    def miss_rate(self) -> float:
        return self.deadline_misses / self.safety_frames if self.safety_frames else 0.0

    def to_detail(self) -> dict[str, Any]:
        return {
            "action": "flood_campaign",
            "flood_load_target": self.flood_load_target,
            "bus_load": self.bus_load,
            "flood_rate_fps": self.flood_rate_fps,
            "flood_frames_offered": self.flood_frames_offered,
            "flood_frames_verified": self.flood_frames_verified,
            "flood_admitted_ingress": self.flood_admitted_ingress,
            "flood_rejected_ingress": self.flood_rejected_ingress,
            "flood_dropped_policy": self.flood_dropped_policy,
            "safety_frames": self.safety_frames,
            "safety_completed": self.safety_completed,
            "safety_dropped": self.safety_dropped,
            "deadline_misses": self.deadline_misses,
            "miss_rate": round(self.miss_rate, 4),
            "queue_overflows": self.queue_overflows,
            "max_latency_ms": self.max_latency_ms,
            "mean_latency_ms": self.mean_latency_ms,
            "p95_latency_ms": self.p95_latency_ms,
            "verify_service_fps": self.verify_service_fps,
        }


@dataclass
class _Frame:
    arrival_us: float
    frame_id: int
    kind: str          # "flood" | "safety"
    seq: int
    dur_us: float
    gen_us: float
    deadline_us: float


@dataclass
class _Queued:
    kind: str
    seq: int
    gen_us: float
    deadline_us: float


def simulate_secoc_queue(
    flood_load_target: float = C.DEFAULT_FLOOD_LOAD_VULN,
    *,
    hardened: bool = False,
    duration_ms: float = C.TIMING_DURATION_MS,
    safety_period_ms: float = C.SAFETY_PERIOD_MS,
    deadline_ms: float = C.SAFETY_DEADLINE_MS,
    verify_us: float = C.VERIFY_US_DEFAULT,
    queue_capacity: int = C.DEFAULT_QUEUE_CAPACITY_VULN,
    reserve_safety_slots: int = 0,
    flood_id_rate_cap_fps: float = 1e12,
    flood_payload_len: int = C.FLOOD_FRAME_PAYLOAD_LEN,
    safety_payload_len: int = C.SAFETY_FRAME_PAYLOAD_LEN,
) -> TimingOutcome:
    """Deterministic CAN-FD arbitration + SecOC verification-queue simulation.

    Bus: a single CAN-FD channel.  An attacker node floods the highest-priority
    identifier (``0x001``, 64-B frame) such that flood traffic alone reaches
    ``flood_load_target`` of the bus.  A safety-critical SecOC PDU (``0x012``, 16-B,
    100 Hz, 5 ms deadline) is transmitted lower-priority.  Non-preemptive CAN
    arbitration always picks the lowest identifier among pending frames.

    Receiver: every delivered SecOC frame enters the verification queue serviced by a
    single worker at ``verify_us`` per frame.
      * VULNERABLE — FIFO queue of ``queue_capacity``; overflow drops the arriving frame
        (safety frames included) → deadline miss.
      * HARDENED — per-ID ingress token bucket (``flood_id_rate_cap_fps``), reserved
        safety slots and safety-first service order; excess flood is dropped at ingress.
    """
    if not 0.0 < flood_load_target < 1.0:
        raise ValueError("flood_load_target must be in (0, 1)")
    duration_us = duration_ms * 1000.0
    c_flood = frame_time_us(flood_payload_len)
    c_safety = frame_time_us(safety_payload_len)
    flood_period_us = c_flood / flood_load_target
    flood_rate_fps = 1e6 / flood_period_us

    arrivals: list[_Frame] = []
    seq = 0
    t = 0.0
    while t < duration_us:
        arrivals.append(_Frame(t, C.FLOOD_FRAME_ID, "flood", seq, c_flood, t, float("inf")))
        seq += 1
        t += flood_period_us
    flood_offered = seq

    period_us = safety_period_ms * 1000.0
    n_safety = int(duration_us / period_us)
    for k in range(n_safety):
        gen = period_us * 0.5 + k * period_us
        arrivals.append(_Frame(gen, C.SAFETY_FRAME_ID, "safety", seq, c_safety, gen,
                               gen + deadline_ms * 1000.0))
        seq += 1

    arrivals.sort(key=lambda f: (f.arrival_us, f.frame_id, f.seq))

    # --- bus arbitration (non-preemptive, lowest id wins) ---------------------
    pending: list[_Frame] = []
    deliveries: list[tuple[float, _Frame]] = []
    bus_free = 0.0
    idx = 0
    n = len(arrivals)
    bus_busy_us = 0.0
    while idx < n or pending:
        if not pending:
            if arrivals[idx].arrival_us > bus_free:
                bus_free = arrivals[idx].arrival_us
        while idx < n and arrivals[idx].arrival_us <= bus_free + 1e-9:
            pending.append(arrivals[idx])
            idx += 1
        if not pending:
            continue
        pending.sort(key=lambda f: (f.frame_id, f.arrival_us, f.seq))
        f = pending.pop(0)
        bus_free += f.dur_us
        bus_busy_us += f.dur_us
        deliveries.append((bus_free, f))
    deliveries.sort(key=lambda d: (d[0], d[1].seq))
    bus_load = bus_busy_us / duration_us

    # --- receiver SecOC verification queue -------------------------------------
    comp_heap: list[tuple[float, int, _Queued]] = []
    waiting: list[_Queued] = []
    worker_free = 0.0
    comp_seq = 0

    safety_latencies: list[float] = []
    misses: list[dict[str, Any]] = []
    overflow_times: list[float] = []
    safety_dropped = 0
    queue_overflows = 0
    flood_verified = 0
    flood_admitted = 0
    flood_rejected = 0
    flood_dropped_policy = 0
    safety_completed = 0

    # per-ID ingress token bucket (hardened)
    cap = float(flood_id_rate_cap_fps)
    burst = max(4.0, cap * 0.02) if cap < 1e11 else float("inf")
    tokens = burst
    last_t = 0.0

    def pick_next() -> _Queued:
        if hardened and len(waiting) > 1:
            # safety-first, then arrival order
            waiting.sort(key=lambda q: (0 if q.kind == "safety" else 1, q.seq))
        return waiting.pop(0)

    def record_completion(item: _Queued, fin_us: float) -> None:
        nonlocal safety_completed, flood_verified, safety_dropped
        latency = fin_us - item.gen_us
        if item.kind == "safety":
            safety_completed += 1
            safety_latencies.append(latency)
            if fin_us > item.deadline_us + 1e-6:
                misses.append({
                    "t_ms": round(item.gen_us / 1000.0, 2),
                    "latency_ms": round(latency / 1000.0, 3),
                    "reason": "deadline_exceeded",
                })
        else:
            flood_verified += 1

    def drain_completions(t_now: float) -> None:
        nonlocal worker_free, comp_seq
        while comp_heap and comp_heap[0][0] <= t_now + 1e-9:
            fin, _, item = heapq.heappop(comp_heap)
            worker_free = fin
            record_completion(item, fin)
            if waiting:
                nxt = pick_next()
                comp_seq += 1
                heapq.heappush(comp_heap, (worker_free + verify_us, comp_seq, nxt))

    for finish_us, f in deliveries:
        drain_completions(finish_us)
        if f.kind == "flood":
            # token bucket refill
            if cap < 1e11:
                tokens = min(burst, tokens + (finish_us - last_t) / 1e6 * cap)
                last_t = finish_us
                if tokens < 1.0:
                    flood_rejected += 1
                    continue
                tokens -= 1.0
            flood_admitted += 1
            if hardened and len(waiting) >= max(0, queue_capacity - reserve_safety_slots):
                flood_dropped_policy += 1
                continue
        if len(waiting) >= queue_capacity:
            queue_overflows += 1
            overflow_times.append(round(finish_us / 1000.0, 2))
            if f.kind == "safety":
                safety_dropped += 1
                misses.append({
                    "t_ms": round(f.gen_us / 1000.0, 2),
                    "latency_ms": None,
                    "reason": "queue_overflow",
                })
            continue
        item = _Queued(f.kind, f.seq, f.gen_us, f.deadline_us)
        waiting.append(item)
        if not comp_heap:
            nxt = pick_next()
            comp_seq += 1
            heapq.heappush(comp_heap, (finish_us + verify_us, comp_seq, nxt))

    drain_completions(float("inf"))

    lat_ms = sorted(x / 1000.0 for x in safety_latencies)
    if lat_ms:
        p95 = lat_ms[min(len(lat_ms) - 1, int(0.95 * len(lat_ms)))]
        mean_lat = round(sum(lat_ms) / len(lat_ms), 3)
        max_lat = round(lat_ms[-1], 3)
    else:
        p95, mean_lat, max_lat = None, None, None

    misses.sort(key=lambda m: m["t_ms"])
    return TimingOutcome(
        flood_load_target=flood_load_target,
        hardened=hardened,
        duration_ms=duration_ms,
        bus_load=round(bus_load, 4),
        flood_rate_fps=round(flood_rate_fps, 1),
        flood_frames_offered=flood_offered,
        flood_frames_verified=flood_verified,
        flood_admitted_ingress=flood_admitted,
        flood_rejected_ingress=flood_rejected,
        flood_dropped_policy=flood_dropped_policy,
        safety_frames=n_safety,
        safety_completed=safety_completed,
        safety_dropped=safety_dropped,
        deadline_misses=len(misses),
        queue_overflows=queue_overflows,
        max_latency_ms=max_lat,
        mean_latency_ms=mean_lat,
        p95_latency_ms=p95,
        verify_service_fps=round(1e6 / verify_us, 1),
        misses=misses,
        overflow_times_ms=overflow_times,
    )


# ---------------------------------------------------------------------------
# Hardened / naive error-position detectors (WeepingCAN stealth, A4)
# ---------------------------------------------------------------------------


def naive_consecutive_error_detector(
    bit_positions: list[int],
    *,
    k: int = C.NAIVE_SAME_POSITION_CONSECUTIVE,
) -> int | None:
    """Naive detector: alert when ``k`` consecutive errors share the identical bit position.

    Returns the 1-based error index of the first alert, or ``None``.
    """
    run_pos: int | None = None
    run_len = 0
    for i, pos in enumerate(bit_positions, start=1):
        if pos == run_pos:
            run_len += 1
        else:
            run_pos, run_len = pos, 1
        if run_len >= k:
            return i
    return None


def entropy_error_position_detector(
    bit_positions: list[int],
    *,
    window: int = C.DISTINCT_POSITION_WINDOW_ERRORS,
    threshold: int = C.DISTINCT_POSITION_THRESHOLD,
) -> int | None:
    """Hardened detector: alert when `threshold` distinct bit positions occur in a window.

    Catches randomized-position (WeepingCAN) error injection that evades the naive
    consecutive-same-position rule.  Returns the 1-based error index or ``None``.
    """
    for i in range(len(bit_positions)):
        lo = max(0, i - window + 1)
        distinct = len(set(bit_positions[lo: i + 1]))
        if distinct >= threshold:
            return i + 1
    return None
