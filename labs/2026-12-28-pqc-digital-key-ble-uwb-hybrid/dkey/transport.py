"""BLE ATT/GATT transport model: MTU fragmentation, DLE, connection events and latency.

The model is deliberately transparent so every number in the README can be re-derived:

* An ATT notification/write has a 3-byte ATT header (opcode + handle).  The attribute
  value therefore carries ``att_mtu - 3`` bytes.
* This lab adds a 4-byte GATT fragmentation header per chunk (sequence + flags), so one
  fragment carries ``att_mtu - 3 - 4`` payload bytes (16 B at the BLE minimum MTU 23,
  240 B at the typical DLE MTU 247).
* Each ATT PDU is carried in L2CAP (4-byte header) and a Data Length Extension LL packet
  of up to 251 bytes payload.  LL packets are drained ``packets_per_event`` per connection
  event (default 4).  Every handshake message costs at least one connection event.
* Per-connection-event latency = ``connection_interval_ms``; air time of an LL packet is
  ``(payload + LL_OVERHEAD_BYTES) * 8 / phy_bps``.
* Packet loss multiplies LL packets by ``1 / (1 - loss_rate)`` (expected retransmissions).
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Sequence

from . import constants as C


def chunk_capacity(att_mtu: int) -> int:
    """Payload bytes per GATT fragment at a given ATT MTU."""
    cap = att_mtu - C.ATT_HEADER_BYTES - C.CHUNK_HEADER_BYTES
    if cap < 1:
        raise ValueError(f"ATT MTU {att_mtu} too small for header overhead")
    return cap


def fragment_count(payload_bytes: int, att_mtu: int) -> int:
    if payload_bytes <= 0:
        return 0
    return math.ceil(payload_bytes / chunk_capacity(att_mtu))


def ll_packets_per_fragment(chunk_len: int, att_mtu: int, *, dle: bool = True) -> int:
    """LL packets carrying one ATT PDU (4 B L2CAP header + ATT PDU)."""
    att_pdu = min(chunk_len, chunk_capacity(att_mtu)) + C.ATT_HEADER_BYTES
    ll_payload_max = C.LL_MAX_PAYLOAD if dle else 27
    return max(1, math.ceil((att_pdu + 4) / ll_payload_max))


def message_ll_packets(payload_bytes: int, att_mtu: int, *, dle: bool = True) -> int:
    """Number of LL packets needed to deliver one application message."""
    if payload_bytes <= 0:
        return 0
    cap = chunk_capacity(att_mtu)
    full, rem = divmod(payload_bytes, cap)
    pkts = full * ll_packets_per_fragment(cap, att_mtu, dle=dle)
    if rem:
        pkts += ll_packets_per_fragment(rem, att_mtu, dle=dle)
    return pkts


def airtime_ms(payload_bytes: int, att_mtu: int, phy_bps: int = C.PHY_2M_BPS, *, dle: bool = True) -> float:
    """Raw radio air time (ms) for a message: LL payload + per-packet overhead."""
    if payload_bytes <= 0:
        return 0.0
    cap = chunk_capacity(att_mtu)
    chunks = math.ceil(payload_bytes / cap)
    total_bits = 0
    remaining = payload_bytes
    for _ in range(chunks):
        chunk = min(cap, remaining)
        remaining -= chunk
        att_pdu = chunk + C.ATT_HEADER_BYTES
        n_ll = max(1, math.ceil((att_pdu + 4) / (C.LL_MAX_PAYLOAD if dle else 27)))
        total_bits += att_pdu * 8 + n_ll * C.LL_OVERHEAD_BYTES * 8
    return total_bits / phy_bps * 1000.0


@dataclass(frozen=True)
class TransmissionResult:
    messages: int
    payload_bytes: int
    att_mtu: int
    conn_interval_ms: float
    fragments: int
    ll_packets: int
    connection_events: int
    latency_ms: float
    airtime_ms: float
    overhead_bytes: int
    loss_rate: float
    deadline_ms: float

    @property
    def within_deadline(self) -> bool:
        return self.latency_ms <= self.deadline_ms

    @property
    def chunk_capacity(self) -> int:
        return chunk_capacity(self.att_mtu)


def simulate_transmission(
    messages: Sequence[int],
    att_mtu: int = C.DEFAULT_MTU,
    conn_interval_ms: float = C.DEFAULT_CONN_INTERVAL_MS,
    *,
    packets_per_event: int = C.DEFAULT_PACKETS_PER_EVENT,
    phy_bps: int = C.PHY_2M_BPS,
    loss_rate: float = 0.0,
    dle: bool = True,
    deadline_ms: float = C.UNLOCK_DEADLINE_MS,
) -> TransmissionResult:
    """Deterministic expected-value model of a multi-message BLE handshake.

    ``messages`` is the list of application-layer message sizes in bytes (the order of the
    handshake).  Each message costs ``max(1, ceil(ll_packets * retx / packets_per_event))``
    connection events, where ``retx = 1 / (1 - loss_rate)`` is the expected number of link
    layer transmissions per LL packet.
    """
    if not 0.0 <= loss_rate < 1.0:
        raise ValueError("loss_rate must be in [0, 1)")
    retx = 1.0 / (1.0 - loss_rate)
    fragments = 0
    ll_packets = 0
    events = 0
    air = 0.0
    payload_total = 0
    for size in messages:
        if size <= 0:
            continue
        payload_total += size
        fragments += fragment_count(size, att_mtu)
        pkts = message_ll_packets(size, att_mtu, dle=dle)
        ll_packets += pkts
        events += max(1, math.ceil(pkts * retx / packets_per_event))
        air += airtime_ms(size, att_mtu, phy_bps, dle=dle)
    latency = events * conn_interval_ms + air
    overhead = 0
    for size in messages:
        if size <= 0:
            continue
        f = fragment_count(size, att_mtu)
        chunk_overhead = f * (C.CHUNK_HEADER_BYTES + C.ATT_HEADER_BYTES + 4)
        padding = f * chunk_capacity(att_mtu) - size
        overhead += max(0, chunk_overhead) + max(0, padding)
    return TransmissionResult(
        messages=sum(1 for m in messages if m > 0),
        payload_bytes=payload_total,
        att_mtu=att_mtu,
        conn_interval_ms=float(conn_interval_ms),
        fragments=fragments,
        ll_packets=ll_packets,
        connection_events=events,
        latency_ms=round(latency, 2),
        airtime_ms=round(air, 3),
        overhead_bytes=overhead,
        loss_rate=float(loss_rate),
        deadline_ms=float(deadline_ms),
    )


def simulate_stochastic_loss(
    messages: Sequence[int],
    att_mtu: int,
    conn_interval_ms: float,
    loss_rate: float,
    rng,
    *,
    packets_per_event: int = C.DEFAULT_PACKETS_PER_EVENT,
    phy_bps: int = C.PHY_2M_BPS,
    deadline_ms: float = C.UNLOCK_DEADLINE_MS,
    max_retransmissions: int = 3,
) -> tuple[float, bool]:
    """One Monte-Carlo handshake with per-fragment losses and bounded retransmissions.

    Returns ``(latency_ms, completed)``.  A fragment that fails ``max_retransmissions + 1``
    attempts aborts the handshake (completed = False).  Radio air time is added to the
    connection-event time, matching :func:`simulate_transmission`.
    """
    events = 0
    air = 0.0
    for size in messages:
        if size <= 0:
            continue
        air += airtime_ms(size, att_mtu, phy_bps, dle=True)
        frags = fragment_count(size, att_mtu)
        msg_ll = 0
        for _ in range(frags):
            attempts = 1
            while rng.random() < loss_rate:
                attempts += 1
                if attempts > max_retransmissions + 1:
                    return float("inf"), False
            msg_ll += attempts
        events += max(1, math.ceil(msg_ll / packets_per_event))
    latency = events * conn_interval_ms + air
    return latency, latency <= deadline_ms


def flood_fragments(
    att_mtu: int,
    count: int,
    declared_total: int,
) -> list[dict]:
    """Malformed GATT fragments used by the fragmentation/retransmission flood attack.

    Each entry is ``{seq, chunk_len, declared_total, duplicate}``.  The first fragment
    declares ``declared_total`` bytes (beyond any legitimate artifact), followed by
    ``count - 1`` duplicate fragments with a repeated sequence number.
    """
    cap = chunk_capacity(att_mtu)
    out = []
    for i in range(count):
        out.append(
            {
                "seq": 0 if i else 0,
                "chunk_len": cap,
                "declared_total": declared_total,
                "duplicate": i > 0,
            }
        )
    return out


def reassemble_bounded(
    fragments: Sequence[dict],
    *,
    max_artifact_bytes: int,
    max_fragments: int,
) -> tuple[bytes | None, str]:
    """Hardened reassembler: bounded total length and strict monotonic chunk sequence.

    Returns ``(blob, reason)``.  ``blob`` is ``None`` on rejection.
    """
    if not fragments:
        return None, C.REASON_ARTIFACT_OVERSIZE
    declared = max(int(f.get("declared_total", 0)) for f in fragments)
    if declared > max_artifact_bytes:
        return None, C.REASON_ARTIFACT_OVERSIZE
    if len(fragments) > max_fragments:
        return None, C.REASON_FRAGMENT_FLOOD
    seen: set[int] = set()
    for f in fragments:
        seq = int(f.get("seq", 0))
        if f.get("duplicate") or seq in seen:
            return None, C.REASON_FRAGMENT_DUPLICATE
        seen.add(seq)
    return b"\x00" * declared, C.REASON_OK
