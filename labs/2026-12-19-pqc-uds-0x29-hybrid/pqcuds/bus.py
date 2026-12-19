"""Frame-level transport model: Classic CAN, CAN-FD ISO-TP and DoIP.

The simulator is a *timing and framing* model, not a bit-accurate CAN controller:

* Classic CAN: standard 11-bit identifier, 8 data bytes, 500 kbps. Frame length is
  ``47 + 8*D`` bits (SOF, ID, control, data, CRC-15, ACK, EOF, IFS) plus a 10 % bit
  stuffing allowance.  ISO-TP (ISO 15765-2) payload limit is 4095 bytes (12-bit FF length).
* CAN-FD: 64 data bytes at a 500 kbps nominal / 2 or 5 Mbps data phase.  Frame time is
  ``29 nominal bits`` (SOF..BRS + ACK/EOF/IFS) plus ``(8*D + 26)`` data-phase bits with the
  same 10 % stuffing allowance.  ISO-TP FD uses a 6-byte escape FF header (58 B payload),
  63 B per consecutive frame and supports extended length >4095 B.
* DoIP (ISO 13400-2): 8-byte DoIP header over TCP/IPv4 on 100BASE-TX, Ethernet MTU 1500
  → 1460 B TCP payload per segment, 40 B TCP/IP header per segment, store-and-forward
  delay 0.01 ms per segment.

Latency under background traffic is modelled as ``wire_time / (1 - background_load)``
(a standard contention derating, not a queueing simulation; the DoS PoC does use an
explicit FIFO queue).
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

from .constants import (
    CAN_FD_2M,
    CAN_FD_5M,
    CLASSIC_CAN_500K,
    DOIP_100M,
    BusProfile,
)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class TransportError(Exception):
    """Base class for transport model errors."""


class IsotpPayloadTooLarge(TransportError):
    """Declared or supplied payload exceeds what the transport can carry."""


class IsotpSequenceError(TransportError):
    """Consecutive frame sequence number mismatch."""


class IsotpTruncatedError(TransportError):
    """Reassembled payload is shorter than the declared length."""


class EcuBufferOverflow(TransportError):
    """An ECU receive buffer cannot hold the declared ISO-TP payload."""


# ---------------------------------------------------------------------------
# Frame
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Frame:
    """One link-layer frame.

    ``data`` is the wire payload (ISO-TP PCI + data for CAN/CAN-FD, or DoIP header + UDS
    message for DoIP). ``dlc_bytes`` is the CAN data-field length code in bytes (8 / 64
    for CAN, or the DoIP payload length).
    """

    kind: str                          # "sf" | "ff" | "cf" | "fc" | "doip"
    data: bytes
    dlc_bytes: int
    duration_ms: float = 0.0
    meta: dict = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Frame duration model
# ---------------------------------------------------------------------------

# Bit-level constants (documented in module docstring)
CLASSIC_FRAME_OVERHEAD_BITS = 47
CANFD_NOMINAL_BITS = 29
CANFD_DATA_OVERHEAD_BITS = 26
STUFFING_FACTOR = 1.10

FD_DLC_SIZES = (0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64)


def fd_dlc_bytes(payload_len: int) -> int:
    """Smallest CAN-FD DLC (data length code) in bytes that fits ``payload_len``."""
    for size in FD_DLC_SIZES:
        if size >= payload_len:
            return size
    raise ValueError(f"CAN-FD payload too large: {payload_len} B")


def classic_frame_bits(dlc_bytes: int) -> int:
    return math.ceil((CLASSIC_FRAME_OVERHEAD_BITS + 8 * dlc_bytes) * STUFFING_FACTOR)


def canfd_frame_bits(dlc_bytes: int, nominal_bps: int, data_bps: int) -> float:
    nominal = CANFD_NOMINAL_BITS / nominal_bps
    data = math.ceil((8 * dlc_bytes + CANFD_DATA_OVERHEAD_BITS) * STUFFING_FACTOR) / data_bps
    return (nominal + data) * 1000.0  # ms


def frame_duration_ms(profile: BusProfile, dlc_bytes: int) -> float:
    """Duration of one frame on the wire in milliseconds."""
    if profile.kind == "classic_can":
        return classic_frame_bits(dlc_bytes) / profile.nominal_bitrate_bps * 1000.0
    if profile.kind == "can_fd":
        return canfd_frame_bits(dlc_bytes, profile.nominal_bitrate_bps, profile.data_bitrate_bps)
    if profile.kind == "doip":
        # dlc_bytes here is the full DoIP message length (header + UDS payload)
        segments = max(1, math.ceil(dlc_bytes / profile.max_frame_payload))
        wire_bits = dlc_bytes * 8 + segments * profile.tcp_ip_header_bytes * 8
        return wire_bits / profile.ethernet_bitrate_bps * 1000.0 + segments * 0.01
    raise ValueError(f"unsupported bus kind: {profile.kind}")


# ---------------------------------------------------------------------------
# ISO-TP encode / decode
# ---------------------------------------------------------------------------


def _pad(data: bytes, size: int, pad: int = 0xCC) -> bytes:
    if len(data) > size:
        raise ValueError("padding overflow")
    return data + bytes([pad]) * (size - len(data))


def doip_message(payload: bytes) -> Frame:
    """Wrap a UDS payload in a DoIP diagnostic message (protocol 0x02FD, type 0x8001)."""
    header = bytes([0x02, 0xFD, 0x80, 0x01]) + len(payload).to_bytes(4, "big")
    msg = header + payload
    return Frame(
        kind="doip",
        data=msg,
        dlc_bytes=len(msg),
        duration_ms=frame_duration_ms(DOIP_100M, len(msg)),
        meta={"tcp_segments": max(1, math.ceil(len(msg) / DOIP_100M.max_frame_payload))},
    )


def doip_unwrap(frame: Frame) -> bytes:
    if frame.kind != "doip" or frame.data[:2] != b"\x02\xFD":
        raise TransportError("not a DoIP diagnostic message")
    declared = int.from_bytes(frame.data[4:8], "big")
    payload = frame.data[8:]
    if declared != len(payload):
        raise IsotpTruncatedError(f"DoIP length {declared} != payload {len(payload)}")
    return payload


def isotp_encode(payload: bytes, profile: BusProfile) -> list[Frame]:
    """Encode a UDS payload into ISO-TP frames (plus one FC from the receiver).

    For DoIP a single DoIP diagnostic-message frame is returned.
    """
    n = len(payload)
    if profile.kind == "doip":
        return [doip_message(payload)]
    if profile.kind == "classic_can":
        if n > profile.isotp_max_payload:
            raise IsotpPayloadTooLarge(
                f"{n} B exceeds Classic CAN ISO-TP limit of {profile.isotp_max_payload} B"
            )
        if n <= profile.isotp_sf_payload:
            pci = bytes([n]) + payload
            data = _pad(pci, 8)
            return [Frame("sf", data, 8, frame_duration_ms(profile, 8))]
        # First frame: 12-bit length, 6 payload bytes
        ff = bytes([0x10 | ((n >> 8) & 0x0F), n & 0xFF]) + payload[:6]
        frames = [Frame("ff", _pad(ff, 8), 8, frame_duration_ms(profile, 8))]
        frames.append(_flow_control(profile))
        offset = 6
        seq = 1
        while offset < n:
            chunk = payload[offset:offset + 7]
            cf = bytes([0x20 | (seq & 0x0F)]) + chunk
            frames.append(Frame("cf", _pad(cf, 8, 0xAA), 8, frame_duration_ms(profile, 8)))
            offset += 7
            seq = (seq + 1) & 0x0F
        return frames

    if profile.kind == "can_fd":
        if n > profile.isotp_max_payload:
            raise IsotpPayloadTooLarge(f"{n} B exceeds CAN-FD ISO-TP limit")
        if n <= profile.isotp_sf_payload:
            if n <= 7:
                pci = bytes([n]) + payload
            else:
                pci = bytes([0x00, n]) + payload
            dlc = fd_dlc_bytes(len(pci))
            data = _pad(pci, dlc)
            return [Frame("sf", data, dlc, frame_duration_ms(profile, dlc))]
        # First frame: 4-byte PCI escape + 2-byte length (lab layout) = 6 B PCI, 58 B payload
        if n <= 4095:
            pci = bytes([0x10 | ((n >> 8) & 0x0F), n & 0xFF, 0, 0, 0, 0])
        else:
            pci = bytes([0x10, 0x00]) + n.to_bytes(4, "big")
        first = pci + payload[:profile.isotp_ff_payload]
        dlc = fd_dlc_bytes(len(first))
        frames = [Frame("ff", _pad(first, dlc), dlc, frame_duration_ms(profile, dlc))]
        frames.append(_flow_control(profile))
        offset = profile.isotp_ff_payload
        seq = 1
        while offset < n:
            chunk = payload[offset:offset + profile.isotp_cf_payload]
            cf = bytes([0x20 | (seq & 0x0F)]) + chunk
            dlc = fd_dlc_bytes(len(cf))
            frames.append(Frame("cf", _pad(cf, dlc, 0xAA), dlc, frame_duration_ms(profile, dlc)))
            offset += profile.isotp_cf_payload
            seq = (seq + 1) & 0x0F
        return frames

    raise ValueError(f"unsupported bus kind: {profile.kind}")


def _flow_control(profile: BusProfile) -> Frame:
    # CTS, block size 0 (send all), STmin 0; padded 8 bytes → 8-byte frame
    data = b"\x30\x00\x00" + b"\xCC" * 5
    if profile.kind == "can_fd":
        dlc = 8
        return Frame("fc", data, dlc, frame_duration_ms(profile, dlc))
    return Frame("fc", data, 8, frame_duration_ms(profile, 8))


def isotp_decode(frames: list[Frame], profile: BusProfile) -> bytes:
    """Decode ISO-TP frames into the original payload.

    Flow-control frames are ignored.  Raises on sequence errors, overflow and truncation.
    """
    if profile.kind == "doip":
        dms = [f for f in frames if f.kind == "doip"]
        if len(dms) != 1:
            raise TransportError("expected exactly one DoIP message frame")
        return doip_unwrap(dms[0])

    data_frames = [f for f in frames if f.kind != "fc"]
    if not data_frames:
        raise IsotpTruncatedError("no ISO-TP data frames")

    first = data_frames[0]
    if first.kind == "sf":
        if profile.kind == "classic_can":
            return first.data[1:1 + first.data[0]]
        if first.data[0] == 0x00:
            length = first.data[1]
            return first.data[2:2 + length]
        length = first.data[0]
        return first.data[1:1 + length]

    if first.kind != "ff":
        raise TransportError(f"unexpected first frame kind: {first.kind}")

    if profile.kind == "classic_can":
        declared = ((first.data[0] & 0x0F) << 8) | first.data[1]
        ff_payload = first.data[2:8]
    else:
        if first.data[1] == 0x00 and first.data[0] == 0x10:
            declared = int.from_bytes(first.data[2:6], "big")
        else:
            declared = ((first.data[0] & 0x0F) << 8) | first.data[1]
        ff_payload = first.data[6:]

    if declared > profile.isotp_max_payload:
        raise IsotpPayloadTooLarge(
            f"declared ISO-TP length {declared} B exceeds limit {profile.isotp_max_payload} B"
        )

    buf = bytearray(ff_payload[:declared])
    seq_expected = 1
    for frame in data_frames[1:]:
        if frame.kind != "cf":
            raise TransportError(f"unexpected frame kind in CF position: {frame.kind}")
        seq = frame.data[0] & 0x0F
        if seq != seq_expected:
            raise IsotpSequenceError(
                f"CF sequence {seq} != expected {seq_expected}"
            )
        seq_expected = (seq_expected + 1) & 0x0F
        buf.extend(frame.data[1:])
        if len(buf) >= declared:
            break

    if len(buf) < declared:
        raise IsotpTruncatedError(
            f"declared {declared} B but only {len(buf)} B arrived"
        )
    return bytes(buf[:declared])


@dataclass(frozen=True)
class TransportPlan:
    profile_name: str
    payload_bytes: int
    frames_tx: int
    frames_fc: int
    frames_total: int
    frames_per_kind: dict[str, int]
    wire_ms: float
    with_background_ms: float
    background_load: float
    payload_limit_bytes: int
    fits_transport: bool


def plan_transport(
    payload_bytes: int,
    profile: BusProfile,
    background_load: float | None = None,
) -> TransportPlan:
    """Compute frame counts and latency for a UDS payload without materialising bytes."""
    load = profile.default_background_load if background_load is None else background_load
    if profile.kind == "doip":
        total = 8 + payload_bytes
        segments = max(1, math.ceil(total / profile.max_frame_payload))
        wire = frame_duration_ms(profile, total)
        return TransportPlan(
            profile_name=profile.name,
            payload_bytes=payload_bytes,
            frames_tx=segments,
            frames_fc=0,
            frames_total=segments,
            frames_per_kind={"doip": segments},
            wire_ms=wire,
            with_background_ms=wire / max(1e-9, 1.0 - load),
            background_load=load,
            payload_limit_bytes=profile.isotp_max_payload,
            fits_transport=True,
        )

    payload = bytes(payload_bytes)  # zero-filled stand-in; framing depends only on length
    try:
        frames = isotp_encode(payload, profile)
    except IsotpPayloadTooLarge:
        return TransportPlan(
            profile_name=profile.name,
            payload_bytes=payload_bytes,
            frames_tx=0,
            frames_fc=0,
            frames_total=0,
            frames_per_kind={},
            wire_ms=float("inf"),
            with_background_ms=float("inf"),
            background_load=load,
            payload_limit_bytes=profile.isotp_max_payload,
            fits_transport=False,
        )
    kinds: dict[str, int] = {}
    for f in frames:
        kinds[f.kind] = kinds.get(f.kind, 0) + 1
    tx = sum(1 for f in frames if f.kind != "fc")
    fc = sum(1 for f in frames if f.kind == "fc")
    wire = sum(f.duration_ms for f in frames)
    return TransportPlan(
        profile_name=profile.name,
        payload_bytes=payload_bytes,
        frames_tx=tx,
        frames_fc=fc,
        frames_total=len(frames),
        frames_per_kind=kinds,
        wire_ms=wire,
        with_background_ms=wire / max(1e-9, 1.0 - load),
        background_load=load,
        payload_limit_bytes=profile.isotp_max_payload,
        fits_transport=True,
    )


# ---------------------------------------------------------------------------
# ECU receive buffer model (for the ISO-TP overflow / truncation PoC)
# ---------------------------------------------------------------------------


class EcuReassembler:
    """A small ISO-TP receiver with a fixed buffer.

    With ``strict=True`` a declared length above the buffer is refused (fail-closed).
    With ``strict=False`` the receiver copies until the buffer is full and silently
    truncates — the classic buffer-overflow / truncation flaw used by attack B.
    """

    def __init__(self, profile: BusProfile, buffer_bytes: int, strict: bool = True):
        self.profile = profile
        self.buffer_bytes = buffer_bytes
        self.strict = strict
        self.last_overflow: tuple[int, int] | None = None  # (declared, buffer)

    def accept(self, frames: list[Frame]) -> bytes:
        data_frames = [f for f in frames if f.kind != "fc"]
        if not data_frames:
            raise IsotpTruncatedError("no frames")
        first = data_frames[0]

        if first.kind == "sf":
            declared = first.data[0] if self.profile.kind == "classic_can" else (
                first.data[1] if first.data[0] == 0x00 else first.data[0]
            )
            offset = 1 if self.profile.kind == "classic_can" or first.data[0] != 0x00 else 2
            raw = first.data[offset:offset + declared]
        else:
            if self.profile.kind == "classic_can":
                declared = ((first.data[0] & 0x0F) << 8) | first.data[1]
                ff_payload = first.data[2:8]
            else:
                if first.data[0] == 0x10 and first.data[1] == 0x00:
                    declared = int.from_bytes(first.data[2:6], "big")
                else:
                    declared = ((first.data[0] & 0x0F) << 8) | first.data[1]
                ff_payload = first.data[6:]
            if declared > self.profile.isotp_max_payload:
                raise IsotpPayloadTooLarge(
                    f"declared {declared} B > ISO-TP max {self.profile.isotp_max_payload} B"
                )
            chunks = [ff_payload]
            seq_expected = 1
            for frame in data_frames[1:]:
                if frame.kind != "cf":
                    continue
                seq = frame.data[0] & 0x0F
                if seq != seq_expected:
                    raise IsotpSequenceError(f"CF sequence {seq} != {seq_expected}")
                seq_expected = (seq_expected + 1) & 0x0F
                chunks.append(frame.data[1:])
            raw = b"".join(chunks)

        if declared > self.buffer_bytes:
            self.last_overflow = (declared, self.buffer_bytes)
            if self.strict:
                raise EcuBufferOverflow(
                    f"declared {declared} B exceeds ECU buffer {self.buffer_bytes} B"
                )
            return raw[:self.buffer_bytes]  # silent truncation

        if len(raw) < declared:
            if self.strict:
                raise IsotpTruncatedError(f"declared {declared} B, got {len(raw)} B")
            return raw
        return raw[:declared]
