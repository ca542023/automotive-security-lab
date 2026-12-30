"""Data models for the CAN-FD / SecOC configuration-aware red-team lab.

Pure Python stdlib (dataclasses, hashlib, hmac).  Everything is an in-process model:
``SecOcFrame`` is the on-wire SecOC-protected CAN-FD frame (truncated freshness value +
truncated MAC + payload), ``FvmSync`` is the Freshness Value Manager sync message and
``EcuEvent`` is the telemetry record consumed by the IDS and the fuzzer bookkeeping.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import asdict, dataclass, field
from typing import Any

from . import constants as C


# ---------------------------------------------------------------------------
# SecOC configuration (the configuration-aware attack surface, CAST-SecOC)
# ---------------------------------------------------------------------------


@dataclass
class SecOcConfig:
    """Receiver SecOC configuration.  Every field is a documented cast/config knob."""

    name: str = "VULNERABLE"
    # --- freshness value ---------------------------------------------------
    trunc_fv_bits: int = C.DEFAULT_TRUNC_FV_BITS_VULN
    acceptance_window: int = C.DEFAULT_ACCEPTANCE_WINDOW_VULN   # forward window 1..W
    reconstruct_full_fv: bool = False                           # Trip/Reset/MsgCounter check
    max_fv_skip: int = C.MAX_FV_SKIP_HARDENED
    # --- authenticator -----------------------------------------------------
    mac_bits: int = C.DEFAULT_MAC_BITS_VULN
    min_mac_bits: int = C.DEFAULT_MAC_BITS_VULN
    min_trunc_fv_bits: int = C.DEFAULT_TRUNC_FV_BITS_VULN
    verify_failure_limit: int = 1_000_000          # failures before back-off lockout
    verify_backoff_ms: float = 0.0
    # --- FVM sync ----------------------------------------------------------
    fvm_sync_authenticated: bool = False
    fvm_sync_max_step: int = 1 << 20
    # --- fail-open configuration mutation -----------------------------------
    fail_open_on_fv_mismatch: bool = False
    fail_open_on_queue_overflow: bool = False
    config_attested: bool = False
    # --- verification queue / timing DoS -------------------------------------
    queue_capacity: int = C.DEFAULT_QUEUE_CAPACITY_VULN
    reserve_safety_slots: int = 0
    flood_id_rate_cap_fps: float = 1e12
    verify_us: float = C.VERIFY_US_DEFAULT
    # --- CAN error handling (fault confinement) -------------------------------
    auto_retransmit: bool = True
    tec_early_guard: bool = False
    tec_early_threshold: int = C.TEC_EARLY_GUARD_THRESHOLD
    error_position_entropy_guard: bool = False

    def canonical(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if k != "name"}

    def digest(self) -> str:
        blob = json.dumps(self.canonical(), sort_keys=True, default=str).encode()
        return hashlib.sha256(blob).hexdigest()

    def fingerprint(self) -> dict[str, Any]:
        """What a configuration-aware red teamer learns about the target."""
        return {
            "trunc_fv_bits": self.trunc_fv_bits,
            "mac_bits": self.mac_bits,
            "acceptance_window": self.acceptance_window,
            "reconstruct_full_fv": self.reconstruct_full_fv,
            "fvm_sync_authenticated": self.fvm_sync_authenticated,
            "fail_open_on_fv_mismatch": self.fail_open_on_fv_mismatch,
            "fail_open_on_queue_overflow": self.fail_open_on_queue_overflow,
            "config_attested": self.config_attested,
            "auto_retransmit": self.auto_retransmit,
            "tec_early_guard": self.tec_early_guard,
            "queue_capacity": self.queue_capacity,
            "verify_us": self.verify_us,
        }


def vulnerable_config() -> SecOcConfig:
    return SecOcConfig(
        name="VULNERABLE",
        trunc_fv_bits=C.DEFAULT_TRUNC_FV_BITS_VULN,
        acceptance_window=C.DEFAULT_ACCEPTANCE_WINDOW_VULN,
        reconstruct_full_fv=False,
        mac_bits=C.DEFAULT_MAC_BITS_VULN,
        min_mac_bits=C.DEFAULT_MAC_BITS_VULN,
        min_trunc_fv_bits=C.DEFAULT_TRUNC_FV_BITS_VULN,
        verify_failure_limit=1_000_000,
        verify_backoff_ms=0.0,
        fvm_sync_authenticated=False,
        fvm_sync_max_step=1 << 20,
        fail_open_on_fv_mismatch=False,
        fail_open_on_queue_overflow=False,
        config_attested=False,
        queue_capacity=C.DEFAULT_QUEUE_CAPACITY_VULN,
        reserve_safety_slots=0,
        flood_id_rate_cap_fps=1e12,
        verify_us=C.VERIFY_US_DEFAULT,
        auto_retransmit=False,        # WeepingCAN condition: single-shot without retransmit
        tec_early_guard=False,
        tec_early_threshold=C.TEC_EARLY_GUARD_THRESHOLD,
        error_position_entropy_guard=False,
    )


def hardened_config() -> SecOcConfig:
    return SecOcConfig(
        name="HARDENED",
        trunc_fv_bits=C.DEFAULT_TRUNC_FV_BITS_HARDENED,
        acceptance_window=0,
        reconstruct_full_fv=True,
        max_fv_skip=C.MAX_FV_SKIP_HARDENED,
        mac_bits=C.DEFAULT_MAC_BITS_HARDENED,
        min_mac_bits=C.MIN_MAC_BITS_HARDENED,
        min_trunc_fv_bits=C.MIN_TRUNC_FV_BITS_HARDENED,
        verify_failure_limit=C.VERIFY_FAILURE_LIMIT_HARDENED,
        verify_backoff_ms=C.VERIFY_BACKOFF_MS_HARDENED,
        fvm_sync_authenticated=True,
        fvm_sync_max_step=C.FVM_SYNC_MAX_STEP_HARDENED,
        fail_open_on_fv_mismatch=False,
        fail_open_on_queue_overflow=False,
        config_attested=True,
        queue_capacity=C.DEFAULT_QUEUE_CAPACITY_VULN,
        reserve_safety_slots=C.RESERVED_SAFETY_SLOTS_HARDENED,
        flood_id_rate_cap_fps=C.FLOOD_ID_RATE_CAP_FPS_HARDENED,
        verify_us=C.VERIFY_US_DEFAULT,
        auto_retransmit=True,
        tec_early_guard=True,
        tec_early_threshold=C.TEC_EARLY_GUARD_THRESHOLD,
        error_position_entropy_guard=True,
    )


# ---------------------------------------------------------------------------
# On-wire artefacts
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SecOcFrame:
    """SecOC-protected CAN-FD frame.

    Only ``trunc_fv`` and ``mac`` are on the wire; ``full_fv`` / counters are the
    sender-side bookkeeping kept in the lab record for analysis (a captured frame
    only exposes the truncated freshness value and the truncated authenticator).
    """

    frame_id: int
    payload: bytes
    trunc_fv: int
    trunc_fv_bits: int
    mac: int
    mac_bits: int
    pdu_class: str = "control"       # "safety" | "control" | "body"
    sender: str = "ECU-SENDER"
    msg_counter: int = 0
    full_fv: int = 0

    def with_mac(self, mac: int, *, mac_bits: int | None = None) -> "SecOcFrame":
        return SecOcFrame(
            frame_id=self.frame_id,
            payload=self.payload,
            trunc_fv=self.trunc_fv,
            trunc_fv_bits=self.trunc_fv_bits,
            mac=mac,
            mac_bits=self.mac_bits if mac_bits is None else mac_bits,
            pdu_class=self.pdu_class,
            sender=self.sender,
            msg_counter=self.msg_counter,
            full_fv=self.full_fv,
        )


@dataclass(frozen=True)
class FvmSync:
    """Freshness Value Manager sync message (carries the full current freshness value)."""

    full_fv: int
    seq: int
    mac: int = 0
    mac_bits: int = 0
    sender: str = "FVM"
    ts_ms: float = 0.0

    @property
    def upper_fv(self) -> int:
        return (self.full_fv >> C.MSG_COUNTER_BITS) & ((1 << C.UPPER_FV_BITS) - 1)

    @property
    def low_fv(self) -> int:
        return self.full_fv & ((1 << C.MSG_COUNTER_BITS) - 1)


@dataclass
class Delivery:
    payload: bytes
    authenticated: bool
    frame_id: int
    ts_ms: float
    seq: int


@dataclass
class EcuEvent:
    kind: str          # "secoc_rx" | "fvm_sync" | "config" | "can_tx" | "can_error"
                       # | "bus_state" | "queue" | "timing"
    source: str
    detail: dict[str, Any] = field(default_factory=dict)
    triggered_vuln: str | None = None
    blocked: bool = False
    reason: str | None = None


# ---------------------------------------------------------------------------
# MAC / FVM-Sync MAC primitives (HMAC-SHA256 truncated — stdlib only)
# ---------------------------------------------------------------------------


def compute_mac(
    key: bytes,
    frame_id: int,
    payload: bytes,
    trunc_fv: int,
    trunc_fv_bits: int,
    mac_bits: int,
) -> int:
    """Truncated MAC over (frame_id || payload || trunc_fv || config widths)."""
    if mac_bits <= 0:
        return 0
    msg = (
        frame_id.to_bytes(2, "big")
        + bytes([trunc_fv_bits & 0xFF, mac_bits & 0xFF])
        + payload
        + trunc_fv.to_bytes(2, "big")
    )
    digest = hmac.new(key, msg, hashlib.sha256).digest()
    n_bytes = (mac_bits + 7) // 8
    value = int.from_bytes(digest[:n_bytes], "big")
    return value >> (n_bytes * 8 - mac_bits)


def verify_mac(key: bytes, frame: SecOcFrame) -> bool:
    """Compute the MAC for the frame's declared widths and compare in constant time."""
    if frame.mac_bits <= 0 or frame.mac_bits > 64:
        return False
    expected = compute_mac(
        key, frame.frame_id, frame.payload, frame.trunc_fv,
        frame.trunc_fv_bits, frame.mac_bits,
    )
    return hmac.compare_digest(expected.to_bytes(8, "big"), (frame.mac & ((1 << 64) - 1)).to_bytes(8, "big"))


def compute_fvm_mac(key: bytes, full_fv: int, seq: int, mac_bits: int) -> int:
    msg = b"FVM|" + full_fv.to_bytes(6, "big") + (seq & 0xFFFF).to_bytes(2, "big")
    digest = hmac.new(key, msg, hashlib.sha256).digest()
    n_bytes = (mac_bits + 7) // 8
    value = int.from_bytes(digest[:n_bytes], "big")
    return value >> (n_bytes * 8 - mac_bits)


def verify_fvm_mac(key: bytes, sync: FvmSync) -> bool:
    if sync.mac_bits <= 0 or sync.mac_bits > 64:
        return False
    expected = compute_fvm_mac(key, sync.full_fv, sync.seq, sync.mac_bits)
    return hmac.compare_digest(
        expected.to_bytes(8, "big"), (sync.mac & ((1 << 64) - 1)).to_bytes(8, "big")
    )


# ---------------------------------------------------------------------------
# Sender-side SecOC generator (legitimate traffic)
# ---------------------------------------------------------------------------


class SecOcSender:
    """Legitimate SecOC sender with Trip/Reset upper FV and a 16-bit message counter."""

    def __init__(
        self,
        key: bytes = C.SECOC_KEY,
        frame_id: int = C.SENDER_FRAME_ID,
        *,
        trunc_fv_bits: int = C.DEFAULT_TRUNC_FV_BITS_VULN,
        mac_bits: int = C.DEFAULT_MAC_BITS_VULN,
        upper: int = 0x1200,
        counter: int = 0,
        sender: str = "ECU-SENDER",
        pdu_class: str = "control",
    ) -> None:
        self.key = key
        self.frame_id = frame_id
        self.trunc_fv_bits = trunc_fv_bits
        self.mac_bits = mac_bits
        self.upper = upper & ((1 << C.UPPER_FV_BITS) - 1)
        self.counter = counter & ((1 << C.MSG_COUNTER_BITS) - 1)
        self.sender = sender
        self.pdu_class = pdu_class

    @property
    def next_full_fv(self) -> int:
        return (self.upper << C.MSG_COUNTER_BITS) | self.counter

    @property
    def trunc_mask(self) -> int:
        return (1 << self.trunc_fv_bits) - 1

    def next_frame(self, payload: bytes, *, frame_id: int | None = None,
                   pdu_class: str | None = None) -> SecOcFrame:
        full_fv = self.next_full_fv
        trunc = full_fv & self.trunc_mask
        fid = self.frame_id if frame_id is None else frame_id
        mac = compute_mac(self.key, fid, payload, trunc, self.trunc_fv_bits, self.mac_bits)
        frame = SecOcFrame(
            frame_id=fid,
            payload=bytes(payload),
            trunc_fv=trunc,
            trunc_fv_bits=self.trunc_fv_bits,
            mac=mac,
            mac_bits=self.mac_bits,
            pdu_class=pdu_class or self.pdu_class,
            sender=self.sender,
            msg_counter=self.counter,
            full_fv=full_fv,
        )
        self.counter = (self.counter + 1) & ((1 << C.MSG_COUNTER_BITS) - 1)
        if self.counter == 0:
            self.upper = (self.upper + 1) & ((1 << C.UPPER_FV_BITS) - 1)
        return frame

    def fvm_sync(self, seq: int, *, fvm_key: bytes = C.FVM_KEY, ts_ms: float = 0.0,
                 authenticated: bool = True) -> FvmSync:
        """Legitimate FVM sync advertising the current full FV (authenticated for hardened)."""
        if authenticated:
            mac_bits = 64
            mac = compute_fvm_mac(fvm_key, self.next_full_fv, seq, mac_bits)
        else:
            mac_bits, mac = 0, 0
        return FvmSync(full_fv=self.next_full_fv, seq=seq, mac=mac, mac_bits=mac_bits,
                       sender="FVM", ts_ms=ts_ms)
