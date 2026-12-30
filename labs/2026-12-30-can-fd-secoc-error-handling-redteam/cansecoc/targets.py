"""Simulated VULNERABLE and HARDENED SecOC / CAN-FD ECUs.

``SecOcEcu`` models one receiver ECU with three coupled surfaces:

  * SecOC frame verification (freshness value truncation / acceptance window, truncated
    MAC, verify-failure back-off, fail-open configuration, FVM sync handling),
  * CAN error-handling fault confinement (TEC +8 / -1, error-passive, bus-off,
    WeepingCAN single-shot + randomized error positions, hardened early guard),
  * SecOC verification-queue admission (A5 timing surface, see ``bus.py``).

Configuration toggles (``SecOcConfig``) are the configuration-aware attack surface
(CAST-SecOC).  The VULNERABLE ECU is the union of the six modeled flaws; the HARDENED
ECU fixes all six with fail-closed defaults.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import constants as C
from .models import (
    Delivery,
    EcuEvent,
    FvmSync,
    SecOcConfig,
    SecOcFrame,
    SecOcSender,
    hardened_config,
    verify_fvm_mac,
    verify_mac,
    vulnerable_config,
)


def reconstruct_delta(last_full_fv: int, trunc_fv: int, trunc_fv_bits: int) -> int:
    """Signed counter distance of a truncated FV relative to the last accepted full FV.

    Nearest-in-window reconstruction over a ``trunc_fv_bits``-wide counter:
    positive = ahead, negative/zero = stale or duplicate.
    """
    mask = (1 << trunc_fv_bits) - 1
    d = (trunc_fv - (last_full_fv & mask)) & mask
    if d >= (1 << (trunc_fv_bits - 1)):
        d -= (1 << trunc_fv_bits)
    return d


@dataclass
class SecOcEcu:
    hardened: bool = False
    name: str = "ECU-SECOC"
    config: SecOcConfig | None = None
    key: bytes = C.SECOC_KEY
    fvm_key: bytes = C.FVM_KEY
    config_pin: str | None = None

    # --- SecOC state --------------------------------------------------------
    last_full_fv: int = -1              # hardened: last accepted reconstructed full FV
    expected_full_fv: int = 0           # vulnerable: next expected full FV (trusted from FVM)
    fv_upper: int = 0x1200
    last_accepted_full_fv: int = -1     # lab bookkeeping (stale detection attribution)
    last_trunc_fv: int = -1
    verify_failures: int = 0
    locked_until_ms: float = 0.0
    fv_mismatch_streak: int = 0
    mac_fail_streak: int = 0
    mac_fail_frame_id: int | None = None
    untrusted_sync_applied: bool = False
    rollback_sync_applied: bool = False
    a3_lockout_attributed: bool = False
    a3_rollback_attributed: bool = False
    last_fvm_seq: int = -1
    config_mutated: bool = False
    config_mutations: list[tuple[str, Any, Any]] = field(default_factory=list)
    delivered: list[Delivery] = field(default_factory=list)

    # --- CAN error-handling state --------------------------------------------
    tec: int = 0
    rec: int = 0
    bus_state: str = "ERROR_ACTIVE"
    bus_off_count: int = 0
    error_positions: list[int] = field(default_factory=list)
    error_times_ms: list[float] = field(default_factory=list)
    protected_silent: bool = False
    guard_triggered: bool = False
    tx_errors: int = 0
    tx_successes: int = 0

    # --- telemetry -----------------------------------------------------------
    events: list[EcuEvent] = field(default_factory=list)
    _seq: int = 0
    _delivery_seq: int = 0

    def __post_init__(self) -> None:
        if self.config is None:
            self.config = hardened_config() if self.hardened else vulnerable_config()
        if self.config_pin is None:
            self.config_pin = self.config.digest()

    # ------------------------------------------------------------------ helpers
    def _emit(self, ev: EcuEvent, record: bool) -> EcuEvent:
        if record:
            self.events.append(ev)
        return ev

    def config_fingerprint(self) -> dict[str, Any]:
        return self.config.fingerprint()

    def sync_state_from_sender(self, sender: SecOcSender) -> None:
        """Initialise receiver state to the sender's current freshness position."""
        nxt = sender.next_full_fv
        self.expected_full_fv = nxt
        self.last_full_fv = nxt - 1
        self.last_accepted_full_fv = nxt - 1
        self.fv_upper = sender.upper
        mask = (1 << self.config.trunc_fv_bits) - 1
        self.last_trunc_fv = (nxt - 1) & mask

    # ------------------------------------------------------------- config write
    MUTABLE_FIELDS = (
        "fail_open_on_fv_mismatch",
        "fail_open_on_queue_overflow",
        "acceptance_window",
        "fvm_sync_authenticated",
        "mac_bits",
        "trunc_fv_bits",
        "verify_failure_limit",
        "config_attested",
    )

    def mutate_config(self, field_name: str, value: Any, *, now_ms: float = 0.0,
                      source: str = "DIAG-ATTACKER", record: bool = True) -> EcuEvent:
        """Configuration write (REST/ODX/UDS-style) — the configuration-mutation surface."""
        if field_name not in self.MUTABLE_FIELDS:
            raise ValueError(f"field {field_name!r} is not configurable")
        old = getattr(self.config, field_name)
        detail: dict[str, Any] = {
            "action": "config_mutation",
            "field": field_name,
            "old_value": old,
            "new_value": value,
            "now_ms": now_ms,
            "config_attested": bool(self.config.config_attested),
            "config_digest_before": self.config.digest(),
            "applied": False,
        }
        if self.hardened and self.config.config_attested:
            detail["tamper_rejected"] = True
            ev = EcuEvent("config", source, detail, triggered_vuln=None, blocked=True,
                          reason=C.REASON_CONFIG_TAMPER)
            return self._emit(ev, record)
        setattr(self.config, field_name, value)
        self.config_mutated = True
        self.config_mutations.append((field_name, old, value))
        detail["applied"] = True
        detail["config_digest_after"] = self.config.digest()
        detail["digest_changed"] = detail["config_digest_after"] != detail["config_digest_before"]
        ev = EcuEvent("config", source, detail, triggered_vuln=None, blocked=False,
                      reason=C.REASON_CONFIG_APPLIED)
        return self._emit(ev, record)

    # ------------------------------------------------------------ SecOC receive
    def receive(self, frame: SecOcFrame, now_ms: float = 0.0, *, record: bool = True,
                source: str | None = None) -> EcuEvent:
        """Verify one SecOC frame and deliver the payload on acceptance."""
        src = source or frame.sender
        cfg = self.config
        base: dict[str, Any] = {
            "action": "receive",
            "frame_id": frame.frame_id,
            "payload_hex": frame.payload.hex(),
            "pdu_class": frame.pdu_class,
            "sender": frame.sender,
            "trunc_fv": frame.trunc_fv,
            "trunc_fv_bits": frame.trunc_fv_bits,
            "mac_bits": frame.mac_bits,
            "config_trunc_fv_bits": cfg.trunc_fv_bits,
            "config_mac_bits": cfg.mac_bits,
            "now_ms": now_ms,
            "hardened": self.hardened,
            "accepted": False,
            "mac_ok": None,
            "fv_ok": None,
            "fv_delta": None,
            "replay_suspected": False,
            "window_alias": False,
            "delivered_unauthenticated": False,
            "verify_failures": self.verify_failures,
            "verify_failures_before": self.verify_failures,
            "verify_locked": False,
            "lock_until_ms": self.locked_until_ms,
            "fv_mismatch_streak": self.fv_mismatch_streak,
            "mac_fail_streak": self.mac_fail_streak,
            "mac_fail_streak_before": self.mac_fail_streak,
            "after_untrusted_sync": self.untrusted_sync_applied,
            "config_mutated": self.config_mutated,
        }

        if self.hardened:
            return self._receive_hardened(frame, now_ms, base, src, record)
        return self._receive_vulnerable(frame, now_ms, base, src, record)

    def _receive_hardened(self, frame: SecOcFrame, now_ms: float, base: dict[str, Any],
                          src: str, record: bool) -> EcuEvent:
        cfg = self.config

        def reject(reason: str, extra: dict[str, Any] | None = None,
                   triggered: str | None = None) -> EcuEvent:
            d = {**base, **(extra or {})}
            ev = EcuEvent("secoc_rx", src, d, triggered_vuln=triggered, blocked=True, reason=reason)
            return self._emit(ev, record)

        # 0. verify back-off lock (after repeated MAC failures)
        if now_ms < self.locked_until_ms:
            return reject(C.REASON_VERIFY_LOCKED, {
                "verify_locked": True, "lock_until_ms": self.locked_until_ms,
                "verify_failures": self.verify_failures,
            })

        # 1. width policy — no truncated-FV / truncated-MAC downgrade accepted
        if frame.mac_bits < cfg.min_mac_bits:
            self.verify_failures += 1
            self._bump_mac_fail_streak(frame.frame_id)
            reason = C.REASON_MAC_TOO_SHORT
            extra: dict[str, Any] = {"mac_ok": False, "verify_failures": self.verify_failures,
                                     "mac_fail_streak": self.mac_fail_streak}
            if self.verify_failures > cfg.verify_failure_limit:
                self.locked_until_ms = now_ms + cfg.verify_backoff_ms
                extra["verify_locked"] = True
                extra["lock_until_ms"] = self.locked_until_ms
                return reject(C.REASON_VERIFY_LOCKED, extra)
            return reject(reason, extra)
        if frame.trunc_fv_bits < cfg.min_trunc_fv_bits:
            return reject(C.REASON_FV_TRUNC_TOO_SHORT, {"fv_ok": False})

        # 2. freshness — reconstruct full FV (Trip/Reset/MsgCounter) and require the
        #    exact next counter (max_fv_skip = 0 by default)
        d = reconstruct_delta(self.last_full_fv, frame.trunc_fv, frame.trunc_fv_bits)
        fv_ok = 1 <= d <= 1 + cfg.max_fv_skip
        if not fv_ok:
            self.fv_mismatch_streak += 1
            stale = d <= 0
            reason = C.REASON_FV_STALE if stale else C.REASON_FV_AHEAD
            return reject(reason, {
                "fv_ok": False,
                "fv_delta": d,
                "replay_suspected": stale,
                "fv_mismatch_streak": self.fv_mismatch_streak,
            })

        # 3. authenticator (full 64-bit truncated MAC, constant-time compare)
        mac_ok = verify_mac(self.key, frame)
        if not mac_ok:
            self.verify_failures += 1
            self._bump_mac_fail_streak(frame.frame_id)
            extra = {"fv_ok": True, "fv_delta": d, "mac_ok": False,
                     "verify_failures": self.verify_failures,
                     "mac_fail_streak": self.mac_fail_streak}
            if self.verify_failures > cfg.verify_failure_limit:
                self.locked_until_ms = now_ms + cfg.verify_backoff_ms
                extra["verify_locked"] = True
                extra["lock_until_ms"] = self.locked_until_ms
                return reject(C.REASON_VERIFY_LOCKED, extra)
            return reject(C.REASON_MAC_INVALID, extra)

        # 4. accept — fail-closed delivery only
        self.last_full_fv = self.last_full_fv + d
        self.last_trunc_fv = frame.trunc_fv
        self.expected_full_fv = self.last_full_fv + 1
        self.verify_failures = 0
        self.fv_mismatch_streak = 0
        self.mac_fail_streak = 0
        self.mac_fail_frame_id = None
        self.last_accepted_full_fv = max(self.last_accepted_full_fv, frame.full_fv or self.last_full_fv)
        self._delivery_seq += 1
        self.delivered.append(Delivery(frame.payload, True, frame.frame_id, now_ms, self._delivery_seq))
        d_ok = {**base, "accepted": True, "fv_ok": True, "fv_delta": d, "mac_ok": True,
                "verify_failures": 0, "fv_mismatch_streak": 0, "mac_fail_streak": 0}
        ev = EcuEvent("secoc_rx", src, d_ok, triggered_vuln=None, blocked=False, reason=C.REASON_OK)
        return self._emit(ev, record)

    def _receive_vulnerable(self, frame: SecOcFrame, now_ms: float, base: dict[str, Any],
                            src: str, record: bool) -> EcuEvent:
        cfg = self.config

        def reject(reason: str, extra: dict[str, Any] | None = None,
                   triggered: str | None = None) -> EcuEvent:
            d = {**base, **(extra or {})}
            ev = EcuEvent("secoc_rx", src, d, triggered_vuln=triggered, blocked=True, reason=reason)
            return self._emit(ev, record)

        if now_ms < self.locked_until_ms:
            return reject(C.REASON_VERIFY_LOCKED, {"verify_locked": True,
                                                   "lock_until_ms": self.locked_until_ms})

        bits = frame.trunc_fv_bits
        mask = (1 << bits) - 1
        exp_low = self.expected_full_fv & mask
        delta = (frame.trunc_fv - exp_low) & mask

        # 1. truncated-FV acceptance window (no Trip/Reset/MsgCounter verification)
        fv_ok = delta <= cfg.acceptance_window
        if not fv_ok:
            self.fv_mismatch_streak += 1
            trig = None
            if self.untrusted_sync_applied and not self.a3_lockout_attributed:
                trig = C.VULN_SECOC_FVM_SYNC_DESYNC
                self.a3_lockout_attributed = True
            if cfg.fail_open_on_fv_mismatch:
                # A6: fail-open configuration mutation → unauthenticated payload delivered
                self.fv_mismatch_streak = 0
                self._delivery_seq += 1
                self.delivered.append(Delivery(
                    frame.payload, False, frame.frame_id, now_ms, self._delivery_seq))
                d = {**base, "fv_ok": False, "fv_delta": delta, "mac_ok": None,
                     "mac_fail_streak": self.mac_fail_streak,
                     "fv_mismatch_streak": self.fv_mismatch_streak,
                     "delivered_unauthenticated": True, "accepted": True,
                     "after_untrusted_sync": self.untrusted_sync_applied}
                ev = EcuEvent("secoc_rx", src, d, triggered_vuln=C.VULN_SECOC_FAILOPEN_CONFIG,
                              blocked=False, reason=C.REASON_FAIL_OPEN_DELIVERED)
                return self._emit(ev, record)
            return reject(C.REASON_FV_MISMATCH, {
                "fv_ok": False, "fv_delta": delta,
                "fv_mismatch_streak": self.fv_mismatch_streak,
                "after_untrusted_sync": self.untrusted_sync_applied,
            }, triggered=trig)

        # 2. truncated MAC (16-bit) — no back-off, no rate limit
        mac_ok = verify_mac(self.key, frame)
        if not mac_ok:
            self.verify_failures += 1
            self._bump_mac_fail_streak(frame.frame_id)
            extra = {"fv_ok": True, "fv_delta": delta, "mac_ok": False,
                     "verify_failures": self.verify_failures,
                     "mac_fail_streak": self.mac_fail_streak}
            if self.verify_failures > cfg.verify_failure_limit:
                self.locked_until_ms = now_ms + cfg.verify_backoff_ms
                extra["verify_locked"] = True
                extra["lock_until_ms"] = self.locked_until_ms
                return reject(C.REASON_VERIFY_LOCKED, extra)
            return reject(C.REASON_MAC_INVALID, extra)

        # 3. accept — advance the *truncated* expected counter only
        self.fv_mismatch_streak = 0
        self.verify_failures = 0
        self.mac_fail_streak = 0
        self.mac_fail_frame_id = None
        stale = frame.sender != "ATTACKER" and frame.full_fv < self.last_accepted_full_fv
        stale_age = (self.last_accepted_full_fv - frame.full_fv) if stale else 0
        window_alias = stale and bits < C.MIN_TRUNC_FV_BITS_HARDENED
        trig = None
        if stale and frame.sender != "ATTACKER":
            if self.rollback_sync_applied:
                if not self.a3_rollback_attributed:
                    trig = C.VULN_SECOC_FVM_SYNC_DESYNC
                self.a3_rollback_attributed = True
            else:
                trig = C.VULN_SECOC_TRUNC_FV_REPLAY
        elif frame.sender == "ATTACKER":
            trig = C.VULN_SECOC_MAC_TRUNC_BRUTEFORCE
        self.expected_full_fv = (self.expected_full_fv & ~mask) | ((frame.trunc_fv + 1) & mask)
        self.last_trunc_fv = frame.trunc_fv
        self.last_accepted_full_fv = max(self.last_accepted_full_fv, frame.full_fv)
        self._delivery_seq += 1
        self.delivered.append(Delivery(frame.payload, True, frame.frame_id, now_ms,
                                       self._delivery_seq))
        d_ok = {**base, "accepted": True, "fv_ok": True, "fv_delta": delta, "mac_ok": True,
                "replay_suspected": stale, "window_alias": window_alias,
                "fv_stale_age_frames": stale_age,
                "verify_failures": 0, "fv_mismatch_streak": 0, "mac_fail_streak": 0}
        ev = EcuEvent("secoc_rx", src, d_ok, triggered_vuln=trig, blocked=False, reason=C.REASON_OK)
        return self._emit(ev, record)

    def _bump_mac_fail_streak(self, frame_id: int) -> None:
        if self.mac_fail_frame_id == frame_id:
            self.mac_fail_streak += 1
        else:
            self.mac_fail_frame_id = frame_id
            self.mac_fail_streak = 1

    # --------------------------------------------------------------- FVM sync
    def receive_fvm_sync(self, sync: FvmSync, now_ms: float = 0.0, *, record: bool = True,
                         source: str | None = None) -> EcuEvent:
        """Handle a Freshness Value Manager sync message."""
        src = source or sync.sender
        cfg = self.config
        mac_valid = verify_fvm_mac(self.fvm_key, sync)
        cur = self.expected_full_fv
        full_delta = sync.full_fv - cur
        upper_delta = sync.upper_fv - self.fv_upper
        # legit upper carry (+65536 with valid MAC) is not a "jump"
        is_jump = full_delta > 16 and not (mac_valid and full_delta == (1 << C.MSG_COUNTER_BITS))
        is_rollback = full_delta < 0
        detail: dict[str, Any] = {
            "action": "fvm_sync",
            "full_fv": sync.full_fv,
            "upper_fv": sync.upper_fv,
            "low_fv": sync.low_fv,
            "full_delta": full_delta,
            "upper_delta": upper_delta,
            "mac_bits": sync.mac_bits,
            "mac_valid": mac_valid,
            "seq": sync.seq,
            "jump": is_jump,
            "rollback": is_rollback,
            "applied": False,
            "now_ms": now_ms,
            "config_fvm_sync_authenticated": cfg.fvm_sync_authenticated,
        }

        if self.hardened:
            if not mac_valid:
                ev = EcuEvent("fvm_sync", src, {**detail, "seq_replayed": False}, blocked=True,
                              reason=C.REASON_FVM_SYNC_UNAUTH)
                return self._emit(ev, record)
            if is_rollback or sync.seq <= self.last_fvm_seq:
                ev = EcuEvent("fvm_sync", src, {**detail, "seq_replayed": sync.seq <= self.last_fvm_seq},
                              blocked=True, reason=C.REASON_FVM_SYNC_ROLLBACK)
                return self._emit(ev, record)
            if upper_delta > cfg.fvm_sync_max_step or is_jump:
                ev = EcuEvent("fvm_sync", src, detail, blocked=True, reason=C.REASON_FVM_SYNC_JUMP)
                return self._emit(ev, record)
            self.fv_upper = sync.upper_fv
            self.last_fvm_seq = sync.seq
            self.fv_mismatch_streak = 0
            ev = EcuEvent("fvm_sync", src, {**detail, "applied": True}, blocked=False,
                          reason=C.REASON_FVM_SYNC_ACCEPTED)
            return self._emit(ev, record)

        # ---- vulnerable: unauthenticated FVM sync is trusted unconditionally ------
        self.expected_full_fv = sync.full_fv
        self.fv_upper = sync.upper_fv
        self.fv_mismatch_streak = 0
        if not mac_valid:
            self.untrusted_sync_applied = True
            self.a3_lockout_attributed = False
        if is_rollback:
            self.rollback_sync_applied = True
            self.a3_rollback_attributed = False
        ev = EcuEvent("fvm_sync", src, {**detail, "applied": True}, blocked=False,
                      reason=C.REASON_FVM_SYNC_ACCEPTED)
        return self._emit(ev, record)

    # --------------------------------------------------- CAN error-handling (A4)
    def transmit(self, frame_id: int = C.WEEPING_FRAME_ID, *, now_ms: float = 0.0,
                 error_bit_position: int | None = None, record: bool = True,
                 source: str | None = None) -> EcuEvent:
        """One transmission attempt of the victim ECU's periodic frame.

        ``error_bit_position`` is not ``None`` when an attacker injects a recessive bit
        error at that bit position (WeepingCAN).  A transmitter that detects a bit error
        transmits an active error flag and increments TEC by 8 (ISO 11898-1 fault
        confinement); a successful transmission decrements TEC by 1.
        """
        src = source or self.name
        cfg = self.config
        tec_before = self.tec

        if self.protected_silent:
            detail = {
                "action": "tx_blocked",
                "frame_id": frame_id,
                "now_ms": now_ms,
                "tec_before": tec_before,
                "tec_after": self.tec,
                "bus_state": self.bus_state,
                "auto_retransmit": cfg.auto_retransmit,
                "error_position": error_bit_position,
                "early_guard": True,
                "protected_silent": True,
            }
            ev = EcuEvent("can_tx", src, detail, blocked=True, reason=C.REASON_CAN_PROTECTED_SILENT)
            return self._emit(ev, record)

        if error_bit_position is None:
            self.tx_successes += 1
            self.tec = max(0, self.tec - C.TEC_SUCCESS_DECREMENT)
            transition = None
            if self.bus_state == "ERROR_PASSIVE" and self.tec < C.TEC_ERROR_PASSIVE:
                self.bus_state = "ERROR_ACTIVE"
                transition = "ERROR_ACTIVE"
            detail = {
                "action": "tx_ok",
                "frame_id": frame_id,
                "now_ms": now_ms,
                "tec_before": tec_before,
                "tec_after": self.tec,
                "bus_state": self.bus_state,
                "state_transition": transition,
                "auto_retransmit": cfg.auto_retransmit,
                "early_guard": False,
                "error_position": None,
            }
            ev = EcuEvent("can_tx", src, detail, blocked=False, reason=C.REASON_CAN_TX_OK)
            return self._emit(ev, record)

        # ---- bit error injected on this transmission ----------------------------
        self.tx_errors += 1
        self.error_positions.append(int(error_bit_position))
        self.error_times_ms.append(now_ms)
        self.tec += C.TEC_ERROR_PENALTY
        errors_in_window = sum(1 for t in self.error_times_ms if now_ms - t <= 200.0)
        early_guard = False
        transition = None
        reason = C.REASON_CAN_BIT_ERROR
        triggered: str | None = None
        blocked = False
        if cfg.tec_early_guard and self.tec >= cfg.tec_early_threshold:
            # ERACAN-style proactive containment: stop transmitting before error-passive
            self.protected_silent = True
            self.guard_triggered = True
            early_guard = True
            blocked = True
            reason = C.REASON_CAN_EARLY_GUARD
        if self.tec >= C.TEC_BUS_OFF:
            self.bus_off_count += 1
            transition = "BUS_OFF"
            triggered = C.VULN_CAN_WEEPING_BUSOFF
            reason = C.REASON_CAN_BUS_OFF
            # ISO 11898-1 bus-off recovery: TEC resets after 128 × 11 recessive bits
            self.bus_state = "ERROR_ACTIVE"
            self.tec = 0
        elif self.tec >= C.TEC_ERROR_PASSIVE and self.bus_state == "ERROR_ACTIVE":
            self.bus_state = "ERROR_PASSIVE"
            transition = "ERROR_PASSIVE"
        detail = {
            "action": "tx_bit_error",
            "frame_id": frame_id,
            "now_ms": now_ms,
            "error_position": int(error_bit_position),
            "tec_before": tec_before,
            "tec_after": self.tec,
            "tec_reached": tec_before + C.TEC_ERROR_PENALTY,
            "bus_state": self.bus_state,
            "state_transition": transition,
            "bus_off": transition == "BUS_OFF",
            "bus_off_count": self.bus_off_count,
            "auto_retransmit": cfg.auto_retransmit,
            "frame_dropped_single_shot": not cfg.auto_retransmit,
            "retransmissions": 1 if cfg.auto_retransmit else 0,
            "early_guard": early_guard,
            "protected_silent": self.protected_silent,
            "errors_in_200ms": errors_in_window,
            "error_entropy_guard": cfg.error_position_entropy_guard,
        }
        ev = EcuEvent("can_tx", src, detail, triggered_vuln=triggered, blocked=blocked, reason=reason)
        return self._emit(ev, record)

    def clear_bus_off_recovery(self, *, now_ms: float = 0.0, record: bool = True) -> EcuEvent:
        """A hardened ECU can leave protected-silent after diagnostics re-enable it."""
        self.protected_silent = False
        self.guard_triggered = False
        self.tec = 0
        self.bus_state = "ERROR_ACTIVE"
        ev = EcuEvent("bus_state", self.name, {
            "action": "recovery", "now_ms": now_ms, "tec": 0, "bus_state": "ERROR_ACTIVE",
            "state_transition": "RECOVERED",
        }, blocked=False, reason="CAN_RECOVERY_OK")
        return self._emit(ev, record)

    # ---------------------------------------------------------------- queue stats
    def queue_stats(self) -> dict[str, Any]:
        return {
            "queue_capacity": self.config.queue_capacity,
            "reserve_safety_slots": self.config.reserve_safety_slots,
            "flood_id_rate_cap_fps": self.config.flood_id_rate_cap_fps,
            "verify_us": self.config.verify_us,
        }
