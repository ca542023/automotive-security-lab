"""Simulated UDS/ISO-TP ECU target with VULNERABLE and HARDENED profiles.

Models six real-world vulnerability patterns (including 2026 CVEs in automotive
UDS stacks) in an offline, deterministic, in-process simulator.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from .constants import (
    NRC_EXCEEDED_NUMBER_OF_ATTEMPTS,
    NRC_INCORRECT_LENGTH_OR_FORMAT,
    NRC_INVALID_KEY,
    NRC_REQUEST_OUT_OF_RANGE,
    NRC_REQUIRED_TIME_DELAY_NOT_EXPIRED,
    NRC_SECURITY_ACCESS_DENIED,
    NRC_SERVICE_NOT_SUPPORTED,
    NRC_SERVICE_NOT_SUPPORTED_IN_SESSION,
    NRC_SUBFUNCTION_NOT_SUPPORTED,
    SESSION_DEFAULT,
    SESSION_EXTENDED,
    SESSION_PROGRAMMING,
    SID_CLEAR_DIAGNOSTIC_INFO,
    SID_COMMUNICATION_CONTROL,
    SID_DIAGNOSTIC_SESSION_CONTROL,
    SID_ECU_RESET,
    SID_IO_CONTROL_BY_ID,
    SID_NEGATIVE_RESPONSE,
    SID_READ_DATA_BY_ID,
    SID_READ_DTC_INFO,
    SID_REQUEST_DOWNLOAD,
    SID_REQUEST_FILE_TRANSFER,
    SID_ROUTINE_CONTROL,
    SID_SECURITY_ACCESS,
    SID_TESTER_PRESENT,
    SID_WRITE_DATA_BY_ID,
    VULN_0X27_UNDERFLOW,
    VULN_0X38_OVERFLOW,
    VULN_ISOTP_LENGTH_DESYNC,
    VULN_MISSING_AUTH_GATE,
    VULN_SESSION_LOCK_BYPASS,
    VULN_STACK_OVERFLOW,
)
from .isotp import IsoTpFrame


class EcuProfile(str, Enum):
    VULNERABLE = "vulnerable"
    HARDENED = "hardened"


@dataclass(frozen=True)
class EcuResponse:
    """Result of processing a single UDS/ISO-TP request."""

    raw_response: bytes
    crashed: bool = False
    oob_bytes: int = 0
    vuln_triggered: str | None = None
    note: str = ""
    session_after: int = SESSION_DEFAULT
    unlocked_after: bool = False
    locked_after: bool = False

    @property
    def is_negative(self) -> bool:
        return len(self.raw_response) >= 3 and self.raw_response[0] == SID_NEGATIVE_RESPONSE

    @property
    def nrc(self) -> int | None:
        return self.raw_response[2] if self.is_negative else None


@dataclass
class SimulatedUdsEcu:
    """Offline UDS ECU simulator with explicit state machine and CVE models."""

    profile: EcuProfile = EcuProfile.VULNERABLE
    rx_buffer_size: int = 4095
    stack_buf_size: int = 6
    max_auth_attempts: int = 3
    lock_delay_ticks: int = 10

    session: int = SESSION_DEFAULT
    security_unlocked: bool = False
    seed_issued: bool = False
    active_seed: bytes = b"\xA1\xB2\xC3\xD4"
    failed_attempts: int = 0
    lock_until_tick: int = 0
    tick: int = 0
    crash_count: int = 0
    did_store: dict[int, bytes] = field(default_factory=lambda: {0xF190: b"KMHXX000000000001"})

    def reset_state(self) -> None:
        self.session = SESSION_DEFAULT
        self.security_unlocked = False
        self.seed_issued = False
        self.failed_attempts = 0
        self.lock_until_tick = 0

    def _nrc(self, sid: int, nrc: int, vuln: str | None = None, note: str = "") -> EcuResponse:
        return EcuResponse(
            raw_response=bytes([SID_NEGATIVE_RESPONSE, sid, nrc]),
            vuln_triggered=vuln,
            note=note,
            session_after=self.session,
            unlocked_after=self.security_unlocked,
            locked_after=self.tick < self.lock_until_tick,
        )

    def _pos(self, sid: int, data: bytes = b"", vuln: str | None = None, note: str = "") -> EcuResponse:
        return EcuResponse(
            raw_response=bytes([sid + 0x40]) + data,
            vuln_triggered=vuln,
            note=note,
            session_after=self.session,
            unlocked_after=self.security_unlocked,
            locked_after=self.tick < self.lock_until_tick,
        )

    def _expected_key(self, seed: bytes) -> bytes:
        return bytes((b ^ 0x5A) for b in seed)

    def process_isotp(self, frame: IsoTpFrame) -> EcuResponse:
        """Process an ISO-TP frame, optionally triggering header/payload desync."""
        self.tick += 1
        if frame.is_desynced:
            if self.profile == EcuProfile.VULNERABLE:
                self.crash_count += 1
                oob = abs(frame.declared_length - len(frame.payload))
                return EcuResponse(
                    raw_response=b"",
                    crashed=True,
                    oob_bytes=oob,
                    vuln_triggered=VULN_ISOTP_LENGTH_DESYNC,
                    note=f"ISO-TP declared_len={frame.declared_length} != actual={len(frame.payload)}",
                    session_after=self.session,
                    unlocked_after=self.security_unlocked,
                    locked_after=self.tick < self.lock_until_tick,
                )
            sid = frame.payload[0] if frame.payload else 0x00
            return self._nrc(sid, NRC_INCORRECT_LENGTH_OR_FORMAT, note="ISO-TP length mismatch rejected")

        return self.process_uds(frame.payload)

    def process_uds(self, payload: bytes) -> EcuResponse:
        """Process a raw UDS request payload."""
        self.tick += 1
        if not payload:
            return self._nrc(0x00, NRC_INCORRECT_LENGTH_OR_FORMAT, note="empty UDS request")

        sid = payload[0]

        if sid == SID_TESTER_PRESENT:
            if len(payload) < 2:
                return self._nrc(sid, NRC_INCORRECT_LENGTH_OR_FORMAT)
            return self._pos(sid, bytes([payload[1] & 0x7F]))

        if sid == SID_DIAGNOSTIC_SESSION_CONTROL:
            return self._handle_0x10(payload)

        if sid == SID_ECU_RESET:
            if len(payload) < 2:
                return self._nrc(sid, NRC_INCORRECT_LENGTH_OR_FORMAT)
            self.reset_state()
            return self._pos(sid, bytes([payload[1]]))

        if sid == SID_SECURITY_ACCESS:
            return self._handle_0x27(payload)

        if sid == SID_REQUEST_FILE_TRANSFER:
            return self._handle_0x38(payload)

        if sid in (SID_READ_DATA_BY_ID, SID_WRITE_DATA_BY_ID):
            return self._handle_did_service(payload)

        if sid in (SID_ROUTINE_CONTROL, SID_IO_CONTROL_BY_ID):
            return self._handle_privileged_control(payload)

        if sid in (SID_READ_DTC_INFO, SID_CLEAR_DIAGNOSTIC_INFO):
            if len(payload) < 2:
                return self._nrc(sid, NRC_INCORRECT_LENGTH_OR_FORMAT)
            return self._pos(sid, b"\x00")

        if sid in (SID_COMMUNICATION_CONTROL, SID_REQUEST_DOWNLOAD):
            if self.session == SESSION_DEFAULT:
                return self._nrc(sid, NRC_SERVICE_NOT_SUPPORTED_IN_SESSION)
            if not self.security_unlocked:
                return self._nrc(sid, NRC_SECURITY_ACCESS_DENIED)
            return self._pos(sid, b"\x00")

        return self._nrc(sid, NRC_SERVICE_NOT_SUPPORTED)

    def _handle_0x10(self, payload: bytes) -> EcuResponse:
        if len(payload) != 2:
            return self._nrc(SID_DIAGNOSTIC_SESSION_CONTROL, NRC_INCORRECT_LENGTH_OR_FORMAT)
        sub = payload[1]
        if sub not in (SESSION_DEFAULT, SESSION_PROGRAMMING, SESSION_EXTENDED):
            return self._nrc(SID_DIAGNOSTIC_SESSION_CONTROL, NRC_SUBFUNCTION_NOT_SUPPORTED)

        was_locked = self.tick < self.lock_until_tick or self.failed_attempts >= self.max_auth_attempts
        self.session = sub
        self.security_unlocked = False
        self.seed_issued = False

        # Bug 5 (CN121098586A / state hijacking): vulnerable ECU resets lockout on session change
        if self.profile == EcuProfile.VULNERABLE and was_locked:
            self.failed_attempts = 0
            self.lock_until_tick = 0
            return self._pos(
                SID_DIAGNOSTIC_SESSION_CONTROL,
                bytes([sub, 0x00, 0x32, 0x01, 0xF4]),
                vuln=VULN_SESSION_LOCK_BYPASS,
                note="Session transition cleared 0x27 lockout state",
            )

        return self._pos(SID_DIAGNOSTIC_SESSION_CONTROL, bytes([sub, 0x00, 0x32, 0x01, 0xF4]))

    def _handle_0x27(self, payload: bytes) -> EcuResponse:
        # Bug 1 (CVE-2026-54413): missing recv_len >= 2 check -> uint16(1 - 2) = 65535 OOB read
        if len(payload) < 2:
            if self.profile == EcuProfile.VULNERABLE and self.seed_issued:
                self.crash_count += 1
                oob = 65535 - self.rx_buffer_size
                return EcuResponse(
                    raw_response=b"",
                    crashed=True,
                    oob_bytes=oob,
                    vuln_triggered=VULN_0X27_UNDERFLOW,
                    note="CVE-2026-54413 pattern: 1-byte 0x27 after prior 0x27 caused uint16 underflow (65535)",
                    session_after=self.session,
                    unlocked_after=self.security_unlocked,
                    locked_after=self.tick < self.lock_until_tick,
                )
            return self._nrc(SID_SECURITY_ACCESS, NRC_INCORRECT_LENGTH_OR_FORMAT)

        if self.session == SESSION_DEFAULT:
            return self._nrc(SID_SECURITY_ACCESS, NRC_SERVICE_NOT_SUPPORTED_IN_SESSION)

        if self.tick < self.lock_until_tick:
            return self._nrc(SID_SECURITY_ACCESS, NRC_REQUIRED_TIME_DELAY_NOT_EXPIRED)

        sub = payload[1]
        if sub == 0x01:
            self.seed_issued = True
            return self._pos(SID_SECURITY_ACCESS, bytes([0x01]) + self.active_seed)

        if sub == 0x02:
            if not self.seed_issued:
                return self._nrc(SID_SECURITY_ACCESS, NRC_REQUEST_OUT_OF_RANGE)
            key = payload[2:]
            if len(key) != len(self.active_seed):
                return self._nrc(SID_SECURITY_ACCESS, NRC_INCORRECT_LENGTH_OR_FORMAT)
            if key == self._expected_key(self.active_seed):
                self.security_unlocked = True
                self.failed_attempts = 0
                return self._pos(SID_SECURITY_ACCESS, bytes([0x02]))

            self.failed_attempts += 1
            if self.failed_attempts >= self.max_auth_attempts:
                self.lock_until_tick = self.tick + self.lock_delay_ticks
                return self._nrc(SID_SECURITY_ACCESS, NRC_EXCEEDED_NUMBER_OF_ATTEMPTS)
            return self._nrc(SID_SECURITY_ACCESS, NRC_INVALID_KEY)

        return self._nrc(SID_SECURITY_ACCESS, NRC_SUBFUNCTION_NOT_SUPPORTED)

    def _handle_0x38(self, payload: bytes) -> EcuResponse:
        # Bug 2 (GHSA-ph4f-7v39-8hgm): uint16_t(4 + file_path_len) wraps to 0 when file_path_len == 0xFFFC
        if len(payload) < 5:
            return self._nrc(SID_REQUEST_FILE_TRANSFER, NRC_INCORRECT_LENGTH_OR_FORMAT)

        file_path_len = (payload[2] << 8) | payload[3]
        if self.profile == EcuProfile.VULNERABLE:
            wrapped_idx = (4 + file_path_len) & 0xFFFF
            if wrapped_idx <= len(payload) and (4 + file_path_len) > len(payload):
                self.crash_count += 1
                oob = file_path_len - max(0, self.rx_buffer_size - 4)
                return EcuResponse(
                    raw_response=b"",
                    crashed=True,
                    oob_bytes=max(1, oob),
                    vuln_triggered=VULN_0X38_OVERFLOW,
                    note=f"GHSA-ph4f-7v39-8hgm pattern: file_path_len={file_path_len} wrapped uint16 idx={wrapped_idx}",
                    session_after=self.session,
                    unlocked_after=self.security_unlocked,
                    locked_after=self.tick < self.lock_until_tick,
                )
        else:
            if file_path_len == 0 or file_path_len > 256 or (4 + file_path_len) > len(payload):
                return self._nrc(SID_REQUEST_FILE_TRANSFER, NRC_INCORRECT_LENGTH_OR_FORMAT)
            if self.session == SESSION_DEFAULT:
                return self._nrc(SID_REQUEST_FILE_TRANSFER, NRC_SERVICE_NOT_SUPPORTED_IN_SESSION)
            if not self.security_unlocked:
                return self._nrc(SID_REQUEST_FILE_TRANSFER, NRC_SECURITY_ACCESS_DENIED)

        if (4 + file_path_len) > len(payload):
            return self._nrc(SID_REQUEST_FILE_TRANSFER, NRC_INCORRECT_LENGTH_OR_FORMAT)

        return self._pos(SID_REQUEST_FILE_TRANSFER, bytes([payload[1], 0x00]))

    def _handle_did_service(self, payload: bytes) -> EcuResponse:
        sid = payload[0]
        # Bug 3 (CVE-2026-37530 / 42485): uds-c stack buffer overflow when payload_len > 6
        if self.profile == EcuProfile.VULNERABLE and len(payload) > self.stack_buf_size:
            self.crash_count += 1
            return EcuResponse(
                raw_response=b"",
                crashed=True,
                oob_bytes=len(payload) - self.stack_buf_size,
                vuln_triggered=VULN_STACK_OVERFLOW,
                note=f"CVE-2026-37530 pattern: payload len={len(payload)} > stack_buf={self.stack_buf_size}",
                session_after=self.session,
                unlocked_after=self.security_unlocked,
                locked_after=self.tick < self.lock_until_tick,
            )

        if len(payload) < 3:
            return self._nrc(sid, NRC_INCORRECT_LENGTH_OR_FORMAT)

        did = (payload[1] << 8) | payload[2]
        if sid == SID_READ_DATA_BY_ID:
            val = self.did_store.get(did, b"\x00\x01")
            return self._pos(sid, bytes([payload[1], payload[2]]) + val)

        # WriteDataByIdentifier (0x2E)
        if self.session == SESSION_DEFAULT:
            return self._nrc(sid, NRC_SERVICE_NOT_SUPPORTED_IN_SESSION)
        if not self.security_unlocked:
            if self.profile == EcuProfile.VULNERABLE:
                self.did_store[did] = payload[3:]
                return self._pos(
                    sid,
                    bytes([payload[1], payload[2]]),
                    vuln=VULN_MISSING_AUTH_GATE,
                    note="0x2E WriteDataByIdentifier succeeded without 0x27 SecurityAccess",
                )
            return self._nrc(sid, NRC_SECURITY_ACCESS_DENIED)

        self.did_store[did] = payload[3:]
        return self._pos(sid, bytes([payload[1], payload[2]]))

    def _handle_privileged_control(self, payload: bytes) -> EcuResponse:
        sid = payload[0]
        if len(payload) < 4:
            return self._nrc(sid, NRC_INCORRECT_LENGTH_OR_FORMAT)
        if self.session == SESSION_DEFAULT:
            return self._nrc(sid, NRC_SERVICE_NOT_SUPPORTED_IN_SESSION)
        if not self.security_unlocked:
            if self.profile == EcuProfile.VULNERABLE:
                return self._pos(
                    sid,
                    payload[1:4],
                    vuln=VULN_MISSING_AUTH_GATE,
                    note=f"SID {sid:#04x} executed without 0x27 SecurityAccess",
                )
            return self._nrc(sid, NRC_SECURITY_ACCESS_DENIED)
        return self._pos(sid, payload[1:4])
