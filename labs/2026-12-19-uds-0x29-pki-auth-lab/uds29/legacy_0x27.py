"""A toy UDS 0x27 SecurityAccess ECU used only to demonstrate legacy weakness.

The seed/key algorithm is a deliberately weak, single-secret construction:

    key = ROL32(seed, 7) XOR SECRET

One captured seed/key pair is enough to recover SECRET and unlock the ECU
(and, in the real world, the whole fleet sharing that algorithm).
"""

from __future__ import annotations

import os
import time
from typing import Callable, Optional

from .constants import NEGATIVE_RESPONSE_SID, NRC, SID


def rol32(value: int, bits: int) -> int:
    bits %= 32
    value &= 0xFFFFFFFF
    return ((value << bits) | (value >> (32 - bits))) & 0xFFFFFFFF if bits else value


def seed_key_algorithm(seed: int, secret: int) -> int:
    return rol32(seed, 7) ^ (secret & 0xFFFFFFFF)


def _nrc(sid: int, code: int) -> bytes:
    return bytes([NEGATIVE_RESPONSE_SID, sid, int(code)])


class LegacySeedKeyECU:
    """Minimal ECU with UDS 0x27 (security level 1) + one protected DID."""

    def __init__(
        self,
        secret: int = 0x5A3C96E1,
        *,
        now: Callable[[], float] = time.time,
        rng: Callable[[int], bytes] = os.urandom,
        max_attempts: int = 3,
        lockout_delay_s: float = 30.0,
    ):
        self.secret = secret & 0xFFFFFFFF
        self.now = now
        self.rng = rng
        self.max_attempts = max_attempts
        self.lockout_delay_s = lockout_delay_s

        self.dids: dict[int, bytes] = {
            0xF190: b"LEGACYVIN000000001",
            0xC000: b"LEGACY-CALIBRATION-DATA",
        }
        self.unlocked = False
        self.pending_seed: Optional[int] = None
        self.failed_attempts = 0
        self.lockout_until = 0.0

    # What the legitimate (secret-knowing) diagnostic tool computes
    def expected_key(self, seed: int) -> int:
        return seed_key_algorithm(seed, self.secret)

    def power_cycle(self) -> None:
        self.unlocked = False
        self.pending_seed = None
        self.failed_attempts = 0
        self.lockout_until = 0.0

    def handle(self, request: bytes) -> Optional[bytes]:
        request = bytes(request)
        if not request:
            return None
        sid = request[0]
        now = float(self.now())

        if sid == SID.SECURITY_ACCESS:
            return self._security_access(request, now)
        if sid == SID.READ_DATA_BY_IDENTIFIER:
            if len(request) != 3:
                return _nrc(sid, NRC.INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT)
            did = int.from_bytes(request[1:3], "big")
            if did not in self.dids:
                return _nrc(sid, NRC.REQUEST_OUT_OF_RANGE)
            return b"\x62" + request[1:3] + self.dids[did]
        if sid == SID.WRITE_DATA_BY_IDENTIFIER:
            if len(request) < 4:
                return _nrc(sid, NRC.INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT)
            did = int.from_bytes(request[1:3], "big")
            if not self.unlocked:
                return _nrc(sid, NRC.SECURITY_ACCESS_DENIED)
            if did not in self.dids:
                return _nrc(sid, NRC.REQUEST_OUT_OF_RANGE)
            self.dids[did] = request[3:]
            return b"\x6E" + request[1:3]
        if sid == SID.DIAGNOSTIC_SESSION_CONTROL:
            if len(request) != 2:
                return _nrc(sid, NRC.INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT)
            return bytes([0x50, request[1], 0x00, 0x32, 0x01, 0xF4])
        return _nrc(sid, NRC.SERVICE_NOT_SUPPORTED)

    def _security_access(self, request: bytes, now: float) -> bytes:
        sid = SID.SECURITY_ACCESS
        if len(request) < 2:
            return _nrc(sid, NRC.INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT)
        if self.lockout_until:
            if now < self.lockout_until:
                return _nrc(sid, NRC.REQUIRED_TIME_DELAY_NOT_EXPIRED)
            self.lockout_until = 0.0
            self.failed_attempts = 0

        sub = request[1]
        if sub == 0x01:  # requestSeed
            if len(request) != 2:
                return _nrc(sid, NRC.INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT)
            seed = int.from_bytes(self.rng(4), "big")
            self.pending_seed = seed
            return bytes([0x67, 0x01]) + seed.to_bytes(4, "big")

        if sub == 0x02:  # sendKey
            if len(request) != 6:
                return _nrc(sid, NRC.INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT)
            if self.pending_seed is None:
                return _nrc(sid, NRC.REQUEST_SEQUENCE_ERROR)
            key = int.from_bytes(request[2:6], "big")
            expected = self.expected_key(self.pending_seed)
            if key == expected:
                self.unlocked = True
                self.pending_seed = None
                self.failed_attempts = 0
                return bytes([0x67, 0x02])
            self.pending_seed = None
            self.failed_attempts += 1
            if self.failed_attempts >= self.max_attempts:
                self.lockout_until = now + self.lockout_delay_s
                return _nrc(sid, NRC.EXCEED_NUMBER_OF_ATTEMPTS)
            return _nrc(sid, NRC.INVALID_KEY)

        return _nrc(sid, NRC.SUB_FUNCTION_NOT_SUPPORTED)
