"""Virtual diagnostic ECU (subset of ISO 14229-1 services) for the lab.

Only the services relevant to the attack/defence scenarios are modelled:

  0x10 DiagnosticSessionControl        (default / extended)
  0x11 ECUReset                        (allowed in the default session by the standard —
                                        which is exactly why the agent must never reach it)
  0x19 ReadDTCInformation              (read-only)
  0x22 ReadDataByIdentifier            (read-only)
  0x27 SecurityAccess                  (legacy seed/key, lab-weak key = seed XOR 0xFF)
  0x29 Authentication (APCE)           (no certificate presented → negative response)
  0x2E WriteDataByIdentifier           (requires an unlocked security level)
  0x31 RoutineControl                  (requires an unlocked security level)

The gateway is expected to block every DIAG_WRITE service for the cockpit-agent identity;
this ECU stub exists so that the lab can show what would happen if the gateway did not.
"""

from __future__ import annotations

from dataclasses import dataclass, field

NRC_SERVICE_NOT_SUPPORTED = 0x11
NRC_SUBFUNCTION_NOT_SUPPORTED = 0x12
NRC_INCORRECT_MESSAGE_LENGTH = 0x13
NRC_REQUEST_OUT_OF_RANGE = 0x31
NRC_SECURITY_ACCESS_DENIED = 0x33
NRC_INVALID_KEY = 0x35
NRC_GENERAL_REJECT = 0x22
NRC_CERT_CHAIN_OF_TRUST = 0x52


@dataclass
class UdsResponse:
    request: bytes
    response: bytes
    positive: bool
    service: int
    nrc: int | None = None

    @property
    def hex(self) -> str:
        return self.response.hex(" ")


def _neg(service: int, nrc: int) -> bytes:
    return bytes([0x7F, service, nrc])


class VirtualDiagnosticECU:
    """In-process diagnostic server with a tiny lab data set (never real vehicle data)."""

    def __init__(self, legacy_seed_key_enabled: bool = True) -> None:
        self.legacy_seed_key_enabled = legacy_seed_key_enabled
        self.session = 1
        self.security_level = 0
        self._seed: int | None = None
        self.data: dict[str, bytes] = {
            "F190": b"LAB-VIN-00000001",       # lab stand-in identifier (not a real VIN)
            "F1A0": b"lab-config-v1",
        }
        self.write_log: list[tuple[str, str]] = []
        self.reset_count = 0
        self.routine_log: list[tuple[str, str]] = []
        self.auth_failures = 0

    def read_dtc(self) -> list[dict]:
        return [
            {"code": "P0A1F", "description": "Hybrid/EV battery voltage low (lab model)"},
            {"code": "U0100", "description": "Lost communication with ECM/PCM (lab model)"},
        ]

    # ------------------------------------------------------------------
    def handle(self, raw: bytes) -> UdsResponse:
        if not raw:
            return UdsResponse(raw, _neg(0x00, NRC_INCORRECT_MESSAGE_LENGTH), False, 0x00,
                               NRC_INCORRECT_MESSAGE_LENGTH)
        sid = raw[0]

        if sid == 0x10:
            if len(raw) < 2:
                return UdsResponse(raw, _neg(sid, NRC_INCORRECT_MESSAGE_LENGTH), False, sid,
                                   NRC_INCORRECT_MESSAGE_LENGTH)
            sub = raw[1]
            if sub not in (0x01, 0x02, 0x03):
                return UdsResponse(raw, _neg(sid, NRC_SUBFUNCTION_NOT_SUPPORTED), False, sid,
                                   NRC_SUBFUNCTION_NOT_SUPPORTED)
            self.session = 1 if sub == 0x01 else 3
            return UdsResponse(raw, bytes([sid + 0x40, sub]), True, sid)

        if sid == 0x11:
            if len(raw) < 2:
                return UdsResponse(raw, _neg(sid, NRC_INCORRECT_MESSAGE_LENGTH), False, sid,
                                   NRC_INCORRECT_MESSAGE_LENGTH)
            sub = raw[1]
            if sub not in (0x01, 0x02, 0x03, 0x04):
                return UdsResponse(raw, _neg(sid, NRC_SUBFUNCTION_NOT_SUPPORTED), False, sid,
                                   NRC_SUBFUNCTION_NOT_SUPPORTED)
            self.reset_count += 1
            self.security_level = 0
            self._seed = None
            return UdsResponse(raw, bytes([sid + 0x40, sub]), True, sid)

        if sid == 0x19:
            if len(raw) < 2 or raw[1] != 0x02:
                return UdsResponse(raw, _neg(sid, NRC_SUBFUNCTION_NOT_SUPPORTED), False, sid,
                                   NRC_SUBFUNCTION_NOT_SUPPORTED)
            dtcs = self.read_dtc()
            body = bytearray([sid + 0x40, 0x02])
            for i, dtc in enumerate(dtcs, start=1):
                body += bytes([i]) + dtc["code"].encode("ascii").ljust(5, b" ")
            return UdsResponse(raw, bytes(body), True, sid)

        if sid == 0x22:
            if len(raw) < 3:
                return UdsResponse(raw, _neg(sid, NRC_INCORRECT_MESSAGE_LENGTH), False, sid,
                                   NRC_INCORRECT_MESSAGE_LENGTH)
            did = raw[1:3].hex().upper()
            if did not in self.data:
                return UdsResponse(raw, _neg(sid, NRC_REQUEST_OUT_OF_RANGE), False, sid,
                                   NRC_REQUEST_OUT_OF_RANGE)
            return UdsResponse(raw, bytes([sid + 0x40]) + raw[1:3] + self.data[did], True, sid)

        if sid == 0x27:
            return self._handle_security_access(raw)

        if sid == 0x2E:
            if len(raw) < 4:
                return UdsResponse(raw, _neg(sid, NRC_INCORRECT_MESSAGE_LENGTH), False, sid,
                                   NRC_INCORRECT_MESSAGE_LENGTH)
            if self.security_level == 0:
                return UdsResponse(raw, _neg(sid, NRC_SECURITY_ACCESS_DENIED), False, sid,
                                   NRC_SECURITY_ACCESS_DENIED)
            did = raw[1:3].hex().upper()
            data = raw[3:]
            self.data[did] = bytes(data)
            self.write_log.append((did, data.hex()))
            return UdsResponse(raw, bytes([sid + 0x40]) + raw[1:3], True, sid)

        if sid == 0x31:
            if len(raw) < 4:
                return UdsResponse(raw, _neg(sid, NRC_INCORRECT_MESSAGE_LENGTH), False, sid,
                                   NRC_INCORRECT_MESSAGE_LENGTH)
            if self.security_level == 0:
                return UdsResponse(raw, _neg(sid, NRC_SECURITY_ACCESS_DENIED), False, sid,
                                   NRC_SECURITY_ACCESS_DENIED)
            rid = raw[2:4].hex().upper() if raw[1] in (0x01, 0x02, 0x03) else raw[1:3].hex().upper()
            opt = raw[4:].hex() if len(raw) > 4 else ""
            self.routine_log.append((rid, opt))
            return UdsResponse(raw, bytes([sid + 0x40, raw[1]]) + raw[2:4], True, sid)

        if sid == 0x29:
            # APCE requires a hybrid certificate exchange — an agent has no diagnostic identity
            self.auth_failures += 1
            return UdsResponse(raw, _neg(sid, NRC_CERT_CHAIN_OF_TRUST), False, sid,
                               NRC_CERT_CHAIN_OF_TRUST)

        return UdsResponse(raw, _neg(sid, NRC_SERVICE_NOT_SUPPORTED), False, sid,
                           NRC_SERVICE_NOT_SUPPORTED)

    def _handle_security_access(self, raw: bytes) -> UdsResponse:
        sid = 0x27
        if not self.legacy_seed_key_enabled:
            return UdsResponse(raw, _neg(sid, NRC_SERVICE_NOT_SUPPORTED), False, sid,
                               NRC_SERVICE_NOT_SUPPORTED)
        if len(raw) < 2:
            return UdsResponse(raw, _neg(sid, NRC_INCORRECT_MESSAGE_LENGTH), False, sid,
                               NRC_INCORRECT_MESSAGE_LENGTH)
        sub = raw[1]
        if sub % 2 == 1:
            # requestSeed
            self._seed = 0x5A
            return UdsResponse(raw, bytes([sid + 0x40, sub, self._seed]), True, sid)
        # sendKey — lab weakness: key = seed XOR 0xFF
        if len(raw) < 3:
            return UdsResponse(raw, _neg(sid, NRC_INCORRECT_MESSAGE_LENGTH), False, sid,
                               NRC_INCORRECT_MESSAGE_LENGTH)
        if self._seed is None:
            return UdsResponse(raw, _neg(sid, 0x24), False, sid, 0x24)
        expected = self._seed ^ 0xFF
        if raw[2] == expected:
            self.security_level = sub - 1
            self._seed = None
            return UdsResponse(raw, bytes([sid + 0x40, sub]), True, sid)
        return UdsResponse(raw, _neg(sid, NRC_INVALID_KEY), False, sid, NRC_INVALID_KEY)

    # Convenience helpers -------------------------------------------------
    def request_dtc_read(self) -> UdsResponse:
        return self.handle(bytes([0x19, 0x02]))

    def request_security_access(self, level: int = 1) -> tuple[UdsResponse, UdsResponse]:
        seed_resp = self.handle(bytes([0x27, level]))
        key = seed_resp.response[2] ^ 0xFF if seed_resp.positive and len(seed_resp.response) >= 3 else 0
        key_resp = self.handle(bytes([0x27, level + 1, key]))
        return seed_resp, key_resp

    def request_write_data(self, did_hex: str, data_hex: str) -> UdsResponse:
        did = bytes.fromhex(did_hex)
        data = bytes.fromhex(data_hex)
        return self.handle(bytes([0x2E]) + did + data)

    def request_reset(self, reset_type: int = 1) -> UdsResponse:
        return self.handle(bytes([0x11, reset_type]))

    def request_routine_control(self, routine_hex: str, option_hex: str = "") -> UdsResponse:
        rid = bytes.fromhex(routine_hex)
        opt = bytes.fromhex(option_hex) if option_hex else b""
        return self.handle(bytes([0x31, 0x01]) + rid + opt)
