"""Wire-format helpers for UDS messages used in this lab.

Service 0x29 request layout (ISO 14229-1:2020, service 0x29):

    request  = 0x29 | authenticationTask | [parameters...]
    response = 0x69 | authenticationTask | authenticationReturnParameter | [parameters...]
    negative = 0x7F | 0x29 | NRC

Parameter encodings below mirror the field order documented by
``udsoncan.services.Authentication`` (which follows ISO 14229-1:2020):

    0x00 deAuthenticate            : -
    0x01 verifyCertificateUni      : communicationConfiguration (u8)
                                     certificateClient  (u16 len + bytes)
                                     challengeClient    (u16 len + bytes)
    0x02 verifyCertificateBi       : same as 0x01
    0x03 proofOfOwnership          : proofOfOwnershipClient (u16 len + bytes)
                                     ephemeralPublicKeyClient (u16 len + bytes)
    0x04 transmitCertificate       : certificateEvaluationId (u16)
                                     certificateData (u16 len + bytes)
    0x05 requestChallengeForAuth   : communicationConfiguration (u8)
                                     algorithmIndicator (16 bytes)
    0x06/0x07 verifyProofOfOwner.  : algorithmIndicator (16 bytes)
                                     proofOfOwnershipClient (u16 len + bytes)
                                     challengeClient (u16 len + bytes)
                                     additionalParameter (u16 len + bytes)
    0x08 authenticationConfig      : -

Positive responses (0x69) carry, after the return parameter:
    0x01: challengeServer (tlv), ephemeralPublicKeyServer (tlv)
    0x02: challengeServer (tlv), certificateServer (tlv),
          proofOfOwnershipServer (tlv), ephemeralPublicKeyServer (tlv)
    0x03: sessionKeyInfo (tlv)
    0x00 / 0x04 / 0x08: no further parameters
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .constants import (
    POWN_CONTEXT,
    AuthTask,
    NEGATIVE_RESPONSE_SID,
    POSITIVE_RESPONSE_OFFSET,
    SID,
)


class CodecError(ValueError):
    """Raised when a UDS message cannot be parsed."""


def encode_tlv(data: bytes) -> bytes:
    """u16 big-endian length prefix followed by the bytes."""
    if len(data) > 0xFFFF:
        raise CodecError("TLV payload too long for a 16-bit length field")
    return len(data).to_bytes(2, "big") + bytes(data)


def pown_message(challenge_server: bytes, challenge_client: bytes = b"") -> bytes:
    """The byte string signed for Proof of Ownership in this lab.

    ISO 14229-1 leaves the PoO algorithm OEM-specific. Here both the tester and
    the ECU sign the domain-separated concatenation of both nonces, which binds
    the proof to this exact authentication exchange (no cross-session reuse).
    """
    return POWN_CONTEXT + encode_tlv(bytes(challenge_server)) + encode_tlv(bytes(challenge_client))


class Reader:
    """Bounds-checked reader over a UDS payload."""

    def __init__(self, buf: bytes):
        self.buf = bytes(buf)
        self.pos = 0

    def remaining(self) -> int:
        return len(self.buf) - self.pos

    def u8(self) -> int:
        if self.remaining() < 1:
            raise CodecError("truncated: expected 1 byte")
        value = self.buf[self.pos]
        self.pos += 1
        return value

    def u16(self) -> int:
        if self.remaining() < 2:
            raise CodecError("truncated: expected 2 bytes")
        value = int.from_bytes(self.buf[self.pos : self.pos + 2], "big")
        self.pos += 2
        return value

    def take(self, n: int) -> bytes:
        if self.remaining() < n:
            raise CodecError(f"truncated: expected {n} bytes")
        value = self.buf[self.pos : self.pos + n]
        self.pos += n
        return value

    def tlv(self) -> bytes:
        return self.take(self.u16())

    def rest(self) -> bytes:
        value = self.buf[self.pos :]
        self.pos = len(self.buf)
        return value


# ---------------------------------------------------------------------------
# Request builders
# ---------------------------------------------------------------------------


def _req(sid: int, *parts: bytes) -> bytes:
    return bytes([sid]) + b"".join(parts)


def auth_configuration(suppress: bool = False) -> bytes:
    return _req(SID.AUTHENTICATION, bytes([AuthTask.AUTHENTICATION_CONFIGURATION | (0x80 if suppress else 0)]))


def deauthenticate(suppress: bool = False) -> bytes:
    return _req(SID.AUTHENTICATION, bytes([AuthTask.DEAUTHENTICATE | (0x80 if suppress else 0)]))


def verify_certificate(
    bidirectional: bool,
    certificate_client: bytes,
    challenge_client: bytes = b"",
    communication_configuration: int = 0x00,
    suppress: bool = False,
) -> bytes:
    task = (
        AuthTask.VERIFY_CERTIFICATE_BIDIRECTIONAL
        if bidirectional
        else AuthTask.VERIFY_CERTIFICATE_UNIDIRECTIONAL
    )
    return _req(
        SID.AUTHENTICATION,
        bytes([int(task) | (0x80 if suppress else 0), communication_configuration & 0xFF]),
        encode_tlv(certificate_client),
        encode_tlv(challenge_client),
    )


def proof_of_ownership(
    proof_of_ownership_client: bytes,
    ephemeral_public_key_client: bytes = b"",
    suppress: bool = False,
) -> bytes:
    return _req(
        SID.AUTHENTICATION,
        bytes([AuthTask.PROOF_OF_OWNERSHIP | (0x80 if suppress else 0)]),
        encode_tlv(proof_of_ownership_client),
        encode_tlv(ephemeral_public_key_client),
    )


def transmit_certificate(certificate_evaluation_id: int, certificate_data: bytes) -> bytes:
    return _req(
        SID.AUTHENTICATION,
        bytes([AuthTask.TRANSMIT_CERTIFICATE]),
        certificate_evaluation_id.to_bytes(2, "big"),
        encode_tlv(certificate_data),
    )


def request_challenge(algorithm_indicator: bytes, communication_configuration: int = 0x00) -> bytes:
    if len(algorithm_indicator) != 16:
        raise CodecError("algorithmIndicator must be exactly 16 bytes")
    return _req(
        SID.AUTHENTICATION,
        bytes([AuthTask.REQUEST_CHALLENGE_FOR_AUTHENTICATION, communication_configuration & 0xFF]),
        algorithm_indicator,
    )


# UDS helpers for the diagnostic access-control demo -------------------------


def session_control(session: int) -> bytes:
    return _req(SID.DIAGNOSTIC_SESSION_CONTROL, bytes([session & 0xFF]))


def tester_present() -> bytes:
    return _req(SID.TESTER_PRESENT, b"\x00")


def security_access_request_seed(level: int = 0x01) -> bytes:
    return _req(SID.SECURITY_ACCESS, bytes([level & 0xFF]))


def security_access_send_key(level: int, key: bytes) -> bytes:
    # ISO 14229-1: requestSeed is the odd sub-function (0x01, 0x03, ...),
    # sendKey is the following even one (0x02, 0x04, ...).
    send_sub = (level | 0x01) + 1
    return _req(SID.SECURITY_ACCESS, bytes([send_sub & 0xFF]), bytes(key))


def read_did(did: int) -> bytes:
    return _req(SID.READ_DATA_BY_IDENTIFIER, did.to_bytes(2, "big"))


def write_did(did: int, data: bytes) -> bytes:
    return _req(SID.WRITE_DATA_BY_IDENTIFIER, did.to_bytes(2, "big"), bytes(data))


def routine_control(routine_id: int, option: bytes = b"", sub: int = 0x01) -> bytes:
    return _req(
        SID.ROUTINE_CONTROL,
        bytes([sub & 0xFF]),
        routine_id.to_bytes(2, "big"),
        option,
    )


def request_download(address: bytes = b"\x00\x00\x00\x00", size: bytes = b"\x00\x00\x10\x00") -> bytes:
    return _req(SID.REQUEST_DOWNLOAD, b"\x00\x44", bytes(address), bytes(size))


# ---------------------------------------------------------------------------
# Parsed representations
# ---------------------------------------------------------------------------


@dataclass
class ParsedResponse:
    """Decoded UDS response."""

    raw: bytes
    sid: int
    positive: bool
    sub: Optional[int] = None          # authenticationTask echo, if 0x69
    return_value: Optional[int] = None  # authenticationReturnParameter
    nrc: Optional[int] = None
    challenge_server: Optional[bytes] = None
    ephemeral_public_key_server: Optional[bytes] = None
    certificate_server: Optional[bytes] = None
    proof_of_ownership_server: Optional[bytes] = None
    session_key_info: Optional[bytes] = None
    payload: bytes = b""

    @property
    def ok(self) -> bool:
        return self.positive and (self.return_value in (None, 0x00) or self.sub == AuthTask.AUTHENTICATION_CONFIGURATION)

    def summary(self) -> str:
        if not self.positive:
            return f"NRC 0x{self.nrc:02X} (SID 0x{self.sid:02X})"
        if self.sub is not None and self.return_value is not None:
            return f"0x69 task=0x{self.sub:02X} return=0x{self.return_value:02X}"
        return f"positive SID 0x{self.sid:02X} payload={self.payload.hex() or '-'}"


def parse_response(data: bytes) -> ParsedResponse:
    """Decode a UDS response (any service; 0x29 fields decoded in detail)."""
    data = bytes(data)
    if not data:
        raise CodecError("empty response")
    if data[0] == NEGATIVE_RESPONSE_SID:
        if len(data) != 3:
            raise CodecError("negative response must be 7F <sid> <nrc>")
        return ParsedResponse(raw=data, sid=data[1], positive=False, nrc=data[2])
    if data[0] != SID.AUTHENTICATION + POSITIVE_RESPONSE_OFFSET:
        sid = data[0]
        return ParsedResponse(raw=data, sid=sid, positive=True, payload=data[1:])

    # 0x69 Authentication positive response
    r = Reader(data[1:])
    task = r.u8()
    rv = r.u8()
    resp = ParsedResponse(raw=data, sid=SID.AUTHENTICATION, positive=True, sub=task, return_value=rv)
    if task in (AuthTask.DEAUTHENTICATE, AuthTask.TRANSMIT_CERTIFICATE, AuthTask.AUTHENTICATION_CONFIGURATION):
        pass
    elif task == AuthTask.VERIFY_CERTIFICATE_UNIDIRECTIONAL:
        resp.challenge_server = r.tlv()
        resp.ephemeral_public_key_server = r.tlv()
    elif task == AuthTask.VERIFY_CERTIFICATE_BIDIRECTIONAL:
        resp.challenge_server = r.tlv()
        resp.certificate_server = r.tlv()
        resp.proof_of_ownership_server = r.tlv()
        resp.ephemeral_public_key_server = r.tlv()
    elif task == AuthTask.PROOF_OF_OWNERSHIP:
        resp.session_key_info = r.tlv()
    else:
        # ACR / unknown task echoes: keep the rest raw
        resp.payload = r.rest()
    if r.remaining():
        raise CodecError(f"trailing bytes in 0x69 response: {r.remaining()}")
    return resp


@dataclass
class ParsedRequest:
    """Decoded UDS request (used by the detector and the ECU helpers)."""

    raw: bytes
    sid: int
    sub: Optional[int] = None
    params: dict[str, Any] = field(default_factory=dict)


def parse_request(data: bytes) -> ParsedRequest:
    """Decode a UDS request. Raises CodecError on malformed 0x29 payloads."""
    data = bytes(data)
    if not data:
        raise CodecError("empty request")
    sid = data[0]
    if sid != SID.AUTHENTICATION:
        # Generic sub-function services: 0x10, 0x27, 0x31, 0x3E
        sub = data[1] if len(data) > 1 and sid in (
            SID.DIAGNOSTIC_SESSION_CONTROL,
            SID.SECURITY_ACCESS,
            SID.ROUTINE_CONTROL,
            SID.TESTER_PRESENT,
        ) else None
        return ParsedRequest(raw=data, sid=sid, sub=sub, params={"data": data[1:]})

    if len(data) < 2:
        raise CodecError("0x29 request without authenticationTask")
    raw_sub = data[1]
    task = raw_sub & 0x7F
    req = ParsedRequest(raw=data, sid=sid, sub=task, params={"suppress": bool(raw_sub & 0x80)})
    r = Reader(data[2:])
    if task == AuthTask.DEAUTHENTICATE or task == AuthTask.AUTHENTICATION_CONFIGURATION:
        if r.remaining():
            raise CodecError("unexpected payload for task 0x00/0x08")
    elif task in (
        AuthTask.VERIFY_CERTIFICATE_UNIDIRECTIONAL,
        AuthTask.VERIFY_CERTIFICATE_BIDIRECTIONAL,
    ):
        req.params["communication_configuration"] = r.u8()
        req.params["certificate_client"] = r.tlv()
        req.params["challenge_client"] = r.tlv()
    elif task == AuthTask.PROOF_OF_OWNERSHIP:
        req.params["proof_of_ownership_client"] = r.tlv()
        req.params["ephemeral_public_key_client"] = r.tlv()
    elif task == AuthTask.TRANSMIT_CERTIFICATE:
        req.params["certificate_evaluation_id"] = r.u16()
        req.params["certificate_data"] = r.tlv()
    elif task in (
        AuthTask.REQUEST_CHALLENGE_FOR_AUTHENTICATION,
        AuthTask.VERIFY_PROOF_OF_OWNERSHIP_UNIDIRECTIONAL,
        AuthTask.VERIFY_PROOF_OF_OWNERSHIP_BIDIRECTIONAL,
    ):
        if task == AuthTask.REQUEST_CHALLENGE_FOR_AUTHENTICATION:
            req.params["communication_configuration"] = r.u8()
        req.params["algorithm_indicator"] = r.take(16)
        if task != AuthTask.REQUEST_CHALLENGE_FOR_AUTHENTICATION:
            req.params["proof_of_ownership_client"] = r.tlv()
            req.params["challenge_client"] = r.tlv()
            req.params["additional_parameter"] = r.tlv()
    else:
        req.params["data"] = r.rest()
        return req
    if r.remaining():
        raise CodecError("trailing bytes in 0x29 request")
    return req
