"""Simulated diagnostic ECU with ISO 14229-1 Service 0x29 (APCE).

The class is a state machine over complete UDS messages:

    handle(request_bytes) -> response_bytes | None

It implements the APCE sub-functions used by AUTOSAR Classic DCM:
0x00 deAuthenticate, 0x01 verifyCertificateUnidirectional,
0x02 verifyCertificateBidirectional, 0x03 proofOfOwnership,
0x04 transmitCertificate, 0x08 authenticationConfiguration.
ACR sub-functions (0x05-0x07) are answered with NRC 0x12, like an
APCE-only DCM.

``VulnerabilityProfile`` switches individual verification steps off so that
the lab can reproduce real-world implementation mistakes on purpose. The
default profile is the hardened reference behaviour.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Callable, Optional

from cryptography import x509

from . import codec
from .codec import CodecError, encode_tlv, parse_request, pown_message
from .constants import (
    ACCESS_MIN_LEVEL,
    CHALLENGE_LENGTH,
    MIN_CLIENT_CHALLENGE_LENGTH,
    NEGATIVE_RESPONSE_SID,
    ROLE_LEVEL,
    AuthReturn,
    AuthTask,
    NRC,
    Role,
    SID,
    Session,
)
from .pki import (
    CertificateBundle,
    CertificateVerifyError,
    TrustStore,
    sign,
    verify_certificate,
    verify_signature,
)


class AuthState(str, Enum):
    UNAUTHENTICATED = "UNAUTHENTICATED"
    CERTIFICATE_VERIFIED = "CERTIFICATE_VERIFIED"
    AUTHENTICATED = "AUTHENTICATED"


@dataclass
class VulnerabilityProfile:
    """Deliberate implementation flaws (all False = hardened reference ECU)."""

    skip_chain_of_trust: bool = False      # trusts any self-signed / foreign-CA certificate
    skip_validity_check: bool = False      # accepts expired or not-yet-valid certificates
    skip_usage_check: bool = False         # ignores KeyUsage / EKU / CA-BasicConstraints
    skip_revocation_check: bool = False    # ignores CRL (revoked tools still work)
    skip_ownership_verification: bool = False  # accepts any proof-of-ownership bytes
    static_challenge: bool = False         # nonce repeats across sessions (weak RNG)

    @classmethod
    def hardened(cls) -> "VulnerabilityProfile":
        return cls()


@dataclass
class PendingAuth:
    certificate: x509.Certificate
    role: Role
    challenge_server: bytes
    challenge_client: bytes
    issued_at: float


def _nrc(sid: int, nrc_code: int) -> bytes:
    return bytes([NEGATIVE_RESPONSE_SID, sid, int(nrc_code)])


DEFAULT_DIDS = {
    0xF190: b"LABVIN00000000001",          # VIN (read-only demo data)
    0xF189: b"SW:1.0.0",                   # application software version
    0xF186: b"\x01",                        # active diagnostic session
    0xC000: b"OEM-CALIBRATION-PARTITION",  # write-protected calibration block
}


class UDS29ECU:
    """Reference ECU with Service 0x29 APCE + simple access-controlled services."""

    def __init__(
        self,
        name: str = "ECU",
        trust_store: Optional[TrustStore] = None,
        ecu_certificate: Optional[CertificateBundle] = None,
        *,
        now: Callable[[], float] = time.time,
        rng: Callable[[int], bytes] = os.urandom,
        profile: Optional[VulnerabilityProfile] = None,
        max_attempts: int = 3,
        lockout_delay_s: float = 30.0,
        challenge_ttl_s: float = 10.0,
        generic_cert_nrc: Optional[int] = None,
        dids: Optional[dict[int, bytes]] = None,
    ):
        self.name = name
        self.trust_store = trust_store or TrustStore()
        self.ecu_certificate = ecu_certificate
        self.now = now
        self.rng = rng
        self.profile = profile or VulnerabilityProfile.hardened()
        self.max_attempts = max_attempts
        self.lockout_delay_s = lockout_delay_s
        self.challenge_ttl_s = challenge_ttl_s
        self.generic_cert_nrc = generic_cert_nrc

        self.dids: dict[int, bytes] = dict(DEFAULT_DIDS if dids is None else dids)
        self.transmitted_certificates: dict[int, bytes] = {}

        # Volatile state
        self.session: Session = Session.DEFAULT
        self.auth_state: AuthState = AuthState.UNAUTHENTICATED
        self.role: Role = Role.UNAUTHENTICATED
        self.pending: Optional[PendingAuth] = None
        self.failed_attempts: int = 0
        self.lockout_until: float = 0.0
        self.issued_challenges: set[bytes] = set()
        self._fixed_challenge: Optional[bytes] = None
        if self.profile.static_challenge:
            # The flawed "nonce": generated once and reused forever
            self._fixed_challenge = bytes(self.rng(CHALLENGE_LENGTH))

        # Human-readable audit trail for the lab output / tests
        self.events: list[str] = []

    # ------------------------------------------------------------------ utils

    def _utc(self, now: float) -> datetime:
        return datetime.fromtimestamp(now, tz=timezone.utc)

    def _clear_pending(self) -> None:
        self.pending = None
        if self.auth_state is AuthState.CERTIFICATE_VERIFIED:
            self.auth_state = AuthState.UNAUTHENTICATED

    def _reset_authentication_state(self) -> None:
        self.auth_state = AuthState.UNAUTHENTICATED
        self.role = Role.UNAUTHENTICATED
        self.pending = None

    def power_cycle(self) -> None:
        """Lose all volatile state, like a real ECU losing KL30.

        Note: a deterministic (static) challenge survives the power cycle in the
        vulnerable profile because it is derived from the flawed RNG design,
        not from session state.
        """
        self.session = Session.DEFAULT
        self._reset_authentication_state()
        self.failed_attempts = 0
        self.lockout_until = 0.0
        self.transmitted_certificates.clear()

    def _require(self, operation: str, sid: int) -> Optional[bytes]:
        needed = ROLE_LEVEL[ACCESS_MIN_LEVEL[operation]]
        have = ROLE_LEVEL[self.role]
        if have < needed:
            self.events.append(
                f"t={self.now():.1f}s ACCESS DENIED {operation} "
                f"(needs {ACCESS_MIN_LEVEL[operation].value}, role={self.role.value})"
            )
            return _nrc(sid, NRC.SECURITY_ACCESS_DENIED)
        return None

    # --------------------------------------------------------------- dispatch

    def handle(self, request: bytes) -> Optional[bytes]:
        request = bytes(request)
        if not request:
            raise CodecError("empty UDS request")
        sid = request[0]
        now = float(self.now())

        if sid == SID.DIAGNOSTIC_SESSION_CONTROL:
            return self._session_control(request, now)
        if sid == SID.TESTER_PRESENT:
            if len(request) != 2:
                return _nrc(sid, NRC.INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT)
            return bytes([SID.TESTER_PRESENT + 0x40, 0x00])
        if sid == SID.READ_DATA_BY_IDENTIFIER:
            return self._read_did(request)
        if sid == SID.WRITE_DATA_BY_IDENTIFIER:
            return self._write_did(request)
        if sid == SID.ROUTINE_CONTROL:
            return self._routine_control(request)
        if sid == SID.REQUEST_DOWNLOAD:
            return self._request_download(request)
        if sid == SID.SECURITY_ACCESS:
            # Hardening: the legacy seed/key service is disabled on this ECU.
            return _nrc(sid, NRC.SERVICE_NOT_SUPPORTED)
        if sid == SID.AUTHENTICATION:
            return self._handle_authentication(request, now)
        return _nrc(sid, NRC.SERVICE_NOT_SUPPORTED)

    # ----------------------------------------------- access-controlled services

    def _session_control(self, request: bytes, now: float) -> bytes:
        if len(request) != 2:
            return _nrc(SID.DIAGNOSTIC_SESSION_CONTROL, NRC.INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT)
        sub = request[1] & 0x7F
        if sub not in (Session.DEFAULT, Session.PROGRAMMING, Session.EXTENDED):
            return _nrc(SID.DIAGNOSTIC_SESSION_CONTROL, NRC.SUB_FUNCTION_NOT_SUPPORTED)
        if sub == Session.PROGRAMMING:
            denied = self._require("programming_session", SID.DIAGNOSTIC_SESSION_CONTROL)
            if denied:
                return denied
        elif sub == Session.EXTENDED:
            denied = self._require("extended_session", SID.DIAGNOSTIC_SESSION_CONTROL)
            if denied:
                return denied
        self.session = Session(sub)
        # ISO 14229: a session change resets the security/authentication level.
        self._reset_authentication_state()
        self.events.append(f"t={now:.1f}s session -> {Session(sub).name}")
        return bytes([0x50, sub, 0x00, 0x32, 0x01, 0xF4])  # P2/P2* timing (lab constant)

    def _read_did(self, request: bytes) -> bytes:
        if len(request) != 3:
            return _nrc(SID.READ_DATA_BY_IDENTIFIER, NRC.INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT)
        did = int.from_bytes(request[1:3], "big")
        denied = self._require("read_did", SID.READ_DATA_BY_IDENTIFIER)
        if denied:
            return denied
        if did not in self.dids:
            return _nrc(SID.READ_DATA_BY_IDENTIFIER, NRC.REQUEST_OUT_OF_RANGE)
        return bytes([0x62]) + request[1:3] + self.dids[did]

    def _write_did(self, request: bytes) -> bytes:
        if len(request) < 4:
            return _nrc(SID.WRITE_DATA_BY_IDENTIFIER, NRC.INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT)
        did = int.from_bytes(request[1:3], "big")
        denied = self._require("write_did", SID.WRITE_DATA_BY_IDENTIFIER)
        if denied:
            return denied
        if did not in self.dids:
            return _nrc(SID.WRITE_DATA_BY_IDENTIFIER, NRC.REQUEST_OUT_OF_RANGE)
        self.dids[did] = request[3:]
        self.events.append(f"t={self.now():.1f}s WRITE DID 0x{did:04X} by {self.role.value}")
        return bytes([0x6E]) + request[1:3]

    def _routine_control(self, request: bytes) -> bytes:
        if len(request) < 4:
            return _nrc(SID.ROUTINE_CONTROL, NRC.INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT)
        sub = request[1]
        denied = self._require("routine_control", SID.ROUTINE_CONTROL)
        if denied:
            return denied
        return bytes([0x71, sub]) + request[2:4] + b"\x00"

    def _request_download(self, request: bytes) -> bytes:
        denied = self._require("request_download", SID.REQUEST_DOWNLOAD)
        if denied:
            return denied
        return bytes([0x74, 0x20, 0x04, 0x00])  # simplified maxNumberOfBlockLength

    # ------------------------------------------------------- service 0x29 (APCE)

    def _handle_authentication(self, request: bytes, now: float) -> Optional[bytes]:
        if len(request) < 2:
            return _nrc(SID.AUTHENTICATION, NRC.INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT)
        raw_sub = request[1]
        task = raw_sub & 0x7F
        suppress = bool(raw_sub & 0x80)
        try:
            req = parse_request(request)
        except CodecError:
            return _nrc(SID.AUTHENTICATION, NRC.INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT)

        response = self._dispatch_authentication(task, req, now)
        if response is None:
            return None
        if suppress and response[0] == SID.AUTHENTICATION + 0x40:
            return None  # suppressPosRspMsgIndicationBit
        return response

    def _dispatch_authentication(self, task: int, req: codec.ParsedRequest, now: float) -> Optional[bytes]:
        sid = SID.AUTHENTICATION

        if task == AuthTask.AUTHENTICATION_CONFIGURATION:
            return bytes([0x69, task, AuthReturn.AUTHENTICATION_CONFIGURATION_APCE])

        if task == AuthTask.DEAUTHENTICATE:
            if self.auth_state is not AuthState.AUTHENTICATED:
                return _nrc(sid, NRC.REQUEST_SEQUENCE_ERROR)
            self._reset_authentication_state()
            self.events.append(f"t={now:.1f}s deAuthenticate -> UNAUTHENTICATED")
            return bytes([0x69, task, AuthReturn.DEAUTHENTICATION_SUCCESSFUL])

        if task in (AuthTask.REQUEST_CHALLENGE_FOR_AUTHENTICATION,
                    AuthTask.VERIFY_PROOF_OF_OWNERSHIP_UNIDIRECTIONAL,
                    AuthTask.VERIFY_PROOF_OF_OWNERSHIP_BIDIRECTIONAL):
            # ACR is out of scope for this APCE-only ECU (as in AUTOSAR DCM).
            return _nrc(sid, NRC.SUB_FUNCTION_NOT_SUPPORTED)

        if task == AuthTask.TRANSMIT_CERTIFICATE:
            cert_data = req.params["certificate_data"]
            try:
                x509.load_der_x509_certificate(cert_data)
            except Exception:  # noqa: BLE001
                return _nrc(sid, NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_FORMAT)
            self.transmitted_certificates[req.params["certificate_evaluation_id"]] = cert_data
            # Storing is not trusting: the stored certificate is never used as a trust anchor.
            return bytes([0x69, task, AuthReturn.REQUEST_ACCEPTED])

        if task in (AuthTask.VERIFY_CERTIFICATE_UNIDIRECTIONAL,
                    AuthTask.VERIFY_CERTIFICATE_BIDIRECTIONAL,
                    AuthTask.PROOF_OF_OWNERSHIP):
            # Lockout handling
            if self.lockout_until:
                if now < self.lockout_until:
                    return _nrc(sid, NRC.REQUIRED_TIME_DELAY_NOT_EXPIRED)
                self.lockout_until = 0.0
                self.failed_attempts = 0
            if task == AuthTask.PROOF_OF_OWNERSHIP:
                return self._proof_of_ownership(req, now)
            return self._verify_certificate_task(task, req, now)

        return _nrc(sid, NRC.SUB_FUNCTION_NOT_SUPPORTED)

    def _verify_certificate_task(self, task: int, req: codec.ParsedRequest, now: float) -> bytes:
        sid = SID.AUTHENTICATION
        if req.params["communication_configuration"] != 0x00:
            # This ECU does not support a session key (COCO must be 0x00).
            return _nrc(sid, NRC.REQUEST_OUT_OF_RANGE)
        certificate_der = req.params["certificate_client"]
        challenge_client = req.params["challenge_client"]
        if len(certificate_der) == 0:
            return _nrc(sid, NRC.INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT)
        bidirectional = task == AuthTask.VERIFY_CERTIFICATE_BIDIRECTIONAL
        if bidirectional and len(challenge_client) < MIN_CLIENT_CHALLENGE_LENGTH:
            return _nrc(sid, NRC.INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT)

        try:
            certificate, role = self._verify_tester_certificate(certificate_der, now)
        except CertificateVerifyError as err:
            self.events.append(f"t={now:.1f}s certificate rejected: {err}")
            self._clear_pending()
            return self._authentication_failure(err.nrc)

        challenge_server = self._new_challenge()
        self.pending = PendingAuth(
            certificate=certificate,
            role=role,
            challenge_server=challenge_server,
            challenge_client=bytes(challenge_client),
            issued_at=now,
        )
        self.auth_state = AuthState.CERTIFICATE_VERIFIED

        if not bidirectional:
            return (
                bytes([0x69, task, AuthReturn.CERTIFICATE_VERIFIED_OWNERSHIP_VERIFICATION_NECESSARY])
                + encode_tlv(challenge_server)
                + encode_tlv(b"")  # ephemeralPublicKeyServer: unused (no session key)
            )

        # Bidirectional: ECU also proves who it is (channel binding / anti-MITM).
        ecu_cert_der = self.ecu_certificate.der if self.ecu_certificate is not None else b""
        proof_server = b""
        if self.ecu_certificate is not None:
            proof_server = sign(
                self.ecu_certificate.private_key,
                pown_message(challenge_server, challenge_client),
            )
        return (
            bytes([0x69, task, AuthReturn.CERTIFICATE_VERIFIED_OWNERSHIP_VERIFICATION_NECESSARY])
            + encode_tlv(challenge_server)
            + encode_tlv(ecu_cert_der)
            + encode_tlv(proof_server)
            + encode_tlv(b"")
        )

    def _proof_of_ownership(self, req: codec.ParsedRequest, now: float) -> bytes:
        sid = SID.AUTHENTICATION
        if self.auth_state is not AuthState.CERTIFICATE_VERIFIED or self.pending is None:
            return _nrc(sid, NRC.REQUEST_SEQUENCE_ERROR)

        pending = self.pending
        if now - pending.issued_at > self.challenge_ttl_s:
            self._clear_pending()
            self.events.append(f"t={now:.1f}s proofOfOwnership rejected: challenge expired")
            return _nrc(sid, NRC.REQUEST_SEQUENCE_ERROR)

        proof = req.params["proof_of_ownership_client"]
        if self.profile.skip_ownership_verification:
            verified = True
        else:
            message = pown_message(pending.challenge_server, pending.challenge_client)
            verified = len(proof) > 0 and verify_signature(pending.certificate, message, proof)

        if not verified:
            # Single-use challenge: burn it after a failed proof attempt.
            self._clear_pending()
            self.events.append(f"t={now:.1f}s proofOfOwnership rejected: invalid signature")
            return self._authentication_failure(NRC.OWNERSHIP_VERIFICATION_FAILED)

        self.role = pending.role
        self.auth_state = AuthState.AUTHENTICATED
        self.pending = None
        self.failed_attempts = 0
        self.events.append(f"t={now:.1f}s authenticated as {self.role.value}")
        return (
            bytes([0x69, AuthTask.PROOF_OF_OWNERSHIP, AuthReturn.OWNERSHIP_VERIFIED_AUTHENTICATION_COMPLETE])
            + encode_tlv(b"")  # sessionKeyInfo: unused
        )

    # ------------------------------------------------------------ verification

    def _verify_tester_certificate(self, certificate_der: bytes, now: float):
        return verify_certificate(
            certificate_der,
            self.trust_store,
            self._utc(now),
            check_validity=not self.profile.skip_validity_check,
            check_chain_of_trust=not self.profile.skip_chain_of_trust,
            check_usage=not self.profile.skip_usage_check,
            check_revocation=not self.profile.skip_revocation_check,
        )

    def _authentication_failure(self, specific_nrc: int) -> bytes:
        self.failed_attempts += 1
        send_nrc = int(specific_nrc)
        if self.generic_cert_nrc is not None and 0x50 <= int(specific_nrc) <= 0x57:
            # AUTOSAR DCM "generic NRC" mode: hide which certificate check failed
            send_nrc = int(self.generic_cert_nrc)
        if self.failed_attempts >= self.max_attempts:
            self.lockout_until = float(self.now()) + self.lockout_delay_s
            return _nrc(SID.AUTHENTICATION, NRC.EXCEED_NUMBER_OF_ATTEMPTS)
        return _nrc(SID.AUTHENTICATION, send_nrc)

    def _new_challenge(self) -> bytes:
        if self.profile.static_challenge and self._fixed_challenge is not None:
            return self._fixed_challenge
        for _ in range(16):
            candidate = bytes(self.rng(CHALLENGE_LENGTH))
            if len(candidate) == CHALLENGE_LENGTH and candidate not in self.issued_challenges:
                self.issued_challenges.add(candidate)
                if len(self.issued_challenges) > 4096:
                    # keep memory bounded; freshly added challenge stays
                    self.issued_challenges = {candidate}
                return candidate
        raise RuntimeError("RNG did not produce a fresh challenge")
