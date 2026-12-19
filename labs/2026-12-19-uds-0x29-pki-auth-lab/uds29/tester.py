"""Diagnostic tester implementing the client side of UDS 0x29 APCE.

Unidirectional (0x01 + 0x03): the ECU verifies the tester's certificate,
challenges it, and checks the signed proof of ownership.

Bidirectional (0x02 + 0x03): the tester additionally validates the ECU's
certificate and the ECU's own proof over the tester's challenge. This is the
protection against a spoofed ECU / man-in-the-middle on the diagnostic link.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Callable, Optional

from . import codec
from .codec import parse_response, pown_message
from .constants import CHALLENGE_LENGTH, NRC, UDS29_ECU_EKU_OID, AuthReturn, Role
from .pki import (
    CertificateBundle,
    CertificateVerifyError,
    TrustStore,
    sign,
    utcnow,
    verify_certificate,
    verify_signature,
)


@dataclass
class AuthOutcome:
    authenticated: bool
    role: Role = Role.UNAUTHENTICATED
    steps: list[tuple[str, str]] = field(default_factory=list)
    error: Optional[str] = None
    nrc: Optional[int] = None
    challenge_server: Optional[bytes] = None
    return_value: Optional[int] = None

    def describe(self) -> str:
        if self.authenticated:
            return f"AUTHENTICATED as {self.role.value}"
        code = f" (NRC 0x{self.nrc:02X})" if self.nrc is not None else ""
        return f"NOT authenticated{code}: {self.error or 'rejected'}"


class APCEAuthenticationTester:
    """Runs the 0x29 APCE client flow over a VirtualBus."""

    def __init__(
        self,
        bus,
        bundle: CertificateBundle,
        *,
        trust_store_for_ecu: Optional[TrustStore] = None,
        rng: Callable[[int], bytes] = os.urandom,
        now: Callable[[], object] = utcnow,
    ):
        self.bus = bus
        self.bundle = bundle
        self.trust_store_for_ecu = trust_store_for_ecu or TrustStore()
        self.rng = rng
        self.now = now

    def authenticate(self, *, bidirectional: bool = False) -> AuthOutcome:
        steps: list[tuple[str, str]] = []

        # Step 0: discover supported method (APCE expected)
        resp = self.bus.request(codec.auth_configuration())
        parsed = parse_response(resp)
        steps.append(("0x29 0x08 authenticationConfiguration", resp.hex(" ")))
        if not parsed.positive or parsed.return_value != AuthReturn.AUTHENTICATION_CONFIGURATION_APCE:
            return AuthOutcome(
                False,
                steps=steps,
                error=f"unexpected authenticationConfiguration response ({parsed.summary()})",
                nrc=parsed.nrc,
            )

        # Step 1: send our certificate + our challenge
        challenge_client = bytes(self.rng(CHALLENGE_LENGTH))
        req = codec.verify_certificate(bidirectional, self.bundle.der, challenge_client)
        resp = self.bus.request(req)
        parsed = parse_response(resp)
        steps.append(
            (
                f"0x29 0x{'02' if bidirectional else '01'} verifyCertificate "
                f"({self.bundle.label or self.bundle.certificate.subject.rfc4514_string()})",
                f"cert {len(self.bundle.der)}B, challengeClient {challenge_client.hex()} -> {self._short(resp)}",
            )
        )
        if not parsed.positive:
            return AuthOutcome(False, steps=steps, error="certificate rejected", nrc=parsed.nrc)

        rv = parsed.return_value
        challenge_server = parsed.challenge_server or b""
        steps.append(("    ECU return parameter", f"0x{rv:02X}, challengeServer {challenge_server.hex()}"))

        if rv == AuthReturn.CERTIFICATE_VERIFIED:
            # Some implementations complete without proof; unusual, but report truthfully.
            return AuthOutcome(True, role=self.bundle.role or Role.UNAUTHENTICATED, steps=steps,
                               challenge_server=challenge_server, return_value=rv)
        if rv != AuthReturn.CERTIFICATE_VERIFIED_OWNERSHIP_VERIFICATION_NECESSARY:
            return AuthOutcome(False, steps=steps, error=f"unexpected return parameter 0x{rv:02X}",
                               challenge_server=challenge_server, return_value=rv)

        if bidirectional:
            error = self._verify_ecu(parsed, challenge_client, steps)
            if error:
                return AuthOutcome(False, steps=steps, error=error, challenge_server=challenge_server,
                                   return_value=rv)

        # Step 2: prove possession of our private key
        message = pown_message(challenge_server, challenge_client)
        proof = sign(self.bundle.private_key, message)
        resp = self.bus.request(codec.proof_of_ownership(proof))
        parsed = parse_response(resp)
        steps.append(("0x29 0x03 proofOfOwnership", f"sig {len(proof)}B -> {self._short(resp)}"))
        if not parsed.positive:
            return AuthOutcome(False, steps=steps, error="proof of ownership rejected", nrc=parsed.nrc,
                               challenge_server=challenge_server)
        if parsed.return_value != AuthReturn.OWNERSHIP_VERIFIED_AUTHENTICATION_COMPLETE:
            return AuthOutcome(False, steps=steps,
                               error=f"unexpected return parameter 0x{parsed.return_value:02X}",
                               challenge_server=challenge_server, return_value=parsed.return_value)
        return AuthOutcome(True, role=self.bundle.role or Role.UNAUTHENTICATED, steps=steps,
                           challenge_server=challenge_server, return_value=parsed.return_value)

    # ----------------------------------------------------------------- helpers

    def _verify_ecu(self, parsed, challenge_client: bytes, steps: list[tuple[str, str]]) -> Optional[str]:
        """Verify the ECU's certificate chain and its proof (bidirectional mode)."""
        cert_der = parsed.certificate_server or b""
        proof_server = parsed.proof_of_ownership_server or b""
        if not cert_der:
            return "ECU sent no certificate in bidirectional mode"
        try:
            ecu_cert, _role = verify_certificate(
                cert_der,
                self.trust_store_for_ecu,
                self.now(),
                required_eku_oid=UDS29_ECU_EKU_OID,
                require_role=False,
            )
        except CertificateVerifyError as err:
            steps.append(("    ECU certificate", f"REJECTED ({err})"))
            return f"ECU certificate verification failed: {err.detail}"
        message = pown_message(parsed.challenge_server or b"", challenge_client)
        if not verify_signature(ecu_cert, message, proof_server):
            steps.append(("    ECU proofOfOwnership", "REJECTED (bad signature)"))
            return "ECU proof-of-ownership signature is invalid"
        steps.append(
            (
                "    ECU certificate + proof",
                f"verified ({ecu_cert.subject.rfc4514_string()}, sig {len(proof_server)}B)",
            )
        )
        return None

    @staticmethod
    def _short(resp: bytes) -> str:
        if resp is None:
            return "no response"
        if len(resp) <= 12:
            return resp.hex(" ").upper()
        return resp[:10].hex(" ").upper() + f" … ({len(resp)}B)"
