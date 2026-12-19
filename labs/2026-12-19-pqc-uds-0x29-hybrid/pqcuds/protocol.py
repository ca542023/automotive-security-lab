"""UDS 0x29 APCE over a post-quantum hybrid profile (lab state machine).

Wire format (lab, compatible in spirit with ISO 14229-1:2020/2026 APCE):

    request  29 01 | COCO(1) | u16 cert_field_len | cert_field
    response 69 01 11 | u16 challenge_len | challenge(32)
    request  29 03 | u16 proof_len | proof_container
    response 69 03 12
    negative 7F 29 <NRC>

``cert_field`` is either

* a compact hybrid certificate container (see :meth:`HybridCert.to_bytes`), or
* a **cache reference** ``C1 | cert_id(4) | cert_hash_prefix(8)`` (13 B, lab extension), or
* a classical X.509 DER certificate (legacy / downgraded path).

An ECU emits a structured event trace so that the IDS in :mod:`pqcuds.detector` can score
the same traffic the ECU processed.
"""

from __future__ import annotations

import hashlib
import os
import time
from dataclasses import dataclass, field, replace
from typing import Any

from . import constants as C
from .crypto import (
    CertificateError,
    HybridCert,
    HybridSignature,
    LabPQC,
    ProofError,
    TesterIdentity,
    cert_public_keys,
    sign_proof_of_ownership,
    verify_certificate,
    verify_proof_of_ownership,
)
from .pki import CacheEntry, CertificateCache


# ---------------------------------------------------------------------------
# Trace
# ---------------------------------------------------------------------------


@dataclass
class TraceEvent:
    t: float                       # seconds (simulated)
    src: str                       # "tester" | "ecu" | "attacker" | "transport" | "mitm"
    event: str
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = {"t": self.t, "src": self.src, "event": self.event}
        d.update(self.data)
        return d


class Trace:
    def __init__(self, t0: float = 0.0):
        self.t = t0
        self.events: list[TraceEvent] = []

    def emit(self, src: str, event: str, **data: Any) -> TraceEvent:
        ev = TraceEvent(self.t, src, event, data)
        self.events.append(ev)
        return ev

    def advance_ms(self, ms: float) -> None:
        self.t += max(0.0, ms) / 1000.0

    def to_dicts(self) -> list[dict[str, Any]]:
        return [e.to_dict() for e in self.events]

    def __iter__(self):
        return iter(self.events)

    def __len__(self) -> int:
        return len(self.events)


# ---------------------------------------------------------------------------
# ECU policy
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EcuPolicy:
    # Negotiation / algorithm policy
    require_hybrid: bool = True
    allow_classical_downgrade: bool = False      # VULN if True
    allowed_pqc_algs: tuple[str, ...] = ("ML-DSA-44", "ML-DSA-65")
    # Certificate caching
    cert_cache_enabled: bool = True
    cache_bind_full_hash: bool = True            # VULN if False (32-bit id only)
    cache_check_epoch: bool = True               # VULN if False (stale revoked cert)
    cache_check_ref_hash: bool = True            # VULN if False
    # Parsing
    strict_tlv_length: bool = True               # VULN if False
    accept_truncated_pqc_as_classical: bool = False  # VULN if True
    rx_buffer_bytes: int = 4096
    # DoS controls
    rate_limit_enabled: bool = True              # VULN if False
    max_proof_attempts_per_window: int = 5
    attempt_window_s: float = 10.0
    classical_first_gate: bool = True

    def vulnerable(self, **overrides: Any) -> "EcuPolicy":
        return replace(self, **overrides)


HARDENED = EcuPolicy()

# Individual flaw profiles (each flips exactly one check)
VULN_ALLOW_DOWNGRADE = HARDENED.vulnerable(allow_classical_downgrade=True, require_hybrid=False)
VULN_CACHE_NO_HASH_BIND = HARDENED.vulnerable(cache_bind_full_hash=False)
VULN_CACHE_NO_EPOCH = HARDENED.vulnerable(cache_check_epoch=False)
VULN_NO_RATE_LIMIT = HARDENED.vulnerable(rate_limit_enabled=False)
VULN_LENIENT_LENGTH = HARDENED.vulnerable(strict_tlv_length=False)
VULN_TRUNCATED_FALLBACK = HARDENED.vulnerable(
    strict_tlv_length=False, accept_truncated_pqc_as_classical=True
)


# ---------------------------------------------------------------------------
# UDS helpers
# ---------------------------------------------------------------------------


def nrc_response(nrc: int) -> bytes:
    return bytes([C.SID_NEGATIVE_RESPONSE, C.SID_AUTHENTICATION, nrc])


def positive(rest: bytes) -> bytes:
    return bytes([0x69]) + rest


def build_config_request() -> bytes:
    return bytes([C.SID_AUTHENTICATION, C.TASK_AUTHENTICATION_CONFIGURATION])


def build_verify_cert_request(cert_field: bytes, coco: int = 0x00, challenge_client: bytes | None = None) -> bytes:
    req = bytes([C.SID_AUTHENTICATION, C.TASK_VERIFY_CERT_UNIDIRECTIONAL, coco])
    req += len(cert_field).to_bytes(2, "big") + cert_field
    if challenge_client is not None:
        req += len(challenge_client).to_bytes(2, "big") + challenge_client
    return req


def build_proof_request(proof_container: bytes) -> bytes:
    return (
        bytes([C.SID_AUTHENTICATION, C.TASK_PROOF_OF_OWNERSHIP])
        + len(proof_container).to_bytes(2, "big")
        + proof_container
    )


def parse_negative(resp: bytes) -> int | None:
    if len(resp) == 3 and resp[0] == C.SID_NEGATIVE_RESPONSE and resp[1] == C.SID_AUTHENTICATION:
        return resp[2]
    return None


def parse_challenge(resp: bytes) -> bytes | None:
    if len(resp) >= 5 and resp[0] == 0x69 and resp[1] == C.TASK_VERIFY_CERT_UNIDIRECTIONAL:
        if resp[2] != C.RET_CERT_VERIFIED_NEED_POO:
            return None
        ln = int.from_bytes(resp[3:5], "big")
        return resp[5:5 + ln]
    return None


# ---------------------------------------------------------------------------
# ECU
# ---------------------------------------------------------------------------


class PqcUds29Ecu:
    def __init__(
        self,
        lab: LabPQC,
        policy: EcuPolicy = HARDENED,
        cache: CertificateCache | None = None,
        seed: bytes | None = None,
        clock_offset: float = 0.0,
    ):
        self.lab = lab
        self.policy = policy
        self.cache = cache if cache is not None else CertificateCache(revocation_epoch=1)
        self._rng = seed or os.urandom(32)
        self._rng_counter = 0
        self.now_offset = clock_offset
        self.revoked_cert_ids: set[bytes] = set()

        # session state
        self.state = "UNAUTHENTICATED"
        self.challenge: bytes | None = None
        self.session_cert_hash: bytes | None = None
        self.session_ec_pub: Any = None
        self.session_mldsa_pub: Any = None
        self.session_role: str | None = None
        self.session_algo: str | None = None
        self.challenge_issued_at: float = 0.0
        self.challenge_ttl_s: float = 10.0
        self.authenticated_role: str | None = None
        self.proof_failure_times: list[float] = []
        self.proof_attempts_since_challenge = 0
        self.lockout_until: float = 0.0
        self.advertised_hybrid: bool = policy.require_hybrid and bool(policy.allowed_pqc_algs)
        self.trace: Trace | None = None

    # -- helpers -----------------------------------------------------------

    def bind_trace(self, trace: Trace) -> None:
        self.trace = trace

    def _emit(self, event: str, **data: Any) -> None:
        if self.trace is not None:
            self.trace.emit("ecu", event, **data)

    def _now(self) -> float:
        return time.time() + self.now_offset

    def _fresh_challenge(self) -> bytes:
        self._rng_counter += 1
        return hashlib.sha256(
            self._rng + self._rng_counter.to_bytes(4, "big") + os.urandom(8)
        ).digest()[:32]

    def revoke(self, cert_or_id: Any, new_epoch: int | None = None) -> None:
        cid = cert_or_id.cert_id if isinstance(cert_or_id, HybridCert) else cert_or_id
        self.revoked_cert_ids.add(cid)
        self.cache.revoked_ids.add(cid)
        self.cache.entries.pop(cid, None)
        if new_epoch is not None:
            self.cache.advance_revocation_epoch(new_epoch)
        elif self.cache.revocation_epoch == 0:
            self.cache.advance_revocation_epoch(1)

    def advance_epoch_without_invalidation(self, new_epoch: int) -> None:
        """Simulate a CRL epoch bump where a cached entry was not refreshed (stale cache)."""
        self.cache.revocation_epoch = new_epoch

    def _reset_session(self) -> None:
        self.state = "UNAUTHENTICATED"
        self.challenge = None
        self.session_cert_hash = None
        self.session_ec_pub = None
        self.session_mldsa_pub = None
        self.session_role = None
        self.session_algo = None
        self.proof_attempts_since_challenge = 0

    # -- 0x29 0x08 authenticationConfiguration ------------------------------

    def handle_configuration(self) -> bytes:
        algs: list[int] = []
        if "ML-DSA-44" in self.policy.allowed_pqc_algs:
            algs.append(C.ALG_ID_HYBRID_44)
        if "ML-DSA-65" in self.policy.allowed_pqc_algs:
            algs.append(C.ALG_ID_HYBRID_65)
        if not self.policy.require_hybrid or self.policy.allow_classical_downgrade:
            algs.append(C.ALG_ID_CLASSICAL)
        self.advertised_hybrid = any(C.ALG_ID_TO_MLDSA.get(a) for a in algs)
        self._emit(
            "uds29.config",
            return_parameter=C.RET_CONFIG_APCE,
            algs=algs,
            advertises_hybrid=self.advertised_hybrid,
            advertises_classical=C.ALG_ID_CLASSICAL in algs,
        )
        return positive(bytes([C.TASK_AUTHENTICATION_CONFIGURATION, C.RET_CONFIG_APCE, len(algs)]) + bytes(algs))

    # -- 0x29 0x01 verifyCertificateUnidirectional -------------------------

    def handle_verify_certificate(self, request: bytes, receive_ms: float = 0.0) -> bytes:
        if self.trace is not None and receive_ms:
            self.trace.advance_ms(receive_ms)
        if len(request) < 5 or request[0] != C.SID_AUTHENTICATION:
            return nrc_response(C.NRC_INCORRECT_MESSAGE_LENGTH)
        if request[1] != C.TASK_VERIFY_CERT_UNIDIRECTIONAL:
            return nrc_response(C.NRC_SUBFUNCTION_NOT_SUPPORTED)

        declared = int.from_bytes(request[3:5], "big")
        available = len(request) - 5
        # --- strict TLV length validation (ISO-TP reassembly / truncation guard) ---
        if self.policy.strict_tlv_length and declared != available:
            self._emit(
                "uds29.tlv_length_mismatch",
                declared_field_len=declared,
                available_field_len=available,
                request_len=len(request),
            )
            return nrc_response(C.NRC_INCORRECT_MESSAGE_LENGTH)
        if not self.policy.strict_tlv_length and declared != available:
            self._emit(
                "uds29.tlv_length_mismatch",
                declared_field_len=declared,
                available_field_len=available,
                request_len=len(request),
            )

        field_bytes = request[5:5 + min(declared, available)] if declared > available else request[5:5 + declared]

        # --- cache reference path ---
        if field_bytes[:1] == bytes([C.CACHE_REF_TAG]):
            return self._handle_cache_reference(field_bytes)

        # --- full certificate path ---
        truncated_fallback_used = False
        try:
            cert = HybridCert.from_bytes(field_bytes)
        except CertificateError as exc:
            if self.policy.accept_truncated_pqc_as_classical and declared > available:
                cert = self._parse_truncated_as_classical(field_bytes, exc)
                if cert is None:
                    return nrc_response(exc.nrc)
                truncated_fallback_used = True
            else:
                self._emit("uds29.cert_parse_error", nrc=exc.nrc, reason=exc.reason)
                return nrc_response(exc.nrc)

        self._emit(
            "uds29.verify_cert",
            cert_len=len(field_bytes),
            hybrid=cert.is_hybrid,
            dsa=cert.pqc_alg,
            cert_id=cert.cert_id.hex(),
            cert_hash_prefix=cert.cert_hash[: C.CACHE_REF_HASH_PREFIX_BYTES].hex(),
            role=cert.role,
            truncated_fallback=truncated_fallback_used,
        )

        if (
            not truncated_fallback_used
            and self.policy.require_hybrid
            and not cert.is_hybrid
            and not self.policy.allow_classical_downgrade
        ):
            self._emit(
                "uds29.classical_under_hybrid_policy",
                cert_id=cert.cert_id.hex(),
                role=cert.role,
                reason="classical-only certificate while hybrid is required",
            )
            return nrc_response(C.NRC_CERT_INVALID_CONTENT)

        # --- cache lookup by 32-bit id (hash binding matters) ---
        if self.policy.cert_cache_enabled and not truncated_fallback_used:
            lookup = self.cache.lookup_full_cert(
                cert,
                bind_full_hash=self.policy.cache_bind_full_hash,
                check_epoch=self.policy.cache_check_epoch,
            )
            if lookup.ok and lookup.entry is not None:
                return self._issue_challenge_from_entry(
                    lookup.entry, lookup_mode="full_cert_cache", presented_cert=cert
                )
            if lookup.reason == "hash_mismatch":
                self._emit(
                    "uds29.cache_hash_mismatch",
                    cert_id=cert.cert_id.hex(),
                    presented_hash_prefix=cert.cert_hash[: C.CACHE_REF_HASH_PREFIX_BYTES].hex(),
                    cached_hash_prefix=lookup.entry.cert_hash[: C.CACHE_REF_HASH_PREFIX_BYTES].hex()
                    if lookup.entry else None,
                )
            elif lookup.reason == "stale_epoch":
                self._emit(
                    "uds29.cache_stale_epoch",
                    cert_id=cert.cert_id.hex(),
                    entry_epoch=lookup.entry.revocation_epoch if lookup.entry else None,
                    current_epoch=self.cache.revocation_epoch,
                )
            elif lookup.reason == "revoked":
                self._emit("uds29.revoked_cert", cert_id=cert.cert_id.hex(), via="cache")
                return nrc_response(C.NRC_CERT_INVALID_CERTIFICATE)

        # --- full cryptographic validation ---
        try:
            verify_certificate(
                cert,
                self.lab.ca_ec_priv,
                self.lab.ca_cert,
                self.lab.ca_mldsa_keys,
                now=self._datetime_now(),
                require_pqc=(
                    self.policy.require_hybrid
                    and not self.policy.allow_classical_downgrade
                    and not truncated_fallback_used
                ),
                allowed_algs=set(self.policy.allowed_pqc_algs),
            )
        except CertificateError as exc:
            self._emit("uds29.cert_rejected", nrc=exc.nrc, reason=exc.reason)
            return nrc_response(exc.nrc)

        if cert.cert_id in self.revoked_cert_ids:
            self._emit("uds29.revoked_cert", cert_id=cert.cert_id.hex(), via="crl")
            return nrc_response(C.NRC_CERT_INVALID_CERTIFICATE)

        ec_pub, mldsa_pub = cert_public_keys(cert)
        self.state = "CERT_VERIFIED"
        self.challenge = self._fresh_challenge()
        self.challenge_issued_at = self._now()
        self.session_cert_hash = cert.cert_hash
        self.session_ec_pub = ec_pub
        self.session_mldsa_pub = mldsa_pub
        self.session_role = cert.role
        self.session_algo = cert.pqc_alg if cert.is_hybrid else C.PQC_ALG_CLASSICAL
        self.proof_attempts_since_challenge = 0
        self._emit(
            "uds29.challenge_issued",
            cert_id=cert.cert_id.hex(),
            algo=self.session_algo,
            role=self.session_role,
            via="full_cert",
        )
        return positive(
            bytes([C.TASK_VERIFY_CERT_UNIDIRECTIONAL, C.RET_CERT_VERIFIED_NEED_POO])
            + len(self.challenge).to_bytes(2, "big")
            + self.challenge
        )

    def _datetime_now(self):
        from datetime import datetime, timedelta, timezone

        return datetime.now(timezone.utc) + timedelta(seconds=self.now_offset)

    def _parse_truncated_as_classical(self, field_bytes: bytes, original: CertificateError) -> HybridCert | None:
        """Vulnerable fallback: take the classical DER prefix from a truncated hybrid cert."""
        if len(field_bytes) < 4 or field_bytes[0] != 1:
            return None
        der_len = int.from_bytes(field_bytes[1:3], "big")
        if 3 + der_len > len(field_bytes):
            return None
        der = field_bytes[3:3 + der_len]
        import hashlib as _h

        from cryptography import x509 as _x509
        from cryptography.hazmat.primitives import serialization as _ser

        try:
            obj = _x509.load_der_x509_certificate(der)
        except Exception:
            return None
        cert_id = _h.sha256(der).digest()[: C.CACHE_REF_ID_BYTES]
        from .crypto import cert_hash_bytes

        cert = HybridCert(
            x509_obj=obj,
            der=der,
            pqc_alg=None,
            pqc_pub=b"",
            pqc_sig=b"",
            cert_id=cert_id,
            cert_hash=cert_hash_bytes(der, None, b"", b""),
        )
        self._emit(
            "uds29.truncated_pqc_fallback",
            original_reason=original.reason,
            der_len=der_len,
            role=cert.role,
        )
        # verify classical certificate without PQC requirement
        from .crypto import verify_certificate as _vc

        try:
            _vc(
                cert,
                self.lab.ca_ec_priv,
                self.lab.ca_cert,
                self.lab.ca_mldsa_keys,
                now=self._datetime_now(),
                require_pqc=False,
            )
        except CertificateError:
            return None
        return cert

    def _issue_challenge_from_entry(
        self, entry: CacheEntry, lookup_mode: str, presented_cert: HybridCert | None = None
    ) -> bytes:
        self.state = "CERT_VERIFIED"
        self.challenge = self._fresh_challenge()
        self.challenge_issued_at = self._now()
        if presented_cert is not None:
            # Vulnerable cache path: role comes from the 32-bit-id cache entry, while the
            # proof-of-ownership is verified against the presented certificate's keys.
            ec_pub, mldsa_pub = cert_public_keys(presented_cert)
            self.session_cert_hash = presented_cert.cert_hash
            self.session_ec_pub = ec_pub
            self.session_mldsa_pub = mldsa_pub
            self.session_role = entry.role
            self.session_algo = presented_cert.pqc_alg if presented_cert.is_hybrid else C.PQC_ALG_CLASSICAL
            if presented_cert.cert_hash != entry.cert_hash:
                self._emit(
                    "uds29.cache_hash_mismatch",
                    cert_id=entry.cert_id.hex(),
                    presented_hash_prefix=presented_cert.cert_hash[: C.CACHE_REF_HASH_PREFIX_BYTES].hex(),
                    cached_hash_prefix=entry.cert_hash[: C.CACHE_REF_HASH_PREFIX_BYTES].hex(),
                    accepted=True,
                )
        else:
            self.session_cert_hash = entry.cert_hash
            self.session_ec_pub = entry.ec_public
            self.session_mldsa_pub = entry.mldsa_public
            self.session_role = entry.role
            self.session_algo = entry.dsa if entry.dsa else C.PQC_ALG_CLASSICAL
        self.proof_attempts_since_challenge = 0
        self._emit(
            "uds29.challenge_issued",
            cert_id=entry.cert_id.hex(),
            algo=self.session_algo,
            role=self.session_role,
            via=lookup_mode,
        )
        return positive(
            bytes([C.TASK_VERIFY_CERT_UNIDIRECTIONAL, C.RET_CERT_VERIFIED_NEED_POO])
            + len(self.challenge).to_bytes(2, "big")
            + self.challenge
        )

    def _handle_cache_reference(self, ref: bytes) -> bytes:
        lookup = self.cache.resolve_ref(
            ref,
            now=self._now(),
            check_epoch=self.policy.cache_check_epoch,
            check_hash=self.policy.cache_check_ref_hash,
        )
        parsed = self.cache.parse_ref(ref)
        cid_hex = parsed[0].hex() if parsed else None
        self._emit(
            "uds29.cache_ref",
            cert_id=cid_hex,
            ok=lookup.ok,
            reason=lookup.reason,
            entry_epoch=lookup.entry.revocation_epoch if lookup.entry else None,
            current_epoch=self.cache.revocation_epoch,
        )
        if not lookup.ok or lookup.entry is None:
            nrc = {
                "malformed_ref": C.NRC_INCORRECT_MESSAGE_LENGTH,
                "unknown_id": C.NRC_CERT_INVALID_CERTIFICATE,
                "hash_mismatch": C.NRC_CERT_INVALID_CHAIN_OF_TRUST,
                "stale_epoch": C.NRC_CERT_INVALID_CERTIFICATE,
                "revoked": C.NRC_CERT_INVALID_CERTIFICATE,
                "expired": C.NRC_CERT_VERIFICATION_FAILED,
            }.get(lookup.reason, C.NRC_CERT_INVALID_CERTIFICATE)
            if lookup.reason == "hash_mismatch":
                self._emit("uds29.cache_hash_mismatch", cert_id=cid_hex)
            if lookup.reason == "stale_epoch":
                self._emit(
                    "uds29.cache_stale_epoch",
                    cert_id=cid_hex,
                    entry_epoch=lookup.entry.revocation_epoch if lookup.entry else None,
                    current_epoch=self.cache.revocation_epoch,
                )
            self._emit("uds29.cache_reject", nrc=nrc, reason=lookup.reason)
            return nrc_response(nrc)
        return self._issue_challenge_from_entry(lookup.entry, lookup_mode="cache_ref")

    # -- 0x29 0x03 proofOfOwnership ----------------------------------------

    def handle_proof_of_ownership(self, request: bytes, now: float | None = None, receive_ms: float = 0.0) -> bytes:
        if self.trace is not None and receive_ms:
            self.trace.advance_ms(receive_ms)
        now = self._now() if now is None else now
        if len(request) < 4 or request[0] != C.SID_AUTHENTICATION:
            return nrc_response(C.NRC_INCORRECT_MESSAGE_LENGTH)
        if request[1] != C.TASK_PROOF_OF_OWNERSHIP:
            return nrc_response(C.NRC_SUBFUNCTION_NOT_SUPPORTED)
        declared = int.from_bytes(request[2:4], "big")
        available = len(request) - 4
        if self.policy.strict_tlv_length and declared != available:
            self._emit(
                "uds29.tlv_length_mismatch",
                declared_field_len=declared,
                available_field_len=available,
                request_len=len(request),
            )
            return nrc_response(C.NRC_INCORRECT_MESSAGE_LENGTH)

        if self.state != "CERT_VERIFIED" or self.challenge is None:
            self._emit("uds29.poo_unexpected", state=self.state)
            return nrc_response(C.NRC_REQUEST_SEQUENCE_ERROR)
        if now < self.lockout_until:
            self._emit("uds29.poo_locked_out", retry_after_s=self.lockout_until - now)
            return nrc_response(C.NRC_REQUIRED_TIME_DELAY_NOT_EXPIRED)
        # challenge TTL
        if now - self.challenge_issued_at > self.challenge_ttl_s:
            self._emit("uds29.challenge_expired")
            self._reset_session()
            return nrc_response(C.NRC_OWNERSHIP_VERIFICATION_FAILED)

        # rate limiting (per ECU in this simplified model; DoS sim applies it per cert)
        if self.policy.rate_limit_enabled:
            cutoff = now - self.policy.attempt_window_s
            self.proof_failure_times = [t for t in self.proof_failure_times if t >= cutoff]
            if len(self.proof_failure_times) >= self.policy.max_proof_attempts_per_window:
                self._emit(
                    "uds29.rate_limited",
                    attempts=len(self.proof_failure_times),
                    window_s=self.policy.attempt_window_s,
                )
                return nrc_response(C.NRC_EXCEED_NUMBER_OF_ATTEMPTS)

        container = request[4:4 + declared]
        cert_hash = self.session_cert_hash
        assert cert_hash is not None
        require_pqc = (
            self.policy.require_hybrid
            and not self.policy.allow_classical_downgrade
            and self.session_algo != C.PQC_ALG_CLASSICAL
        )

        # ---- classical-first gate diagnostic ----
        cost_class = "full"
        try:
            # Parse container first to know whether a classical leg is present.
            sig = HybridSignature.from_bytes(container)
            if self.policy.classical_first_gate and not self._classical_ok(sig, cert_hash):
                cost_class = "classical_only"
        except ProofError:
            cost_class = "classical_only" if self.policy.classical_first_gate else "full"

        try:
            verify_proof_of_ownership(
                container,
                self.session_ec_pub,
                self.session_mldsa_pub,
                self.challenge,
                cert_hash,
                require_pqc=require_pqc,
                allowed_algs=set(self.policy.allowed_pqc_algs),
            )
        except ProofError as exc:
            self.proof_failure_times.append(now)
            self._emit(
                "uds29.poo_failure",
                nrc=exc.nrc,
                reason=exc.reason,
                role=self.session_role,
                algo=self.session_algo,
                verify_cost=cost_class,
                container_len=len(container),
            )
            # burn the challenge on any failure
            self._reset_session()
            return nrc_response(exc.nrc)

        self.state = "AUTHENTICATED"
        self.authenticated_role = self.session_role
        self.proof_failure_times.clear()
        self._emit(
            "uds29.authenticated",
            role=self.authenticated_role,
            algo=self.session_algo,
            via="proof_of_ownership",
        )
        self.challenge = None
        return positive(bytes([C.TASK_PROOF_OF_OWNERSHIP, C.RET_OWNERSHIP_VERIFIED]))

    def _classical_ok(self, sig: HybridSignature, cert_hash: bytes) -> bool:
        """Cheap check: does the classical ECDSA leg verify? (used only to label cost)."""
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec

        from .crypto import _ecdsa_raw_to_der, proof_message

        if self.challenge is None or len(sig.classical_sig) != 64:
            return False
        try:
            self.session_ec_pub.verify(
                _ecdsa_raw_to_der(sig.classical_sig),
                proof_message(self.challenge, cert_hash),
                ec.ECDSA(hashes.SHA256()),
            )
            return True
        except (InvalidSignature, ValueError):
            return False

    # -- 0x29 0x00 deAuthenticate ------------------------------------------

    def handle_deauthenticate(self) -> bytes:
        self._reset_session()
        self.authenticated_role = None
        self._emit("uds29.deauthenticated")
        return positive(bytes([C.TASK_DEAUTHENTICATE, C.RET_DEAUTH_OK]))


# ---------------------------------------------------------------------------
# Tester flow helper (happy path / attacks use this)
# ---------------------------------------------------------------------------


def authenticate_tester(
    ecu: PqcUds29Ecu,
    identity: TesterIdentity,
    trace: Trace | None = None,
    use_cache_ref: bool = False,
    cert_field_override: bytes | None = None,
    receive_ms_cert: float = 0.0,
    receive_ms_proof: float = 0.0,
) -> dict[str, Any]:
    """Run a full APCE authentication and return a result dict.

    ``cert_field_override`` lets tests inject a truncated / malformed certificate field.
    """
    if trace is not None:
        ecu.bind_trace(trace)
    cert_field = cert_field_override
    if cert_field is None:
        if use_cache_ref:
            cert_field = CertificateCache.make_ref(identity.cert)
        else:
            cert_field = identity.cert.to_bytes()
    req_cert = build_verify_cert_request(cert_field)
    resp = ecu.handle_verify_certificate(req_cert, receive_ms=receive_ms_cert)
    nrc = parse_negative(resp)
    if nrc is not None:
        return {"authenticated": False, "stage": "verify_cert", "nrc": nrc, "response": resp}
    challenge = parse_challenge(resp)
    assert challenge is not None
    proof = sign_proof_of_ownership(identity, challenge, identity.cert.cert_hash)
    req_proof = build_proof_request(proof)
    resp2 = ecu.handle_proof_of_ownership(req_proof, receive_ms=receive_ms_proof)
    nrc2 = parse_negative(resp2)
    if nrc2 is not None:
        return {"authenticated": False, "stage": "proof_of_ownership", "nrc": nrc2, "response": resp2}
    return {
        "authenticated": True,
        "stage": "complete",
        "role": ecu.authenticated_role,
        "response": resp2,
        "challenge": challenge,
        "request_cert_bytes": len(req_cert),
        "request_proof_bytes": len(req_proof),
    }
