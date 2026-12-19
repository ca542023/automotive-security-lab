"""Hybrid post-quantum cryptography for UDS 0x29 (lab implementation).

Real primitives (provided by ``cryptography`` 50 / OpenSSL 4):

* ECDSA P-256 + SHA-256 (classical leg), ECDH P-256, HKDF-SHA256
* ML-DSA-44 / ML-DSA-65 (FIPS 204) — key generation, signing, verification
* ML-KEM-768 (FIPS 203) — encapsulation / decapsulation

ML-KEM-512 is **size-modelled only** (the installed ``cryptography`` release exposes
ML-KEM-768/1024, not 512).  Its key/ciphertext sizes from FIPS 203 are used for transport
benchmarks; the hybrid key-exchange demonstration uses the real ML-KEM-768.

Hybrid certificate model: a classical X.509 certificate (ECDSA P-256 CA signature) plus an
attached ML-DSA CA signature over the DER bytes and an ML-DSA subject public key.  This
mirrors how hybrid X.509 certificates are prototyped while the standards (e.g. IETF
LAMPS composite / related drafts) settle.  Both signatures must verify.

Hybrid proof-of-ownership: ECDSA P-256 (raw r||s) **and** ML-DSA over
``POWN_CONTEXT || challenge || cert_hash``.  Both must verify when the policy requires PQC.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import constants as C

# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class HybridCryptoError(Exception):
    """Base error for hybrid crypto operations."""


class CertificateError(HybridCryptoError):
    """Certificate validation failed; carries the UDS NRC to return."""

    def __init__(self, nrc: int, reason: str):
        super().__init__(reason)
        self.nrc = nrc
        self.reason = reason


class ProofError(HybridCryptoError):
    """Proof-of-ownership validation failed; carries the UDS NRC."""

    def __init__(self, nrc: int, reason: str):
        super().__init__(reason)
        self.nrc = nrc
        self.reason = reason


class AlgorithmPolicyError(HybridCryptoError):
    """An algorithm not allowed by the active security policy was supplied."""

    def __init__(self, nrc: int, reason: str):
        super().__init__(reason)
        self.nrc = nrc
        self.reason = reason


# ---------------------------------------------------------------------------
# Lab OIDs / extensions
# ---------------------------------------------------------------------------

OID_ROLE = x509.ObjectIdentifier("1.3.6.1.4.1.55555.1.1")
OID_KP_UDS29_AUTH = x509.ObjectIdentifier("1.3.6.1.4.1.55555.2.1")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _mldsa_key_cls(dsa: str):
    return {
        "ML-DSA-44": mldsa.MLDSA44PrivateKey,
        "ML-DSA-65": mldsa.MLDSA65PrivateKey,
        "ML-DSA-87": mldsa.MLDSA87PrivateKey,
    }[dsa]


def _mldsa_pub_cls(dsa: str):
    return {
        "ML-DSA-44": mldsa.MLDSA44PublicKey,
        "ML-DSA-65": mldsa.MLDSA65PublicKey,
        "ML-DSA-87": mldsa.MLDSA87PublicKey,
    }[dsa]


# ---------------------------------------------------------------------------
# Certificate model
# ---------------------------------------------------------------------------


def cert_hash_bytes(der: bytes, pqc_alg: str | None, pqc_pub: bytes, pqc_sig: bytes) -> bytes:
    """SHA-256 over the complete hybrid certificate artifact (classical DER + PQC parts)."""
    h = hashlib.sha256()
    h.update(b"UDS29-HYBRID-CERT-HASH-v1")
    h.update(len(der).to_bytes(4, "big"))
    h.update(der)
    h.update((pqc_alg or "").encode())
    h.update(len(pqc_pub).to_bytes(4, "big"))
    h.update(pqc_pub)
    h.update(len(pqc_sig).to_bytes(4, "big"))
    h.update(pqc_sig)
    return h.digest()


@dataclass
class HybridCert:
    """X.509 certificate + optional attached ML-DSA signature/public key (lab hybrid cert)."""

    x509_obj: x509.Certificate
    der: bytes
    pqc_alg: str | None = None
    pqc_pub: bytes = b""
    pqc_sig: bytes = b""
    cert_id: bytes = b""
    cert_hash: bytes = b""

    @property
    def is_hybrid(self) -> bool:
        return bool(self.pqc_alg and self.pqc_pub and self.pqc_sig)

    @property
    def role(self) -> str:
        for ext in self.x509_obj.extensions:
            if ext.oid == OID_ROLE:
                return ext.value.value.decode("utf-8")
        return ""

    @property
    def common_name(self) -> str:
        attrs = self.x509_obj.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        return attrs[0].value if attrs else ""

    @property
    def not_before(self) -> datetime:
        return self.x509_obj.not_valid_before_utc

    @property
    def not_after(self) -> datetime:
        return self.x509_obj.not_valid_after_utc

    @property
    def serial_number(self) -> int:
        return self.x509_obj.serial_number

    def wire_artifact(self) -> bytes:
        """Serialized artifact used for transport and hashing (DER || PQC fields)."""
        return self.der + self.pqc_pub + self.pqc_sig

    def to_bytes(self) -> bytes:
        """Compact transport encoding of the hybrid certificate.

        ``u8 version=1 | u16 der_len | der | u8 pqc_alg_id | u16 pqc_pub_len | pqc_pub |
          u16 pqc_sig_len | pqc_sig``
        """
        alg_id = C.MLDSA_TO_ALG_ID.get(self.pqc_alg, 0) if self.pqc_alg else 0
        return (
            bytes([1])
            + len(self.der).to_bytes(2, "big")
            + self.der
            + bytes([alg_id])
            + len(self.pqc_pub).to_bytes(2, "big")
            + self.pqc_pub
            + len(self.pqc_sig).to_bytes(2, "big")
            + self.pqc_sig
        )

    @classmethod
    def from_bytes(cls, blob: bytes) -> "HybridCert":
        if len(blob) < 5:
            raise CertificateError(C.NRC_CERT_INVALID_FORMAT, "hybrid certificate truncated")
        if blob[0] != 1:
            raise CertificateError(C.NRC_CERT_INVALID_FORMAT, "unsupported hybrid cert version")
        off = 1
        der_len = int.from_bytes(blob[off:off + 2], "big")
        off += 2
        if off + der_len + 1 > len(blob):
            raise CertificateError(C.NRC_CERT_INVALID_FORMAT, "DER length exceeds payload")
        der = blob[off:off + der_len]
        off += der_len
        alg_id = blob[off]
        off += 1
        pqc_alg = C.ALG_ID_TO_MLDSA.get(alg_id)
        if alg_id not in C.ALG_ID_TO_MLDSA:
            raise CertificateError(C.NRC_CERT_INVALID_CONTENT, f"unknown alg id 0x{alg_id:02X}")
        if off + 2 > len(blob):
            raise CertificateError(C.NRC_CERT_INVALID_FORMAT, "pqc pub length missing")
        pub_len = int.from_bytes(blob[off:off + 2], "big")
        off += 2
        if off + pub_len + 2 > len(blob):
            raise CertificateError(C.NRC_CERT_INVALID_FORMAT, "pqc pub length exceeds payload")
        pqc_pub = blob[off:off + pub_len]
        off += pub_len
        sig_len = int.from_bytes(blob[off:off + 2], "big")
        off += 2
        if off + sig_len != len(blob):
            raise CertificateError(C.NRC_CERT_INVALID_FORMAT, "pqc sig length mismatch")
        pqc_sig = blob[off:off + sig_len]
        try:
            obj = x509.load_der_x509_certificate(der)
        except Exception as exc:  # malformed DER
            raise CertificateError(C.NRC_CERT_INVALID_FORMAT, f"invalid X.509 DER: {exc}") from exc
        cid = hashlib.sha256(der).digest()[:C.CACHE_REF_ID_BYTES]
        return cls(
            x509_obj=obj,
            der=der,
            pqc_alg=pqc_alg,
            pqc_pub=pqc_pub,
            pqc_sig=pqc_sig,
            cert_id=cid,
            cert_hash=cert_hash_bytes(der, pqc_alg, pqc_pub, pqc_sig),
        )


def _attach_hybrid(
    obj: x509.Certificate,
    pqc_alg: str | None,
    pqc_pub: bytes,
    pqc_sig: bytes,
) -> HybridCert:
    der = obj.public_bytes(serialization.Encoding.DER)
    return HybridCert(
        x509_obj=obj,
        der=der,
        pqc_alg=pqc_alg,
        pqc_pub=pqc_pub,
        pqc_sig=pqc_sig,
        cert_id=hashlib.sha256(der).digest()[:C.CACHE_REF_ID_BYTES],
        cert_hash=cert_hash_bytes(der, pqc_alg, pqc_pub, pqc_sig),
    )


# ---------------------------------------------------------------------------
# Lab CA / identity issuance
# ---------------------------------------------------------------------------


def _build_ca_certificate(ec_priv: ec.EllipticCurvePrivateKey, name: str) -> x509.Certificate:
    subject = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AutoSecLab PQC"),
        x509.NameAttribute(NameOID.COMMON_NAME, name),
    ])
    now = _now()
    pub = ec_priv.public_key()
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ec_priv, hashes.SHA256())
    )


def build_leaf_certificate(
    ca_ec_priv: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    subject_ec_pub: ec.EllipticCurvePublicKey,
    common_name: str,
    role: str,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    serial: int | None = None,
    issuer_name: x509.Name | None = None,
    signer_key: ec.EllipticCurvePrivateKey | None = None,
) -> x509.Certificate:
    """Issue an ECDSA P-256 tester (or ECU) certificate carrying the lab role extension."""
    now = _now()
    nb = not_before or (now - timedelta(days=1))
    na = not_after or (now + timedelta(days=90))
    subject = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AutoSecLab Tester"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name or ca_cert.subject)
        .public_key(subject_ec_pub)
        .serial_number(serial or x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([OID_KP_UDS29_AUTH]), critical=False)
        .add_extension(x509.UnrecognizedExtension(OID_ROLE, role.encode("utf-8")), critical=False)
    )
    return builder.sign(signer_key or ca_ec_priv, hashes.SHA256())


class LabPQC:
    """Lab certificate authority holding both ECDSA P-256 and ML-DSA keys."""

    def __init__(self, ca_dsa: str = "ML-DSA-44"):
        self.ca_ec_priv = ec.generate_private_key(ec.SECP256R1())
        self.ca_cert = _build_ca_certificate(self.ca_ec_priv, "AutoSecLab PQC Root CA")
        self.ca_dsa = ca_dsa
        self.ca_mldsa_keys: dict[str, Any] = {
            "ML-DSA-44": mldsa.MLDSA44PrivateKey.generate(),
            "ML-DSA-65": mldsa.MLDSA65PrivateKey.generate(),
        }
        self.rogue_ec_priv = ec.generate_private_key(ec.SECP256R1())
        self.rogue_cert = _build_ca_certificate(self.rogue_ec_priv, "Rogue Diagnostics CA")
        self.rogue_mldsa_keys: dict[str, Any] = {
            "ML-DSA-44": mldsa.MLDSA44PrivateKey.generate(),
            "ML-DSA-65": mldsa.MLDSA65PrivateKey.generate(),
        }

    @property
    def ca_ec_pub(self):
        return self.ca_ec_priv.public_key()

    def ca_mldsa_priv(self, dsa: str = "ML-DSA-44"):
        return self.ca_mldsa_keys[dsa]

    def ca_mldsa_pub(self, dsa: str = "ML-DSA-44"):
        return self.ca_mldsa_keys[dsa].public_key()

    def issue_identity(
        self,
        common_name: str,
        role: str = "OEM_ENGINEER",
        dsa: str | None = "ML-DSA-44",
        not_before: datetime | None = None,
        not_after: datetime | None = None,
        rogue: bool = False,
        serial: int | None = None,
    ) -> "TesterIdentity":
        """Create a tester identity and issue a classical or hybrid certificate."""
        ec_priv = ec.generate_private_key(ec.SECP256R1())
        ca_ec_priv = self.rogue_ec_priv if rogue else self.ca_ec_priv
        ca_cert = self.rogue_cert if rogue else self.ca_cert
        ca_mldsa_map = self.rogue_mldsa_keys if rogue else self.ca_mldsa_keys

        obj = build_leaf_certificate(
            ca_ec_priv,
            ca_cert,
            ec_priv.public_key(),
            common_name,
            role,
            not_before=not_before,
            not_after=not_after,
            serial=serial,
        )
        if dsa is None:
            cert = _attach_hybrid(obj, None, b"", b"")
            return TesterIdentity(common_name, role, ec_priv, None, cert, dsa=None)

        pqc_priv = _mldsa_key_cls(dsa).generate()
        pqc_pub = pqc_priv.public_key().public_bytes_raw()
        ca_pqc_priv = ca_mldsa_map[dsa]
        sig = ca_pqc_priv.sign(C.CERT_PQC_SIG_CONTEXT + obj.public_bytes(serialization.Encoding.DER))
        cert = _attach_hybrid(obj, dsa, pqc_pub, sig)
        return TesterIdentity(common_name, role, ec_priv, pqc_priv, cert, dsa=dsa)


@dataclass
class TesterIdentity:
    common_name: str
    role: str
    ec_private: ec.EllipticCurvePrivateKey
    mldsa_private: Any | None
    cert: HybridCert
    dsa: str | None = "ML-DSA-44"

    @property
    def ec_public(self):
        return self.ec_private.public_key()

    @property
    def mldsa_public(self):
        return self.mldsa_private.public_key() if self.mldsa_private is not None else None


# ---------------------------------------------------------------------------
# Certificate validation
# ---------------------------------------------------------------------------


def verify_certificate(
    cert: HybridCert,
    ca_ec_priv: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    ca_mldsa_keys: dict[str, Any],
    now: datetime | None = None,
    require_pqc: bool = True,
    allowed_algs: set[str] | None = None,
) -> None:
    """Validate a classical or hybrid certificate, fail-closed.

    Raises :class:`CertificateError` with the ISO 14229 NRC on failure.
    """
    now = now or _now()
    if not (cert.not_before <= now <= cert.not_after):
        raise CertificateError(C.NRC_CERT_VERIFICATION_FAILED, "certificate outside validity window")

    # Chain / issuer pinning (lab: issuer DN must equal the pinned CA subject DN)
    if cert.x509_obj.issuer != ca_cert.subject:
        raise CertificateError(C.NRC_CERT_INVALID_CHAIN_OF_TRUST, "issuer is not the pinned CA")

    # Classical ECDSA signature over the X.509 TBS
    try:
        ca_cert.public_key().verify(
            cert.x509_obj.signature,
            cert.x509_obj.tbs_certificate_bytes,
            ec.ECDSA(cert.x509_obj.signature_hash_algorithm),
        )
    except InvalidSignature as exc:
        raise CertificateError(C.NRC_CERT_INVALID_SIGNATURE, "classical certificate signature invalid") from exc

    # Type / scope
    bc = cert.x509_obj.extensions.get_extension_for_class(x509.BasicConstraints).value
    if bc.ca:
        raise CertificateError(C.NRC_CERT_INVALID_TYPE, "end-entity certificate has CA basic constraints")
    try:
        eku = cert.x509_obj.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if OID_KP_UDS29_AUTH not in eku:
            raise CertificateError(C.NRC_CERT_INVALID_SCOPE, "EKU missing id-kp-uds29Auth")
    except x509.ExtensionNotFound as exc:
        raise CertificateError(C.NRC_CERT_INVALID_SCOPE, "EKU extension missing") from exc
    if not cert.role:
        raise CertificateError(C.NRC_CERT_INVALID_CONTENT, "role extension missing")

    # Hybrid PQC leg
    if cert.is_hybrid:
        if allowed_algs is not None and cert.pqc_alg not in allowed_algs:
            raise CertificateError(C.NRC_CERT_INVALID_SCOPE, f"algorithm {cert.pqc_alg} not allowed")
        if cert.pqc_alg not in ca_mldsa_keys:
            raise CertificateError(C.NRC_CERT_INVALID_CONTENT, f"CA has no key for {cert.pqc_alg}")
        try:
            ca_pub = ca_mldsa_keys[cert.pqc_alg].public_key()
            ca_pub.verify(cert.pqc_sig, C.CERT_PQC_SIG_CONTEXT + cert.der)
            # Subject ML-DSA public key must at least parse as a valid key
            _mldsa_pub_cls(cert.pqc_alg).from_public_bytes(cert.pqc_pub)
        except (InvalidSignature, ValueError) as exc:
            raise CertificateError(C.NRC_CERT_INVALID_SIGNATURE, "ML-DSA certificate signature invalid") from exc
    elif require_pqc:
        raise CertificateError(
            C.NRC_CERT_INVALID_CONTENT,
            "classical-only certificate rejected by hybrid-required policy",
        )


def identity_public_keys(identity: TesterIdentity) -> tuple[Any, Any | None]:
    return identity.ec_public, identity.mldsa_public


def cert_public_keys(cert: HybridCert) -> tuple[Any, Any | None]:
    """Extract the subject's ECDSA and (optional) ML-DSA public keys from a certificate."""
    ec_pub = cert.x509_obj.public_key()
    if cert.is_hybrid:
        mldsa_pub = _mldsa_pub_cls(cert.pqc_alg).from_public_bytes(cert.pqc_pub)
        return ec_pub, mldsa_pub
    return ec_pub, None


# ---------------------------------------------------------------------------
# Hybrid signature container / proof-of-ownership
# ---------------------------------------------------------------------------


@dataclass
class HybridSignature:
    version: int
    alg_id: int
    classical_sig: bytes
    pqc_sig: bytes

    @property
    def pqc_alg(self) -> str | None:
        return C.ALG_ID_TO_MLDSA.get(self.alg_id)

    @property
    def is_hybrid(self) -> bool:
        return self.pqc_alg is not None and len(self.pqc_sig) > 0

    def to_bytes(self) -> bytes:
        return (
            bytes([self.version, self.alg_id])
            + len(self.classical_sig).to_bytes(2, "big")
            + self.classical_sig
            + len(self.pqc_sig).to_bytes(2, "big")
            + self.pqc_sig
        )

    @classmethod
    def from_bytes(cls, blob: bytes) -> "HybridSignature":
        if len(blob) < 6:
            raise ProofError(C.NRC_OWNERSHIP_VERIFICATION_FAILED, "proof container too short")
        version, alg_id = blob[0], blob[1]
        if version != C.HYBRID_SIG_VERSION:
            raise ProofError(C.NRC_OWNERSHIP_VERIFICATION_FAILED, "unsupported proof version")
        if alg_id not in C.ALG_ID_TO_MLDSA:
            raise ProofError(C.NRC_OWNERSHIP_VERIFICATION_FAILED, f"unknown alg id 0x{alg_id:02X}")
        clen = int.from_bytes(blob[2:4], "big")
        off = 4
        if off + clen + 2 > len(blob):
            raise ProofError(C.NRC_OWNERSHIP_VERIFICATION_FAILED, "classical signature length overflow")
        classical = blob[off:off + clen]
        off += clen
        plen = int.from_bytes(blob[off:off + 2], "big")
        off += 2
        if off + plen != len(blob):
            raise ProofError(C.NRC_OWNERSHIP_VERIFICATION_FAILED, "PQC signature length mismatch")
        pqc_sig = blob[off:off + plen]
        return cls(version, alg_id, classical, pqc_sig)


def _ecdsa_sig_to_raw(der_sig: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    r, s = decode_dss_signature(der_sig)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _ecdsa_raw_to_der(raw: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    if len(raw) != 64:
        raise ValueError("ECDSA raw signature must be 64 bytes")
    r = int.from_bytes(raw[:32], "big")
    s = int.from_bytes(raw[32:], "big")
    return encode_dss_signature(r, s)


def proof_message(challenge: bytes, cert_hash: bytes) -> bytes:
    return C.POWN_CONTEXT + challenge + cert_hash


def _mldsa_pub_alg(pub: Any) -> str | None:
    if isinstance(pub, mldsa.MLDSA44PublicKey):
        return "ML-DSA-44"
    if isinstance(pub, mldsa.MLDSA65PublicKey):
        return "ML-DSA-65"
    if isinstance(pub, mldsa.MLDSA87PublicKey):
        return "ML-DSA-87"
    return None


def sign_proof_of_ownership(
    identity: TesterIdentity,
    challenge: bytes,
    cert_hash: bytes,
    include_pqc: bool = True,
) -> bytes:
    """Produce a hybrid (or classical-only) proof-of-ownership container."""
    msg = proof_message(challenge, cert_hash)
    der_sig = identity.ec_private.sign(msg, ec.ECDSA(hashes.SHA256()))
    raw_sig = _ecdsa_sig_to_raw(der_sig)
    if include_pqc and identity.mldsa_private is not None:
        pqc_sig = identity.mldsa_private.sign(msg)
        alg_id = C.MLDSA_TO_ALG_ID[identity.dsa]
    else:
        pqc_sig = b""
        alg_id = C.ALG_ID_CLASSICAL
    return HybridSignature(C.HYBRID_SIG_VERSION, alg_id, raw_sig, pqc_sig).to_bytes()


def verify_proof_of_ownership(
    container: bytes,
    ec_public: ec.EllipticCurvePublicKey,
    mldsa_public: Any | None,
    challenge: bytes,
    cert_hash: bytes,
    require_pqc: bool = True,
    allowed_algs: set[str] | None = None,
) -> None:
    """Verify a hybrid proof-of-ownership. Raises :class:`ProofError` on failure."""
    sig = HybridSignature.from_bytes(container)
    msg = proof_message(challenge, cert_hash)

    # 1) classical ECDSA leg (cheap gate — classical-first verification ordering)
    try:
        if len(sig.classical_sig) != 64:
            raise ValueError("raw signature must be 64 bytes")
        ec_public.verify(_ecdsa_raw_to_der(sig.classical_sig), msg, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError) as exc:
        raise ProofError(C.NRC_OWNERSHIP_VERIFICATION_FAILED, "classical PoO signature invalid") from exc

    # 2) PQC leg / policy
    pqc_alg = sig.pqc_alg
    if pqc_alg is None or not sig.pqc_sig:
        if require_pqc:
            raise ProofError(
                C.NRC_CERT_INVALID_SCOPE,
                "classical-only PoO rejected by hybrid-required policy",
            )
        return
    if allowed_algs is not None and pqc_alg not in allowed_algs:
        raise ProofError(C.NRC_CERT_INVALID_SCOPE, f"proof algorithm {pqc_alg} not allowed")
    if mldsa_public is None:
        raise ProofError(C.NRC_OWNERSHIP_VERIFICATION_FAILED, "no ML-DSA public key for subject")
    key_alg = _mldsa_pub_alg(mldsa_public)
    if key_alg != pqc_alg:
        raise ProofError(
            C.NRC_OWNERSHIP_VERIFICATION_FAILED,
            f"proof algorithm {pqc_alg} does not match subject key {key_alg}",
        )
    try:
        mldsa_public.verify(sig.pqc_sig, msg)
    except (InvalidSignature, ValueError) as exc:
        raise ProofError(C.NRC_OWNERSHIP_VERIFICATION_FAILED, "ML-DSA PoO signature invalid") from exc


# ---------------------------------------------------------------------------
# Hybrid key exchange: ECDH P-256 + ML-KEM-768 + HKDF-SHA256
# ---------------------------------------------------------------------------


@dataclass
class HybridKemServer:
    """Server-side (ECU) static hybrid KEM key pair."""

    ecdh_private: ec.EllipticCurvePrivateKey
    mlkem_private: mlkem.MLKEM768PrivateKey

    @classmethod
    def generate(cls) -> "HybridKemServer":
        return cls(
            ecdh_private=ec.generate_private_key(ec.SECP256R1()),
            mlkem_private=mlkem.MLKEM768PrivateKey.generate(),
        )

    def public_material(self) -> dict[str, bytes]:
        return {
            "ecdh_public": self.ecdh_private.public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
            ),
            "mlkem_public": self.mlkem_private.public_key().public_bytes_raw(),
        }


@dataclass
class HybridKemClientMessage:
    ecdh_public: bytes
    mlkem_ciphertext: bytes
    session_key: bytes = field(repr=False)

    def to_bytes(self) -> bytes:
        return self.ecdh_public + len(self.mlkem_ciphertext).to_bytes(2, "big") + self.mlkem_ciphertext


def _combine_kem(ecdh_ss: bytes, mlkem_ss: bytes, ecdh_public: bytes, mlkem_ct: bytes) -> bytes:
    transcript = hashlib.sha256(ecdh_public + mlkem_ct).digest()
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=transcript, info=C.KEM_CONTEXT)
    return hkdf.derive(ecdh_ss + mlkem_ss)


def hybrid_kem_client_init(server_public: dict[str, bytes]) -> HybridKemClientMessage:
    eph = ec.generate_private_key(ec.SECP256R1())
    server_ecdh_pub = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), server_public["ecdh_public"]
    )
    ecdh_ss = eph.exchange(ec.ECDH(), server_ecdh_pub)
    ecdh_pub_bytes = eph.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    mlkem_pub = mlkem.MLKEM768PublicKey.from_public_bytes(server_public["mlkem_public"])
    ss_pq, ciphertext = mlkem_pub.encapsulate()
    session_key = _combine_kem(ecdh_ss, ss_pq, ecdh_pub_bytes, ciphertext)
    return HybridKemClientMessage(ecdh_pub_bytes, ciphertext, session_key)


def hybrid_kem_server_finish(server: HybridKemServer, msg: HybridKemClientMessage) -> bytes:
    if len(msg.ecdh_public) != C.ECDSA_P256_PUB_UNCOMPRESSED:
        raise HybridCryptoError("bad ECDH ephemeral public key length")
    client_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), msg.ecdh_public)
    ecdh_ss = server.ecdh_private.exchange(ec.ECDH(), client_pub)
    ss_pq = server.mlkem_private.decapsulate(msg.mlkem_ciphertext)
    return _combine_kem(ecdh_ss, ss_pq, msg.ecdh_public, msg.mlkem_ciphertext)


# ---------------------------------------------------------------------------
# Host-side micro-benchmark (optional, used by run_lab)
# ---------------------------------------------------------------------------


def benchmark_host_crypto() -> dict[str, float]:
    """Measure host CPU times (ms) for the real primitives used in this lab."""
    out: dict[str, float] = {}
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    msg = b"benchmark-message"
    # warm-up (avoids first-call overhead skewing the numbers)
    ec_priv.public_key().verify(ec_priv.sign(msg, ec.ECDSA(hashes.SHA256())), msg, ec.ECDSA(hashes.SHA256()))
    t0 = time.perf_counter()
    der_sig = ec_priv.sign(msg, ec.ECDSA(hashes.SHA256()))
    out["ecdsa_sign_ms"] = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter()
    ec_priv.public_key().verify(der_sig, msg, ec.ECDSA(hashes.SHA256()))
    out["ecdsa_verify_ms"] = (time.perf_counter() - t0) * 1000

    for dsa, cls in (("ML-DSA-44", mldsa.MLDSA44PrivateKey), ("ML-DSA-65", mldsa.MLDSA65PrivateKey)):
        key = cls.generate()
        key.public_key().verify(key.sign(msg), msg)
        t0 = time.perf_counter()
        sig = key.sign(msg)
        out[f"{dsa}_sign_ms"] = (time.perf_counter() - t0) * 1000
        t0 = time.perf_counter()
        key.public_key().verify(sig, msg)
        out[f"{dsa}_verify_ms"] = (time.perf_counter() - t0) * 1000

    for kem, cls in (("ML-KEM-768", mlkem.MLKEM768PrivateKey), ("ML-KEM-1024", mlkem.MLKEM1024PrivateKey)):
        key = cls.generate()
        key.decapsulate(key.public_key().encapsulate()[1])
        t0 = time.perf_counter()
        ss, ct = key.public_key().encapsulate()
        out[f"{kem}_encap_ms"] = (time.perf_counter() - t0) * 1000
        t0 = time.perf_counter()
        key.decapsulate(ct)
        out[f"{kem}_decap_ms"] = (time.perf_counter() - t0) * 1000

    a = ec.generate_private_key(ec.SECP256R1())
    b = ec.generate_private_key(ec.SECP256R1())
    a.exchange(ec.ECDH(), b.public_key())
    t0 = time.perf_counter()
    a.exchange(ec.ECDH(), b.public_key())
    out["ecdh_p256_ms"] = (time.perf_counter() - t0) * 1000
    return out
