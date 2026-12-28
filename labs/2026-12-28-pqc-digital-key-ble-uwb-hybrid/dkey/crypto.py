"""Hybrid post-quantum cryptography for a CCC Digital Key 3.x/4.x style BLE+UWB key.

Real primitives (``cryptography`` 50 / OpenSSL 4):

* ECDH P-256, ECDSA P-256 + SHA-256, HKDF-SHA256, HMAC-SHA256
* ML-KEM-768 (FIPS 203) — encapsulation / decapsulation
* ML-DSA-44 (FIPS 204) — key generation, signing, verification

ML-KEM-512 appears only in the size model (``cryptography`` 50 exposes ML-KEM-768/1024).

Construction (lab model, aligned with the 2026 CCC PQC profile preprint
"Toward a Non-Downgrading Post-Quantum Profile for CCC Digital Key"):

1. **Hybrid key exchange** — the phone sends an ephemeral ECDH P-256 public key and an
   ephemeral ML-KEM-768 encapsulation key.  The vehicle replies with its ephemeral ECDH
   public key and the ML-KEM-768 ciphertext.  Both sides compute
   ``IKM = ECDH_ss || ML-KEM_ss`` (64 B) and run HKDF-SHA256 with the transcript hash as
   salt to derive ``k_ble``, ``k_auth`` and ``k_uwb`` (URSK).
2. **Hybrid signature** — ECDSA P-256 (raw r||s) **and** ML-DSA-44 over the same domain-
   separated context.  Both legs must verify when the policy requires hybrid.
3. **Transcript binding** — the authentication signature covers
   ``transcript_hash = SHA-256(all handshake fields incl. both ephemeral public keys,
   ciphertext, session IDs, nonces and the STS anchor)``.  The vehicle compares the phone's
   transcript hash with its own, so a MITM that swaps ephemeral keys cannot splice an
   authentication signature between two sessions.
4. **Session-bound UWB STS seed** — ``STS seed = HKDF(k_uwb, salt=session_id,
   info="CCC-DKEY-URSK-STS-v1|vin|session_id|sts_index_start")``.  A fresh seed per
   session plus an anti-rollback STS index in the secure element prevents replaying a
   recorded STS ranging sequence from an earlier proximity session.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import constants as C


class CryptoError(Exception):
    """Raised for structural crypto failures (malformed key material etc.)."""


# ---------------------------------------------------------------------------
# Device key material (long-term provisioned identity)
# ---------------------------------------------------------------------------


@dataclass
class DeviceKeys:
    device_id: str
    ecdh_priv: ec.EllipticCurvePrivateKey
    ecdsa_priv: ec.EllipticCurvePrivateKey
    mldsa_priv: mldsa.MLDSA44PrivateKey

    @property
    def ecdh_pub_bytes(self) -> bytes:
        return public_bytes_ec(self.ecdh_priv.public_key())

    @property
    def ecdsa_pub(self) -> ec.EllipticCurvePublicKey:
        return self.ecdsa_priv.public_key()

    @property
    def mldsa_pub(self) -> mldsa.MLDSA44PublicKey:
        return self.mldsa_priv.public_key()


def public_bytes_ec(pub: ec.EllipticCurvePublicKey) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return pub.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def public_from_bytes_ec(blob: bytes) -> ec.EllipticCurvePublicKey:
    from cryptography.hazmat.primitives import serialization

    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), blob)


def generate_device_keys(device_id: str) -> DeviceKeys:
    return DeviceKeys(
        device_id=device_id,
        ecdh_priv=ec.generate_private_key(ec.SECP256R1()),
        ecdsa_priv=ec.generate_private_key(ec.SECP256R1()),
        mldsa_priv=mldsa.MLDSA44PrivateKey.generate(),
    )


@dataclass
class EphemeralKex:
    """Phone-side per-session ephemeral key material."""

    ecdh_priv: ec.EllipticCurvePrivateKey
    mlkem_priv: mlkem.MLKEM768PrivateKey

    @property
    def ecdh_pub_bytes(self) -> bytes:
        return public_bytes_ec(self.ecdh_priv.public_key())

    @property
    def mlkem_ek_bytes(self) -> bytes:
        return self.mlkem_priv.public_key().public_bytes_raw()


def generate_ephemeral_kex() -> EphemeralKex:
    return EphemeralKex(
        ecdh_priv=ec.generate_private_key(ec.SECP256R1()),
        mlkem_priv=mlkem.MLKEM768PrivateKey.generate(),
    )


# ---------------------------------------------------------------------------
# ECDH / HKDF
# ---------------------------------------------------------------------------


def ecdh_shared(priv: ec.EllipticCurvePrivateKey, peer_pub_bytes: bytes) -> bytes:
    peer = public_from_bytes_ec(peer_pub_bytes)
    return priv.exchange(ec.ECDH(), peer)


def derive_session_keys(
    *,
    classic_ss: bytes,
    pq_ss: bytes | None,
    transcript_hash: bytes,
    vin: str,
    key_id: str,
) -> "SessionKeys":
    """HKDF-SHA256 over ``ECDH_ss || ML-KEM_ss`` (classical-only when ``pq_ss`` is None)."""
    ikm = classic_ss + (pq_ss or b"")
    out = HKDF(
        algorithm=hashes.SHA256(),
        length=96,
        salt=transcript_hash,
        info=C.DOMAIN_SESSION_KEY + b"|" + vin.encode() + b"|" + key_id.encode(),
    ).derive(ikm)
    return SessionKeys(k_ble=out[0:32], k_auth=out[32:64], k_uwb=out[64:96])


@dataclass(frozen=True)
class SessionKeys:
    k_ble: bytes
    k_auth: bytes
    k_uwb: bytes

    def fingerprint(self) -> str:
        return hashlib.sha256(self.k_ble + self.k_auth + self.k_uwb).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Transcript
# ---------------------------------------------------------------------------


def _lp(blob: bytes) -> bytes:
    return len(blob).to_bytes(2, "big") + blob


def build_transcript(
    *,
    version: int,
    suite: int,
    vin: str,
    key_id: str,
    phone_session_id: bytes,
    vehicle_session_id: bytes,
    phone_nonce: bytes,
    vehicle_nonce: bytes,
    phone_ecdh_pub: bytes,
    phone_mlkem_ek: bytes,
    vehicle_ecdh_pub: bytes,
    mlkem_ct: bytes,
    sts_index_start: int,
) -> bytes:
    parts = [
        C.DOMAIN_TRANSCRIPT,
        bytes([version]),
        bytes([suite]),
        _lp(vin.encode()),
        _lp(key_id.encode()),
        _lp(phone_session_id),
        _lp(vehicle_session_id),
        _lp(phone_nonce),
        _lp(vehicle_nonce),
        _lp(phone_ecdh_pub),
        _lp(phone_mlkem_ek),
        _lp(vehicle_ecdh_pub),
        _lp(mlkem_ct),
        sts_index_start.to_bytes(4, "big"),
    ]
    return b"".join(parts)


def transcript_hash(transcript: bytes) -> bytes:
    return hashlib.sha256(transcript).digest()


def derive_challenge(vehicle_nonce: bytes, vehicle_session_id: bytes, phone_session_id: bytes) -> bytes:
    return hashlib.sha256(
        b"DKEY-CHALLENGE|" + vehicle_nonce + vehicle_session_id + phone_session_id
    ).digest()[: C.CHALLENGE_BYTES]


def auth_context(*, transcript_hash: bytes | None, challenge: bytes, sts_index_start: int) -> bytes:
    """Signed authentication context.

    Hardened: ``DOMAIN_AUTH || transcript_hash || challenge || sts_index_start``.
    Vulnerable (unbound profile): ``DOMAIN_AUTH || challenge || sts_index_start`` — the
    signature is not bound to the key-exchange transcript (attack A5).
    """
    base = C.DOMAIN_AUTH
    if transcript_hash is not None:
        base += transcript_hash
    base += challenge + sts_index_start.to_bytes(4, "big")
    return base


# ---------------------------------------------------------------------------
# ECDSA / ML-DSA hybrid signatures
# ---------------------------------------------------------------------------


def _ecdsa_sign_raw(priv: ec.EllipticCurvePrivateKey, data: bytes) -> bytes:
    der = priv.sign(data, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _ecdsa_verify_raw(pub: ec.EllipticCurvePublicKey, sig: bytes, data: bytes) -> bool:
    if len(sig) != C.ECDSA_P256_SIG_RAW:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    try:
        pub.verify(encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def hybrid_sign(
    ecdsa_priv: ec.EllipticCurvePrivateKey,
    mldsa_priv: mldsa.MLDSA44PrivateKey | None,
    data: bytes,
) -> tuple[bytes, bytes]:
    """Return ``(ecdsa_sig_raw_64, mldsa_sig_2420)``; ML-DSA empty when classical-only."""
    ecdsa_sig = _ecdsa_sign_raw(ecdsa_priv, data)
    if mldsa_priv is None:
        return ecdsa_sig, b""
    return ecdsa_sig, mldsa_priv.sign(data)


def hybrid_verify(
    ecdsa_pub: ec.EllipticCurvePublicKey,
    mldsa_pub: mldsa.MLDSA44PublicKey | None,
    data: bytes,
    ecdsa_sig: bytes,
    mldsa_sig: bytes,
    *,
    require_pqc: bool = True,
) -> tuple[bool, str]:
    """Verify both legs.  Returns ``(ok, failing_leg)`` where failing_leg is "" or a reason."""
    if not _ecdsa_verify_raw(ecdsa_pub, ecdsa_sig, data):
        return False, "ECDSA"
    if require_pqc:
        if not mldsa_sig or mldsa_pub is None:
            return False, C.REASON_LEG_CLASSICAL_ONLY
        try:
            mldsa_pub.verify(mldsa_sig, data)
        except InvalidSignature:
            return False, "ML-DSA"
    return True, ""


# ---------------------------------------------------------------------------
# UWB STS seed / digest and BLE MAC
# ---------------------------------------------------------------------------


def derive_sts_seed(
    *,
    k_uwb: bytes,
    vin: str,
    session_id: bytes,
    sts_index_start: int,
    session_bound: bool = True,
    long_term_key: bytes | None = None,
) -> bytes:
    """Per-session URSK → STS seed (32 B) or a static long-term seed (vulnerable)."""
    if not session_bound:
        # Vulnerable profile: a static seed derived from long-term key material, reused
        # every session with the STS index reset to 0 (attack A6).
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=C.DOMAIN_STS_STATIC,
        ).derive(long_term_key or k_uwb)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=session_id,
        info=C.DOMAIN_STS
        + b"|"
        + vin.encode()
        + b"|"
        + session_id
        + b"|"
        + sts_index_start.to_bytes(4, "big"),
    ).derive(k_uwb)


def sts_digest(sts_seed: bytes, sts_index: int) -> bytes:
    """Model of the FiRa dynamic-STS per-slot sequence: PRF(seed, STS index)."""
    return hmac.new(sts_seed, b"STS|" + sts_index.to_bytes(4, "big"), hashlib.sha256).digest()[:16]


def ble_mac(k_ble: bytes, data: bytes) -> bytes:
    return hmac.new(k_ble, C.DOMAIN_BLE_MAC + data, hashlib.sha256).digest()[:32]


def constant_time_equal(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)
