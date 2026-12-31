"""Real hybrid signature primitives (ECDSA P-256 + ML-DSA-44/65) for the boot manifest.

Uses the installed ``cryptography`` build (verified 50.0.2 / OpenSSL 4.x) which exposes
FIPS 204 ML-DSA (``cryptography.hazmat.primitives.asymmetric.mldsa``) and ECDSA P-256.

Both signature legs sign the **same** canonical manifest bytes, each under its own
domain-separation tag (AND-composition; neither leg can substitute for the other):

    ECDSA leg : ECDSA_P256_SHA256( DOMAIN_SIG_ECDSA || manifest_bytes )
    ML-DSA leg: ML_DSA(            DOMAIN_SIG_MLDSA || manifest_bytes )

Sizes follow FIPS 186-5 (P-256 raw point 65 B, raw r||s 64 B) and FIPS 204 Table 2.
The stateful hash-based (LMS/XMSS) path lives in ``hbs.py`` and is modelled, not
executed; this module only holds the real FIPS 204 / FIPS 186-5 code.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from . import constants as C

_MLDSA_PRIV = {
    "ML-DSA-44": mldsa.MLDSA44PrivateKey,
    "ML-DSA-65": mldsa.MLDSA65PrivateKey,
    "ML-DSA-87": mldsa.MLDSA87PrivateKey,
}
_MLDSA_PUB = {
    "ML-DSA-44": mldsa.MLDSA44PublicKey,
    "ML-DSA-65": mldsa.MLDSA65PublicKey,
    "ML-DSA-87": mldsa.MLDSA87PublicKey,
}


@dataclass(frozen=True)
class HybridKeyPair:
    key_id: int
    level: str                       # "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87"
    ecdsa_priv: ec.EllipticCurvePrivateKey
    mldsa_priv: object
    ecdsa_pub_raw: bytes
    mldsa_pub_raw: bytes
    root_hash: bytes                 # SHA-256(DOMAIN_ROOT || ecdsa_pub || mldsa_pub)

    def public_view(self) -> "HybridPublicKey":
        return HybridPublicKey(
            self.key_id, self.level, self.ecdsa_pub_raw, self.mldsa_pub_raw, self.root_hash
        )


@dataclass(frozen=True)
class HybridPublicKey:
    key_id: int
    level: str
    ecdsa_pub_raw: bytes
    mldsa_pub_raw: bytes
    root_hash: bytes


@dataclass(frozen=True)
class HybridSignature:
    ecdsa_raw: bytes                 # 64 B r||s
    mldsa: bytes                     # 2420 B (ML-DSA-44) / 3309 B (ML-DSA-65)


def root_key_hash(ecdsa_pub_raw: bytes, mldsa_pub_raw: bytes) -> bytes:
    h = hashlib.sha256()
    h.update(C.DOMAIN_ROOT)
    h.update(ecdsa_pub_raw)
    h.update(mldsa_pub_raw)
    return h.digest()


def _ecdsa_pub_raw(pub: ec.EllipticCurvePublicKey) -> bytes:
    return pub.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def generate_hybrid_keypair(key_id: int = 0x0001, level: str = "ML-DSA-44") -> HybridKeyPair:
    if level not in _MLDSA_PRIV:
        raise ValueError(f"unsupported ML-DSA level: {level}")
    ecdsa_priv = ec.generate_private_key(ec.SECP256R1())
    mldsa_priv = _MLDSA_PRIV[level].generate()
    ecdsa_pub_raw = _ecdsa_pub_raw(ecdsa_priv.public_key())
    mldsa_pub_raw = mldsa_priv.public_key().public_bytes_raw()
    return HybridKeyPair(
        key_id=key_id,
        level=level,
        ecdsa_priv=ecdsa_priv,
        mldsa_priv=mldsa_priv,
        ecdsa_pub_raw=ecdsa_pub_raw,
        mldsa_pub_raw=mldsa_pub_raw,
        root_hash=root_key_hash(ecdsa_pub_raw, mldsa_pub_raw),
    )


def _ecdsa_leg_bytes(message: bytes) -> bytes:
    return C.DOMAIN_SIG_ECDSA + message


def _mldsa_leg_bytes(message: bytes) -> bytes:
    return C.DOMAIN_SIG_MLDSA + message


def ecdsa_sign_raw(priv: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    der = priv.sign(_ecdsa_leg_bytes(message), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def ecdsa_verify_raw(pub_raw: bytes, message: bytes, sig_raw: bytes) -> bool:
    if len(sig_raw) != C.ECDSA_P256_SIG_RAW or len(pub_raw) != C.ECDSA_P256_PUB_RAW:
        return False
    try:
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub_raw)
        r = int.from_bytes(sig_raw[:32], "big")
        s = int.from_bytes(sig_raw[32:], "big")
        pub.verify(encode_dss_signature(r, s), _ecdsa_leg_bytes(message), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def mldsa_sign(priv, message: bytes) -> bytes:
    return priv.sign(_mldsa_leg_bytes(message))


def mldsa_verify_raw(pub_raw: bytes, level: str, message: bytes, sig: bytes) -> bool:
    if level not in _MLDSA_PUB:
        return False
    if len(sig) != C.MLDSA_SIG_BYTES[level] or len(pub_raw) != C.MLDSA_PUB_BYTES[level]:
        return False
    try:
        pub = _MLDSA_PUB[level].from_public_bytes(pub_raw)
        pub.verify(sig, _mldsa_leg_bytes(message))
        return True
    except (InvalidSignature, ValueError):
        return False


def hybrid_sign(kp: HybridKeyPair, message: bytes) -> HybridSignature:
    return HybridSignature(
        ecdsa_raw=ecdsa_sign_raw(kp.ecdsa_priv, message),
        mldsa=mldsa_sign(kp.mldsa_priv, message),
    )


def hybrid_verify(
    pub: HybridPublicKey, message: bytes, sig: HybridSignature
) -> tuple[bool, bool]:
    """Return ``(ecdsa_ok, mldsa_ok)`` — both must be True for hybrid acceptance."""
    e_ok = ecdsa_verify_raw(pub.ecdsa_pub_raw, message, sig.ecdsa_raw)
    m_ok = mldsa_verify_raw(pub.mldsa_pub_raw, pub.level, message, sig.mldsa)
    return e_ok, m_ok


def classical_verify(pub: HybridPublicKey, message: bytes, ecdsa_raw: bytes) -> bool:
    return ecdsa_verify_raw(pub.ecdsa_pub_raw, message, ecdsa_raw)
