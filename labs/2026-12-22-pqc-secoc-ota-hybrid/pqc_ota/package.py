"""Hybrid ECDSA P-256 + ML-DSA-65 OTA firmware manifest and signing utilities."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

from .constants import DOMAIN_OTA_ECDSA, DOMAIN_OTA_MLDSA


@dataclass
class OemSigningKeys:
    ec_priv: ec.EllipticCurvePrivateKey
    pq_priv: mldsa.MLDSA65PrivateKey

    @classmethod
    def generate(cls) -> "OemSigningKeys":
        return cls(
            ec_priv=ec.generate_private_key(ec.SECP256R1()),
            pq_priv=mldsa.MLDSA65PrivateKey.generate(),
        )

    @property
    def ec_pub(self) -> ec.EllipticCurvePublicKey:
        return self.ec_priv.public_key()

    @property
    def pq_pub(self) -> mldsa.MLDSA65PublicKey:
        return self.pq_priv.public_key()


@dataclass
class OtaPackage:
    ecu_id: str
    version: int
    security_epoch: int
    firmware: bytes
    firmware_sha256: str
    ecdsa_sig: bytes | None = None
    mldsa_sig: bytes | None = None
    composite_digest: str = ""
    meta: dict[str, Any] = field(default_factory=dict)

    def canonical_manifest_bytes(self) -> bytes:
        doc = {
            "ecu_id": self.ecu_id,
            "version": self.version,
            "security_epoch": self.security_epoch,
            "firmware_len": len(self.firmware),
            "firmware_sha256": self.firmware_sha256,
        }
        return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def wire_size_bytes(self) -> int:
        size = len(self.canonical_manifest_bytes())
        if self.ecdsa_sig:
            size += len(self.ecdsa_sig)
        if self.mldsa_sig:
            size += len(self.mldsa_sig)
        return size


def compute_composite_digest(manifest_bytes: bytes, ecdsa_sig: bytes | None) -> bytes:
    """Bind manifest and classical signature together inside the PQC digest."""
    h = hashlib.sha256()
    h.update(DOMAIN_OTA_MLDSA)
    h.update(manifest_bytes)
    if ecdsa_sig is not None:
        h.update(len(ecdsa_sig).to_bytes(2, "big"))
        h.update(ecdsa_sig)
    return h.digest()


def sign_ota_package(
    keys: OemSigningKeys,
    ecu_id: str,
    version: int,
    security_epoch: int,
    firmware: bytes,
    *,
    bind_composite: bool = True,
) -> OtaPackage:
    fw_hash = hashlib.sha256(firmware).hexdigest()
    pkg = OtaPackage(
        ecu_id=ecu_id,
        version=version,
        security_epoch=security_epoch,
        firmware=firmware,
        firmware_sha256=fw_hash,
    )
    manifest = pkg.canonical_manifest_bytes()
    ec_sig = keys.ec_priv.sign(DOMAIN_OTA_ECDSA + manifest, ec.ECDSA(hashes.SHA256()))
    pkg.ecdsa_sig = ec_sig

    if bind_composite:
        pq_input = compute_composite_digest(manifest, ec_sig)
    else:
        # Legacy/vulnerable independent dual-signature (susceptible to cross-package swap)
        pq_input = hashlib.sha256(DOMAIN_OTA_MLDSA + manifest).digest()

    pkg.mldsa_sig = keys.pq_priv.sign(pq_input)
    pkg.composite_digest = pq_input.hex()
    return pkg
