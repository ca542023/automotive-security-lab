"""Hybrid ECDH P-256 + ML-KEM-768 key distribution for SecOC freshness/MAC keys."""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mlkem
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .constants import DOMAIN_SECOC_KDF, SECOC_FRESHNESS_TRUNC_BYTES, SECOC_MAC_TRUNC_BYTES


@dataclass
class SecOcFrame:
    data_id: int
    epoch: int
    freshness: int
    payload: bytes
    mac_trunc: bytes

    def wire_bytes(self) -> int:
        return 2 + 1 + SECOC_FRESHNESS_TRUNC_BYTES + len(self.payload) + SECOC_MAC_TRUNC_BYTES


def derive_hybrid_secoc_key(
    ecdh_shared: bytes,
    mlkem_shared: bytes,
    epoch: int,
    ecu_id: str,
) -> bytes:
    """Combine classical ECDH + PQC ML-KEM shared secrets with HKDF-SHA256."""
    ikm = ecdh_shared + mlkem_shared
    info = DOMAIN_SECOC_KDF + f"{ecu_id}|epoch={epoch}".encode("utf-8")
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=epoch.to_bytes(4, "big"), info=info)
    return hkdf.derive(ikm)


def _compute_trunc_mac(key: bytes, data_id: int, epoch: int, freshness: int, payload: bytes) -> bytes:
    msg = (
        data_id.to_bytes(2, "big")
        + epoch.to_bytes(4, "big")
        + freshness.to_bytes(4, "big")
        + payload
    )
    return hmac.new(key, msg, hashlib.sha256).digest()[:SECOC_MAC_TRUNC_BYTES]


@dataclass
class SecOcSession:
    ecu_id: str
    epoch: int
    session_key: bytes
    last_freshness: int = -1
    events: list[dict] = field(default_factory=list)

    def send(self, data_id: int, payload: bytes, freshness: int) -> SecOcFrame:
        mac = _compute_trunc_mac(self.session_key, data_id, self.epoch, freshness, payload)
        return SecOcFrame(
            data_id=data_id,
            epoch=self.epoch,
            freshness=freshness,
            payload=payload,
            mac_trunc=mac,
        )

    def receive(self, frame: SecOcFrame, *, enforce_freshness: bool = True) -> tuple[bool, str]:
        if enforce_freshness:
            if frame.epoch != self.epoch:
                self.events.append({"event": "epoch_mismatch", "frame_epoch": frame.epoch, "cur": self.epoch})
                return False, "EPOCH_MISMATCH"
            if frame.freshness <= self.last_freshness:
                self.events.append({"event": "freshness_replay", "fv": frame.freshness, "last": self.last_freshness})
                return False, "FRESHNESS_REPLAY"
        expected = _compute_trunc_mac(
            self.session_key, frame.data_id, frame.epoch, frame.freshness, frame.payload
        )
        if not hmac.compare_digest(expected, frame.mac_trunc):
            self.events.append({"event": "mac_invalid", "fv": frame.freshness})
            return False, "MAC_INVALID"
        if frame.freshness > self.last_freshness:
            self.last_freshness = frame.freshness
        return True, "OK"


def establish_hybrid_secoc_pair(ecu_id: str, epoch: int) -> tuple[SecOcSession, SecOcSession, dict]:
    """Perform a full hybrid ECDH P-256 + ML-KEM-768 key exchange between KDC and ECU."""
    ecu_ec = ec.generate_private_key(ec.SECP256R1())
    kdc_ec = ec.generate_private_key(ec.SECP256R1())

    ecu_pq = mlkem.MLKEM768PrivateKey.generate()
    kdc_pq_ss, pq_ct = ecu_pq.public_key().encapsulate()
    ecu_pq_ss = ecu_pq.decapsulate(pq_ct)

    kdc_ec_ss = kdc_ec.exchange(ec.ECDH(), ecu_ec.public_key())
    ecu_ec_ss = ecu_ec.exchange(ec.ECDH(), kdc_ec.public_key())

    kdc_key = derive_hybrid_secoc_key(kdc_ec_ss, kdc_pq_ss, epoch, ecu_id)
    ecu_key = derive_hybrid_secoc_key(ecu_ec_ss, ecu_pq_ss, epoch, ecu_id)
    assert kdc_key == ecu_key

    meta = {
        "ecu_id": ecu_id,
        "epoch": epoch,
        "mlkem_ct_len": len(pq_ct),
        "handshake_wire_bytes": 65 + 65 + 1184 + len(pq_ct),
    }
    return (
        SecOcSession(ecu_id=ecu_id, epoch=epoch, session_key=kdc_key),
        SecOcSession(ecu_id=ecu_id, epoch=epoch, session_key=ecu_key),
        meta,
    )
