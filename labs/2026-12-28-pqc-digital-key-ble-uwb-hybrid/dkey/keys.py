"""Digital key lifecycle model — CCC Digital Key 4.0 style sharing, delegation, revocation.

CCC Digital Key 4.0 (announced July 2025) added server-based owner devices and multi-level
key delegation (a friend can re-share a key) plus cross-platform sharing.  This module models
the key record that a vehicle provisions into its secure element, the owner→friend
delegation chain, and an epoch-based revocation store.

Threat surface exercised by the lab:
* a revoked friend key still accepted while the vehicle's revocation view lags (A4),
* a re-shared (grandchild) key whose delegation depth exceeds the vehicle policy (A4),
* permission scope (unlock / start / trunk) tied to the key record.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, replace

from cryptography.hazmat.primitives.asymmetric import ec, mldsa

from . import constants as C
from .crypto import DeviceKeys


@dataclass
class DigitalKey:
    key_id: str
    vin: str
    holder: str
    role: str
    permissions: int
    depth: int
    issued_epoch: int
    not_before_epoch: int
    not_after_epoch: int
    parent_key_id: str | None
    device_id: str
    ecdsa_pub: ec.EllipticCurvePublicKey
    mldsa_pub: mldsa.MLDSA44PublicKey
    revoked: bool = False
    revoked_epoch: int | None = None

    @property
    def key_id_bytes(self) -> bytes:
        return hashlib.sha256(self.key_id.encode()).digest()[:4]

    def cert_ref(self) -> bytes:
        """12-byte provisioned-key reference: key_id(4) || cert_hash prefix(8)."""
        h = hashlib.sha256(self.key_id.encode() + self.device_id.encode() + self.vin.encode()).digest()
        return self.key_id_bytes + h[:8]

    def has_permission(self, permission: int) -> bool:
        return bool(self.permissions & permission)

    def is_expired(self, epoch: int) -> bool:
        return epoch > self.not_after_epoch

    def is_not_yet_valid(self, epoch: int) -> bool:
        return epoch < self.not_before_epoch


class KeyRegistry:
    """Offline model of the OEM / owner key-issuing backend for one vehicle."""

    def __init__(self, vin: str, *, epoch: int = 0) -> None:
        self.vin = vin
        self.epoch = epoch
        self.keys: dict[str, DigitalKey] = {}
        self._counter = 0

    def _next_id(self, role: str) -> str:
        self._counter += 1
        return f"DK-{role}-{self._counter:04d}"

    def issue_owner(
        self,
        owner_keys: DeviceKeys,
        *,
        epoch: int | None = None,
        valid_epochs: int = 1000,
    ) -> DigitalKey:
        e = self.epoch if epoch is None else epoch
        key = DigitalKey(
            key_id=self._next_id(C.ROLE_OWNER),
            vin=self.vin,
            holder=owner_keys.device_id,
            role=C.ROLE_OWNER,
            permissions=C.PERM_ALL,
            depth=0,
            issued_epoch=e,
            not_before_epoch=e,
            not_after_epoch=e + valid_epochs,
            parent_key_id=None,
            device_id=owner_keys.device_id,
            ecdsa_pub=owner_keys.ecdsa_pub,
            mldsa_pub=owner_keys.mldsa_pub,
        )
        self.keys[key.key_id] = key
        return key

    def share(
        self,
        parent_key_id: str,
        friend_keys: DeviceKeys,
        *,
        permissions: int = C.PERM_UNLOCK,
        epoch: int | None = None,
        valid_epochs: int = 24,
        holder: str | None = None,
    ) -> DigitalKey:
        """Delegate a key (depth = parent.depth + 1).  CCC 4.0 allows re-sharing."""
        parent = self.keys[parent_key_id]
        e = self.epoch if epoch is None else epoch
        if permissions & ~parent.permissions:
            raise ValueError("cannot delegate permissions the parent does not hold")
        child = DigitalKey(
            key_id=self._next_id(C.ROLE_FRIEND),
            vin=self.vin,
            holder=holder or friend_keys.device_id,
            role=C.ROLE_FRIEND,
            permissions=permissions,
            depth=parent.depth + 1,
            issued_epoch=e,
            not_before_epoch=e,
            not_after_epoch=e + valid_epochs,
            parent_key_id=parent.key_id,
            device_id=friend_keys.device_id,
            ecdsa_pub=friend_keys.ecdsa_pub,
            mldsa_pub=friend_keys.mldsa_pub,
        )
        self.keys[child.key_id] = child
        return child

    def revoke(self, key_id: str, *, epoch: int | None = None) -> int:
        """Revoke a key at ``epoch``.  Descendants are revoked by delegation-chain check."""
        e = self.epoch if epoch is None else epoch
        key = self.keys[key_id]
        key.revoked = True
        key.revoked_epoch = e
        return e

    def is_effectively_revoked(self, key_id: str, at_epoch: int) -> bool:
        """A key is revoked if it or any ancestor in its delegation chain is revoked."""
        return self.revoked_epoch_of(key_id, at_epoch) is not None

    def revoked_epoch_of(self, key_id: str, at_epoch: int) -> int | None:
        """Earliest revocation epoch in the key's delegation chain (effective at epoch)."""
        cur: DigitalKey | None = self.keys.get(key_id)
        while cur is not None:
            if cur.revoked and cur.revoked_epoch is not None and cur.revoked_epoch <= at_epoch:
                return cur.revoked_epoch
            cur = self.keys.get(cur.parent_key_id) if cur.parent_key_id else None
        return None


@dataclass
class VehicleKeyStore:
    """Secure-element resident key store inside the vehicle."""

    vin: str
    keys: dict[str, DigitalKey] = field(default_factory=dict)
    revocation_epoch: int = 0          # last epoch synchronised from the backend
    last_sts_index: int = -1           # SE anti-rollback counter for UWB STS
    long_term_uwb_key: bytes = b""

    def __post_init__(self) -> None:
        if not self.long_term_uwb_key:
            self.long_term_uwb_key = hashlib.sha256(
                b"VEHICLE-LONG-TERM-UWB|" + self.vin.encode()
            ).digest()

    def provision(self, key: DigitalKey) -> None:
        """Provision a snapshot copy — later backend revocations are NOT visible until synced."""
        self.keys[key.key_id] = replace(key, revoked=key.revoked, revoked_epoch=key.revoked_epoch)

    def get(self, key_id: str) -> DigitalKey | None:
        return self.keys.get(key_id)

    def sync_revocation(self, registry: KeyRegistry, *, epoch: int | None = None) -> int:
        """Pull the backend revocation state (only up to ``epoch`` / registry.epoch)."""
        e = registry.epoch if epoch is None else epoch
        self.revocation_epoch = max(self.revocation_epoch, e)
        # Copy revocation flags that are effective at this epoch.
        for kid, rkey in registry.keys.items():
            lkey = self.keys.get(kid)
            if lkey is None:
                continue
            if rkey.revoked and rkey.revoked_epoch is not None and rkey.revoked_epoch <= e:
                lkey.revoked = True
                lkey.revoked_epoch = rkey.revoked_epoch

    def key_revoked_at(self, key_id: str, epoch: int) -> bool:
        """Chain-aware revocation check against the vehicle's own (possibly stale) view."""
        cur: DigitalKey | None = self.keys.get(key_id)
        while cur is not None:
            if cur.revoked and (cur.revoked_epoch is None or cur.revoked_epoch <= epoch):
                return True
            cur = self.keys.get(cur.parent_key_id) if cur.parent_key_id else None
        return False
