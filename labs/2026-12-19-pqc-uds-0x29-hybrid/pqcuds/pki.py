"""Certificate hash caching / pre-provisioning model for UDS 0x29.

Motivation: a hybrid ML-DSA-44 certificate is ~4.2 KB.  Sending it on every diagnostic
session dominates the transport budget on Classic CAN (impossible: >4095 B) and CAN-FD
(67 frames).  Two optimisations are modelled:

1. **Pre-provisioning** — during manufacturing / workshop commissioning the ECU stores a
   record ``(cert_id, cert_hash, role, not_after, ec_public, mldsa_public,
   revocation_epoch)`` for each known tester certificate.
2. **Hash-bound cache reference** — the tester presents ``C1 | cert_id(4) | hash_prefix(8)``
   (13 B) in the ``certificateClient`` field instead of the full certificate.  The ECU looks
   up the record, checks the hash binding, the validity window and the revocation epoch,
   then proceeds with the normal fresh challenge / proof-of-ownership exchange.

Security of the cache depends on the hash binding being the **full** SHA-256 digest and on
the revocation epoch being checked: a 32-bit ``cert_id`` collides cheaply, and a cached
entry that predates a CRL update must be invalidated.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import Any

from . import constants as C
from .crypto import HybridCert, cert_public_keys


@dataclass
class CacheEntry:
    cert_id: bytes
    cert_hash: bytes
    role: str
    dsa: str | None
    common_name: str
    not_after: float                  # unix timestamp
    revocation_epoch: int
    ec_public: Any
    mldsa_public: Any | None
    provisioned_at: float = 0.0
    last_verified_at: float = 0.0
    hits: int = 0

    def is_expired(self, now: float) -> bool:
        return now > self.not_after


@dataclass
class CacheLookup:
    ok: bool
    reason: str
    entry: CacheEntry | None = None


class CertificateCache:
    """ECU-side store of pre-provisioned / previously validated tester certificates."""

    def __init__(self, revocation_epoch: int = 0, max_entries: int = 128):
        self.entries: dict[bytes, CacheEntry] = {}
        self.revocation_epoch = revocation_epoch
        self.max_entries = max_entries
        self.revoked_ids: set[bytes] = set()

    # -- provisioning -------------------------------------------------------

    def provision(
        self,
        cert: HybridCert,
        now: float | None = None,
        epoch: int | None = None,
    ) -> CacheEntry:
        now = time.time() if now is None else now
        ec_pub, mldsa_pub = cert_public_keys(cert)
        entry = CacheEntry(
            cert_id=cert.cert_id,
            cert_hash=cert.cert_hash,
            role=cert.role,
            dsa=cert.pqc_alg,
            common_name=cert.common_name,
            not_after=cert.not_after.timestamp(),
            revocation_epoch=self.revocation_epoch if epoch is None else epoch,
            ec_public=ec_pub,
            mldsa_public=mldsa_pub,
            provisioned_at=now,
            last_verified_at=now,
        )
        if len(self.entries) >= self.max_entries and cert.cert_id not in self.entries:
            oldest = min(self.entries, key=lambda k: self.entries[k].last_verified_at)
            del self.entries[oldest]
        self.entries[cert.cert_id] = entry
        return entry

    def invalidate(self, cert_id: bytes) -> bool:
        return self.entries.pop(cert_id, None) is not None

    def advance_revocation_epoch(self, new_epoch: int, revoked_cert_ids: set[bytes] | None = None) -> int:
        """Advance the CRL epoch; entries from older epochs become stale."""
        self.revocation_epoch = new_epoch
        if revoked_cert_ids:
            for cid in revoked_cert_ids:
                self.revoked_ids.add(cid)
                self.entries.pop(cid, None)
        return self.revocation_epoch

    # -- cache reference ----------------------------------------------------

    @staticmethod
    def make_ref(cert: HybridCert) -> bytes:
        return (
            bytes([C.CACHE_REF_TAG])
            + cert.cert_id
            + cert.cert_hash[: C.CACHE_REF_HASH_PREFIX_BYTES]
        )

    @staticmethod
    def parse_ref(ref: bytes) -> tuple[bytes, bytes] | None:
        if (
            len(ref) != C.CACHE_REF_BYTES
            or ref[0] != C.CACHE_REF_TAG
        ):
            return None
        cid = ref[1:1 + C.CACHE_REF_ID_BYTES]
        prefix = ref[1 + C.CACHE_REF_ID_BYTES:]
        return cid, prefix

    def resolve_ref(
        self,
        ref: bytes,
        now: float | None = None,
        check_epoch: bool = True,
        check_hash: bool = True,
    ) -> CacheLookup:
        parsed = self.parse_ref(ref)
        if parsed is None:
            return CacheLookup(False, "malformed_ref")
        cid, prefix = parsed
        entry = self.entries.get(cid)
        if entry is None:
            return CacheLookup(False, "unknown_id")
        if cid in self.revoked_ids:
            return CacheLookup(False, "revoked", entry)
        if check_hash and entry.cert_hash[: C.CACHE_REF_HASH_PREFIX_BYTES] != prefix:
            return CacheLookup(False, "hash_mismatch", entry)
        if check_epoch and entry.revocation_epoch != self.revocation_epoch:
            return CacheLookup(False, "stale_epoch", entry)
        now_ts = time.time() if now is None else now
        if entry.is_expired(now_ts):
            return CacheLookup(False, "expired", entry)
        entry.hits += 1
        entry.last_verified_at = now_ts
        return CacheLookup(True, "ok", entry)

    def lookup_full_cert(
        self,
        cert: HybridCert,
        now: float | None = None,
        bind_full_hash: bool = True,
        check_epoch: bool = True,
    ) -> CacheLookup:
        """Look up a fully presented certificate by its 32-bit cert_id.

        ``bind_full_hash=False`` models the vulnerable implementation that trusts the cache
        entry after matching only the truncated 32-bit identifier.
        """
        entry = self.entries.get(cert.cert_id)
        if entry is None:
            return CacheLookup(False, "unknown_id")
        if cert.cert_id in self.revoked_ids:
            return CacheLookup(False, "revoked", entry)
        if bind_full_hash and entry.cert_hash != cert.cert_hash:
            return CacheLookup(False, "hash_mismatch", entry)
        if check_epoch and entry.revocation_epoch != self.revocation_epoch:
            return CacheLookup(False, "stale_epoch", entry)
        now_ts = time.time() if now is None else now
        if entry.is_expired(now_ts):
            return CacheLookup(False, "expired", entry)
        return CacheLookup(True, "ok", entry)

    def stats(self) -> dict[str, int]:
        return {"entries": len(self.entries), "revocation_epoch": self.revocation_epoch,
                "revoked_ids": len(self.revoked_ids)}


def cert_id_preimage_work_factor_bytes() -> int:
    """Bytes of brute-force work to find a second certificate with the same cert_id."""
    return C.CACHE_REF_ID_BYTES


def short_id(blob: bytes) -> bytes:
    """Helper: 4-byte cert_id of arbitrary bytes (matches HybridCert.cert_id derivation)."""
    return hashlib.sha256(blob).digest()[: C.CACHE_REF_ID_BYTES]
