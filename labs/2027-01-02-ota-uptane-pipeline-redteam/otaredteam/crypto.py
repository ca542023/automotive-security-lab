"""Canonical serialization and key-id-bound HMAC tags (offline signature stand-in).

Real Uptane uses Ed25519/ECDSA/RSA signatures on metadata. This lab is offline and
standard-library-only, so signatures are modelled as HMAC-SHA256 tags bound to a
key_id: the verifying ECU holds the shared verification key (``pub_keys[key_id]``)
for every authorised metadata key. The security-relevant semantics — per-role key
sets, thresholds over distinct key_ids, root pinning, dual-signed root rotation,
and signature failure on any tampered metadata byte — are preserved exactly.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any


def canonical(obj: Any) -> bytes:
    """Deterministic JSON encoding used for every hashed/signed structure."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sign_bytes(secret: bytes, msg: bytes) -> str:
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def verify_sig(pub_hex: str, msg: bytes, sig_hex: str) -> bool:
    try:
        key = bytes.fromhex(pub_hex)
        expected = hmac.new(key, msg, hashlib.sha256).hexdigest()
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(expected, sig_hex)


class RepoKeys:
    """Key material for one repository: role -> [(key_id, secret), ...]."""

    def __init__(self, repo: str, role_specs: dict[str, tuple[int, int]],
                 thresholds: dict[str, int], label: str) -> None:
        """role_specs: role -> (first_index, count) key ids ``{repo}-{role}-{i}``."""
        from .constants import derive_secret

        self.repo = repo
        self.roles: dict[str, list[tuple[str, bytes]]] = {}
        self.thresholds: dict[str, int] = dict(thresholds)
        for role, (start, count) in role_specs.items():
            entries = []
            for i in range(start, start + count):
                kid = f"{repo[:3]}-{role}-{i}"
                entries.append((kid, derive_secret(f"{label}:{kid}")))
            self.roles[role] = entries

    def key_ids(self, role: str) -> list[str]:
        return [kid for kid, _ in self.roles[role]]

    def pub_keys(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for entries in self.roles.values():
            for kid, secret in entries:
                out[kid] = secret.hex()
        return out
