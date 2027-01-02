"""Uptane-style metadata models, canonical file bytes, image streams and results."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from . import constants as C
from .crypto import RepoKeys, canonical, sha256_hex, sign_bytes, verify_sig


# ---------------------------------------------------------------------------
# Signatures / file references
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Signature:
    key_id: str
    sig: str

    def to_dict(self) -> dict[str, str]:
        return {"key_id": self.key_id, "sig": self.sig}


@dataclass(frozen=True)
class FileRef:
    filename: str
    version: int
    length: int
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "version": self.version,
            "length": self.length,
            "sha256": self.sha256,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "FileRef":
        return cls(d["filename"], int(d["version"]), int(d["length"]), d["sha256"])


# ---------------------------------------------------------------------------
# Metadata roles (Root, Timestamp, Snapshot, Targets)
# ---------------------------------------------------------------------------
@dataclass
class RootMeta:
    repo: str
    version: int
    expires: int
    role_keys: dict[str, list[str]]
    role_thresholds: dict[str, int]
    pub_keys: dict[str, str]
    sigs: list[Signature] = field(default_factory=list)

    def body(self) -> dict[str, Any]:
        return {
            "repo": self.repo,
            "version": self.version,
            "expires": self.expires,
            "role_keys": {k: list(v) for k, v in sorted(self.role_keys.items())},
            "role_thresholds": {k: int(v) for k, v in sorted(self.role_thresholds.items())},
            "pub_keys": dict(sorted(self.pub_keys.items())),
        }

    def signing_bytes(self) -> bytes:
        return canonical({"domain": C.DOM_ROOT, "signed": self.body()})


@dataclass
class TimestampMeta:
    repo: str
    version: int
    expires: int
    snapshot: FileRef
    sigs: list[Signature] = field(default_factory=list)

    def body(self) -> dict[str, Any]:
        return {
            "repo": self.repo,
            "version": self.version,
            "expires": self.expires,
            "snapshot": self.snapshot.to_dict(),
        }

    def signing_bytes(self) -> bytes:
        return canonical({"domain": C.DOM_TIMESTAMP, "signed": self.body()})


@dataclass
class SnapshotMeta:
    repo: str
    version: int
    expires: int
    meta: dict[str, FileRef]
    sigs: list[Signature] = field(default_factory=list)

    def body(self) -> dict[str, Any]:
        return {
            "repo": self.repo,
            "version": self.version,
            "expires": self.expires,
            "meta": {k: v.to_dict() for k, v in sorted(self.meta.items())},
        }

    def signing_bytes(self) -> bytes:
        return canonical({"domain": C.DOM_SNAPSHOT, "signed": self.body()})


@dataclass(frozen=True)
class TargetFile:
    filename: str
    length: int
    sha256: str
    custom: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "length": self.length,
            "sha256": self.sha256,
            "custom": self.custom,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "TargetFile":
        return cls(d["filename"], int(d["length"]), d["sha256"], dict(d.get("custom", {})))


@dataclass
class TargetsMeta:
    repo: str
    version: int
    expires: int
    targets: dict[str, TargetFile]
    sigs: list[Signature] = field(default_factory=list)

    def body(self) -> dict[str, Any]:
        return {
            "repo": self.repo,
            "version": self.version,
            "expires": self.expires,
            "targets": {k: v.to_dict() for k, v in sorted(self.targets.items())},
        }

    def signing_bytes(self) -> bytes:
        return canonical({"domain": C.DOM_TARGETS, "signed": self.body()})


def meta_file_bytes(meta: Any) -> bytes:
    """Whole metadata file (signed body + signatures) — the hashed artifact."""
    signed = meta.body()
    sigs = sorted((s.to_dict() for s in meta.sigs), key=lambda s: (s["key_id"], s["sig"]))
    return canonical({"domain": C.DOM_META_FILE, "signed": signed, "signatures": sigs})


def meta_file_ref(meta: Any, filename: str) -> FileRef:
    data = meta_file_bytes(meta)
    return FileRef(filename=filename, version=meta.version, length=len(data),
                   sha256=sha256_hex(data))


def sign_meta(meta: Any, keys: RepoKeys, role: str) -> Any:
    msg = meta.signing_bytes()
    meta.sigs = [Signature(kid, sign_bytes(secret, msg)) for kid, secret in keys.roles[role]]
    return meta


def valid_sig_key_ids(meta: Any, authorized_key_ids, pub_keys: dict[str, str]) -> list[str]:
    """Distinct authorized key ids whose signature verifies over the metadata."""
    allowed = set(authorized_key_ids)
    msg = meta.signing_bytes()
    good: set[str] = set()
    for s in meta.sigs:
        if s.key_id in allowed and s.key_id in pub_keys and s.key_id not in good:
            if verify_sig(pub_keys[s.key_id], msg, s.sig):
                good.add(s.key_id)
    return sorted(good)


def time_signing_bytes(t: int) -> bytes:
    return canonical({"domain": C.DOM_TIME, "time": int(t)})


def sign_time(secret: bytes, t: int) -> str:
    return sign_bytes(secret, time_signing_bytes(t))


def verify_time(pub_hex: str, t: int, sig_hex: str | None) -> bool:
    if not sig_hex:
        return False
    return verify_sig(pub_hex, time_signing_bytes(t), sig_hex)


# ---------------------------------------------------------------------------
# Repository metadata bundle
# ---------------------------------------------------------------------------
@dataclass
class RepoBundle:
    repo: str
    root: RootMeta
    timestamp: TimestampMeta
    snapshot: SnapshotMeta
    targets: TargetsMeta


@dataclass
class UpdateBundle:
    director: RepoBundle
    image: RepoBundle
    streams: dict[str, "ByteStream"]
    timeserver_time: int
    timeserver_sig: str | None = None


# ---------------------------------------------------------------------------
# Virtual firmware stream (bounded memory for unbounded data attacks)
# ---------------------------------------------------------------------------
class ByteStream:
    """A firmware byte stream defined by a repeating pattern.

    ``length`` is the *actual* number of bytes on the wire; hashing a prefix only
    touches that many bytes, so a 20 MiB endless-data stream never allocates 20 MiB.
    """

    __slots__ = ("length", "_pattern", "_sha_cache")

    def __init__(self, length: int, pattern: bytes) -> None:
        if length < 0:
            raise ValueError("length must be >= 0")
        if not pattern:
            pattern = b"\x00"
        self.length = int(length)
        self._pattern = pattern
        self._sha_cache: dict[int, str] = {}

    @classmethod
    def from_bytes(cls, data: bytes) -> "ByteStream":
        return cls(len(data), data)

    def prefix(self, n: int) -> bytes:
        n = max(0, min(int(n), self.length))
        p = self._pattern
        if len(p) >= n:
            return p[:n]
        q, r = divmod(n, len(p))
        return p * q + p[:r]

    def sha256_prefix(self, n: int | None = None) -> str:
        n = self.length if n is None else max(0, min(int(n), self.length))
        if n in self._sha_cache:
            return self._sha_cache[n]
        h = hashlib.sha256()
        p = self._pattern
        remaining = n
        if len(p) >= remaining:
            h.update(p[:remaining])
        else:
            # Stream pattern in 64 KiB blocks (bounded memory)
            block = self.prefix(min(n, max(len(p), C.CHUNK)))
            if len(block) == n:
                h.update(block)
            else:
                while remaining > 0:
                    chunk = block[:remaining]
                    h.update(chunk)
                    remaining -= len(chunk)
        digest = h.hexdigest()
        self._sha_cache[n] = digest
        return digest


def pattern_bytes(label: str, length: int = C.DEFAULT_IMAGE_BYTES) -> bytes:
    """Deterministic pseudo-random firmware body from a seed label."""
    out = bytearray()
    i = 0
    while len(out) < length:
        out += hashlib.sha256(f"OTA-FW:{label}:{i}".encode()).digest()
        i += 1
    return bytes(out[:length])


def patterned_stream(label: str, length: int = C.DEFAULT_IMAGE_BYTES,
                     pattern_len: int = C.CHUNK) -> ByteStream:
    """ByteStream whose content is deterministic for ``label`` (repeating pattern)."""
    seed = hashlib.sha256(f"OTA-FW-PATTERN:{label}".encode()).digest()
    block = bytearray()
    i = 0
    plen = max(32, min(pattern_len, max(length, 32)))
    while len(block) < plen:
        block += hashlib.sha256(seed + i.to_bytes(4, "little")).digest()
        i += 1
    return ByteStream(length, bytes(block[:plen]))


# ---------------------------------------------------------------------------
# Verification result
# ---------------------------------------------------------------------------
@dataclass
class UpdateResult:
    installed: bool
    reason: str
    violations: tuple[str, ...] = ()      # checks a HARDENED ECU would have failed
    failed_check: str | None = None        # check that aborted this attempt (if any)
    events: list[dict[str, Any]] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)

    @property
    def has_violation(self) -> bool:
        return len(self.violations) > 0
