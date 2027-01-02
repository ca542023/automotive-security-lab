"""Uptane-style repository world: key sets, metadata cycles, and update bundles."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import constants as C
from .crypto import RepoKeys, canonical, sha256_hex, sign_bytes
from .models import (
    ByteStream,
    FileRef,
    RepoBundle,
    RootMeta,
    Signature,
    SnapshotMeta,
    TargetFile,
    TargetsMeta,
    TimestampMeta,
    UpdateBundle,
    meta_file_ref,
    pattern_bytes,
    patterned_stream,
    sign_meta,
    sign_time,
)


# ---------------------------------------------------------------------------
# Root metadata
# ---------------------------------------------------------------------------
def make_root(keys: RepoKeys, repo: str, *, version: int = 1,
              expires: int | None = None) -> RootMeta:
    root = RootMeta(
        repo=repo,
        version=version,
        expires=C.NOW + C.ROOT_TTL if expires is None else expires,
        role_keys={r: keys.key_ids(r) for r in ("root", "timestamp", "snapshot", "targets")},
        role_thresholds={r: keys.thresholds[r] for r in ("root", "timestamp", "snapshot", "targets")},
        pub_keys=keys.pub_keys(),
    )
    sign_meta(root, keys, "root")
    return root


def rotated_root(keys: RepoKeys, repo: str, old_root: RootMeta, *,
                 version: int = 2, new_root_secret: bytes | None = None,
                 new_root_key_id: str | None = None) -> RootMeta:
    """Next-version root: new root key signs it, and the previous root key also signs."""
    import hashlib

    secret = new_root_secret or hashlib.sha256(b"rotated-root-key:" + repo.encode()).digest()
    kid = new_root_key_id or f"{repo[:3]}-root-2"
    role_keys = {k: list(v) for k, v in old_root.role_keys.items()}
    role_keys["root"] = [kid]
    pub = dict(old_root.pub_keys)
    pub[kid] = secret.hex()
    root = RootMeta(
        repo=repo,
        version=version,
        expires=C.NOW + C.ROOT_TTL,
        role_keys=role_keys,
        role_thresholds=dict(old_root.role_thresholds),
        pub_keys=pub,
    )
    # dual signature: next root key + previous root key(s)
    msg = root.signing_bytes()
    sigs = [Signature(kid, sign_bytes(secret, msg))]
    old_secrets = dict(keys.roles["root"])
    for old_kid in old_root.role_keys.get("root", []):
        if old_kid in old_secrets:
            sigs.append(Signature(old_kid, sign_bytes(old_secrets[old_kid], msg)))
    root.sigs = sigs
    return root


# ---------------------------------------------------------------------------
# Target entries & repository bundles
# ---------------------------------------------------------------------------
def target_entry(filename: str, stream: ByteStream, *, hw_id: str, hw_type: str,
                 release: int, bundle_id: str, declared_length: int | None = None,
                 extra_custom: dict[str, Any] | None = None) -> TargetFile:
    declared = stream.length if declared_length is None else int(declared_length)
    custom = {
        "hw_id": hw_id,
        "hw_type": hw_type,
        "release_counter": int(release),
        "bundle_id": bundle_id,
    }
    if extra_custom:
        custom.update(extra_custom)
    return TargetFile(
        filename=filename,
        length=declared,
        sha256=stream.sha256_prefix(declared),
        custom=custom,
    )


def build_repo_bundle(keys: RepoKeys, repo: str, root: RootMeta, version: int,
                      expires: int, targets: dict[str, TargetFile], *,
                      snapshot: SnapshotMeta | None = None,
                      timestamp: TimestampMeta | None = None) -> RepoBundle:
    tmeta = TargetsMeta(repo=repo, version=version, expires=expires, targets=dict(targets))
    sign_meta(tmeta, keys, "targets")

    if snapshot is None:
        tref = meta_file_ref(tmeta, "targets.json")
        snap = SnapshotMeta(repo=repo, version=version, expires=expires, meta={"targets": tref})
        sign_meta(snap, keys, "snapshot")
    else:
        snap = snapshot

    if timestamp is None:
        sref = meta_file_ref(snap, "snapshot.json")
        ts = TimestampMeta(repo=repo, version=version, expires=expires, snapshot=sref)
        sign_meta(ts, keys, "timestamp")
    else:
        ts = timestamp

    return RepoBundle(repo=repo, root=root, timestamp=ts, snapshot=snap, targets=tmeta)


@dataclass
class Cycle:
    cycle: int
    release: int
    bundle_id: str
    expires: int
    filename: str
    hw_id: str
    hw_type: str
    stream: ByteStream
    target: TargetFile
    director: RepoBundle
    image: RepoBundle


class World:
    """Deterministic Uptane world: two repositories + timeserver + image streams."""

    def __init__(self, label: str = "base") -> None:
        self.label = label
        self.director = RepoKeys(
            "director",
            {"root": (1, 1), "timestamp": (1, 1), "snapshot": (1, 1), "targets": (1, 1)},
            {"root": 1, "timestamp": 1, "snapshot": 1, "targets": 1},
            f"{label}:director",
        )
        # Image repository: offline dual control -> targets threshold 2
        self.image = RepoKeys(
            "image",
            {"root": (1, 1), "timestamp": (1, 1), "snapshot": (1, 1), "targets": (1, 2)},
            {"root": 1, "timestamp": 1, "snapshot": 1, "targets": 2},
            f"{label}:image",
        )
        self.timeserver_key = C.derive_secret(f"{label}:timeserver")
        self.timeserver_pub = self.timeserver_key.hex()
        self.root_director = make_root(self.director, "director")
        self.root_image = make_root(self.image, "image")
        self._cache: dict[Any, Cycle] = {}

    # -- timeserver ---------------------------------------------------------
    def make_update(self, director: RepoBundle, image: RepoBundle,
                    streams: dict[str, ByteStream], *,
                    timeserver_time: int = C.NOW, time_sig: str | None = "sign") -> UpdateBundle:
        if time_sig == "sign":
            sig = sign_time(self.timeserver_key, timeserver_time)
        else:
            sig = time_sig
        return UpdateBundle(
            director=director,
            image=image,
            streams=dict(streams),
            timeserver_time=timeserver_time,
            timeserver_sig=sig,
        )

    # -- cycle builders -----------------------------------------------------
    def legit_cycle(self, cycle: int, *, release: int | None = None,
                    filename: str = C.ECU_FILENAME, hw_id: str = C.ECU_HW_ID,
                    hw_type: str = C.ECU_HW_TYPE, bundle_id: str = "2027.01",
                    expires: int | None = None, stream: ByteStream | None = None,
                    declared_length: int | None = None,
                    image_targets_extra: dict[str, TargetFile] | None = None,
                    cache: bool = True) -> Cycle:
        release = cycle if release is None else int(release)
        expires = C.NOW + C.TARGET_TTL if expires is None else expires
        key = (cycle, release, filename, hw_id, hw_type, bundle_id, expires,
               id(stream) if stream is not None else None, declared_length,
               tuple(sorted((image_targets_extra or {}).keys())))
        if cache and key in self._cache:
            return self._cache[key]

        if stream is None:
            data = pattern_bytes(f"{self.label}:{filename}:v{release}")
            stream = ByteStream.from_bytes(data)
        entry = target_entry(filename, stream, hw_id=hw_id, hw_type=hw_type,
                             release=release, bundle_id=bundle_id,
                             declared_length=declared_length)

        d_targets = {filename: entry}
        i_targets = {filename: entry}
        if image_targets_extra:
            i_targets.update(image_targets_extra)

        director = build_repo_bundle(self.director, "director", self.root_director,
                                     cycle, expires, d_targets)
        image = build_repo_bundle(self.image, "image", self.root_image,
                                  cycle, expires, i_targets)
        cyc = Cycle(cycle=cycle, release=release, bundle_id=bundle_id, expires=expires,
                    filename=filename, hw_id=hw_id, hw_type=hw_type, stream=stream,
                    target=entry, director=director, image=image)
        if cache:
            self._cache[key] = cyc
        return cyc

    def update_for(self, cycle: Cycle, *, timeserver_time: int = C.NOW,
                   time_sig: str | None = "sign",
                   streams: dict[str, ByteStream] | None = None) -> UpdateBundle:
        return self.make_update(
            cycle.director, cycle.image,
            streams if streams is not None else {cycle.filename: cycle.stream},
            timeserver_time=timeserver_time, time_sig=time_sig,
        )

    def gateway_cycle(self, cycle: int, *, release: int | None = None,
                      expires: int | None = None) -> Cycle:
        """Legitimate update published for the GATEWAY ECU (another hardware type)."""
        return self.legit_cycle(
            cycle, release=release, filename="ecu-gateway.img",
            hw_id="GATEWAY-01", hw_type="GATEWAY", bundle_id="2027.01-GW",
            expires=expires,
        )


# ---------------------------------------------------------------------------
# Convenience: deterministic bundles for reuse across module imports
# ---------------------------------------------------------------------------
_DEFAULT_WORLD: World | None = None


def default_world() -> World:
    global _DEFAULT_WORLD
    if _DEFAULT_WORLD is None:
        _DEFAULT_WORLD = World("default")
    return _DEFAULT_WORLD
