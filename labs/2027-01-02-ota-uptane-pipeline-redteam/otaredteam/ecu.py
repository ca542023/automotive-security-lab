"""Uptane-style Primary ECU full verification, Secondary ECU partial verification,
trusted state, A/B install, and the HARDENED / VULNERABLE profiles.

The same ``attempt_update`` function runs both profiles:

* HARDENED (all 12 checks) — fail-closed full verification of Director and Image
  metadata chains (Root → Timestamp → Snapshot → Targets), threshold signatures,
  expiry against a signed monotonic timeserver, Director↔Image cross-matching,
  hardware-id/type pinning, release-counter floor, download caps against endless
  data, digest verification, atomic A/B staging and health rollback.
* VULNERABLE_LEGACY — enforces only image digests (and ≥1 signature): trusts the
  presented Root's own keys, enforces threshold 1, ignores expiry / version
  replay / snapshot-targets links / cross-repository match / hardware binding /
  release floor / download caps, and overwrites the active slot in place.

Every check is still *evaluated* in the legacy profile in shadow mode, so an
accepted malicious update records exactly which hardened checks it violated
(``UpdateResult.violations``) — the fuzzer uses this for vulnerability attribution
and the IDS emits check-failure telemetry for both profiles.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import constants as C
from .crypto import canonical, sha256_hex
from .models import (
    ByteStream,
    RepoBundle,
    RootMeta,
    TargetFile,
    TargetsMeta,
    UpdateBundle,
    UpdateResult,
    meta_file_bytes,
    valid_sig_key_ids,
    verify_time,
)
from .repos import World


# ---------------------------------------------------------------------------
# Trusted state
# ---------------------------------------------------------------------------
@dataclass
class RepoTrust:
    root_version: int = 0
    root_hash: str = ""
    root_pub_keys: dict[str, str] = field(default_factory=dict)
    role_keys: dict[str, list[str]] = field(default_factory=dict)
    role_thresholds: dict[str, int] = field(default_factory=dict)
    timestamp_version: int = 0
    snapshot_version: int = 0
    snapshot_sha256: str = ""
    targets_version: int = 0
    targets_sha256: str = ""
    targets_meta: dict[str, TargetFile] = field(default_factory=dict)


@dataclass
class OtaEcu:
    hw_id: str
    hw_type: str
    timeserver_pub: str
    root_pins: dict[str, dict[str, Any]]
    trusts: dict[str, RepoTrust] = field(
        default_factory=lambda: {"director": RepoTrust(), "image": RepoTrust()}
    )
    installed_release: int = 0
    installed_hash: str = ""
    installed_filename: str = ""
    installed_size: int = 0
    installed_bundle: str = ""
    active_slot: str = "A"
    storage_cap: int = C.ECU_STORAGE_CAP
    last_time: int = C.NOW
    role: str = "PRIMARY"

    def fingerprint(self) -> dict[str, Any]:
        """What the ECU advertises in its Vehicle Version Manifest (fuzzer feedback)."""
        return {
            "hw_id": self.hw_id,
            "hw_type": self.hw_type,
            "installed_release": self.installed_release,
            "installed_filename": self.installed_filename,
            "installed_bundle": self.installed_bundle,
            "active_slot": self.active_slot,
            "last_time": self.last_time,
            "director_versions": {
                "root": self.trusts["director"].root_version,
                "timestamp": self.trusts["director"].timestamp_version,
                "snapshot": self.trusts["director"].snapshot_version,
                "targets": self.trusts["director"].targets_version,
            },
            "image_versions": {
                "root": self.trusts["image"].root_version,
                "timestamp": self.trusts["image"].timestamp_version,
                "snapshot": self.trusts["image"].snapshot_version,
                "targets": self.trusts["image"].targets_version,
            },
            "root_keys": {
                "director": sorted(self.trusts["director"].role_keys.get("root", [])),
                "image": sorted(self.trusts["image"].role_keys.get("root", [])),
            },
            "thresholds": {
                "director_targets": self.trusts["director"].role_thresholds.get("targets", 0),
                "image_targets": self.trusts["image"].role_thresholds.get("targets", 0),
            },
        }


def root_pin(world: World, repo: str) -> dict[str, Any]:
    root = world.root_director if repo == "director" else world.root_image
    return {
        "version": root.version,
        "hash": sha256_hex(meta_file_bytes(root)),
        "role_keys": {k: list(v) for k, v in root.role_keys.items()},
        "role_thresholds": dict(root.role_thresholds),
        "pub_keys": dict(root.pub_keys),
    }


# ---------------------------------------------------------------------------
# Primary ECU full verification
# ---------------------------------------------------------------------------
class _Run:
    """Mutable bookkeeping for one verification attempt."""

    def __init__(self, profile: C.Profile) -> None:
        self.profile = profile
        self.events: list[dict[str, Any]] = []
        self.violations: list[str] = []
        self.metrics: dict[str, Any] = {"bytes_read": 0}

    def add_violation(self, check: str) -> None:
        if check not in self.violations:
            self.violations.append(check)

    def gate(self, check: str, ok: bool, reason: str, *, always_enforce: bool = False,
             **detail: Any) -> bool:
        """Return True to continue, False if the pipeline must abort."""
        if ok:
            return True
        enforced = always_enforce or self.profile.has(check)
        if not enforced:
            self.add_violation(check)
        self.events.append({
            "type": "CHECK_FAIL", "check": check, "reason": reason,
            "enforced": enforced, "source": detail.pop("source", "ECU"), **detail,
        })
        return not enforced

    def sig_gate(self, label: str, repo: str, valid_ids: list[str], required: int) -> bool:
        if len(valid_ids) >= required:
            return True
        reason = f"{label.upper()}_SIG_INSUFFICIENT"
        detail = {
            "source": repo, "repo": repo, "role": label,
            "valid": len(valid_ids), "required": required,
            "required_legacy": 1,
        }
        if len(valid_ids) >= 1 and not self.profile.has("signature_threshold"):
            self.add_violation("signature_threshold")
            self.events.append({"type": "CHECK_FAIL", "check": "signature_threshold",
                                "reason": reason, "enforced": False, **detail})
            return True
        self.events.append({"type": "CHECK_FAIL", "check": "signature_threshold",
                            "reason": reason, "enforced": True, **detail})
        return False

    def fail(self, reason: str, check: str | None) -> UpdateResult:
        self.events.append({"type": "ATTEMPT_END", "installed": False,
                            "reason": reason, "failed_check": check})
        return UpdateResult(False, reason, tuple(self.violations), check,
                            self.events, self.metrics)


def attempt_update(ecu: OtaEcu, bundle: UpdateBundle, profile: C.Profile, *,
                   health_ok: bool = True) -> UpdateResult:
    run = _Run(profile)
    ev = run.events

    # ------------------------------------------------------------------
    # 1. Timeserver binding: signed time, no backward / excess-forward jump
    # ------------------------------------------------------------------
    now = int(bundle.timeserver_time)
    sig_ok = verify_time(ecu.timeserver_pub, now, bundle.timeserver_sig)
    time_rollback = now < ecu.last_time - C.MAX_TIMESERVER_SKEW
    time_future = now > ecu.last_time + C.MAX_TIMESERVER_AHEAD
    if not sig_ok:
        if not run.gate("timeserver_binding", False, C.TIME_SIGNATURE_INVALID,
                        source="TIMESERVER", sig_ok=False, time_rollback=False,
                        time=now, last_time=ecu.last_time):
            return run.fail(C.TIMESERVER_REJECTED, "timeserver_binding")
    if time_rollback or time_future:
        reason = C.TIME_ROLLBACK if time_rollback else C.TIME_FUTURE
        if not run.gate("timeserver_binding", False, reason, source="TIMESERVER",
                        sig_ok=sig_ok, time_rollback=time_rollback, time=now,
                        last_time=ecu.last_time):
            return run.fail(C.TIMESERVER_REJECTED, "timeserver_binding")

    # ------------------------------------------------------------------
    # 2. Full metadata verification for Director then Image repository
    # ------------------------------------------------------------------
    for repo in ("director", "image"):
        rb: RepoBundle = bundle.director if repo == "director" else bundle.image
        tr: RepoTrust = ecu.trusts[repo]
        pin: dict[str, Any] = ecu.root_pins[repo]
        root: RootMeta = rb.root
        root_hash = sha256_hex(meta_file_bytes(root))

        # ---- Root ----
        if tr.root_version == 0:
            anchor_role_keys, anchor_thresholds, anchor_pub = (
                pin["role_keys"], pin["role_thresholds"], pin["pub_keys"])
        else:
            anchor_role_keys, anchor_thresholds, anchor_pub = (
                tr.role_keys, tr.role_thresholds, tr.root_pub_keys)

        if profile.has("root_pin_rotation"):
            auth_role_keys, auth_thresholds, auth_pub = anchor_role_keys, anchor_thresholds, anchor_pub
        else:
            # legacy trusts the keys carried inside the presented root
            auth_role_keys, auth_thresholds, auth_pub = root.role_keys, root.role_thresholds, root.pub_keys

        if tr.root_version > 0 and root.version < tr.root_version:
            if not run.gate("metadata_monotonic", False, C.ROOT_VERSION_ROLLBACK,
                            source=repo, repo=repo, role="root", version=root.version,
                            trusted=tr.root_version):
                return run.fail(C.ROOT_VERSION_ROLLBACK, "metadata_monotonic")

        valid_root = valid_sig_key_ids(root, auth_role_keys.get("root", []), auth_pub)
        if not run.sig_gate("root", repo, valid_root, auth_thresholds.get("root", 1)):
            return run.fail(C.ROOT_SIG_INSUFFICIENT, "signature_threshold")

        if tr.root_version == 0:
            pin_ok = (root.version == pin["version"] and root_hash == pin["hash"])
            pin_reason = C.ROOT_ANCHOR_MISMATCH
        elif root.version == tr.root_version:
            pin_ok = (root_hash == tr.root_hash)
            pin_reason = C.ROOT_EQUIVOCATION
        else:
            old_valid = valid_sig_key_ids(root, anchor_role_keys.get("root", []), anchor_pub)
            new_valid = valid_sig_key_ids(root, root.role_keys.get("root", []), root.pub_keys)
            pin_ok = (len(old_valid) >= anchor_thresholds.get("root", 1)
                      and len(new_valid) >= root.role_thresholds.get("root", 1))
            pin_reason = C.ROOT_ROTATION_INCOMPLETE
        if not run.gate("root_pin_rotation", pin_ok, pin_reason, source=repo, repo=repo,
                        role="root", version=root.version, trusted=tr.root_version):
            return run.fail(pin_reason, "root_pin_rotation")

        if not run.gate("freshness_expiry", root.expires > now, C.ROOT_EXPIRED,
                        source=repo, repo=repo, role="root", expires=root.expires, now=now):
            return run.fail(C.ROOT_EXPIRED, "freshness_expiry")

        role_keys = root.role_keys
        thresholds = root.role_thresholds
        pub_keys = root.pub_keys

        # ---- Timestamp ----
        ts = rb.timestamp
        if not run.gate("metadata_monotonic", ts.version >= tr.timestamp_version,
                        C.TIMESTAMP_ROLLBACK, source=repo, repo=repo, role="timestamp",
                        version=ts.version, trusted=tr.timestamp_version):
            return run.fail(C.TIMESTAMP_ROLLBACK, "metadata_monotonic")
        valid_ts = valid_sig_key_ids(ts, role_keys.get("timestamp", []), pub_keys)
        if not run.sig_gate("timestamp", repo, valid_ts, thresholds.get("timestamp", 1)):
            return run.fail(C.TIMESTAMP_SIG_INSUFFICIENT, "signature_threshold")
        if not run.gate("freshness_expiry", ts.expires > now, C.TIMESTAMP_EXPIRED,
                        source=repo, repo=repo, role="timestamp", expires=ts.expires, now=now):
            return run.fail(C.TIMESTAMP_EXPIRED, "freshness_expiry")

        # ---- Snapshot ----
        snap = rb.snapshot
        if not run.gate("metadata_monotonic", snap.version >= tr.snapshot_version,
                        C.SNAPSHOT_ROLLBACK, source=repo, repo=repo, role="snapshot",
                        version=snap.version, trusted=tr.snapshot_version):
            return run.fail(C.SNAPSHOT_ROLLBACK, "metadata_monotonic")
        valid_snap = valid_sig_key_ids(snap, role_keys.get("snapshot", []), pub_keys)
        if not run.sig_gate("snapshot", repo, valid_snap, thresholds.get("snapshot", 1)):
            return run.fail(C.SNAPSHOT_SIG_INSUFFICIENT, "signature_threshold")
        if not run.gate("freshness_expiry", snap.expires > now, C.SNAPSHOT_EXPIRED,
                        source=repo, repo=repo, role="snapshot", expires=snap.expires, now=now):
            return run.fail(C.SNAPSHOT_EXPIRED, "freshness_expiry")

        snap_bytes = meta_file_bytes(snap)
        snap_hash = sha256_hex(snap_bytes)
        snap_link_ok = (ts.snapshot.version == snap.version
                        and ts.snapshot.length == len(snap_bytes)
                        and ts.snapshot.sha256 == snap_hash)
        if not run.gate("snapshot_consistency", snap_link_ok, C.SNAPSHOT_REF_MISMATCH,
                        source=repo, repo=repo, role="snapshot",
                        timestamp_ref_version=ts.snapshot.version,
                        snapshot_version=snap.version,
                        timestamp_ref_sha=ts.snapshot.sha256[:16], snapshot_sha=snap_hash[:16]):
            return run.fail(C.SNAPSHOT_REF_MISMATCH, "snapshot_consistency")

        role_ok, role_reason = True, "OK"
        if tr.targets_version > 0:
            tref_prev = snap.meta.get("targets")
            if tref_prev is None:
                role_ok, role_reason = False, C.SNAPSHOT_ROLE_DROP
            elif tref_prev.version < tr.targets_version:
                role_ok, role_reason = False, C.SNAPSHOT_TARGETS_ROLLBACK
        if not run.gate("snapshot_consistency", role_ok, role_reason, source=repo, repo=repo,
                        role="snapshot", trusted_targets=tr.targets_version,
                        snapshot_targets_ref=(snap.meta.get("targets").version
                                              if snap.meta.get("targets") else None)):
            return run.fail(role_reason, "snapshot_consistency")

        # ---- Targets ----
        tmeta = rb.targets
        if not run.gate("metadata_monotonic", tmeta.version >= tr.targets_version,
                        C.TARGETS_ROLLBACK, source=repo, repo=repo, role="targets",
                        version=tmeta.version, trusted=tr.targets_version):
            return run.fail(C.TARGETS_ROLLBACK, "metadata_monotonic")
        valid_t = valid_sig_key_ids(tmeta, role_keys.get("targets", []), pub_keys)
        if not run.sig_gate("targets", repo, valid_t, thresholds.get("targets", 1)):
            return run.fail(C.TARGETS_SIG_INSUFFICIENT, "signature_threshold")
        if not run.gate("freshness_expiry", tmeta.expires > now, C.TARGETS_EXPIRED,
                        source=repo, repo=repo, role="targets", expires=tmeta.expires, now=now):
            return run.fail(C.TARGETS_EXPIRED, "freshness_expiry")

        t_bytes = meta_file_bytes(tmeta)
        t_hash = sha256_hex(t_bytes)
        tref = snap.meta.get("targets")
        t_link_ok = (tref is not None and tref.version == tmeta.version
                     and tref.length == len(t_bytes) and tref.sha256 == t_hash)
        if not run.gate("snapshot_consistency", t_link_ok, C.TARGETS_REF_MISMATCH,
                        source=repo, repo=repo, role="targets",
                        snapshot_ref_version=(tref.version if tref else None),
                        targets_version=tmeta.version,
                        snapshot_ref_sha=(tref.sha256[:16] if tref else None),
                        targets_sha=t_hash[:16]):
            return run.fail(C.TARGETS_REF_MISMATCH, "snapshot_consistency")

    # ------------------------------------------------------------------
    # 3. Director ↔ Image cross-match, hardware binding, release floor
    # ------------------------------------------------------------------
    d_targets = bundle.director.targets.targets
    i_targets = bundle.image.targets.targets
    if not d_targets:
        return run.fail(C.NO_TARGET, None)

    exact = [t for t in d_targets.values()
             if t.custom.get("hw_id") == ecu.hw_id and t.custom.get("hw_type") == ecu.hw_type]
    if exact:
        cand = exact[0]
    else:
        by_id = [t for t in d_targets.values() if t.custom.get("hw_id") == ecu.hw_id]
        cand = (by_id or list(d_targets.values()))[0]

    img_entry = i_targets.get(cand.filename)
    if img_entry is None:
        xm_ok, xm_reason = False, C.DIRECTOR_IMAGE_TARGET_MISSING
    elif img_entry.length != cand.length:
        xm_ok, xm_reason = False, C.DIRECTOR_IMAGE_LENGTH_MISMATCH
    elif img_entry.sha256 != cand.sha256:
        xm_ok, xm_reason = False, C.DIRECTOR_IMAGE_HASH_MISMATCH
    elif img_entry.custom != cand.custom:
        xm_ok, xm_reason = False, C.DIRECTOR_IMAGE_CUSTOM_MISMATCH
    else:
        xm_ok, xm_reason = True, "OK"
    if not run.gate("cross_repo_match", xm_ok, xm_reason, source="ECU", filename=cand.filename,
                    director_sha=cand.sha256[:16],
                    image_sha=(img_entry.sha256[:16] if img_entry else None),
                    director_length=cand.length,
                    image_length=(img_entry.length if img_entry else None)):
        return run.fail(xm_reason, "cross_repo_match")

    hw_id_ok = cand.custom.get("hw_id") == ecu.hw_id
    hw_type_ok = cand.custom.get("hw_type") == ecu.hw_type
    hw_reason = C.HW_ID_MISMATCH if not hw_id_ok else (C.HW_TYPE_MISMATCH if not hw_type_ok else "OK")
    if not run.gate("hardware_binding", hw_id_ok and hw_type_ok, hw_reason, source="ECU",
                    filename=cand.filename, hw_id=cand.custom.get("hw_id"),
                    hw_type=cand.custom.get("hw_type"), expected_hw_id=ecu.hw_id,
                    expected_hw_type=ecu.hw_type):
        return run.fail(hw_reason, "hardware_binding")

    rc = int(cand.custom.get("release_counter", 0))
    if not run.gate("release_rollback_floor", rc >= ecu.installed_release,
                    C.RELEASE_COUNTER_ROLLBACK, source="ECU", filename=cand.filename,
                    release_counter=rc, installed_release=ecu.installed_release):
        return run.fail(C.RELEASE_COUNTER_ROLLBACK, "release_rollback_floor")

    # ------------------------------------------------------------------
    # 4. Download with byte cap, digest, atomic A/B install
    # ------------------------------------------------------------------
    stream = bundle.streams.get(cand.filename)
    if stream is None:
        return run.fail(C.STREAM_MISSING, None)

    declared = int(cand.length)
    if declared > C.MAX_IMAGE_BYTES:
        cap_reason = C.IMAGE_OVERSIZE
    elif stream.length > declared:
        cap_reason = C.STREAM_CAP_EXCEEDED
    elif stream.length < declared:
        cap_reason = C.STREAM_TRUNCATED
    else:
        cap_reason = "OK"
    cap_ok = cap_reason == "OK"
    if not run.gate("download_cap", cap_ok, cap_reason, source="DOWNLOAD",
                    filename=cand.filename, declared_length=declared,
                    stream_length=stream.length, max_image_bytes=C.MAX_IMAGE_BYTES):
        run.metrics["bytes_read"] = min(declared, C.MAX_IMAGE_BYTES)
        return run.fail(cap_reason, "download_cap")

    bytes_read = declared if cap_ok else min(stream.length, C.STREAM_SIM_LIMIT)
    run.metrics["bytes_read"] = bytes_read
    if bytes_read > ecu.storage_cap:
        ev.append({"type": "STORAGE", "source": "DOWNLOAD", "reason": C.STORAGE_EXHAUSTED,
                   "bytes_written": bytes_read, "storage_cap": ecu.storage_cap,
                   "filename": cand.filename})
        return run.fail(C.STORAGE_EXHAUSTED, "download_cap")

    actual_digest = stream.sha256_prefix(declared)
    digest_ok = (stream.length >= declared and actual_digest == cand.sha256)
    if not run.gate("image_digest", digest_ok, C.IMAGE_DIGEST_MISMATCH, always_enforce=True,
                    source="DOWNLOAD", filename=cand.filename,
                    declared_sha=cand.sha256[:16], actual_sha=actual_digest[:16],
                    declared_length=declared, stream_length=stream.length):
        return run.fail(C.IMAGE_DIGEST_MISMATCH, "image_digest")

    prev_slot = ecu.active_slot
    use_ab = profile.has("atomic_ab")
    new_slot = ("B" if prev_slot == "A" else "A") if use_ab else prev_slot
    ev.append({"type": "INSTALL_STAGE", "source": "ECU", "slot": new_slot,
               "filename": cand.filename, "release": rc, "size": declared,
               "digest": actual_digest, "bundle_id": cand.custom.get("bundle_id")})
    run.metrics["slot_before"] = prev_slot
    run.metrics["slot_after"] = new_slot

    if not health_ok:
        if use_ab:
            ev.append({"type": "HEALTH", "source": "ECU", "ok": False, "trial_slot": new_slot,
                       "fallback_slot": prev_slot, "reason": C.HEALTH_ROLLED_BACK})
            run.metrics["rolled_back"] = True
            ev.append({"type": "ATTEMPT_END", "installed": False,
                       "reason": C.HEALTH_ROLLED_BACK, "failed_check": None})
            return UpdateResult(False, C.HEALTH_ROLLED_BACK, tuple(run.violations), None,
                                ev, run.metrics)
        ev.append({"type": "HEALTH", "source": "ECU", "ok": False, "trial_slot": prev_slot,
                   "fallback_slot": None, "reason": C.HEALTH_FAIL_NO_ROLLBACK})
        run.metrics["rolled_back"] = False
        run.metrics["active_slot_overwritten"] = True
        ev.append({"type": "ATTEMPT_END", "installed": False,
                   "reason": C.HEALTH_FAIL_NO_ROLLBACK, "failed_check": None})
        return UpdateResult(False, C.HEALTH_FAIL_NO_ROLLBACK, tuple(run.violations), None,
                            ev, run.metrics)

    # ---- commit ----
    ecu.active_slot = new_slot
    ecu.installed_release = rc
    ecu.installed_hash = actual_digest
    ecu.installed_filename = cand.filename
    ecu.installed_size = declared
    ecu.installed_bundle = str(cand.custom.get("bundle_id", ""))
    run.metrics["installed_release"] = rc
    run.metrics["installed_size"] = declared
    run.metrics["installed_bundle"] = ecu.installed_bundle
    run.metrics["installed_sha256"] = actual_digest
    if profile.has("timeserver_binding"):
        ecu.last_time = max(ecu.last_time, now)
    for repo in ("director", "image"):
        rb = bundle.director if repo == "director" else bundle.image
        tr = ecu.trusts[repo]
        root = rb.root
        tr.root_version = root.version
        tr.root_hash = sha256_hex(meta_file_bytes(root))
        tr.root_pub_keys = dict(root.pub_keys)
        tr.role_keys = {k: list(v) for k, v in root.role_keys.items()}
        tr.role_thresholds = dict(root.role_thresholds)
        tr.timestamp_version = rb.timestamp.version
        tr.snapshot_version = rb.snapshot.version
        tr.snapshot_sha256 = sha256_hex(meta_file_bytes(rb.snapshot))
        tr.targets_version = rb.targets.version
        tr.targets_sha256 = sha256_hex(meta_file_bytes(rb.targets))
        tr.targets_meta = dict(rb.targets.targets)

    ev.append({"type": "INSTALL", "source": "ECU", "ok": True, "filename": cand.filename,
               "release": rc, "size": declared, "digest": actual_digest, "slot": new_slot,
               "bundle_id": cand.custom.get("bundle_id"), "violations": list(run.violations)})
    ev.append({"type": "ATTEMPT_END", "installed": True, "reason": C.REASON_OK,
               "failed_check": None})
    return UpdateResult(True, C.REASON_OK, tuple(run.violations), None, ev, run.metrics)


# ---------------------------------------------------------------------------
# Secondary ECU partial verification (Primary forwards Director targets)
# ---------------------------------------------------------------------------
@dataclass
class SecondaryEcu:
    hw_id: str
    hw_type: str
    director_root_pin: dict[str, Any]
    installed_release: int = 0
    installed_hash: str = ""
    installed_filename: str = ""
    installed_size: int = 0
    installed_bundle: str = ""
    active_slot: str = "A"
    storage_cap: int = C.ECU_STORAGE_CAP
    trusted_targets_version: int = 0
    last_time: int = C.NOW

    def fingerprint(self) -> dict[str, Any]:
        return {
            "hw_id": self.hw_id,
            "hw_type": self.hw_type,
            "installed_release": self.installed_release,
            "installed_filename": self.installed_filename,
            "installed_bundle": self.installed_bundle,
            "targets_version": self.trusted_targets_version,
            "active_slot": self.active_slot,
        }


def run_secondary_update(sec: SecondaryEcu, targets_meta: TargetsMeta, filename: str | None,
                         stream: ByteStream, profile: C.Profile, *, now: int = C.NOW,
                         health_ok: bool = True) -> UpdateResult:
    """Partial verification on a Secondary ECU receiving a Primary-forwarded manifest."""
    run = _Run(profile)
    ev = run.events
    pin = sec.director_root_pin
    pub_keys = pin["pub_keys"]
    role_keys = pin["role_keys"]
    thresholds = pin["role_thresholds"]

    # targets metadata signature / version / expiry
    valid_t = valid_sig_key_ids(targets_meta, role_keys.get("targets", []), pub_keys)
    if not run.sig_gate("targets", "director", valid_t, thresholds.get("targets", 1)):
        return run.fail(C.TARGETS_SIG_INSUFFICIENT, "signature_threshold")

    if not run.gate("metadata_monotonic", targets_meta.version >= sec.trusted_targets_version,
                    C.TARGETS_ROLLBACK, source="director", repo="director", role="targets",
                    version=targets_meta.version, trusted=sec.trusted_targets_version):
        return run.fail(C.TARGETS_ROLLBACK, "metadata_monotonic")

    if not run.gate("freshness_expiry", targets_meta.expires > now, C.TARGETS_EXPIRED,
                    source="director", repo="director", role="targets",
                    expires=targets_meta.expires, now=now):
        return run.fail(C.TARGETS_EXPIRED, "freshness_expiry")

    entries = targets_meta.targets
    if not entries:
        return run.fail(C.NO_TARGET, None)
    if filename is not None and filename in entries:
        cand = entries[filename]
    else:
        exact = [t for t in entries.values()
                 if t.custom.get("hw_id") == sec.hw_id and t.custom.get("hw_type") == sec.hw_type]
        by_id = [t for t in entries.values() if t.custom.get("hw_id") == sec.hw_id]
        cand = (exact or by_id or list(entries.values()))[0]

    hw_id_ok = cand.custom.get("hw_id") == sec.hw_id
    hw_type_ok = cand.custom.get("hw_type") == sec.hw_type
    hw_reason = C.HW_ID_MISMATCH if not hw_id_ok else (C.HW_TYPE_MISMATCH if not hw_type_ok else "OK")
    if not run.gate("hardware_binding", hw_id_ok and hw_type_ok, hw_reason, source="SEC-ECU",
                    filename=cand.filename, hw_id=cand.custom.get("hw_id"),
                    hw_type=cand.custom.get("hw_type"), expected_hw_id=sec.hw_id,
                    expected_hw_type=sec.hw_type):
        return run.fail(hw_reason, "hardware_binding")

    rc = int(cand.custom.get("release_counter", 0))
    if not run.gate("release_rollback_floor", rc >= sec.installed_release,
                    C.RELEASE_COUNTER_ROLLBACK, source="SEC-ECU", filename=cand.filename,
                    release_counter=rc, installed_release=sec.installed_release):
        return run.fail(C.RELEASE_COUNTER_ROLLBACK, "release_rollback_floor")

    declared = int(cand.length)
    if declared > C.MAX_IMAGE_BYTES:
        cap_reason = C.IMAGE_OVERSIZE
    elif stream.length > declared:
        cap_reason = C.STREAM_CAP_EXCEEDED
    elif stream.length < declared:
        cap_reason = C.STREAM_TRUNCATED
    else:
        cap_reason = "OK"
    if not run.gate("download_cap", cap_reason == "OK", cap_reason, source="SEC-DOWNLOAD",
                    filename=cand.filename, declared_length=declared,
                    stream_length=stream.length, max_image_bytes=C.MAX_IMAGE_BYTES):
        run.metrics["bytes_read"] = min(declared, C.MAX_IMAGE_BYTES)
        return run.fail(cap_reason, "download_cap")

    bytes_read = min(stream.length, declared) if cap_reason == "OK" else min(stream.length, C.STREAM_SIM_LIMIT)
    run.metrics["bytes_read"] = bytes_read
    if bytes_read > sec.storage_cap:
        ev.append({"type": "STORAGE", "source": "SEC-DOWNLOAD", "reason": C.STORAGE_EXHAUSTED,
                   "bytes_written": bytes_read, "storage_cap": sec.storage_cap,
                   "filename": cand.filename})
        return run.fail(C.STORAGE_EXHAUSTED, "download_cap")

    actual_digest = stream.sha256_prefix(declared)
    if not run.gate("image_digest", stream.length >= declared and actual_digest == cand.sha256,
                    C.IMAGE_DIGEST_MISMATCH, always_enforce=True, source="SEC-DOWNLOAD",
                    filename=cand.filename, declared_sha=cand.sha256[:16],
                    actual_sha=actual_digest[:16], declared_length=declared,
                    stream_length=stream.length):
        return run.fail(C.IMAGE_DIGEST_MISMATCH, "image_digest")

    prev_slot = sec.active_slot
    use_ab = profile.has("atomic_ab")
    new_slot = ("B" if prev_slot == "A" else "A") if use_ab else prev_slot
    ev.append({"type": "INSTALL_STAGE", "source": "SEC-ECU", "slot": new_slot,
               "filename": cand.filename, "release": rc, "size": declared,
               "digest": actual_digest, "bundle_id": cand.custom.get("bundle_id")})
    if not health_ok:
        reason = C.HEALTH_ROLLED_BACK if use_ab else C.HEALTH_FAIL_NO_ROLLBACK
        ev.append({"type": "HEALTH", "source": "SEC-ECU", "ok": False,
                   "trial_slot": new_slot, "fallback_slot": prev_slot if use_ab else None,
                   "reason": reason})
        ev.append({"type": "ATTEMPT_END", "installed": False, "reason": reason,
                   "failed_check": None})
        return UpdateResult(False, reason, tuple(run.violations), None, ev, run.metrics)

    sec.active_slot = new_slot
    sec.installed_release = rc
    sec.installed_hash = actual_digest
    sec.installed_filename = cand.filename
    sec.installed_size = declared
    sec.installed_bundle = str(cand.custom.get("bundle_id", ""))
    run.metrics["installed_release"] = rc
    run.metrics["installed_size"] = declared
    run.metrics["installed_bundle"] = sec.installed_bundle
    run.metrics["installed_sha256"] = actual_digest
    sec.trusted_targets_version = max(sec.trusted_targets_version, targets_meta.version)
    ev.append({"type": "INSTALL", "source": "SEC-ECU", "ok": True, "filename": cand.filename,
               "release": rc, "size": declared, "digest": actual_digest, "slot": new_slot,
               "bundle_id": cand.custom.get("bundle_id"), "violations": list(run.violations)})
    ev.append({"type": "ATTEMPT_END", "installed": True, "reason": C.REASON_OK,
               "failed_check": None})
    return UpdateResult(True, C.REASON_OK, tuple(run.violations), None, ev, run.metrics)


# ---------------------------------------------------------------------------
# Factories: baseline ECU at cycle 3 / installed release 3
# ---------------------------------------------------------------------------
def make_primary(world: World, hardened: bool, *, preload: int = 3) -> OtaEcu:
    ecu = OtaEcu(
        hw_id=C.ECU_HW_ID, hw_type=C.ECU_HW_TYPE,
        timeserver_pub=world.timeserver_pub,
        root_pins={"director": root_pin(world, "director"), "image": root_pin(world, "image")},
    )
    profile = C.HARDENED if hardened else C.VULNERABLE
    for cyc in range(1, preload + 1):
        c = world.legit_cycle(cyc)
        res = attempt_update(ecu, world.update_for(c), profile)
        if not res.installed:
            raise RuntimeError(f"baseline preload cycle {cyc} failed: {res.reason}")
    return ecu


def make_secondary(world: World, hardened: bool, *, preload: int = 3) -> SecondaryEcu:
    pin = root_pin(world, "director")
    sec = SecondaryEcu(hw_id=C.SEC_HW_ID, hw_type=C.SEC_HW_TYPE, director_root_pin=pin)
    profile = C.HARDENED if hardened else C.VULNERABLE
    for cyc in range(1, preload + 1):
        c = world.legit_cycle(cyc, filename=C.SEC_FILENAME, hw_id=C.SEC_HW_ID,
                              hw_type=C.SEC_HW_TYPE)
        res = run_secondary_update(sec, c.director.targets, c.filename, c.stream, profile)
        if not res.installed:
            raise RuntimeError(f"secondary preload cycle {cyc} failed: {res.reason}")
    return sec
