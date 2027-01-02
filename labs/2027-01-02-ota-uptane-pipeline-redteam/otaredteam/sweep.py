"""Parameter sweeps and pure-Python latency benchmarks for the OTA/Uptane lab."""

from __future__ import annotations

import copy
import hashlib
import statistics
import time
from typing import Any

from . import constants as C
from .attacks import EXPIRES_OK
from .ecu import attempt_update, make_primary, make_secondary, run_secondary_update
from .models import (
    ByteStream,
    RootMeta,
    SnapshotMeta,
    TargetsMeta,
    TimestampMeta,
    UpdateResult,
    meta_file_ref,
    pattern_bytes,
    patterned_stream,
    sign_meta,
)
from .repos import build_repo_bundle, default_world, target_entry


def _profiles():
    return (("VULNERABLE", C.VULNERABLE), ("HARDENED", C.HARDENED))


def _row(profile: str, res: UpdateResult, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    row = {
        "profile": profile,
        "installed": res.installed,
        "reason": res.reason,
        "failed_check": res.failed_check,
        "violations": list(res.violations),
        "bytes_read": res.metrics.get("bytes_read", 0),
        "installed_size": res.metrics.get("installed_size", 0),
    }
    if extra:
        row.update(extra)
    return row


# ---------------------------------------------------------------------------
# S1 — metadata replay distance (older cycle replayed to a cycle-5 ECU)
# ---------------------------------------------------------------------------
def sweep_version_replay(distances=range(-1, 11)) -> list[dict]:
    w = default_world()
    rows: list[dict] = []
    for pname, profile in _profiles():
        for d in distances:
            cycle = 5 - d
            if cycle < 1:
                continue
            ecu = make_primary(w, True if pname == "HARDENED" else False, preload=5)
            res = attempt_update(ecu, w.update_for(w.legit_cycle(cycle)), profile)
            rows.append(_row(pname, res, {
                "replay_distance": d, "delivered_cycle": cycle,
                "trusted_cycle": 5, "installed_release_after": ecu.installed_release,
            }))
    return rows


# ---------------------------------------------------------------------------
# S2 — freeze: metadata expiry offset relative to verified time
# ---------------------------------------------------------------------------
def sweep_expiry_age(offsets_days=(-90, -60, -30, -7, -1, 0, 1, 7, 30, 90)) -> list[dict]:
    w = default_world()
    rows: list[dict] = []
    for off in offsets_days:
        expires = C.NOW + off * C.DAY
        cyc = w.legit_cycle(4, expires=expires, cache=False)
        for pname, profile in _profiles():
            ecu = make_primary(w, pname == "HARDENED")
            res = attempt_update(ecu, w.update_for(cyc), profile)
            rows.append(_row(pname, res, {"expiry_offset_days": off, "expires": expires,
                                          "now": C.NOW}))
    return rows


# ---------------------------------------------------------------------------
# S3 — release-counter rollback delta (Director points at installed+delta)
# ---------------------------------------------------------------------------
def sweep_release_delta(deltas=range(-5, 4)) -> list[dict]:
    w = default_world()
    rows: list[dict] = []
    for delta in deltas:
        rel = 3 + delta
        stream = ByteStream.from_bytes(pattern_bytes(f"REL-DELTA-{rel}", 4096))
        name = "ecu-brake-old.img"
        entry = target_entry(name, stream, hw_id=C.ECU_HW_ID, hw_type=C.ECU_HW_TYPE,
                             release=rel, bundle_id="2027.01")
        d4 = build_repo_bundle(w.director, "director", w.root_director, 4, EXPIRES_OK,
                               {name: entry})
        i4 = build_repo_bundle(w.image, "image", w.root_image, 4, EXPIRES_OK,
                               {name: entry})
        bundle = w.make_update(d4, i4, {name: stream})
        for pname, profile in _profiles():
            ecu = make_primary(w, pname == "HARDENED")
            res = attempt_update(ecu, bundle, profile)
            rows.append(_row(pname, res, {"release_delta": delta, "release_counter": rel,
                                          "installed_release_after": ecu.installed_release}))
    return rows


# ---------------------------------------------------------------------------
# S4 — image targets signature count vs threshold 2
# ---------------------------------------------------------------------------
def sweep_signature_count(valid_counts=(0, 1, 2)) -> list[dict]:
    w = default_world()
    rows: list[dict] = []
    for n in valid_counts:
        cyc = w.legit_cycle(4, cache=False)
        # drop signatures from Image targets (keep n valid)
        cyc.image.targets.sigs = list(cyc.image.targets.sigs[:n])
        # rebuild Image snapshot/timestamp so the chain itself stays consistent
        tref = meta_file_ref(cyc.image.targets, "targets.json")
        snap = SnapshotMeta("image", 4, EXPIRES_OK, {"targets": tref})
        sign_meta(snap, w.image, "snapshot")
        sref = meta_file_ref(snap, "snapshot.json")
        ts = TimestampMeta("image", 4, EXPIRES_OK, sref)
        sign_meta(ts, w.image, "timestamp")
        image = type(cyc.image)(repo="image", root=cyc.image.root, timestamp=ts,
                                snapshot=snap, targets=cyc.image.targets)
        bundle = w.make_update(cyc.director, image, {cyc.filename: cyc.stream})
        for pname, profile in _profiles():
            ecu = make_primary(w, pname == "HARDENED")
            res = attempt_update(ecu, bundle, profile)
            rows.append(_row(pname, res, {"valid_image_targets_sigs": n, "threshold": 2}))
    return rows


# ---------------------------------------------------------------------------
# S5 — timeserver skew / rollback tolerance (± seconds)
# ---------------------------------------------------------------------------
def sweep_timeserver_skew(offsets=(0, 60, -60, -300, -301, -3600, 3600,
                                   86400, 7 * C.DAY, 7 * C.DAY + 1)) -> list[dict]:
    w = default_world()
    c4 = w.legit_cycle(4)
    rows: list[dict] = []
    for off in offsets:
        t = C.NOW + off
        bundle = w.make_update(c4.director, c4.image, {c4.filename: c4.stream},
                               timeserver_time=t)
        for pname, profile in _profiles():
            ecu = make_primary(w, pname == "HARDENED")
            res = attempt_update(ecu, bundle, profile)
            rows.append(_row(pname, res, {"time_offset_s": off, "timeserver_time": t,
                                          "last_time_before": C.NOW}))
    return rows


# ---------------------------------------------------------------------------
# S6 — download cap: declared/actual image size
# ---------------------------------------------------------------------------
def sweep_download_cap(sizes_kib=(64, 1024, 4096, 4097, 6144, 8192, 16384)) -> list[dict]:
    w = default_world()
    rows: list[dict] = []
    for kib in sizes_kib:
        stream = patterned_stream(f"CAP-{kib}", kib * 1024)
        cyc = w.legit_cycle(4, stream=stream, cache=False)
        for pname, profile in _profiles():
            ecu = make_primary(w, pname == "HARDENED")
            res = attempt_update(ecu, w.update_for(cyc), profile)
            rows.append(_row(pname, res, {
                "image_kib": kib, "max_image_kib": C.MAX_IMAGE_BYTES // 1024,
            }))
    return rows


# ---------------------------------------------------------------------------
# S7 — endless-data stream: declared 64 KiB + extra wire bytes
# ---------------------------------------------------------------------------
def sweep_endless_extra(extras_kib=(0, 1024, 4096, 8192, 12288, 16320, 20480, 32768, 65536)) -> list[dict]:
    w = default_world()
    base = pattern_bytes("ENDLESS-SWEEP-BASE", 64 * 1024)
    rows: list[dict] = []
    for extra_kib in extras_kib:
        stream = ByteStream(64 * 1024 + extra_kib * 1024, base)
        entry = target_entry(C.ECU_FILENAME, stream, hw_id=C.ECU_HW_ID, hw_type=C.ECU_HW_TYPE,
                             release=4, bundle_id="2027.01", declared_length=64 * 1024)
        d4 = build_repo_bundle(w.director, "director", w.root_director, 4, EXPIRES_OK,
                               {C.ECU_FILENAME: entry})
        i4 = build_repo_bundle(w.image, "image", w.root_image, 4, EXPIRES_OK,
                               {C.ECU_FILENAME: entry})
        bundle = w.make_update(d4, i4, {C.ECU_FILENAME: stream})
        for pname, profile in _profiles():
            ecu = make_primary(w, pname == "HARDENED")
            res = attempt_update(ecu, bundle, profile)
            rows.append(_row(pname, res, {
                "extra_kib": extra_kib, "stream_kib": 64 + extra_kib,
                "storage_cap_kib": C.ECU_STORAGE_CAP // 1024,
            }))
    return rows


# ---------------------------------------------------------------------------
# S8 — cross-repository mismatch matrix
# ---------------------------------------------------------------------------
def sweep_cross_match_matrix() -> list[dict]:
    w = default_world()
    rows: list[dict] = []
    c4 = w.legit_cycle(4)
    good = c4.target

    variants = {
        "match": good,
        "missing_in_image": good,
        "hash_mismatch": type(good)(good.filename, good.length, "0" * 64, dict(good.custom)),
        "length_mismatch": type(good)(good.filename, good.length + 1, good.sha256, dict(good.custom)),
        "custom_bundle_mismatch": type(good)(good.filename, good.length, good.sha256,
                                             {**good.custom, "bundle_id": "2027.99"}),
        "custom_release_mismatch": type(good)(good.filename, good.length, good.sha256,
                                              {**good.custom, "release_counter": 99}),
    }
    for name, img_entry in variants.items():
        d4 = build_repo_bundle(w.director, "director", w.root_director, 4, EXPIRES_OK,
                               {c4.filename: good})
        i_targets = {} if name == "missing_in_image" else {c4.filename: img_entry}
        i4 = build_repo_bundle(w.image, "image", w.root_image, 4, EXPIRES_OK, i_targets)
        bundle = w.make_update(d4, i4, {c4.filename: c4.stream})
        for pname, profile in _profiles():
            ecu = make_primary(w, pname == "HARDENED")
            res = attempt_update(ecu, bundle, profile)
            rows.append(_row(pname, res, {"mismatch": name}))
    return rows


# ---------------------------------------------------------------------------
# S9 — A/B health-check rollback
# ---------------------------------------------------------------------------
def sweep_health_fallback() -> list[dict]:
    w = default_world()
    rows: list[dict] = []
    c4 = w.legit_cycle(4)
    for health_ok in (True, False):
        for pname, profile in _profiles():
            ecu = make_primary(w, pname == "HARDENED")
            slot_before = ecu.active_slot
            res = attempt_update(ecu, w.update_for(c4), profile, health_ok=health_ok)
            rows.append(_row(pname, res, {
                "health_ok": health_ok, "slot_before": slot_before,
                "slot_after": ecu.active_slot, "release_after": ecu.installed_release,
                "rolled_back": res.metrics.get("rolled_back"),
            }))
    return rows


def run_all_sweeps() -> dict[str, list[dict]]:
    return {
        "version_replay": sweep_version_replay(),
        "expiry_age": sweep_expiry_age(),
        "release_delta": sweep_release_delta(),
        "signature_count": sweep_signature_count(),
        "timeserver_skew": sweep_timeserver_skew(),
        "download_cap": sweep_download_cap(),
        "endless_extra": sweep_endless_extra(),
        "cross_match_matrix": sweep_cross_match_matrix(),
        "health_fallback": sweep_health_fallback(),
    }


# ---------------------------------------------------------------------------
# Latency benchmarks (pure-Python host reference, not ECU hardware)
# ---------------------------------------------------------------------------
def _stats(samples_us: list[float]) -> dict[str, float]:
    s = sorted(samples_us)
    n = len(s)

    def q(p: float) -> float:
        idx = min(n - 1, max(0, int(round(p * (n - 1)))))
        return s[idx]

    return {
        "n": n,
        "mean_us": round(statistics.mean(s), 2),
        "p50_us": round(q(0.50), 2),
        "p95_us": round(q(0.95), 2),
        "p99_us": round(q(0.99), 2),
        "max_us": round(s[-1], 2),
    }


def benchmark_verification(n: int = 120, repeats: int = 3) -> list[dict]:
    """Measure full hardened verification, metadata-only path and real SHA-256."""
    w = default_world()
    out: list[dict] = []

    # --- 1. full hardened update verification (4 KiB & 64 KiB images) ---
    for kib in (4, 64):
        data = pattern_bytes(f"BENCH-{kib}K", kib * 1024)
        entry_stream = ByteStream.from_bytes(data)
        entry = target_entry(C.ECU_FILENAME, entry_stream, hw_id=C.ECU_HW_ID,
                             hw_type=C.ECU_HW_TYPE, release=4, bundle_id="2027.01")
        d4 = build_repo_bundle(w.director, "director", w.root_director, 4, EXPIRES_OK,
                               {C.ECU_FILENAME: entry})
        i4 = build_repo_bundle(w.image, "image", w.root_image, 4, EXPIRES_OK,
                               {C.ECU_FILENAME: entry})
        template = make_primary(w, True)
        samples: list[float] = []
        for _ in range(repeats):
            ecus = [copy.deepcopy(template) for _ in range(n)]
            streams = [ByteStream.from_bytes(data) for _ in range(n)]
            bundles = [w.make_update(d4, i4, {C.ECU_FILENAME: streams[i]}) for i in range(n)]
            for i in range(n):
                t0 = time.perf_counter()
                attempt_update(ecus[i], bundles[i], C.HARDENED)
                samples.append((time.perf_counter() - t0) * 1e6)
        out.append({"benchmark": f"FULL_HARDENED_UPDATE_{kib}KiB", **_stats(samples)})

    # --- 2. metadata-only hardened verification (stream missing after all metadata checks) ---
    c4 = w.legit_cycle(4)
    template = make_primary(w, True)
    bundle = w.make_update(c4.director, c4.image, {})
    samples = []
    for _ in range(repeats):
        ecus = [copy.deepcopy(template) for _ in range(n)]
        for i in range(n):
            t0 = time.perf_counter()
            attempt_update(ecus[i], bundle, C.HARDENED)
            samples.append((time.perf_counter() - t0) * 1e6)
    out.append({"benchmark": "METADATA_ONLY_HARDENED", **_stats(samples)})

    # --- 3. timeserver verification only ---
    sig = bundle.timeserver_sig
    from .models import verify_time
    ts_samples = []
    loops = 4000
    for _ in range(loops):
        t0 = time.perf_counter()
        verify_time(w.timeserver_pub, bundle.timeserver_time, sig)
        ts_samples.append((time.perf_counter() - t0) * 1e6)
    out.append({"benchmark": "TIMESERVER_SIG_VERIFY", **_stats(ts_samples)})

    # --- 4. real SHA-256 over image body ---
    for kib in (4, 64, 1024, 4096):
        data = pattern_bytes(f"SHA-{kib}K", kib * 1024)
        iters = 50 if kib <= 64 else 7
        sha_samples = []
        for _ in range(iters):
            t0 = time.perf_counter()
            hashlib.sha256(data).hexdigest()
            sha_samples.append((time.perf_counter() - t0) * 1e6)
        st = _stats(sha_samples)
        st["mb_s"] = round(kib / 1024 / (st["mean_us"] / 1e6), 1)
        out.append({"benchmark": f"SHA256_{kib}KiB", **st})
    return out


# ---------------------------------------------------------------------------
# S10 — hardened check ablation: which check(s) block each attack probe
# ---------------------------------------------------------------------------
def _ablation_targets():
    from .attacks import (
        build_a1, build_a2, build_a3a, build_a3b, build_a4a, build_a4b,
        build_a5a, build_a5b, build_a6a, build_a6b,
    )
    w = default_world()

    def primary(bundle):
        def run(profile):
            ecu = make_primary(w, True)
            return attempt_update(ecu, bundle, profile)
        return run

    def secondary(ta, fa, sa):
        def run(profile):
            sec = make_secondary(w, True)
            return run_secondary_update(sec, ta, fa, sa, profile)
        return run

    return [
        ("A1", primary(build_a1(w)[0])),
        ("A2", primary(build_a2(w)[0])),
        ("A3a", primary(build_a3a(w)[0])),
        ("A3b", primary(build_a3b(w)[0])),
        ("A4a", primary(build_a4a(w))),
        ("A4b", primary(build_a4b(w))),
        ("A5a", primary(build_a5a(w))),
        ("A5b", primary(build_a5b(w))),
        ("A6a", secondary(*build_a6a(w))),
        ("A6b", secondary(*build_a6b(w))),
    ]


def ablation_minimal_drop_sets(max_drop: int = 2) -> list[dict]:
    """For each attack probe, find the minimal set(s) of hardened checks whose
    removal lets the attack succeed (subset search up to ``max_drop`` checks)."""
    from itertools import combinations
    def succeeded(res: UpdateResult) -> bool:
        return res.installed or res.reason == C.STORAGE_EXHAUSTED

    # hardened baseline must block everything
    out: list[dict] = []
    targets = _ablation_targets()
    for probe_id, run in targets:
        base = run(C.HARDENED)
        minimal: list[tuple[str, ...]] = []
        for size in range(1, max_drop + 1):
            for combo in combinations(C.CHECKS, size):
                if any(set(m).issubset(set(combo)) for m in minimal):
                    continue
                res = run(C.profile_without(*combo))
                if succeeded(res):
                    minimal.append(combo)
        out.append({
            "probe_id": probe_id,
            "hardened_blocked": not succeeded(base),
            "hardened_reason": base.reason,
            "minimal_drop_sets": [list(m) for m in minimal],
            "min_drop_size": min((len(m) for m in minimal), default=None),
        })
    return out
