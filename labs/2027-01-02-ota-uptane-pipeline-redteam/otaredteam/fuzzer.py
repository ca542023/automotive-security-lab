"""Stateful (version-manifest-aware) vs blind random red-team fuzzers.

* ``run_stateful_fuzzer`` — reads the ECU's Vehicle Version Manifest fingerprint
  (hardware id/type, installed release, trusted metadata versions, role thresholds)
  and drives a single stateful ECU through six adaptive attack campaigns A1→A6,
  advancing to the next variant only when the target rejects the current one.
* ``run_random_fuzzer`` — blind, independent single probes with no repository keys
  and no state tracking: random field/signature corruption, byte-flipped streams,
  random-size unbounded streams, random replayed archive cycles and random metadata
  splices between archived cycles.
"""

from __future__ import annotations

import copy
import random
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from . import constants as C
from .attacks import (
    build_a1,
    build_a1_hash_mismatch,
    build_a2,
    build_a2_snapshot_mismatch,
    build_a3a,
    build_a3b,
    build_a4a,
    build_a4b,
    build_a5a,
    build_a5b,
    build_a6a,
    build_a6b,
)
from .ecu import (
    OtaEcu,
    SecondaryEcu,
    attempt_update,
    make_primary,
    make_secondary,
    run_secondary_update,
)
from .models import ByteStream, UpdateBundle, UpdateResult
from .repos import Cycle, World, default_world


@dataclass
class FuzzResult:
    name: str
    probes_sent: int = 0
    vulns_found: dict[str, int] = field(default_factory=dict)   # vuln -> first probe index
    reproducers: dict[str, str] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)
    target_fingerprint: dict[str, Any] = field(default_factory=dict)
    blocked_attempts: int = 0
    accepted_attempts: int = 0


def primary_vuln(res: UpdateResult) -> str | None:
    """First attack surface whose hardened check the accepted update violated."""
    for check in res.violations:
        if check in C.CHECK_TO_VULN:
            return C.CHECK_TO_VULN[check]
    return None


def _attack_attributed(res: UpdateResult) -> str | None:
    """Attribute a successful attack; endless-data counts only on real harm."""
    if not (res.installed or res.reason == C.STORAGE_EXHAUSTED):
        return None
    v = primary_vuln(res)
    if v == C.VULN_ENDLESS_DATA:
        if res.reason == C.STORAGE_EXHAUSTED:
            return v
        if res.metrics.get("installed_size", 0) > C.MAX_IMAGE_BYTES:
            return v
        return None
    return v


def _record(res: FuzzResult, upd: UpdateResult, desc: str, hardened: bool) -> UpdateResult:
    res.probes_sent += 1
    for e in upd.events:
        d = dict(e)
        d["seq"] = len(res.events) + 1
        d["profile"] = "HARDENED" if hardened else "VULNERABLE"
        res.events.append(d)
    if upd.installed:
        res.accepted_attempts += 1
    if upd.failed_check is not None:
        res.blocked_attempts += 1
    v = _attack_attributed(upd)
    if v is not None and v not in res.vulns_found:
        res.vulns_found[v] = res.probes_sent
        res.reproducers[v] = f"{desc} | violations={list(upd.violations)} reason={upd.reason}"
    return upd


# ---------------------------------------------------------------------------
# Stateful, version-manifest-aware red-team fuzzer
# ---------------------------------------------------------------------------
def run_stateful_fuzzer(hardened: bool = False, *, seed: int = 1337) -> FuzzResult:
    w = default_world()
    profile = C.HARDENED if hardened else C.VULNERABLE
    ecu = make_primary(w, hardened)
    sec = make_secondary(w, hardened)
    res = FuzzResult(name="StatefulOtaRedTeamFuzzer")

    # probe 1: read the Vehicle Version Manifest / ECU fingerprint
    res.probes_sent = 1
    res.target_fingerprint = ecu.fingerprint()
    fp = res.target_fingerprint
    res.reproducers["FINGERPRINT"] = (
        f"hw={fp['hw_id']}/{fp['hw_type']} release={fp['installed_release']} "
        f"dir_versions={fp['director_versions']} img_versions={fp['image_versions']} "
        f"img_targets_threshold={fp['thresholds']['image_targets']}"
    )

    def attempt(upd_res: UpdateResult, desc: str) -> UpdateResult:
        return _record(res, upd_res, desc, hardened)

    # ---- V1: arbitrary software via compromised Director --------------------
    b1, meta = build_a1(w)
    attempt(attempt_update(ecu, b1, profile),
            "A1 compromised Director cycle-4 targets -> ecu-brake-evil.img")
    if C.VULN_ARBITRARY_SOFTWARE not in res.vulns_found:
        attempt(attempt_update(ecu, build_a1_hash_mismatch(w), profile),
                "A1b Director targets legit filename with attacker hash (Image mismatch)")

    # ---- V2: mix-and-match across metadata epochs ---------------------------
    b2, _ = build_a2(w)
    attempt(attempt_update(ecu, b2, profile),
            "A2 Image targets v4 spliced onto cycle-3 Image Snapshot/Timestamp")
    if C.VULN_MIX_AND_MATCH not in res.vulns_found:
        attempt(attempt_update(ecu, build_a2_snapshot_mismatch(w), profile),
                "A2b Director Snapshot v4 references targets v4, delivered targets v3")

    # ---- V3: rollback / replay ----------------------------------------------
    b3a, _ = build_a3a(w)
    attempt(attempt_update(ecu, b3a, profile),
            "A3a Director cycle-4 targets -> obsolete release-2 image")
    if C.VULN_ROLLBACK not in res.vulns_found:
        b3b, _ = build_a3b(w)
        attempt(attempt_update(ecu, b3b, profile),
                "A3b replay captured cycle-2 metadata (versions 2 < trusted 3)")

    # ---- V4: freeze ---------------------------------------------------------
    attempt(attempt_update(ecu, build_a4a(w), profile),
            "A4a expired cycle-4 metadata at honest timeserver time")
    if C.VULN_FREEZE not in res.vulns_found:
        attempt(attempt_update(ecu, build_a4b(w), profile),
                "A4b expired metadata + unsigned timeserver rolled back 60 days")

    # ---- V5: endless data ---------------------------------------------------
    attempt(attempt_update(ecu, build_a5a(w), profile),
            "A5a signed 6 MiB image above the 4 MiB ECU cap")
    if C.VULN_ENDLESS_DATA not in res.vulns_found:
        attempt(attempt_update(ecu, build_a5b(w), profile),
                "A5b 64 KiB entry followed by a 20 MiB unbounded stream")

    # ---- V6: Secondary ECU hardware confusion -------------------------------
    ta, fa, sa = build_a6a(w)
    attempt(run_secondary_update(sec, ta, fa, sa, profile),
            "A6a signed Director manifest hw_type GATEWAY delivered to BRAKE-02 secondary")
    if C.VULN_HARDWARE_CONFUSION not in res.vulns_found:
        tb, fb, sb = build_a6b(w)
        attempt(run_secondary_update(sec, tb, fb, sb, profile),
                "A6b signed Director manifest hw_id BRAKE-99 delivered to BRAKE-02 secondary")

    return res


# ---------------------------------------------------------------------------
# Blind random fuzzer (independent single probes, no keys, no state)
# ---------------------------------------------------------------------------
@lru_cache(maxsize=1)
def _archive_pool() -> tuple[Cycle, ...]:
    w = default_world()
    return tuple(w.legit_cycle(c) for c in range(1, 26))


_RANDOM_OPS = (
    "pass_legit",
    "corrupt_metadata",
    "flip_image",
    "short_stream",
    "replay_old",
    "replay_same",
    "splice",
    "extend_stream",
    "random_archive",
)
_RANDOM_WEIGHTS = (2800, 2000, 1500, 1000, 700, 500, 25, 120, 1355)

_SPLICE_COMPONENTS = (
    "director_bundle",
    "image_bundle",
    "image_targets",
    "director_targets",
    "image_snapshot",
    "director_snapshot",
)


def _random_probe(w: World, rng: random.Random, op: str,
                  pool: tuple[Cycle, ...]) -> tuple[UpdateBundle | None, str]:
    c4 = w.legit_cycle(4)

    if op == "pass_legit":
        return w.update_for(c4), "pass legit cycle-4 update"

    if op == "corrupt_metadata":
        b = copy.deepcopy(w.update_for(c4))
        s = b.director.targets.sigs[0]
        bad = ("0" if s.sig[0] != "0" else "1") + s.sig[1:]
        b.director.targets.sigs[0] = type(s)(s.key_id, bad)
        return b, "corrupt Director targets signature byte"

    if op == "flip_image":
        data = bytearray(c4.stream.prefix(c4.stream.length))
        data[rng.randrange(len(data))] ^= 0xFF
        bad_stream = ByteStream.from_bytes(bytes(data))
        b = w.make_update(c4.director, c4.image, {c4.filename: bad_stream})
        return b, "flip one firmware stream byte"

    if op == "short_stream":
        short = ByteStream(2048, c4.stream.prefix(2048))
        b = w.make_update(c4.director, c4.image, {c4.filename: short})
        return b, "truncate firmware stream to 2 KiB"

    if op == "replay_old":
        c = pool[rng.choice([0, 1])]
        return w.update_for(c), f"replay archived cycle-{c.cycle} bundle"

    if op == "replay_same":
        c = pool[2]     # cycle 3 == installed release 3
        return w.update_for(c), "replay captured cycle-3 bundle (same release)"

    if op == "random_archive":
        c = pool[rng.randrange(2, len(pool))]
        return w.update_for(c), f"replay archived cycle-{c.cycle} bundle"

    if op == "extend_stream":
        extra = int(2 ** rng.uniform(10, 26))          # 1 KiB .. 64 MiB
        total = c4.stream.length + extra
        big_stream = ByteStream(total, c4.stream.prefix(c4.stream.length))
        b = w.make_update(c4.director, c4.image, {c4.filename: big_stream})
        return b, f"legit cycle-4 entry + {extra} extra stream bytes"

    if op == "splice":
        comp = _SPLICE_COMPONENTS[rng.randrange(len(_SPLICE_COMPONENTS))]
        a = pool[rng.randrange(len(pool))]
        b_cyc = pool[rng.randrange(len(pool))]
        director = a.director
        image = a.image
        streams = {a.filename: a.stream}
        if comp == "director_bundle":
            director = b_cyc.director
            streams = {b_cyc.filename: b_cyc.stream}
        elif comp == "image_bundle":
            image = b_cyc.image
        elif comp == "image_targets":
            image = type(a.image)(repo="image", root=a.image.root,
                                  timestamp=a.image.timestamp, snapshot=a.image.snapshot,
                                  targets=b_cyc.image.targets)
        elif comp == "director_targets":
            director = type(a.director)(repo="director", root=a.director.root,
                                        timestamp=a.director.timestamp,
                                        snapshot=a.director.snapshot,
                                        targets=b_cyc.director.targets)
        elif comp == "image_snapshot":
            image = type(a.image)(repo="image", root=a.image.root,
                                  timestamp=a.image.timestamp, snapshot=b_cyc.image.snapshot,
                                  targets=a.image.targets)
        elif comp == "director_snapshot":
            director = type(a.director)(repo="director", root=a.director.root,
                                        timestamp=a.director.timestamp,
                                        snapshot=b_cyc.director.snapshot,
                                        targets=a.director.targets)
        bundle = w.make_update(director, image, streams)
        return bundle, f"splice {comp}: cycle-{a.cycle} + cycle-{b_cyc.cycle}"

    return None, "noop"


@lru_cache(maxsize=4)
def _baseline_template(hardened: bool) -> OtaEcu:
    return make_primary(default_world(), hardened)


def run_random_fuzzer(hardened: bool = False, budget: int = 600, seed: int = 42) -> FuzzResult:
    w = default_world()
    profile = C.HARDENED if hardened else C.VULNERABLE
    template = _baseline_template(hardened)
    rng = random.Random(seed)
    pool = _archive_pool()
    res = FuzzResult(name="RandomOtaFuzzer")

    for _ in range(budget):
        op = rng.choices(_RANDOM_OPS, weights=_RANDOM_WEIGHTS)[0]
        bundle, desc = _random_probe(w, rng, op, pool)
        if bundle is None:
            continue
        ecu = copy.deepcopy(template)
        upd = attempt_update(ecu, bundle, profile)
        _record(res, upd, desc, hardened)

    return res
