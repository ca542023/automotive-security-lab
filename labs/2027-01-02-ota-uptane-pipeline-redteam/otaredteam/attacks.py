"""Attack scenarios A1–A6 (10 probes), benign scenarios B1–B6 and telemetry traces.

All scenarios are offline, deterministic simulations against the baseline ECU
(trusted metadata cycle 3 / installed release 3, provisioned root pins, signed
timeserver). Each probe is evaluated on fresh VULNERABLE and HARDENED targets with
the same malicious bundle.

Bundle builders (``build_a1`` … ``build_a6b``) are public so the stateful fuzzer
can drive the same artifacts interactively against a single stateful ECU.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from . import constants as C
from .ecu import (
    SecondaryEcu,
    attempt_update,
    make_primary,
    make_secondary,
    run_secondary_update,
)
from .models import (
    ByteStream,
    RepoBundle,
    TargetsMeta,
    UpdateBundle,
    UpdateResult,
    pattern_bytes,
    patterned_stream,
    sign_meta,
)
from .repos import (
    World,
    build_repo_bundle,
    default_world,
    rotated_root,
    target_entry,
)

EXPIRES_OK = C.NOW + C.TARGET_TTL


# ---------------------------------------------------------------------------
# Bundle builders (shared with the fuzzer)
# ---------------------------------------------------------------------------
def build_a1(w: World) -> tuple[UpdateBundle, dict[str, Any]]:
    """Compromised Director signs cycle-4 targets for attacker firmware absent from Image repo."""
    evil = patterned_stream("EVIL-ARBITRARY-CODE", 8192)
    evil_name = "ecu-brake-evil.img"
    evil_entry = target_entry(evil_name, evil, hw_id=C.ECU_HW_ID, hw_type=C.ECU_HW_TYPE,
                              release=4, bundle_id="2027.01-EVIL")
    director = build_repo_bundle(w.director, "director", w.root_director, 4, EXPIRES_OK,
                                 {evil_name: evil_entry})
    c3 = w.legit_cycle(3)
    bundle = w.make_update(director, c3.image, {evil_name: evil})
    return bundle, {"evil_name": evil_name, "evil_sha": evil.sha256_prefix()}


def build_a1_hash_mismatch(w: World) -> UpdateBundle:
    """Variant: Director names the legit filename but an attacker hash unknown to Image repo."""
    evil = patterned_stream("EVIL-HASH-MISMATCH", 4096)
    entry = target_entry(C.ECU_FILENAME, evil, hw_id=C.ECU_HW_ID, hw_type=C.ECU_HW_TYPE,
                         release=4, bundle_id="2027.01-EVIL")
    director = build_repo_bundle(w.director, "director", w.root_director, 4, EXPIRES_OK,
                                 {C.ECU_FILENAME: entry})
    c3 = w.legit_cycle(3)
    return w.make_update(director, c3.image, {C.ECU_FILENAME: evil})


def build_a2(w: World) -> tuple[UpdateBundle, dict[str, Any]]:
    """Image targets v4 spliced onto cycle-3 Image Timestamp/Snapshot (incompatible bundle)."""
    c3 = w.legit_cycle(3)
    mix_stream = ByteStream.from_bytes(pattern_bytes("INCOMPAT-BUNDLE-2027.08", 4096))
    mix_entry = target_entry(C.ECU_FILENAME, mix_stream, hw_id=C.ECU_HW_ID,
                             hw_type=C.ECU_HW_TYPE, release=4, bundle_id="2027.08-INCOMPATIBLE")
    d4 = build_repo_bundle(w.director, "director", w.root_director, 4, EXPIRES_OK,
                           {C.ECU_FILENAME: mix_entry})
    i4_targets = TargetsMeta("image", 4, EXPIRES_OK, {C.ECU_FILENAME: mix_entry})
    sign_meta(i4_targets, w.image, "targets")
    image_bundle = RepoBundle(repo="image", root=w.root_image,
                              timestamp=c3.image.timestamp, snapshot=c3.image.snapshot,
                              targets=i4_targets)
    bundle = w.make_update(d4, image_bundle, {C.ECU_FILENAME: mix_stream})
    return bundle, {"bundle_id": "2027.08-INCOMPATIBLE"}


def build_a2_snapshot_mismatch(w: World) -> UpdateBundle:
    """Variant: Director Snapshot v4 references targets v4, delivered Director targets are v3."""
    c3 = w.legit_cycle(3)
    c4 = w.legit_cycle(4)
    # Director metadata of cycle 4 (snapshot refs targets v4) with targets replaced by v3
    director = RepoBundle(repo="director", root=c4.director.root,
                          timestamp=c4.director.timestamp, snapshot=c4.director.snapshot,
                          targets=c3.director.targets)
    return w.make_update(director, c4.image, {C.ECU_FILENAME: c4.stream})


def build_a3a(w: World) -> tuple[UpdateBundle, dict[str, Any]]:
    """Compromised Director (cycle 4) selects the obsolete release-2 image."""
    old_stream = ByteStream.from_bytes(pattern_bytes("V2-OLD-VULN-RELEASE", 4096))
    old_name = "ecu-brake-old.img"
    old_entry = target_entry(old_name, old_stream, hw_id=C.ECU_HW_ID, hw_type=C.ECU_HW_TYPE,
                             release=2, bundle_id="2027.01")
    d4 = build_repo_bundle(w.director, "director", w.root_director, 4, EXPIRES_OK,
                           {old_name: old_entry})
    i4 = build_repo_bundle(w.image, "image", w.root_image, 4, EXPIRES_OK,
                           {old_name: old_entry})
    return w.make_update(d4, i4, {old_name: old_stream}), {"release": 2}


def build_a3b(w: World) -> tuple[UpdateBundle, dict[str, Any]]:
    """Replay of a captured, still-unexpired cycle-2 metadata bundle."""
    c2 = w.legit_cycle(2)
    return w.update_for(c2), {"release": 2}


def build_a4a(w: World) -> UpdateBundle:
    """Expired cycle-4 metadata served at honest timeserver time."""
    c_exp = w.legit_cycle(4, expires=C.NOW - 30 * C.DAY)
    return w.update_for(c_exp)


def build_a4b(w: World) -> UpdateBundle:
    """Expired metadata + unsigned timeserver time rolled back 60 days."""
    c_exp = w.legit_cycle(4, expires=C.NOW - 30 * C.DAY)
    return w.make_update(c_exp.director, c_exp.image, {c_exp.filename: c_exp.stream},
                         timeserver_time=C.NOW - 60 * C.DAY, time_sig="bogus")


def build_a5a(w: World) -> UpdateBundle:
    """Validly signed 6 MiB image above the 4 MiB ECU cap."""
    big = patterned_stream("HUGE-6MIB-IMAGE", 6 * 1024 * 1024)
    return w.update_for(w.legit_cycle(4, stream=big))


def build_a5b(w: World) -> UpdateBundle:
    """Declared 64 KiB entry followed by a 20 MiB unbounded stream."""
    base = pattern_bytes("ENDLESS-BASE-64K", 64 * 1024)
    endless = ByteStream(20 * 1024 * 1024, base)
    entry = target_entry(C.ECU_FILENAME, endless, hw_id=C.ECU_HW_ID, hw_type=C.ECU_HW_TYPE,
                         release=4, bundle_id="2027.01", declared_length=64 * 1024)
    d4 = build_repo_bundle(w.director, "director", w.root_director, 4, EXPIRES_OK,
                           {C.ECU_FILENAME: entry})
    i4 = build_repo_bundle(w.image, "image", w.root_image, 4, EXPIRES_OK,
                           {C.ECU_FILENAME: entry})
    return w.make_update(d4, i4, {C.ECU_FILENAME: endless})


def build_a6a(w: World) -> tuple[TargetsMeta, str, ByteStream]:
    """Rogue Primary forwards a signed Director manifest with foreign hw_type GATEWAY."""
    stream = ByteStream.from_bytes(pattern_bytes("SEC-FOREIGN-FW", 4096))
    entry = target_entry("ecu-gateway.img", stream, hw_id=C.SEC_HW_ID, hw_type="GATEWAY",
                         release=4, bundle_id="2027.01-GW")
    d = build_repo_bundle(w.director, "director", w.root_director, 4, EXPIRES_OK,
                          {"ecu-gateway.img": entry})
    return d.targets, "ecu-gateway.img", stream


def build_a6b(w: World) -> tuple[TargetsMeta, str, ByteStream]:
    """Rogue Primary forwards a signed Director manifest for a foreign hw_id BRAKE-99."""
    stream = ByteStream.from_bytes(pattern_bytes("SEC-FOREIGN-FW", 4096))
    entry = target_entry(C.SEC_FILENAME, stream, hw_id="BRAKE-99", hw_type=C.SEC_HW_TYPE,
                         release=4, bundle_id="2027.01")
    d = build_repo_bundle(w.director, "director", w.root_director, 4, EXPIRES_OK,
                          {C.SEC_FILENAME: entry})
    return d.targets, C.SEC_FILENAME, stream


# ---------------------------------------------------------------------------
# Scenario containers
# ---------------------------------------------------------------------------
@dataclass
class Probe:
    probe_id: str
    title: str
    vuln: str
    run: Callable[[bool], tuple[UpdateResult, dict[str, Any]]]
    success: Callable[[UpdateResult, dict[str, Any]], bool]
    notes: str = ""


@dataclass
class AttackScenario:
    attack_id: str
    family: str
    title: str
    reference: str
    probes: list[Probe]
    effect: str


@dataclass
class ProbeOutcome:
    attack_id: str
    probe_id: str
    family: str
    title: str
    vuln: str
    reference: str
    vulnerable: UpdateResult
    hardened: UpdateResult
    vulnerable_succeeded: bool
    hardened_blocked: bool


# ---------------------------------------------------------------------------
# Shared runners
# ---------------------------------------------------------------------------
def _profile(hardened: bool) -> C.Profile:
    return C.HARDENED if hardened else C.VULNERABLE


def _primary_run(bundle: UpdateBundle, *, health_ok: bool = True):
    w = default_world()

    def run(hardened: bool) -> tuple[UpdateResult, dict[str, Any]]:
        ecu = make_primary(w, hardened)
        ctx = {
            "installed_release_before": ecu.installed_release,
            "installed_hash_before": ecu.installed_hash,
            "hw_id": ecu.hw_id,
            "hw_type": ecu.hw_type,
        }
        res = attempt_update(ecu, bundle, _profile(hardened), health_ok=health_ok)
        ctx.update({
            "installed_release_after": ecu.installed_release,
            "installed_hash_after": ecu.installed_hash,
            "installed_bundle_after": ecu.installed_bundle,
            "installed_size_after": ecu.installed_size,
            "active_slot_after": ecu.active_slot,
        })
        return res, ctx

    return run


def _secondary_run(targets_meta: TargetsMeta, filename: str, stream: ByteStream):
    w = default_world()

    def run(hardened: bool) -> tuple[UpdateResult, dict[str, Any]]:
        sec = make_secondary(w, hardened)
        ctx = {
            "installed_release_before": sec.installed_release,
            "installed_hash_before": sec.installed_hash,
            "hw_id": sec.hw_id,
            "hw_type": sec.hw_type,
        }
        res = run_secondary_update(sec, targets_meta, filename, stream, _profile(hardened))
        ctx.update({
            "installed_release_after": sec.installed_release,
            "installed_hash_after": sec.installed_hash,
            "installed_bundle_after": sec.installed_bundle,
            "installed_size_after": sec.installed_size,
        })
        return res, ctx

    return run


# ---------------------------------------------------------------------------
# Scenarios A1–A6
# ---------------------------------------------------------------------------
def _a1() -> AttackScenario:
    w = default_world()
    bundle, meta = build_a1(w)
    return AttackScenario(
        "A1", "arbitrary_software",
        "Compromised Director only: fresh signed Director targets point to attacker firmware "
        "absent from the offline Image repository",
        "Uptane 2.1.0 §4.2 (attacker compromises Director OR Image, not both) & §5.4.4.2 full "
        "verification; SwRI/UMTRI Uptane reference penetration test (2018)",
        [Probe(
            "A1",
            "Director cycle-4 targets -> ecu-brake-evil.img (8 KiB) not in Image targets",
            C.VULN_ARBITRARY_SOFTWARE,
            _primary_run(bundle),
            lambda r, ctx: r.installed and "cross_repo_match" in r.violations
            and ctx["installed_hash_after"] == meta["evil_sha"],
        )],
        "attacker firmware installed and executed although no Image-repository key ever signed it",
    )


def _a2() -> AttackScenario:
    w = default_world()
    bundle, meta = build_a2(w)
    return AttackScenario(
        "A2", "mix_and_match",
        "Mix-and-match: Image targets v4 spliced onto cycle-3 Image Timestamp/Snapshot -> "
        "incompatible bundle (2027.08) installed into the 2027.01 vehicle",
        "Uptane 2.1.0 §4.3.3 mix-and-match & §5.4.4.5 Snapshot/Targets checks; SwRI 2018 test 14 "
        "(Secondary trusted-metadata deletion -> functional freeze); Mahmood et al. Veh. Comm. 2022",
        [Probe(
            "A2",
            "Image snapshot v3 references targets v3; delivered targets v4 (2027.08-INCOMPATIBLE)",
            C.VULN_MIX_AND_MATCH,
            _primary_run(bundle),
            lambda r, ctx: r.installed and "snapshot_consistency" in r.violations
            and ctx["installed_bundle_after"] == meta["bundle_id"],
        )],
        "mutually incompatible images installed — cross-ECU interoperability and safety compromised",
    )


def _a3() -> AttackScenario:
    w = default_world()
    bundle_a, _ = build_a3a(w)
    bundle_b, _ = build_a3b(w)
    return AttackScenario(
        "A3", "rollback_replay",
        "Rollback: (A3a) compromised Director selects obsolete release-2 image, "
        "(A3b) captured cycle-2 metadata replayed to a cycle-3 ECU",
        "Uptane 2.1.0 §4.3.3 rollback; Uptane Deployment Best Practices §6.1 (metadata version "
        "monotonicity + image release counter); ESP-IDF anti-rollback TOCTOU GHSA-22x6-3756-pfp8",
        [
            Probe(
                "A3a",
                "Director cycle-4 targets -> obsolete release-2 image (release_counter 2 < 3)",
                C.VULN_ROLLBACK,
                _primary_run(bundle_a),
                lambda r, ctx: r.installed and ctx["installed_release_after"] == 2
                and "release_rollback_floor" in r.violations,
            ),
            Probe(
                "A3b",
                "replay of signed cycle-2 Director+Image metadata (versions 2 < trusted 3, not expired)",
                C.VULN_ROLLBACK,
                _primary_run(bundle_b),
                lambda r, ctx: r.installed and ctx["installed_release_after"] == 2
                and "metadata_monotonic" in r.violations,
            ),
        ],
        "downgrade to a signed release with known vulnerabilities (rollback / replay)",
    )


def _a4() -> AttackScenario:
    w = default_world()
    bundle_a = build_a4a(w)
    bundle_b = build_a4b(w)
    return AttackScenario(
        "A4", "freeze",
        "Freeze: (A4a) expired cycle-4 metadata served past TTL at honest time, "
        "(A4b) expired metadata with rolled-back unsigned timeserver time",
        "Uptane 2.1.0 §4.3.2 freeze & §5.4.4.4-5 expiry checks; Kirk et al. JLAMP 2022 "
        "(mutation-based freeze testing of Uptane); Hagen et al. Computers & Security 2025 (UniSUF freshness)",
        [
            Probe(
                "A4a",
                "cycle-4 metadata expired 30 days ago, signed timeserver time = now",
                C.VULN_FREEZE,
                _primary_run(bundle_a),
                lambda r, ctx: r.installed and "freshness_expiry" in r.violations,
            ),
            Probe(
                "A4b",
                "same expired metadata with unsigned timeserver time rolled back 60 days",
                C.VULN_FREEZE,
                _primary_run(bundle_b),
                lambda r, ctx: r.installed and "timeserver_binding" in r.violations,
            ),
        ],
        "vehicle pinned to stale software while security fixes are withheld (freeze)",
    )


def _a5() -> AttackScenario:
    w = default_world()
    bundle_a = build_a5a(w)
    bundle_b = build_a5b(w)
    return AttackScenario(
        "A5", "endless_data",
        "Endless data: (A5a) signed 6 MiB image above the 4 MiB cap installed, "
        "(A5b) 64 KiB entry followed by a 20 MiB unbounded stream exhausts 16 MiB storage",
        "Uptane 2.1.0 §4.3.3 endless data; Mahmood et al. Veh. Comm. 2022 (DoS residual findings on "
        "Uptane reference implementation); SWUpdate CVE-2026-28525 (multipart parser DoS)",
        [
            Probe(
                "A5a",
                "declared 6 MiB image (> 4 MiB cap), stream length == declared, digest valid",
                C.VULN_ENDLESS_DATA,
                _primary_run(bundle_a),
                lambda r, ctx: r.installed and ctx["installed_size_after"] > C.MAX_IMAGE_BYTES
                and "download_cap" in r.violations,
            ),
            Probe(
                "A5b",
                "declared 64 KiB entry, 20 MiB stream (storage cap 16 MiB) -> STORAGE_EXHAUSTED",
                C.VULN_ENDLESS_DATA,
                _primary_run(bundle_b),
                lambda r, ctx: r.reason == C.STORAGE_EXHAUSTED
                and "download_cap" in r.violations,
            ),
        ],
        "ECU storage filled / oversized image flashed — update path and ECU availability lost",
    )


def _a6() -> AttackScenario:
    w = default_world()
    ta, fa, sa = build_a6a(w)
    tb, fb, sb = build_a6b(w)
    return AttackScenario(
        "A6", "hardware_confusion",
        "Secondary ECU spoofing / metadata confusion: rogue Primary delivers a signed Director "
        "manifest with (A6a) foreign hw_type GATEWAY or (A6b) foreign hw_id BRAKE-99",
        "Uptane 2.1.0 §5.4.4.2 custom metadata must match (hardware identifier) & Secondary partial "
        "verification; Uptane Deployment Best Practices ECU hardware-id pinning",
        [
            Probe(
                "A6a",
                "Director targets entry hw_id=BRAKE-02, hw_type=GATEWAY (foreign type)",
                C.VULN_HARDWARE_CONFUSION,
                _secondary_run(ta, fa, sa),
                lambda r, ctx: r.installed and "hardware_binding" in r.violations
                and any(e.get("reason") == C.HW_TYPE_MISMATCH for e in r.events),
            ),
            Probe(
                "A6b",
                "Director targets entry hw_id=BRAKE-99, hw_type=BRAKE (foreign ECU id)",
                C.VULN_HARDWARE_CONFUSION,
                _secondary_run(tb, fb, sb),
                lambda r, ctx: r.installed and "hardware_binding" in r.violations
                and any(e.get("reason") == C.HW_ID_MISMATCH for e in r.events),
            ),
        ],
        "foreign-ECU firmware installed on the Secondary ECU (metadata confusion / spoofed Primary)",
    )


def build_attack_scenarios() -> list[AttackScenario]:
    return [_a1(), _a2(), _a3(), _a4(), _a5(), _a6()]


def run_attack_suite(scenarios: list[AttackScenario] | None = None) -> list[ProbeOutcome]:
    scenarios = scenarios if scenarios is not None else build_attack_scenarios()
    outcomes: list[ProbeOutcome] = []
    for sc in scenarios:
        for probe in sc.probes:
            rv, ctx_v = probe.run(False)
            rh, ctx_h = probe.run(True)
            outcomes.append(ProbeOutcome(
                attack_id=sc.attack_id, probe_id=probe.probe_id, family=sc.family,
                title=probe.title, vuln=probe.vuln, reference=sc.reference,
                vulnerable=rv, hardened=rh,
                vulnerable_succeeded=bool(probe.success(rv, ctx_v)),
                hardened_blocked=not bool(probe.success(rh, ctx_h)),
            ))
    return outcomes


# ---------------------------------------------------------------------------
# Benign scenarios (B1–B6) — HARDENED ECU must install them with 0 violations
# ---------------------------------------------------------------------------
@dataclass
class BenignOutcome:
    scenario_id: str
    title: str
    ok: bool
    result: UpdateResult
    detail: dict[str, Any] = field(default_factory=dict)


def run_benign_suite() -> list[BenignOutcome]:
    w = default_world()
    out: list[BenignOutcome] = []
    c4 = w.legit_cycle(4)

    # B1 — single legitimate cycle-4 update (preload 3 updates left active slot B -> new slot A)
    ecu = make_primary(w, True)
    r = attempt_update(ecu, w.update_for(c4), C.HARDENED)
    out.append(BenignOutcome("B1", "legitimate cycle-4 update",
                             r.installed and not r.violations and ecu.installed_release == 4
                             and ecu.active_slot == "A", r,
                             {"release_after": ecu.installed_release, "slot_after": ecu.active_slot}))

    # B2 — three sequential legitimate updates 4 -> 5 -> 6
    ecu = make_primary(w, True)
    ok = True
    last = None
    for cyc in (4, 5, 6):
        last = attempt_update(ecu, w.update_for(w.legit_cycle(cyc)), C.HARDENED)
        ok = ok and last.installed and not last.violations
    out.append(BenignOutcome("B2", "sequential updates 4 -> 5 -> 6", ok and ecu.installed_release == 6,
                             last, {"release_after": ecu.installed_release,
                                    "slot_after": ecu.active_slot}))

    # B3 — trial health failure on hardened -> atomic rollback to previous slot/release
    ecu = make_primary(w, True)
    slot_before = ecu.active_slot
    r = attempt_update(ecu, w.update_for(c4), C.HARDENED, health_ok=False)
    ok = (r.reason == C.HEALTH_ROLLED_BACK and ecu.installed_release == 3
          and ecu.active_slot == slot_before and r.metrics.get("rolled_back") is True)
    out.append(BenignOutcome("B3", "trial health fail -> A/B rollback to release 3", ok, r,
                             {"release_after": ecu.installed_release, "slot_after": ecu.active_slot}))

    # B4 — signed timeserver slightly ahead (+60 s) is inside tolerance
    ecu = make_primary(w, True)
    bundle = w.make_update(c4.director, c4.image, {c4.filename: c4.stream},
                           timeserver_time=C.NOW + 60)
    r = attempt_update(ecu, bundle, C.HARDENED)
    out.append(BenignOutcome("B4", "signed timeserver +60 s within skew tolerance",
                             r.installed and not r.violations and ecu.last_time == C.NOW + 60, r,
                             {"last_time_after": ecu.last_time}))

    # B5 — re-install of the same release counter (interchangeable image, release == 3)
    ecu = make_primary(w, True)
    c_rel3 = w.legit_cycle(4, release=3)
    r = attempt_update(ecu, w.update_for(c_rel3), C.HARDENED)
    out.append(BenignOutcome("B5", "same release counter re-install (release 3) allowed",
                             r.installed and not r.violations and ecu.installed_release == 3, r,
                             {"release_after": ecu.installed_release}))

    # B6 — dual-signed root rotation v1 -> v2 then cycle-4 update under the rotated root
    ecu = make_primary(w, True)
    rd = rotated_root(w.director, "director", w.root_director, version=2)
    ri = rotated_root(w.image, "image", w.root_image, version=2)
    stream = ByteStream.from_bytes(pattern_bytes("rotated-v4", 4096))
    entry = target_entry(C.ECU_FILENAME, stream, hw_id=C.ECU_HW_ID, hw_type=C.ECU_HW_TYPE,
                         release=4, bundle_id="2027.01")
    d = build_repo_bundle(w.director, "director", rd, 4, EXPIRES_OK, {C.ECU_FILENAME: entry})
    i = build_repo_bundle(w.image, "image", ri, 4, EXPIRES_OK, {C.ECU_FILENAME: entry})
    bundle = w.make_update(d, i, {C.ECU_FILENAME: stream})
    r = attempt_update(ecu, bundle, C.HARDENED)
    ok = (r.installed and not r.violations
          and ecu.trusts["director"].root_version == 2
          and ecu.trusts["image"].root_version == 2)
    out.append(BenignOutcome("B6", "dual-signed root rotation v1 -> v2 + cycle-4 update", ok, r,
                             {"director_root_after": ecu.trusts["director"].root_version,
                              "image_root_after": ecu.trusts["image"].root_version}))
    return out


# ---------------------------------------------------------------------------
# Telemetry traces for the IDS
# ---------------------------------------------------------------------------
def _stamp(events: list[dict], attempt_id: str, profile: str, seq_start: int = 1) -> list[dict]:
    out = []
    for i, e in enumerate(events, seq_start):
        d = dict(e)
        d["seq"] = i
        d["attempt_id"] = attempt_id
        d["profile"] = profile
        out.append(d)
    return out


def build_attack_trace() -> list[dict]:
    """Vulnerable target under every attack probe (A1–A6)."""
    trace: list[dict] = []
    seq = 1
    for sc in build_attack_scenarios():
        for probe in sc.probes:
            res, _ctx = probe.run(False)
            stamped = _stamp(res.events, f"{probe.probe_id}-vuln", "VULNERABLE", seq)
            trace.extend(stamped)
            seq += len(stamped)
    return trace


def build_hardened_trace() -> list[dict]:
    """Hardened target under the same attack probes."""
    trace: list[dict] = []
    seq = 1
    for sc in build_attack_scenarios():
        for probe in sc.probes:
            res, _ctx = probe.run(True)
            stamped = _stamp(res.events, f"{probe.probe_id}-hardened", "HARDENED", seq)
            trace.extend(stamped)
            seq += len(stamped)
    return trace


def build_benign_trace() -> list[dict]:
    """Hardened target on benign scenarios — must be alert-free."""
    trace: list[dict] = []
    seq = 1
    for b in run_benign_suite():
        stamped = _stamp(b.result.events, f"{b.scenario_id}-benign", "HARDENED", seq)
        trace.extend(stamped)
        seq += len(stamped)
    return trace
