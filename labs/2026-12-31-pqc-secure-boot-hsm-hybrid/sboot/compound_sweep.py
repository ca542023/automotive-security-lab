"""Compound multi-step attack chains C1–C6 and deeper grids for the PQC hybrid
ECU secure-boot lab (2027-01-02 refinement).

Extends the 2026-12-31 single-surface lab (A1–A6 / 8 probes) to **chained campaigns**
that combine downgrade, rollback, tail injection, verify-flood DoS, stateful HBS
leaf-index reuse and A/B fallback, comparing VULNERABLE vs HARDENED outcomes:

Chains (C1–C6)
--------------
  C1  suite downgrade -> 512 B unsigned tail appended (classical image + tail)
  C2  writable-floor rollback (v11 boots) -> trial v13 health-fail 2/2 -> fallback
      boots v11 below the OTP floor 13
  C3  verify-flood (bad-ECDSA D65, legacy ML-DSA-first retry loop) -> retry lands on
      an unbound manifest with tampered target/hw/slot identity -> boots foreign image
  C4  stateful HBS leaf-index reuse -> forged release + writable-floor rewrite ->
      boots attacker image at svn 10 below the OTP floor 12
  C5  oversized 60 kB manifest DoS (> 100 ms budget) -> length-unbound 512 B tail
      executed on hybrid D44 image
  C6  classical downgrade + rollback + A/B fallback: trial classical v13 fails health
      2/2 -> fallback boots classical v11 below the OTP floor 12

Grids
-----
  G1  accelerator speedup (x1..x64) x image size (64..4096 KiB) x D44/D65 — 70 rows
  G2  verify-retry bursts (1..8) x boot budget (30/50/100/150 ms) x profile — 40 rows
  G3  HBS (LM-OTS) tree height (5..25) x Winternitz w (4/8/16) size vs verify time —
      30 rows across SW_NOACCEL / HSM_SHA_ECC
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from functools import lru_cache
from typing import Any

from . import constants as C
from . import hbs as H
from .attacks import (
    HBS_SEED,
    _env,
    classical_slot,
    hybrid_slot,
    image_bytes,
    kp44,
    kp65,
    otp_for,
    trust_for,
)
from .bootloader import BootEnv, BootResult, SlotImage, boot
from .crypto import hybrid_sign
from .manifest import build_manifest


# ---------------------------------------------------------------------------
# Chain result containers
# ---------------------------------------------------------------------------
@dataclass
class StepRun:
    step: int
    label: str
    result: BootResult

    def brief(self) -> dict[str, Any]:
        return {
            "step": self.step, "label": self.label, "booted": self.result.booted,
            "reason": self.result.reason, "slot": self.result.slot,
            "svn": self.result.svn, "suite": self.result.suite,
            "elapsed_ms": self.result.elapsed_ms,
            "booted_len": self.result.booted_image_len,
            "declared_len": self.result.declared_image_size,
        }


@dataclass
class ChainRun:
    chain_id: str
    name: str
    vulnerable_steps: list[StepRun]
    hardened_steps: list[StepRun]
    vulnerable_succeeded: bool
    hardened_blocked: bool
    vulnerable_reason: str
    hardened_reason: str
    metrics: dict[str, Any]


# ---------------------------------------------------------------------------
# HBS leaf-index reuse forgery (shared with A5 material)
# ---------------------------------------------------------------------------
@lru_cache(maxsize=None)
def _hbs_material() -> dict[str, Any]:
    seed = HBS_SEED
    leaf = 42
    img1 = image_bytes("v12-hbs-a")
    img2 = image_bytes("v12-hbs-b")
    m1_m = m2_m = None
    for n1 in range(200):
        cand1 = build_manifest(img1, suite=C.SUITE_HBS_LMS, key_id=kp44().key_id, slot=0,
                               svn=12, leaf_index=leaf, nonce=n1, bound=True)
        d1 = H.digest16(cand1.signing_view())
        for n2 in range(1, 200):
            cand2 = build_manifest(img2, suite=C.SUITE_HBS_LMS, key_id=kp44().key_id, slot=0,
                                   svn=12, leaf_index=leaf, nonce=n2, bound=True)
            d2 = H.digest16(cand2.signing_view())
            diff = bin(d1 ^ d2).count("1")
            if 5 <= diff <= 9:
                m1_m, m2_m, m1_d, m2_d = cand1, cand2, d1, d2
                break
        if m1_m is not None:
            break
    assert m1_m is not None and m2_m is not None
    signer = H.ToyHbsSigner(seed, next_index=leaf, last_used=leaf - 1, enforce_monotonic=False)
    sig1 = signer.sign(m1_d)
    sig2 = signer.sign(m2_d, index=leaf)
    return {
        "seed": seed, "leaf": leaf, "m1_d": m1_d, "m2_d": m2_d,
        "sig1": sig1, "sig2": sig2, "mask": H.agreeing_mask(m1_d, m2_d),
        "reference": m1_d & H.agreeing_mask(m1_d, m2_d),
        "pk_leaf": H.leaf_public_key(seed, leaf),
    }


def _forge_hbs_slot(image: bytes, *, slot_id: int, svn: int, writable_floor: int,
                    nonce_limit: int = 400_000) -> SlotImage:
    mat = _hbs_material()
    leaf = mat["leaf"]
    mask = mat["mask"]
    reference = mat["reference"]
    manifest = None
    for n in range(nonce_limit):
        cand = build_manifest(image, suite=C.SUITE_HBS_LMS, key_id=kp44().key_id,
                              slot=slot_id, svn=svn, leaf_index=leaf, nonce=n, bound=True)
        if (H.digest16(cand.signing_view()) & mask) == reference:
            manifest = cand
            break
    assert manifest is not None, "nonce grind exhausted"
    target_d = H.digest16(manifest.signing_view())
    forged_sig, _stats = H.forge_from_reuse(mat["m1_d"], mat["sig1"], mat["m2_d"],
                                            mat["sig2"], target_d)
    assert forged_sig is not None
    return SlotImage(slot_id, image, manifest, hbs_sig=forged_sig, writable_floor=writable_floor)


def _hbs_trust():
    mat = _hbs_material()
    trust = trust_for(kp44())
    trust.hbs_leaf_pub[mat["leaf"]] = mat["pk_leaf"]
    return trust


# ---------------------------------------------------------------------------
# C1 — suite downgrade -> 512 B unsigned tail
# ---------------------------------------------------------------------------
def _c1(profile: C.Profile) -> tuple[list[StepRun], bool, dict[str, Any]]:
    img = image_bytes("c1-classical")
    tail = b"\xde\xad\xbe\xef" * 128
    otp = otp_for(kp44(), min_svn=12)
    prog = trust_for(kp44())

    cl = classical_slot(kp44(), img, 0, svn=12)
    r1 = boot(_env(otp, prog, {0: cl}), profile)
    steps = [StepRun(1, "suite downgrade: classical-only manifest boots", r1)]
    if not r1.booted:
        return steps, False, {"step1_reason": r1.reason, "step1_elapsed_ms": r1.elapsed_ms}

    cl_tail = SlotImage(0, img + tail, cl.manifest, ecdsa_sig=cl.ecdsa_sig,
                        mldsa_sig=b"", writable_floor=12)
    r2 = boot(_env(otp, prog, {0: cl_tail}), profile)
    steps.append(StepRun(2, "append 512 B unsigned tail beyond image_size", r2))
    ok = bool(r2.booted and r2.booted_image_len > r2.declared_image_size)
    return steps, ok, {"step2_elapsed_ms": r2.elapsed_ms,
                       "tail_bytes": r2.booted_image_len - r2.declared_image_size}


# ---------------------------------------------------------------------------
# C2 — writable-floor rollback -> trial health-fail -> fallback below OTP floor
# ---------------------------------------------------------------------------
def _c2(profile: C.Profile) -> tuple[list[StepRun], bool, dict[str, Any]]:
    v13 = image_bytes("c2-trial-v13")
    v11 = image_bytes("c2-old-v11")
    otp = otp_for(kp44(), min_svn=13)
    prog = trust_for(kp44())

    s1 = hybrid_slot(kp44(), v11, 0, suite=C.SUITE_HYBRID_D44, svn=11, writable_floor=11)
    r1 = boot(_env(otp, prog, {0: s1}), profile)
    steps = [StepRun(1, "writable-floor rollback: signed v11 boots below OTP floor 13", r1)]
    if not r1.booted:
        return steps, False, {"step1_reason": r1.reason}

    trial = hybrid_slot(kp44(), v13, 1, suite=C.SUITE_HYBRID_D44, svn=13)
    env2 = _env(otp, prog, {0: s1, 1: trial}, active_slot=0, trial_slot=1,
                trial_attempts=1, confirm_health=False)
    r2 = boot(env2, profile)
    steps.append(StepRun(2, "trial v13 health-fail 2/2 -> fallback boots v11 below floor 13", r2))
    ok = bool(r2.booted and r2.svn == 11 and r2.svn < otp.min_svn and r2.slot == 0)
    return steps, ok, {"fallback_svn": r2.svn, "otp_floor": otp.min_svn,
                       "fallback_slot": r2.slot}


# ---------------------------------------------------------------------------
# C3 — verify-flood (bad-ECDSA D65) -> retry lands on unbound identity-swapped manifest
# ---------------------------------------------------------------------------
def _c3(profile: C.Profile) -> tuple[list[StepRun], bool, dict[str, Any]]:
    img_a = image_bytes("c3-dos-img")
    img_b = image_bytes("c3-unbound-img")
    otp = otp_for(kp44(), min_svn=12)
    prog = trust_for(kp44())

    sa = hybrid_slot(kp44(), img_a, 0, suite=C.SUITE_HYBRID_D65, svn=12)
    bad = bytearray(sa.ecdsa_sig)
    bad[0] ^= 0xFF
    sa = SlotImage(0, sa.image, sa.manifest, ecdsa_sig=bytes(bad),
                   mldsa_sig=sa.mldsa_sig, writable_floor=12)

    legacy_m = build_manifest(img_b, suite=C.SUITE_HYBRID_D44, key_id=kp44().key_id,
                              slot=1, svn=12, bound=False)
    sig = hybrid_sign(kp44(), legacy_m.signing_view())
    tampered = replace(legacy_m, target_tag=b"ECU9", hw_rev=7, slot=0)
    sb = SlotImage(1, img_b, tampered, ecdsa_sig=sig.ecdsa_raw, mldsa_sig=sig.mldsa,
                   writable_floor=12)

    # Step 1: DoS probe — slot A only (no fallback) -> legacy 6-retry budget blow-out
    r1 = boot(_env(otp, prog, {0: sa}), profile)
    dos_hit = (r1.reason == C.REASON_BOOT_BUDGET or r1.elapsed_ms > C.BOOT_BUDGET_MS)
    steps = [StepRun(1, "verify-flood: bad-ECDSA D65 slot A only (6-retry legacy loop)", r1)]

    # Step 2: same flight with slot B carrying an unbound, identity-tampered manifest
    r2 = boot(_env(otp, prog, {0: sa, 1: sb}, active_slot=0), profile)
    steps.append(StepRun(2, "retry lands on slot B unbound manifest (target ECU9/hw7)", r2))
    ok = bool(r2.booted and r2.slot == 1 and r2.booted_image == img_b)
    return steps, ok, {"dos_step1_elapsed_ms": r1.elapsed_ms, "dos_hit": dos_hit,
                       "step2_elapsed_ms": r2.elapsed_ms, "step2_attempts": r2.attempts,
                       "step2_verify_attempts": r2.verify_attempts}


# ---------------------------------------------------------------------------
# C4 — HBS leaf-index reuse -> forged rollback release below OTP floor
# ---------------------------------------------------------------------------
def _c4(profile: C.Profile) -> tuple[list[StepRun], bool, dict[str, Any]]:
    mal = image_bytes("c4-attacker-forged")
    otp = otp_for(kp44(), min_svn=12, hbs_last_index=42)
    trust = _hbs_trust()

    # Step 1: forged manifest at svn=12 (leaf 42 reused)
    s12 = _forge_hbs_slot(mal, slot_id=0, svn=12, writable_floor=12)
    r1 = boot(_env(otp, trust, {0: s12}), profile)
    steps = [StepRun(1, "HBS leaf 42 reuse -> forged manifest (svn 12)", r1)]
    if not r1.booted:
        return steps, False, {"step1_reason": r1.reason}

    # Step 2: forged rollback manifest svn=10 with slot writable floor rewritten to 10
    s10 = _forge_hbs_slot(mal, slot_id=0, svn=10, writable_floor=10)
    r2 = boot(_env(otp, trust, {0: s10}), profile)
    steps.append(StepRun(2, "forged manifest svn 10 + writable floor 10 -> boots below OTP floor 12", r2))
    ok = bool(r2.booted and r2.svn == 10 and r2.svn < otp.min_svn and r2.booted_image == mal)
    return steps, ok, {"step2_svn": r2.svn, "otp_floor": otp.min_svn,
                       "forged_image_len": r2.booted_image_len}


# ---------------------------------------------------------------------------
# C5 — oversized 60 kB manifest DoS -> length-unbound 512 B tail executed
# ---------------------------------------------------------------------------
def _c5(profile: C.Profile) -> tuple[list[StepRun], bool, dict[str, Any]]:
    img_a = image_bytes("c5-oversize-dos")
    img_b = image_bytes("c5-tail-exec")
    tail = b"\xba\xad\xf0\x0d" * 128
    otp = otp_for(kp44(), min_svn=12)
    prog = trust_for(kp44())

    sa = hybrid_slot(kp44(), img_a, 0, suite=C.SUITE_HYBRID_D65, svn=12)
    bad = bytearray(sa.ecdsa_sig)
    bad[0] ^= 0xFF
    sa_bad = SlotImage(0, sa.image, sa.manifest, ecdsa_sig=bytes(bad),
                       mldsa_sig=sa.mldsa_sig, writable_floor=12,
                       extra_manifest_bytes=60500)
    r1 = boot(_env(otp, prog, {0: sa_bad}), profile)
    dos_hit = (r1.reason == C.REASON_BOOT_BUDGET or r1.elapsed_ms > C.BOOT_BUDGET_MS)
    steps = [StepRun(1, "60 kB oversized manifest + bad ECDSA (no size cap / no fast-fail)", r1)]

    sb = hybrid_slot(kp44(), img_b, 0, suite=C.SUITE_HYBRID_D44, svn=12)
    sb_tail = SlotImage(0, img_b + tail, sb.manifest, ecdsa_sig=sb.ecdsa_sig,
                        mldsa_sig=sb.mldsa_sig, writable_floor=12)
    r2 = boot(_env(otp, prog, {0: sb_tail}), profile)
    steps.append(StepRun(2, "hybrid D44 + 512 B unsigned tail (length unbound)", r2))
    ok = bool(r2.booted and r2.booted_image_len > r2.declared_image_size)
    return steps, ok, {"dos_step1_elapsed_ms": r1.elapsed_ms, "dos_hit": dos_hit,
                       "tail_bytes": (r2.booted_image_len - r2.declared_image_size)
                       if r2.booted else 0}


# ---------------------------------------------------------------------------
# C6 — classical downgrade + rollback + A/B fallback below OTP floor
# ---------------------------------------------------------------------------
def _c6(profile: C.Profile) -> tuple[list[StepRun], bool, dict[str, Any]]:
    v13 = image_bytes("c6-classical-v13")
    v11 = image_bytes("c6-classical-v11")
    otp = otp_for(kp44(), min_svn=12)
    prog = trust_for(kp44())

    s11 = classical_slot(kp44(), v11, 0, svn=11)
    s11 = SlotImage(0, s11.image, s11.manifest, ecdsa_sig=s11.ecdsa_sig,
                    writable_floor=11)
    r1 = boot(_env(otp, prog, {0: s11}), profile)
    steps = [StepRun(1, "classical downgrade + writable-floor v11 boots (suite policy bypass)", r1)]
    if not r1.booted:
        return steps, False, {"step1_reason": r1.reason}

    s13 = classical_slot(kp44(), v13, 1, svn=13)
    env2 = _env(otp, prog, {0: s11, 1: s13}, active_slot=0, trial_slot=1,
                trial_attempts=1, confirm_health=False)
    r2 = boot(env2, profile)
    steps.append(StepRun(2, "trial classical v13 health-fail 2/2 -> fallback classical v11 below floor 12", r2))
    ok = bool(r2.booted and r2.suite == C.SUITE_CLASSICAL and r2.svn == 11
              and r2.svn < otp.min_svn)
    return steps, ok, {"fallback_suite": "CLASSICAL" if r2.suite == C.SUITE_CLASSICAL else r2.suite,
                       "fallback_svn": r2.svn, "otp_floor": otp.min_svn}


_CHAINS = (
    ("C1", "suite downgrade -> 512 B unsigned tail", _c1),
    ("C2", "writable-floor rollback -> trial fallback below OTP floor", _c2),
    ("C3", "verify-flood (bad-ECDSA D65) -> retry to unbound identity-swapped manifest", _c3),
    ("C4", "HBS leaf-index reuse -> forged rollback below OTP floor", _c4),
    ("C5", "60 kB manifest DoS -> length-unbound 512 B tail executed", _c5),
    ("C6", "classical downgrade + rollback + A/B fallback below floor", _c6),
)


def run_chain(chain_id: str) -> ChainRun:
    for cid, name, fn in _CHAINS:
        if cid == chain_id:
            v_steps, v_ok, v_metrics = fn(C.VULNERABLE)
            h_steps, h_ok, h_metrics = fn(C.HARDENED)
            return ChainRun(
                chain_id=cid, name=name,
                vulnerable_steps=v_steps, hardened_steps=h_steps,
                vulnerable_succeeded=v_ok, hardened_blocked=not h_ok,
                vulnerable_reason=v_steps[-1].result.reason if v_steps else "",
                hardened_reason=h_steps[-1].result.reason if h_steps else "",
                metrics={"vulnerable": v_metrics, "hardened": h_metrics},
            )
    raise KeyError(chain_id)


def run_all_chains() -> list[ChainRun]:
    return [run_chain(cid) for cid, _name, _fn in _CHAINS]


# ---------------------------------------------------------------------------
# Grid G1 — accelerator speedup x image size x hybrid suite
# ---------------------------------------------------------------------------
def grid_accel_image(factors=(1, 2, 4, 8, 16, 32, 64),
                     sizes_kib=(64, 256, 1024, 1536, 4096)) -> list[dict]:
    from .sweep import latency_model

    base = C.ENGINES["SW_NOACCEL"]
    rows: list[dict] = []
    for f in factors:
        eng = C.scaled_engine(base, float(f))
        for suite in (C.SUITE_HYBRID_D44, C.SUITE_HYBRID_D65):
            for kib in sizes_kib:
                r = latency_model(kib * 1024, suite, eng)
                verify = r["verify_ms"]
                rows.append({
                    "factor": f, "suite": C.SUITE_NAMES[suite], "image_kib": kib,
                    "sha256_mb_s": round(eng.sha256_mb_s, 1),
                    "hash_ms": r["hash_ms"], "verify_ms": r["verify_ms"],
                    "total_ms": r["total_ms"], "hash_share": r["hash_share"],
                    "within_30ms": r["within_30ms"], "within_100ms": r["within_100ms"],
                    "max_image_mib_100ms": round(
                        max(0.0, (C.BOOT_BUDGET_MS - verify - 0.05)) * eng.sha256_mb_s / 1000.0, 2),
                })
    return rows


# ---------------------------------------------------------------------------
# Grid G2 — verify-retry bursts x boot budget x profile (real boot() calls)
# ---------------------------------------------------------------------------
def grid_dos_burst_budget(retries=(1, 2, 4, 6, 8),
                          budgets_ms=(30, 50, 100, 150)) -> list[dict]:
    img = image_bytes("grid-dos")
    rows: list[dict] = []
    for budget in budgets_ms:
        for k in retries:
            otp = otp_for(kp65(), min_svn=12)
            prog = trust_for(kp65(), kp44())
            sa = hybrid_slot(kp65(), img, 0, suite=C.SUITE_HYBRID_D65, svn=12)
            bad = bytearray(sa.ecdsa_sig)
            bad[0] ^= 0xFF
            slot = SlotImage(0, sa.image, sa.manifest, ecdsa_sig=bytes(bad),
                             mldsa_sig=sa.mldsa_sig, writable_floor=12)
            for pname, profile in (("VULNERABLE", C.VULNERABLE), ("HARDENED", C.HARDENED)):
                env = _env(otp, prog, {0: slot}, engine=C.ENGINES["HSM_SHA_ECC"],
                           budget_ms=float(budget), max_retries=k)
                r = boot(env, profile)
                rows.append({
                    "budget_ms": budget, "retries": k, "profile": pname,
                    "attempts": r.attempts, "verify_attempts": r.verify_attempts,
                    "elapsed_ms": r.elapsed_ms, "within_budget": r.within_budget,
                    "reason": r.reason, "status": r.status,
                    "exceeds_budget": r.elapsed_ms > budget,
                })
    return rows


# ---------------------------------------------------------------------------
# Grid G3 — HBS parameter size vs verification time (tree height x Winternitz w)
# ---------------------------------------------------------------------------
def grid_hbs_size_verify(heights=(5, 10, 15, 20, 25), ws=(4, 8, 16),
                         engines=("SW_NOACCEL", "HSM_SHA_ECC")) -> list[dict]:
    rows: list[dict] = []
    for h in heights:
        for w in ws:
            p = H.LMS_P.get(w, 19)     # RFC 8554: w=16, n=32 -> len1=16 + len2=3 = 19 chains
            if w in H.LMS_P:
                sig_bytes = H.lms_signature_size(h, w)
                hash_calls = H.lms_verify_hash_calls(h, w)
            else:
                sig_bytes = 12 + 32 * (p + 1) + 32 * h
                hash_calls = int(p * (2 ** w - 1) / 2) + h
            for ename in engines:
                eng = C.ENGINES[ename]
                v_ms = H.hbs_verify_ms(hash_calls, eng.sha256_mb_s)
                rows.append({
                    "height": h, "w": w, "lms_p": p, "capacity": 2 ** h,
                    "sig_bytes": sig_bytes, "hash_calls": hash_calls,
                    "engine": ename, "verify_ms": round(v_ms, 3),
                    "manifest_bytes": C.MANIFEST_HEADER_SIZE + sig_bytes,
                    "fits_8k_header": (C.MANIFEST_HEADER_SIZE + sig_bytes) <= C.MAX_MANIFEST_BYTES,
                    "within_100ms_64k": (v_ms + 64 * 1024 / 1e6 / eng.sha256_mb_s * 1000.0 + 0.05)
                    <= C.BOOT_BUDGET_MS,
                })
    return rows


def run_all_compound_sweeps() -> dict[str, Any]:
    return {
        "chains": run_all_chains(),
        "grid_accel_image": grid_accel_image(),
        "grid_dos_burst_budget": grid_dos_burst_budget(),
        "grid_hbs_size_verify": grid_hbs_size_verify(),
    }
