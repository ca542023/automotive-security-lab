"""Parameter sweeps and micro-benchmarks for the PQC hybrid secure-boot lab.

Everything uses the deterministic latency MODEL (``constants.Engine``) so numbers are
reproducible; one host micro-benchmark measures the real FIPS 204 / FIPS 186-5
verification on the installed OpenSSL-backed ``cryptography`` build.
"""

from __future__ import annotations

import statistics
import time
from dataclasses import replace

from . import constants as C
from . import hbs as H
from .attacks import (
    HBS_SEED,
    hybrid_slot,
    image_bytes,
    kp44,
    kp65,
    otp_for,
    trust_for,
    _env,
)
from .bootloader import boot
from .crypto import hybrid_sign, hybrid_verify, ecdsa_sign_raw, ecdsa_verify_raw
from .crypto import mldsa_sign, mldsa_verify_raw
from .manifest import build_manifest

SUITE_LIST = (C.SUITE_CLASSICAL, C.SUITE_HYBRID_D44, C.SUITE_HYBRID_D65, C.SUITE_HBS_LMS)


# ---------------------------------------------------------------------------
# Latency model
# ---------------------------------------------------------------------------
def latency_model(image_bytes_len: int, suite: int, engine: C.Engine) -> dict:
    hash_ms = image_bytes_len / 1e6 / engine.sha256_mb_s * 1000.0
    if suite == C.SUITE_CLASSICAL:
        verify_ms = engine.ecdsa_verify_ms
    elif suite == C.SUITE_HYBRID_D44:
        verify_ms = engine.ecdsa_verify_ms + engine.mldsa44_verify_ms
    elif suite == C.SUITE_HYBRID_D65:
        verify_ms = engine.ecdsa_verify_ms + engine.mldsa65_verify_ms
    elif suite == C.SUITE_HBS_LMS:
        verify_ms = H.hbs_verify_ms(H.lms_verify_hash_calls(10, 8), engine.sha256_mb_s)
    else:
        raise ValueError(suite)
    parse_ms = 0.05
    total = hash_ms + verify_ms + parse_ms
    return {
        "hash_ms": round(hash_ms, 3),
        "verify_ms": round(verify_ms, 3),
        "total_ms": round(total, 3),
        "hash_share": round(hash_ms / total, 4) if total else 0.0,
        "within_10ms": total <= C.SAFETY_BUDGET_MS,
        "within_30ms": total <= C.WAKEUP_BUDGET_MS,
        "within_100ms": total <= C.BOOT_BUDGET_MS,
    }


def sweep_image_size(sizes_kib=(64, 128, 256, 512, 1024, 1536, 2048, 3072, 4096, 6042),
                     engines=("SW_NOACCEL", "HSM_SHA_ECC")) -> list[dict]:
    rows: list[dict] = []
    for ename in engines:
        eng = C.ENGINES[ename]
        for suite in SUITE_LIST:
            for kib in sizes_kib:
                r = latency_model(kib * 1024, suite, eng)
                rows.append({
                    "engine": ename, "suite": C.SUITE_NAMES[suite], "image_kib": kib, **r,
                })
    return rows


def sweep_accel_ratio(factors=(1, 2, 4, 8, 16, 32, 64), image_kib: int = 1536) -> list[dict]:
    base = C.ENGINES["SW_NOACCEL"]
    rows: list[dict] = []
    for f in factors:
        eng = C.scaled_engine(base, float(f))
        for suite in (C.SUITE_HYBRID_D44, C.SUITE_HYBRID_D65):
            r = latency_model(image_kib * 1024, suite, eng)
            verify_fixed = r["verify_ms"]
            max_mib = max(0.0, (C.BOOT_BUDGET_MS - verify_fixed - 0.05)) * eng.sha256_mb_s / 1000.0
            rows.append({
                "factor": f, "engine": eng.name, "suite": C.SUITE_NAMES[suite],
                "sha256_mb_s": round(eng.sha256_mb_s, 1),
                "image_kib": image_kib, **r,
                "max_image_mib_100ms": round(max_mib, 2),
            })
    return rows


def sweep_chain_depth(depths=(1, 2, 3, 4), engine_name: str = "HSM_SHA_ECC",
                      app_kib: int = 1536, stage_kib: int = 32) -> list[dict]:
    """ROM -> FSBL -> SSBL -> App: each stage verifies the next (hybrid per stage)."""
    eng = C.ENGINES[engine_name]
    rows: list[dict] = []
    for suite in (C.SUITE_HYBRID_D44, C.SUITE_HYBRID_D65):
        app = latency_model(app_kib * 1024, suite, eng)
        stage = latency_model(stage_kib * 1024, suite, eng)
        for depth in depths:
            total = app["total_ms"] + (depth - 1) * stage["total_ms"]
            rows.append({
                "engine": engine_name, "suite": C.SUITE_NAMES[suite], "depth": depth,
                "app_ms": app["total_ms"], "stage_ms": stage["total_ms"],
                "total_ms": round(total, 3),
                "within_30ms": total <= C.WAKEUP_BUDGET_MS,
                "within_100ms": total <= C.BOOT_BUDGET_MS,
            })
    return rows


def sweep_version_policy(svns=(10, 11, 12, 13, 14), floor: int = 12) -> list[dict]:
    """Rollback floor sweep on real boot() calls: vulnerable writable floor vs OTP counter."""
    img = image_bytes("v-policy")
    rows: list[dict] = []
    for svn in svns:
        otp = otp_for(kp44(), min_svn=floor)
        prog = trust_for(kp44())
        # vulnerable: attacker rewrites the writable slot floor to match the image
        sl_v = hybrid_slot(kp44(), img, 0, suite=C.SUITE_HYBRID_D44, svn=svn,
                           writable_floor=min(svn, floor))
        sl_h = hybrid_slot(kp44(), img, 0, suite=C.SUITE_HYBRID_D44, svn=svn,
                           writable_floor=min(svn, floor))
        rv = boot(_env(otp, prog, {0: sl_v}), C.VULNERABLE)
        rh = boot(_env(otp, prog, {0: sl_h}), C.HARDENED)
        rows.append({
            "svn": svn, "floor": floor,
            "vuln_booted": rv.booted, "vuln_reason": rv.reason,
            "hardened_booted": rh.booted, "hardened_reason": rh.reason,
        })
    return rows


def sweep_counter_bits(bits=(8, 16, 24, 32)) -> list[dict]:
    rows = []
    for b in bits:
        rows.append({
            "counter_bits": b, "max_increments": 2 ** b,
            "years_at_1_increment_per_day": round(2 ** b / 365.0, 1),
        })
    return rows


def sweep_trial_policy() -> list[dict]:
    """Trial-boot confirmation x attempts x fallback availability on the hardened boot."""
    v12 = image_bytes("v12-pol")
    v13 = image_bytes("v13-pol")
    rows: list[dict] = []
    for confirm in (True, False):
        for prior_attempts in (0, 1):
            for fallback_present in (True, False):
                slots = {0: hybrid_slot(kp44(), v12, 0, suite=C.SUITE_HYBRID_D44, svn=12),
                         1: hybrid_slot(kp44(), v13, 1, suite=C.SUITE_HYBRID_D44, svn=13)}
                trial_slot = 1
                if not fallback_present:
                    slots = {1: slots[1]}
                    trial_slot = 1
                otp = otp_for(kp44(), min_svn=12)
                env = _env(otp, trust_for(kp44()), slots, active_slot=0, trial_slot=trial_slot,
                           trial_attempts=prior_attempts, confirm_health=confirm)
                r = boot(env, C.HARDENED)
                rows.append({
                    "confirm": confirm, "prior_attempts": prior_attempts,
                    "fallback_present": fallback_present,
                    "status": r.status, "reason": r.reason, "slot": r.slot, "svn": r.svn,
                    "booted": r.booted,
                })
    return rows


def sweep_hbs_parameters() -> list[dict]:
    sw = C.ENGINES["SW_NOACCEL"]
    hw = C.ENGINES["HSM_SHA_ECC"]
    rows: list[dict] = []
    for p in H.LMS_PARAMS:
        rows.append({
            "name": p.name, "scheme": p.scheme, "hash_bytes": p.hash_bytes,
            "height": p.height, "w": p.w, "capacity": p.capacity,
            "pub_bytes": p.pub_bytes, "sig_bytes": p.sig_bytes,
            "verify_hash_calls": p.verify_hash_calls,
            "verify_ms_sw": round(H.hbs_verify_ms(p.verify_hash_calls, sw.sha256_mb_s), 3),
            "verify_ms_hw": round(H.hbs_verify_ms(p.verify_hash_calls, hw.sha256_mb_s), 3),
            "manifest_bytes": C.MANIFEST_HEADER_SIZE + p.sig_bytes,
            "fits_8k_header": C.MANIFEST_HEADER_SIZE + p.sig_bytes <= C.MAX_MANIFEST_BYTES,
        })
    return rows


def sweep_manifest_suites() -> list[dict]:
    rows = [
        ("CLASSICAL_ECDSA_P256", C.SUITE_CLASSICAL, C.ECDSA_P256_SIG_RAW, 0),
        ("HYBRID_D44 (ECDSA64 + ML-DSA-44 2420)", C.SUITE_HYBRID_D44,
         C.ECDSA_P256_SIG_RAW, C.MLDSA_SIG_BYTES["ML-DSA-44"]),
        ("HYBRID_D65 (ECDSA64 + ML-DSA-65 3309)", C.SUITE_HYBRID_D65,
         C.ECDSA_P256_SIG_RAW, C.MLDSA_SIG_BYTES["ML-DSA-65"]),
        ("HYBRID_D87 (ECDSA64 + ML-DSA-87 4627)", 0x05,
         C.ECDSA_P256_SIG_RAW, C.MLDSA_SIG_BYTES["ML-DSA-87"]),
        ("HBS_LMS_H10_W8 (modelled 1452)", C.SUITE_HBS_LMS, 0, 1452),
        ("HBS_HSS_H10_H10_L2 (modelled 2964)", C.SUITE_HBS_LMS, 0, 2964),
        ("HBS_XMSS_10_256 (modelled 2500)", C.SUITE_HBS_LMS, 0, 2500),
    ]
    out = []
    for name, suite, ecdsa_len, mldsa_len in rows:
        blob = C.MANIFEST_HEADER_SIZE + ecdsa_len + mldsa_len
        out.append({
            "profile": name, "suite": suite, "header_bytes": C.MANIFEST_HEADER_SIZE,
            "ecdsa_bytes": ecdsa_len, "pq_bytes": mldsa_len, "manifest_bytes": blob,
            "headroom_8k": C.MAX_MANIFEST_BYTES - blob,
            "fits_8k": blob <= C.MAX_MANIFEST_BYTES,
        })
    return out


def sweep_boot_budget_dos(attempts=(1, 2, 3, 4, 5, 6), image_kib: int = 64,
                          engine_name: str = "HSM_SHA_ECC") -> list[dict]:
    """Verify-retry loop latency: legacy (ML-DSA first, no fast-fail) vs hardened fast-fail."""
    eng = C.ENGINES[engine_name]
    hash_ms = image_kib * 1024 / 1e6 / eng.sha256_mb_s * 1000.0
    legacy_attempt = eng.mldsa65_verify_ms + eng.ecdsa_verify_ms + hash_ms
    hardened_fail = eng.ecdsa_verify_ms
    rows = []
    for k in attempts:
        legacy = k * legacy_attempt + 0.05
        rows.append({
            "attempts": k, "engine": engine_name,
            "legacy_ms": round(legacy, 3),
            "hardened_fastfail_ms": round(hardened_fail + 0.05, 3),
            "legacy_exceeds_100ms": legacy > C.BOOT_BUDGET_MS,
            "hardened_within_100ms": (hardened_fail + 0.05) <= C.BOOT_BUDGET_MS,
        })
    return rows


# ---------------------------------------------------------------------------
# Host micro-benchmarks (real FIPS 204 / FIPS 186-5 via cryptography)
# ---------------------------------------------------------------------------
def benchmark_real_crypto(n: int = 30) -> dict:
    k44, k65 = kp44(), kp65()
    msg = build_manifest(image_bytes("bench"), suite=C.SUITE_HYBRID_D44, svn=12).header_bytes()
    pub44, pub65 = k44.public_view(), k65.public_view()
    sig44 = hybrid_sign(k44, msg)
    sig65 = hybrid_sign(k65, msg)

    def _time(fn, reps=n):
        for _ in range(3):          # warm-up (CPU ramp / branch predictors)
            fn()
        t0 = time.perf_counter()
        for _ in range(reps):
            fn()
        return (time.perf_counter() - t0) / reps * 1000.0

    res = {
        "ecdsa_sign_ms": _time(lambda: ecdsa_sign_raw(k44.ecdsa_priv, msg)),
        "ecdsa_verify_ms": _time(lambda: ecdsa_verify_raw(pub44.ecdsa_pub_raw, msg, sig44.ecdsa_raw)),
        "mldsa44_sign_ms": _time(lambda: mldsa_sign(k44.mldsa_priv, msg)),
        "mldsa44_verify_ms": _time(lambda: mldsa_verify_raw(pub44.mldsa_pub_raw, "ML-DSA-44", msg, sig44.mldsa)),
        "mldsa65_sign_ms": _time(lambda: mldsa_sign(k65.mldsa_priv, msg)),
        "mldsa65_verify_ms": _time(lambda: mldsa_verify_raw(pub65.mldsa_pub_raw, "ML-DSA-65", msg, sig65.mldsa)),
        "hybrid44_sign_ms": _time(lambda: hybrid_sign(k44, msg)),
        "hybrid44_verify_ms": _time(lambda: hybrid_verify(pub44, msg, sig44)),
        "hybrid65_verify_ms": _time(lambda: hybrid_verify(pub65, msg, sig65)),
        "n": n,
    }
    return {k: (round(v, 4) if isinstance(v, float) else v) for k, v in res.items()}


def attack_latency_table() -> list[dict]:
    """Per-probe vulnerable / hardened boot timings for the six attacks."""
    from .attacks import run_attack_suite

    rows = []
    for o in run_attack_suite():
        rows.append({
            "probe": o.probe_id,
            "vuln_ms": o.vulnerable.elapsed_ms, "vuln_reason": o.vulnerable.reason,
            "vuln_succeeded": o.vulnerable_succeeded,
            "hardened_ms": o.hardened.elapsed_ms, "hardened_reason": o.hardened.reason,
            "hardened_blocked": o.hardened_blocked,
        })
    return rows
