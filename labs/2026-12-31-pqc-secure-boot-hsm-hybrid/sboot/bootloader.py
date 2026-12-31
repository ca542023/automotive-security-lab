"""Fail-closed PQC hybrid bootloader model (HARDENED) and its legacy counterpart.

The same deterministic ``boot(env, profile)`` entry point runs both:

* ``HARDENED``  — OTP-pinned root key hash, OTP-fixed suite policy (no classical),
  AND-composed hybrid verification with classical pre-check fast-fail, canonical
  manifest binding, slot-length bound, OTP monotonic anti-rollback counter, stateful
  HBS leaf-index monotonicity, fallback-floor enforcement, hash-at-use (TOCTOU re-hash)
  and bounded pre-validation (manifest cap, single signature record, one verify per
  slot) inside a cold-boot latency budget.
* ``VULNERABLE`` (legacy) — suite taken from the manifest, classical-only accepted,
  signature over the manifest-declared coverage view, prefix-only image hashing with
  no length check, rollback floor read from writable slot metadata, ML-DSA verified
  before ECDSA without fast-fail, unbounded retries, no fallback floor, no TOCTOU
  re-hash, no HBS index check, no slot-table authentication.

Boot flow (hardened):
  ROM_POLICY → [trial?] SLOT_SELECT → MANIFEST_PARSE → (bounds) → root pin → suite
  policy → binding → (ECDSA fast-fail → ML-DSA) → length+digest → HBS index →
  anti-rollback (OTP counter) → TOCTOU re-hash → budget → BOOT_OK / SAFE_STATE /
  RECOVERY (trial exhaustion → fallback attempt).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from . import constants as C
from . import hbs as H
from .crypto import HybridPublicKey, ecdsa_verify_raw, mldsa_verify_raw
from .manifest import BootManifest


# ---------------------------------------------------------------------------
# Environment / result data structures
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class OtpState:
    root_key_hash: bytes
    key_id: int = 0x0001
    allowed_suites: frozenset[int] = C.OTP_ALLOWED_SUITES
    min_svn: int = 1                 # OTP/HSM monotonic anti-rollback counter
    counter_bits: int = 32
    hbs_last_index: int = -1         # last accepted stateful HBS leaf index
    lifecycle: str = "PRODUCTION"


@dataclass
class TrustStore:
    keys: dict[int, HybridPublicKey] = field(default_factory=dict)
    hbs_leaf_pub: dict[int, tuple] = field(default_factory=dict)

    def add(self, pub: HybridPublicKey) -> None:
        self.keys[pub.key_id] = pub


@dataclass
class SlotImage:
    slot_id: int
    image: bytes
    manifest: BootManifest
    ecdsa_sig: bytes = b""
    mldsa_sig: bytes = b""
    hbs_sig: Any = None                     # ToyHbsSignature for SUITE_HBS_LMS
    writable_floor: int = 0                 # legacy floor stored in slot metadata
    slot_table_mac_ok: bool = True
    extra_manifest_bytes: int = 0           # manifest padding (DoS)
    sig_records: int = 1
    toctou_swap_image: bytes | None = None  # bytes swapped in after verification


@dataclass
class BootEnv:
    otp: OtpState
    trust: TrustStore
    slots: dict[int, SlotImage]
    active_slot: int = 0
    trial_slot: int | None = None
    trial_attempts: int = 0                 # failed trial boots already recorded
    confirm_health: bool = True
    hw_target_tag: bytes = b"ECU1"
    hw_rev: int = 1
    engine: C.Engine = field(default_factory=lambda: C.ENGINES[C.DEFAULT_ENGINE])
    budget_ms: float = C.BOOT_BUDGET_MS
    max_retries: int = C.VULN_MAX_RETRIES


@dataclass
class BootResult:
    status: str
    reason: str
    slot: int | None
    suite: int | None
    svn: int | None
    elapsed_ms: float
    budget_ms: float
    attempts: int
    verify_attempts: int
    booted: bool
    booted_image_len: int
    declared_image_size: int
    failed_checks: tuple[str, ...]
    latency_parts: dict[str, float]
    events: list[dict]
    booted_image: bytes = b""
    floor_after: int | None = None
    trial_attempts_after: int | None = None

    @property
    def within_budget(self) -> bool:
        return self.elapsed_ms <= self.budget_ms

    @property
    def booted_unsigned_tail(self) -> bool:
        return self.booted and self.booted_image_len > self.declared_image_size


# ---------------------------------------------------------------------------
# Timing model
# ---------------------------------------------------------------------------
class BootTimer:
    def __init__(self, engine: C.Engine) -> None:
        self.engine = engine
        self.parts: dict[str, float] = {
            "hash": 0.0, "ecdsa": 0.0, "mldsa": 0.0, "hbs": 0.0, "parse": 0.0,
        }

    def add_hash(self, nbytes: int) -> None:
        self.parts["hash"] += nbytes / 1e6 / self.engine.sha256_mb_s * 1000.0

    def add_ecdsa(self) -> None:
        self.parts["ecdsa"] += self.engine.ecdsa_verify_ms

    def add_mldsa(self, suite: int) -> None:
        if suite == C.SUITE_HYBRID_D65:
            self.parts["mldsa"] += self.engine.mldsa65_verify_ms
        else:
            self.parts["mldsa"] += self.engine.mldsa44_verify_ms

    def add_hbs(self, hash_calls: int) -> None:
        self.parts["hbs"] += H.hbs_verify_ms(hash_calls, self.engine.sha256_mb_s)

    def add_parse(self, ms: float = 0.05) -> None:
        self.parts["parse"] += ms

    @property
    def total_ms(self) -> float:
        return sum(self.parts.values())


class _AttemptCtx:
    def __init__(self, timer: BootTimer, events: list[dict]) -> None:
        self.timer = timer
        self.events = events
        self.verify_attempts = 0

    def ev(self, etype: str, **kw: Any) -> None:
        self.events.append({"type": etype, **kw})


class _BootFail(Exception):
    def __init__(self, reason: str, check: str | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.check = check


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _hbs_sig_bytes(sig: Any) -> int:
    return 0 if sig is None else 4 + H.TOY_BITS * H.TOY_VALUE_BYTES


def manifest_blob_size(sl: SlotImage) -> int:
    return (
        C.MANIFEST_HEADER_SIZE
        + len(sl.ecdsa_sig)
        + len(sl.mldsa_sig)
        + _hbs_sig_bytes(sl.hbs_sig)
        + sl.extra_manifest_bytes
    )


def _signed_view(m: BootManifest, profile: C.Profile) -> bytes:
    if profile.has("manifest_binding"):
        return m.signing_view(True)
    return m.signing_view()   # legacy: trust the manifest-declared coverage flag


def _fail_decision(env: BootEnv, ctx: _AttemptCtx, status: str, reason: str,
                   slot: int | None, manifest: BootManifest | None, attempts: int,
                   failed: tuple[str, ...]) -> BootResult:
    elapsed = ctx.timer.total_ms
    ctx.ev(
        "BOOT_DECISION", status=status, reason=reason, slot=slot,
        suite=int(manifest.suite) if manifest else None,
        svn=int(manifest.svn) if manifest else None,
        elapsed_ms=round(elapsed, 3), budget_ms=env.budget_ms,
        attempts=attempts, verify_attempts=ctx.verify_attempts, booted=False,
        booted_len=0, declared_len=int(manifest.image_size) if manifest else 0,
        suite_id=int(manifest.suite) if manifest else None,
        within_budget=elapsed <= env.budget_ms,
    )
    for i, e in enumerate(ctx.events, 1):
        e["seq"] = i
    return BootResult(
        status=status, reason=reason, slot=slot,
        suite=int(manifest.suite) if manifest else None,
        svn=int(manifest.svn) if manifest else None,
        elapsed_ms=round(elapsed, 3), budget_ms=env.budget_ms,
        attempts=attempts, verify_attempts=ctx.verify_attempts, booted=False,
        booted_image_len=0, declared_image_size=int(manifest.image_size) if manifest else 0,
        failed_checks=failed, latency_parts={k: round(v, 3) for k, v in ctx.timer.parts.items()},
        events=ctx.events,
    )


def _verify_signature_block(env: BootEnv, profile: C.Profile, sl: SlotImage,
                            signed: bytes, ctx: _AttemptCtx) -> None:
    """Verify the signature legs for ``sl.manifest.suite``; raise ``_BootFail`` on failure."""
    m = sl.manifest
    otp = env.otp
    pub = env.trust.keys.get(m.key_id)

    if m.suite in C.HYBRID_SUITES:
        level = C.SUITE_TO_MLDSA[m.suite]
        if profile.has("classical_fast_fail"):
            # --- ECDSA pre-check (cheap) -> fast-fail before the ML-DSA verify -----
            ctx.timer.add_ecdsa()
            e_ok = ecdsa_verify_raw(pub.ecdsa_pub_raw, signed, sl.ecdsa_sig) if pub else False
            ctx.ev("VERIFY", leg="ECDSA-P256", ok=e_ok, order="first",
                   ms=round(ctx.timer.engine.ecdsa_verify_ms, 3))
            if not e_ok:
                ctx.verify_attempts += 1
                raise _BootFail(C.REASON_CLASSICAL_SIG_INVALID, "classical_fast_fail")
            if not sl.mldsa_sig:
                ctx.verify_attempts += 1
                if profile.has("dual_signature"):
                    raise _BootFail(C.REASON_PQC_SIG_MISSING, "dual_signature")
                raise _BootFail(C.REASON_PQC_SIG_INVALID, "dual_signature")
            ctx.timer.add_mldsa(m.suite)
            if pub is None or pub.level != level:
                m_ok = False
            else:
                m_ok = mldsa_verify_raw(pub.mldsa_pub_raw, level, signed, sl.mldsa_sig)
            ctx.verify_attempts += 1
            ctx.ev("VERIFY", leg=level, ok=m_ok, order="second",
                   ms=round(ctx.timer.engine.mldsa44_verify_ms if m.suite == C.SUITE_HYBRID_D44
                            else ctx.timer.engine.mldsa65_verify_ms, 3))
            if not m_ok:
                raise _BootFail(C.REASON_PQC_SIG_INVALID, "dual_signature")
            return

        # --- legacy order: PQC first, no fast-fail --------------------------------
        if not sl.mldsa_sig and profile.has("dual_signature"):
            ctx.verify_attempts += 1
            raise _BootFail(C.REASON_PQC_SIG_MISSING, "dual_signature")
        ctx.timer.add_mldsa(m.suite)
        if pub is None or pub.level != level:
            m_ok = False
        else:
            m_ok = mldsa_verify_raw(pub.mldsa_pub_raw, level, signed, sl.mldsa_sig)
        ctx.verify_attempts += 1
        ctx.ev("VERIFY", leg=level, ok=m_ok, order="first",
               ms=round(ctx.timer.engine.mldsa44_verify_ms if m.suite == C.SUITE_HYBRID_D44
                        else ctx.timer.engine.mldsa65_verify_ms, 3))
        ctx.timer.add_ecdsa()
        e_ok = ecdsa_verify_raw(pub.ecdsa_pub_raw, signed, sl.ecdsa_sig) if pub else False
        ctx.ev("VERIFY", leg="ECDSA-P256", ok=e_ok, order="second",
               ms=round(ctx.timer.engine.ecdsa_verify_ms, 3))
        if not e_ok:
            raise _BootFail(C.REASON_CLASSICAL_SIG_INVALID, None)
        if not m_ok:
            raise _BootFail(C.REASON_PQC_SIG_INVALID, None)
        return

    if m.suite == C.SUITE_CLASSICAL:
        if profile.has("dual_signature"):
            ctx.verify_attempts += 1
            raise _BootFail(C.REASON_PQC_SIG_MISSING, "dual_signature")
        ctx.timer.add_ecdsa()
        e_ok = ecdsa_verify_raw(pub.ecdsa_pub_raw, signed, sl.ecdsa_sig) if pub else False
        ctx.verify_attempts += 1
        ctx.ev("VERIFY", leg="ECDSA-P256", ok=e_ok, order="only",
               ms=round(ctx.timer.engine.ecdsa_verify_ms, 3))
        if not e_ok:
            raise _BootFail(C.REASON_CLASSICAL_SIG_INVALID, "suite_policy")
        return

    if m.suite == C.SUITE_HBS_LMS:
        msg16 = H.digest16(signed)
        ctx.timer.add_hbs(H.lms_verify_hash_calls(10, 8))
        pk_leaf = env.trust.hbs_leaf_pub.get(m.leaf_index)
        ok = False
        if pk_leaf is not None and sl.hbs_sig is not None:
            ok = H.toy_hbs_verify(pk_leaf, msg16, sl.hbs_sig)
        ctx.verify_attempts += 1
        ctx.ev("VERIFY", leg="HBS-LMS(model)", ok=ok, order="only",
               ms=round(H.hbs_verify_ms(H.lms_verify_hash_calls(10, 8),
                                        ctx.timer.engine.sha256_mb_s), 3))
        if not ok:
            raise _BootFail(C.REASON_HBS_SIG_INVALID, "dual_signature")
        return

    raise _BootFail(C.REASON_SUITE_DOWNGRADE, "suite_policy")


def _try_slot(env: BootEnv, profile: C.Profile, sl: SlotImage, role: str,
              ctx: _AttemptCtx) -> tuple[bytes, str, str]:
    """Run the full verification chain for one slot. Returns (booted_image, floor_src, leg)."""
    otp = env.otp
    m = sl.manifest
    blob = manifest_blob_size(sl)
    suite_name = C.SUITE_NAMES.get(m.suite, f"0x{m.suite:02x}")

    ctx.ev(
        "MANIFEST_PARSE", slot=sl.slot_id, role=role, suite=suite_name, suite_id=m.suite,
        key_id=m.key_id, svn=m.svn, hw_rev=m.hw_rev, target_tag=m.target_tag.decode("latin1"),
        image_size=m.image_size, actual_len=len(sl.image), leaf_index=m.leaf_index,
        manifest_bytes=blob, sig_records=sl.sig_records, fields_bound=m.fields_bound,
        has_pqc_leg=bool(sl.mldsa_sig), has_ecdsa_leg=bool(sl.ecdsa_sig),
        hbs_leg=(m.suite == C.SUITE_HBS_LMS and sl.hbs_sig is not None),
    )

    # 1. slot-table integrity (authenticated active-slot pointer)
    if profile.has("slot_table_auth") and not sl.slot_table_mac_ok:
        raise _BootFail(C.REASON_SLOT_TABLE_TAMPERED, "slot_table_auth")

    # 2. pre-validation bounds (manifest cap, single signature record)
    if profile.has("prevalidation_bounds"):
        if blob > C.MAX_MANIFEST_BYTES:
            raise _BootFail(C.REASON_MANIFEST_TOO_LARGE, "prevalidation_bounds")
        if sl.sig_records != C.MAX_SIG_RECORDS:
            raise _BootFail(C.REASON_MANIFEST_MALFORMED, "prevalidation_bounds")
    ctx.timer.add_parse()

    # 3. OTP root-key pin
    pub = env.trust.keys.get(m.key_id)
    if profile.has("otp_root_pin"):
        if pub is None or m.key_id != otp.key_id or pub.root_hash != otp.root_key_hash:
            raise _BootFail(C.REASON_ROOT_KEY_MISMATCH, "otp_root_pin")

    # 4. suite policy (OTP fuse fixes the allowed suite set)
    if profile.has("suite_policy") and m.suite not in otp.allowed_suites:
        raise _BootFail(C.REASON_SUITE_DOWNGRADE, "suite_policy")

    # 5. manifest binding flag + runtime identity fields
    if profile.has("manifest_binding"):
        if m.target_tag != env.hw_target_tag or m.hw_rev != env.hw_rev or m.slot != sl.slot_id:
            raise _BootFail(C.REASON_TARGET_MISMATCH, "manifest_binding")
        if not m.fields_bound:
            raise _BootFail(C.REASON_MANIFEST_UNBOUND, "manifest_binding")

    # 6. signature verification (hybrid / classical / HBS)
    signed = _signed_view(m, profile)
    _verify_signature_block(env, profile, sl, signed, ctx)

    # 7. image length bound + digest
    if profile.has("image_length_bound"):
        if len(sl.image) != m.image_size:
            raise _BootFail(C.REASON_MANIFEST_LENGTH_MISMATCH, "image_length_bound")
        ctx.timer.add_hash(len(sl.image))
        if hashlib.sha256(sl.image).digest() != m.image_sha256:
            raise _BootFail(C.REASON_IMAGE_DIGEST_MISMATCH, "image_length_bound")
    else:
        # legacy: hash only the declared prefix, never compare the actual length
        prefix = sl.image[: m.image_size]
        ctx.timer.add_hash(len(prefix))
        if hashlib.sha256(prefix).digest() != m.image_sha256:
            raise _BootFail(C.REASON_IMAGE_DIGEST_MISMATCH, "image_length_bound")

    # 8. stateful HBS leaf-index monotonicity
    if m.suite == C.SUITE_HBS_LMS and profile.has("hbs_index_monotonic"):
        if m.leaf_index <= otp.hbs_last_index:
            raise _BootFail(C.REASON_HBS_INDEX_REUSED, "hbs_index_monotonic")

    # 9. anti-rollback floor
    floor_checked = profile.has("anti_rollback") and (
        role != "fallback" or profile.has("fallback_floor")
    )
    if floor_checked:
        floor = otp.min_svn
        floor_src = "OTP_MONOTONIC"
        if m.svn < floor:
            reason = (C.REASON_FALLBACK_ROLLBACK if role == "fallback"
                      else C.REASON_ANTI_ROLLBACK)
            ctx.ev("ROLLBACK_CHECK", svn=m.svn, floor=floor, floor_source=floor_src,
                   ok=False, role=role)
            raise _BootFail(reason, "fallback_floor" if role == "fallback" else "anti_rollback")
    elif profile.has("anti_rollback") and role == "fallback":
        # hardened floor but fallback not re-checked (fallback_floor disabled)
        floor = 0
        floor_src = "UNCHECKED_FALLBACK"
    else:
        floor = sl.writable_floor
        floor_src = "SLOT_METADATA_WRITABLE"
        if m.svn < floor:
            ctx.ev("ROLLBACK_CHECK", svn=m.svn, floor=floor, floor_source=floor_src,
                   ok=False, role=role)
            raise _BootFail(C.REASON_ANTI_ROLLBACK, "anti_rollback")
    ctx.ev("ROLLBACK_CHECK", svn=m.svn, floor=floor, floor_source=floor_src, ok=True, role=role)

    # 10. TOCTOU: hash-at-use after copy
    final_image = sl.image
    if sl.toctou_swap_image is not None:
        if profile.has("toctou_rehash"):
            ctx.timer.add_hash(len(sl.toctou_swap_image))
            same = hashlib.sha256(sl.toctou_swap_image).digest() == m.image_sha256
            ctx.ev("TOCTOU", digest_ok=same, rehashed=True)
            if not same:
                raise _BootFail(C.REASON_TOCTOU, "toctou_rehash")
        else:
            ctx.ev("TOCTOU", digest_ok=True, rehashed=False)
            final_image = sl.toctou_swap_image

    return final_image, floor_src, "ok"


# ---------------------------------------------------------------------------
# Boot entry point
# ---------------------------------------------------------------------------
def boot(env: BootEnv, profile: C.Profile = C.HARDENED) -> BootResult:
    timer = BootTimer(env.engine)
    ctx = _AttemptCtx(timer, events=[])
    otp = env.otp
    ctx.ev("ROM_POLICY", allowed_suites=sorted(otp.allowed_suites), min_svn=otp.min_svn,
           key_id=otp.key_id, engine=env.engine.name, budget_ms=env.budget_ms,
           hbs_last_index=otp.hbs_last_index)

    if env.trial_slot is not None:
        slot, role = env.trial_slot, "trial"
    else:
        slot, role = env.active_slot, "active"
    trial_attempts = env.trial_attempts
    attempts = 0
    failed: list[str] = []
    last_reason = C.REASON_OK

    def finish_ok(sl: SlotImage, image: bytes, floor_src: str, slot_id: int, role_: str) -> BootResult:
        m = sl.manifest
        elapsed = timer.total_ms
        floor_after = otp.min_svn
        trial_after = trial_attempts
        if role_ == "trial":
            if env.confirm_health:
                floor_after = max(otp.min_svn, m.svn)
                trial_after = 0
            # not confirmed -> handled by caller before this point
        ctx.ev("BOOT_DECISION", status=C.STATUS_BOOT_OK, reason=C.REASON_OK, slot=slot_id,
               suite=int(m.suite), svn=int(m.svn), elapsed_ms=round(elapsed, 3),
               budget_ms=env.budget_ms, attempts=attempts,
               verify_attempts=ctx.verify_attempts, booted=True,
               booted_len=len(image), declared_len=int(m.image_size),
               suite_id=int(m.suite), within_budget=elapsed <= env.budget_ms)
        for i, e in enumerate(ctx.events, 1):
            e["seq"] = i
        return BootResult(
            status=C.STATUS_BOOT_OK, reason=C.REASON_OK, slot=slot_id, suite=int(m.suite),
            svn=int(m.svn), elapsed_ms=round(elapsed, 3), budget_ms=env.budget_ms,
            attempts=attempts, verify_attempts=ctx.verify_attempts, booted=True,
            booted_image_len=len(image), declared_image_size=int(m.image_size),
            failed_checks=tuple(failed), latency_parts={k: round(v, 3) for k, v in timer.parts.items()},
            events=ctx.events, booted_image=image, floor_after=floor_after,
            trial_attempts_after=trial_after,
        )

    while True:
        attempts += 1
        sl = env.slots[slot]
        ctx.ev("SLOT_SELECT", slot=slot, role=role, attempt=attempts,
               suite=C.SUITE_NAMES.get(sl.manifest.suite, str(sl.manifest.suite)))
        try:
            image, floor_src, _ = _try_slot(env, profile, sl, role, ctx)
            # Trial-boot health confirmation
            if role == "trial" and not env.confirm_health:
                trial_attempts += 1
                ctx.ev("TRIAL_BOOT", confirmed=False, attempts=trial_attempts,
                       max_attempts=C.MAX_TRIAL_ATTEMPTS, slot=slot)
                if trial_attempts >= C.MAX_TRIAL_ATTEMPTS:
                    other = 1 - slot
                    if other in env.slots:
                        ctx.ev("TRIAL_EXHAUSTED", slot=slot, attempts=trial_attempts)
                        slot, role = other, "fallback"
                        if profile.has("prevalidation_bounds"):
                            continue          # fallback gets a single bounded attempt
                        continue
                    last_reason = C.REASON_TRIAL_EXHAUSTED
                    failed.append("trial")
                    res = _fail_decision(env, ctx, C.STATUS_RECOVERY, last_reason, slot,
                                         sl.manifest, attempts, tuple(failed))
                    res.trial_attempts_after = trial_attempts
                    return res
                # not yet exhausted: this power cycle ends in safe state, retry next reset
                res = _fail_decision(env, ctx, C.STATUS_SAFE_STATE, "TRIAL_UNCONFIRMED",
                                     slot, sl.manifest, attempts, tuple(failed))
                res.trial_attempts_after = trial_attempts
                return res
            if role == "trial":
                ctx.ev("TRIAL_BOOT", confirmed=True, attempts=trial_attempts,
                       max_attempts=C.MAX_TRIAL_ATTEMPTS, slot=slot)
            return finish_ok(sl, image, floor_src, slot, role)
        except _BootFail as f:
            last_reason = f.reason
            if f.check:
                failed.append(f.check)
            ctx.ev("VERIFY_FAIL", reason=f.reason, slot=slot, role=role, check=f.check)

            if profile.has("prevalidation_bounds"):
                # hardened: bounded. A failed trial may fall back once; everything else
                # ends in SAFE_STATE (or RECOVERY after trial exhaustion).
                if role == "trial":
                    trial_attempts += 1
                    ctx.ev("TRIAL_BOOT", confirmed=False, attempts=trial_attempts,
                           max_attempts=C.MAX_TRIAL_ATTEMPTS, slot=slot)
                    if trial_attempts >= C.MAX_TRIAL_ATTEMPTS and (1 - slot) in env.slots:
                        ctx.ev("TRIAL_EXHAUSTED", slot=slot, attempts=trial_attempts)
                        slot, role = 1 - slot, "fallback"
                        continue
                status = C.STATUS_RECOVERY if role == "fallback" else C.STATUS_SAFE_STATE
                res = _fail_decision(env, ctx, status, last_reason, slot, sl.manifest,
                                     attempts, tuple(failed))
                res.trial_attempts_after = trial_attempts
                return res

            # legacy: unbounded retry loop, alternating slots, no fast-fail
            if attempts < env.max_retries:
                slot = 1 - slot if (1 - slot) in env.slots else slot
                role = "fallback" if slot != env.active_slot else "active"
                continue
            if timer.total_ms > env.budget_ms:
                last_reason = C.REASON_BOOT_BUDGET
            res = _fail_decision(env, ctx, C.STATUS_SAFE_STATE, last_reason, slot,
                                 sl.manifest, attempts, tuple(failed))
            res.trial_attempts_after = trial_attempts
            return res
