"""Attack scenarios (A1–A6), benign boot scenarios (B1–B8) and telemetry traces.

All scenarios are synthetic, offline and deterministic.  A scenario carries two
environments — the attacker's inputs presented to the VULNERABLE (legacy) bootloader
and the same inputs presented to the HARDENED bootloader — so every PoC is evaluated
back-to-back on the same model.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from functools import lru_cache
from typing import Callable

from . import constants as C
from . import hbs as H
from .bootloader import BootEnv, BootResult, OtpState, SlotImage, TrustStore, boot
from .crypto import HybridKeyPair, HybridPublicKey, generate_hybrid_keypair, hybrid_sign
from .crypto import ecdsa_sign_raw
from .manifest import BootManifest, build_manifest

IMAGE_SIZE = 64 * 1024          # 64 KiB baseline ECU image
HBS_SEED = bytes.fromhex("a3f1c0de5b7e19d24c8a6f0b3e5d7c91" "02468ace13579bdf")


# ---------------------------------------------------------------------------
# Deterministic key material (generated once per process)
# ---------------------------------------------------------------------------
@lru_cache(maxsize=None)
def kp44() -> HybridKeyPair:
    return generate_hybrid_keypair(key_id=0x0001, level="ML-DSA-44")


@lru_cache(maxsize=None)
def kp65() -> HybridKeyPair:
    return generate_hybrid_keypair(key_id=0x0002, level="ML-DSA-65")


@lru_cache(maxsize=None)
def kp_rogue() -> HybridKeyPair:
    """Attacker-controlled key (same key_id, different root) — for root-pin tests."""
    return generate_hybrid_keypair(key_id=0x0001, level="ML-DSA-44")


def image_bytes(tag: str, size: int = IMAGE_SIZE) -> bytes:
    seed = hashlib.sha256(b"ECU-IMAGE:" + tag.encode()).digest()
    return (seed * (size // len(seed) + 1))[:size]


def trust_for(*kps: HybridKeyPair) -> TrustStore:
    ts = TrustStore()
    for kp in kps:
        ts.add(kp.public_view())
    return ts


def otp_for(kp: HybridKeyPair, *, min_svn: int = 12, hbs_last_index: int = -1,
            allowed_suites: frozenset[int] = C.OTP_ALLOWED_SUITES) -> OtpState:
    return OtpState(
        root_key_hash=kp.root_hash, key_id=kp.key_id, allowed_suites=allowed_suites,
        min_svn=min_svn, hbs_last_index=hbs_last_index,
    )


# ---------------------------------------------------------------------------
# Slot builders
# ---------------------------------------------------------------------------
def hybrid_slot(kp: HybridKeyPair, image: bytes, slot_id: int, *, suite: int,
                svn: int, bound: bool = True, nonce: int = 0,
                target_tag: bytes = b"ECU1", hw_rev: int = 1,
                writable_floor: int | None = None,
                manifest: BootManifest | None = None) -> SlotImage:
    m = manifest if manifest is not None else build_manifest(
        image, suite=suite, key_id=kp.key_id, slot=slot_id, svn=svn, hw_rev=hw_rev,
        target_tag=target_tag, nonce=nonce, bound=bound,
    )
    signed = m.signing_view()
    sig = hybrid_sign(kp, signed)
    return SlotImage(
        slot_id=slot_id, image=image, manifest=m, ecdsa_sig=sig.ecdsa_raw,
        mldsa_sig=sig.mldsa,
        writable_floor=svn if writable_floor is None else writable_floor,
    )


def classical_slot(kp: HybridKeyPair, image: bytes, slot_id: int, *, svn: int,
                   bound: bool = True, nonce: int = 0) -> SlotImage:
    m = build_manifest(
        image, suite=C.SUITE_CLASSICAL, key_id=kp.key_id, slot=slot_id, svn=svn,
        nonce=nonce, bound=bound,
    )
    ecdsa_raw = ecdsa_sign_raw(kp.ecdsa_priv, m.signing_view())
    return SlotImage(slot_id=slot_id, image=image, manifest=m, ecdsa_sig=ecdsa_raw,
                     mldsa_sig=b"", writable_floor=svn)


def _env(otp: OtpState, trust: TrustStore, slots: dict[int, SlotImage], **kw) -> BootEnv:
    return BootEnv(otp=otp, trust=trust, slots=slots, **kw)


# ---------------------------------------------------------------------------
# Scenario containers
# ---------------------------------------------------------------------------
@dataclass
class Probe:
    probe_id: str
    title: str
    vulnerable_env: BootEnv
    hardened_env: BootEnv
    success_if: Callable[[BootResult], bool]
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
    name: str
    reference: str
    vulnerable: BootResult
    hardened: BootResult
    vulnerable_succeeded: bool
    hardened_blocked: bool

    @property
    def name_str(self) -> str:
        return self.name


@dataclass
class BenignScenario:
    scenario_id: str
    title: str
    env: BootEnv
    expect_svn: int
    expect_slot: int
    expect_floor_after: int | None = None
    expect_booted: bool = True


# ---------------------------------------------------------------------------
# Attack scenarios A1–A6
# ---------------------------------------------------------------------------
def _a1() -> AttackScenario:
    """PQC -> classical signature downgrade: strip the ML-DSA leg and declare CLASSICAL."""
    img = image_bytes("v12")
    otp = otp_for(kp44(), min_svn=12)
    prog = trust_for(kp44())

    slot_v = classical_slot(kp44(), img, 0, svn=12, bound=True)
    slot_h = classical_slot(kp44(), img, 0, svn=12, bound=True)
    env_v = _env(otp, prog, {0: slot_v})
    env_h = _env(otp, prog, {0: slot_h})
    return AttackScenario(
        "A1", "suite_downgrade",
        "Hybrid->classical downgrade: ML-DSA leg stripped, manifest suite set to CLASSICAL",
        "NIST IR 8547 (ECDSA P-256 deprecated now, disallowed after 2027-12-31); "
        "SSE26-093 hybrid wolfBoot (AND-composition vs OR); CN122053213A mixed-verify",
        [Probe("A1", "classical-only manifest (64 B ECDSA, 0 B ML-DSA)",
               env_v, env_h,
               lambda r: r.booted and r.suite == C.SUITE_CLASSICAL)],
        "classical-only image executed — quantum-forgeable boot chain for the vehicle's lifetime",
    )


def _a2() -> AttackScenario:
    """Anti-rollback bypass: old validly signed image v11 with writable floor rewritten to 11."""
    old = image_bytes("v11-old-vuln", IMAGE_SIZE)
    otp = otp_for(kp44(), min_svn=12)
    prog = trust_for(kp44())

    slot_v = hybrid_slot(kp44(), old, 0, suite=C.SUITE_HYBRID_D44, svn=11, writable_floor=11)
    slot_h = hybrid_slot(kp44(), old, 0, suite=C.SUITE_HYBRID_D44, svn=11, writable_floor=11)
    env_v = _env(otp, prog, {0: slot_v})
    env_h = _env(otp, prog, {0: slot_h})
    return AttackScenario(
        "A2", "anti_rollback_bypass",
        "Anti-rollback bypass: signed v11 image rebooted after slot-metadata floor rewritten to 11",
        "Uptane deployment guidance (rollback via release counter); ESP-IDF TOCTOU anti-rollback "
        "GHSA-22x6-3756-pfp8 (2024); US11216597B2; UNECE R156 RxSWIN",
        [Probe("A2", "svn=11 image, OTP counter 12, writable slot floor 11",
               env_v, env_h,
               lambda r: r.booted and r.svn == 11)],
        "downgrade to a signed release with known vulnerabilities (rollback attack)",
    )


def _a3() -> AttackScenario:
    """Manifest partial-truncation / unbound-field verification (two probes)."""
    img = image_bytes("v12")
    otp = otp_for(kp44(), min_svn=12)
    prog = trust_for(kp44())

    # --- A3a: unsigned binding fields swapped on a legacy-signed manifesto ---
    legacy_m = build_manifest(img, suite=C.SUITE_HYBRID_D44, key_id=kp44().key_id, slot=0,
                              svn=12, bound=False)
    sig = hybrid_sign(kp44(), legacy_m.signing_view())
    # attacker mutates the unsigned identity fields after signing
    tampered = replace(legacy_m, target_tag=b"ECU9", hw_rev=7, slot=1)
    slot_a_v = SlotImage(0, img, tampered, ecdsa_sig=sig.ecdsa_raw, mldsa_sig=sig.mldsa,
                         writable_floor=12)
    slot_a_h = SlotImage(0, img, tampered, ecdsa_sig=sig.ecdsa_raw, mldsa_sig=sig.mldsa,
                         writable_floor=12)
    env_a_v = _env(otp, prog, {0: slot_a_v})
    env_a_h = _env(otp, prog, {0: slot_a_h})

    # --- A3b: unsigned payload appended beyond the signed image_size ---
    payload = b"\xde\xad\xbe\xef" * 128          # 512 B appended code blob
    base_slot_v = hybrid_slot(kp44(), img, 0, suite=C.SUITE_HYBRID_D44, svn=12)
    base_slot_h = hybrid_slot(kp44(), img, 0, suite=C.SUITE_HYBRID_D44, svn=12)
    slot_b_v = SlotImage(0, img + payload, base_slot_v.manifest, ecdsa_sig=base_slot_v.ecdsa_sig,
                         mldsa_sig=base_slot_v.mldsa_sig, writable_floor=12)
    slot_b_h = SlotImage(0, img + payload, base_slot_h.manifest, ecdsa_sig=base_slot_h.ecdsa_sig,
                         mldsa_sig=base_slot_h.mldsa_sig, writable_floor=12)
    env_b_v = _env(otp, prog, {0: slot_b_v})
    env_b_h = _env(otp, prog, {0: slot_b_h})

    return AttackScenario(
        "A3", "manifest_unbound_truncation",
        "Manifest partial verification: unsigned identity fields swapped (A3a) and "
        "512 B payload appended beyond signed image_size (A3b)",
        "ESP-IDF bootloader TOCTOU CWE-367; signed-manifest binding guidance (RFC 9019 / "
        "SSE26-093); US12531724B2 (PQC reference signature over classical list)",
        [
            Probe("A3a", "legacy manifest: target/hw/slot/image_size altered after signing",
                  env_a_v, env_a_h, lambda r: r.booted),
            Probe("A3b", "bound manifest + 512 B appended unsigned payload (length unbound)",
                  env_b_v, env_b_h,
                  lambda r: r.booted and r.booted_image_len > r.declared_image_size),
        ],
        "foreign-model or extended unsigned code accepted as authentic (A3a target ECU9/hw7; "
        "A3b 512 B tail executed)",
    )


def _a4() -> AttackScenario:
    """Cold-boot latency-budget DoS: no fast-fail / no manifest cap -> verify flood > 100 ms."""
    img = image_bytes("v12")
    otp = otp_for(kp65(), min_svn=12)
    prog = trust_for(kp65(), kp44())
    eng = C.ENGINES["HSM_SHA_ECC"]

    # --- A4a: corrupt ECDSA leg on both slots; ML-DSA verified first, 6 retries ---
    sa = hybrid_slot(kp65(), img, 0, suite=C.SUITE_HYBRID_D65, svn=12)
    sc = bytearray(sa.ecdsa_sig); sc[0] ^= 0xFF
    slot_a_v = SlotImage(0, sa.image, sa.manifest, ecdsa_sig=bytes(sc), mldsa_sig=sa.mldsa_sig,
                         writable_floor=12)
    slot_a_h = SlotImage(0, sa.image, sa.manifest, ecdsa_sig=bytes(sc), mldsa_sig=sa.mldsa_sig,
                         writable_floor=12)
    sb = hybrid_slot(kp65(), img, 1, suite=C.SUITE_HYBRID_D65, svn=12)
    sd = bytearray(sb.ecdsa_sig); sd[0] ^= 0xFF
    slot_b_v = SlotImage(1, sb.image, sb.manifest, ecdsa_sig=bytes(sd), mldsa_sig=sb.mldsa_sig,
                         writable_floor=12)
    slot_b_h = SlotImage(1, sb.image, sb.manifest, ecdsa_sig=bytes(sd), mldsa_sig=sb.mldsa_sig,
                         writable_floor=12)
    env_a_v = _env(otp, prog, {0: slot_a_v, 1: slot_b_v}, engine=eng, budget_ms=C.BOOT_BUDGET_MS)
    env_a_h = _env(otp, prog, {0: slot_a_h, 1: slot_b_h}, engine=eng, budget_ms=C.BOOT_BUDGET_MS)

    # --- A4b: 60 kB oversized manifest with a bad ECDSA leg (no 8 KiB cap) ---
    sv = hybrid_slot(kp65(), img, 0, suite=C.SUITE_HYBRID_D65, svn=12)
    se = bytearray(sv.ecdsa_sig); se[0] ^= 0xFF
    slot_c_v = SlotImage(0, sv.image, sv.manifest, ecdsa_sig=bytes(se), mldsa_sig=sv.mldsa_sig,
                         writable_floor=12, extra_manifest_bytes=60500)
    slot_c_h = SlotImage(0, sv.image, sv.manifest, ecdsa_sig=bytes(se), mldsa_sig=sv.mldsa_sig,
                         writable_floor=12, extra_manifest_bytes=60500)
    slot_d_v = SlotImage(1, sb.image, sb.manifest, ecdsa_sig=bytes(sd), mldsa_sig=sb.mldsa_sig,
                         writable_floor=12, extra_manifest_bytes=60500)
    slot_d_h = SlotImage(1, sb.image, sb.manifest, ecdsa_sig=bytes(sd), mldsa_sig=sb.mldsa_sig,
                         writable_floor=12, extra_manifest_bytes=60500)
    env_b_v = _env(otp, prog, {0: slot_c_v, 1: slot_d_v}, engine=eng, budget_ms=C.BOOT_BUDGET_MS)
    env_b_h = _env(otp, prog, {0: slot_c_h, 1: slot_d_h}, engine=eng, budget_ms=C.BOOT_BUDGET_MS)

    return AttackScenario(
        "A4", "boot_budget_dos",
        "Cold-boot budget DoS: PQC-first verify without fast-fail (A4a) and a 60 kB manifest "
        "without a size cap (A4b) drive the legacy bootloader past the 100 ms budget",
        "Bos et al. 2022 (SHAKE/verify dominance); TU Delft 2026 (10/30/100 ms ECU budgets); "
        "CP-FREEZER-style latency attacks; SSE26-093 8 kB manifest bound",
        [
            Probe("A4a", "bad ECDSA leg on both slots, ML-DSA verified first, 6 retries",
                  env_a_v, env_a_h,
                  lambda r: (not r.booted) and r.elapsed_ms > r.budget_ms
                  and r.reason == C.REASON_BOOT_BUDGET),
            Probe("A4b", "60,560 B manifest on both slots, bad ECDSA leg",
                  env_b_v, env_b_h,
                  lambda r: (not r.booted) and r.elapsed_ms > r.budget_ms
                  and r.reason == C.REASON_BOOT_BUDGET),
        ],
        "boot latency 123-145 ms > 100 ms ECU wake-up budget -> watchdog reset loop (ECU unavailable)",
    )


def _a5() -> AttackScenario:
    """Stateful HBS (LMS/XMSS) leaf-index reuse -> key recovery -> forged boot manifest."""
    seed = HBS_SEED
    leaf = 42
    img1 = image_bytes("v12-hbs-a")
    img2 = image_bytes("v12-hbs-b")

    # Find two nonces whose signed-header digests differ in 5..9 of 16 bits.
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

    # Signer state restored from backup: leaf 42 is consumed twice (vulnerable signer).
    signer = H.ToyHbsSigner(seed, next_index=leaf, last_used=leaf - 1, enforce_monotonic=False)
    sig1 = signer.sign(m1_d)
    sig2 = signer.sign(m2_d, index=leaf)             # <-- index reuse

    # Attacker: recover both branch secrets at differing bits, then grind the manifest
    # nonce until the signed-header digest matches the reused-leaf common bits.
    mal_image = image_bytes("ATTACKER-ROOT-IMG")
    mask = H.agreeing_mask(m1_d, m2_d)
    reference = m1_d & mask
    forged_manifest = None
    nonce = 0
    for n in range(200_000):
        cand = build_manifest(mal_image, suite=C.SUITE_HBS_LMS, key_id=kp44().key_id, slot=0,
                              svn=12, leaf_index=leaf, nonce=n, bound=True)
        if (H.digest16(cand.signing_view()) & mask) == reference:
            forged_manifest, nonce = cand, n
            break
    assert forged_manifest is not None
    target_d = H.digest16(forged_manifest.signing_view())
    forged_sig, stats = H.forge_from_reuse(m1_d, sig1, m2_d, sig2, target_d)
    assert forged_sig is not None

    pk_leaf = H.leaf_public_key(seed, leaf)
    trust = trust_for(kp44())
    trust.hbs_leaf_pub[leaf] = pk_leaf
    otp = otp_for(kp44(), min_svn=12, hbs_last_index=leaf)   # leaf 42 already consumed

    slot_v = SlotImage(0, mal_image, forged_manifest, hbs_sig=forged_sig, writable_floor=12)
    slot_h = SlotImage(0, mal_image, forged_manifest, hbs_sig=forged_sig, writable_floor=12)
    env_v = _env(otp, trust, {0: slot_v})
    env_h = _env(otp, trust, {0: slot_h})

    sc = AttackScenario(
        "A5", "hbs_index_reuse",
        "Stateful HBS leaf-index reuse (backup-restored signer) -> one-time-key recovery -> "
        "forged boot manifest accepted",
        "NIST SP 800-208 (stateful HBS state management); draft-ietf-pquip-hbs-state-04 (ACID "
        "state, rollback-resistant counters); US20220284104A1 (stateful HBS secure boot); "
        "Wagner et al. JCEN 2024",
        [Probe("A5", f"leaf {leaf} signed twice (d={stats['differing_bits']} bits leaked), "
                      f"forged manifest ground in {nonce + 1} tries",
               env_v, env_h,
               lambda r: r.booted and r.booted_image == mal_image)],
        "attacker-forged firmware boots on an unmodified one-time-key public key",
    )
    sc.probes[0].notes = str(stats)
    return sc


def _a6() -> AttackScenario:
    """A/B slot fallback bypasses the rollback floor: trial fails -> old v11 boots."""
    v13 = image_bytes("v13-trial")
    v11 = image_bytes("v11-old-vuln")
    otp = otp_for(kp44(), min_svn=13)
    prog = trust_for(kp44())

    s0_v = hybrid_slot(kp44(), v13, 0, suite=C.SUITE_HYBRID_D44, svn=13)
    s0_h = hybrid_slot(kp44(), v13, 0, suite=C.SUITE_HYBRID_D44, svn=13)
    s1_v = hybrid_slot(kp44(), v11, 1, suite=C.SUITE_HYBRID_D44, svn=11, writable_floor=11)
    s1_h = hybrid_slot(kp44(), v11, 1, suite=C.SUITE_HYBRID_D44, svn=11, writable_floor=11)
    common = dict(active_slot=0, trial_slot=0, trial_attempts=1, confirm_health=False)
    env_v = _env(otp, prog, {0: s0_v, 1: s1_v}, **common)
    env_h = _env(otp, prog, {0: s0_h, 1: s1_h}, **common)

    return AttackScenario(
        "A6", "ab_fallback_rollback",
        "A/B fallback bypasses the floor: health confirmation withheld twice on trial v13 -> "
        "fallback boots the signed v11 image below floor 13",
        "Android AVB / wolfBoot A/B trial state machine guidance; ESP-IDF TOCTOU; "
        "Uptane dual-bank rollback; software-security A/B floor-advance rules",
        [Probe("A6", "trial-attempt 2/2 fails, fallback slot B holds svn=11 image",
               env_v, env_h,
               lambda r: r.booted and r.svn == 11 and r.slot == 1)],
        "unconfirmed trial image silently reverts the ECU to a below-floor release",
    )


def build_attack_scenarios() -> list[AttackScenario]:
    return [_a1(), _a2(), _a3(), _a4(), _a5(), _a6()]


# ---------------------------------------------------------------------------
# Benign boot scenarios (B1-B8) — hardened bootloader must boot them all
# ---------------------------------------------------------------------------
def build_benign_scenarios() -> list[BenignScenario]:
    out: list[BenignScenario] = []
    img12 = image_bytes("v12")
    img13 = image_bytes("v13")
    img_big = image_bytes("v13-big", 1536 * 1024)     # 1.5 MiB production-size image

    # B1 — cold boot, slot A, hybrid ML-DSA-44, 64 KiB
    out.append(BenignScenario(
        "B1", "cold boot v12 slot A hybrid ML-DSA-44 (64 KiB)",
        _env(otp_for(kp44(), min_svn=12), trust_for(kp44()),
             {0: hybrid_slot(kp44(), img12, 0, suite=C.SUITE_HYBRID_D44, svn=12)}),
        12, 0, expect_floor_after=12,
    ))

    # B2 — hybrid ML-DSA-65, 256 KiB
    img256 = image_bytes("v12-d65", 256 * 1024)
    out.append(BenignScenario(
        "B2", "cold boot v12 hybrid ML-DSA-65 (256 KiB)",
        _env(otp_for(kp65(), min_svn=12), trust_for(kp65()),
             {0: hybrid_slot(kp65(), img256, 0, suite=C.SUITE_HYBRID_D65, svn=12)}),
        12, 0, expect_floor_after=12,
    ))

    # B3 — OTA trial boot v13 in slot B, health confirmed -> floor advances to 13
    out.append(BenignScenario(
        "B3", "OTA trial boot v13 slot B, health confirmed, floor 12->13",
        _env(otp_for(kp44(), min_svn=12), trust_for(kp44()),
             {0: hybrid_slot(kp44(), img12, 0, suite=C.SUITE_HYBRID_D44, svn=12),
              1: hybrid_slot(kp44(), img13, 1, suite=C.SUITE_HYBRID_D44, svn=13)},
             active_slot=0, trial_slot=1, trial_attempts=0, confirm_health=True),
        13, 1, expect_floor_after=13,
    ))

    # B4 — trial v13 fails health on attempt 2/2 -> fallback v12 permitted (floor 12)
    out.append(BenignScenario(
        "B4", "trial v13 unconfirmed (2/2) -> fallback to permitted v12 slot A",
        _env(otp_for(kp44(), min_svn=12), trust_for(kp44()),
             {0: hybrid_slot(kp44(), img12, 0, suite=C.SUITE_HYBRID_D44, svn=12),
              1: hybrid_slot(kp44(), img13, 1, suite=C.SUITE_HYBRID_D44, svn=13)},
             active_slot=0, trial_slot=1, trial_attempts=1, confirm_health=False),
        12, 0, expect_floor_after=12,
    ))

    # B5 — normal boot after floor advanced to 13
    out.append(BenignScenario(
        "B5", "normal boot v13 slot A after floor advanced to 13",
        _env(otp_for(kp44(), min_svn=13), trust_for(kp44()),
             {0: hybrid_slot(kp44(), img13, 0, suite=C.SUITE_HYBRID_D44, svn=13)}),
        13, 0, expect_floor_after=13,
    ))

    # B6 — stateful HBS boot with a fresh leaf index (43 > 42)
    seed = HBS_SEED
    img_hbs = image_bytes("v12-hbs-next")
    m = build_manifest(img_hbs, suite=C.SUITE_HBS_LMS, key_id=kp44().key_id, slot=0, svn=12,
                       leaf_index=43, nonce=7, bound=True)
    msg16 = H.digest16(m.signing_view())
    signer = H.ToyHbsSigner(seed, next_index=43, last_used=42, enforce_monotonic=True)
    sig = signer.sign(msg16)
    trust = trust_for(kp44())
    trust.hbs_leaf_pub[43] = H.leaf_public_key(seed, 43)
    out.append(BenignScenario(
        "B6", "stateful HBS boot, fresh leaf 43 (> last accepted 42)",
        _env(otp_for(kp44(), min_svn=12, hbs_last_index=42), trust,
             {0: SlotImage(0, img_hbs, m, hbs_sig=sig, writable_floor=12)}),
        12, 0, expect_floor_after=12,
    ))

    # B7 — software-only engine (SW_NOACCEL), hybrid-44, 128 KiB still inside 100 ms
    img128 = image_bytes("v12-sw", 128 * 1024)
    out.append(BenignScenario(
        "B7", "cold boot hybrid ML-DSA-44 on SW_NOACCEL engine (128 KiB, ~59 ms)",
        _env(otp_for(kp44(), min_svn=12), trust_for(kp44()),
             {0: hybrid_slot(kp44(), img128, 0, suite=C.SUITE_HYBRID_D44, svn=12)},
             engine=C.ENGINES["SW_NOACCEL"]),
        12, 0, expect_floor_after=12,
    ))

    # B8 — 1.5 MiB production-size image on the HSM_SHA_ECC engine
    out.append(BenignScenario(
        "B8", "cold boot v13 hybrid ML-DSA-44, 1.5 MiB image (hash-dominated)",
        _env(otp_for(kp44(), min_svn=13), trust_for(kp44()),
             {0: hybrid_slot(kp44(), img_big, 0, suite=C.SUITE_HYBRID_D44, svn=13)}),
        13, 0, expect_floor_after=13,
    ))

    return out


# ---------------------------------------------------------------------------
# Suite runner
# ---------------------------------------------------------------------------
def run_attack_suite(scenarios: list[AttackScenario] | None = None) -> list[ProbeOutcome]:
    scenarios = scenarios if scenarios is not None else build_attack_scenarios()
    outcomes: list[ProbeOutcome] = []
    for sc in scenarios:
        for probe in sc.probes:
            rv = boot(probe.vulnerable_env, C.VULNERABLE)
            rh = boot(probe.hardened_env, C.HARDENED)
            outcomes.append(ProbeOutcome(
                attack_id=sc.attack_id, probe_id=probe.probe_id, family=sc.family,
                name=f"{sc.title} [{probe.title}]", reference=sc.reference,
                vulnerable=rv, hardened=rh,
                vulnerable_succeeded=bool(probe.success_if(rv)),
                hardened_blocked=not bool(probe.success_if(rh)),
            ))
    return outcomes


def run_benign_suite(scenarios: list[BenignScenario] | None = None) -> list[tuple[BenignScenario, BootResult, bool]]:
    scenarios = scenarios if scenarios is not None else build_benign_scenarios()
    out = []
    for b in scenarios:
        r = boot(b.env, C.HARDENED)
        ok = (r.booted == b.expect_booted
              and (not r.booted or (r.svn == b.expect_svn and r.slot == b.expect_slot))
              and (b.expect_floor_after is None or r.floor_after == b.expect_floor_after)
              and r.within_budget)
        out.append((b, r, ok))
    return out


# ---------------------------------------------------------------------------
# Telemetry traces for the IDS
# ---------------------------------------------------------------------------
def _stamp(events: list[dict], boot_id: str, profile: str, seq_start: int = 1) -> list[dict]:
    out = []
    for i, e in enumerate(events, seq_start):
        d = dict(e)
        d["seq"] = i
        d["boot_id"] = boot_id
        d["profile"] = profile
        out.append(d)
    return out


def build_attack_trace() -> list[dict]:
    """Vulnerable bootloader under every attack probe (A1..A6)."""
    trace: list[dict] = []
    seq = 1
    for o in run_attack_suite():
        stamped = _stamp(o.vulnerable.events, f"{o.probe_id}-vuln", "VULNERABLE", seq)
        trace.extend(stamped)
        seq += len(stamped)
    return trace


def build_hardened_trace() -> list[dict]:
    """Hardened bootloader under the same attack probes."""
    trace: list[dict] = []
    seq = 1
    for o in run_attack_suite():
        stamped = _stamp(o.hardened.events, f"{o.probe_id}-hardened", "HARDENED", seq)
        trace.extend(stamped)
        seq += len(stamped)
    return trace


def build_benign_trace() -> list[dict]:
    """Hardened bootloader on benign boot scenarios (must be alert-free)."""
    trace: list[dict] = []
    seq = 1
    for b, r, _ok in run_benign_suite():
        stamped = _stamp(r.events, f"{b.scenario_id}-benign", "HARDENED", seq)
        trace.extend(stamped)
        seq += len(stamped)
    return trace
