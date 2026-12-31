"""Constants, sizes, timing-engine profiles, reason codes and IDS rule catalogue.

Reference anchors (see README / paper §6):
  - NIST FIPS 204 (ML-DSA) Table 2 sizes: ML-DSA-44 pk 1312 / sig 2420, ML-DSA-65
    pk 1952 / sig 3309, ML-DSA-87 pk 2592 / sig 4627.
  - NIST FIPS 186-5 / SP 800-186: ECDSA P-256 raw public point 65 B, raw (r||s) sig 64 B.
  - NIST SP 800-208 + RFC 8554 (LMS/HSS) and RFC 8391 (XMSS): stateful hash-based
    signatures (modelled here — sizes from the RFC formulas, verification cost as a
    SHA-256 compression count, not executed).
  - NIST IR 8547 (final 2026-10-27) and the CSRC transition table (2026-12-30):
    ECDSA P-256 signing deprecated now / disallowed after 2027-12-31; quantum-vulnerable
    public-key algorithms deprecated after 2030, disallowed after 2035.
  - Timing anchors: Bos et al., "Post-Quantum Secure Boot on Vehicle Network Processors"
    (NXP S32G274A, 2022) — ECDSA-p256 verify 6.4 ms, Dilithium2 11.3 ms with SHA-256
    pre-hash over 128 KiB, Dilithium3 16.9 ms; Jungklass et al. (IAV, 2025) — AURIX
    TC397 ML-DSA-44 verify 12.3 ms core-local / 41.5 ms global memory; Kim et al.,
    JKIIT 2026 — AURIX TC375 ML-DSA-44 verify ~13.75 ms; TU Delft thesis 2026 — on a
    64 KiB image, firmware hashing dominates (52.8–58.4 ms SHAKE-256 software) over
    signature verification (2.59–44.77 ms).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

# ---------------------------------------------------------------------------
# Domain separation tags (hybrid signature = two independent domain-bound legs)
# ---------------------------------------------------------------------------
DOMAIN_MANIFEST = b"SB-PQC-MANIFEST-v1"
DOMAIN_SIG_ECDSA = b"SB-HYBRID-ECDSA-P256-v1"
DOMAIN_SIG_MLDSA = b"SB-HYBRID-MLDSA-v1"
DOMAIN_ROOT = b"SB-ROOT-KEY-v1"
DOMAIN_HBS = b"SB-HBS-OTS-v1"
DOMAIN_HBS_LEAF = b"SB-HBS-LEAF-v1"

# ---------------------------------------------------------------------------
# Signature suites (manifest `suite` field)
# ---------------------------------------------------------------------------
SUITE_CLASSICAL = 0x01      # ECDSA P-256 only  (legacy; downgrade target)
SUITE_HYBRID_D44 = 0x02     # ECDSA P-256 + ML-DSA-44 (AND-composed)
SUITE_HYBRID_D65 = 0x03     # ECDSA P-256 + ML-DSA-65 (AND-composed)
SUITE_HBS_LMS = 0x04        # stateful HBS path (LMS/XMSS modelled; toy OTS in A5)

SUITE_NAMES = {
    SUITE_CLASSICAL: "CLASSICAL_ECDSA_P256",
    SUITE_HYBRID_D44: "HYBRID_ECDSA_P256+ML-DSA-44",
    SUITE_HYBRID_D65: "HYBRID_ECDSA_P256+ML-DSA-65",
    SUITE_HBS_LMS: "HBS_LMS_XMSS_STATEFUL",
}

# OTP fuse: suites the hardened ROM accepts. CLASSICAL is deliberately absent.
OTP_ALLOWED_SUITES = frozenset({SUITE_HYBRID_D44, SUITE_HYBRID_D65, SUITE_HBS_LMS})
HYBRID_SUITES = frozenset({SUITE_HYBRID_D44, SUITE_HYBRID_D65})

# ---------------------------------------------------------------------------
# Byte sizes (FIPS 204 / FIPS 186-5 / RFC 8554 / RFC 8391)
# ---------------------------------------------------------------------------
ECDSA_P256_PUB_RAW = 65
ECDSA_P256_SIG_RAW = 64

MLDSA_PUB_BYTES = {"ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}
MLDSA_SIG_BYTES = {"ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627}
SUITE_TO_MLDSA = {
    SUITE_HYBRID_D44: "ML-DSA-44",
    SUITE_HYBRID_D65: "ML-DSA-65",
}

# Manifest header (canonical, little-endian, no padding): 60 bytes
MANIFEST_HEADER_FMT = "<BBHBB4sIHIII32s"
MANIFEST_HEADER_SIZE = struct.calcsize(MANIFEST_HEADER_FMT)  # 60

FLAG_FIELDS_BOUND = 0x01   # signer declares that target/hw/slot/image_size are covered

# Hardened pre-validation bounds
MAX_MANIFEST_BYTES = 8192   # 8 KiB (wolfBoot/SSE26-093 balanced-profile header: 8 kB)
MAX_SIG_RECORDS = 1
MAX_TRIAL_ATTEMPTS = 2
MAX_VERIFY_ATTEMPTS = 2     # hardened: at most one attempt per slot (active, fallback)
VULN_MAX_RETRIES = 6        # vulnerable bootloader retry loop (no fast-fail)

# Cold-boot latency budgets (see TU Delft 2026: 10 ms safety / 30 ms bus wake-up / 100 ms)
SAFETY_BUDGET_MS = 10.0
WAKEUP_BUDGET_MS = 30.0
BOOT_BUDGET_MS = 100.0

# ---------------------------------------------------------------------------
# Timing engines (pure-Python boot-latency MODEL, anchors cited above)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Engine:
    name: str
    sha256_mb_s: float          # SHA-256 streaming throughput (MB/s = 1e6 B/s)
    ecdsa_verify_ms: float      # ECDSA P-256 verify
    mldsa44_verify_ms: float    # ML-DSA-44 verify (pre-hashed manifest header)
    mldsa65_verify_ms: float    # ML-DSA-65 verify
    note: str = ""


ENGINES: dict[str, Engine] = {
    "SW_NOACCEL": Engine(
        "SW_NOACCEL", sha256_mb_s=12.0, ecdsa_verify_ms=6.4,
        mldsa44_verify_ms=41.5, mldsa65_verify_ms=62.0,
        note="AURIX TC397-class MCU, no PQC acceleration, globals in flash "
             "(Jungklass 2025: ML-DSA-44 41.5 ms global vs 12.3 ms core-local)",
    ),
    "HSM_SHA_ECC": Engine(
        "HSM_SHA_ECC", sha256_mb_s=220.0, ecdsa_verify_ms=2.0,
        mldsa44_verify_ms=12.3, mldsa65_verify_ms=18.5,
        note="HSM accelerates SHA-256 + ECC; ML-DSA runs in core-local software "
             "(TC397 12.3 ms; TC375 ~13.75 ms)",
    ),
    "HSM_PQC": Engine(
        "HSM_PQC", sha256_mb_s=220.0, ecdsa_verify_ms=2.0,
        mldsa44_verify_ms=11.3, mldsa65_verify_ms=16.9,
        note="S32G274A-class HSM Dilithium2-ph/3-ph; vendor figure includes 128 KiB "
             "SHA-256 pre-hash (Bos 2022)",
    ),
}
DEFAULT_ENGINE = "HSM_SHA_ECC"


def scaled_engine(base: Engine, factor: float, name: str | None = None) -> Engine:
    """Uniformly scale hash throughput and verify cost by an acceleration factor."""
    if factor <= 0:
        raise ValueError("factor must be > 0")
    return Engine(
        name or f"{base.name}x{factor:g}",
        sha256_mb_s=base.sha256_mb_s * factor,
        ecdsa_verify_ms=base.ecdsa_verify_ms / factor,
        mldsa44_verify_ms=base.mldsa44_verify_ms / factor,
        mldsa65_verify_ms=base.mldsa65_verify_ms / factor,
        note=f"uniform x{factor:g} acceleration over {base.name}",
    )


# ---------------------------------------------------------------------------
# Boot status / reason codes
# ---------------------------------------------------------------------------
STATUS_BOOT_OK = "BOOT_OK"
STATUS_SAFE_STATE = "SAFE_STATE"
STATUS_RECOVERY = "RECOVERY"

REASON_OK = "BOOT_OK"
REASON_ROOT_KEY_MISMATCH = "ROOT_KEY_MISMATCH"
REASON_SUITE_DOWNGRADE = "SUITE_DOWNGRADE_REJECTED"
REASON_PQC_SIG_MISSING = "PQC_SIG_MISSING"
REASON_MANIFEST_UNBOUND = "MANIFEST_UNBOUND"
REASON_MANIFEST_MALFORMED = "MANIFEST_MALFORMED"
REASON_MANIFEST_TOO_LARGE = "MANIFEST_TOO_LARGE"
REASON_TARGET_MISMATCH = "TARGET_MISMATCH"
REASON_MANIFEST_LENGTH_MISMATCH = "MANIFEST_LENGTH_MISMATCH"
REASON_IMAGE_DIGEST_MISMATCH = "IMAGE_DIGEST_MISMATCH"
REASON_CLASSICAL_SIG_INVALID = "CLASSICAL_SIG_INVALID"
REASON_PQC_SIG_INVALID = "PQC_SIG_INVALID"
REASON_HBS_SIG_INVALID = "HBS_SIG_INVALID"
REASON_ANTI_ROLLBACK = "ANTI_ROLLBACK_REJECTED"
REASON_HBS_INDEX_REUSED = "HBS_INDEX_REUSED"
REASON_FALLBACK_ROLLBACK = "FALLBACK_ROLLBACK_REJECTED"
REASON_TRIAL_EXHAUSTED = "TRIAL_EXHAUSTED"
REASON_TOCTOU = "TOCTOU_HASH_CHANGED"
REASON_SLOT_TABLE_TAMPERED = "SLOT_TABLE_TAMPERED"
REASON_BOOT_BUDGET = "BOOT_BUDGET_EXCEEDED"

# ---------------------------------------------------------------------------
# Gate checks (HARDENED profile enables all of them)
# ---------------------------------------------------------------------------
CHECKS: tuple[str, ...] = (
    "otp_root_pin",          # root key hash + key_id pinned in OTP/ROM
    "suite_policy",          # OTP fuse fixes the allowed suite set (no classical)
    "dual_signature",        # hybrid = AND(Ecdsa, ML-DSA); a missing PQC leg is fatal
    "manifest_binding",      # signed header covers target/hw/slot/size; flag must be set
    "image_length_bound",    # slot length == manifest.image_size; digest over full slot
    "anti_rollback",         # manifest svn >= OTP monotonic counter (not slot metadata)
    "classical_fast_fail",   # ECDSA pre-check first; failure skips the ML-DSA verify
    "prevalidation_bounds",  # manifest size cap, single signature record, bounded retries
    "hbs_index_monotonic",   # stateful HBS leaf index strictly increasing (OTP state)
    "fallback_floor",        # A/B fallback must satisfy the same rollback floor
    "toctou_rehash",         # re-hash after copy (hash-at-use) before hand-off
    "slot_table_auth",       # slot-table pointer authenticated against OTP hash
)


@dataclass(frozen=True)
class Profile:
    name: str
    enabled: frozenset[str]

    def has(self, check: str) -> bool:
        return check in self.enabled


HARDENED = Profile("HARDENED", frozenset(CHECKS))
VULNERABLE = Profile("VULNERABLE_LEGACY", frozenset())


def profile_without(*disabled: str, name: str | None = None) -> Profile:
    bad = set(disabled) - set(CHECKS)
    if bad:
        raise ValueError(f"Unknown check(s): {sorted(bad)}")
    label = name or ("DROP[" + ",".join(sorted(disabled)) + "]")
    return Profile(label, frozenset(CHECKS) - set(disabled))


def profile_with(**overrides: bool) -> Profile:
    bad = set(overrides) - set(CHECKS)
    if bad:
        raise ValueError(f"Unknown check(s): {sorted(bad)}")
    enabled = set(CHECKS)
    for k, v in overrides.items():
        enabled.add(k) if v else enabled.discard(k)
    return Profile("CUSTOM", frozenset(enabled))


# ---------------------------------------------------------------------------
# IDS rule catalogue (18 rules)
# ---------------------------------------------------------------------------
RULES: tuple[str, ...] = (
    "BOOT_SUITE_CLASSICAL_ACCEPTED",       # 1 boot OK with a non-PQC suite
    "BOOT_SUITE_DOWNGRADE_ATTEMPT",        # 2 suite outside OTP-allowed set presented
    "BOOT_PQC_LEG_MISSING",                # 3 hybrid boot without the ML-DSA leg
    "BOOT_MANIFEST_OVERSIZE",              # 4 manifest blob > 8 KiB cap
    "BOOT_SIG_RECORD_COUNT_ANOMALY",       # 5 signature-record count != 1
    "BOOT_MANIFEST_UNBOUND",               # 6 signed header did not cover binding fields
    "BOOT_TARGET_MISMATCH",                # 7 target tag / hw rev / slot mismatch
    "BOOT_IMAGE_LENGTH_MISMATCH",          # 8 slot bytes != declared image_size
    "BOOT_IMAGE_DIGEST_MISMATCH",          # 9 sha256(slot) != manifest digest
    "BOOT_ANTI_ROLLBACK_VIOLATION",        # 10 svn below the rollback floor
    "BOOT_FLOOR_FROM_WRITABLE_STATE",      # 11 floor read from slot metadata, not OTP
    "BOOT_HBS_INDEX_REUSE",                # 12 stateful HBS leaf index reused / rolled back
    "BOOT_FALLBACK_BELOW_FLOOR",           # 13 A/B fallback image below the floor
    "BOOT_TRIAL_ATTEMPTS_EXCEEDED",        # 14 trial-boot attempts above the bound
    "BOOT_BUDGET_EXCEEDED",                # 15 cold-boot latency over the budget
    "BOOT_VERIFY_RETRY_FLOOD",             # 16 >2 signature verifications in one boot
    "BOOT_TOCTOU_DIGEST_CHANGE",           # 17 image changed between verify and use
    "BOOT_UNSIGNED_PAYLOAD_EXECUTED",      # 18 boot OK with bytes beyond image_size
)
