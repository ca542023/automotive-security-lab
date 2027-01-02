"""Constants, reason codes, hardened-check catalogue and IDS rules for the
stateful Uptane-style OTA pipeline red-team lab (2027-01-02).

Reference anchors (see README / paper §6):
  - Uptane Standard for Design and Implementation 2.1.0 (2022; §4 Threat Model,
    §5.4.4 full verification, §5.4.4.5 Snapshot, §5.4.4.6 Targets).
  - Uptane Deployment Best Practices 2.1.0 — rollback protection via metadata
    version monotonicity + image release counter (§6.1).
  - Uptane threat catalogue: arbitrary software, rollback, mix-and-match, freeze,
    endless data, partial bundle installation; attacker may compromise the Director
    repository OR the Image repository (not both), and a Primary OR a Secondary ECU.
  - SwRI/UMTRI Vulnerability Assessment of the Uptane Reference Implementation
    (2018) — mix-and-match test left the Secondary unable to update (trusted
    metadata deletion functional freeze); Mahmood et al., Vehicular Communications
    2022 (systematic OTA security testing of the Uptane reference implementation —
    DoS/eavesdropping residual findings); Kirk et al., JLAMP 2022 (mutation-based
    formal testing of Uptane freeze model); Hagen et al., Computers & Security 2025
    (ProVerif formal verification of UniSUF); Boureanu et al., IEEE SMC 2023
    (formal verification of Uptane 2.0); Seo et al., NDSS VehicleSec 2023 & IEEE
    Access 2024 (UNECE R156 SUMS threat modelling and formal SUMS architecture).
  - UNECE Regulation No. 156 (software update management system, RxSWIN) and
    UNECE R155 / ISO/SAE 21434 for the TARA mapping.
  - 2025-2026 updater CVEs used as implementation anchors: SWUpdate CVE-2025-41259
    (TOCTOU signed-update script swap), SWUpdate CVE-2026-109399 (trusted embedded
    intermediate certificates → sibling-key signature bypass), RAUC CVE-2026-34155
    (plain-bundle >2 GiB integer overflow → signature covers only the first bytes),
    SWUpdate CVE-2026-28525 (multipart upload parser DoS).

Signatures in this offline simulator are key-id-bound HMAC-SHA256 tags (a symmetric
stand-in for offline Ed25519 keys); no real vehicle, OEM system or third-party
property is targeted.
"""

from __future__ import annotations

import hashlib

# ---------------------------------------------------------------------------
# Time base (fixed deterministic "now": 2027-01-02 12:00:00 UTC)
# ---------------------------------------------------------------------------
NOW = 1_798_891_200
DAY = 86_400
HOUR = 3_600

# ---------------------------------------------------------------------------
# Domain separation tags for canonical signing bytes
# ---------------------------------------------------------------------------
DOM_ROOT = "ota-root-v1"
DOM_TIMESTAMP = "ota-timestamp-v1"
DOM_SNAPSHOT = "ota-snapshot-v1"
DOM_TARGETS = "ota-targets-v1"
DOM_TIME = "ota-time-v1"
DOM_META_FILE = "ota-meta-file-v1"

# ---------------------------------------------------------------------------
# Limits / policy knobs
# ---------------------------------------------------------------------------
TARGET_TTL = 90 * DAY             # normal metadata validity window
ROOT_TTL = 3650 * DAY             # long-lived root
MAX_IMAGE_BYTES = 4 * 1024 * 1024  # 4 MiB firmware cap (hardened)
ECU_STORAGE_CAP = 16 * 1024 * 1024  # 16 MiB staging/storage budget
STREAM_SIM_LIMIT = 64 * 1024 * 1024  # virtual ceiling for unbounded stream sim
DEFAULT_IMAGE_BYTES = 4096
CHUNK = 64 * 1024

MAX_TIMESERVER_SKEW = 300         # seconds of tolerated backward clock drift
MAX_TIMESERVER_AHEAD = 7 * DAY    # seconds of tolerated forward clock drift

# ---------------------------------------------------------------------------
# ECU identity defaults
# ---------------------------------------------------------------------------
ECU_HW_ID = "BRAKE-01"
ECU_HW_TYPE = "BRAKE"
ECU_FILENAME = "ecu-brake.img"
SEC_HW_ID = "BRAKE-02"
SEC_HW_TYPE = "BRAKE"
SEC_FILENAME = "ecu-brake-sec.img"

# ---------------------------------------------------------------------------
# Hardened verification checks (HARDENED profile enforces all 12)
# ---------------------------------------------------------------------------
CHECKS: tuple[str, ...] = (
    "timeserver_binding",     # signed timeserver time + no backward rollback
    "signature_threshold",    # threshold distinct keys per role (image targets k=2)
    "root_pin_rotation",      # root pinned at provisioning, dual-signed rotation
    "freshness_expiry",       # expiry > verified time for every metadata role
    "metadata_monotonic",     # per-role version >= trusted (no replay)
    "snapshot_consistency",   # timestamp->snapshot->targets hash/version chain
    "cross_repo_match",       # Director Targets == Image Targets for the image
    "release_rollback_floor", # image release counter >= installed release
    "hardware_binding",       # hw_id and hw_type pinned in ECU (primary+secondary)
    "download_cap",           # declared length cap + stop on endless stream
    "image_digest",           # sha256(image) == targets digest (enforced in both)
    "atomic_ab",              # A/B stage-then-swap, health fallback, floor
)


class Profile:
    """Verification profile: the set of checks that abort on failure."""

    __slots__ = ("name", "enforced")

    def __init__(self, name: str, enforced) -> None:
        self.name = name
        self.enforced = frozenset(enforced)

    def has(self, check: str) -> bool:
        return check in self.enforced

    def __repr__(self) -> str:  # pragma: no cover - debug helper
        return f"Profile({self.name!r}, n={len(self.enforced)})"

    def __eq__(self, other) -> bool:
        return isinstance(other, Profile) and self.name == other.name and self.enforced == other.enforced

    def __hash__(self) -> int:
        return hash((self.name, self.enforced))


HARDENED = Profile("HARDENED", CHECKS)
VULNERABLE = Profile("VULNERABLE_LEGACY", ("image_digest",))


def profile_without(*disabled: str, name: str | None = None) -> Profile:
    bad = set(disabled) - set(CHECKS)
    if bad:
        raise ValueError(f"Unknown check(s): {sorted(bad)}")
    label = name or ("DROP[" + ",".join(sorted(disabled)) + "]")
    return Profile(label, frozenset(HARDENED.enforced - set(disabled)))


def profile_with(*extra: str) -> Profile:
    bad = set(extra) - set(CHECKS)
    if bad:
        raise ValueError(f"Unknown check(s): {sorted(bad)}")
    return Profile("LEGACY_PLUS[" + ",".join(sorted(extra)) + "]", frozenset(VULNERABLE.enforced | set(extra)))


# ---------------------------------------------------------------------------
# Reason codes
# ---------------------------------------------------------------------------
REASON_OK = "UPDATE_OK"

# timeserver
TIME_SIGNATURE_INVALID = "TIME_SIGNATURE_INVALID"
TIME_ROLLBACK = "TIME_ROLLBACK"
TIME_FUTURE = "TIME_FUTURE"
TIMESERVER_REJECTED = "TIMESERVER_REJECTED"

# root
ROOT_VERSION_ROLLBACK = "ROOT_VERSION_ROLLBACK"
ROOT_ANCHOR_MISMATCH = "ROOT_ANCHOR_MISMATCH"
ROOT_EQUIVOCATION = "ROOT_EQUIVOCATION"
ROOT_ROTATION_INCOMPLETE = "ROOT_ROTATION_INCOMPLETE"
ROOT_EXPIRED = "ROOT_EXPIRED"
ROOT_SIG_INSUFFICIENT = "ROOT_SIG_INSUFFICIENT"

# timestamp
TIMESTAMP_ROLLBACK = "TIMESTAMP_ROLLBACK"
TIMESTAMP_SIG_INSUFFICIENT = "TIMESTAMP_SIG_INSUFFICIENT"
TIMESTAMP_EXPIRED = "TIMESTAMP_EXPIRED"

# snapshot
SNAPSHOT_ROLLBACK = "SNAPSHOT_ROLLBACK"
SNAPSHOT_SIG_INSUFFICIENT = "SNAPSHOT_SIG_INSUFFICIENT"
SNAPSHOT_EXPIRED = "SNAPSHOT_EXPIRED"
SNAPSHOT_REF_MISMATCH = "SNAPSHOT_REF_MISMATCH"
SNAPSHOT_ROLE_DROP = "SNAPSHOT_ROLE_DROP"
SNAPSHOT_TARGETS_ROLLBACK = "SNAPSHOT_TARGETS_ROLLBACK"

# targets
TARGETS_ROLLBACK = "TARGETS_ROLLBACK"
TARGETS_SIG_INSUFFICIENT = "TARGETS_SIG_INSUFFICIENT"
TARGETS_EXPIRED = "TARGETS_EXPIRED"
TARGETS_REF_MISMATCH = "TARGETS_REF_MISMATCH"

# cross repository
DIRECTOR_IMAGE_TARGET_MISSING = "DIRECTOR_IMAGE_TARGET_MISSING"
DIRECTOR_IMAGE_HASH_MISMATCH = "DIRECTOR_IMAGE_HASH_MISMATCH"
DIRECTOR_IMAGE_LENGTH_MISMATCH = "DIRECTOR_IMAGE_LENGTH_MISMATCH"
DIRECTOR_IMAGE_CUSTOM_MISMATCH = "DIRECTOR_IMAGE_CUSTOM_MISMATCH"

# ECU bindings
HW_ID_MISMATCH = "HW_ID_MISMATCH"
HW_TYPE_MISMATCH = "HW_TYPE_MISMATCH"
NO_TARGET = "NO_TARGET"

# rollback / download / install
RELEASE_COUNTER_ROLLBACK = "RELEASE_COUNTER_ROLLBACK"
STREAM_MISSING = "STREAM_MISSING"
IMAGE_OVERSIZE = "IMAGE_OVERSIZE"
STREAM_CAP_EXCEEDED = "STREAM_CAP_EXCEEDED"
STREAM_TRUNCATED = "STREAM_TRUNCATED"
IMAGE_DIGEST_MISMATCH = "IMAGE_DIGEST_MISMATCH"
STORAGE_EXHAUSTED = "STORAGE_EXHAUSTED"
HEALTH_ROLLED_BACK = "HEALTH_ROLLED_BACK"
HEALTH_FAIL_NO_ROLLBACK = "HEALTH_FAIL_NO_ROLLBACK"

# ---------------------------------------------------------------------------
# Attack surfaces (6 modelled vulnerabilities)
# ---------------------------------------------------------------------------
VULN_ARBITRARY_SOFTWARE = "V1_ARBITRARY_SOFTWARE"
VULN_MIX_AND_MATCH = "V2_MIX_AND_MATCH"
VULN_ROLLBACK = "V3_ROLLBACK"
VULN_FREEZE = "V4_FREEZE"
VULN_ENDLESS_DATA = "V5_ENDLESS_DATA"
VULN_HARDWARE_CONFUSION = "V6_HARDWARE_CONFUSION"

ALL_VULNS: tuple[str, ...] = (
    VULN_ARBITRARY_SOFTWARE,
    VULN_MIX_AND_MATCH,
    VULN_ROLLBACK,
    VULN_FREEZE,
    VULN_ENDLESS_DATA,
    VULN_HARDWARE_CONFUSION,
)

VULN_SHORT = {
    VULN_ARBITRARY_SOFTWARE: "V1",
    VULN_MIX_AND_MATCH: "V2",
    VULN_ROLLBACK: "V3",
    VULN_FREEZE: "V4",
    VULN_ENDLESS_DATA: "V5",
    VULN_HARDWARE_CONFUSION: "V6",
}

# Shadow-violated check -> attack surface (used by the fuzzer to attribute finds)
CHECK_TO_VULN = {
    "cross_repo_match": VULN_ARBITRARY_SOFTWARE,
    "snapshot_consistency": VULN_MIX_AND_MATCH,
    "metadata_monotonic": VULN_ROLLBACK,
    "release_rollback_floor": VULN_ROLLBACK,
    "freshness_expiry": VULN_FREEZE,
    "timeserver_binding": VULN_FREEZE,
    "download_cap": VULN_ENDLESS_DATA,
    "hardware_binding": VULN_HARDWARE_CONFUSION,
}

# ---------------------------------------------------------------------------
# IDS rule catalogue (22 rules)
# ---------------------------------------------------------------------------
RULES: tuple[str, ...] = (
    "OTA_TIME_SIGNATURE_INVALID",        # 1
    "OTA_TIME_ROLLBACK",                 # 2
    "OTA_ROOT_VERSION_ROLLBACK",         # 3
    "OTA_ROOT_ANCHOR_MISMATCH",          # 4
    "OTA_ROOT_ROTATION_INCOMPLETE",      # 5
    "OTA_SIGNATURE_SHORTFALL",           # 6
    "OTA_TIMESTAMP_VERSION_ROLLBACK",    # 7
    "OTA_SNAPSHOT_VERSION_ROLLBACK",     # 8
    "OTA_TARGETS_VERSION_ROLLBACK",      # 9
    "OTA_METADATA_EXPIRED",              # 10
    "OTA_SNAPSHOT_REF_MISMATCH",         # 11
    "OTA_TARGETS_REF_MISMATCH",          # 12
    "OTA_SNAPSHOT_ROLE_DROP",            # 13
    "OTA_DIRECTOR_IMAGE_MISMATCH",       # 14
    "OTA_HW_ID_MISMATCH",                # 15
    "OTA_HW_TYPE_MISMATCH",              # 16
    "OTA_RELEASE_COUNTER_ROLLBACK",      # 17
    "OTA_IMAGE_OVERSIZE",                # 18
    "OTA_STREAM_CAP_EXCEEDED",           # 19
    "OTA_IMAGE_DIGEST_MISMATCH",         # 20
    "OTA_STORAGE_EXHAUSTED",             # 21
    "OTA_INSTALLED_WITH_VIOLATION",      # 22
)

RULE_SEVERITY = {
    "OTA_TIME_SIGNATURE_INVALID": "high",
    "OTA_TIME_ROLLBACK": "high",
    "OTA_ROOT_VERSION_ROLLBACK": "high",
    "OTA_ROOT_ANCHOR_MISMATCH": "critical",
    "OTA_ROOT_ROTATION_INCOMPLETE": "critical",
    "OTA_SIGNATURE_SHORTFALL": "critical",
    "OTA_TIMESTAMP_VERSION_ROLLBACK": "critical",
    "OTA_SNAPSHOT_VERSION_ROLLBACK": "critical",
    "OTA_TARGETS_VERSION_ROLLBACK": "critical",
    "OTA_METADATA_EXPIRED": "high",
    "OTA_SNAPSHOT_REF_MISMATCH": "critical",
    "OTA_TARGETS_REF_MISMATCH": "critical",
    "OTA_SNAPSHOT_ROLE_DROP": "critical",
    "OTA_DIRECTOR_IMAGE_MISMATCH": "critical",
    "OTA_HW_ID_MISMATCH": "critical",
    "OTA_HW_TYPE_MISMATCH": "critical",
    "OTA_RELEASE_COUNTER_ROLLBACK": "critical",
    "OTA_IMAGE_OVERSIZE": "high",
    "OTA_STREAM_CAP_EXCEEDED": "high",
    "OTA_IMAGE_DIGEST_MISMATCH": "critical",
    "OTA_STORAGE_EXHAUSTED": "critical",
    "OTA_INSTALLED_WITH_VIOLATION": "critical",
}


def derive_secret(label: str, n: int = 32) -> bytes:
    """Deterministic key material for the offline simulator."""
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"OTA-REDTEAM:{label}:{i}".encode()).digest()
        i += 1
    return out[:n]
