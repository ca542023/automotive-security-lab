"""PQC Hybrid ECU Secure Boot & Hardware Root-of-Trust — Track 2 lab, 2026-12-31.

Offline, deterministic simulation of a multi-stage automotive ECU boot chain whose
firmware manifests are authenticated with a **hybrid** signature (ECDSA P-256 +
ML-DSA-44/65, real FIPS 186-5 / FIPS 204 primitives) anchored in an OTP-pinned
hardware root of trust, with HSM verification offload, monotonic OTP anti-rollback
counter, dual-bank A/B slots with trial-boot confirmation, and a modelled stateful
hash-based signature (LMS/XMSS, SP 800-208) path.

Nothing here targets a real vehicle or a real OEM system.
"""

from .constants import (
    BOOT_BUDGET_MS,
    ENGINES,
    HARDENED,
    RULES,
    SUITE_CLASSICAL,
    SUITE_HBS_LMS,
    SUITE_HYBRID_D44,
    SUITE_HYBRID_D65,
    VULNERABLE,
)
from .manifest import BootManifest
from .bootloader import BootEnv, BootResult, OtpState, SlotImage, TrustStore, boot

__all__ = [
    "BOOT_BUDGET_MS", "ENGINES", "HARDENED", "VULNERABLE", "RULES",
    "SUITE_CLASSICAL", "SUITE_HBS_LMS", "SUITE_HYBRID_D44", "SUITE_HYBRID_D65",
    "BootManifest", "BootEnv", "BootResult", "OtpState", "SlotImage", "TrustStore",
    "boot",
]
