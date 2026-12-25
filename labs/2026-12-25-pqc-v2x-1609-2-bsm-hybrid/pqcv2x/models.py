"""IEEE 1609.2 / C-V2X BSM byte-budget models and adaptive PQC profile."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Literal

Criticality = Literal["ROUTINE", "SAFETY_EVENT", "INFRASTRUCTURE"]
CertMode = Literal["DIGEST_8", "IMPLICIT_CERT", "EXPLICIT_CERT"]

# Fixed protocol overheads (bytes) for an IEEE 1609.2 SignedData BSM.
BSM_CORE_BYTES = 120          # SAE J2735 BasicSafetyMessage Part I + minimal Part II
IEEE1609_HEADER_BYTES = 45    # version, psid, generationTime, expiryTime, 3DLocation, framing
HASHED_ID8_BYTES = 8          # signer = HashedId8 digest reference
EPOCH_TAG_BYTES = 4           # rolling pseudonym epoch tag (anti-linkability/revocation)
RLC_MAC_OVERHEAD_BYTES = 32   # L2/PDCP/RLC headers for sidelink PC5 TB sizing


@dataclass(frozen=True)
class SchemeProfile:
    name: str
    sig_bytes: int
    ee_pubkey_bytes: int
    explicit_cert_bytes: int
    implicit_cert_bytes: int
    verify_ms: float
    sign_ms: float
    quantum_safe_ca: bool
    quantum_safe_ee: bool
    notes: str


SCHEMES: Dict[str, SchemeProfile] = {
    "ECDSA-P256": SchemeProfile(
        name="ECDSA-P256",
        sig_bytes=64,
        ee_pubkey_bytes=33,
        explicit_cert_bytes=160,
        implicit_cert_bytes=92,
        verify_ms=0.80,
        sign_ms=0.45,
        quantum_safe_ca=False,
        quantum_safe_ee=False,
        notes="Classical IEEE 1609.2 baseline (~300 B total BSM with digest).",
    ),
    "FN-DSA-512": SchemeProfile(
        name="FN-DSA-512",
        sig_bytes=666,
        ee_pubkey_bytes=897,
        explicit_cert_bytes=1720,
        implicit_cert_bytes=1563,
        verify_ms=0.35,
        sign_ms=1.60,
        quantum_safe_ca=True,
        quantum_safe_ee=True,
        notes="NIST FN-DSA-512 (Falcon-512) pure PQC; fast verify, compact sig.",
    ),
    "HYBRID-CA-PQC": SchemeProfile(
        name="HYBRID-CA-PQC",
        sig_bytes=64,
        ee_pubkey_bytes=33,
        explicit_cert_bytes=1280,
        implicit_cert_bytes=1120,
        verify_ms=1.05,
        sign_ms=0.45,
        quantum_safe_ca=True,
        quantum_safe_ee=False,
        notes="CA signs with FN-DSA-512, EE uses ECDSA P-256 compressed VKI (Chen et al. 2026).",
    ),
    "HYBRID-FULL-MLDSA44": SchemeProfile(
        name="HYBRID-FULL-MLDSA44",
        sig_bytes=64 + 2420,
        ee_pubkey_bytes=33 + 1312,
        explicit_cert_bytes=4169,
        implicit_cert_bytes=3950,
        verify_ms=1.90,
        sign_ms=2.30,
        quantum_safe_ca=True,
        quantum_safe_ee=True,
        notes="ECDSA P-256 + ML-DSA-44 full hybrid; severe PC5 Mode 2 congestion.",
    ),
    "HYBRID-ADAPTIVE-FNDSA": SchemeProfile(
        name="HYBRID-ADAPTIVE-FNDSA",
        sig_bytes=64 + 666,
        ee_pubkey_bytes=33 + 897,
        explicit_cert_bytes=1850,
        implicit_cert_bytes=1620,
        verify_ms=1.15,
        sign_ms=2.05,
        quantum_safe_ca=True,
        quantum_safe_ee=True,
        notes=(
            "Criticality-gated adaptive hybrid: routine 10 Hz BSMs use compact "
            "ECDSA+HashedId8+epoch digest (with periodic cert cadence); safety-critical "
            "events and RSU infrastructure frames escalate to full ECDSA+FN-DSA-512 hybrid."
        ),
    ),
}


@dataclass(frozen=True)
class FrameSpec:
    scheme: str
    criticality: Criticality
    cert_mode: CertMode
    payload_bytes: int
    cert_bytes: int
    sig_bytes: int
    total_bytes: int
    quantum_safe_frame: bool
    uses_digest: bool


def compute_frame_size(
    scheme_name: str,
    cert_mode: CertMode = "DIGEST_8",
    criticality: Criticality = "ROUTINE",
    *,
    include_epoch_tag: bool = True,
) -> FrameSpec:
    """Compute IEEE 1609.2 SecuredMessage wire size (bytes)."""
    if scheme_name not in SCHEMES:
        raise KeyError(f"Unknown scheme: {scheme_name}")
    prof = SCHEMES[scheme_name]
    epoch_b = EPOCH_TAG_BYTES if include_epoch_tag else 0

    if scheme_name == "HYBRID-ADAPTIVE-FNDSA":
        if criticality == "ROUTINE":
            # Compact routine beacon: ECDSA P-256 + HashedId8 + epoch binding.
            # Every Kth beacon still broadcasts the hybrid CA cert digest/implicit cert.
            sig_b = SCHEMES["ECDSA-P256"].sig_bytes
            q_safe = False
        else:
            # Safety-critical event (EEBL, FCW, lane change) or RSU SPaT/MAP:
            # escalate to full hybrid ECDSA + FN-DSA-512.
            sig_b = prof.sig_bytes
            q_safe = True
    else:
        sig_b = prof.sig_bytes
        q_safe = prof.quantum_safe_ee

    if cert_mode == "DIGEST_8":
        cert_b = HASHED_ID8_BYTES + epoch_b
    elif cert_mode == "IMPLICIT_CERT":
        cert_b = prof.implicit_cert_bytes + epoch_b
    elif cert_mode == "EXPLICIT_CERT":
        cert_b = prof.explicit_cert_bytes + epoch_b
    else:
        raise ValueError(f"Unknown cert_mode: {cert_mode}")

    total = BSM_CORE_BYTES + IEEE1609_HEADER_BYTES + RLC_MAC_OVERHEAD_BYTES + sig_b + cert_b
    return FrameSpec(
        scheme=scheme_name,
        criticality=criticality,
        cert_mode=cert_mode,
        payload_bytes=BSM_CORE_BYTES,
        cert_bytes=cert_b,
        sig_bytes=sig_b,
        total_bytes=total,
        quantum_safe_frame=q_safe,
        uses_digest=(cert_mode == "DIGEST_8"),
    )


def average_bsm_bytes(
    scheme_name: str,
    *,
    cert_period_frames: int = 5,
    critical_event_ratio: float = 0.08,
    cert_mode_periodic: CertMode = "IMPLICIT_CERT",
) -> float:
    """Expected wire size per BSM across routine + periodic cert + critical events."""
    if cert_period_frames < 1:
        raise ValueError("cert_period_frames must be >= 1")
    if not (0.0 <= critical_event_ratio <= 1.0):
        raise ValueError("critical_event_ratio must be in [0, 1]")

    f_routine_digest = compute_frame_size(scheme_name, "DIGEST_8", "ROUTINE").total_bytes
    f_routine_cert = compute_frame_size(scheme_name, cert_mode_periodic, "ROUTINE").total_bytes
    f_crit_digest = compute_frame_size(scheme_name, "DIGEST_8", "SAFETY_EVENT").total_bytes

    p_cert = 1.0 / cert_period_frames
    routine_avg = (1.0 - p_cert) * f_routine_digest + p_cert * f_routine_cert
    return (1.0 - critical_event_ratio) * routine_avg + critical_event_ratio * f_crit_digest
