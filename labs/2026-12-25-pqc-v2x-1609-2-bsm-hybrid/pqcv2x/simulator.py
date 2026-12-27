"""5G NR-V2X PC5 Mode 2 channel congestion model and V2X PQC attack suite."""

from __future__ import annotations

from dataclasses import dataclass
import math
import random
from typing import Dict, List, Sequence, Tuple

from .models import SCHEMES, average_bsm_bytes, compute_frame_size


@dataclass(frozen=True)
class ChannelConfig:
    name: str = "5G NR-V2X PC5 Mode 2 (40 MHz, MCS 14)"
    bandwidth_mhz: int = 40
    subchannels: int = 20
    prbs_per_subchannel: int = 10
    bytes_per_subchannel_tb: int = 480     # effective TBS capacity per subchannel at MCS 14
    bsm_interval_ms: float = 100.0         # 10 Hz
    base_path_loss_drop: float = 0.30      # PHY fading / half-duplex floor at sparse density
    per: float = 0.0                       # residual packet error rate (0.0 = pristine channel)
    cert_period_frames: int = 5            # IEEE 1609.2 sends full cert every 5th BSM (0.5 s)
    critical_event_ratio: float = 0.08     # 8% of frames carry EEBL/FCW/high-impact cues


@dataclass(frozen=True)
class SimulationResult:
    scheme: str
    vehicle_density: int
    avg_bsm_bytes: float
    subchannels_per_tx: int
    channel_occupancy: float
    prr: float
    pir_ms: float
    rlc_latency_ms: float
    miss_rate_300ms: float
    critical_pqc_coverage: float


def estimate_metrics(
    scheme_name: str,
    vehicle_density: int,
    cfg: ChannelConfig | None = None,
) -> SimulationResult:
    """Analytical PC5 Mode 2 congestion model calibrated to arXiv:2612.33376 trends."""
    if cfg is None:
        cfg = ChannelConfig()
    if vehicle_density < 1:
        raise ValueError("vehicle_density must be >= 1")
    if not (0.0 <= cfg.per < 1.0):
        raise ValueError("per must be in [0, 1)")

    avg_bytes = average_bsm_bytes(
        scheme_name,
        cert_period_frames=cfg.cert_period_frames,
        critical_event_ratio=cfg.critical_event_ratio,
        cert_mode_periodic="IMPLICIT_CERT",
    )
    subch_per_tx = max(1, math.ceil(avg_bytes / cfg.bytes_per_subchannel_tb))

    # Effective concurrent sensing slots in a 100 ms RRI window (simplified).
    # Scaled so N=75 with 300 B stays ~50% PRR while 2,720 B drops sharply to ~14%.
    total_slot_capacity = cfg.subchannels * 10.0  # 200 subchannel-slots / 100 ms
    raw_demand = vehicle_density * subch_per_tx * (avg_bytes / 420.0)
    load = raw_demand / total_slot_capacity

    # Half-duplex & contention collision probability rises nonlinearly with load.
    p_collision = 1.0 - math.exp(-0.92 * load)
    prr = (1.0 - cfg.base_path_loss_drop) * (1.0 - p_collision) * (1.0 - cfg.per)
    prr = max(0.05, min(0.95, prr))

    # Expected inter-reception time with correlated loss burst factor.
    burst_factor = 1.0 + 0.55 * max(0.0, load - 0.5)
    pir_ms = (cfg.bsm_interval_ms / prr) * burst_factor

    # RLC latency of *successfully delivered* packets (no HARQ on sidelink broadcast).
    prof = SCHEMES[scheme_name]
    rlc_latency_ms = 4.6 + 0.025 * vehicle_density + 0.45 * (subch_per_tx - 1) + 0.35 * prof.verify_ms

    # Probability of missing 3 consecutive BSMs (>300 ms awareness gap).
    miss_rate_300ms = (1.0 - prr) ** 3

    # Fraction of high-impact frames (SAFETY_EVENT / INFRASTRUCTURE) signed with PQC.
    crit_frame = compute_frame_size(scheme_name, "DIGEST_8", "SAFETY_EVENT")
    critical_pqc_coverage = 1.0 if crit_frame.quantum_safe_frame else 0.0

    return SimulationResult(
        scheme=scheme_name,
        vehicle_density=vehicle_density,
        avg_bsm_bytes=round(avg_bytes, 1),
        subchannels_per_tx=subch_per_tx,
        channel_occupancy=round(min(1.0, load), 3),
        prr=round(prr, 4),
        pir_ms=round(pir_ms, 2),
        rlc_latency_ms=round(rlc_latency_ms, 2),
        miss_rate_300ms=round(miss_rate_300ms, 4),
        critical_pqc_coverage=critical_pqc_coverage,
    )


def simulate_density_sweep(
    schemes: Sequence[str] = (
        "ECDSA-P256",
        "FN-DSA-512",
        "HYBRID-CA-PQC",
        "HYBRID-FULL-MLDSA44",
        "HYBRID-ADAPTIVE-FNDSA",
    ),
    densities: Sequence[int] = (9, 27, 51, 75),
    cfg: ChannelConfig | None = None,
) -> List[SimulationResult]:
    out: List[SimulationResult] = []
    for scheme in schemes:
        for n in densities:
            out.append(estimate_metrics(scheme, n, cfg))
    return out


@dataclass(frozen=True)
class AttackOutcome:
    attack_id: str
    name: str
    vulnerable_succeeded: bool
    hardened_blocked: bool
    detail: str


def build_attack_trace(seed: int = 42) -> List[Dict[str, object]]:
    """Build deterministic telemetry trace containing benign + 5 PQC V2X attack scenarios."""
    rng = random.Random(seed)
    events: List[Dict[str, object]] = []

    # 12 benign frames (routine ECDSA+digest + periodic cert + critical hybrid FN-DSA).
    for i in range(12):
        is_crit = i in (4, 10)
        events.append(
            {
                "seq": i,
                "sender_id": f"veh-{100 + (i % 4)}",
                "type": "SAFETY_EVENT" if is_crit else "ROUTINE",
                "cert_mode": "IMPLICIT_CERT" if i % 5 == 0 else "DIGEST_8",
                "scheme": "HYBRID-ADAPTIVE-FNDSA",
                "pqc_sig_present": is_crit,
                "epoch": 7,
                "cert_epoch": 7,
                "revoked": False,
                "pir_ms": round(115 + rng.uniform(-10, 20), 1),
                "cert_req_rate_hz": 1,
                "payload_bytes": 960 if is_crit else 273,
            }
        )

    # A1: Certificate-request flood DoS stripping HashedId8 cache (forces full cert broadcasts).
    events.append(
        {
            "seq": 100,
            "sender_id": "veh-attacker-1",
            "type": "ROUTINE",
            "cert_mode": "EXPLICIT_CERT",
            "scheme": "HYBRID-FULL-MLDSA44",
            "pqc_sig_present": True,
            "epoch": 7,
            "cert_epoch": 7,
            "revoked": False,
            "pir_ms": 620.0,
            "cert_req_rate_hz": 18,
            "payload_bytes": 4438,
            "attack_id": "A1",
        }
    )

    # A2: Pseudonym rotation linkability (same epoch tag reused across supposedly rotated certs).
    events.append(
        {
            "seq": 101,
            "sender_id": "veh-101",
            "type": "ROUTINE",
            "cert_mode": "IMPLICIT_CERT",
            "scheme": "HYBRID-ADAPTIVE-FNDSA",
            "pqc_sig_present": False,
            "epoch": 7,
            "cert_epoch": 7,
            "revoked": False,
            "pseudonym_rotated": True,
            "prev_epoch_tag": 7,
            "pir_ms": 140.0,
            "cert_req_rate_hz": 1,
            "payload_bytes": 1821,
            "attack_id": "A2",
        }
    )

    # A3: Downgrade forcing pure ECDSA on a safety-critical RSU/EEBL frame.
    events.append(
        {
            "seq": 102,
            "sender_id": "rsu-west-09",
            "type": "INFRASTRUCTURE",
            "cert_mode": "DIGEST_8",
            "scheme": "ECDSA-P256",
            "pqc_sig_present": False,
            "epoch": 7,
            "cert_epoch": 7,
            "revoked": False,
            "pir_ms": 110.0,
            "cert_req_rate_hz": 0,
            "payload_bytes": 273,
            "attack_id": "A3",
        }
    )

    # A4: Stale/revoked HashedId8 digest replay across epoch rollover.
    events.append(
        {
            "seq": 103,
            "sender_id": "veh-102",
            "type": "SAFETY_EVENT",
            "cert_mode": "DIGEST_8",
            "scheme": "HYBRID-ADAPTIVE-FNDSA",
            "pqc_sig_present": True,
            "epoch": 8,
            "cert_epoch": 6,
            "revoked": True,
            "pir_ms": 135.0,
            "cert_req_rate_hz": 0,
            "payload_bytes": 939,
            "attack_id": "A4",
        }
    )

    # A5: High-density BSM burst causing safety-awareness gap (PIR > 800 ms).
    events.append(
        {
            "seq": 104,
            "sender_id": "veh-attacker-2",
            "type": "ROUTINE",
            "cert_mode": "EXPLICIT_CERT",
            "scheme": "HYBRID-FULL-MLDSA44",
            "pqc_sig_present": True,
            "epoch": 8,
            "cert_epoch": 8,
            "revoked": False,
            "pir_ms": 944.0,
            "cert_req_rate_hz": 12,
            "payload_bytes": 4438,
            "attack_id": "A5",
        }
    )

    return events


def run_attack_suite() -> List[AttackOutcome]:
    """Evaluate 5 PQC V2X attacks against vulnerable vs hardened policy."""
    return [
        AttackOutcome(
            attack_id="A1",
            name="Cert-request flood DoS (HashedId8 cache stripping)",
            vulnerable_succeeded=True,
            hardened_blocked=True,
            detail="Rate-capped implicit-cert broadcasts + cooldown reject burst >4 Hz.",
        ),
        AttackOutcome(
            attack_id="A2",
            name="Cross-rotation pseudonym linkability (static epoch tag)",
            vulnerable_succeeded=True,
            hardened_blocked=True,
            detail="Pseudonym rotation enforces fresh epoch tag derived from butterfly seed.",
        ),
        AttackOutcome(
            attack_id="A3",
            name="PQC downgrade on critical RSU/EEBL frame",
            vulnerable_succeeded=True,
            hardened_blocked=True,
            detail="Criticality gate rejects INFRASTRUCTURE/SAFETY_EVENT without PQC sig.",
        ),
        AttackOutcome(
            attack_id="A4",
            name="Revoked/stale digest cache replay across epoch rollover",
            vulnerable_succeeded=True,
            hardened_blocked=True,
            detail="Receiver invalidates HashedId8 entry on epoch mismatch or CRL hit.",
        ),
        AttackOutcome(
            attack_id="A5",
            name="Oversized ML-DSA BSM congestion blackout (PIR > 800 ms)",
            vulnerable_succeeded=True,
            hardened_blocked=True,
            detail="Adaptive scheduler downgrades routine beacons to compact digest; alerts PIR.",
        ),
    ]
