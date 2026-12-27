"""Parameter sweeps for the PQC hybrid V2X (IEEE 1609.2 / 5G NR-V2X PC5) lab.

Sweeps added 2026-12-27:
  1. density x channel bandwidth (subchannels 10/20/40 = 20/40/80 MHz)
  2. packet error rate (per = 0 .. 0.10) x density
  3. verification budget (verifications/s, critical-first queue) x density
  4. critical-event ratio (criticality threshold) x density x scheme
  5. CA / pseudonym certificate rotation period x density (PRR vs revocation latency)

Run:  python3 -m pqcv2x.sweep
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from .models import SCHEMES
from .simulator import ChannelConfig, estimate_metrics


# ---------------------------------------------------------------------------
# 1. Density x bandwidth
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class DensityBandwidthRow:
    scheme: str
    density: int
    subchannels: int
    bandwidth_mhz: int
    subchannels_per_tx: int
    channel_occupancy: float
    prr: float
    pir_ms: float
    critical_pqc_coverage: float


def sweep_density_bandwidth(
    schemes: Sequence[str] = ("ECDSA-P256", "FN-DSA-512", "HYBRID-ADAPTIVE-FNDSA", "HYBRID-FULL-MLDSA44"),
    densities: Sequence[int] = (9, 27, 51, 75),
    subchannel_counts: Sequence[int] = (10, 20, 40),
) -> list[DensityBandwidthRow]:
    rows: list[DensityBandwidthRow] = []
    for scheme in schemes:
        for sub in subchannel_counts:
            cfg = ChannelConfig(subchannels=sub)
            for n in densities:
                r = estimate_metrics(scheme, n, cfg)
                rows.append(DensityBandwidthRow(
                    scheme=scheme,
                    density=n,
                    subchannels=sub,
                    bandwidth_mhz=sub * 2,
                    subchannels_per_tx=r.subchannels_per_tx,
                    channel_occupancy=r.channel_occupancy,
                    prr=r.prr,
                    pir_ms=r.pir_ms,
                    critical_pqc_coverage=r.critical_pqc_coverage,
                ))
    return rows


# ---------------------------------------------------------------------------
# 2. Packet error rate
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class PacketErrorRateRow:
    scheme: str
    per: float
    density: int
    prr: float
    pir_ms: float
    miss_rate_300ms: float
    prr_ratio_vs_clean: float


def sweep_packet_error_rate(
    scheme: str = "HYBRID-ADAPTIVE-FNDSA",
    per_values: Sequence[float] = (0.0, 0.01, 0.05, 0.10),
    densities: Sequence[int] = (9, 27, 51, 75),
) -> list[PacketErrorRateRow]:
    rows: list[PacketErrorRateRow] = []
    clean: dict[int, float] = {}
    for n in densities:
        clean[n] = estimate_metrics(scheme, n, ChannelConfig()).prr
    for per in per_values:
        cfg = ChannelConfig(per=per)
        for n in densities:
            r = estimate_metrics(scheme, n, cfg)
            rows.append(PacketErrorRateRow(
                scheme=scheme,
                per=per,
                density=n,
                prr=r.prr,
                pir_ms=r.pir_ms,
                miss_rate_300ms=r.miss_rate_300ms,
                prr_ratio_vs_clean=round(r.prr / clean[n], 4),
            ))
    return rows


# ---------------------------------------------------------------------------
# 3. Verification budget (critical-first queue)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class VerifyBudgetRow:
    scheme: str
    density: int
    budget_hz: float
    arrivals_hz: float
    critical_demand_hz: float
    critical_pqc_coverage: float
    routine_accept_frac: float
    dropped_hz: float
    cpu_utilization: float


def sweep_verify_budget(
    budgets_hz: Sequence[float] = (50.0, 100.0, 200.0, 500.0),
    densities: Sequence[int] = (9, 27, 51, 75),
    schemes: Sequence[str] = ("HYBRID-ADAPTIVE-FNDSA", "HYBRID-FULL-MLDSA44"),
    critical_ratio: float = 0.08,
    bsm_interval_ms: float = 100.0,
) -> list[VerifyBudgetRow]:
    """Criticality-prioritised verification queue: critical frames are served first."""
    rows: list[VerifyBudgetRow] = []
    rate_hz = 1000.0 / bsm_interval_ms
    for scheme in schemes:
        verify_ms = SCHEMES[scheme].verify_ms
        for n in densities:
            arrivals = n * rate_hz
            critical_demand = arrivals * critical_ratio
            routine_demand = arrivals * (1.0 - critical_ratio)
            cpu_util = arrivals * verify_ms / 1000.0
            for budget in budgets_hz:
                crit_coverage = min(1.0, budget / critical_demand) if critical_demand > 0 else 1.0
                remaining = max(0.0, budget - critical_demand)
                routine_frac = min(1.0, remaining / routine_demand) if routine_demand > 0 else 1.0
                rows.append(VerifyBudgetRow(
                    scheme=scheme,
                    density=n,
                    budget_hz=budget,
                    arrivals_hz=round(arrivals, 2),
                    critical_demand_hz=round(critical_demand, 2),
                    critical_pqc_coverage=round(crit_coverage, 4),
                    routine_accept_frac=round(routine_frac, 4),
                    dropped_hz=round(max(0.0, arrivals - budget), 2),
                    cpu_utilization=round(cpu_util, 4),
                ))
    return rows


# ---------------------------------------------------------------------------
# 4. Critical-event ratio (criticality threshold)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CriticalityRatioRow:
    scheme: str
    critical_event_ratio: float
    density: int
    avg_bsm_bytes: float
    channel_occupancy: float
    prr: float
    pir_ms: float
    critical_pqc_coverage: float


def sweep_criticality_ratio(
    ratios: Sequence[float] = (0.02, 0.05, 0.08, 0.15, 0.30),
    densities: Sequence[int] = (51, 75),
    schemes: Sequence[str] = ("HYBRID-ADAPTIVE-FNDSA", "FN-DSA-512"),
) -> list[CriticalityRatioRow]:
    rows: list[CriticalityRatioRow] = []
    for scheme in schemes:
        for ratio in ratios:
            cfg = ChannelConfig(critical_event_ratio=ratio)
            for n in densities:
                r = estimate_metrics(scheme, n, cfg)
                rows.append(CriticalityRatioRow(
                    scheme=scheme,
                    critical_event_ratio=ratio,
                    density=n,
                    avg_bsm_bytes=r.avg_bsm_bytes,
                    channel_occupancy=r.channel_occupancy,
                    prr=r.prr,
                    pir_ms=r.pir_ms,
                    critical_pqc_coverage=r.critical_pqc_coverage,
                ))
    return rows


# ---------------------------------------------------------------------------
# 5. Certificate rotation period
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CertRotationRow:
    scheme: str
    period_frames: int
    cert_interval_ms: float
    density: int
    avg_bsm_bytes: float
    prr: float
    pir_ms: float
    revocation_latency_s: float


def sweep_cert_rotation(
    period_frames: Sequence[int] = (5, 10, 20, 50),
    densities: Sequence[int] = (51, 75),
    scheme: str = "HYBRID-ADAPTIVE-FNDSA",
    bsm_interval_ms: float = 100.0,
) -> list[CertRotationRow]:
    rows: list[CertRotationRow] = []
    for period in period_frames:
        cfg = ChannelConfig(cert_period_frames=period, bsm_interval_ms=bsm_interval_ms)
        interval_ms = period * bsm_interval_ms
        for n in densities:
            r = estimate_metrics(scheme, n, cfg)
            rows.append(CertRotationRow(
                scheme=scheme,
                period_frames=period,
                cert_interval_ms=interval_ms,
                density=n,
                avg_bsm_bytes=r.avg_bsm_bytes,
                prr=r.prr,
                pir_ms=r.pir_ms,
                revocation_latency_s=round(interval_ms / 1000.0, 2),
            ))
    return rows


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main() -> None:
    print("=== PQC hybrid V2X parameter sweeps ===\n")

    db = sweep_density_bandwidth()
    print(f"[1] Density x bandwidth: {len(db)} rows (subchannels 10/20/40 = 20/40/80 MHz)")
    for scheme in ("ECDSA-P256", "HYBRID-ADAPTIVE-FNDSA", "FN-DSA-512", "HYBRID-FULL-MLDSA44"):
        line = []
        for sub in (10, 20, 40):
            r = next(x for x in db if x.scheme == scheme and x.density == 75 and x.subchannels == sub)
            line.append(f"{r.bandwidth_mhz}MHz PRR={r.prr:.4f} PIR={r.pir_ms:.1f}ms")
        print(f"  {scheme:<22} N=75 | " + " | ".join(line))

    per = sweep_packet_error_rate()
    print(f"\n[2] Packet error rate: {len(per)} rows ({per[0].scheme})")
    for n in (9, 27, 51, 75):
        vals = [f"per={r.per:.2f}:PRR={r.prr:.4f}(ratio {r.prr_ratio_vs_clean:.4f})"
                for r in per if r.density == n]
        print(f"  N={n:<3} " + " | ".join(vals))

    vb = sweep_verify_budget()
    print(f"\n[3] Verification budget: {len(vb)} rows (critical-first queue, critical ratio 0.08)")
    for scheme in ("HYBRID-ADAPTIVE-FNDSA", "HYBRID-FULL-MLDSA44"):
        for n in (9, 27, 51, 75):
            vals = [f"B={r.budget_hz:.0f}:crit={r.critical_pqc_coverage:.4f},routine={r.routine_accept_frac:.4f}"
                    for r in vb if r.scheme == scheme and r.density == n]
            u = next(r.cpu_utilization for r in vb if r.scheme == scheme and r.density == n)
            print(f"  {scheme:<22} N={n:<3} cpu={u:.3f} | " + " | ".join(vals))

    cr = sweep_criticality_ratio()
    print(f"\n[4] Critical-event ratio: {len(cr)} rows")
    for scheme in ("HYBRID-ADAPTIVE-FNDSA", "FN-DSA-512"):
        for n in (51, 75):
            vals = [f"r={r.critical_event_ratio:.2f}:avg={r.avg_bsm_bytes:.1f}B,PRR={r.prr:.4f}"
                    for r in cr if r.scheme == scheme and r.density == n]
            print(f"  {scheme:<22} N={n:<3} " + " | ".join(vals))

    rot = sweep_cert_rotation()
    print(f"\n[5] Certificate rotation period: {len(rot)} rows ({rot[0].scheme})")
    for n in (51, 75):
        vals = [f"P={r.period_frames}:interval={r.cert_interval_ms:.0f}ms,avg={r.avg_bsm_bytes:.1f}B,"
                f"PRR={r.prr:.4f},rev={r.revocation_latency_s:.1f}s"
                for r in rot if r.density == n]
        print(f"  N={n:<3} " + " | ".join(vals))


if __name__ == "__main__":
    main()
