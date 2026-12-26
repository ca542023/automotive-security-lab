"""Threshold sweeps and gate latency micro-benchmark."""

from __future__ import annotations

import statistics
import time
from dataclasses import replace
from .gate import analyze, evaluate
from .models import HARDENED, Thresholds
from .runner import evaluate_all_attacks, evaluate_all_benign
from .scenes import build_attack_scenarios, build_benign_scenarios

REASON_TO_CHECK = {
    "SENSOR_TEMPORAL_SKEW": "temporal_sync",
    "SENSOR_STALE_FRAME": "temporal_sync",
    "SENSOR_SEQ_REPLAY": "temporal_sync",
    "PTP_UNSYNCED": "temporal_sync",
    "SENSOR_BLACKOUT": "sensor_health",
    "PHANTOM_FREESPACE_RAY": "free_space",
    "PHANTOM_THIRD_MODALITY_ABSENT": "third_modality",
    "PHANTOM_UNSUPPORTED_TARGET": "support_gate",
    "TRACK_GEOMETRY_MISMATCH": "geometry_consistency",
    "EGO_MOTION_CONTRADICTION": "ego_motion",
    "TARGET_LANE_OCCUPIED": "lane_occupancy",
    "TRAJECTORY_ENVELOPE": "trajectory_envelope",
    "TTC_OVERRIDE": "ttc_override",
}


def _row(label: float, th: Thresholds) -> dict:
    attacks = evaluate_all_attacks(HARDENED, thresholds=th)
    benign = evaluate_all_benign(HARDENED, thresholds=th)
    blocked = sum(1 for a in attacks if not a.succeeded)
    reasons = {REASON_TO_CHECK.get(a.reason, a.reason) for a in attacks if not a.succeeded}
    return {
        "value": label,
        "attacks_blocked": blocked,
        "benign_ok": sum(1 for b in benign if b.ok),
        "layers": sorted(reasons),
    }


def sweep_skew_ms(values=(5, 10, 20, 30, 50, 100)) -> list[dict]:
    return [{"threshold_ms": v, **_row(v, replace(Thresholds(), max_skew_ms=float(v)))} for v in values]


def sweep_lidar_floor(values=(100, 300, 500, 1000, 2000)) -> list[dict]:
    return [{"threshold_pts": v, **_row(v, replace(Thresholds(), min_lidar_fov_points=int(v)))} for v in values]


def sweep_ttc_s(values=(0.8, 1.0, 1.5, 2.0, 3.0)) -> list[dict]:
    return [{"threshold_s": v, **_row(v, replace(Thresholds(), ttc_override_s=float(v)))} for v in values]


def sweep_lane_occ_window(pairs=((10, 5), (20, 10), (30, 15), (45, 20), (60, 30))) -> list[dict]:
    rows = []
    for front, rear in pairs:
        th = replace(Thresholds(), lane_occ_front_m=float(front), lane_occ_rear_m=float(rear))
        rows.append({"front_m": front, "rear_m": rear, **_row((front, rear), th)})
    return rows


def sweep_free_space_rays(values=(0, 1, 5, 10, 20)) -> list[dict]:
    return [{"threshold_rays": v, **_row(v, replace(Thresholds(), max_free_space_rays=int(v)))} for v in values]


def sweep_lat_accel(values=(1.0, 1.5, 2.5, 5.0)) -> list[dict]:
    return [{"threshold_mps2": v, **_row(v, replace(Thresholds(), max_lat_accel_mps2=float(v)))} for v in values]


def percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((p / 100.0) * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


def benchmark_latency(n: int = 2000, repeats: int = 3, scenario_index: int = 3) -> list[dict]:
    """Pure-Python gate evaluation latency over a benign snapshot (HARDENED profile).

    Measures the complete gate call: raw-detection evidence build + all 10 checks.
    """
    benign = build_benign_scenarios()
    sc = benign[scenario_index]
    runs: list[dict] = []
    for r in range(repeats):
        samples: list[float] = []
        t0 = time.perf_counter()
        for _ in range(n):
            ts = time.perf_counter()
            evaluate(sc.snapshot, sc.proposal, HARDENED)
            samples.append((time.perf_counter() - ts) * 1e6)
        elapsed = (time.perf_counter() - t0) * 1e6
        samples.sort()
        runs.append({
            "run": r + 1,
            "n": n,
            "mean_us": round(statistics.fmean(samples), 2),
            "p50_us": round(percentile(samples, 50), 2),
            "p95_us": round(percentile(samples, 95), 2),
            "p99_us": round(percentile(samples, 99), 2),
            "max_us": round(samples[-1], 2),
            "total_ms": round(elapsed / 1000.0, 1),
        })
    return runs
