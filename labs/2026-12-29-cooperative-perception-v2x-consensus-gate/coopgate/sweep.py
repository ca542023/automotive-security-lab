"""Threshold sweeps and gate latency micro-benchmark for the CVX-CG lab."""

from __future__ import annotations

import statistics
import time
from dataclasses import replace

from .models import HARDENED, Thresholds
from .runner import evaluate_all_attacks, evaluate_all_benign
from .scenes import build_attack_scenarios, build_benign_scenarios

REASON_TO_CHECK = {
    "COOP_BAD_SIGNATURE": "auth_integrity",
    "COOP_STALE_OR_REPLAY": "temporal_integrity",
    "PHANTOM_NO_LOCAL_SUPPORT": "local_support",
    "COOP_SOURCE_COLLUSION": "independence",
    "COOP_UNCONFIRMED_HAZARD": "consensus_support",
    "COOP_TRAJECTORY_ENVELOPE": "action_envelope",
    "COOP_TARGET_LANE_OCCUPIED": "action_envelope",
    "COOP_PHANTOM_BRAKE": "phantom_brake_guard",
    "COOP_TTC_OVERRIDE": "ttc_override",
}


def _row(label, th: Thresholds) -> dict:
    attacks = evaluate_all_attacks(HARDENED, thresholds=th)
    benign = evaluate_all_benign(HARDENED, thresholds=th)
    blocked = sum(1 for a in attacks if not a.succeeded)
    layers = {REASON_TO_CHECK.get(a.reason, a.reason) for a in attacks if not a.succeeded}
    return {
        "value": label,
        "attacks_blocked": blocked,
        "benign_ok": sum(1 for b in benign if b.ok),
        "layers": sorted(layers),
    }


def sweep_msg_age(values=(50, 100, 150, 300, 500)) -> list[dict]:
    return [{"threshold_ms": v, **_row(v, replace(Thresholds(), max_msg_age_ms=float(v)))} for v in values]


def sweep_source_separation(values=(0.2, 0.4, 0.5, 1.0, 4.0, 8.0, 12.0)) -> list[dict]:
    return [
        {"threshold_m": v, **_row(v, replace(Thresholds(), min_source_separation_m=float(v)))}
        for v in values
    ]


def sweep_pose_disagreement_y(values=(0.2, 0.5, 1.0, 1.5, 2.5)) -> list[dict]:
    return [
        {"threshold_m": v, **_row(v, replace(Thresholds(), max_pose_disagreement_y_m=float(v)))}
        for v in values
    ]


def sweep_ttc_override(values=(0.8, 1.0, 1.2, 1.5, 2.0, 3.0)) -> list[dict]:
    return [{"threshold_s": v, **_row(v, replace(Thresholds(), ttc_override_s=float(v)))} for v in values]


def sweep_rsu_reputation(values=(0.5, 0.7, 0.8, 0.85, 0.9, 1.0)) -> list[dict]:
    return [
        {"threshold": v, **_row(v, replace(Thresholds(), min_rsu_reputation=float(v)))}
        for v in values
    ]


def sweep_consensus_sources(values=(1, 2, 3)) -> list[dict]:
    return [
        {"sources": v, **_row(v, replace(Thresholds(), min_consensus_sources=int(v)))}
        for v in values
    ]


def sweep_local_range(values=(40, 60, 80, 100, 120)) -> list[dict]:
    return [
        {"range_m": v, **_row(v, replace(Thresholds(), local_sensor_range_m=float(v)))}
        for v in values
    ]


def percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((p / 100.0) * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


def benchmark_latency(n: int = 2000, repeats: int = 3, scenario_index: int = 5) -> list[dict]:
    """Pure-Python full gate latency (evidence re-derivation + all checks) on a benign CPM scene."""
    benign = build_benign_scenarios()
    sc = benign[scenario_index]
    runs: list[dict] = []
    for r in range(repeats):
        samples: list[float] = []
        t0 = time.perf_counter()
        for _ in range(n):
            ts = time.perf_counter()
            from .gate import evaluate  # local import keeps module import graph flat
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
