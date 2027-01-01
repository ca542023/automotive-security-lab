"""Parameter sweeps and latency micro-benchmarks for the VAG lab."""

from __future__ import annotations

import statistics
import time
from typing import Any

from .gate import evaluate
from .models import HARDENED, hardened_with
from .runner import evaluate_all_attacks, evaluate_all_benign
from .scenes import build_attack_scenarios, build_benign_scenarios


def _sweep(key: str, values, **extra_fixed) -> list[dict[str, Any]]:
    attacks = build_attack_scenarios()
    benign = build_benign_scenarios()
    rows: list[dict[str, Any]] = []
    for v in values:
        kw = {key: v, **extra_fixed}
        prof = hardened_with(**kw)
        att = evaluate_all_attacks(prof, attacks)
        ben = evaluate_all_benign(prof, benign)
        rows.append({
            "value": v,
            "attacks_blocked": sum(1 for r in att if not r.succeeded),
            "benign_ok": sum(1 for r in ben if r.ok),
            "attacks_unblocked": [r.attack_id for r in att if r.succeeded],
            "benign_fail": [r.scenario_id for r in ben if not r.ok],
        })
    return rows


def sweep_ultrasonic_ratio(values=(0.03, 0.06, 0.10, 0.12, 0.15, 0.20, 0.30, 0.46)):
    """Both the ultrasonic-band and the demodulation bounds are moved together."""
    return _sweep("max_ultrasonic_ratio", values, max_demod_ratio=max(values))


def sweep_mic_dominance_db(values=(6, 10, 14, 18, 22, 26, 30, 32)):
    """Active-mic floor relaxed to 1 so the dominance bound itself is located."""
    return _sweep("max_mic_dominance_db", values, min_active_mics=1)


def sweep_active_mics(values=(1, 2, 3, 4, 5, 6)):
    """Dominance bound relaxed to 40 dB so the active-mic floor itself is located."""
    return _sweep("min_active_mics", values, max_mic_dominance_db=40.0)


def sweep_tdoa_error_us(values=(10, 20, 35, 100, 500, 1500, 2971, 3000)):
    return _sweep("max_tdoa_error_us", values)


def sweep_liveness_score(values=(0.30, 0.45, 0.55, 0.65, 0.70, 0.80, 0.90)):
    """Companion replay bounds relaxed so the liveness boundary itself is located."""
    return _sweep("min_liveness_score", values, max_replay_rolloff_db=25.0,
                  max_phase_distortion=0.50)


def sweep_voiceprint_score(values=(0.20, 0.32, 0.40, 0.60, 0.70, 0.80, 0.88)):
    return _sweep("min_voiceprint_score", values)


def sweep_piggyback_residual(values=(0.10, 0.20, 0.30, 0.40, 0.50, 0.64, 0.70)):
    """Source-count bound relaxed to 2 so the residual-energy bound itself is located."""
    return _sweep("max_piggyback_residual", values, max_source_count=2)


def sweep_source_count(values=(1, 2, 3, 4)):
    """Residual bound relaxed so the concurrent-source bound itself is located."""
    return _sweep("max_source_count", values, max_piggyback_residual=1.0)


def sweep_envelope_age_ms(values=(500, 1000, 1500, 3000, 4500, 6000)):
    return _sweep("max_envelope_age_ms", values)


def _pct(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(q * (len(sorted_vals) - 1)))
    return sorted_vals[idx]


def benchmark_latency(n: int = 2000, repeats: int = 3) -> list[dict[str, Any]]:
    """Full HARDENED gate evaluation latency on a benign driver command (pure Python)."""
    benign = build_benign_scenarios()
    snapshot = benign[0].snapshot
    rows: list[dict[str, Any]] = []
    for run in range(1, repeats + 1):
        samples: list[float] = []
        for _ in range(n):
            t0 = time.perf_counter()
            evaluate(HARDENED, snapshot)
            samples.append((time.perf_counter() - t0) * 1e6)
        samples.sort()
        rows.append({
            "run": run, "n": n,
            "mean_us": round(statistics.fmean(samples), 2),
            "p50_us": round(_pct(samples, 0.50), 2),
            "p95_us": round(_pct(samples, 0.95), 2),
            "p99_us": round(_pct(samples, 0.99), 2),
            "max_us": round(samples[-1], 2),
        })
    return rows


def run_all_sweeps() -> dict[str, list[dict[str, Any]]]:
    return {
        "ultrasonic_ratio": sweep_ultrasonic_ratio(),
        "mic_dominance_db": sweep_mic_dominance_db(),
        "active_mics": sweep_active_mics(),
        "tdoa_error_us": sweep_tdoa_error_us(),
        "liveness_score": sweep_liveness_score(),
        "voiceprint_score": sweep_voiceprint_score(),
        "piggyback_residual": sweep_piggyback_residual(),
        "source_count": sweep_source_count(),
        "envelope_age_ms": sweep_envelope_age_ms(),
    }
