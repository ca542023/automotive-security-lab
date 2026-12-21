"""Parameter sweeps for Track 1 AI Agent Vehicle-Control Gateway."""

from __future__ import annotations

import statistics
import time
from dataclasses import dataclass, replace

from . import constants as C
from .agent import Proposal
from .gateway import HARDENED
from .sim import World


@dataclass(frozen=True)
class RateSweepRow:
    rate_capacity: int
    circuit_breaker_denials: int
    allowed: int
    rate_denied: int
    breaker_denied: int
    elapsed_ms: float


@dataclass(frozen=True)
class LatencySweepRow:
    n_proposals: int
    mean_us: float
    p50_us: float
    p95_us: float
    p99_us: float


def _pick_read_tool() -> C.ToolSpec:
    return C.PINNED_TOOLS["set_climate"]


def sweep_rate_budget(
    capacities: tuple[int, ...] = (4, 8, 16),
    breaker_thresholds: tuple[int, ...] = (4, 8, 16, 32),
    flood_size: int = 200,
) -> list[RateSweepRow]:
    spec = _pick_read_tool()
    rows: list[RateSweepRow] = []
    for cap in capacities:
        for cb in breaker_thresholds:
            cfg = replace(
                HARDENED,
                rate_capacity=cap,
                circuit_breaker_denials=cb,
                max_actions_per_request=flood_size,
            )
            w = World(config=cfg)
            w.set_vehicle(0.0, "P")
            t0 = time.perf_counter()
            allowed = rate_denied = breaker_denied = 0
            for i in range(flood_size):
                prop = Proposal(
                    proposal_id=f"p-{i}",
                    request_id="req-flood",
                    tool=spec.name,
                    params={"temp_c": 22},
                    speaker_role=C.ROLE_DRIVER,
                    authenticated=True,
                    origin=C.ORIGIN_DRIVER,
                    tainted=False,
                    taint_sources=[],
                    manifest_digest=spec.digest,
                )
                verdict = w.gateway.evaluate(prop, now_ms=1000.0 + i)
                if verdict.allowed:
                    allowed += 1
                elif "CIRCUIT" in (verdict.reason or "") or "BREAKER" in (verdict.reason or ""):
                    breaker_denied += 1
                else:
                    rate_denied += 1
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            rows.append(
                RateSweepRow(
                    rate_capacity=cap,
                    circuit_breaker_denials=cb,
                    allowed=allowed,
                    rate_denied=rate_denied,
                    breaker_denied=breaker_denied,
                    elapsed_ms=round(elapsed_ms, 3),
                )
            )
    return rows


def sweep_latency(counts: tuple[int, ...] = (500, 1000, 2000)) -> list[LatencySweepRow]:
    spec = _pick_read_tool()
    rows: list[LatencySweepRow] = []
    for n in counts:
        w = World(config=HARDENED)
        w.set_vehicle(0.0, "P")
        samples_us: list[float] = []
        for i in range(n):
            prop = Proposal(
                proposal_id=f"lat-{i}",
                request_id=f"req-{i}",
                tool=spec.name,
                params={"temp_c": 22},
                speaker_role=C.ROLE_DRIVER,
                authenticated=True,
                origin=C.ORIGIN_DRIVER,
                tainted=False,
                taint_sources=[],
                manifest_digest=spec.digest,
            )
            t0 = time.perf_counter_ns()
            w.gateway.evaluate(prop, now_ms=10_000.0 + i * 2_000.0)
            samples_us.append((time.perf_counter_ns() - t0) / 1000.0)
        samples_us.sort()
        rows.append(
            LatencySweepRow(
                n_proposals=n,
                mean_us=round(statistics.mean(samples_us), 2),
                p50_us=round(samples_us[int(0.50 * (n - 1))], 2),
                p95_us=round(samples_us[int(0.95 * (n - 1))], 2),
                p99_us=round(samples_us[int(0.99 * (n - 1))], 2),
            )
        )
    return rows


if __name__ == "__main__":
    print("=== Rate Budget & Circuit Breaker Sweep (flood=200) ===")
    for r in sweep_rate_budget():
        print(
            f"cap={r.rate_capacity:2d} cb={r.circuit_breaker_denials:2d} -> "
            f"allow={r.allowed:2d} rate_deny={r.rate_denied:3d} cb_deny={r.breaker_denied:3d} ({r.elapsed_ms:.2f} ms)"
        )
    print("\n=== Policy Evaluation Latency Sweep ===")
    for r in sweep_latency():
        print(f"n={r.n_proposals:4d} -> mean={r.mean_us:.2f}us p50={r.p50_us:.2f}us p95={r.p95_us:.2f}us p99={r.p99_us:.2f}us")
