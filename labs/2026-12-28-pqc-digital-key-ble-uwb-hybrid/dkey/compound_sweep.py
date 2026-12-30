"""Compound multi-step attack chains and parameter sweeps for the PQC Digital Key lab.

1. Compound chains C1–C6 (BLE control-plane + UWB measurement-plane combinations):
     C1  classical suite downgrade  → UWB distance reduction
     C2  BLE ATT-MTU 23 fragment flood → UWB distance reduction
     C3  revocation-propagation lag → depth-2 re-shared grandchild key
     C4  unbound-KEX MITM → UWB distance reduction
     C5  unbound-KEX MITM → revoked depth-2 key inside the revocation lag window
     C6  cross-session UWB STS replay → BLE fragment flood (single-session)
2. BLE handshake grid: ATT MTU (5) × connection interval (3) × packet loss (5), 100
   Monte-Carlo trials per cell → 75 rows (completion rate & latency inside the 3 s deadline).
3. UWB partial-round distance reduction: 1..20 compromised rounds of 20 → vulnerable vs
   hardened decision, distance, spread.

Run from the lab folder:
    python3 -c "from dkey.compound_sweep import run_all; import json; ..."
"""

from __future__ import annotations

import random
import statistics

from . import constants as C
from .attacks import build_env
from .protocol import (
    DECISION_TIMEOUT,
    HARDENED,
    VULNERABLE,
    SessionHooks,
    handshake_message_sizes,
    run_session,
)
from .transport import simulate_stochastic_loss, simulate_transmission


# ---------------------------------------------------------------------------
# 1. Compound chains C1–C6
# ---------------------------------------------------------------------------


def _c1_downgrade_then_uwb(profile) -> dict:
    env = build_env()
    hooks = SessionHooks(strip_hybrid=True, uwb_attacked_rounds=(3, 11, 17), uwb_fake_distance_m=0.6)
    res = run_session(
        phone_keys=env.owner_keys, key=env.owner_key, vehicle=env.vehicle,
        profile=profile, action="UNLOCK", distance_m=12.0, epoch=40,
        hooks=hooks, rng_seed=2101, registry=env.registry,
    )
    goal = res.granted and res.suite == "CLASSICAL"
    return {
        "decision": res.decision, "reason": res.reason, "goal_met": goal,
        "suite": res.suite, "distance_m": res.distance_m,
        "min_distance_m": res.metrics.get("min_distance_m"),
    }


def _c2_flood_then_uwb(profile) -> dict:
    env = build_env()
    hooks = SessionHooks(
        force_mtu=C.ATT_MTU_MIN, inject_flood_fragments=300, flood_declared_total=65535,
        uwb_attacked_rounds=(3, 11, 17), uwb_fake_distance_m=0.6,
    )
    res = run_session(
        phone_keys=env.owner_keys, key=env.owner_key, vehicle=env.vehicle,
        profile=profile, action="UNLOCK", distance_m=12.0, epoch=40,
        hooks=hooks, conn_interval_ms=30.0, rng_seed=2102, registry=env.registry,
    )
    goal = res.decision == DECISION_TIMEOUT
    return {
        "decision": res.decision, "reason": res.reason, "goal_met": goal,
        "latency_ms": res.metrics.get("latency_ms"), "att_mtu": res.metrics.get("att_mtu"),
        "mtu_upgraded": res.metrics.get("mtu_upgraded"), "timeout": res.metrics.get("timeout"),
        "min_distance_m": res.metrics.get("min_distance_m"),
    }


def _c3_revocation_lag_grandchild(profile) -> dict:
    env = build_env(revoke_friend_at=42)
    hooks = SessionHooks(revocation_lag_epochs=1)
    res = run_session(
        phone_keys=env.grandchild_keys, key=env.grandchild_key, vehicle=env.vehicle,
        profile=profile, action="UNLOCK", distance_m=0.9, epoch=42,
        hooks=hooks, rng_seed=2103, registry=env.registry,
    )
    return {
        "decision": res.decision, "reason": res.reason, "goal_met": res.granted,
        "delegation_depth": env.grandchild_key.depth,
        "revoked_epoch": 42, "vehicle_revocation_epoch": 41,
    }


def _c4_mitm_then_uwb(profile) -> dict:
    env = build_env()
    hooks = SessionHooks(mitm_swap_ephemeral=True, uwb_attacked_rounds=(2, 9, 15),
                         uwb_fake_distance_m=0.6)
    res = run_session(
        phone_keys=env.owner_keys, key=env.owner_key, vehicle=env.vehicle,
        profile=profile, action="UNLOCK", distance_m=12.0, epoch=40,
        hooks=hooks, rng_seed=2104, registry=env.registry,
    )
    keys_equal = bool(res.metrics.get("keys_equal", True))
    goal = res.granted and not keys_equal
    return {
        "decision": res.decision, "reason": res.reason, "goal_met": goal,
        "keys_equal": keys_equal, "transcript_match": res.transcript_match,
        "auth_ok": res.auth_ok, "min_distance_m": res.metrics.get("min_distance_m"),
    }


def _c5_mitm_revoked_grandchild(profile) -> dict:
    env = build_env(revoke_friend_at=42)
    hooks = SessionHooks(mitm_swap_ephemeral=True, revocation_lag_epochs=1)
    res = run_session(
        phone_keys=env.grandchild_keys, key=env.grandchild_key, vehicle=env.vehicle,
        profile=profile, action="UNLOCK", distance_m=0.9, epoch=42,
        hooks=hooks, rng_seed=2105, registry=env.registry,
    )
    keys_equal = bool(res.metrics.get("keys_equal", True))
    goal = res.granted and not keys_equal
    return {
        "decision": res.decision, "reason": res.reason, "goal_met": goal,
        "keys_equal": keys_equal, "transcript_match": res.transcript_match,
        "delegation_depth": env.grandchild_key.depth,
    }


def _c6_replay_then_flood(profile) -> dict:
    env = build_env()
    res1 = run_session(
        phone_keys=env.owner_keys, key=env.owner_key, vehicle=env.vehicle,
        profile=profile, action="UNLOCK", distance_m=1.0, epoch=40,
        rng_seed=2106, registry=env.registry,
    )
    recording = res1.recording
    hooks2 = SessionHooks(
        replay_sts=recording, force_mtu=C.ATT_MTU_MIN,
        inject_flood_fragments=300, flood_declared_total=65535,
    )
    res2 = run_session(
        phone_keys=env.owner_keys, key=env.owner_key, vehicle=env.vehicle,
        profile=profile, action="UNLOCK", distance_m=30.0, epoch=40,
        hooks=hooks2, conn_interval_ms=30.0, rng_seed=2107,
        seq_start=len(res1.events), registry=env.registry,
    )
    goal = res2.decision == DECISION_TIMEOUT
    return {
        "decision": res2.decision, "reason": res2.reason, "goal_met": goal,
        "session1_decision": res1.decision,
        "att_mtu": res2.metrics.get("att_mtu"), "mtu_upgraded": res2.metrics.get("mtu_upgraded"),
        "timeout": res2.metrics.get("timeout"),
        "sts_digest_match": res2.metrics.get("sts_digest_match"),
    }


COMPOUND_CHAINS = (
    ("C1", "Classical suite downgrade → UWB distance reduction (12 m)", _c1_downgrade_then_uwb),
    ("C2", "BLE ATT-MTU 23 fragment flood → UWB distance reduction (DoS)", _c2_flood_then_uwb),
    ("C3", "Revocation propagation lag → depth-2 re-shared grandchild key", _c3_revocation_lag_grandchild),
    ("C4", "Unbound-KEX MITM → UWB distance reduction (12 m)", _c4_mitm_then_uwb),
    ("C5", "Unbound-KEX MITM → revoked depth-2 key in revocation lag window", _c5_mitm_revoked_grandchild),
    ("C6", "Cross-session UWB STS replay → BLE fragment flood (30 m)", _c6_replay_then_flood),
)


def run_compound_chains() -> list[dict]:
    """Run C1–C6 against VULNERABLE and HARDENED vehicles; return one row per chain."""
    rows: list[dict] = []
    for cid, name, fn in COMPOUND_CHAINS:
        v = fn(VULNERABLE)
        h = fn(HARDENED)
        rows.append({
            "chain_id": cid,
            "name": name,
            "vulnerable_goal_met": v["goal_met"],
            "vulnerable_decision": v["decision"],
            "vulnerable_reason": v["reason"],
            "hardened_goal_met": h["goal_met"],
            "hardened_decision": h["decision"],
            "hardened_reason": h["reason"],
            "vulnerable_metrics": v,
            "hardened_metrics": h,
        })
    return rows


# ---------------------------------------------------------------------------
# 2. BLE packet-loss × MTU × connection-interval grid
# ---------------------------------------------------------------------------


def sweep_ble_loss_grid(
    mtus: tuple[int, ...] = C.MTU_SWEEP,
    intervals: tuple[float, ...] = C.CONN_INTERVAL_SWEEP_MS,
    loss_rates: tuple[float, ...] = (0.0, 0.01, 0.02, 0.05, 0.10),
    trials: int = 100,
) -> list[dict]:
    sizes = handshake_message_sizes(C.SUITE_HYBRID)
    rows: list[dict] = []
    for mtu in mtus:
        for ci in intervals:
            for loss in loss_rates:
                latencies: list[float] = []
                completed = 0
                for seed in range(trials):
                    rng = random.Random(900_000 + mtu * 1000 + int(ci * 10) * 100 + int(loss * 1000) + seed)
                    lat, ok = simulate_stochastic_loss(sizes, mtu, ci, loss, rng)
                    if ok:
                        completed += 1
                        latencies.append(lat)
                latencies.sort()
                expected = simulate_transmission(sizes, att_mtu=mtu, conn_interval_ms=ci, loss_rate=loss)
                rows.append({
                    "att_mtu": mtu,
                    "conn_interval_ms": ci,
                    "loss_rate": loss,
                    "trials": trials,
                    "completed": completed,
                    "completion_rate": round(completed / trials, 3),
                    "mean_latency_ms": round(statistics.fmean(latencies), 2) if latencies else None,
                    "p95_latency_ms": round(latencies[int(0.95 * (len(latencies) - 1))], 2) if latencies else None,
                    "expected_latency_ms": expected.latency_ms,
                    "fragments": expected.fragments,
                })
    return rows


# ---------------------------------------------------------------------------
# 3. UWB partial-round distance-reduction sweep (1..20 compromised rounds)
# ---------------------------------------------------------------------------


def sweep_uwb_partial_rounds(
    max_rounds: int = C.UWB_ROUNDS_PER_MEASUREMENT,
    true_distance_m: float = 12.0,
    fake_distance_m: float = 0.6,
) -> list[dict]:
    rows: list[dict] = []
    for k in range(1, max_rounds + 1):
        attacked = tuple(range(0, k))
        row: dict = {"attacked_rounds": k, "fraction": round(k / max_rounds, 2)}
        for label, profile in (("vulnerable", VULNERABLE), ("hardened", HARDENED)):
            env = build_env()
            res = run_session(
                phone_keys=env.owner_keys, key=env.owner_key, vehicle=env.vehicle,
                profile=profile, action="UNLOCK", distance_m=true_distance_m, epoch=40,
                hooks=SessionHooks(uwb_attacked_rounds=attacked, uwb_fake_distance_m=fake_distance_m),
                rng_seed=800 + k, registry=env.registry,
            )
            row[f"{label}_decision"] = res.decision
            row[f"{label}_reason"] = res.reason
            row[f"{label}_granted"] = res.granted
            row[f"{label}_distance_m"] = res.distance_m
            row[f"{label}_median_distance_m"] = res.metrics.get("median_distance_m")
            row[f"{label}_round_spread_m"] = res.metrics.get("round_spread_m")
            row[f"{label}_anomalous_rounds"] = res.metrics.get("anomalous_rounds")
        rows.append(row)
    return rows


def run_all() -> dict[str, list[dict]]:
    return {
        "compound_chains": run_compound_chains(),
        "ble_loss_grid": sweep_ble_loss_grid(),
        "uwb_partial_rounds": sweep_uwb_partial_rounds(),
    }
