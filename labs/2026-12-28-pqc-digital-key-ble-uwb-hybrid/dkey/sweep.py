"""Parameter sweeps and latency micro-benchmarks for the PQC Digital Key (BLE+UWB) lab.

Sweeps
------
1. BLE ATT MTU (23 / 65 / 185 / 247 / 517 B) × connection interval (7.5 / 15 / 30 ms),
   hybrid vs classical handshake → fragments, LL packets, connection events, latency.
2. Packet loss (0 / 1 / 2 / 5 / 10 %) × MTU (247 / 185) × interval (15 / 30 ms): Monte-Carlo
   200 trials — mean latency and completion rate inside the 3 s passive-entry deadline.
3. Revocation propagation lag (0 / 1 / 2 / 3 / 5 / 10 epochs): revoked depth-2 key vs
   vulnerable and hardened vehicle.
4. Multi-vehicle simultaneous pairing (1..16 vehicles, max 3 concurrent BLE connections per
   phone) → batches, per-vehicle latency, deadline compliance.
5. Key-sharing delegation depth (0..3) → vulnerable vs hardened.
6. UWB distance-reduction strength (attacked rounds 0..20 of 20) → vulnerable vs hardened.
7. UWB benign noise amplitude (0.2..2.0 ns) → spread false-reject probability (500 trials).
"""

from __future__ import annotations

import math
import random
import statistics
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import constants as C
from .attacks import build_env, VIN
from .crypto import generate_device_keys, hybrid_sign, hybrid_verify
from .keys import KeyRegistry, VehicleKeyStore
from .protocol import (
    HARDENED,
    VULNERABLE,
    SessionHooks,
    handshake_message_sizes,
    run_session,
)
from .transport import simulate_stochastic_loss, simulate_transmission


# ---------------------------------------------------------------------------
# 1. BLE ATT MTU × connection interval
# ---------------------------------------------------------------------------


def sweep_ble_mtu(
    mtus: tuple[int, ...] = C.MTU_SWEEP,
    intervals: tuple[float, ...] = C.CONN_INTERVAL_SWEEP_MS,
) -> list[dict]:
    rows: list[dict] = []
    for suite_name_, suite in (("HYBRID", C.SUITE_HYBRID), ("CLASSICAL", C.SUITE_CLASSICAL)):
        sizes = handshake_message_sizes(suite)
        total = sum(sizes)
        for mtu in mtus:
            for ci in intervals:
                tx = simulate_transmission(sizes, att_mtu=mtu, conn_interval_ms=ci)
                rows.append({
                    "suite": suite_name_,
                    "att_mtu": mtu,
                    "conn_interval_ms": ci,
                    "payload_bytes": total,
                    "fragments": tx.fragments,
                    "ll_packets": tx.ll_packets,
                    "connection_events": tx.connection_events,
                    "airtime_ms": tx.airtime_ms,
                    "latency_ms": tx.latency_ms,
                    "within_deadline": tx.within_deadline,
                })
    return rows


# ---------------------------------------------------------------------------
# 2. Packet loss sweep (Monte Carlo over per-fragment losses)
# ---------------------------------------------------------------------------


def sweep_packet_loss(
    loss_rates: tuple[float, ...] = (0.0, 0.01, 0.02, 0.05, 0.10),
    mtus: tuple[int, ...] = (247, 185),
    intervals: tuple[float, ...] = (15.0, 30.0),
    trials: int = 200,
) -> list[dict]:
    sizes = handshake_message_sizes(C.SUITE_HYBRID)
    rows: list[dict] = []
    for mtu in mtus:
        for ci in intervals:
            for loss in loss_rates:
                latencies: list[float] = []
                completed = 0
                for seed in range(trials):
                    rng = random.Random(1000 * mtu + int(ci * 10) + seed)
                    lat, ok = simulate_stochastic_loss(sizes, mtu, ci, loss, rng)
                    if ok:
                        completed += 1
                        latencies.append(lat)
                rows.append({
                    "att_mtu": mtu,
                    "conn_interval_ms": ci,
                    "loss_rate": loss,
                    "trials": trials,
                    "completed": completed,
                    "completion_rate": round(completed / trials, 4),
                    "mean_latency_ms": round(statistics.fmean(latencies), 2) if latencies else None,
                    "max_latency_ms": round(max(latencies), 2) if latencies else None,
                    "expected_latency_ms": simulate_transmission(
                        sizes, att_mtu=mtu, conn_interval_ms=ci, loss_rate=loss
                    ).latency_ms,
                })
    return rows


# ---------------------------------------------------------------------------
# 3. Revocation propagation lag sweep
# ---------------------------------------------------------------------------


def sweep_revocation_delay(lags: tuple[int, ...] = (0, 1, 2, 3, 5, 10)) -> list[dict]:
    rows: list[dict] = []
    for lag in lags:
        row: dict = {"revocation_lag_epochs": lag}
        for label, profile in (("vulnerable", VULNERABLE), ("hardened", HARDENED)):
            env = build_env(revoke_friend_at=42)
            res = run_session(
                phone_keys=env.grandchild_keys, key=env.grandchild_key, vehicle=env.vehicle,
                profile=profile, action="UNLOCK", distance_m=0.9, epoch=42,
                hooks=SessionHooks(revocation_lag_epochs=lag), rng_seed=900 + lag,
                registry=env.registry,
            )
            row[f"{label}_decision"] = res.decision
            row[f"{label}_reason"] = res.reason
            row[f"{label}_granted"] = res.granted
        rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# 4. Multi-vehicle simultaneous pairing
# ---------------------------------------------------------------------------


def sweep_multi_vehicle(
    n_values: tuple[int, ...] = (1, 2, 4, 8, 16),
    max_concurrent: int = 3,
    conn_interval_ms: float = 15.0,
) -> list[dict]:
    """One phone pairing with N vehicles (CCC Digital Key: one phone, several cars/fleet)."""
    rows: list[dict] = []
    for suite_name_, suite in (("HYBRID", C.SUITE_HYBRID), ("CLASSICAL", C.SUITE_CLASSICAL)):
        sizes = handshake_message_sizes(suite)
        base = simulate_transmission(sizes, att_mtu=C.DEFAULT_MTU, conn_interval_ms=conn_interval_ms)
        for n in n_values:
            batches = math.ceil(n / max_concurrent)
            last_batch_latency = round(base.latency_ms * batches, 2)
            total_time = last_batch_latency
            rows.append({
                "suite": suite_name_,
                "vehicles": n,
                "max_concurrent": max_concurrent,
                "batches": batches,
                "single_handshake_ms": base.latency_ms,
                "last_batch_latency_ms": last_batch_latency,
                "total_pairing_time_ms": total_time,
                "all_within_deadline": last_batch_latency <= C.UNLOCK_DEADLINE_MS,
            })
    return rows


# ---------------------------------------------------------------------------
# 5. Delegation depth sweep
# ---------------------------------------------------------------------------


def _delegation_env():
    registry = KeyRegistry(VIN, epoch=40)
    owner_keys = generate_device_keys("phone-owner-01")
    level_keys = [owner_keys] + [generate_device_keys(f"phone-share-L{i}") for i in (1, 2, 3)]
    owner_key = registry.issue_owner(owner_keys, epoch=10, valid_epochs=1000)
    keys = [owner_key]
    for i in (1, 2, 3):
        parent = keys[-1]
        child = registry.share(parent.key_id, level_keys[i], permissions=C.PERM_UNLOCK,
                               epoch=30, valid_epochs=100)
        keys.append(child)
    registry.epoch = 41
    vehicle = VehicleKeyStore(VIN)
    for k in keys:
        vehicle.provision(k)
    vehicle.sync_revocation(registry)
    return registry, vehicle, level_keys, keys


def sweep_delegation() -> list[dict]:
    rows: list[dict] = []
    for depth in (0, 1, 2, 3):
        row: dict = {"depth": depth}
        for label, profile in (("vulnerable", VULNERABLE), ("hardened", HARDENED)):
            registry, vehicle, level_keys, keys = _delegation_env()
            res = run_session(
                phone_keys=level_keys[depth], key=keys[depth], vehicle=vehicle,
                profile=profile, action="UNLOCK", distance_m=0.9, epoch=40,
                rng_seed=950 + depth, registry=registry,
            )
            row[f"{label}_decision"] = res.decision
            row[f"{label}_reason"] = res.reason
            row[f"{label}_granted"] = res.granted
        rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# 6. UWB distance-reduction strength sweep
# ---------------------------------------------------------------------------


def sweep_uwb_attack_strength(
    attacked_counts: tuple[int, ...] = (0, 1, 2, 3, 5, 10, 20),
    true_distance_m: float = 12.0,
    fake_distance_m: float = 0.6,
) -> list[dict]:
    rows: list[dict] = []
    for count in attacked_counts:
        attacked = tuple(range(0, min(count, C.UWB_ROUNDS_PER_MEASUREMENT)))
        row: dict = {"attacked_rounds": len(attacked), "attack_fraction": round(len(attacked) / 20, 2)}
        for label, profile in (("vulnerable", VULNERABLE), ("hardened", HARDENED)):
            env = build_env()
            res = run_session(
                phone_keys=env.owner_keys, key=env.owner_key, vehicle=env.vehicle,
                profile=profile, action="UNLOCK", distance_m=true_distance_m, epoch=40,
                hooks=SessionHooks(uwb_attacked_rounds=attacked, uwb_fake_distance_m=fake_distance_m),
                rng_seed=700 + count, registry=env.registry,
            )
            row[f"{label}_decision"] = res.decision
            row[f"{label}_reason"] = res.reason
            row[f"{label}_granted"] = res.granted
            row[f"{label}_distance_m"] = res.distance_m
        rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# 7. Benign UWB noise false-reject sweep
# ---------------------------------------------------------------------------


def sweep_uwb_noise(
    amplitudes_ns: tuple[float, ...] = (0.2, 0.45, 0.8, 1.2, 2.0),
    trials: int = 500,
    true_distance_m: float = 1.0,
) -> list[dict]:
    """False-reject rate of the hardened spread gate for a benign 1.0 m measurement."""
    rows: list[dict] = []
    for amp in amplitudes_ns:
        rejected = 0
        spreads: list[float] = []
        for seed in range(trials):
            rng = random.Random(4000 + seed)
            ds = [
                (true_distance_m * C.NS_PER_METER + rng.uniform(-amp, amp)) / C.NS_PER_METER
                for _ in range(C.UWB_ROUNDS_PER_MEASUREMENT)
            ]
            spread = max(ds) - min(ds)
            spreads.append(spread)
            if spread > C.UWB_MAX_ROUND_SPREAD_M:
                rejected += 1
        rows.append({
            "noise_amplitude_ns": amp,
            "noise_amplitude_m": round(amp / C.NS_PER_METER, 3),
            "trials": trials,
            "mean_spread_m": round(statistics.fmean(spreads), 3),
            "p95_spread_m": round(sorted(spreads)[int(0.95 * (trials - 1))], 3),
            "false_reject_rate": round(rejected / trials, 4),
        })
    return rows


# ---------------------------------------------------------------------------
# Latency / crypto micro-benchmarks
# ---------------------------------------------------------------------------


def _time_us(fn, n: int = 30) -> float:
    samples = []
    for _ in range(n):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1e6)
    return round(statistics.fmean(samples), 1)


def benchmark_crypto(n: int = 30) -> list[dict]:
    """Mean duration (µs) of the real primitives used by the hybrid handshake."""
    rows: list[dict] = []

    def measure(label: str, fn) -> None:
        rows.append({"operation": label, "mean_us": _time_us(fn, n)})

    ecdh_a = ec.generate_private_key(ec.SECP256R1())
    ecdh_b = ec.generate_private_key(ec.SECP256R1())

    measure("ECDH P-256 keygen", lambda: ec.generate_private_key(ec.SECP256R1()))
    measure("ECDH P-256 exchange", lambda: ecdh_a.exchange(ec.ECDH(), ecdh_b.public_key()))
    measure("ML-KEM-768 keygen", lambda: mlkem.MLKEM768PrivateKey.generate())

    kem_priv = mlkem.MLKEM768PrivateKey.generate()
    kem_pub = kem_priv.public_key()
    ss, ct = kem_pub.encapsulate()
    measure("ML-KEM-768 encapsulate", lambda: kem_pub.encapsulate())
    measure("ML-KEM-768 decapsulate", lambda: kem_priv.decapsulate(ct))
    measure("HKDF-SHA256 96 B", lambda: HKDF(
        algorithm=hashes.SHA256(), length=96, salt=b"s" * 32, info=b"info"
    ).derive(b"k" * 64))

    mldsa_priv = mldsa.MLDSA44PrivateKey.generate()
    sig = mldsa_priv.sign(b"context")
    measure("ML-DSA-44 keygen", lambda: mldsa.MLDSA44PrivateKey.generate())
    measure("ML-DSA-44 sign", lambda: mldsa_priv.sign(b"context"))
    measure("ML-DSA-44 verify", lambda: mldsa_priv.public_key().verify(sig, b"context"))

    ecdsa_priv = ec.generate_private_key(ec.SECP256R1())
    ecdsa_pub = ecdsa_priv.public_key()

    def hybrid_roundtrip() -> None:
        e, m = hybrid_sign(ecdsa_priv, mldsa_priv, b"auth-context")
        hybrid_verify(ecdsa_pub, mldsa_priv.public_key(), b"auth-context", e, m, require_pqc=True)

    measure("Hybrid sign+verify (ECDSA+ML-DSA-44)", hybrid_roundtrip)
    return rows


def benchmark_hardened_session(n: int = 20) -> dict:
    """End-to-end hardened session latency including real crypto and UWB rounds."""
    env = build_env()
    samples = []
    for i in range(n):
        t0 = time.perf_counter()
        res = run_session(
            phone_keys=env.owner_keys, key=env.owner_key, vehicle=env.vehicle,
            profile=HARDENED, action="UNLOCK", distance_m=0.9, epoch=40,
            rng_seed=5000 + i, registry=env.registry,
        )
        samples.append((time.perf_counter() - t0) * 1e6)
        assert res.granted
    samples.sort()
    return {
        "n": n,
        "mean_us": round(statistics.fmean(samples), 1),
        "p50_us": round(samples[n // 2], 1),
        "p95_us": round(samples[int(0.95 * (n - 1))], 1),
        "max_us": round(samples[-1], 1),
    }


def run_all_sweeps() -> dict[str, list[dict]]:
    return {
        "ble_mtu": sweep_ble_mtu(),
        "packet_loss": sweep_packet_loss(),
        "revocation_delay": sweep_revocation_delay(),
        "multi_vehicle": sweep_multi_vehicle(),
        "delegation": sweep_delegation(),
        "uwb_attack_strength": sweep_uwb_attack_strength(),
        "uwb_noise": sweep_uwb_noise(),
    }
