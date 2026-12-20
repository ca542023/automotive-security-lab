"""Parameter sweeps and sensitivity analysis for the hybrid UDS 0x29 lab (2026-12-20).

Four studies used to extend the paper's evaluation section:

1. ``bitrate_sweep`` — Classic CAN (125 k / 250 k / 500 k / 1 M), CAN-FD data phase
   (500 k/1 M, 500 k/2 M, 500 k/5 M, 500 k/8 M, 1 M/5 M, 1 M/8 M) and DoIP
   (100BASE-TX, 1000BASE-T) for the full hybrid certificate and the 13-byte cache ref.
2. ``bus_load_sweep`` — background bus load 0–85 %: contention-derated end-to-end time
   and the 200 ms / 5,000 ms latency budgets.
3. ``multi_ecu_sweep`` — N = 1, 2, 4, 8, 16 ECUs authenticating concurrently behind one
   shared diagnostic segment: FIFO bus serialisation + per-ECU (parallel) or shared-HSM
   verification, added bus load within a 1 s window, P2Server deadline check.
4. ``error_rate_sweep`` — first-order CAN bus error rate p_err ∈ [0, 1e-2]: expected
   retransmissions, probability of at least one error, and end-to-end inflation.

All models are deterministic and reuse ``sim.simulate_uds29_exchange`` with custom
``BusProfile`` instances; they are order-of-magnitude engineering models, not bit-level
CAN controller simulations.
"""

from __future__ import annotations

import math
from dataclasses import replace

from . import constants as C
from .bus import BusProfile
from .sim import ExchangeTiming, simulate_uds29_exchange

# CAN error recovery overhead model: 17-bit error flag + 8-bit delimiter/intermission
# at the 500 kbps nominal phase → 25 bits / 500 kbps = 0.05 ms per detected error.
CAN_ERROR_RECOVERY_MS = 25.0 / 500_000.0 * 1000.0  # 0.05 ms
P2SERVER_DEADLINE_MS = 5000.0
AUTOMATION_BUDGET_MS = 200.0


def _can_fd(data_bps: int, nominal_bps: int = 500_000) -> BusProfile:
    return replace(
        C.CAN_FD_2M,
        name=f"CAN-FD {nominal_bps // 1000} k / {data_bps / 1_000_000:g} M data (64 B)",
        nominal_bitrate_bps=nominal_bps,
        data_bitrate_bps=data_bps,
    )


def _classic(nominal_bps: int) -> BusProfile:
    return replace(
        C.CLASSIC_CAN_500K,
        name=f"Classic CAN {nominal_bps // 1000} kbps (8 B, ISO-TP max 4095 B)",
        nominal_bitrate_bps=nominal_bps,
        data_bitrate_bps=nominal_bps,
    )


def _doip(eth_bps: int) -> BusProfile:
    return replace(
        C.DOIP_100M,
        name=("Automotive Ethernet DoIP 100BASE-TX (MTU 1500)" if eth_bps == 100_000_000
              else "Automotive Ethernet DoIP 1000BASE-T (MTU 1500)"),
        ethernet_bitrate_bps=eth_bps,
        nominal_bitrate_bps=eth_bps,
        data_bitrate_bps=eth_bps,
    )


# ---------------------------------------------------------------------------
# 1. Bitrate sweep
# ---------------------------------------------------------------------------

BITRATE_PROFILES: list[tuple[str, BusProfile]] = [
    ("Classic CAN 125k", _classic(125_000)),
    ("Classic CAN 250k", _classic(250_000)),
    ("Classic CAN 500k", C.CLASSIC_CAN_500K),
    ("Classic CAN 1M", _classic(1_000_000)),
    ("CAN-FD 500k/1M", _can_fd(1_000_000)),
    ("CAN-FD 500k/2M", C.CAN_FD_2M),
    ("CAN-FD 500k/5M", C.CAN_FD_5M),
    ("CAN-FD 500k/8M", _can_fd(8_000_000)),
    ("CAN-FD 1M/5M", _can_fd(5_000_000, nominal_bps=1_000_000)),
    ("CAN-FD 1M/8M", _can_fd(8_000_000, nominal_bps=1_000_000)),
    ("DoIP 100BASE-TX", C.DOIP_100M),
    ("DoIP 1000BASE-T", _doip(1_000_000_000)),
]


def _row_from_timing(label: str, profile: BusProfile, path: str, e: ExchangeTiming) -> dict:
    ecu_ms = e.ecu_cert_verify_ms + e.ecu_proof_verify_ms
    return {
        "label": label,
        "kind": profile.kind,
        "nominal_bps": profile.nominal_bitrate_bps,
        "data_bps": profile.data_bitrate_bps if profile.kind == "can_fd" else profile.nominal_bitrate_bps,
        "cert_path": path,
        "frames_total": e.frames_total if e.feasible else None,
        "payload_cert_bytes": e.verify_cert_request_bytes,
        "proof_bytes": e.proof_request_bytes,
        "wire_ms": round(e.wire_ms, 3) if e.feasible else None,
        "contention_ms": round(e.contention_ms, 3) if e.feasible else None,
        "ecu_compute_ms": round(ecu_ms, 3),
        "end_to_end_ms": round(e.end_to_end_ms, 3) if e.feasible else None,
        "feasible": e.feasible,
        "within_automation_budget_200ms": bool(e.feasible and e.end_to_end_ms <= AUTOMATION_BUDGET_MS),
        "within_p2server_5000ms": bool(e.feasible and e.end_to_end_ms <= P2SERVER_DEADLINE_MS),
    }


def bitrate_sweep(alg: str = "ML-DSA-44") -> list[dict]:
    rows: list[dict] = []
    for label, profile in BITRATE_PROFILES:
        paths = ("cache_ref",) if profile.kind == "classic_can" else ("full_cert", "cache_ref")
        for path in paths:
            e = simulate_uds29_exchange(profile=profile, cert_alg=alg, cert_path=path)
            rows.append(_row_from_timing(label, profile, path, e))
    return rows


# ---------------------------------------------------------------------------
# 2. Bus load sweep
# ---------------------------------------------------------------------------

BUS_LOAD_LEVELS = (0.0, 0.1, 0.3, 0.5, 0.7, 0.85)


def bus_load_sweep(alg: str = "ML-DSA-44") -> list[dict]:
    rows: list[dict] = []
    combos = [
        ("classic", "classic", "cache_ref"),
        ("canfd2m", "CAN-FD 500k/2M", "full_cert"),
        ("canfd2m", "CAN-FD 500k/2M", "cache_ref"),
        ("canfd5m", "CAN-FD 500k/5M", "full_cert"),
        ("canfd5m", "CAN-FD 500k/5M", "cache_ref"),
        ("doip", "DoIP 100M", "full_cert"),
        ("doip", "DoIP 100M", "cache_ref"),
    ]
    for key, label, path in combos:
        for load in BUS_LOAD_LEVELS:
            e = simulate_uds29_exchange(key, alg, cert_path=path, background_load=load)
            rows.append({
                "transport": key,
                "label": label,
                "cert_path": path,
                "background_load_pct": round(load * 100.0, 1),
                "frames_total": e.frames_total if e.feasible else None,
                "wire_ms": round(e.wire_ms, 3),
                "contention_ms": round(e.contention_ms, 3),
                "ecu_compute_ms": round(e.ecu_cert_verify_ms + e.ecu_proof_verify_ms, 3),
                "end_to_end_ms": round(e.end_to_end_ms, 3) if e.feasible else None,
                "feasible": e.feasible,
                "within_automation_budget_200ms": bool(e.feasible and e.end_to_end_ms <= AUTOMATION_BUDGET_MS),
                "within_p2server_5000ms": bool(e.feasible and e.end_to_end_ms <= P2SERVER_DEADLINE_MS),
            })
    return rows


# ---------------------------------------------------------------------------
# 3. Multi-ECU concurrent authentication
# ---------------------------------------------------------------------------

MULTI_ECU_COUNTS = (1, 2, 4, 8, 16)


def multi_ecu_sweep(alg: str = "ML-DSA-44") -> list[dict]:
    """N ECUs authenticate concurrently over one shared diagnostic bus.

    The bus is FIFO-serialised (a session's contention-derated wire time is
    ``contention_ms``); each ECU's MCU verifies its own certificate/proof in parallel
    after its bus transfer completes.  ``shared_hsm`` serialises the verification as well.
    A 1 s window is used for the added bus-load estimate.
    """
    rows: list[dict] = []
    combos = [
        ("classic", "Classic CAN 500k", "cache_ref"),
        ("canfd2m", "CAN-FD 500k/2M", "full_cert"),
        ("canfd2m", "CAN-FD 500k/2M", "cache_ref"),
        ("canfd5m", "CAN-FD 500k/5M", "full_cert"),
        ("canfd5m", "CAN-FD 500k/5M", "cache_ref"),
        ("doip", "DoIP 100M", "full_cert"),
        ("doip", "DoIP 100M", "cache_ref"),
    ]
    for key, label, path in combos:
        base = simulate_uds29_exchange(key, alg, cert_path=path)
        wire = base.contention_ms      # derated per-session bus time (FIFO unit)
        verify = base.ecu_cert_verify_ms + base.ecu_proof_verify_ms
        raw_wire = base.wire_ms
        bg = C.BUS_PROFILES[key].default_background_load
        for n in MULTI_ECU_COUNTS:
            last_parallel = n * wire + verify
            last_shared_hsm = n * wire + n * verify
            mean_parallel = ((n + 1) / 2.0) * wire + verify
            added_load_pct = n * raw_wire / 1000.0 * 100.0
            rows.append({
                "transport": key,
                "label": label,
                "cert_path": path,
                "n_ecus": n,
                "per_session_wire_ms": round(wire, 3),
                "per_session_verify_ms": round(verify, 3),
                "added_bus_load_1s_pct": round(added_load_pct, 2),
                "bus_saturated": bool(added_load_pct + bg * 100.0 > 100.0),
                "last_session_parallel_ecu_ms": round(last_parallel, 2),
                "mean_session_parallel_ecu_ms": round(mean_parallel, 2),
                "last_session_shared_hsm_ms": round(last_shared_hsm, 2),
                "throughput_parallel_per_s": round(n / (last_parallel / 1000.0), 3),
                "within_p2server_parallel": bool(last_parallel <= P2SERVER_DEADLINE_MS),
                "within_p2server_shared_hsm": bool(last_shared_hsm <= P2SERVER_DEADLINE_MS),
            })
    return rows


# ---------------------------------------------------------------------------
# 4. CAN bus error-rate / retransmission sensitivity
# ---------------------------------------------------------------------------

ERROR_RATES = (0.0, 1e-5, 1e-4, 1e-3, 5e-3, 1e-2)


def effective_can_wire_ms(frames: int, wire_ms: float, p_err: float) -> tuple[float, float]:
    """Return (expected_retransmissions, effective_wire_ms) under independent frame errors."""
    if p_err <= 0.0:
        return 0.0, wire_ms
    if p_err >= 1.0:
        raise ValueError("error rate must be < 1")
    retrans = frames * p_err / (1.0 - p_err)
    eff = wire_ms / (1.0 - p_err) + retrans * CAN_ERROR_RECOVERY_MS
    return retrans, eff


def error_rate_sweep(alg: str = "ML-DSA-44") -> list[dict]:
    rows: list[dict] = []
    combos = [
        ("classic", "Classic CAN 500k", "cache_ref"),
        ("canfd2m", "CAN-FD 500k/2M", "full_cert"),
        ("canfd2m", "CAN-FD 500k/2M", "cache_ref"),
        ("canfd5m", "CAN-FD 500k/5M", "full_cert"),
        ("canfd5m", "CAN-FD 500k/5M", "cache_ref"),
    ]
    for key, label, path in combos:
        base = simulate_uds29_exchange(key, alg, cert_path=path)
        profile = C.BUS_PROFILES[key]
        load = profile.default_background_load
        verify = base.ecu_cert_verify_ms + base.ecu_proof_verify_ms
        base_e2e = base.end_to_end_ms
        for p in ERROR_RATES:
            retrans, eff_wire = effective_can_wire_ms(base.frames_total, base.wire_ms, p)
            contention = eff_wire / (1.0 - load)
            e2e = contention + verify
            p_any = 1.0 - (1.0 - p) ** base.frames_total if p > 0 else 0.0
            rows.append({
                "transport": key,
                "label": label,
                "cert_path": path,
                "p_err": p,
                "frames_total": base.frames_total,
                "expected_retransmissions": round(retrans, 4),
                "p_any_error_pct": round(p_any * 100.0, 3),
                "wire_effective_ms": round(eff_wire, 3),
                "contention_ms": round(contention, 3),
                "ecu_compute_ms": round(verify, 3),
                "end_to_end_ms": round(e2e, 3),
                "inflation_pct_vs_zero_error": (0.0 if p == 0 else
                                                  round((e2e / base_e2e - 1.0) * 100.0, 2)),
                "within_automation_budget_200ms": bool(e2e <= AUTOMATION_BUDGET_MS),
                "within_p2server_5000ms": bool(e2e <= P2SERVER_DEADLINE_MS),
            })
    return rows


# ---------------------------------------------------------------------------
# Aggregate summary
# ---------------------------------------------------------------------------


def run_all_sweeps(alg: str = "ML-DSA-44") -> dict:
    return {
        "bitrate": bitrate_sweep(alg),
        "bus_load": bus_load_sweep(alg),
        "multi_ecu": multi_ecu_sweep(alg),
        "error_rate": error_rate_sweep(alg),
    }


def _print_bitrate(rows: list[dict]) -> None:
    print("\n== Bitrate sweep (ML-DSA-44) ==")
    print(f"{'profile':20s} {'path':10s} {'frames':>7s} {'wire ms':>9s} {'load ms':>9s} "
          f"{'ECU ms':>7s} {'e2e ms':>9s} {'<=200ms':>8s}")
    for r in rows:
        if not r["feasible"]:
            print(f"{r['label']:20s} {r['cert_path']:10s} {'INFEASIBLE (ISO-TP 4095 B)':>48s}")
            continue
        print(f"{r['label']:20s} {r['cert_path']:10s} {r['frames_total']:7d} "
              f"{r['wire_ms']:9.2f} {r['contention_ms']:9.2f} {r['ecu_compute_ms']:7.2f} "
              f"{r['end_to_end_ms']:9.2f} {str(r['within_automation_budget_200ms']):>8s}")


def _print_load(rows: list[dict]) -> None:
    print("\n== Bus-load sweep ==")
    print(f"{'transport':10s} {'path':10s} {'load%':>6s} {'contention ms':>14s} {'e2e ms':>9s} {'<=200ms':>8s}")
    for r in rows:
        print(f"{r['transport']:10s} {r['cert_path']:10s} {r['background_load_pct']:6.1f} "
              f"{r['contention_ms']:14.2f} {r['end_to_end_ms']:9.2f} "
              f"{str(r['within_automation_budget_200ms']):>8s}")


def _print_multi(rows: list[dict]) -> None:
    print("\n== Multi-ECU concurrent authentication ==")
    print(f"{'transport':10s} {'path':10s} {'N':>3s} {'add load%':>10s} {'last(parallel) ms':>18s} "
          f"{'last(shared HSM) ms':>20s} {'P2 ok':>6s}")
    for r in rows:
        print(f"{r['transport']:10s} {r['cert_path']:10s} {r['n_ecus']:3d} "
              f"{r['added_bus_load_1s_pct']:10.2f} {r['last_session_parallel_ecu_ms']:18.2f} "
              f"{r['last_session_shared_hsm_ms']:20.2f} "
              f"{str(r['within_p2server_parallel']):>6s}")


def _print_errors(rows: list[dict]) -> None:
    print("\n== CAN error-rate sensitivity ==")
    print(f"{'transport':10s} {'path':10s} {'p_err':>8s} {'frames':>7s} {'retrans':>8s} "
          f"{'P(any err)%':>11s} {'e2e ms':>9s} {'inflation%':>11s}")
    for r in rows:
        print(f"{r['transport']:10s} {r['cert_path']:10s} {r['p_err']:8.0e} {r['frames_total']:7d} "
              f"{r['expected_retransmissions']:8.3f} {r['p_any_error_pct']:11.2f} "
              f"{r['end_to_end_ms']:9.2f} {r['inflation_pct_vs_zero_error']:11.2f}")


if __name__ == "__main__":
    data = run_all_sweeps()
    _print_bitrate(data["bitrate"])
    _print_load(data["bus_load"])
    _print_multi(data["multi_ecu"])
    _print_errors(data["error_rate"])
