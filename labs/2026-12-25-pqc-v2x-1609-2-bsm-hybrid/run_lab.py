#!/usr/bin/env python3
"""Demo runner for Track 2 Lab: Post-Quantum Hybrid V2X (IEEE 1609.2 / NR-V2X)."""

from __future__ import annotations

from pqcv2x.detector import V2xPqcDetector
from pqcv2x.models import SCHEMES, compute_frame_size
from pqcv2x.simulator import build_attack_trace, run_attack_suite, simulate_density_sweep


def main() -> None:
    print("=== IEEE 1609.2 Frame Sizes (Routine vs Safety Event, Digest) ===")
    print(f"{'Scheme':<24} {'Routine(B)':>10} {'Safety(B)':>10} {'ImplicitCert(B)':>15} {'Q-Safe(Crit)':>12}")
    for name in SCHEMES:
        r = compute_frame_size(name, "DIGEST_8", "ROUTINE").total_bytes
        s = compute_frame_size(name, "DIGEST_8", "SAFETY_EVENT").total_bytes
        c = compute_frame_size(name, "IMPLICIT_CERT", "ROUTINE").total_bytes
        q = "YES" if compute_frame_size(name, "DIGEST_8", "SAFETY_EVENT").quantum_safe_frame else "NO"
        print(f"{name:<24} {r:>10} {s:>10} {c:>15} {q:>12}")

    print("\n=== 5G NR-V2X PC5 Mode 2 Density Sweep (N = 9, 27, 51, 75) ===")
    print(f"{'Scheme':<24} {'N':>4} {'Avg(B)':>8} {'PRR':>8} {'PIR(ms)':>9} {'RLC(ms)':>8} {'Miss3x':>8} {'CritPQC':>8}")
    for res in simulate_density_sweep():
        print(
            f"{res.scheme:<24} {res.vehicle_density:>4} {res.avg_bsm_bytes:>8.1f} "
            f"{res.prr * 100:>7.2f}% {res.pir_ms:>9.2f} {res.rlc_latency_ms:>8.2f} "
            f"{res.miss_rate_300ms * 100:>7.2f}% {res.critical_pqc_coverage * 100:>7.0f}%"
        )

    print("\n=== Attack Suite (Vulnerable vs Hardened) ===")
    outcomes = run_attack_suite()
    for o in outcomes:
        print(f"[{o.attack_id}] {o.name} -> vuln={'SUCCESS' if o.vulnerable_succeeded else 'FAIL'} | hardened={'BLOCKED' if o.hardened_blocked else 'ALLOW'}")

    print("\n=== 7-Rule V2X PQC IDS ===")
    detector = V2xPqcDetector()
    trace = build_attack_trace()
    alerts = detector.inspect(trace)
    for a in alerts:
        print(f"  - [{a.severity}] {a.rule_id} (seq={a.seq}, sender={a.sender_id}): {a.reason}")
    print(f"Total alerts: {len(alerts)}")


if __name__ == "__main__":
    main()
