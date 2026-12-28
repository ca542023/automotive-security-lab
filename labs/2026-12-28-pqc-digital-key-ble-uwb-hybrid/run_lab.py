#!/usr/bin/env python3
"""Demo runner — Track 2 Lab: PQC Digital Key (CCC Digital Key 3.x/4.x · BLE/UWB hybrid)."""

from __future__ import annotations

from dkey import constants as C
from dkey.attacks import build_attack_trace, build_benign_trace, build_hardened_trace, run_attack_suite
from dkey.detector import DigitalKeyIdsDetector
from dkey.protocol import (
    ACCEPT_SIZE,
    CONFIRM_SIZE,
    handshake_message_sizes,
    handshake_total_bytes,
    hello_size,
    phone_auth_size,
    phone_kex_size,
    vehicle_kex_size,
)
from dkey.sweep import (
    benchmark_crypto,
    benchmark_hardened_session,
    sweep_ble_mtu,
    sweep_delegation,
    sweep_multi_vehicle,
    sweep_packet_loss,
    sweep_revocation_delay,
    sweep_uwb_attack_strength,
    sweep_uwb_noise,
)


def _section(title: str) -> None:
    print("\n" + "=" * 78)
    print(title)
    print("=" * 78)


def main() -> None:
    _section("1. Handshake message sizes (lab structural model, FIPS 203/204 byte sizes)")
    print(f"{'Message':<26} {'CLASSICAL(B)':>13} {'HYBRID(B)':>11}")
    rows = [
        ("HELLO", hello_size("DK-OWNER-0001"), hello_size("DK-OWNER-0001")),
        ("VEHICLE_ACCEPT", ACCEPT_SIZE, ACCEPT_SIZE),
        ("PHONE_KEX", phone_kex_size(C.SUITE_CLASSICAL), phone_kex_size(C.SUITE_HYBRID)),
        ("VEHICLE_KEX", vehicle_kex_size(C.SUITE_CLASSICAL), vehicle_kex_size(C.SUITE_HYBRID)),
        ("PHONE_AUTH", phone_auth_size(C.SUITE_CLASSICAL), phone_auth_size(C.SUITE_HYBRID)),
        ("VEHICLE_CONFIRM", CONFIRM_SIZE, CONFIRM_SIZE),
        ("TOTAL", handshake_total_bytes(C.SUITE_CLASSICAL), handshake_total_bytes(C.SUITE_HYBRID)),
    ]
    for name, c, h in rows:
        print(f"{name:<26} {c:>13} {h:>11}")
    print("FIPS sizes: ML-KEM-768 ek=1184 ct=1088 | ML-DSA-44 pk=1312 sig=2420 | ECDH P-256 pub=65 | ECDSA sig=64")

    _section("2. BLE ATT MTU × connection interval sweep (HYBRID handshake, 2M PHY, 0% loss)")
    for r in sweep_ble_mtu():
        if r["suite"] != "HYBRID":
            continue
        print(
            f"MTU={r['att_mtu']:>3} B  CI={r['conn_interval_ms']:>4.1f} ms  fragments={r['fragments']:>3}  "
            f"LL-pkts={r['ll_packets']:>3}  events={r['connection_events']:>3}  air={r['airtime_ms']:>6.1f} ms  "
            f"latency={r['latency_ms']:>7.2f} ms  {'OK' if r['within_deadline'] else 'TIMEOUT'}"
        )

    _section("3. Packet-loss sweep (HYBRID, 200 Monte-Carlo trials per cell, 3 s deadline)")
    for r in sweep_packet_loss():
        print(
            f"MTU={r['att_mtu']:>3}  CI={r['conn_interval_ms']:>4.1f} ms  loss={r['loss_rate'] * 100:>4.1f}%  "
            f"completed={r['completed']:>3}/{r['trials']} ({r['completion_rate'] * 100:>5.1f}%)  "
            f"mean={r['mean_latency_ms']} ms  expected={r['expected_latency_ms']} ms"
        )

    _section("4. Attack suite — VULNERABLE vs HARDENED")
    outcomes = run_attack_suite()
    for o in outcomes:
        v = "SUCCEED" if o.vulnerable_succeeded else "FAIL"
        h = "BLOCKED" if o.hardened_blocked else "ALLOW"
        print(f"[{o.attack_id}] {o.name}")
        print(f"      vuln={v} ({o.vulnerable_reason}) | hardened={h} ({o.hardened_reason})")
        print(f"      ref: {o.reference}")
        print(f"      v-metrics: {o.vulnerable_metrics}")
        print(f"      h-metrics: {o.hardened_metrics}")

    _section("5. 16-rule IDS over telemetry traces")
    for label, trace in (
        ("attack (vulnerable)", build_attack_trace()),
        ("attack (hardened)", build_hardened_trace()),
        ("benign (hardened)", build_benign_trace()),
    ):
        alerts = DigitalKeyIdsDetector().inspect(trace)
        rules = sorted({a.rule_id for a in alerts})
        print(f"{label:<22} events={len(trace):>3}  alerts={len(alerts):>3}  distinct_rules={len(rules):>2}")
        for rule in rules:
            n = sum(1 for a in alerts if a.rule_id == rule)
            print(f"    - {rule} × {n}")

    _section("6. Revocation propagation lag sweep (revoked depth-2 friend key, epoch 42 vs view 42-lag)")
    for r in sweep_revocation_delay():
        print(
            f"lag={r['revocation_lag_epochs']:>2} epoch(s)  "
            f"vulnerable={r['vulnerable_decision']:<7} ({r['vulnerable_reason']})  "
            f"hardened={r['hardened_decision']:<5} ({r['hardened_reason']})"
        )

    _section("7. Multi-vehicle simultaneous pairing (phone max 3 concurrent connections, MTU 247, 15 ms)")
    for r in sweep_multi_vehicle():
        print(
            f"{r['suite']:<9} vehicles={r['vehicles']:>2}  batches={r['batches']:>2}  "
            f"single={r['single_handshake_ms']:>7.2f} ms  last-batch={r['last_batch_latency_ms']:>8.2f} ms  "
            f"{'OK' if r['all_within_deadline'] else 'EXCEEDS 3 s'}"
        )

    _section("8. Key-sharing delegation depth sweep")
    for r in sweep_delegation():
        print(
            f"depth={r['depth']}  vulnerable={r['vulnerable_decision']:<7} ({r['vulnerable_reason']})  "
            f"hardened={r['hardened_decision']:<5} ({r['hardened_reason']})"
        )

    _section("9. UWB distance-reduction strength sweep (true 12.0 m → fake 0.6 m)")
    for r in sweep_uwb_attack_strength():
        print(
            f"attacked rounds={r['attacked_rounds']:>2}/20  "
            f"vulnerable={r['vulnerable_decision']:<7} d={r['vulnerable_distance_m']} m  "
            f"hardened={r['hardened_decision']:<5} ({r['hardened_reason']})"
        )

    _section("10. Benign UWB noise false-reject sweep (hardened spread gate 0.6 m, 500 trials)")
    for r in sweep_uwb_noise():
        print(
            f"noise ±{r['noise_amplitude_ns']:.2f} ns (±{r['noise_amplitude_m']:.3f} m)  "
            f"mean spread={r['mean_spread_m']:.3f} m  p95={r['p95_spread_m']:.3f} m  "
            f"false-reject={r['false_reject_rate'] * 100:.1f}%"
        )

    _section("11. Crypto micro-benchmarks (real primitives, cryptography / OpenSSL)")
    for r in benchmark_crypto():
        print(f"{r['operation']:<40} mean={r['mean_us']:>9.1f} µs")
    sess = benchmark_hardened_session()
    print(f"End-to-end HARDENED session (incl. crypto + UWB, n={sess['n']}): "
          f"mean={sess['mean_us']:.1f} µs  p50={sess['p50_us']:.1f}  p95={sess['p95_us']:.1f}  max={sess['max_us']:.1f} µs")


if __name__ == "__main__":
    main()
