#!/usr/bin/env python3
"""Demo runner — Track 2 Lab: PQC Hybrid ECU Secure Boot & Hardware Root-of-Trust."""

from __future__ import annotations

from sboot import constants as C
from sboot.attacks import (
    build_attack_trace,
    build_benign_trace,
    build_hardened_trace,
    run_attack_suite,
    run_benign_suite,
)
from sboot.bootloader import boot
from sboot.detector import BootIdsDetector
from sboot.sweep import (
    attack_latency_table,
    benchmark_real_crypto,
    sweep_accel_ratio,
    sweep_boot_budget_dos,
    sweep_chain_depth,
    sweep_hbs_parameters,
    sweep_image_size,
    sweep_manifest_suites,
    sweep_version_policy,
)


def _section(title: str) -> None:
    print("\n" + "=" * 78)
    print(title)
    print("=" * 78)


def main() -> None:
    _section("1. Manifest & signature sizes (FIPS 204 / FIPS 186-5 / SP 800-208 modelled)")
    print(f"{'profile':<42} {'manifest B':>10} {'headroom 8K':>11} {'fits':>5}")
    for r in sweep_manifest_suites():
        print(f"{r['profile']:<42} {r['manifest_bytes']:>10} {r['headroom_8k']:>11} "
              f"{'YES' if r['fits_8k'] else 'NO':>5}")

    _section("2. Attack suite — VULNERABLE (legacy) vs HARDENED bootloader")
    for o in run_attack_suite():
        v, h = o.vulnerable, o.hardened
        print(f"[{o.probe_id}] {o.family}")
        print(f"      vuln: {'SUCCEED' if o.vulnerable_succeeded else 'FAIL'} "
              f"status={v.status} reason={v.reason} svn={v.svn} {v.elapsed_ms:.2f} ms "
              f"attempts={v.attempts}")
        print(f"      hard: {'BLOCKED' if o.hardened_blocked else 'ALLOW'} "
              f"status={h.status} reason={h.reason} {h.elapsed_ms:.2f} ms "
              f"attempts={h.attempts}")
        print(f"      ref:  {o.reference}")

    _section("3. Benign boot scenarios (HARDENED)")
    for b, r, ok in run_benign_suite():
        print(f"[{b.scenario_id}] {'OK ' if ok else 'FAIL'} {b.title} -> {r.status} "
              f"slot={r.slot} svn={r.svn} floor_after={r.floor_after} {r.elapsed_ms:.2f} ms")

    _section("4. Cold-boot latency model — HSM_SHA_ECC engine, selected image sizes")
    rows = sweep_image_size(sizes_kib=(64, 512, 1536, 3072, 6042), engines=("HSM_SHA_ECC",))
    print(f"{'suite':<34} {'KiB':>5} {'hash ms':>9} {'verify ms':>10} {'total ms':>9} "
          f"{'≤10':>4} {'≤30':>4} {'≤100':>5}")
    for r in rows:
        print(f"{r['suite']:<34} {r['image_kib']:>5} {r['hash_ms']:>9.2f} {r['verify_ms']:>10.2f} "
              f"{r['total_ms']:>9.2f} {'Y' if r['within_10ms'] else '.':>4} "
              f"{'Y' if r['within_30ms'] else '.':>4} {'Y' if r['within_100ms'] else '.':>5}")

    _section("5. Acceleration ratio sweep (1.5 MiB image, uniform x1..x64 over SW_NOACCEL)")
    for r in sweep_accel_ratio():
        if r["suite"].endswith("ML-DSA-44"):
            print(f"x{r['factor']:<3} sha={r['sha256_mb_s']:>5.1f} MB/s total={r['total_ms']:>8.2f} ms "
                  f"hash_share={r['hash_share'] * 100:>5.1f}%  max img @100ms="
                  f"{r['max_image_mib_100ms']:>5.2f} MiB")

    _section("6. Boot-chain depth sweep (HSM_SHA_ECC, 1.5 MiB app + 32 KiB stages)")
    for r in sweep_chain_depth():
        print(f"{r['suite']:<34} depth={r['depth']} total={r['total_ms']:>6.2f} ms "
              f"(app {r['app_ms']:.2f} + {r['depth'] - 1} x stage {r['stage_ms']:.2f}) "
              f"≤100ms={'Y' if r['within_100ms'] else 'N'}")

    _section("7. Rollback-floor sweep (floor=12, real boot() calls)")
    for r in sweep_version_policy():
        print(f"svn={r['svn']}  vuln_booted={str(r['vuln_booted']):<5} "
              f"hardened_booted={str(r['hardened_booted']):<5} hardened={r['hardened_reason']}")

    _section("8. Stateful HBS (SP 800-208) parameter model — top rows")
    print(f"{'name':<26} {'sig B':>6} {'verify calls':>12} {'SW ms':>9} {'HW ms':>8} {'fits8K':>6}")
    for r in sweep_hbs_parameters():
        print(f"{r['name']:<26} {r['sig_bytes']:>6} {r['verify_hash_calls']:>12} "
              f"{r['verify_ms_sw']:>9.2f} {r['verify_ms_hw']:>8.3f} "
              f"{'Y' if r['fits_8k_header'] else 'N':>6}")

    _section("9. Boot-budget DoS model (hybrid ML-DSA-65, 64 KiB, HSM_SHA_ECC)")
    for r in sweep_boot_budget_dos():
        print(f"attempts={r['attempts']} legacy={r['legacy_ms']:>7.2f} ms "
              f"({'OVER' if r['legacy_exceeds_100ms'] else 'ok'})  "
              f"hardened fast-fail={r['hardened_fastfail_ms']:.2f} ms")

    _section("10. Host micro-benchmark — real FIPS 204 / FIPS 186-5 (cryptography 50.x)")
    bm = benchmark_real_crypto()
    for k, v in bm.items():
        print(f"{k:<22} {v}")

    _section("11. IDS — 18-rule boot telemetry detector")
    for name, fn in (("attack (vulnerable)", build_attack_trace),
                     ("hardened attack", build_hardened_trace),
                     ("benign", build_benign_trace)):
        tr = fn()
        alerts = BootIdsDetector().inspect(tr)
        rules = sorted({a.rule_id for a in alerts})
        print(f"{name:<20} events={len(tr):>3} alerts={len(alerts):>2} rules={len(rules):>2}")

    _section("12. Per-probe latency summary")
    for r in attack_latency_table():
        print(f"{r['probe']:<4} vuln {r['vuln_ms']:>7.2f} ms ({r['vuln_reason']})  "
              f"hardened {r['hardened_ms']:>7.2f} ms ({r['hardened_reason']})")

    # keep a single boot() reference so the import is exercised in the demo
    res = boot(run_benign_suite()[0][0].env, C.HARDENED)
    print(f"\nReference B1 boot: {res.status} in {res.elapsed_ms:.2f} ms "
          f"(hash {res.latency_parts['hash']:.2f} + verify "
          f"{res.latency_parts['ecdsa'] + res.latency_parts['mldsa']:.2f})")


if __name__ == "__main__":
    main()
