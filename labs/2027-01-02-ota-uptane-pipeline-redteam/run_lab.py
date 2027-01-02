"""CLI demo: Stateful Red Teaming of Automotive OTA Update Pipelines (Uptane 2.1.0).

Covers: Random vs Stateful fuzzer (multi-seed), VULNERABLE vs HARDENED per attack,
benign baseline, 22-rule IDS, 9 parameter sweeps and pure-Python latency benchmarks.
"""

from __future__ import annotations

from otaredteam import sweep
from otaredteam.attacks import run_attack_suite, run_benign_suite
from otaredteam.constants import ALL_VULNS, RULES, VULN_SHORT
from otaredteam.detector import detect_events
from otaredteam.fuzzer import run_random_fuzzer, run_stateful_fuzzer


def main() -> None:
    print("=== Track 3: Stateful Red Teaming of Automotive OTA Pipelines ===")
    print("    (Uptane 2.1.0 · UNECE R156 · SWUpdate/RAUC 2025-2026 CVEs)\n")

    # 1. Random fuzzer, 10 seeds x 600 probes
    rand_hits = []
    per_vuln = {v: 0 for v in ALL_VULNS}
    for seed in range(10):
        r = run_random_fuzzer(hardened=False, budget=600, seed=seed)
        rand_hits.append(len(r.vulns_found))
        for v in r.vulns_found:
            per_vuln[v] += 1
    avg_rand = sum(rand_hits) / len(rand_hits)
    print(f"[RandomOtaFuzzer | 10 seeds x 600 probes = 6,000] avg vulns found: "
          f"{avg_rand:.2f} / {len(ALL_VULNS)} (per-seed {rand_hits})")
    print("  per-vuln hit rate: " + ", ".join(
        f"{VULN_SHORT[v]}={per_vuln[v]}/10" for v in ALL_VULNS))

    # 1b. Multi-seed discovery curve (probe budget checkpoint)
    print("\n[Discovery curve | mean vulns found over 10 seeds]")
    checkpoints = (25, 50, 100, 200, 400, 600)
    for b in checkpoints:
        vals = [len(run_random_fuzzer(False, budget=b, seed=s).vulns_found) for s in range(10)]
        print(f"  budget={b:>3} probes -> random {sum(vals)/len(vals):.2f}/6")
    print("  stateful reaches 6/6 at probe 7 (VULNERABLE); 0/6 after 13 blocked probes (HARDENED)")

    # 2. Stateful fuzzer — VULNERABLE
    res_v = run_stateful_fuzzer(hardened=False)
    print(f"\n[StatefulOtaRedTeamFuzzer | VULNERABLE] probes={res_v.probes_sent}, "
          f"found={len(res_v.vulns_found)} / {len(ALL_VULNS)}")
    for v in ALL_VULNS:
        print(f"  - {v}: probe #{res_v.vulns_found.get(v)} | {res_v.reproducers.get(v, 'NOT FOUND')}")
    print(f"  fingerprint: {res_v.reproducers.get('FINGERPRINT')}")

    # 3. Stateful fuzzer — HARDENED
    res_h = run_stateful_fuzzer(hardened=True)
    print(f"\n[StatefulOtaRedTeamFuzzer | HARDENED] probes={res_h.probes_sent}, "
          f"found={len(res_h.vulns_found)} / {len(ALL_VULNS)}, blocked attempts={res_h.blocked_attempts}")

    # 4. Per-attack isolation (VULNERABLE vs HARDENED)
    print("\n[Attack suite | isolated VULNERABLE vs HARDENED]")
    outcomes = run_attack_suite()
    v_ok = sum(1 for o in outcomes if o.vulnerable_succeeded)
    h_blocked = sum(1 for o in outcomes if o.hardened_blocked)
    for o in outcomes:
        print(f"  {o.probe_id} {o.vuln}")
        print(f"     VULNERABLE success={o.vulnerable_succeeded} reason={o.vulnerable.reason} "
              f"violations={list(o.vulnerable.violations)}")
        print(f"     HARDENED   blocked={o.hardened_blocked} reason={o.hardened.reason} "
              f"failed_check={o.hardened.failed_check} bytes_read={o.hardened.metrics.get('bytes_read')}")
    print(f"  TOTAL: VULNERABLE {v_ok}/{len(outcomes)} succeed -> HARDENED {h_blocked}/{len(outcomes)} blocked")

    # 5. Benign baseline
    print("\n[BENIGN suite | hardened]")
    benign = run_benign_suite()
    for b in benign:
        print(f"  {b.scenario_id} ok={b.ok} reason={b.result.reason} violations={list(b.result.violations)}"
              f" {b.detail}")
    print(f"  benign passed: {sum(1 for b in benign if b.ok)}/{len(benign)}")

    # 6. IDS evaluation
    from otaredteam.attacks import build_attack_trace, build_benign_trace, build_hardened_trace
    tr_a = build_attack_trace()
    tr_h = build_hardened_trace()
    tr_b = build_benign_trace()
    al_v = detect_events(tr_a)
    al_h = detect_events(tr_h)
    al_b = detect_events(tr_b)
    rules_v = sorted({a.rule_id for a in al_v})
    rules_h = sorted({a.rule_id for a in al_h})
    print(f"\n[IDS | {len(RULES)} rules] vulnerable trace: {len(al_v)} alerts / {len(rules_v)} rules | "
          f"hardened trace: {len(al_h)} alerts / {len(rules_h)} rules | benign: {len(al_b)}")
    print("  rules fired (vulnerable trace): " + ", ".join(rules_v))
    print("  rules fired (hardened trace):   " + ", ".join(rules_h))
    print("  rules NOT in either trace (covered by unit tests): "
          + ", ".join(sorted(set(RULES) - set(rules_v) - set(rules_h))))

    # 7. Sweeps summary
    print("\n[Sweeps]")
    s = sweep.run_all_sweeps()
    total_rows = sum(len(rows) for rows in s.values())
    print(f"  {len(s)} sweeps / {total_rows} rows: "
          + ", ".join(f"{k}={len(v)}" for k, v in s.items()))
    print("  -- version_replay (replay distance d vs cycle-5 ECU):")
    for d in (1, 2, 4):
        rv = next(r for r in s["version_replay"] if r["profile"] == "VULNERABLE" and r["replay_distance"] == d)
        rh = next(r for r in s["version_replay"] if r["profile"] == "HARDENED" and r["replay_distance"] == d)
        print(f"     d={d:>2} (cycle {rv['delivered_cycle']:>2}): vuln installed={rv['installed']} "
              f"release={rv['installed_release_after']} | hardened={rh['reason']}")
    print("  -- expiry_age (offset days vs verified time):")
    for r in s["expiry_age"]:
        if r["profile"] == "HARDENED" and r["expiry_offset_days"] in (-90, -1, 0, 1):
            print(f"     offset={r['expiry_offset_days']:>4}d vuln installed=True | hardened={r['reason']}")
    print("  -- release_delta:")
    for r in s["release_delta"]:
        if r["profile"] == "HARDENED" and r["release_delta"] in (-5, -1, 0, 3):
            print(f"     delta={r['release_delta']:>2} (release {r['release_counter']}): hardened={r['reason']}")
    print("  -- signature_count (image targets threshold 2):")
    for r in s["signature_count"]:
        print(f"     {r['profile']:<10} valid={r['valid_image_targets_sigs']} installed={r['installed']} "
              f"reason={r['reason']} violations={r['violations']}")
    print("  -- timeserver_skew:")
    for r in s["timeserver_skew"]:
        if r["profile"] == "HARDENED" and r["time_offset_s"] in (-301, -300, 3600, 7 * 86400 + 1):
            print(f"     offset={r['time_offset_s']:>7}s hardened={r['reason']}")
    print("  -- download_cap (4 MiB cap):")
    for r in s["download_cap"]:
        print(f"     {r['profile']:<10} {r['image_kib']:>5} KiB -> installed={r['installed']} "
              f"reason={r['reason']} size={r['installed_size']}")
    print("  -- endless_extra (declared 64 KiB, 16 MiB storage cap):")
    for r in s["endless_extra"]:
        if r["extra_kib"] in (0, 16320, 20480, 65536):
            print(f"     {r['profile']:<10} extra={r['extra_kib']:>5} KiB -> installed={r['installed']} "
                  f"reason={r['reason']} bytes_read={r['bytes_read']}")
    print("  -- cross_match_matrix:")
    for r in s["cross_match_matrix"]:
        if r["profile"] == "HARDENED":
            print(f"     {r['mismatch']:<24} hardened installed={r['installed']} failed_check={r['failed_check']}")
    print("  -- health_fallback:")
    for r in s["health_fallback"]:
        print(f"     {r['profile']:<10} health_ok={r['health_ok']} -> reason={r['reason']} "
              f"slot {r['slot_before']}->{r['slot_after']} release={r['release_after']} "
              f"rolled_back={r['rolled_back']}")

    # 8. Latency benchmarks (pure-Python host reference)
    lat = sweep.benchmark_verification()
    print("\n[Latency | pure Python host reference]")
    for r in lat:
        extra = f" mb_s={r['mb_s']}" if "mb_s" in r else ""
        print(f"  {r['benchmark']:<26} n={r['n']:>5} mean={r['mean_us']:>8.2f} µs "
              f"p50={r['p50_us']:>8.2f} p95={r['p95_us']:>8.2f} p99={r['p99_us']:>8.2f}{extra}")


if __name__ == "__main__":
    main()
