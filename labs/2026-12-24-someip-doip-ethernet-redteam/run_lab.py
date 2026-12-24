"""CLI demo runner: Random vs Stateful Ethernet red teaming + Vulnerable vs Hardened + IDS."""

from __future__ import annotations

from ethredteam.constants import ALL_VULNS
from ethredteam.detector import detect_events
from ethredteam.fuzzer import run_random_fuzzer, run_stateful_fuzzer
from ethredteam.targets import DoipNode, SomeipEndpoint


def main() -> None:
    print("=== Track 3: Automotive Ethernet (SOME/IP + DoIP) Stateful Red Teaming ===\n")

    # 1. Multi-seed Random fuzzer vs Vulnerable target
    rand_hits = []
    for s in range(10):
        res_r = run_random_fuzzer(SomeipEndpoint(hardened=False), DoipNode(hardened=False), budget=600, seed=s)
        rand_hits.append(len(res_r.vulns_found))
    avg_rand = sum(rand_hits) / len(rand_hits)
    print(f"[RandomEthernetFuzzer | 10 seeds x 600 probes] avg vulns found: {avg_rand:.2f} / {len(ALL_VULNS)}")

    # 2. Stateful red-team fuzzer vs Vulnerable target
    vuln_someip = SomeipEndpoint(hardened=False)
    vuln_doip = DoipNode(hardened=False)
    res_s = run_stateful_fuzzer(vuln_someip, vuln_doip)
    print(f"[StatefulEthernetRedTeamFuzzer | VULNERABLE] probes={res_s.probes_sent}, found={len(res_s.vulns_found)} / {len(ALL_VULNS)}")
    for v in ALL_VULNS:
        idx = res_s.vulns_found.get(v)
        print(f"  - {v}: probe #{idx} | {res_s.reproducers.get(v, 'NOT FOUND')}")

    # 3. Stateful red-team fuzzer vs Hardened target
    hard_someip = SomeipEndpoint(hardened=True)
    hard_doip = DoipNode(hardened=True)
    res_h = run_stateful_fuzzer(hard_someip, hard_doip)
    print(f"\n[StatefulEthernetRedTeamFuzzer | HARDENED] probes={res_h.probes_sent}, found={len(res_h.vulns_found)} / {len(ALL_VULNS)}")

    # 4. IDS evaluation
    alerts_v = detect_events(res_s.events)
    alerts_h = detect_events(res_h.events)
    print(f"\n[IDS] alerts on VULNERABLE trace: {len(alerts_v)} | alerts on HARDENED trace: {len(alerts_h)}")
    for a in alerts_v[:10]:
        print(f"  [{a.severity}] {a.rule_id} ({a.peer_ip}) — {a.summary}")


if __name__ == "__main__":
    main()
