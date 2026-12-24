# §3 Automotive Ethernet Extension: SOME/IP, SOME/IP-SD, and DoIP Red Teaming

> Added `2026-12-24` from `labs/2026-12-24-someip-doip-ethernet-redteam/`.

## 3.1 Motivation and Real-World Threat Basis

Modern zonal E/E architectures move diagnostic and service-oriented traffic onto Automotive Ethernet (`SOME/IP`, `SOME/IP-SD`, `DoIP`). Two 2026 findings demonstrate that stateless byte-level fuzzing misses critical memory- and state-machine vulnerabilities on these endpoints:

- **CVE-2026-91141 (`CERT/CC VU#128947`, `JVNVU#90363302`, COVESA `vsomeip <= 3.7.3`):** On reliable TCP endpoints, the 16-byte SOME/IP header's 32-bit `length` field is trusted to pre-allocate receive buffers before payload bytes arrive, enabling an unauthenticated single-packet ~4 GiB allocation (OOM kill on a 1.5 GiB-capped service). Fixed in `vsomeip 3.7.4` with `DEFAULT_MAX_MESSAGE_SIZE = 10 MiB`.
- **TRATON AB DoIP HiL Fuzzing Study (`arXiv:2612.16775`, Dec 2026):** Across 788,832 DoIP packets against a QNX-based DoIP ECU, socket exhaustion (`TCP_Data`), session interruption, and oversized header fuzzing (`>5 MiB`) caused diagnostic disruption and memory-exhaustion crashes requiring manual ECU reboot.

## 3.2 Benchmark Results (Table 4)

| Engine | Probes | Seeds | Avg Vulns Found (/6) | Vulnerable Crashes | Hardened Blocks |
|---|---:|---:|---:|---|---|
| `RandomEthernetFuzzer` | 600 | 10 | **2.30 / 6** | Rare OOM/header hits | — |
| `StatefulEthernetRedTeamFuzzer` | **18** | 1 (det.) | **6.00 / 6** | SOME/IP OOM & DoIP mem exhaust | **6 / 6 blocked** (`0/6` found) |

Per-vulnerability first-discovery probe index (`StatefulEthernetRedTeamFuzzer`):

1. `VULN_SOMEIP_TCP_LENGTH_OOM` (`CVE-2026-91141`): probe **#1** (`declared_length=3,000,000,008`, `actual=0 B`)
2. `VULN_SOMEIP_SD_SPOOF_HIJACK` (Iehira & Inoue 2024/2026): probe **#2** (unauthenticated `OfferService` hijacking `(0x1234, 0x0001)`)
3. `VULN_SOMEIP_SD_SUBSCRIBE_FLOOD`: probe **#11** (9th distinct `SubscribeEventgroup` from same peer)
4. `VULN_DOIP_SESSION_INTERRUPTION` (`arXiv:2612.16775`): probe **#13** (competing `RoutingActivationRequest` for active SA `0x0E00`)
5. `VULN_DOIP_SOCKET_EXHAUSTION` (`arXiv:2612.16775`): probe **#16** (`TCP_Data` pool exhausted)
6. `VULN_DOIP_HEADER_MEM_EXHAUST` (`arXiv:2612.16775`): probe **#18** (`declared_length=6,291,456 > 5 MiB`, `actual=16 B`)

## 3.3 Closed-Loop IDS Detection

Our 10-rule Automotive Ethernet IDS (`ethredteam/detector.py`) raises **10 alerts** on the vulnerable red-team trace (`detect.py attack`, exit code `2`) and **0 alerts** on the benign baseline (`detect.py benign`, exit code `0`).

## 3.4 Key References

- CERT/CC Vulnerability Note **VU#128947** / **CVE-2026-91141** (COVESA `vsomeip <= 3.7.3`, fixed in `3.7.4`, Oct 2026).
- K.-Y. Liang (TRATON AB), *"An Industry Experience on Exploring Attack Scenario Generation for Automotive Ethernet: Focus on DoIP"*, `arXiv:2612.16775`, Dec 2026.
- K. Iehira & H. Inoue, *"Feasibility Assessment of Denial-of-Service Attacks by Analyzing SOME/IP-SD State Transition Models"*, IEEE COMPSAC 2024; ASTESJ 2026.
- J. Heo, H. Kim, & H. Jo, *"A domain key-based secure SOME/IP protocol"*, PLOS One, Sep 2025.
- T. Lauser et al., *"Security Protocols for Ethernet-Based In-Vehicle Communication"*, IEEE VNC 2024.
