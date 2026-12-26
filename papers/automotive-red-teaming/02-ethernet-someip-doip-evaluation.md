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

## 3.5 Guardrail Parameter Sweep (Added 2026-12-26)

`ethredteam/sweep.py` + `tests/test_sweep.py` (14 → **23 tests OK**, 9 new) sweeps the fixed
guardrail bounds to locate where each boundary actually sits and whether it collides with
legitimate diagnostics.  All sweeps are deterministic and offline.

**Table 5 — DoIP `TCP_Data` socket pool (`max_sockets` × `reserved_admin_slots`, 20 attacker RAs).**
Vulnerable exhaustion probe = `max_sockets − 1` (1 / 3 / 7 / 15 for 2 / 4 / 8 / 16); hardened
accepted = `max_sockets − reserved − 1`, blocked = 20 − accepted, active sockets never exceed
`max_sockets − reserved`, and `hardened_vuln_triggered = False` in all 12 rows.  Default
(4, 1): attacker gets **2 of 20** (18 blocked), pool holds 3 active sockets and leaves 1 slot
reserved for administration.

**Table 6 — SOME/IP-SD subscription quota (`per_peer` × `total`, 4 peers × 10 eventgroups = 40 requests).**
Vulnerable `VULN_SOMEIP_SD_SUBSCRIBE_FLOOD` fires at `per_peer + 1` (3 / 5 / 9 for 2 / 4 / 8).
Hardened accepted = `min(peers × per_peer, total)` — e.g. (4, 16) → **16 accepted / 24 rejected**;
(8, 32) → 32 / 8; (2, 8) → 8 / 32 — and accepted + rejected = 40 in every row.

**Table 7 — SOME/IP reliable length cap (`max_reliable_bytes` × declared payload).**
Hardened blocks iff `declared > cap` (10 MiB cap: 10 MiB allowed with **16 B** allocated —
incremental allocation, never the 10 MiB pre-allocation); vulnerable allocates the declared
length (100 MiB → 104,857,600 B) and crashes only above the 1.5 GiB service budget.

**Table 8 — Memory-budget crossover matrix (16 combos: budgets 64 / 256 / 1024 / 1536 MiB ×
declared 16 / 128 / 512 / 2048 MiB).**  Vulnerable crash ⇔ `declared > budget` (e.g. 64 MiB
budget: crash at 128 MiB+; 1536 MiB budget: crash only at 2048 MiB); hardened blocks all 16
rows because the 10 MiB `DEFAULT_MAX_MESSAGE_SIZE` cap is independent of heap size.

**Table 9 — DoIP payload cap (`max_payload_bytes` × declared 1 / 5 / 8 MiB).**  Hardened
blocks iff `declared > cap` (default 5 MiB: 5 MiB + 1 byte is NACKed, 8 MiB NACKed, no crash);
vulnerable crashes at 5 and 8 MiB against the default 5 MiB handler.

Take-away for the paper: the guardrail bounds are **step functions** whose crossover points are
fully predictable from the pool/quota/cap arithmetic, so the same sweep can be reused as a
sizing table (e.g. choose `reserved_admin_slots` ≥ 1 and `max_sockets ≤ 8` to cap an attacker
at ≤ 6 sockets while keeping legitimate tester capacity).
