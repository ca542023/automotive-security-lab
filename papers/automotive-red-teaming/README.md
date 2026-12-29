# Safety-Enveloped Stateful Red Teaming for Automotive Diagnostic Protocols (Working Paper — Track 3)

**Target Venues:** USENIX Security · IEEE S&P · ACM CCS · NDSS · USENIX VehicleSec · ESCAR Europe

## Structure

- [`01-introduction-and-threat-model.md`](01-introduction-and-threat-model.md) — §1 Introduction, §2 System & Threat Model, Prior Work Comparison (4-tier security venues & VehicleSec/ESCAR), Initial Benchmark Tables 1–3, ISO/SAE 21434 & UNECE R155 TARA.
- [`02-ethernet-someip-doip-evaluation.md`](02-ethernet-someip-doip-evaluation.md) — §3 Automotive Ethernet Extension (SOME/IP, SOME/IP-SD, DoIP) modeled on `CVE-2026-91141` (`VU#128947`) and `arXiv:2612.16775`; §3.5 guardrail parameter sweep (Tables 5–9, 2026-12-26).
- [`03-ev-charging-iso15118-20-ocpp-evaluation.md`](03-ev-charging-iso15118-20-ocpp-evaluation.md) — §4 EV Charging Extension (ISO 15118-20 Plug & Charge / V2G, OCPP 2.0.1): PnC relay (`arXiv:2512.15966`, VehicleSec 2026), CCS deployment measurement (USENIX Security 2025), DCeption (`arXiv:2601.15515`), Race to Charge (`CVE-2026-33015/33014`), `CVE-2026-40932`, `CVE-2026-25851`, `CVE-2025-5517`; Tables 4-1–4-10, TARA, 2026-12-27; §4.8 compound attacks C1–C6, stop-race window sweep, 30-seed fuzzer curves (Tables 4-11–4-13), 2026-12-29.
- *Planned §5–§6:* Closed-Loop IDS Rule Synthesis, Multi-ECU HIL Evaluation, Responsible Disclosure Guidelines.

## Progress Log

- **2026-12-29:** Extended §4.8 compound sweeps (`evcharge/compound_sweep.py`, `tests/test_compound_sweep.py`: 32 → **38 tests OK**) — 6 chained attacks C1–C6 (vulnerable 6/6 succeed, hardened 6/6 contained with 0 vulns; C6 authenticated-WS profile PDoS blocked by `PROFILE_REJECTED`), 55-row OCPP stop-race window sweep (vulnerable restart iff `delay < settle W`, 30/55 open; hardened 0 restarts, `STOP_LATCHED`), 30-seed × 600-probe fuzzer curves (random mean **1.17/6**, SDP 100 %, WS 13.3 %, stop race 3.3 %, three flaws 0 %; stateful 6/6 at probe 15).
- **2026-12-27:** Added §4 EV charging extension (`labs/2026-12-27-iso15118-20-ev-charging-ocpp-redteam/`: **32 tests OK**) — 16-probe stateful red-team sequence finds **6/6** modeled flaws on the vulnerable target vs **1.30/6** avg for the random fuzzer (10 seeds × 600 probes), **0/6** on the hardened target; 15-rule IDS (16 alerts / 14 rules vulnerable, 14 alerts / 13 rules hardened, 0 benign); 6 guardrail sweeps / **144 rows** (Tables 4-5–4-10); guard latency 1.0–2.5 µs mean; TARA table.
- **2026-12-26:** Added §3.5 guardrail parameter sweep (`ethredteam/sweep.py`, `tests/test_sweep.py`: 14 → **23 tests OK**) — DoIP socket pool × reserved admin slots (12 rows), SOME/IP-SD subscription quota (9 rows), reliable length cap (16 rows), memory-budget crossover matrix (16 rows), DoIP payload cap (9 rows); Tables 5–9.
- **2026-12-24:** Added §3 Automotive Ethernet extension (`CVE-2026-91141`, `arXiv:2612.16775`, Iehira & Inoue 2024/2026) and Table 4 from `labs/2026-12-24-someip-doip-ethernet-redteam/` (14 tests OK; Stateful 6/6 in 18 probes vs Random 2.30/6 in 600 probes; 10 IDS alerts).
- **2026-12-21:** Drafted §1 Introduction and §2 System & Threat Model with 2026 CVE case studies (CVE-2026-54413, GHSA-ph4f-7v39-8hgm, CVE-2026-37530) and experimental Tables 1–3 from `labs/2026-12-21-uds-stateful-redteam-fuzzer/`.
