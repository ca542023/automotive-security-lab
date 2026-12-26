# Safety-Enveloped Stateful Red Teaming for Automotive Diagnostic Protocols (Working Paper — Track 3)

**Target Venues:** USENIX Security · IEEE S&P · ACM CCS · NDSS · USENIX VehicleSec · ESCAR Europe

## Structure

- [`01-introduction-and-threat-model.md`](01-introduction-and-threat-model.md) — §1 Introduction, §2 System & Threat Model, Prior Work Comparison (4-tier security venues & VehicleSec/ESCAR), Initial Benchmark Tables 1–3, ISO/SAE 21434 & UNECE R155 TARA.
- [`02-ethernet-someip-doip-evaluation.md`](02-ethernet-someip-doip-evaluation.md) — §3 Automotive Ethernet Extension (SOME/IP, SOME/IP-SD, DoIP) modeled on `CVE-2026-91141` (`VU#128947`) and `arXiv:2612.16775`; §3.5 guardrail parameter sweep (Tables 5–9, 2026-12-26).
- *Planned §4–§6:* Closed-Loop IDS Rule Synthesis, Multi-ECU HIL Evaluation, Responsible Disclosure Guidelines.

## Progress Log

- **2026-12-26:** Added §3.5 guardrail parameter sweep (`ethredteam/sweep.py`, `tests/test_sweep.py`: 14 → **23 tests OK**) — DoIP socket pool × reserved admin slots (12 rows), SOME/IP-SD subscription quota (9 rows), reliable length cap (16 rows), memory-budget crossover matrix (16 rows), DoIP payload cap (9 rows); Tables 5–9.
- **2026-12-24:** Added §3 Automotive Ethernet extension (`CVE-2026-91141`, `arXiv:2612.16775`, Iehira & Inoue 2024/2026) and Table 4 from `labs/2026-12-24-someip-doip-ethernet-redteam/` (14 tests OK; Stateful 6/6 in 18 probes vs Random 2.30/6 in 600 probes; 10 IDS alerts).
- **2026-12-21:** Drafted §1 Introduction and §2 System & Threat Model with 2026 CVE case studies (CVE-2026-54413, GHSA-ph4f-7v39-8hgm, CVE-2026-37530) and experimental Tables 1–3 from `labs/2026-12-21-uds-stateful-redteam-fuzzer/`.
