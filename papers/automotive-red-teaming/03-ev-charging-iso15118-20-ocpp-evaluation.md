# §4 EV Charging Extension: ISO 15118-20 Plug & Charge / V2G and OCPP 2.0.1 Stateful Red Teaming

> Added `2026-12-27` from `labs/2026-12-27-iso15118-20-ev-charging-ocpp-redteam/`
> (`32 tests OK`, 6/6 stateful findings on the vulnerable target, 0/6 on the hardened target,
> 15-rule IDS, 144 sweep rows).

## 4.1 Motivation and Real-World Threat Basis

EV charging joins three previously separate trust domains — **high-power actuation** (contactor,
current limit), **payment** (contract certificates, billing) and **cloud control** (OCPP CSMS) —
across an unprotected power-line channel (HomePlug Green PHY, SLAC with a cleartext NMK) and an
internet-facing WebSocket. 2025–2026 measurements and disclosures show that neither layer is
hypothetical:

- **PnC relay ("Charge It to My Neighbor", USENIX VehicleSec 2026, Löw et al., `arXiv:2512.15966`).**
  The Plug & Charge signature covers only the charger's 16-byte challenge. Because the signature
  carries no station identity, timestamp or session context, a fake charger can relay the victim
  EV's signature to a real charger and charge the attacker's vehicle on the victim's contract.
  ISO 15118-20 mutual TLS raises the bar (an attacker also needs a vehicle TLS certificate) but does
  not change payment semantics.
- **CCS field measurement (USENIX Security 2025, Szakály et al.).** Across 325 chargers from 26
  manufacturers in 4 countries, only **12 %** implemented TLS at all; 70 % of 2023-built chargers
  supported ISO 15118-2. The unauthenticated UDP SDP exchange lets an on-path attacker flip the
  1-byte security field (`0x10` = no TLS) and downgrade ISO 15118-20 to ISO 15118-2/DIN 70121.
- **DCeption (`arXiv:2601.15515`, 2026-01-21, armasuisse S+T).** First real-time SDR implementation
  of HPGP, 2,750 real charging sessions analysed: full control over TLS usage and protocol-version
  negotiation (TLS stripping), a vehicle displaying **>900 kW while receiving 40 kW**, and
  **overcharging at 2× the requested current for 17 s** before the vehicle's emergency shutdown.
- **"Race to Charge" (USENIX VehicleSec 2026, Lee et al.).** 11 concurrency vulnerabilities in
  `everest-core` (all with CVE IDs), including `CVE-2026-33015` (BCB toggle during
  `StoppingCharging` restarts a session after `RemoteStop`), `CVE-2026-33014` (delayed
  authorization response defeats `RemoteStop`) and `CVE-2026-29044` (`WithdrawAuthorization` before
  `TransactionStarted`).
- **OCPP 2.0.1 implementation CVEs.** `CVE-2026-40932` (EVerest, CVSS 8.2, published 2026-12-09):
  `SetChargingProfile` with `1.7976931348623157e+308` overflows to `inf`, is persisted as `null`, and
  every restart throws an unhandled deserialization exception (persistent DoS).
  `CVE-2026-25851`: OCPP WebSocket endpoint without authentication allows station impersonation.
  `CVE-2025-5517` / CISA ICSA-26-146-01 (ABB Terra AC): unbounded OCPP field length → heap overflow
  → firmware write.
- **Tooling gap.** `EmuOCPP` (USENIX VehicleSec 2025, Boussaha et al.) shows scalable OCPP
  security/privacy testing, and `HotWire` (WOOT 2026) reports real-world impersonation and
  discharge attacks — yet stateless byte fuzzers cannot reach the session-, pause/resume- and
  transaction-state preconditions that these attacks require.

## 4.2 Prior Work Comparison

| Work | Venue / Date | Layer | Stateful red-team sequence | Context-bound PnC / SDP guardrail | OCPP stop-race / PDoS control | Closed-loop IDS |
|---|---|---|---|---|---|---|
| Szakály et al., *Current Affairs* | USENIX Security 2025 | CCS / ISO 15118-2/-20 measurement | Field measurement (325 chargers) | Recommends deprecating non-TLS; no relay countermeasure | — | — |
| Löw et al., *Charge It to My Neighbor* | USENIX VehicleSec 2026 | ISO 15118-2/-20 PnC | Relay PoC (manual) | Proposes EVSE-ID context binding (conceptual) | — | — |
| Lee et al., *Race to Charge* | USENIX VehicleSec 2026 | everest-core OCPP 2.0.1 | Manual audit + logic PoC | — | Root-cause fixes for 11 CVEs | — |
| *DCeption* (`arXiv:2601.15515`) | arXiv 2026-01 | CCS HPGP / SDP | SDR MitM framework | Proposes downgrade-proof protocol extension | — | — |
| Chen et al., *HotWire* | USENIX WOOT 2026 | AC/DC charger hardware | Impersonation / discharge PoC | — | — | — |
| Boussaha et al., *EmuOCPP* | USENIX VehicleSec 2025 | OCPP 1.6/2.0.1 test harness | Emulation-based testing (not stateful fuzzing) | — | — | — |
| Porter et al. | IEEE PST 2024 / GEITS 2025 | ISO 15118-20 downgrade | Protocol analysis | Downgrade-resistant extension proposal | — | — |
| Kaur et al. | ACM Computing Surveys 2025 | EV charging ecosystem | Survey (session hijacking / resumption) | Recommends short-lived tokens / re-auth | — | — |
| OCPP Security Operations Guide | OCA v1.0, 2026-01 | OCPP 1.6/2.0.1 ops | Operational guidance | TLS 1.3 profile guidance | Message rule validation service | Partially (rule actions) |
| **Ours (`evcharge`)** | Working Paper 2026-12-27 | **ISO 15118-20 + OCPP 2.0.1** | **16-probe protocol-aware sequence vs 1.30/6 random** | **5-field PnC context binding + SDP transcript pinning + resume gate + current guardrail** | **Atomic stop latch + generation counter + finite/bounded profile + OCPP Profile 3 + field cap** | **15-rule IDS (16 alerts / 14 rules; benign 0)** |

## 4.3 Threat Model & Requirements

**Adversaries modelled.** (i) An on-path radio attacker on the HPGP link (SDP rewrite, version
downgrade, relay) — DCeption/Szakály; (ii) a malicious or compromised charger emulator and a
cooperating attacker vehicle — Löw et al.; (iii) a compromised CSMS or reachable charger local
API/MQTT plane — Lee et al.; (iv) an unauthenticated network client that can reach the OCPP
WebSocket endpoint — `CVE-2026-25851`; (v) a CSMS that sends out-of-range charging-profile values
— `CVE-2026-40932`; (vi) a peer that sends oversized fields — `CVE-2025-5517`. The EV battery,
contract certificate, charging session state, contactor, charging-profile database and charger
identity are the assets.

- **R1 (Unauthenticated negotiation integrity).** SDP security level, protocol version and
  responder IP must be bound to what the EV offered and carried inside TLS; downgrades fail closed.
- **R2 (Context-bound payment proof).** A Plug & Charge authorization must sign
  `challenge ‖ session_id ‖ station_id ‖ evccid ‖ timestamp`, match the EVSE's own identity and the
  session's EVCCID, and be fresh (≤ 30 s).
- **R3 (Resumption requires re-authentication).** A paused SessionID must not resume without fresh
  mTLS + fresh signature inside a bounded window (≤ 600 s).
- **R4 (Physical-safety envelope).** Delivered current must never exceed the EV-requested current by
  more than a small tolerance (default 5 %).
- **R5 (Atomic terminal stop).** `RemoteStop` must be irreversible: a BCB toggle or delayed
  authorization response with a stale stop generation is rejected until a new transaction starts.
- **R6 (Bounded, validated persistence).** Charging-profile limits must be finite and within range
  *before* persistence; boot fields are length-capped; the WebSocket ingress requires TLS 1.3 +
  client certificate + credential (OCPP 2.0.1 Security Profile 3).
- **R7 (Closed-loop detection).** Every probe maps to an IDS signature that fires on both accepted
  and blocked attempts.

## 4.4 Lab Benchmark Results (`labs/2026-12-27-iso15118-20-ev-charging-ocpp-redteam/`)

**Table 4-1 — Random vs. Stateful Red-Team Fuzzing (ISO 15118-20 + OCPP 2.0.1)**

| Engine | Target profile | Probes | Vulns found (/6) | Blocked | Notes |
|---|---|---:|---:|---:|---|
| `RandomEvChargingFuzzer` (10 seeds) | VULNERABLE | 6,000 (600/seed) | **1.30 avg** (seeds 2,1,1,1,1,2,1,2,1,1) | — | blind random IDs; SDP downgrade always, tx-race occasionally |
| `StatefulEvChargingRedTeamFuzzer` | VULNERABLE | **16** | **6 / 6 (100 %)** | 0 | probes #1, #4, #7, #9, #12, #15 |
| `StatefulEvChargingRedTeamFuzzer` | HARDENED | 16 | **0 / 6** | 12 / 16 | 4 legitimate ops accepted; billing `None`, 0.0 kW, no overflow, stop latched |
| Benign charging session | HARDENED | 15 | 0 triggered | 0 | 0 IDS alerts |

**Table 4-2 — Discovered Vulnerabilities, Minimal Reproducers, Sources and Hardened Controls**

| ID | Minimal reproducer (probe #) | Real-world source | Impact (vulnerable) | Hardened verdict |
|---|---|---|---|---|
| `VULN_SDP_HIJACK_DOWNGRADE` | #1 — SDP `security=NO_TLS, version=ISO15118-2, responder=fe80::9a10:bad0:0001` while EV offered `TLS`/`ISO15118-20` | DCeption `arXiv:2601.15515`; Szakály USENIX Sec'25; Porter PST'24 | plaintext session; 2× overcharge (500 A vs 250 A → 200.0 kW) | `SDP_TLS_REQUIRED` / `SDP_VERSION_DOWNGRADE` / `SDP_RESPONDER_HIJACK` |
| `VULN_PNC_RELAY_UNBOUND` | #4 — `AuthorizationReq` signed_fields `{challenge}` only, no station ID, age 300 s, contract `CC-VICTIM-0001` | Löw et al., VehicleSec 2026 (`arXiv:2512.15966`) | `PNC_AUTHORIZED`; victim contract billed for attacker session | `PNC_CONTEXT_BINDING_REQUIRED` (missing fields) |
| `VULN_SESSION_RESUME_REPLAY` | #7 — `Resume S-0001`, tls=False, fresh_sig=False, age 1200 s | Kaur et al., ACM CSUR 2025 | `RESUME_OK` without mTLS | `RESUME_REJECTED` |
| `VULN_OCPP_STOP_RACE_CONTINUATION` | #12 BCB toggle closed after `RemoteStop TX-1001`; #14 delayed `AuthResponse authorized=true` | Lee et al., VehicleSec 2026 — `CVE-2026-33015`, `CVE-2026-33014` | `STOPPING → CHARGING`; contactor closed, charging continues, billing not closed | `STOP_LATCHED` (terminal latch + generation counter) |
| `VULN_OCPP_PROFILE_FLOAT_OVERFLOW` | #15 — `SetChargingProfile limit_w=1.7976931348623157e+308` | `CVE-2026-40932` (EVerest, CVSS 8.2) | persisted as `null`, `profile_db_corrupt=true`, restart fails (persistent DoS) | `PROFILE_REJECTED` (`non_finite_limit`) |
| `VULN_OCPP_UNAUTH_WS_IMPERSONATION` | #9 — `ws://` `CP-001`, no TLS/cert/credential; #10 `BootNotification` vendor 700 B | `CVE-2026-25851`; `CVE-2025-5517` / CISA ICSA-26-146-01 | `WS_101_ACCEPTED`; `heap_overflow=true`, `firmware_write=true` | `WS_401_UNAUTHORIZED`; `WS_NOT_AUTHENTICATED` / `BOOT_FIELD_TOO_LONG` |

**Table 4-3 — 15-Rule EV Charging IDS (`evcharge/detector.py`)**

| Rule | Severity | Fires on |
|---|---|---|
| `EV_SDP_TLS_STRIP` | CRITICAL | SDP requested_security ≠ TLS |
| `EV_SDP_VERSION_DOWNGRADE` | HIGH | requested version ≠ EV-offered / < ISO 15118-20 |
| `EV_SDP_RESPONDER_HIJACK` | CRITICAL | SDP responder IP ≠ station IP |
| `EV_V2G_PLAINTEXT_SESSION` | HIGH | V2G session opened without TLS / downgraded |
| `EV_PNC_UNBOUND_SIGNATURE` | HIGH | PnC signature missing required context fields or wrong station ID |
| `EV_PNC_STALE_TIMESTAMP` | HIGH | PnC signature age outside [0, 30] s |
| `EV_SESSION_RESUME_WITHOUT_MTLS` | HIGH | resume without mTLS / fresh signature |
| `EV_SESSION_RESUME_STALE_OR_MISMATCH` | MEDIUM | resume age > 600 s or EVCCID mismatch |
| `EV_V2G_OVERCURRENT` | CRITICAL | delivered current > EV request × (1 + tolerance) |
| `EV_OCPP_UNAUTH_WS_IMPERSONATION` | CRITICAL | WS connect without TLS / client cert / credential (accepted or blocked) |
| `EV_OCPP_BOOT_FIELD_OVERFLOW` | HIGH | BootNotification field > cap (700 B observed) |
| `EV_OCPP_STOP_RACE_RESTART` | CRITICAL | BCB toggle / delayed AuthResp restarts a stopped transaction |
| `EV_OCPP_STOP_LATCH_REJECTED` | HIGH | stop-latch rejection of BCB toggle / late AuthResp (blocked attempt) |
| `EV_OCPP_PROFILE_FLOAT_OVERFLOW` | HIGH | non-finite or out-of-range charging-profile limit |
| `EV_OCPP_PERSISTENT_DOS` | CRITICAL | profile persisted as null / restart deserialization failure |

On the vulnerable trace the IDS raises **16 alerts / 14 rules** (`detect.py attack` exit 2); on the
hardened trace **14 alerts / 13 rules** (blocked attempts still alert — `EV_OCPP_STOP_LATCH_REJECTED`
replaces `EV_OCPP_STOP_RACE_RESTART`); on the 15-probe benign session **0 alerts**
(`detect.py benign` exit 0).

**Table 4-4 — Guard-Evaluation Latency (pure Python reference, n = 2,000 × 3 repeats)**

| Guard | Mean (µs) | p50 (µs) | p95 (µs) | p99 (µs) |
|---|---:|---:|---:|---:|
| PnC context-binding check (`authorize_pnc`) | 1.72 – 2.46 | 1.57 – 1.58 | 1.72 – 4.90 | 1.83 – 8.58 |
| OCPP profile limit guard (`set_charging_profile`) | 0.98 – 1.12 | 0.95 | 1.00 – 1.08 | 1.15 – 4.40 |

## 4.5 Guardrail Parameter Sweeps (`python3 -m evcharge.sweep`, 144 rows)

**Table 4-5 — PnC Freshness Window (`max_pnc_age_s` × signature age, 20 rows)**

| Window \ Age | 0 s | 10 s | 45 s | 120 s | 600 s |
|---|---|---|---|---|---|
| 5 s | ✅ | ❌ | ❌ | ❌ | ❌ |
| 30 s (default) | ✅ | ✅ | ❌ | ❌ | ❌ |
| 60 s | ✅ | ✅ | ✅ | ❌ | ❌ |
| 300 s | ✅ | ✅ | ✅ | ✅ | ❌ |

Vulnerable target accepts **5/5** ages at every window (no freshness check).

**Table 4-6 — PnC Signed-Field Subset (all 32 subsets of 5 context fields)**

Hardened accepts **1 / 32** — precisely `{challenge, evccid, session_id, station_id, timestamp}`;
every subset missing any field is rejected (`missing_signed_fields`). Vulnerable accepts **32 / 32**
(any challenge-valid signature). The minimum context-binding set is therefore *all five fields*.

**Table 4-7 — `SetChargingProfile` Limit Cap × Extreme Float (28 rows)**

| Cap \ Limit | 7.4 kW | 50 kW | 350 kW | 1 MW | 10 MW | 1.797e308 | inf |
|---|---|---|---|---|---|---|---|
| 50 kW | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ (non_finite) | ❌ (non_finite) |
| 350 kW | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ |
| 1 MW | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| 10 MW | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ |

Vulnerable profile DB is corrupted (`null` row) for `1.797e308` and `inf` at every cap.

**Table 4-8 — BootNotification Field Cap (24 rows)**

| Cap \ Length | 16 | 64 | 256 | 512 | 1024 | 4096 |
|---|---|---|---|---|---|---|
| 64 | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ |
| 256 | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| 512 (default) | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ |
| 1024 | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ |

Vulnerable parser (512 B buffer) overflows at 1024 and 4096 only.

**Table 4-9 — Resume Window × Age (20 rows)**

| Window \ Age | 0 s | 120 s | 600 s | 1800 s | 7200 s | Replay w/o mTLS (all ages) |
|---|---|---|---|---|---|---|
| 60 s | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| 300 s | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ |
| 600 s (default) | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| 3600 s | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ |

Replay without mTLS/fresh signature: hardened **0 / 20**, vulnerable **20 / 20**.

**Table 4-10 — V2G Overcurrent Tolerance (20 rows)**

| Tolerance \ Ratio | 1.00 | 1.05 | 1.10 | 1.50 | 2.00 |
|---|---|---|---|---|---|
| 0.00 | ✅ | ❌ | ❌ | ❌ | ❌ |
| 0.05 (default) | ✅ | ✅ | ❌ | ❌ | ❌ |
| 0.10 | ✅ | ✅ | ✅ | ❌ | ❌ |
| 0.25 | ✅ | ✅ | ✅ | ❌ | ❌ |

Vulnerable accepts **20 / 20**. All sweep boundaries are predictable step functions of the guard
arithmetic, so the same tables double as sizing guidance (e.g. cap `max_profile_limit_w` at the
hardware limit, keep a 5 % current tolerance, set the PnC freshness window below one charging
handshake).

## 4.6 ISO/SAE 21434 & UNECE R155 TARA

| Threat | Asset | Attack path | Impact | Feasibility | R155 Annex 5 | Control |
|---|---|---|---|---|---|---|
| PnC relay → victim billed | Contract certificate, billing | Fake charger ↔ victim EV, attacker EV ↔ real charger (VehicleSec 2026) | High (financial) | High (one compromised charger cert; weakest link) | 7, 15 | Context-bound PnC signature (5 fields), 30 s freshness |
| SDP TLS strip / downgrade / overcharge | Session integrity, battery safety | Unauthenticated UDP SDP rewrite; 2× current | Severe | High (12 % of chargers implement TLS — USENIX Sec'25) | 10, 13, 14 | TLS + version pinning + responder IP binding; overcurrent guardrail |
| Session resumption replay | SessionID, authorization state | Replay retained SessionID | High | Medium | 7, 11 | Fresh mTLS + signature, 600 s window, EVCCID match |
| OCPP stop race (BCB / delayed AuthResp) | Transaction state, contactor | Adversarial timing of legitimate events (CVE-2026-33015/33014) | Severe | Medium | 10, 13, 15 | Atomic terminal stop latch + generation counter |
| Charging-profile float overflow → PDoS | Charger availability | `SetChargingProfile` 1.797e308 → null row → boot loop (CVE-2026-40932) | High | High (CSMS-level) | 13 | Finite + range validation before persist |
| OCPP unauth WS impersonation / boot overflow | Charger identity, firmware | Plain ws:// with known CP ID; oversized BootNotification (CVE-2026-25851, CVE-2025-5517) | Severe | High on Security Profile 0 | 16, 10 | OCPP 2.0.1 Profile 3 (TLS 1.3 + client cert + credential); bounded parsing |

## 4.7 Key References

1. J. Löw, V. Vasu, T. Hutzelmann, H.-J. Hof, “Charge It to My Neighbor: A Relay Attack on ISO 15118 Plug and Charge Payment,” *USENIX VehicleSec*, 2026 (`arXiv:2512.15966`).
2. H. Lee et al., “Race to Charge: Concurrency Bugs and State Integrity Violations in EV Charging Infrastructure,” *USENIX VehicleSec*, 2026.
3. “DCeption: Real-world Wireless Man-in-the-Middle Attacks Against CCS EV Charging,” armasuisse S+T, `arXiv:2601.15515`, 2026-01-21.
4. A. Szakály et al., “Current Affairs: A Security Measurement Study of CCS EV Charging Deployments,” *USENIX Security*, 2025.
5. Y. Chen et al., “HotWire: Real-World Impersonation and Discharge Attacks on Electric Vehicle Charging Systems,” *USENIX WOOT*, 2026.
6. M. Boussaha et al., “EmuOCPP: Effective and Scalable OCPP Security and Privacy Testing,” *USENIX VehicleSec*, 2025.
7. R. Porter, M. Biglari-Abhari, B. Tan, D. Thrimawithana, “Extending ISO 15118-20 EV Charging: Preventing Downgrade Attacks and Enabling New Security Capabilities,” *IEEE PST*, 2024; “Enhancing security in the ISO 15118-20 EV charging system,” *Green Energy and Intelligent Transportation*, 2025.
8. A. Kaur et al., “Cybersecurity Challenges in the EV Charging Ecosystem,” *ACM Computing Surveys*, 2025.
9. K.-Y. Chen et al., “A Case Study on Real-World MITM Attacks Against ISO 15118-2 and DIN 70121,” *IEEE GCCE*, 2025.
10. CVE-2026-40932 / GHSA-5c2x-34h2-3v55 (EVerest OCPP 2.0.1 persistent DoS, CVSS 8.2); CVE-2026-25851 (OCPP WebSocket missing authentication); CVE-2025-5517 / CISA ICSA-26-146-01 (ABB Terra AC OCPP heap overflow); GHSA-xww8-4hfx-9fjw (EVerest OCPP 2.0.1 EVCCID data race).
11. Open Charge Alliance, *OCPP Security Operations Guide*, v1.0, January 2026.
12. ISO 15118-20:2022 (V2G communication interface); ISO/SAE 21434:2021; UNECE R155 Annex 5.
