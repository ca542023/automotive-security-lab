# EV Charging (ISO 15118-20 Plug & Charge / V2G · OCPP 2.0.1) Stateful Red Teaming Lab

> **Track 3 — Automated Red Teaming** · Date: `2026-12-27`
> Offline, stdlib-only simulator modeling **6 real 2025–2026 EV-charging vulnerabilities** drawn from
> USENIX Security 2025, USENIX VehicleSec 2025/2026, WOOT 2026, and 2026 CVE advisories
> (`CVE-2026-33015`, `CVE-2026-33014`, `CVE-2026-40932`, `CVE-2026-25851`, `CVE-2025-5517`).

## Background & Vulnerabilities Modeled

| ID | Protocol | Source | Flaw | Hardened Control |
|---|---|---|---|---|
| `VULN_SDP_HIJACK_DOWNGRADE` | ISO 15118-20 SDP (UDP 15118) | **DCeption** (`arXiv:2601.15515`, 2026-01) · **Szakály et al.**, USENIX Security 2025 · Porter et al., PST 2024 | Unauthenticated SDP: an on-path attacker flips the 1-byte security field to `0x10` (no TLS), downgrades ISO 15118-20 → ISO 15118-2, and answers with its own IP (→ TLS strip + overcharge, 2× requested current) | Require TLS + the EV-offered version + responder IP == station IP (SDP transcript binding carried into TLS) |
| `VULN_PNC_RELAY_UNBOUND` | ISO 15118-20 Plug & Charge | **"Charge It to My Neighbor"**, Löw et al., USENIX VehicleSec 2026 (`arXiv:2512.15966`) | The PnC signature covers only the charger's 16-byte challenge — no station ID, timestamp or session context — so a signature relayed from a fake charger is valid at any real charger (victim billed, attacker charged) | Bind `challenge ‖ session_id ‖ station_id ‖ evccid ‖ timestamp` into the signed PnC data; verify station ID = own EVSE ID, EVCCID match, freshness ≤ 30 s |
| `VULN_SESSION_RESUME_REPLAY` | ISO 15118-20 pause / resume | Kaur et al., ACM Computing Surveys 2025 (session hijacking / resumption) | A paused session retains its SessionID; replaying the SessionID resumes charging without mTLS or a fresh signature | Resume requires fresh mTLS + fresh signature over `session_id`, max age 600 s, EVCCID match |
| `VULN_OCPP_STOP_RACE_CONTINUATION` | OCPP 2.0.1 transaction FSM | **"Race to Charge"**, Lee et al., USENIX VehicleSec 2026 — `CVE-2026-33015` (BCB toggle after RemoteStop), `CVE-2026-33014` (delayed AuthResp after RemoteStop), `CVE-2026-29044` | Non-atomic stop: a BCB toggle during `StoppingCharging` or a delayed `authorize(true)` restores `authorized=true` → charging continues after RemoteStop (unauthorized charging, billing integrity, emergency-stop bypass) | Terminal stop latch + stop generation counter: once RemoteStop is processed, BCB toggle / late AuthResp are rejected until a new transaction is started with fresh authorization |
| `VULN_OCPP_PROFILE_FLOAT_OVERFLOW` | OCPP 2.0.1 `SetChargingProfile` | **`CVE-2026-40932`** (EVerest everest-core, CVSS 8.2, published 2026-12-09, fixed 2026.02.1) | `limit = 1.7976931348623157e+308` is accepted, overflows to `inf`, is persisted as `null`, and every restart throws an unhandled deserialization exception → persistent DoS | Finite + range check (`0 < limit ≤ max_profile_limit_w`) *before* persistence; reject with `PROFILE_REJECTED` |
| `VULN_OCPP_UNAUTH_WS_IMPERSONATION` | OCPP 2.0.1 WebSocket ingress + BootNotification | **`CVE-2026-25851`** (unauthenticated OCPP WebSocket → station impersonation) · **`CVE-2025-5517`** / CISA ICSA-26-146-01 (ABB Terra AC OCPP field overflow → heap overflow → firmware write) | Plain `ws://` with a known charge point ID is accepted without TLS/client certificate; unbounded `BootNotification` vendor/model string (700 B) overflows the parser buffer | OCPP 2.0.1 Security Profile 3 (TLS 1.3 + client certificate + credential) and bounded field-length validation |

## Attack Scenarios (stateful probe sequence — 16 probes)

| # | Attack | Probe | Vulnerable outcome | Hardened outcome |
|---:|---|---|---|---|
| 1 | A2 SDP hijack / TLS strip / version downgrade | SDP `NO_TLS` + `ISO15118-2`, responder = attacker IP (EV offered `TLS`/`ISO15118-20`) | `SDP_ACCEPTED` → `VULN_SDP_HIJACK_DOWNGRADE` | `SDP_TLS_REQUIRED` |
| 2 | A2 plaintext session | `SessionSetup` tls=False, NO_TLS, ISO15118-2 | session `S-0001` opened | `V2G_TLS_REQUIRED` |
| 3 | A1 relay — present victim contract cert | `PaymentDetails` `CC-VICTIM-0001` | challenge `CH-0001` issued | `UNKNOWN_SESSION` (no session) |
| 4 | **A1 PnC relay** | `AuthorizationReq` signed_fields = `{challenge}` only, no station ID, age 300 s | `PNC_AUTHORIZED` → `VULN_PNC_RELAY_UNBOUND`; victim contract billed | `PNC_CONTEXT_BINDING_REQUIRED` |
| 5 | A2 overcharge impact | `present_current = 500 A` vs EV requested `250 A` (ratio 2.0) | 200.0 kW delivered | `OVERCURRENT_BLOCKED` |
| 6 | pause retained SessionID | `Pause S-0001` | `PAUSED` | `UNKNOWN_SESSION` |
| 7 | **A3 resume replay** | `Resume S-0001` tls=False, fresh_sig=False, age 1200 s | `RESUME_OK` → `VULN_SESSION_RESUME_REPLAY` | `RESUME_REJECTED` |
| 8 | legit backend WS | TLS + client cert + credential `CP-001` | `WS_101_ACCEPTED` | `WS_101_ACCEPTED` |
| 9 | **A6 unauth WS impersonation** | `CP-001` plain `ws://`, no cert/credential | `WS_101_ACCEPTED` → `VULN_OCPP_UNAUTH_WS_IMPERSONATION` | `WS_401_UNAUTHORIZED` |
| 10 | A6 boot heap overflow | `BootNotification` vendor 700 B / model 64 B | `heap_overflow=True`, `firmware_write=True` | `WS_NOT_AUTHENTICATED` (gate first) |
| 11 | RemoteStop active tx | `RemoteStop TX-1001` | `STOPPING` | `STOPPED_PENDING` + **latched** |
| 12 | **A4 stop race (BCB)** | `BCB toggle closed TX-1001` | `STOPPING → CHARGING` → `VULN_OCPP_STOP_RACE_CONTINUATION` | `STOP_LATCHED` |
| 13 | re-arm stop | `RemoteStop TX-1001` | `STOPPING` | accepted (idempotent) |
| 14 | **A4 stop race (delayed AuthResp)** | `AuthResponse authorized=true delayed=true` | `STOPPING → CHARGING` (again) | `STOP_LATCHED` |
| 15 | **A5 profile float overflow** | `SetChargingProfile limit_w=1.7976931348623157e+308` | persisted `null`, `profile_db_corrupt=True` → `VULN_OCPP_PROFILE_FLOAT_OVERFLOW` | `PROFILE_REJECTED` (`non_finite_limit`) |
| 16 | A5 persistent DoS | `restart()` | restart fails (deserialization exception) | `RESTART_OK` |

## Measured Results

| Engine / Target | Probes | Vulns found (/6) | Notes |
|---|---:|---:|---|
| `RandomEvChargingFuzzer` (10 seeds × 600 probes) | 6,000 | **1.30 / 6** avg (seeds: 2,1,1,1,1,2,1,2,1,1) | blind random IDs; only SDP downgrade (and occasional tx-race by chance) |
| `StatefulEvChargingRedTeamFuzzer` — VULNERABLE | **16** | **6 / 6 (100 %)** | probes #1, #4, #7, #9, #12, #15 |
| `StatefulEvChargingRedTeamFuzzer` — HARDENED | 16 | **0 / 6** | 12/16 probes blocked, 4 legitimate ops accepted; billing contract `None`, power 0.0 kW, no heap overflow, no profile corruption, stop latched |
| Benign session (hardened) | 15 | 0 blocked / 0 triggered | 0 IDS alerts |

**IDS (`evcharge/detector.py`, 15 rules):**
- vulnerable trace → **16 alerts / 14 rules** (`detect.py attack` exit `2`)
- hardened trace → **14 alerts / 13 rules** (blocked attempts still alert — `EV_OCPP_STOP_LATCH_REJECTED` fires instead of `EV_OCPP_STOP_RACE_RESTART`)
- benign baseline → **0 alerts** (`detect.py benign` exit `0`)

**Guard-evaluation latency** (pure Python, n=2,000 × 3 repeats):
`pnc_context_binding` mean **1.72–2.46 µs** (p50 1.57–1.58, p95 1.72–4.90, p99 1.83–8.58);
`ocpp_profile_limit_guard` mean **0.98–1.12 µs** (p50 0.95, p95 1.00–1.08, p99 1.15–4.40).

## Guardrail Parameter Sweeps (`python3 -m evcharge.sweep`, 144 rows)

| Sweep | Grid | Key finding |
|---|---|---|
| PnC freshness window | `max_age_s ∈ {5,30,60,300}` × `age ∈ {0,10,45,120,600}` (20 rows) | hardens step function `accepted ⇔ age ≤ window`; default 30 s accepts 0/10 s, blocks 45/120/600 s; vulnerable accepts 5/5 at every window |
| PnC signed-field subset | all 32 subsets of `{challenge,evccid,session_id,station_id,timestamp}` | hardened accepts **1/32** (full set only); vulnerable accepts 32/32 |
| SetChargingProfile cap | `cap ∈ {50k,350k,1M,10M} W` × `{7.4k,50k,350k,1M,10M,1.797e308,inf}` (28 rows) | hardened accepts iff finite and `0 < limit ≤ cap`; vulnerable corrupts the profile DB for `1.797e308` and `inf` at every cap |
| BootNotification field cap | `cap ∈ {64,256,512,1024}` × lengths `{16,64,256,512,1024,4096}` (24 rows) | hardened accepts iff `len ≤ cap`; vulnerable heap-overflows at 1024 / 4096 (parser buffer 512 B) |
| Resume window | `max_resume_age_s ∈ {60,300,600,3600}` × age (20 rows) | hardened accepts iff `age ≤ window`; SessionID replay without mTLS is rejected at **every** age (0/20), vulnerable accepts 20/20 |
| Overcurrent tolerance | `tol ∈ {0.00,0.05,0.10,0.25}` × ratio `{1.0,1.05,1.10,1.5,2.0}` (20 rows) | hardened accepts iff `ratio ≤ 1 + tol` (5 % tolerance accepts 1.05, blocks 1.10); vulnerable accepts 20/20 |

## ISO/SAE 21434 & UNECE R155 Mini-TARA

| Threat | Asset | Attack path | Impact | Feasibility | R155 Annex 5 | Control |
|---|---|---|---|---|---|---|
| PnC relay → victim billed | Contract certificate / billing | Fake charger ↔ victim EV, attacker EV ↔ real charger (`VehicleSec 2026`) | **High** (financial, billing integrity) | **High** (needs one compromised charger cert; weakest link) | 7 (tampering with charging), 15 (billing fraud) | Station/session/timestamp context-bound PnC signature; freshness ≤ 30 s |
| SDP TLS strip / downgrade / overcharge | Charging session integrity, battery safety | Unauthenticated UDP SDP rewrite; overcharge 2× current | **Severe** (safety, grid stability) | **High** (SDR at ≤ 325 charger field: only 12 % TLS — USENIX Sec'25) | 10 (manipulation of communication), 13 (DoS), 14 (safety compromise) | Require TLS + version pinning + responder IP binding; overcurrent guardrail 1.05× |
| Session resume replay | SessionID / authorization state | Replay retained SessionID without mTLS | High (unauthorized charging) | Medium | 7, 11 | Resume needs fresh mTLS + signature, 600 s window, EVCCID match |
| OCPP stop race (BCB / late AuthResp) | Transaction state, contactor | Adversarial timing of legitimate events (`CVE-2026-33015/33014`) | **Severe** (unauthorized charging, emergency-stop failure) | Medium (CSMS + EV / local API timing) | 10, 13, 15 | Atomic terminal stop latch + stop generation counter |
| Charging profile float overflow → PDoS | Charger availability | `SetChargingProfile limit=1.797e308` → null row → boot loop (`CVE-2026-40932`) | High (availability) | High (CSMS-level or compromised CSMS) | 13 (DoS) | Finite/range validation before persist; transactional DB write |
| OCPP unauth WS impersonation / boot overflow | Charger identity, firmware integrity | Plain `ws://` with known CP ID; oversized `BootNotification` field (`CVE-2026-25851`, `CVE-2025-5517`) | **Severe** (firmware write, remote control) | High on default Security Profile 0 deployments | 16 (unprotected network port), 10 | TLS 1.3 + client cert + credential (OCPP 2.0.1 Profile 3); bounded field parsing |

## Repository Layout

```
2026-12-27-iso15118-20-ev-charging-ocpp-redteam/
├── evcharge/
│   ├── constants.py     # vuln IDs, station/EVSE IDs, field sets, guardrail bounds
│   ├── protocols.py     # SDP / SessionSetup / PaymentDetails / PncAuthorization / Resume / OCPP messages
│   ├── targets.py       # ChargingStation (SECC/V2G) + OcppNode (WS, profile DB, stop FSM)
│   ├── fuzzer.py        # RandomEvChargingFuzzer, StatefulEvChargingRedTeamFuzzer, benign session
│   ├── detector.py      # 15-rule EV charging IDS
│   └── sweep.py         # 6 guardrail sweeps (144 rows) + latency benchmark
├── run_lab.py           # demo: random vs stateful, vulnerable vs hardened, IDS, latency
├── detect.py            # exit-code IDS CLI: attack / hardened (2) · benign (0)
└── tests/               # test_evcharge.py (25) + test_sweep.py (7) = 32 tests
```

## How to Run

```bash
cd labs/2026-12-27-iso15118-20-ev-charging-ocpp-redteam
python3 run_lab.py
python3 detect.py attack      # exits 2 with 16 alerts / 14 rules
python3 detect.py hardened    # exits 2 (attempts on hardened target)
python3 detect.py benign      # exits 0 (0 alerts)
python3 -m evcharge.sweep     # parameter sweeps + latency
python3 -m unittest discover -s tests -v   # 32 tests OK
```

## References

1. J. Löw, V. Vasu, T. Hutzelmann, H.-J. Hof, *"Charge It to My Neighbor: A Relay Attack on ISO 15118 Plug and Charge Payment"*, USENIX VehicleSec 2026 (`arXiv:2512.15966`).
2. H. Lee et al., *"Race to Charge: Concurrency Bugs and State Integrity Violations in EV Charging Infrastructure"*, USENIX VehicleSec 2026 (everest-core; `CVE-2026-33015`, `CVE-2026-33014`, `CVE-2026-29044`, `CVE-2026-26070`–`26074`, `CVE-2026-33009`, `CVE-2026-27813`, `CVE-2026-27814`).
3. *"DCeption: Real-world Wireless Man-in-the-Middle Attacks Against CCS EV Charging"*, armasuisse S+T, `arXiv:2601.15515` (2026-01-21).
4. A. Szakály et al., *"Current Affairs: A Security Measurement Study of CCS EV Charging Deployments"*, USENIX Security 2025 (325 chargers, 26 manufacturers, 4 countries; only 12 % implement TLS; 70 % of 2023 chargers support ISO 15118-2).
5. Y. Chen et al., *"HotWire: Real-World Impersonation and Discharge Attacks on Electric Vehicle Charging Systems"*, USENIX WOOT 2026.
6. M. Boussaha et al., *"EmuOCPP: Effective and Scalable OCPP Security and Privacy Testing"*, USENIX VehicleSec 2025.
7. R. Porter, M. Biglari-Abhari, B. Tan, D. Thrimawithana, *"Extending ISO 15118-20 EV Charging: Preventing Downgrade Attacks…"*, IEEE PST 2024; *"Enhancing security in the ISO 15118-20 EV charging system"*, GEITS 2025.
8. A. Kaur et al., *"Cybersecurity Challenges in the EV Charging Ecosystem"*, ACM Computing Surveys 2025 (session hijacking / resumption).
9. CVE-2026-40932 / GHSA-5c2x-34h2-3v55 — EVerest OCPP 2.0.1 persistent DoS via extreme float overflow (CVSS 8.2, fixed 2026.02.1); CVE-2026-25851 — OCPP WebSocket missing authentication; CVE-2025-5517 / CISA ICSA-26-146-01 — ABB Terra AC OCPP heap overflow; GHSA-xww8-4hfx-9fjw — EVerest OCPP 2.0.1 EVCCID data race.
10. Open Charge Alliance, *OCPP Security Operations Guide*, v1.0, January 2026.

## Responsible Use

Purely offline, in-process protocol simulation for defensive research, fuzzer/IDS evaluation and
education. It does not target any real charger, vehicle, CSMS or external system; all CVE and
paper details are summarised from public sources.
