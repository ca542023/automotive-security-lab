# 🛡️ Automotive Security Lab

> **Automotive Cybersecurity Research · Incident Monitoring · Hands-on Pentest Labs**

A public, daily-updated engineering log: monitor vehicle cybersecurity incidents, CVEs and core vehicle
security protocols, then turn each one into an **analyze-and-run lab** — threat background, attack path,
TARA view (ISO/SAE 21434 / UNECE R155), defensive controls, an executable Python simulator, and unit tests
that actually pass.

**Maintained by:** [@ca542023](https://github.com/ca542023)

---

## What's in here

- One lab per day under [`labs/YYYY-MM-DD-<slug>/`](labs/) — each with:
  - `README.md` — background, protocol deep-dive, attack scenarios, defence checklist, mini-TARA, how to run
  - Simulator / PoC / detector code (Python, offline, in-process — no real vehicles)
  - `tests/` — `python3 -m unittest discover -s tests -v`
- Working paper drafts under [`papers/`](papers/) (e.g. Track 2 PQC UDS 0x29)
- A private-first patent topic index under [`patents/`](patents/) (claim drafts stay private pre-filing)
- A **Daily Lab Index** below.

## Coverage Areas

| Area | Topics |
|---|---|
| **CAN / CAN-FD** | frame-level attacks (ID spoofing, flooding, bus-off), PHY-layer & sampling-point gaps, CAN IDS |
| **UDS 0x27 / 0x29** | seed/key weaknesses vs Authentication (APCE / ACR), X.509 chains, role extensions, CRL, nonce handling |
| **SecOC** | MAC-based authentic frames, freshness counters (FCV), key management · **configuration-aware red teaming over CAN-FD**: truncated-FV wrap replay, 16-bit MAC brute force, unauthenticated FVM sync desync, fail-open configuration mutation · verification-queue timing PDoS at 85–95 % bus load · 21-rule IDS |
| **SHE / HSM** | key injection, key slots, secure boot support, hardware security module boundaries |
| **Secure Firmware Attestation** | secure boot, measured boot, SFA over UDS, signature & anti-rollback |
| **Automotive Ethernet / DoIP / SOME/IP** | DoIP routing activation, SOME/IP-SD, service discovery abuse, fuzzing |
| **TARA & ISO/SAE 21434** | asset / threat / risk assessment, attack feasibility, UNECE R155 mapping |
| **Post-Quantum Cryptography (PQC)** | hybrid UDS 0x29 (ECDSA P-256 + ML-DSA-44/65), ML-KEM-768 hybrid key exchange, PQC artifact transport over Classic CAN / CAN-FD / DoIP, cert hash caching, PQC downgrade/DoS |
| **Automotive AI Security** | in-vehicle LLM/VLM agents · indirect prompt injection & Unicode-tag smuggling · tool-manifest pinning · provenance taint · sender-authenticated BCM state · parameter-bound single-use confirmation · perception sensor-consensus veto · deterministic gateway & IDS · driving VLM/VLA **cross-modal perception consistency gate** (phantom, temporal skew, perspective shift, patch hijack, TNAS action diversion, LiDAR blackout) · **cooperative-perception V2X consensus gate** over Collective Perception Messages (ghost injection, omission/erasure, PosePert, stale/replayed CPM, Sybil collusion, trust poisoning) |
| **Automated Red Teaming** | NRC-feedback UDS FSM inference · Safety Envelope (drive/gear blocking) · 2026 CVE state-dependent probes (`0x27` underflow, `0x38` wrap, stack overflow, lockout bypass, ISO-TP desync) · minimal reproducers · closed-loop UDS IDS · **CAN-FD SecOC configuration-aware stateful red teaming (6 surfaces, 53 probes vs 1.60/6 random)** · **WeepingCAN randomized-position bus-off vs TEC early guard + entropy error-position detection** · **high-priority flood verify-queue PDoS vs per-ID admission + reserved safety slots** |
| **EV Charging (ISO 15118-20 / OCPP 2.0.1)** | Plug & Charge relay (`VehicleSec 2026`), SDP TLS strip / version downgrade (`arXiv:2601.15515`), pause/resume SessionID replay, OCPP stop-race (`CVE-2026-33015/33014`), charging-profile float PDoS (`CVE-2026-40932`), unauthenticated WS & BootNotification overflow (`CVE-2026-25851`, `CVE-2025-5517`) |
| **Digital Key (CCC Digital Key 3.x/4.x · BLE/UWB)** | Hybrid post-quantum KEX (`ECDH P-256 + ML-KEM-768`) & auth (`ECDSA P-256 + ML-DSA-44`) over BLE ATT MTU fragmentation · transcript binding · UWB STS session binding, sub-template consistency (UWB-SV), ToA divergence, median distance · suite downgrade, UWB distance reduction (Ghost Peak), BLE fragment DoS, revoked re-shared key (v4 delegation), unbound-KEX MITM, cross-session STS replay · 16-rule IDS |
| **Expanding** | IVI & telematics, OTA update security |

## Repository Structure

```
automotive-security-lab/
├── README.md                  ← this file + Daily Lab Index
├── .gitignore
├── labs/
│   └── YYYY-MM-DD-<slug>/
│       ├── README.md          ← background · attack path · TARA · mitigations · how to run
│       ├── requirements.txt   ← Python deps of the lab (if any)
│       ├── run_lab.py         ← demo runner (certs → happy path → attacks → detection)
│       ├── detect.py          ← detector CLI (where applicable)
│       ├── <package>/         ← simulator, PKI, PoC, detector modules
│       └── tests/             ← unit tests (unittest)
├── papers/
│   ├── automotive-pqc-uds/    ← working paper (Track 2): hybrid PQC UDS 0x29 over CAN-FD/DoIP · OTA/SecOC · V2X IEEE 1609.2
│   ├── automotive-ai-security/ ← working paper (Track 1): deterministic gateway for in-vehicle LLM agent tool calls · cross-modal perception gate · cooperative-perception V2X consensus gate
│   └── automotive-red-teaming/ ← working paper (Track 3): safety-enveloped stateful red teaming · Ethernet SOME/IP·DoIP · EV charging ISO 15118-20/OCPP 2.0.1
├── patents/
│   └── README.md              ← research topic index only (claim drafts stay private pre-filing)
└── projects/                  ← public-safe event & project showcases
    └── autohack-2025/         ← CO-SHOW AutoHack 2025 showcase (categories + K8s CTF architecture)
```

## Projects / Event Showcases

| Project | Description |
|---|---|
| [CO-SHOW AutoHack 2025](projects/autohack-2025/) | Public-safe showcase of the national automotive hacking & defense competition (BEXCO, Busan, Nov 2025) — preliminary CTF challenge categories (Automotive · Reversing · Pwnable) and the containerized, Kubernetes-orchestrated CTF platform architecture |

## Papers (Drafts)

| Paper | Track | Status |
|---|---|---|
| [Model Proposes, Code Decides: A Deterministic Policy Gateway for Vehicle-Control Tool Calls by In-Vehicle LLM Agents](papers/automotive-ai-security/) | Track 1 — Automotive AI Security | Drafting — §1–2 drafted 2026-12-20; §2.8 sweeps 2026-12-21; §2.9 Recovery-Aware Persistence Audit & V2X Semantic Override added 2026-12-23; §2.10 Cross-Modal Perception Consistency Gate for VLM/VLA proposals added 2026-12-26, §2.10.8 compound/dropout/noise sweeps 2026-12-28; §2.11 Cooperative-Perception V2X Consensus Gate (CVX-CG) added 2026-12-29 (target: IEEE S&P / ACM CCS / USENIX Security / NDSS; VehicleSec / escar Europe) |
| [Post-Quantum Hybrid Authentication for UDS 0x29 over Constrained In-Vehicle Buses](papers/automotive-pqc-uds/) | Track 2 — PQC | Drafting — §1–2 drafted 2026-12-19; §2.8 sweeps added 2026-12-20; §3 OTA & SecOC extension 2026-12-22; §4 V2X IEEE 1609.2 adaptive hybrid 2026-12-25, §4.4 V2X parameter sweeps 2026-12-27; §5 PQC Digital Key (CCC 3.x/4.x · BLE/UWB hybrid) 2026-12-28, §5.12 compound chains C1–C6 + 75-cell BLE loss grid + 1..20 partial-round UWB sweep 2026-12-30 (target: ESCAR Europe / AutoSec / IEEE VNC) |
| [Safety-Enveloped Stateful Red Teaming for Automotive Diagnostic Protocols](papers/automotive-red-teaming/) | Track 3 — Automated Red Teaming | Drafting — §1–2 drafted 2026-12-21; §2.5 multi-seed sweep 2026-12-22; §3 Automotive Ethernet (`SOME/IP`·`DoIP`) added 2026-12-24, §3.5 guardrail sweep 2026-12-26; §4 EV Charging (ISO 15118-20 Plug & Charge / V2G · OCPP 2.0.1) added 2026-12-27; §5 CAN-FD / AUTOSAR SecOC configuration-aware & error-handling evaluation (CAST-SecOC · WeepingCAN · ERACAN) added 2026-12-30 (target: USENIX Security / IEEE S&P / ACM CCS / NDSS; VehicleSec / ESCAR) |

## Patents

- [Patents index](patents/README.md) — research topic names only. Detailed specifications and claim drafts are kept private until filing to preserve novelty.

## Daily Lab Index

| Date | Lab | Topic | Focus | Tests |
|---|---|---|---|---|
| 2026-12-30 | [CAN-FD / AUTOSAR SecOC Configuration-Aware & Error-Handling Red-Team Lab](labs/2026-12-30-can-fd-secoc-error-handling-redteam/) | Track 3 — CAN-FD / AUTOSAR SecOC configuration-aware & error-handling red teaming: CAST-SecOC (Xu et al., *Sensors* 2026, `PMC13667221`), WeepingCAN (NDSS AutoSec 2021), CANOX / Scan-Then-Strike (USENIX Security 2021), Cho & Shin (ACM CCS 2016), ERACAN (ACM CCS 2024), From Transients to Flips (2025), CANDIDS (ACM CPSS 2025), TAC-IDS (IEEE Access 2026) | truncated-FV wrap replay · 16-bit MAC online brute force · unauthenticated FVM sync jump/rollback · WeepingCAN randomized-position bus-off · 90 % flood verify-queue PDoS · fail-open config mutation — configuration fingerprint → 53-probe stateful chain · fail-closed hardened ECU (64-bit MAC, 3-failure back-off, exact-next FV reconstruction, authenticated monotonic FVM sync, TEC early guard @96, entropy error-position detector, per-ID ingress cap + reserved safety slots, digest-attested config) · 21-rule IDS · 11 sweeps / 100 rows · **2026-12-30 Track 2 compound sweeps** (`2026-12-28-pqc-digital-key`: 80 tests OK = 62 + 18; chains C1–C6, 75-cell BLE loss grid, 1..20 partial-round UWB) | ✅ **90 tests OK** · Stateful **6/6 in 53 probes** (#4, #5, #7, #50, #51, #53) vs Random **1.60/6** (10 seeds × 600) → HARDENED **0/6** (29 blocked) · benign 43 events / 0 alerts · **21-rule IDS**: 98 alerts / 18 rules (vuln), 13 / 10 (hardened), 0 (benign; `detect.py` exit 2/2/0) · A4 BUS_OFF @32 (ERROR_PASSIVE @16; naive detector evaded) vs early guard @12 / bus-off 0 · A5 64/100 misses @90 % load vs 0/100 (max 0.85 ms) · hardened receive mean 5.02 µs (pure-Python ref) |
| 2026-12-29 | [Cooperative-Perception V2X Consensus Gate Lab](labs/2026-12-29-cooperative-perception-v2x-consensus-gate/) | Track 1 — Cooperative perception / V2X CPM trust boundary: PosePert (`arXiv:2605.01301`, ACM CCS 2026), SOMBRA/LUCIA (USENIX Security 2025), GCP (TDSC 2026), CIAK-CP (SAC 2026), SABER (`arXiv:2610.07875`), CP-FREEZER (`arXiv:2508.01062`), CPMBench (2026), VehicleSec 2026 trust poisoning | ghost injection · omission/erasure · pose perturbation · stale/delayed CPM · Sybil collusion · trust poisoning — 10-check fail-closed CVX-CG (source-independence clustering, conservative cross-source pose, reputation-event corroboration, raw-CPM re-derivation + omission audit, ego-FoV phantom refutation, phantom-brake guard, deterministic TTC override) · 16-rule IDS · 7 threshold sweeps · **2026-12-29 EV charging compound sweeps** (C1–C6 chains, 55-row stop-race window, 30-seed fuzzer curves) | ✅ **33 tests OK** · NAIVE **6/6** succeed → HARDENED **6/6** blocked · benign **12/12** (0 false blocks) · 27 IDS alerts / 11 rules (`detect.py` exit 2; benign 0) · latency mean 42.9–43.8 µs (p99 52–58 µs) |
| 2026-12-28 | [PQC Digital Key (CCC Digital Key 3.x/4.x · BLE/UWB Hybrid) Lab](labs/2026-12-28-pqc-digital-key-ble-uwb-hybrid/) | Track 2 — PQC: hybrid digital key — CCC Digital Key 3.0/4.0 (`v4`: server-based owner device, multi-level delegation); CCC PQC profile (`doi:10.5281/zenodo.24575455`); Ghost Peak (USENIX Sec'22), UWB-SV (CCS'23), clock attacks (USENIX Sec'23), Joo et al. CSUR 2026; NCC BLE link-layer relay 2022, `CVE-2022-37709`; BLE PQC MTU studies (IoTDI'24, Future Internet 2026) | `ECDH P-256 + ML-KEM-768` KEX and `ECDSA P-256 + ML-DSA-44` auth (real FIPS 203/204) over BLE ATT MTU fragmentation (10,057 B hybrid vs 515 B classical) · transcript-bound auth · UWB STS session binding + SE anti-rollback index + sub-template consistency (0.85) + ToA divergence (4 ns) + spread (0.6 m) + median distance · 6 attack PoCs (downgrade, UWB distance reduction, MTU 23 fragment DoS, revoked depth-2 re-shared key, unbound-KEX MITM, cross-session STS replay) · 16-rule IDS · 7 sweeps (82 rows: MTU×CI, loss Monte-Carlo, revocation lag, multi-vehicle, delegation depth, UWB attack strength, UWB noise) · crypto benchmarks | ✅ **62 tests OK** · 6/6 attacks succeed on VULNERABLE → 6/6 blocked on HARDENED (`SUITE_DOWNGRADE_REJECTED`, `UWB_STS_SUBTEMPLATE_MISMATCH`, flood rejected + MTU 247 upgrade 462.62 ms, `KEY_REVOKED`, `TRANSCRIPT_BINDING_FAILED`, `STS_INDEX_ROLLBACK`) · benign 8/8 sessions granted, 0 alerts · 30 IDS alerts / **16/16 rules** on attack trace, 20/12 hardened, 0 benign (`detect.py` exit 2 / 2 / 0) · MTU 247 @ 15 ms = 252.62 ms (46 fragments), MTU 23 @ 30 ms = 4,873 ms timeout · end-to-end hardened session mean 1,115.2 µs |
| 2026-12-27 | [EV Charging (ISO 15118-20 Plug & Charge / V2G · OCPP 2.0.1) Red Team Lab](labs/2026-12-27-iso15118-20-ev-charging-ocpp-redteam/) | Track 3 — EV charging: PnC relay (`Charge It to My Neighbor`, VehicleSec 2026 / `arXiv:2512.15966`), SDP TLS strip & downgrade (`DCeption` `arXiv:2601.15515`; Szakály USENIX Sec'25), pause/resume SessionID replay, OCPP stop-race (`CVE-2026-33015/33014`), profile float PDoS (`CVE-2026-40932`), unauth WS & BootNotification overflow (`CVE-2026-25851`, `CVE-2025-5517`) | 5-field context-bound PnC signature (`challenge·session_id·station_id·evccid·timestamp`), SDP transcript binding, resume mTLS gate, overcurrent guardrail · atomic stop latch + generation counter · finite/bounded profile validation · 15-rule IDS · 6 sweeps (144 rows) · **2026-12-29 compound sweeps** (6 chained attacks C1–C6, 55-row stop-race window, 30-seed fuzzer curves) | ✅ **38 tests OK** (25 + 7 sweep + 6 compound) · Random **1.17/6** mean (30×600) → Stateful **6/6 in 16 probes (full at probe 15)** · Hardened **0/6** · chains 6/6 contained · stop-race vulnerable restarts iff `delay < settle W`, hardened **0/55** · benign 15 probes 0 alerts · 16 IDS alerts / 14 rules (`detect.py attack` exit 2; hardened 14/13; benign 0) · guard latency mean 1.0–2.5 µs |
| 2026-12-26 | [Cross-Modal Perception Consistency Gate Lab](labs/2026-12-26-crossmodal-perception-consistency-gate/) | Track 1 — Driving VLM/VLA proposal boundary: Cross-Modal Phantom (`arXiv:2604.21841`, ICC 2026), DejaVu (`arXiv:2507.09095`, SaTML 2026), Perspective-Shift (VehicleSec 2026 Best Paper), CAD (`arXiv:2501.13563`, TMM 2026), TNAS (`arXiv:2611.04166`), PhantomLiDAR (NDSS 2025) | coordinated camera–LiDAR phantom · 100 ms LiDAR delay skew · 20° FOV bend · patch-hijacked VLA ("clear road" at TTC 1.44 s) · TNAS text-neutral action diversion · LiDAR blackout — 10-check fail-closed Cross-Modal Perception Consistency Gate (free-space rays, third-modality absence, support gate, skew/replay, ego-motion vs IMU/map, lane occupancy, trajectory envelope, TTC override) · 14-rule IDS · threshold sweeps · **2026-12-28 compound/dropout/noise/threshold-grid sweeps** (C1–C6 compound attacks, detection dropout 0–100 %, whole-modality outage, 30-cell noise grid, 3 cross-threshold grids) | ✅ **45 tests OK** (28 + 17 compound/Sweep tests, 2026-12-28) · NAIVE **6/6** succeed → HARDENED **6/6** blocked · benign **12/12** (0 false blocks) · compound C1–C6 NAIVE 6/6 → HARDENED 6/6 contained · dropout: 0 unsafe ALLOW, 30/30 attacks blocked · 17/30 noise cells safe · 22 IDS alerts / 12 rules (`detect.py` exit 2; benign 0) · gate latency mean 13.2–13.8 µs (p99 16–25 µs) |
| 2026-12-25 | [PQC Hybrid V2X (IEEE 1609.2 / NR-V2X) Lab](labs/2026-12-25-pqc-v2x-1609-2-bsm-hybrid/) | Track 2 — PQC: Adaptive Hybrid V2X (`ECDSA + FN-DSA-512` · `arXiv:2612.33376`, NDSS'24) | Routine `ECDSA+HashedId8+epoch` (273 B) · Critical/RSU escalation to `ECDSA+FN-DSA-512` (939 B) · PC5 Mode 2 N=9–75 density sweep · 5 attack PoCs (cert flood, linkability, downgrade, revoked replay, congestion blackout) · 7-rule IDS · **2026-12-27 sweeps** (bandwidth, PER, verification budget, criticality ratio, cert rotation) | ✅ **25 tests OK** (13 + 12 sweep, 2026-12-27) · `HYBRID-ADAPTIVE-FNDSA` 622.9 B avg, 100% Crit PQC, 5× PRR vs full-cert FN-DSA-512 @ N=75 · 5/5 blocked · 10 IDS alerts (`detect.py` exit 2) |
| 2026-12-24 | [SOME/IP · DoIP Ethernet Red Team Lab](labs/2026-12-24-someip-doip-ethernet-redteam/) | Track 3 — Automated Red Teaming: Automotive Ethernet (`CVE-2026-91141` / `VU#128947`, `arXiv:2612.16775`) | SOME/IP TCP 32-bit length OOM pre-alloc vs 10 MiB cap + incremental alloc · SOME/IP-SD `OfferService` spoof & `SubscribeEventgroup` flood · DoIP `TCP_Data` socket exhaustion, `0x02` oversized header NACK & `Alive Check` session interruption · 10-rule IDS · **2026-12-26 guardrail sweeps** (socket pool × reserved slots, subscription quota, reliable cap, memory-budget matrix, DoIP payload cap) | ✅ **23 tests OK** (14 + 9 sweep, 2026-12-26) · Stateful **6/6** in 18 probes vs Random **2.30/6** in 600 probes (10 seeds) · Hardened 0/6 · 10 IDS alerts (`detect.py` exit 2) |
| 2026-12-23 | [Vehicle AI Persistence Audit Lab](labs/2026-12-23-vehicle-ai-persistence-audit/) | Track 1 — Recovery-Aware Prompt Injection (`arXiv:2612.31782`) & Signed V2X Free-Text Semantic Override (`FINE 2026`) | 6 recovery-aware families (`A1`–`A6`) + signed V2X BSM/LDM override/suppression · `S0`–`S4` vs `PA` (state diff + provenance + quarantine + pause + out-of-scope report) · ignition-cycle advance · 6-rule persistence IDS | ✅ **15 tests OK** · `PA`: RHR 25.0% (0.0% early-detect), Utility 100.0%, Dormant Fired 0 vs `S3` 37.5% / `S4` Utility 0% · 8 IDS alerts · Track 2 fast-fail burst sweep (+1 test, 12 OK) |
| 2026-12-22 | [PQC Hybrid OTA & SecOC KDC Lab](labs/2026-12-22-pqc-secoc-ota-hybrid/) | Track 2 — Post-Quantum Hybrid OTA Manifest Verification (`ECDSA P-256 + ML-DSA-65`) & Hybrid SecOC Key Distribution (`ECDH P-256 + ML-KEM-768`) | composite dual-sig binding · ECDSA pre-check fast-fail + sliding-window limiter (`20 → 0` ML-DSA calls) · anti-rollback monotonic version/epoch · SecOC truncated MAC freshness/epoch replay defense · CAN-FD/Eth 100M/1G benchmarks · 8-rule IDS | ✅ **12 tests OK** (11 + burst sweep 10–100, 2026-12-23) · 5/5 attacks blocked · 6 IDS alerts · `manifest 3,533 B` (CAN-FD 2M `38.87 ms`, Eth 100M `19.42 ms`) · Track 3 multi-seed sweep (+1 test, 25 OK) |
| 2026-12-21 | [Stateful UDS/ISO-TP Red Team Fuzzer Lab](labs/2026-12-21-uds-stateful-redteam-fuzzer/) | Track 3 — Automated Red Teaming: NRC-feedback FSM · Safety Envelope · 2026 CVE patterns (`CVE-2026-54413`, `GHSA-ph4f-7v39-8hgm`, `CVE-2026-37530`) | `0x27` underflow (`1003->2701->27`) · `0x38` `uint16` length wrap (`0xFFFC`) · `uds-c` stack boundary · unauth `0x2E/0x2F/0x31` · `0x10` lockout bypass · ISO-TP length desync · drive/gear Safety Envelope · 10-rule UDS Red-Team IDS · ISO/SAE 21434 & R155 TARA | ✅ **25 tests OK** (24 + multi-seed sweep, 2026-12-22) · Stateful 6/6 vulns in 24 reqs (10 seeds) vs Random 1.1/6 in 600 reqs · Hardened 0/6 · 9 IDS alerts (`detect.py` exit 2) |
| 2026-12-20 | [AI Agent Vehicle-Control Gateway Lab](labs/2026-12-20-ai-agent-vehicle-gateway/) | Track 1 — In-vehicle LLM agent ↔ vehicle-control tool gateway: indirect prompt injection · provenance taint · manifest pinning · trusted BCM state · parameter-bound confirmation · perception veto · rate budget | invisible-Unicode-tag SMS injection · POI-feed injection · tool-manifest rug-pull · DTC-log→UDS escalation · forged state frame · confirmation param swap/replay · cross-session memory poisoning · OCR/sensor conflict · proposal flood · 12-check deterministic ControlGateway · parameter-bound single-use HMAC confirmation · SHA-256 hash-chained audit ledger · kernel isolation · 20-rule AI-gateway IDS · ISO/SAE 21434 & R155 TARA | ✅ **198 tests OK** (196 + 2 sweep tests, 2026-12-21) · 9/9 attacks succeed vulnerable / 9/9 blocked hardened · 24/24 healthy baseline · 53 IDS alerts · gateway policy eval ≈21 µs mean (pure-Python ref) |
| 2026-12-19 | [UDS 0x29 APCE PKI Auth Lab](labs/2026-12-19-uds-0x29-pki-auth-lab/) | UDS 0x29 Authentication (APCE) — PKI-based diagnostic access control | ISO 14229-1 0x29 · 0x27 vs 0x29 · certificate/role/CRL · PoO flaws · nonce replay · ECU hardening · UDS IDS · mini-TARA | ✅ **114 tests OK** · 7/7 attacks blocked by hardened ECU · 7 detector alerts |
| 2026-12-19 | [PQC Hybrid UDS 0x29 Lab](labs/2026-12-19-pqc-uds-0x29-hybrid/) | Track 2 — Post-Quantum Hybrid UDS 0x29 (ECDSA P-256 + ML-DSA-44/65 / ML-KEM-768) & in-vehicle bus constraints | FIPS 203/204 sizes · Classic CAN/CAN-FD/DoIP framing & latency · hybrid cert/PoO/KEM (real crypto) · hash-bound cert cache ref (68→1 frame, −57 %) · downgrade/truncation/overflow/stale-cache/id-collision/verify-flood PoCs · 10-rule UDS PQC IDS · mini-TARA · 2026-12-20 bitrate/load/multi-ECU/error sweeps | ✅ **246 tests OK** (212 + 34 sweep tests, 2026-12-20) · 6/6 attacks blocked by hardened ECU · 23 IDS alerts across attack traces |

## Running a lab

```bash
cd labs/<lab-folder>
python3 -m pip install -r requirements.txt     # when the lab has one
python3 run_lab.py                             # demo (offline simulator)
python3 -m unittest discover -s tests -v       # unit tests
```

Requires Python ≥ 3.10. Everything runs in-process against a virtual bus — no CAN adapter, no vehicle.

## Conventions

- Every lab is **self-contained, offline and reproducible**: simulators, test PKI, virtual buses only.
- **Responsible use:** all code, scenarios and analyses are for education, research and defensive
  engineering. Nothing targets real vehicles, real OEM systems or third-party property; threat and
  vulnerability information is summarised from public sources and referenced per lab.
- Written in English for portfolio / interview readability.
