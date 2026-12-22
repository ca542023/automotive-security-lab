# Safety-Enveloped Stateful Red Teaming for Automotive Diagnostic Protocols

## 1. Introduction

Modern Software-Defined Vehicles (SDVs) expose Unified Diagnostic Services (UDS, ISO 14229-1) over
CAN/CAN-FD (ISO 15765-2 ISO-TP) and Automotive Ethernet (DoIP, ISO 13400). Under UNECE R155 and
ISO/SAE 21434 Clause 15, OEMs and Tier-1 suppliers must continuously validate ECU diagnostic stacks
through penetration testing and fuzzing. However, 2026 public vulnerability disclosures show that
production-grade and open-source automotive UDS implementations still harbor severe memory-corruption
and state-logic flaws:

- **CVE-2026-54413** (`driftregion/iso14229 <= 0.9.0`, Jun 2026): a **stateful** 2-step sequence
  (any prior well-formed `0x27` SecurityAccess request followed by a 1-byte `0x27` request) triggers
  an unsigned subtraction underflow `(uint16_t)(1 - 2) = 65535`, causing ~61 KB out-of-bounds read
  and ECU crash.
- **GHSA-ph4f-7v39-8hgm** (`driftregion/iso14229 <= 0.9.0`, Sep 2026): a 5-byte `0x38`
  RequestFileTransfer packet with `file_path_len = 0xFFFC` wraps `uint16_t(4 + 65532)` to `0`,
  bypassing length validation without authentication.
- **CVE-2026-37530 / CVE-2026-42485** (Automotive Grade Linux `agl-service-can-low-level <= 17.1.12`,
  May 2026): unchecked `payload_length` into a 6-byte stack buffer enables 1–4 B controlled stack
  overflow and potential RCE on 32-bit ARM ECUs.

Stateless random fuzzers fail to reach multi-step states (e.g., `0x10 0x03 -> 0x27 0x01 -> 0x27`
or `0x27` lockout -> `0x10 0x01 -> 0x10 0x03` reset bypass), while unconstrained fuzzers risk
triggering safety-critical actuation (`0x2F`, `0x31`) or ECU resets (`0x11`) during live HIL or
vehicle testing. We present a **Safety-Enveloped Stateful Red Teaming** architecture combining
NRC-feedback Finite State Machine (FSM) learning, a physical-context Safety Envelope, minimal
reproducer extraction, and a 10-rule UDS Red-Team IDS.

## 2. System & Threat Model

### 2.1 Threat Model & Requirements (R1–R6)

- **Adversary / Red-Team Scope:** Network-adjacent tester on OBD-II, internal CAN/CAN-FD gateway, or
  DoIP endpoint without valid `0x27` keys or `0x29` certificates.
- **R1 (State-Depth Reachability):** Discover session (`0x10`), security (`0x27`), and transport
  (`ISO-TP`) states from NRC feedback (`0x7F <sid> <nrc>`).
- **R2 (Physical Safety Envelope):** Block destructive/actuation SIDs (`0x11`, `0x28`, `0x2F`, `0x31`,
  `0x10 0x02`) whenever `speed_kmh > 0` or `gear not in {P, N}`.
- **R3 (Minimal Reproducer Triage):** Reduce every crash/bypass to a deterministic sequence for
  regression testing.
- **R4 (Closed-Loop Detection):** Map discovered attack vectors directly to inline IDS signatures.

### 2.2 Prior Work Comparison

| Work / Tool | Venue / Year | State Inference | Safety Envelope | 2026 CVE Patterns | Closed-Loop IDS |
|---|---|---|---|---|---|
| CaringCaribou / Defensics | OSS / Commercial | Partial / Static | Manual | No | No |
| **SPFuzz** (Yu et al.) | ACM/IEEE DAC 2024 | Path-based (DoIP/DDS) | No | No | No |
| **LLM UDS Fuzzer** (McShane et al.) | SAE 2025 (`2025-01-8091`) | Prompted UDS | Power-cycle recovery | No | No |
| **oCANada** (Santos et al.) | IEEE VNC 2025 | DBC / CAN syntax | No | No | No |
| **GFuzz4CAN** (Wu et al.) | IEEE ICC 2025 | SeqGAN + EVT | No | No | Evasion focus |
| **Desai et al.** | USENIX VehicleSec 2025 | Hierarchical SM | Runtime enforcement | CAN only | Yes (CAN) |
| **AutoHack Dataset** (Song et al.) | USENIX VehicleSec 2026 | Multi-bus trace | Physical testbed | UDS spoofing | 6-class ML IDS |
| **Ours (`udsredteam`)** | Working Paper 2026 | **NRC-feedback FSM** | **Drive/Gear Envelope** | **6/6 CVE & logic** | **10-rule UDS IDS** |

### 2.3 Initial Benchmark Results (`labs/2026-12-21-uds-stateful-redteam-fuzzer/`)

**Table 1 — Baseline Random vs. State-Aware Red Team Fuzzer (Bench / Parked)**

| Engine | ECU Profile | Requests Sent | States Discovered | Vulns Found |
|---|---|---:|---:|---:|
| `RandomByteFuzzer` | `VULNERABLE` | 300 | 1 | 1 / 6 (`VULN_STACK_OVERFLOW`) |
| `StatefulRedTeamFuzzer` | `VULNERABLE` | **24** | **3** | **6 / 6 (100%)** |
| `StatefulRedTeamFuzzer` | `HARDENED` | 24 | 2 | **0 / 6 (0 crashes)** |

**Table 2 — Discovered Vulnerabilities, Minimal Reproducers & TARA Severity**

| Vuln Class | Minimal Reproducer (Hex) | OOB / Impact | TARA Severity |
|---|---|---|---|
| `VULN_0X27_UNDERFLOW` | `1003 -> 2701 -> 27` | 61,440 B OOB / Crash | Critical (CVSS 8.6) |
| `VULN_0X38_OVERFLOW` | `3801fffc00` | 61,441 B Heap OOB / Crash | High (CVSS 8.2) |
| `VULN_STACK_OVERFLOW` | `22f1904141414141` | 2 B Stack Overflow | High (CVSS 7.5) |
| `VULN_MISSING_AUTH_GATE` | `1003 -> 2ef1904242` | Unauth Write/Actuation | High (CVSS 7.8) |
| `VULN_SESSION_LOCK_BYPASS` | `2701 -> 270200000000 -> 1001 -> 1003` | Lockout Reset | Medium (CVSS 6.5) |
| `VULN_ISOTP_LENGTH_DESYNC` | `22f190` (ISO-TP `declared=7`) | 4 B Desync / Crash | Medium (CVSS 6.8) |

**Table 3 — Safety Envelope & 10-Rule IDS Verification**

- **Safety Envelope (60 km/h, Gear D):** 3 safety-critical requests (`0x11`, `0x31`, `0x2F`)
  intercepted before bus transmission (`safety_blocked=3`).
- **UDS Red-Team IDS (`detect.py`):** 0 false positives on clean diagnostic baseline; **9 alerts**
  (7 unique rules) on the vulnerable attack trace (`exit 2`).

### 2.5 Multi-Seed Budget Sweep (Added 2026-12-22)

Using `python3 -m udsredteam.sweep` (`10` seeds per configuration, **25 tests OK**):

| Fuzzer | Budget | Seeds | Mean Vulns (/6) | Max / Min Vulns | Mean States | Mean Runtime |
|---|---:|---:|---:|---:|---:|---:|
| `RandomByteFuzzer` | 25 | 10 | 1.0 | max 1 | 1.0 | — |
| `RandomByteFuzzer` | 100 | 10 | 1.0 | max 1 | 1.0 | — |
| `RandomByteFuzzer` | 300 | 10 | 1.1 | max 2 | 1.1 | — |
| `RandomByteFuzzer` | 600 | 10 | 1.1 | max 2 | 1.1 | — |
| **`StatefulRedTeamFuzzer`** | **24 (avg)** | **10** | **6.0** | **min 6** | **3.0** | **0.194 ms** |

Even at 25× the request budget (`600` vs `24`), stateless random fuzzing stalls at `1.1/6`
vulnerabilities (max `2`), confirming that NRC-feedback FSM inference is essential for
reaching session- and seed/key-gated diagnostic states.

### 2.4 References

1. CVE-2026-54413 (`driftregion/iso14229 <= 0.9.0`, Jun 2026), GitHub Advisory GHSA-36r7-c6f4-gj9g.
2. GHSA-ph4f-7v39-8hgm (`driftregion/iso14229 <= 0.9.0`, Sep 2026), `Handle_0x38_RequestFileTransfer` integer overflow.
3. CVE-2026-37530 / CVE-2026-42485 (`agl-service-can-low-level <= 17.1.12`, May 2026), `uds-c` stack buffer overflow.
4. J. Yu et al., "SPFuzz: Stateful Path based Parallel Fuzzing for Protocols in Autonomous Vehicles," *ACM/IEEE DAC*, 2024.
5. J. McShane et al., "LLM-Powered Fuzz Testing of Automotive Diagnostic Protocols," *SAE Technical Paper 2025-01-8091*, 2025.
6. T. Santos et al., "oCANada: A Generation-Based Fuzzer for ECUs over CAN," *IEEE VNC*, 2025.
7. Y. Wu et al., "GFuzz4CAN: A Generative Model-based Fuzzing Method for In-vehicle CAN," *IEEE ICC*, 2025.
8. A. Desai et al., "Stateful Behavior Inference and Runtime Enforcement for Vehicle Network Security," *USENIX VehicleSec*, 2025.
9. S. Song et al., "AutoHack: A Physically Verified Multi-Bus CAN Dataset for IDS Evaluation," *USENIX VehicleSec*, 2026.
10. S. Han, "UDSonCAN Attacks: Discovering Safety Critical Risks by Fuzzing," *DEF CON 32*, 2024.
