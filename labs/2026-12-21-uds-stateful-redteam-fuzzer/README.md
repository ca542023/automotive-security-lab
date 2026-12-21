# State-Aware Automated UDS/ISO-TP Red Teaming & Fuzzing Lab (Track 3)

> **Track 3 — Automotive Automated Red Teaming** · Offline, pure-Python simulator (no real vehicles).

## 1. Background & Real-World CVE Motivation

Stateless random-byte CAN/UDS fuzzers (e.g., naive mutation loops) struggle with two fundamental
problems in automotive diagnostics (ISO 14229-1 / ISO 15765-2):
1. **Protocol state depth**: critical bugs only trigger after specific session/authentication transitions.
2. **Physical/operational safety**: blind fuzzing can trigger `0x11` ECUReset, `0x28` CommunicationControl,
   or `0x2F` IOControlByIdentifier while a vehicle or HIL rig is in motion.

This lab models **six real-world vulnerability classes** grounded in 2025–2026 public disclosures:

| Bug Class | Real-World Reference | Trigger Mechanism |
|---|---|---|
| `VULN_0X27_UNDERFLOW` | **CVE-2026-54413** (`driftregion/iso14229 <= 0.9.0`, Jun 2026) | Prior well-formed `0x27` followed by 1-byte `0x27` → `uint16(1 - 2) = 65535` underflow → ~61 KB OOB read / DoS |
| `VULN_0X38_OVERFLOW` | **GHSA-ph4f-7v39-8hgm** (`driftregion/iso14229 <= 0.9.0`, Sep 2026) | `0x38` `file_path_len = 0xFFFC` → `uint16(4 + 65532) = 0 <= recv_len` bypass → ~61 KB heap OOB read |
| `VULN_STACK_OVERFLOW` | **CVE-2026-37530 / CVE-2026-42485** (AGL `agl-service-can-low-level <= 17.1.12`, May 2026) | `payload_length > 6` into 6-byte stack buffer → 1–4 B controlled stack overflow |
| `VULN_MISSING_AUTH_GATE` | **DEF CON 32 UDSonCAN** (Han, 2024) | `0x2E` / `0x31` / `0x2F` execute in Extended Session (`0x10 0x03`) without `0x27` unlock |
| `VULN_SESSION_LOCK_BYPASS` | **CN121098586A** state-hijacking pattern | `0x10 0x01 -> 0x10 0x03` session transition clears `0x27` lockout counter/delay timer |
| `VULN_ISOTP_LENGTH_DESYNC` | ISO 15765-2 parser desync | Header-declared length != actual payload bytes → parser OOB / panic |

## 2. Architecture

- `udsredteam/target_ecu.py` — `SimulatedUdsEcu` (`VULNERABLE` vs `HARDENED` profiles)
- `udsredteam/safety_envelope.py` — `SafetyEnvelope` blocking safety-critical SIDs when `speed_kmh > 0` or `gear not in ("P", "N")`
- `udsredteam/fsm.py` — `UdsFsmLearner` dynamically inferring `(session, unlocked, locked)` states and `SID × State` coverage from NRC feedback
- `udsredteam/fuzzer.py` — `RandomByteFuzzer` (stateless baseline) vs `StatefulRedTeamFuzzer` (state-guided probes + minimal reproducers)
- `udsredteam/detector.py` — 10-rule `UdsRedTeamDetector` IDS

## 3. Benchmark Results (Observed)

| Engine | ECU Profile | Requests Sent | States Discovered | Vulns Found |
|---|---|---:|---:|---:|
| `RandomByteFuzzer` (baseline) | `VULNERABLE` | 300 | 1 | **1 / 6** (`VULN_STACK_OVERFLOW` only) |
| `StatefulRedTeamFuzzer` | `VULNERABLE` | **24** | **3** | **6 / 6 (100%)** |
| `StatefulRedTeamFuzzer` | `HARDENED` | 24 | 2 | **0 / 6** (0 crashes) |

- **Safety Envelope (60 km/h, Gear D):** blocked 3 safety-critical requests (`0x11`, `0x31`, `0x2F`) before reaching the bus.
- **UDS Red-Team IDS (`detect.py`):** 0 alerts on clean diagnostic baseline; **9 alerts** across 7 unique rules on the attack trace (`exit 2`).

## 4. Mini-TARA (ISO/SAE 21434 & UNECE R155)

- **Assets:** ECU diagnostic stack memory integrity, SecurityAccess (`0x27`/`0x29`) authorization gate, actuator control (`0x2F`/`0x31`), NVM/DID integrity (`0x2E`).
- **UNECE R155 Annex 5:** 4.3.2 (unauthorized diagnostic access), 4.3.3 (malformed/spoofed diagnostic messages causing DoS or memory corruption).
- **Mitigations (verified in `HARDENED`):**
  1. Explicit `recv_len` lower-bound checks before every sub-function read and unsigned arithmetic (`size_t` / overflow-checked addition).
  2. Strict `security_unlocked` enforcement on `0x2E`/`0x2F`/`0x31`/`0x38` regardless of active session.
  3. Persist `0x27` failure counters and delay timers across `0x10` session transitions (and power-cycle NV storage where required).
  4. Enforce ISO-TP declared length == actual received bytes before dispatching to UDS handlers.

## 5. How to Run

```bash
python3 run_lab.py
python3 detect.py
python3 -m unittest discover -s tests -v
```
