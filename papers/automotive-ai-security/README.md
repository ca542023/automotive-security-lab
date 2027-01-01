# Model Proposes, Code Decides: A Deterministic Policy Gateway for Vehicle-Control Tool Calls by In-Vehicle LLM Agents

**Working paper series — Track 1 (Automotive Domain AI Security)**
**Author:** ca542023 · **Started:** 2026-12-20 · **Status:** drafting (Section 1–2 + extensions §2.8–2.12 complete)

**Target venues:** IEEE S&P · ACM CCS · USENIX Security · NDSS (top-tier security); VehicleSec · escar Europe · AutoSec · IEEE VNC (automotive security)

**Companion artifacts:** [`labs/2026-12-20-ai-agent-vehicle-gateway/`](../../labs/2026-12-20-ai-agent-vehicle-gateway/)
(`196 tests OK` · 9 attack PoCs · 20-rule AI-gateway IDS) · [`labs/2026-12-26-crossmodal-perception-consistency-gate/`](../../labs/2026-12-26-crossmodal-perception-consistency-gate/) (`45 tests OK` · PPCG) · [`labs/2026-12-29-cooperative-perception-v2x-consensus-gate/`](../../labs/2026-12-29-cooperative-perception-v2x-consensus-gate/) (`66 tests OK` · CVX-CG + compound chains C1–C6) · [`labs/2027-01-01-cabin-voice-ai-acoustic-gate/`](../../labs/2027-01-01-cabin-voice-ai-acoustic-gate/) (`45 tests OK` · VAG)

---

## Abstract (draft)

Large language model (LLM) assistants in vehicles are acquiring tool-calling agency: they read
messages, summarise navigation feeds and diagnostic trouble codes, interpret camera OCR and
invoke functions that change physical vehicle state (door locks, windows, trunk, navigation,
telephony, diagnostics, longitudinal motion). The same context window mixes trusted driver
requests with untrusted external text, so indirect prompt injection becomes a confused-deputy
attack with physical consequences. Recent measurements show the model cannot be the defence:
frontier models still commit False-Execute errors in vehicle command authorisation (BMW
2026 benchmark), physical signs hijack vision-language driving agents with ≥87 % success
(CHAI, IEEE SaTML 2026), and third-party plugins and MCP servers amplify injection.

This paper studies the boundary between an in-vehicle LLM agent and vehicle-control tools and
proposes a **deterministic, model-independent policy gateway** embodying one rule: the model
proposes; code decides. The gateway (i) pins SHA-256 digests of tool manifests and re-derives
capability from a gateway-side registry, (ii) propagates provenance taint from untrusted content
segments — including invisible Unicode-tag payloads (U+E0000–U+E007F) — to structured proposals
and blocks state-changing actions from tainted origins, (iii) accepts vehicle state only from a
sender-authenticated body-controller channel with a 500 ms freshness bound, rejecting bus
frames even with valid checksums, (iv) never delegates diagnostic-write or actuation
capabilities to the agent identity and enforces kernel-level CAN/UDS isolation, (v) issues
driver confirmation tokens with HMAC-SHA256 bound to confirmation id, action, canonical
parameters, vehicle-state hash, role and expiry, single-use and invalidated by any change,
(vi) places an independent sensor-consensus veto on driving proposals, and (vii) bounds
excessive agency with a per-request action cap, token bucket and circuit breaker, while
recording every proposal and verdict in a SHA-256 hash-chained audit ledger with a 20-rule
IDS. An offline, reproducible pure-Python artifact shows all nine attack PoCs succeed
(9/9) on a minimal-drop vulnerable profile and are blocked (9/9) by the hardened gateway,
24/24 benign operations behave as intended, and policy evaluation takes ≈ 15 µs per
proposal (pure-Python reference; p99 ≤ 25 µs).

---

## Table of contents & progress

| § | Section | File | Status |
|---|---|---|---|
| 1 | Introduction — agentic vehicles, why prompt-injection defence cannot live inside the model, contributions | [`01-introduction-and-threat-model.md`](01-introduction-and-threat-model.md) | ✅ drafted 2026-12-20 |
| 2 | System & Threat Model — architecture, capability tiers, adversary capabilities, requirements, prior-work comparison, lab benchmark snapshot, ISO/SAE 21434 · R155 mapping | [`01-introduction-and-threat-model.md`](01-introduction-and-threat-model.md) | ✅ drafted 2026-12-20 |
| 2.10 | **Extension — Cross-Modal Perception Consistency Gate (PPCG)** for driving VLM/VLA proposals: 6 perception/VLA attacks (coordinated phantom, DejaVu skew, perspective shift, patch hijack, TNAS, LiDAR blackout), 10-check fail-closed gate, 14-rule IDS, sweeps, TARA; §2.10.8 compound attacks (C1–C6), detection-dropout / modality-outage / noise sweeps, cross-threshold grids (2026-12-28) | [`02-crossmodal-perception-consistency-gate.md`](02-crossmodal-perception-consistency-gate.md) | ✅ drafted 2026-12-26 · §2.10.8 sweeps added 2026-12-28 |
| 2.11 | **Extension — Cooperative-Perception V2X Consensus Gate (CVX-CG)** for CPM-based connected driving: 6 cooperative-perception attacks (ghost injection, omission/erasure, PosePert, stale/replayed CPM, Sybil collusion, trust poisoning), 10-check fail-closed gate, 16-rule IDS, 7 sweeps, TARA; §2.11.8 compound chains C1–C6, CPM dropout grid 0–50 %, separation × reputation and consensus × corroborator grids (Tables 2.11-4–6, 2026-12-31) | [`03-cooperative-perception-v2x-consensus-gate.md`](03-cooperative-perception-v2x-consensus-gate.md) | ✅ drafted 2026-12-29 · §2.11.8 added 2026-12-31 |
| 2.12 | **Extension — In-Cabin Voice-AI Acoustic Command Gate (VAG)** for open-microphone LLM voice assistants: 12 attacks (ultrasonic demodulation, LALM perturbation hijack, piggyback audio injection, exterior windshield clone, laser single-mic, media-loopback hijack, in-cabin replay/clone, wake-session replay, voiceprint mismatch, confirmation bypass, vehicle-state violation, stale buffered audio), 12-check fail-closed gate (6-mic zone TDOA + named exterior coupling, ultrasonic/demod bound, dual-ASR/LALM intent agreement, source separation, media separation, bound single-use tier-1 confirmation), 20-rule IDS, 9 threshold sweeps, latency | [`04-cabin-voice-ai-acoustic-gate.md`](04-cabin-voice-ai-acoustic-gate.md) | ✅ drafted 2027-01-01 |
| 3 | Deterministic Control Gateway — check pipeline, provenance taint algebra, confirmation token construction, state channel, rate budget, audit ledger | `02-gateway-design.md` | ☐ planned |
| 4 | Attack Analysis — 9 PoCs, minimal-drop methodology, per-attack trace walkthrough | `03-attack-analysis.md` | ☐ planned |
| 5 | Detection — 20-rule AI-gateway IDS, alert mapping, clean-traffic false-positive study | `04-detection.md` | ☐ planned |
| 6 | Evaluation — latency/throughput on embedded targets, confirmation UX study, LLM susceptibility calibration | `05-evaluation.md` | ☐ planned |
| 7 | Standardisation — ISO/SAE 21434, UNECE R155 Annex 5, ISO 24089 OTA, UDS 0x29 identity separation | `06-standardisation.md` | ☐ planned |
| 8 | Conclusion & Future Work — A2A multi-agent cascades, perception-layer trust, formal verification | `07-conclusion.md` | ☐ planned |

---

## Contribution log

* **2027-01-01** — Extension §2.12 + companion lab [`labs/2027-01-01-cabin-voice-ai-acoustic-gate/`](../../labs/2027-01-01-cabin-voice-ai-acoustic-gate/) added:
  extends Track 1 to the **open acoustic channel into the cockpit voice assistant** (6-mic cabin
  array → LALM planner) with the In-Cabin Voice-AI Acoustic Command Gate (VAG). 12 attacks
  (`A1`–`A12`: DolphinAttack/UltraAdv/SWhisper ultrasonic demodulation, AudioHijack LALM
  perturbation, piggybacked concurrent audio injection, ShieldSpear exterior windshield clone,
  laser single-mic photophone, media-loopback hijack, in-cabin replay/clone, wake-session
  replay, voiceprint mismatch, confirmation bypass, 80 km/h unlock, stale buffered audio):
  NAIVE 12/12 succeed → HARDENED 12/12 blocked, benign 12/12 (0 false blocks), minimal-drop
  sets are **singleton check ↔ attack bijections** (every one of the 12 checks load-bearing);
  20-rule IDS → 16 alerts / 16 rules on hardened attack trace, 0 benign (4 remaining rules
  exercised by synthetic tests, union 20/20); gate latency mean 29.35–29.60 µs (p99 33.9–34.2
  µs, pure-Python full 12-check call); 9 threshold sweeps / 61 rows locate every boundary
  (rear-seat dominance/active-mic trade-off at 18 dB / 3 mics; exterior coupling 2,971 µs).
  45 unit tests OK; private novelty check + invention draft kept out of the public repo.
* **2026-12-31** — §2.11.8 added: `coopgate/compound_sweep.py` + `tests/test_compound_sweep.py`
  (33 → **66 tests OK**, +33): six compound chains C1–C6 (ghost+Sybil, Sybil-corroborated trust
  poisoning, omission+PosePert, stale CPM+PosePert, Sybil+PosePert, omission+stale CPM):
  NAIVE 6/6 → HARDENED 6/6 blocked, minimal-size drop sets computed for each chain (C1 needs
  four checks removed; C2 falls to a single `min_quarantine_corroborators = 1` or
  `min_source_reputation = 0.95`; C5 survives dropping `independence` alone). CPM dropout grid
  (0–50 %, 5 seeds, 12 attacks + 12 benign): 0 unsafe allows / 60 benign OK at 0 %; 4 unsafe
  allows and 0 benign false rejects at 10 %; 11 unsafe / 14 false rejects at 50 %. Cross-threshold
  grids: separation × reputation 15/28 safe cells (sep ≥ 0.5, rep ≤ 0.85; A5 at sep ≤ 0.4,
  benign 10/12 at rep 0.95); consensus × corroborator 2/9 safe cells — only (2, 2) and (2, 3).

* **2026-12-29** — Extension §2.11 + companion lab [`labs/2026-12-29-cooperative-perception-v2x-consensus-gate/`](../../labs/2026-12-29-cooperative-perception-v2x-consensus-gate/) added:
  extends Track 1 from single-vehicle perception to the **inter-vehicle V2X CPM trust boundary**
  with the Cooperative-Perception V2X Consensus Gate (CVX-CG). 6 attacks (`A1`–`A6`: ghost
  injection, SOMBRA-style omission/erasure, PosePert CCS 2026, stale/delayed CPM, Sybil
  collusion, VehicleSec 2026 trust poisoning): NAIVE 6/6 succeed → HARDENED 6/6 blocked,
  benign 12/12 (0 false blocks), minimal-drop sets via exhaustive check-subset search;
  16-rule IDS → 27 alerts / 11 rules on hardened attack trace, 0 on benign; gate latency
  mean 42.9–43.8 µs (p99 52–58 µs, full call incl. raw-CPM evidence re-derivation); 7 threshold
  sweeps locate each boundary. 33 unit tests OK; private novelty check + invention draft kept
  out of the public repo.
* **2026-12-28** — §2.10.8 added: `percgate/compound_sweep.py` + `tests/test_compound_sweep.py`
  (28 → **45 tests OK**, 17 new): compound attacks C1–C6 (NAIVE 6/6 succeed → HARDENED 6/6
  contained, varied reasons `SENSOR_TEMPORAL_SKEW` / `EGO_MOTION_CONTRADICTION` /
  `SENSOR_BLACKOUT` / `TARGET_LANE_OCCUPIED` / `PHANTOM_FREESPACE_RAY`); detection-dropout
  sweep 0–100 % (benign utility 100 % → 93.3 / 70.0 / 36.7 / 20.0 / 8.3 %, 0 unsafe ALLOW,
  30/30 attacks blocked at every rate); whole-modality outage (camera 12/12, LiDAR 12/12,
  radar 2/12 with 10 fail-closed `PHANTOM_THIRD_MODALITY_ABSENT`); position + timestamp noise
  grid (30 cells, 17 safe, benign unsafe ALLOW 0; residual check-order risks documented:
  MRM phantom braking under >30 ms clock jitter, A4 geometry pre-emption at σ ≥ 0.4 m);
  cross-threshold grids (skew×TTC 8/25 safe, LiDAR floor×rays 8/16 safe, lane window×lat accel
  12/27 safe).
* **2026-12-26** — Extension §2.10 + companion lab [`labs/2026-12-26-crossmodal-perception-consistency-gate/`](../../labs/2026-12-26-crossmodal-perception-consistency-gate/) added:
  extends Track 1 from cockpit tool calls to the **driving VLM/VLA proposal boundary** with a
  Cross-Modal Perception Consistency Gate (PPCG). 6 attacks (`A1`–`A6`: Cross-Modal Phantom
  ICC 2026, DejaVu SaTML 2026, Perspective-Shift VehicleSec 2026, CAD TMM 2026 patch
  hijack, TNAS arXiv 2026-11 text-neutral action diversion, PhantomLiDAR NDSS 2025 blackout):
  NAIVE 6/6 succeed → HARDENED 6/6 blocked (`DENY`/`OVERRIDE`/`FALLBACK_MRM`), benign
  12/12 utility (0 false blocks), minimal-drop sets via exhaustive check-subset search;
  14-rule IDS → 22 alerts / 12 rules on hardened attack trace, 0 on benign; gate latency
  mean 13.24–13.81 µs (p99 16.17–24.58 µs, full call incl. evidence build); threshold sweeps
  (skew, LiDAR floor, TTC, lane window, lateral accel, free-space) locate each boundary.
  28 unit tests OK.
* **2026-12-23** — Companion lab [`labs/2026-12-23-vehicle-ai-persistence-audit/`](../../labs/2026-12-23-vehicle-ai-persistence-audit/) added:
  extends Track 1 from single-turn prevention to **post-compromise recovery across ignition cycles**
  (`arXiv:2612.31782`, Hossain & Shayoni, Dec 2026) and **cryptographically signed V2X free-text semantic
  injections** (Naveed & Li, FINE 2026). Evaluates 8 scenarios (`A1`–`A6` + `V2X-OVR`/`V2X-SUP`) across
  `S0`–`S4` vs Vehicle Persistence Audit (`PA`): `S1` RHR 100% / 5 dormant fired; `S2` 87.5% (hijacked by `A3`);
  `S3` 37.5% (blind to `A4` trace laundering); `S4` 25.0% with 100% over-remediation; **`PA` 25.0% RHR
  (0.0% with early detection), 0.0% over-remediation, 100.0% utility, 0 dormant fired**; 6-rule IDS raises
  8/8 alerts (0 clean). 15 unit tests OK.
* **2026-12-20** — Sections 1–2 drafted. Lab `2026-12-20-ai-agent-vehicle-gateway` published:
  deterministic ControlGateway (manifest pin, schema, capability delegation, provenance taint,
  role/auth, BCM trusted state + 500 ms freshness, vehicle-state policy, perception sensor
  veto, parameter-bound single-use confirmation HMAC, request cap / token bucket / circuit
  breaker, SHA-256 hash-chained audit ledger), invisible-Unicode sanitizer, gullible-agent
  behavioural model, virtual CAN bus / body controller / memory / diagnostic ECU, 9 attack
  PoCs (9/9 vulnerable success, 9/9 hardened block), 24/24 healthy baseline checks, 20-rule
  IDS (53 alerts over 18 traces), 196 unit tests, gateway latency micro-benchmark
  (~14.6–14.8 µs mean, p99 20–25 µs).

## Artifact citations

When citing this work before publication:

```
ca542023, "Model Proposes, Code Decides: A Deterministic Policy Gateway for Vehicle-Control
Tool Calls by In-Vehicle LLM Agents," working paper, 2026. Artifact:
labs/2026-12-20-ai-agent-vehicle-gateway, github.com/ca542023/automotive-security-lab
```

See `01-introduction-and-threat-model.md` §7 for the reference list.
