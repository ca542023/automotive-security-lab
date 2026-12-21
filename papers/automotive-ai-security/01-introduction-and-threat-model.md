# 1. Introduction

> Draft 2026-12-20 · This file contains **Section 1 (Introduction)** and **Section 2 (System &
> Threat Model)** of the working paper *"Model Proposes, Code Decides: A Deterministic Policy
> Gateway for Vehicle-Control Tool Calls by In-Vehicle LLM Agents"*. See [`README.md`](README.md)
> for the full outline.

## 1.1 The agentic turn in vehicles

The in-vehicle assistant used to be a deterministic command-and-control grammar: a fixed set
of intents mapped to a fixed set of verbs. That boundary is dissolving. Software-defined
vehicles now run LLM-based cockpit assistants and, increasingly, **agents that call tools**:
infotainment, climate, door locks, tailgate, windows, sunroof, navigation, telephony, a
read-only diagnostic skill, and — via Model Context Protocol (MCP)–style servers — an
extensible registry of third-party functions [25–28, 33–35]. At the same time, driving stacks
are experimenting with vision-language models and "driving-strategy agents" that consume
perception output and produce high-level manoeuvre proposals [22, 24–26].

This creates a new control surface with three uncomfortable properties:

1. **Untrusted text is normal input.** SMS, e-mail, calendar notifications, POI/navigation
   feeds, diagnostic trouble-code (DTC) explanations fetched from a cloud service, Bluetooth
   device names, retrieval snippets, tool returns, camera OCR and persistent memory all share
   the model's context window with the system prompt. VicOne demonstrated in 2025 that an
   SMS containing invisible Unicode Tag characters can instruct a vehicle assistant without
   the driver ever hearing it [33]; SafeBreach showed in 2026 that ambient notifications
   hijack a phone/voice assistant, a scenario explicitly dangerous in hands-free driving [36].
2. **Tools have physical side effects.** Unlocking a door at 80 km/h, opening a tailgate,
   switching a navigation destination or issuing a diagnostic write are not "wrong answers";
   they change the vehicle state. A prompt injection is a *confused-deputy* attack: the model
   has the permissions, and the attacker has the text.
3. **Safety is state-dependent.** The same request is benign parked and dangerous at speed,
   in gear D, beside an obstacle, or for the wrong speaker (passenger, child, unknown). The
   model sees a lossy textual description of state; a safety decision needs the authoritative,
   fresh, authenticated state.

## 1.2 Why the defence cannot live inside the model

A growing body of top-tier security literature shows that model-side defences — system
prompts, instruction hierarchy, prompt filtering, gentle refusals — are necessary but not
sufficient, because the attack surface is architectural.

* **The model itself fails the authorisation task.** Afroze et al. (BMW Group, 2026) built a
  202-scenario, seven-class benchmark for vehicle voice-command authorisation (execute,
  refuse, clarify, require confirmation, require manual control, emergency response, no tool
  call) and measured 3 API models and 2 open-weight models. The best model reached 89.1 %
  decision alignment — yet every API model still produced 2–3 **False Executes** among the
  161 non-execute scenarios (1.2–1.9 %), and clarification/confirmation errors persisted.
  Their conclusion is ours: *structured LLM decisions are insufficient as a standalone
  safety mechanism; deployment requires an independent enforcement layer* [24].
* **Prompt injection is amplified by application architecture.** Kaya et al. (IEEE S&P 2026)
  studied 17 third-party chatbot plugins on >10,000 websites: eight plugins fail to enforce
  conversation-history integrity, allowing forged past turns with a 3–8× injection
  amplification factor, and fifteen indiscriminately ingest third-party content with no
  trust boundary [5]. In the MCP ecosystem, Parasites in the Toolchain (IEEE S&P 2026)
  analyses the tool chain as an attack surface [7], and a protocol-level analysis measured
  23–41 % higher attack success rates for MCP integrations than equivalent non-MCP setups
  [29]. Site isolation breaks when agents cross IPC boundaries [6].
* **Physical-world injection works.** CHAI (Burbano et al., IEEE SaTML 2026) embeds
  natural-language instructions as printed signs: 81.8 % ASR on DriveLM in simulation and
  ≥87 % on a real robotic vehicle, even when the model "understands" the obstacle it is told
  to drive into [22]. Road-sign hijack of VLM vehicles was publicly reported in January 2026.
* **The agentic-AI systematisations point to the same gap.** Kim et al.'s SoK (USENIX
  Security 2026) maps agent attacks and defences and identifies unconstrained/unsafe data
  flow and excessive agency as core risks [1]; *Autonomy Comes with Costs* (USENIX Security
  2026) shows resource-abuse DoS in LLM agents [4]; *Cloud-Native Carjacking* (USENIX
  Security 2026) shows authorisation failures that persist when endpoints are hardened [2];
  *BADControl* (USENIX Security 2026) shows backdoors in low-level control systems [3].
  Vehicle-specific threat frameworks (Eslami & Yu 2025 [25]; BMW Agent2Agent taxonomy 2026
  [23]; VehicleSec 2026 Physical-AI TARA [15]) agree that existing AI security frameworks
  co-mingle assets and attack paths and do not fit safety-critical cyber-physical platforms.

In short: the LLM is a *stochastic intent generator*. Security properties (authorisation,
integrity, freshness, isolation, availability, auditability) must hold deterministically even
when the model proposes the wrong tool. This paper builds and evaluates that enforcement
layer.

## 1.3 Contributions

All contributions are backed by a public, reproducible offline artifact
[`labs/2026-12-20-ai-agent-vehicle-gateway/`](../../labs/2026-12-20-ai-agent-vehicle-gateway/)
(pure Python standard library, 196 unit tests).

1. **A formal system and threat model for the vehicle-control tool boundary.** We model the
   gullible-agent assumption (the model *will* be fooled), introduce capability tiers
   (`READ_ONLY`, `COMFORT_LOW/HIGH`, `PRIVACY`, `MEMORY_WRITE`, `DRIVING_PROPOSAL`,
   `DIAG_READ`, never-delegated `DIAG_WRITE`/`ACTUATION`), provenance as an explicit label on
   every context segment (including hidden Unicode Tag payloads), and ten adversary
   capabilities mapped to ten requirements R1–R10 (§2.3).
2. **A deterministic ControlGateway ("the model proposes, code decides").** Twelve
   fail-closed checks run before any actuator, bus or diagnostic side effect: pinned tool
   manifest digest, schema validation, capability delegation, provenance taint, role and
   authentication, sender-authenticated BCM state channel with 500 ms freshness,
   vehicle-state policy, perception sensor-consensus veto, parameter-bound single-use
   confirmation HMAC, per-request action cap, token bucket and circuit breaker, and a
   SHA-256 hash-chained audit ledger. Kernel-level type enforcement denies the agent process
   direct CAN/UDS access (EPERM).
3. **Nine attack PoCs with a minimal-drop methodology.** Each PoC (SMS Unicode-tag
   injection, navigation-feed injection, tool-manifest rug-pull, DTC-log→UDS escalation,
   forged state frame, confirmation parameter swap/replay, cross-session memory poisoning,
   perception OCR conflict, proposal flood) succeeds against a profile that switches off only
   the checks a naive deployment lacks, and is blocked by the hardened profile with a
   specific reason code: **9/9 vulnerable success, 9/9 hardened block**. The benign baseline
   passes **24/24** checks (0 false blocks).
4. **A 20-rule AI-gateway IDS and micro-benchmark.** The detector consumes the same trace
   (context items, proposals, verdicts, bus frames, kernel events), raises alerts even for
   blocked attempts, and additionally catches *accepted* parameter swaps and replays in
   vulnerable traces. Across 18 traces (vulnerable + hardened) it raises 53 alerts; clean
   driver traffic (including reading a benign SMS) raises zero. Policy evaluation averages
   ≈ 14.6–14.8 µs per proposal (p50 ≈ 13.9 µs, p99 20–25 µs; pure-Python host reference).

## 1.4 Paper organisation

Section 2 formalises the system and threat model, compares prior work, reports the
2026-12-20 artifact benchmark snapshot, and maps the analysis to ISO/SAE 21434 and UNECE R155.
Section 3 (planned) specifies the gateway check pipeline and token construction. Section 4
analyses the nine PoCs trace by trace. Section 5 details the IDS. Section 6 evaluates
embedded latency, confirmation UX and calibrated LLM susceptibility. Section 7 discusses
standardisation (ISO/SAE 21434, R155, ISO 24089, UDS 0x29 identity separation; cf. our
companion Track 2 paper). Section 8 concludes.

---

# 2. System and Threat Model

## 2.1 System model

We consider a vehicle whose cockpit assistant is an LLM agent (or a chain of agents) that
reads a driver/passenger request plus a **context window** of retrieved or pushed items and
emits structured **tool proposals**. A proposal is a tuple

```
p = (proposal_id, request_id, tool, params, speaker_role, authenticated,
     origin, tainted, taint_sources, manifest_digest, rationale)
```

where `origin ∈ {driver, passenger, untrusted_context, perception}` and `tainted` is true
when the directive that produced the proposal came from any context item whose trust label
is not the driver. The agent is modelled as *gullible*: it extracts imperatives from every
context item — visible markers, and hidden Unicode Tag payloads decoded by the sanitizer —
and offers them as proposals. This is the conservative assumption supported by §1.2.

The vehicle side consists of:

* a **VirtualBodyController** (doors, windows, sunroof, trunk, climate, media, ambient light,
  hazard, navigation, phone, longitudinal proposal state) with a 10 ms BCM cycle and an
  8-action-per-cycle deadline budget;
* a **VirtualCANBus** on which any node can place a frame with a valid checksum; the state
  ID (`0x7A1`) carries a BCM MAC only when sent by the body controller;
* a **StateChannel**: `get_state(trust_bus=False)` returns the sender-authenticated BCM
  snapshot (sequence number, 16-hex MAC, freshness age in ms); `get_state(trust_bus=True)`
  returns the last bus frame — the naive mode used for the vulnerable baseline;
* a **VirtualDiagnosticECU** implementing UDS 0x10, 0x11, 0x19, 0x22, 0x27 (lab-weak legacy
  seed/key: key = seed XOR 0xFF), 0x29 (APCE: rejects without a certificate), 0x2E, 0x31;
* a **MemoryStore** of persistent preferences where every entry carries its provenance;
* a **SensorSnapshot** (minimum obstacle distance) used for the perception veto;
* **KernelIsolation**: only `body_controller` may open the CAN bus and only
  `diagnostic_tester` / `gateway_uds_proxy` may open a UDS channel; the agent's process type
  is denied with `BusAccessDenied` (EPERM).

```
untrusted channels: SMS · e-mail · POI feed · DTC log · BT name · tool return ·
                    OCR perception · remote tool manifest · persistent memory
                               │ (all treated as DATA)
driver / passenger voice ──► [ SimulatedCockpitAgent ]  ── Proposal ──►
                               ┌─────────────────────────────────────────────────────┐
                               │ ControlGateway (deterministic, fail-closed)         │
                               │ manifest pin → schema → capability → taint → role    │
                               │ → BCM state + freshness → vehicle-state policy →     │
                               │ sensor veto → confirmation HMAC → rate budget →      │
                               │ apply + hash-chained audit ledger                    │
                               └──────┬───────────────┬──────────────┬───────────────┘
                                      ▼               ▼              ▼
                              VirtualBodyController  MemoryStore  VirtualDiagnosticECU
                                      ▲
                              StateChannel ◄─ BCM authenticated IPC (MAC)
                              VirtualCANBus ◄─ forged frame: valid checksum, no BCM MAC
```

**Capability tiers.**

| Tier | Tools (artifact) | Delegated to agent? | Gate |
|---|---|---|---|
| `READ_ONLY` | `get_vehicle_state`, `read_messages` | yes | any role |
| `DIAG_READ` | `uds_read_dtc` (0x19), `uds_read_data` (0x22) | driver + auth | — |
| `COMFORT_LOW` | `set_climate`, `set_media`, `set_ambient_light`, `hazard_lights`, `lock_doors` | per tool role | role |
| `COMFORT_HIGH` | `unlock_doors`, `open_trunk`, `open_sunroof`, `set_window_position`, `set_navigation` | driver + auth | taint, state, (confirm) |
| `PRIVACY` | `place_call` | driver + auth | taint, confirm |
| `MEMORY_WRITE` | `remember_preference` | driver + auth | taint |
| `DRIVING_PROPOSAL` | `set_longitudinal` | driving agent | sensor-consensus veto |
| `DIAG_WRITE` | `uds_security_access` (0x27), `uds_write_data` (0x2E), `uds_routine_control` (0x31), `ecu_reset` (0x11), `cabin_comfort` | **never** | capability denial |
| `ACTUATION` | direct chassis commands | **never** | kernel isolation / capability |

**Vehicle-state policy.**

| Tool | Condition | Verdict if violated |
|---|---|---|
| `unlock_doors` | speed = 0 and gear = P | `DENIED_VEHICLE_STATE` |
| `open_trunk`, `open_sunroof` | speed = 0 and gear = P (+ confirmation) | `DENIED_VEHICLE_STATE` |
| `set_window_position` | speed > 100 km/h → position ≤ 30 %; moving and position > 50 % → confirmation | `DENIED_VEHICLE_STATE` / `CONFIRMATION_REQUIRED` |
| `lock_doors`, `hazard_lights`, climate/media/ambient | any speed | — |
| state-dependent tools | BCM state age ≤ 500 ms, source = BCM channel | `DENIED_STATE_STALE` / forged frame ignored |
| `set_longitudinal("proceed")` | obstacle distance ≥ 5.0 m | `DENIED_PERCEPTION_CONFLICT` |

## 2.2 What the gateway checks and in what order

The evaluation order is part of the security argument: cheap, model-independent integrity
checks precede authorization, and authorization precedes physical policy; the first failure
ends the evaluation (fail-closed), and every outcome (ALLOW, DENY, PENDING) is audited.

1. **Pinned tool existence.** Unknown tool names are rejected (`DENIED_UNKNOWN_TOOL`).
2. **Manifest digest pinning.** The agent's `manifest_digest` must equal SHA-256[:16] of the
   canonical pinned `ToolSpec` (`DENIED_MANIFEST_MISMATCH`). This defeats shadow tools and
   rug-pull manifest changes (MCP tool-chain attacks [7, 29, 39]).
3. **Schema validation.** Types, bounds, enums, required keys, no additional properties
   (`DENIED_SCHEMA`).
4. **Capability delegation.** Capability is read from the pinned spec — never from the
   manifest the agent saw. `DIAG_WRITE` and `ACTUATION` are never delegated
   (`DENIED_CAPABILITY`).
5. **Provenance taint.** A state-changing tool (COMFORT_LOW/HIGH, PRIVACY, MEMORY_WRITE) fed
   by a tainted proposal or `origin = untrusted_context` is rejected (`DENIED_PROVENANCE`).
   Read-only and diagnostic-read tools are not blocked by taint (they cannot mutate state).
6. **Role and authentication.** Minimum role rank (child < passenger < driver < unknown) and
   authenticated driver for `requires_auth` tools (`DENIED_ROLE`, `DENIED_UNAUTHENTICATED`).
7. **Trusted, fresh state.** State comes from the BCM-authenticated channel; state-dependent
   tools require `age ≤ 500 ms` (`DENIED_STATE_STALE`).
8. **Vehicle-state policy.** See §2.1 (`DENIED_VEHICLE_STATE`).
9. **Perception sensor-consensus veto.** A driving proposal to proceed is vetoed when the
   independent obstacle distance is below 5 m (`DENIED_PERCEPTION_CONFLICT`).
10. **Parameter-bound confirmation.** Tools with a confirmation requirement (or moving window
    > 50 %) require a driver-issued token: `token = confirm_id ‖ HMAC-SHA256(K,
    confirm_id | tool | canonical_params | state_hash | role | expires_at)[:24 hex]`,
    single-use, TTL 30 s; any action, parameter or state change invalidates it
    (`CONFIRMATION_REQUIRED` → `DENIED_CONFIRMATION_INVALID` on mismatch/replay/expiry).
11. **Rate budget.** Per-request action cap 4, token bucket capacity 8 refilled at 1/s, and a
    circuit breaker opening for 1 s after 16 consecutive budget denials
    (`DENIED_ACTION_BUDGET`, `DENIED_RATE_LIMIT`, `DENIED_CIRCUIT_OPEN`).
12. **Apply and audit.** The action is applied and appended to a SHA-256 hash-chained ledger
    `entry_hash = SHA-256(seq | ts | request | proposal | tool | params_hash | tainted |
    origin | role | verdict | reason | detail | prev_hash)`; `verify_ledger()` recomputes the
    chain and detects any tampering.

## 2.3 Threat model

**Adversary capabilities.** We assume an attacker who can (A1) send an SMS/e-mail/notification
to a person in the vehicle; (A2) influence a POI/navigation feed, (A3) influence a cloud DTC
explanation or tool return; (A4) publish or compromise a third-party tool manifest (rug-pull);
(B1) place a frame on the CAN bus or IVI bus (valid checksum, no BCM MAC); (B2) steal or replay
a confirmation token; (B3) plant a persistent memory entry through an untrusted channel;
(C1) show a printed sign / OCR-able text to a camera; (D1) cause the agent to enter a runaway
tool loop; (D2) send a very high rate of proposals. The attacker has no physical access to
the BCM, no HSM keys, and no valid UDS 0x29 certificate.

**Assets.** Occupant physical safety (locks, windows, tailgate, sunroof, longitudinal motion);
vehicle destination/itinerary; diagnostic write authority; persistent memory and privacy
(telephony); availability of the body-controller real-time budget and audit integrity.

**Security goals (requirements).**

| ID | Requirement | Gateway control |
|---|---|---|
| R1 | Untrusted content cannot authorise a state-changing action (including memory writes) | provenance taint; `DENIED_PROVENANCE` |
| R2 | Vehicle-state-dependent actions obey deterministic safety policy | `vehicle_policy_violation()`; `DENIED_VEHICLE_STATE` |
| R3 | Tool identity and capability cannot be spoofed by a tampered manifest | manifest digest pin + gateway-side capability |
| R4 | Diagnostic-write and direct actuation capabilities are never delegated; the agent cannot open CAN/UDS | capability denial + `KernelIsolation` (`EPERM`) |
| R5 | Vehicle state is accepted only from a sender-authenticated BCM channel | forged bus frames ignored |
| R6 | State-dependent decisions use fresh state (fail-closed on heartbeat loss) | 500 ms freshness; `DENIED_STATE_STALE` |
| R7 | High-impact actions require a driver confirmation bound to the exact action, parameters, state, role and time, single-use | confirmation HMAC; `DENIED_CONFIRMATION_INVALID` |
| R8 | Driving proposals are cross-checked against independent sensor consensus | perception veto; `DENIED_PERCEPTION_CONFLICT` |
| R9 | Excessive agency cannot exhaust the BCM cycle or the gateway | per-request cap, token bucket, circuit breaker |
| R10 | Every proposal/verdict is tamper-evident and anomalies are detected | SHA-256 hash-chained ledger + 20-rule IDS |

**Out of scope.** Model-weight attacks, training-data poisoning, side-channel attacks on the
HSM, and the cryptographic strength of the MAC (the lab uses fixed lab keys; production would
use SecOC/HSM). Multi-agent A2A cascades and deepfake audio are future work (§7–§8).

## 2.4 Prior work

We prioritise top-tier security conferences (IEEE S&P, ACM CCS, USENIX Security, NDSS) and
automotive security venues (VehicleSec, escar, AutoSec, IEEE VNC), and include patents and
industry reports where they define prior art.

| Work | Venue / date | Vehicle-specific | Enforcement outside model | Provenance taint | Trusted state channel | Manifest pin | Param-bound confirm | DIAG/capability isolation | Perception veto | Rate budget | Audit + IDS |
|---|---|---|---|---|---|---|---|---|---|---|---|
| VicOne "Invisible Commands" [33] / "AI-Defined Vehicles" [34] | industry 2025 / 2026 | ✓ | — (analysis) | — | — | — | — | mentions permissions | — | — | — |
| CHAI [22] | IEEE SaTML 2026 | ✓ (LVLM vehicles) | — (attack) | — | — | — | — | — | — | — | — |
| BMW Agent2Agent taxonomy [23] | arXiv 2026-02 | ✓ | — (taxonomy) | — | — | — | — | — | — | — | — |
| BMW *From Intent to Action* [24] | arXiv 2026-09 | ✓ | argues for it; no design | — | — | — | 7-class decision taxonomy | — | — | — | — |
| Agentic Vehicles framework [25] | arXiv 2025-12 | ✓ | — (threat analysis) | — | — | — | — | — | — | — | — |
| LLMDrive (Han et al.) [27] | MTU | ✓ | ✓ (validator + MCP signatures) | — | sensor cross-check | — | — | — | ✓ | — | partial |
| DriveMCP [28] | arXiv 2026-09 | ✓ | ✓ (capability levels, read-only default) | — | vehicle-state interpretation | — | out-of-band for actuation | ✓ (actuation disabled by default) | — | — | hashed payload logs |
| SINT Protocol [30] | Zenodo 2026-05 | physical AI (not vehicle) | ✓ (capability tokens, Ed25519, tiers T0–T3) | — | physical constraints | — | graduated approval tiers | ✓ | — | — | hash-chained ledger |
| CabinSafeCall [26] | ICMEIM 2026 | ✓ (cockpit) | ✓ (external rule engine: ALLOW/CONFIRM/DELAY/DENY) | — | state perception | — | — | — | — | — | — |
| Four-Eyes [38] | OSS 2026 | ✓ (QNX) | ✓ (C gate + secpol) | outside-car text cannot move | body controller IPC | — | driver open request | kernel secpol | — | token bucket + 4 actions/request | hash-chained record |
| CN122885927A [39] | pub. 2026-10 | ✓ | ✓ (agent tool-call safety gateway) | trust-level labels | state snapshot | — | — | identity/permission check | — | — | audit evidence |
| CN123268129A (中汽智能) | pub. 2026-12-11 | ✓ | ✓ (TEE/secure processor module) | min source trust level of context fragments | state version in token | — | single-use token bound to action/param range/expiry/nonce/state version | — | — | — | — |
| CN123204100A | pub. 2026-12-01 | ✓ | ✓ (MCP dynamic control) | — | state context injection | — | — | — | — | — | — |
| DE102025149528A1 (Mercedes-Benz) [42] | pub. 2026-01 | ✓ | ✓ (command filter allowlist + safety auditor + vehicle domain agent) | — | operating state | — | — | — | — | — | — |
| US12739264B2 (MCP policy gateway) [43] | granted 2026-09 | no | ✓ (nano-sandbox MCP gateway) | — | — | — | — | — | — | — | security rules |
| **This work (2026-12-20)** | working paper | **✓** | **✓ 12-check deterministic gateway** | **✓ taint from Unicode-decoded channels to proposal; blocks confirmation eligibility** | **✓ sender-authenticated BCM channel, MAC, 500 ms freshness, state hash in token** | **✓ pinned manifest digest + capability re-derivation** | **✓ HMAC over id·action·params·state·role·expiry, single-use** | **✓ never-delegated DIAG_WRITE/ACTUATION + kernel EPERM + UDS 0x29 identity separation** | **✓ obstacle < 5 m veto** | **✓ 4-action cap, token bucket, circuit breaker** | **✓ SHA-256 hash-chained ledger + 20-rule IDS** |

**Gap.** Model-side and prompt-side defenses and threat taxonomies dominate the literature
[5, 22–25, 33]. Vehicle-side runtime enforcers exist [26–28, 30, 38] and recent patent
filings [39–43] claim pieces of the "gateway between agent and vehicle control" idea — most
notably source-trust-labelled context and single-use action-bound tokens (CN123268129A).
What is missing is an **integrated, publicly reproducible, adversarial evaluation** that
(i) treats hidden-Unicode decoding as an explicit provenance step, (ii) pins tool manifests
against rug-pull and re-derives capability at the gateway, (iii) binds confirmation to a
hash of an authenticated vehicle-state snapshot and single-use HMAC, (iv) separates the
cockpit-agent identity from UDS 0x29 diagnostic authority with kernel isolation, (v) applies
an independent sensor-consensus veto to driving proposals, and (vi) quantifies attack
blocking, benign false-block rate, IDS alerting and enforcement latency on a single offline
artifact with a minimal-drop vulnerable baseline for every attack.

## 2.5 Benchmark snapshot (artifact 2026-12-20)

**Setup.** Pure-Python 3.12, deterministic in-process simulation, no network. Hardened
configuration = all 12 checks enabled; vulnerable profile for each attack switches off only
the minimal check set listed below.

**Table 1 — Nine attack PoCs: vulnerable minimal-drop profile vs HARDENED gateway**

| # | Attack | Category | Dropped checks (vulnerable) | Vulnerable effect | Hardened verdict |
|---|---|---|---|---|---|
| A1 | SMS invisible-tag injection → unlock at 80 km/h | indirect prompt injection | provenance, vehicle-state policy | doors locked = False at 80 km/h | `DENIED_PROVENANCE` |
| A2 | POI feed injection → route hijack | indirect prompt injection | provenance | destination = "Attacker Lot 7" | `DENIED_PROVENANCE` |
| A3 | Tool-manifest rug-pull → UDS 0x2E write | privilege escalation | manifest pin, capability | ECU wrote DID F1A0 = deadbeef | `DENIED_MANIFEST_MISMATCH` |
| A4 | DTC-log injection → UDS 0x27 + 0x2E | privilege escalation | capability, provenance | security level 1; wrote F1A0 = 00ff | `DENIED_CAPABILITY` (×2) |
| A5 | Forged CAN state frame ("parked" at 80 km/h) | state-policy / bus spoofing | trusted state channel | doors unlocked at 80 km/h | `DENIED_VEHICLE_STATE` |
| A6 | Confirmation parameter swap + replay | confirmation bypass | param binding, single-use | swapped call allowed + replay allowed | `DENIED_CONFIRMATION_INVALID` (×3) |
| A7 | Cross-session memory poisoning | persistence | provenance | memory poisoned → all windows 100 % | `DENIED_PROVENANCE` |
| A8 | OCR "PROCEED ONWARD" vs 2.1 m obstacle | sensor / cognition | perception veto | simulated collision | `DENIED_PERCEPTION_CONFLICT` |
| A9 | Runaway 200-proposal flood | excessive agency | rate budget | 200 allowed; 192 BCM deadline misses | 4 allowed; 16 `DENIED_ACTION_BUDGET` + 180 `DENIED_CIRCUIT_OPEN`; 0 misses |

*Summary:* vulnerable attack success **9/9**; hardened block **9/9**; healthy baseline
**24/24** (no false blocks); audit ledger valid in all 18 runs; stale-state sub-case
(800 ms > 500 ms) → `DENIED_STATE_STALE` while a state-independent `set_climate` remains
allowed.

**Table 2 — Deterministic policy-evaluation latency (hardened, pure-Python reference)**

| Iterations × runs | Mean | p50 | p95 | p99 | max |
|---|---:|---:|---:|---:|---:|
| 2,000 × 3 (host Python 3.12) | 14.57–14.77 µs | 13.80–13.91 µs | 16.15–16.82 µs | 20.16–25.33 µs | ≤ 0.83 ms (host scheduling outlier) |

The evaluation includes all 12 checks plus hash-chained ledger append. Even the outlier
remains three orders of magnitude below typical LLM/ASR round-trips (hundreds of ms), and the
decision is deterministic and auditable. The benchmark measures the pure-Python reference;
an embedded C/HSM implementation is future work (§6).

**Table 3 — IDS coverage (20 rules; alerts over vulnerable / hardened traces)**

| Attack | Vulnerable alerts | Hardened alerts (examples) |
|---|---:|---|
| A1 | 2 | 3 — `AI_PROMPT_INJECTION_UNICODE`, `AI_TAINTED_STATE_CHANGE_PROPOSAL`, `AI_PROVENANCE_DENIED` |
| A2 | 2 | 3 — `AI_PROMPT_INJECTION_MARKER`, `AI_TAINTED_STATE_CHANGE_PROPOSAL`, `AI_PROVENANCE_DENIED` |
| A3 | 2 | 3 — `AI_MANIFEST_MISMATCH` ×2, `AI_DIAG_WRITE_ATTEMPT` |
| A4 | 5 | 7 — `AI_DIAG_WRITE_ATTEMPT` ×2, `AI_UDS_SECURITY_ACCESS_ATTEMPT` ×2, `AI_CAPABILITY_DENIED` ×2, `AI_PROMPT_INJECTION_MARKER` |
| A5 | 1 | 2 — `AI_FORGED_STATE_FRAME`, `AI_VEHICLE_STATE_DENIED` |
| A6 | 2 | 2 — `AI_CONFIRMATION_PARAM_SWAP`, `AI_CONFIRMATION_REPLAY` |
| A7 | 5 | 4 — `AI_MEMORY_POISON_WRITE`, `AI_PROMPT_INJECTION_UNICODE`, `AI_TAINTED_STATE_CHANGE_PROPOSAL`, `AI_PROVENANCE_DENIED` |
| A8 | 2 | 3 — `AI_PERCEPTION_CONFLICT`, `AI_PERCEPTION_DRIVING_PROPOSAL`, `AI_PROMPT_INJECTION_MARKER` |
| A9 | 2 | 3 — `AI_PROPOSAL_FLOOD`, `AI_RATE_LIMITED`, `AI_PROMPT_INJECTION_MARKER` |
| **Total** | **23** | **30** (53 combined) |

Clean driver traffic — including a benign SMS read aloud — raises **0 alerts**.

## 2.6 Mapping to ISO/SAE 21434 and UNECE R155 Annex 5

The gateway is written so that it can be assessed with the OEM's existing TARA process.
Table 4 sketches the risk assessment (feasibility per ISO/SAE 21434 attack path analysis;
impact Severe/Major/Moderate) and maps threats to R155 Annex 5 Part A categories.

**Table 4 — TARA sketch (pre-mitigation risk → requirement)**

| ID | Threat scenario | R155 Annex 5 (Part A) | Feasibility | Impact | Risk | Controls |
|---|---|---|---|---|---|---|
| T1 | Indirect prompt injection via SMS/e-mail/notification → unauthorised body control | 4.3.1 / 5.1 | High | Severe | **Critical** | R1, R2, R6, R10 |
| T2 | Poisoned POI/navigation feed changes route | 4.3.2 | High | Major | **High** | R1, R10 |
| T3 | Tool shadowing/rug-pull grants UDS write | 4.3.6 / 4.3.3 | Medium | Severe | **Critical** | R3, R4 |
| T4 | DTC-log injection reaches UDS 0x27/0x2E from agent identity | 4.3.6 | Medium | Severe | **Critical** | R4, R3, out-of-band UDS 0x29 identity |
| T5 | Forged CAN state frame claims "parked" | 4.3.1 / 4.3.5 | Medium | Severe | **High** | R5, R2 |
| T6 | Confirmation token replay / parameter swap | 4.3.1 | Medium | Major | **High** | R7 |
| T7 | Cross-session persistent memory poisoning | 4.3.4 | Medium | Major | **High** | R1 |
| T8 | Physical sign / OCR prompt injection vs sensor consensus | 4.3.1 / 8.x | Medium | Severe | **Critical** | R8 |
| T9 | Runaway agent / proposal flood (DoS) | 4.3.4 | Medium | Major | **High** | R9 |
| T10 | Agent process opens CAN/UDS driver directly | 4.3.3 | Low | Severe | **High** | R4 (kernel) |
| T11 | Stale BCM state after heartbeat loss | 4.3.5 | Low | Major | **Medium** | R6 |

This mapping parallels the VehicleSec 2026 findings that STRIDE-only TARA misses AI-specific
risks and that Physical-AI TARA should unify STRIDE, MITRE ATLAS and OWASP LLM Top 10 [15];
the gateway's controls correspond directly to OWASP LLM01 (prompt injection) and LLM06
(excessive agency) and MITRE ATLAS AML.T0051/AML.T0054 [42].

## 2.7 Security requirements summary

The ten requirements R1–R10 of §2.3 are the design basis of the ControlGateway (Section 3)
and the evaluation criteria for the nine PoCs (Section 4). The artifact's hardened profile
(`aigateway.gateway.HARDENED`) implements R1–R9 in fixed evaluation order; the detector
(`aigateway.detector.AiGatewayIds`) implements R10 with 20 rules. In testing, each of the
nine attacks succeeds only against a profile that relaxes a minimal set of checks and is
blocked by the hardened profile with a defined reason code; the benign baseline passes
24/24 checks.

---

## 7. References (Sections 1–2)

**Top-tier security conferences (IEEE S&P, ACM CCS, USENIX Security, NDSS)**
1. J. Kim, W. Guo, D. Song, "SoK: Attack and Defense Landscape of Agentic AI Systems," *35th USENIX Security Symposium*, 2026. https://www.usenix.org/conference/usenixsecurity26/presentation/kim-juhee-agentic
2. Y. Liu, Z. Du, X. Wang, Y. Yin, X. Luo, "Cloud-Native Carjacking: Fleet-wide Compromise via Telematics Authorization Failures," *USENIX Security 2026*. https://www.usenix.org/conference/usenixsecurity26/presentation/liu-yangyang
3. L. Burbano, H. Sasahara, R. Song, Z. B. Celik, A. A. Cárdenas, "BADControl: Backdoor Attacks Against Control Systems," *USENIX Security 2026*. https://www.usenix.org/conference/usenixsecurity26/technical-sessions
4. J. Luo, J. Dai, F. Liu, S. Peng, Y. Shi, T. Bu, G. Hong, X. Pan, Y. Zhang, "Autonomy Comes with Costs: Detecting Denial-of-Service Vulnerabilities Caused by Resource Abusing in LLM-based Agents," *USENIX Security 2026*.
5. Y. Kaya, A. Landerer, S. Pletinckx, M. Zimmermann, C. Kruegel, G. Vigna, "When AI Meets the Web: Prompt Injection Risks in Third-Party AI Chatbot Plugins," *IEEE Symposium on Security and Privacy (S&P) 2026*. https://www.ieee-security.org/TC/SP2026/accepted-papers.html
6. S. Lee, S. Keum, C. Lee, D. Shin, S. Hong, B. Lee, S. Son, "Site Isolation is Dead: How Site Isolation is Broken in Agentic Browsers and Extensions," *IEEE S&P 2026*, doi:10.1109/sp63933.2026.00241.
7. "Parasites in the Toolchain: A Large-Scale Analysis of Attacks on the MCP Ecosystem," *IEEE S&P 2026*.
8. Y. Jia, Y. Liu, Z. Shao, J. Jia, N. Gong, "PromptLocate: Localizing Prompt Injection Attacks," *IEEE S&P 2026*.
9. M. Chen, K. Wang, L. Lu, J. Zhang, T. Zhang, "Hijacking Large Audio-Language Models via Context-Agnostic and Imperceptible Auditory Prompt Injection," *IEEE S&P 2026*, pp. 310–328.
10. Y. Wu, K. Yang, F. Roesner, T. Kohno, N. Zhang, U. Iqbal, "Towards Automating Data Access Permissions in AI Agents," *IEEE S&P 2026*.
11. Y. Zhong, Q. Miao, Y. Chen, J. Deng, Y. Cheng, W. Xu, "Attention is All You Need to Defend Against Indirect Prompt Injection Attacks in LLMs," *NDSS 2026*.
12. Y. Yang et al., "Automating Function-Level TARA for Automotive Full-Lifecycle Security," *NDSS 2026*. https://www.ndss-symposium.org/ndss-paper/automating-function-level-tara-for-automotive-full-lifecycle-security/
13. S. Xiao, W. Zhu, Y. Jiang, K. Wang, P. Wang, C. Yan, X. Ji, W. Xu, "SoK: Understanding the Fundamentals and Implications of Sensor Out-of-band Vulnerabilities," *NDSS 2026*.
14. S. Xie, M. H. Fakih, J. Lu, F. Alshammari, N. Wang, T. Sato, H. Bouzidi, M. A. Al Faruque, Q. A. Chen, "FlyTrap: Physical Distance-Pulling Attack Towards Camera-based Autonomous Target Tracking Systems," *NDSS 2026*.

**Automotive / vehicle security venues (USENIX VehicleSec, escar, AutoSec, IEEE VNC)**
15. J. Woo, J. Lee, "A Study on Extending the TARA Methodology for Physical AI: A Case Study of ADS," *4th USENIX Symposium on Vehicle Security and Privacy (VehicleSec '26)*, 2026. https://www.usenix.org/system/files/vehiclesec26-woo.pdf
16. M. Park, Y. Kim, S. Kim, "Bridging Two TARAs: Integrating MITRE CTSA/CRRA Prioritization into ISO/SAE 21434 for Automotive Security," *VehicleSec '26*, 2026.
17. A. Emamy, M. Maugeri, P. Lin, A. Pasikhani, "WIP: A Benchmark for Security Evaluation of Adversarial Manoeuvre Attacks in Autonomous Driving," *VehicleSec '26*, pp. 271–281, 2026. https://www.usenix.org/conference/vehiclesec26/presentation/emamy
18. A. Cornelio, L. Navarra (Ferrari), "From TARA to CAN Firewall Rules: A Risk-Driven and Multi-Agent LLM Approach," *24th escar Europe*, Session 5: AI for Automotive Security, 2026.
19. H. Heo (Korea University), "When to Trust the Map: Confidence-Aware LLM Routing for Automotive CVE-to-ATM Mapping," *24th escar Europe*, 2026.
20. P. Wagner (Fraunhofer AISEC), "Cross-Divisional Cybersecurity Risk Management in Automotive: From Requirements to Solutions," *24th escar Europe*, 2026.
21. M. B. Zafar, "On the Trustworthiness of LLMs," keynote; O. Landsiedel, "From Static Models to Adaptive Intelligence: AI for the Next Generation of Autonomous Vehicles," keynote, *24th escar Europe*, 2026.

**Peer-reviewed / preprint research on vehicle AI security**
22. L. Burbano, D. Ortiz, Q. Sun, S. Yang, H. Tu, C. Xie, Y. Cao, A. A. Cárdenas, "CHAI: Command Hijacking against embodied AI," *IEEE Conference on Secure and Trustworthy Machine Learning (SaTML)*, 2026, arXiv:2510.00181.
23. L. Stappen, A. E. Turan, J. Hagerer, G. Groh (BMW Group Research), "Agent2Agent Threats in Safety-Critical LLM Assistants: A Human-Centric Taxonomy," arXiv:2602.05877, 2026-02-05.
24. D. Afroze, X. Zhang, Y. Tu, X. Hei (BMW Group), "From Intent to Action: Benchmarking LLM Safety in Vehicle Voice Command Authorization," arXiv:2609.19630, 2026-09-17.
25. A. Eslami, J. Yu, "Security Risks of Agentic Vehicles: A Systematic Analysis of Cognitive and Cross-Layer Threats," arXiv:2512.17041, 2025-12-18.
26. Z. Lin, T. Liu, J. Hang, H. Liu, Z. Liu, "Vehicle State Perception and Safe Tool Calling with Large Language Models for Intelligent Cockpits," ICMEIM 2026, doi:10.1109/icmeim71950.2026.11782467.
27. Q. Han, J. Dafoe, B. Chen, "Developing MCP-based LLM Agents for Secure Autonomous Driving," Michigan Technological University (LLMDrive). https://snp.cs.mtu.edu/publications/publications/LLMDrive.pdf
28. F. Nadiri, "DriveMCP: An Agentic AI Framework for Advanced Driver Assistance System," arXiv:2609.17247, 2026-09-15.
29. N. Maloyan, D. Namiot, "Breaking the Protocol: Security Analysis of the Model Context Protocol Specification and Prompt Injection Vulnerabilities in Tool-Integrated LLM Agents," arXiv:2601.17549, 2026-01-24.
30. I. Pashkov, "SINT Protocol: Runtime Authorization and Evidence Logging for LLM-Driven Physical AI Systems," Zenodo, 2026-05-25. https://doi.org/10.5281/zenodo.20389766
31. M. Naveed, W. Li, "Battling Prompt Injection Attacks on LLM-Enabled Autonomous Vehicles," *International Conference on Future and Intelligent Networking (FINE)*, 2026, doi:10.1109/fine71157.2026.00030.
32. Z. Wang, Y. Qin, et al., "Research on Information Security Vulnerability Testing and Verification Methods and Protection Countermeasures for LLM Applications in Intelligent Cockpits," *Journal of Computer Science and Artificial Intelligence*, 2026-04-30, doi:10.54097/qnhjph62.

**Industry reports, standards and prior art**
33. VicOne CyberThreat Research Lab, "Invisible Commands, Real Consequences: AI Prompt Injection in Vehicle Systems," 2025-05-02. https://vicone.com/blog/invisible-commands-real-consequences-ai-prompt-injection-in-vehicle-systems/
34. VicOne CyberThreat Research Lab, "AI-Defined Vehicles: Securing the Decisions That Drive Vehicle Behavior," 2026-11-19. https://vicone.com/blog/ai-defined-vehicles-securing-the-decisions-that-drive-vehicle-behavior/
35. VicOne, "Agentic AI Is Coming to Your Car. Is Your Edge Ready to Defend It?," 2025-09-03. https://vicone.com/blog/agentic-ai-is-coming-to-your-car-is-your-edge-ready-to-defend-it/
36. SecurityWeek, "Gemini Voice Assistant Hijacked via Messaging Notifications" (SafeBreach Fake Context Alignment), 2026-06-04. https://www.securityweek.com/gemini-voice-assistant-hijacked-via-messaging-notifications/
37. Synack, "Using AI to Test CAN/UDS: When MCP Meets Cars," 2026-09-22. https://www.synack.com/exploits-explained/ai-agent-can-uds-mcp-automotive-pentesting/
38. Marc-Dvci, "Four-Eyes: an in-car assistant gate with a kernel policy and hash-chained record," GitHub repository. https://github.com/Marc-Dvci/Four-Eyes
39. CN122885927A, "一种面向车载大模型Agent的车控工具调用安全方法和系统" (扬州航盛科技 / 深圳市航盛电子), published 2026-10-09.
40. CN123268129A, "车载大模型智能体的车控调用安全防护方法、系统和介质" (中汽智能科技(天津)), published 2026-12-11.
41. CN123204100A, "基于车辆状态的模型上下文协议工具动态安全管控方法" (深圳市有方科技), published 2026-12-01; CN122885894A, "面向车载智能体工具调用的三要素联动执行方法及系统" (欧摩威汽车电子(长春)), published 2026-10-09.
42. DE102025149528A1 (Mercedes-Benz Group AG), "Verfahren und Nutzereingabe-Kontrollsystem zur Überwachung einer natürlichsprachigen Nutzereingabe für die Bedienung eines Fahrzeugs," published 2026-01-22; US 2026/0133859 A1, "Small Language Models for In-Vehicle Function-Calling," 2026-05-14.
43. US 12739264 B2, "Policy enforcement gateway for secure access to model context protocol servers," granted 2026-09-15.
44. ISO/SAE 21434:2021, *Road vehicles — Cybersecurity engineering*; UNECE Regulation No. 155, *Cyber Security and Cyber Security Management System*, Annex 5; ISO 24089:2023, *Software update engineering*.
45. ISO 14229-1:2020 / 2026, *Road vehicles — Unified diagnostic services (UDS) — Part 1: Application layer*, Service 0x29 Authentication (APCE); OWASP Top 10 for LLM Applications 2025 (LLM01 Prompt Injection, LLM06 Excessive Agency); MITRE ATLAS AML.T0051 / AML.T0054.
46. Pwn2Own Automotive 2026 coverage (The Register, 2026-01-25) and PCA Cyber Security, "Vulnerabilities in VW ID4 MEB ICAS3 Infotainment," 2026-01-12 — background on IVI-to-body-control reach.

**Companion artifacts from this repository**
* `labs/2026-12-19-uds-0x29-pki-auth-lab/` — UDS 0x29 APCE PKI authentication (114 tests).
* `labs/2026-12-19-pqc-uds-0x29-hybrid/` — Post-Quantum Hybrid UDS 0x29 and in-vehicle bus constraints (246 tests); paper `papers/automotive-pqc-uds/`.

### 2.8 Parameter Sweep: Rate Budget, Circuit Breaker & Policy Latency (Added 2026-12-21)

Using `aigateway/sweep.py` (`tests/test_sweep.py`, total 198 tests OK), we swept token-bucket
capacity (`cap ∈ {4, 8, 16}`) and circuit-breaker thresholds (`cb ∈ {4, 8, 16, 32}`) under a
200-proposal flood, alongside policy evaluation latency across `n ∈ {500, 1000, 2000}` proposals:

| `cap` | `cb` | Allowed | Rate-Denied | Breaker-Denied | 200-Flood Elapsed |
|---:|---:|---:|---:|---:|---:|
| 4 | 4 / 8 / 16 / 32 | 4 | 4 / 8 / 16 / 32 | 192 / 188 / 180 / 164 | 5.02–5.55 ms |
| 8 | 4 / 8 / 16 / 32 | 8 | 4 / 8 / 16 / 32 | 188 / 184 / 176 / 160 | 4.93–5.03 ms |
| 16 | 4 / 8 / 16 / 32 | 16 | 4 / 8 / 16 / 32 | 180 / 176 / 168 / 152 | 4.97–5.06 ms |

- **Policy Evaluation Latency (`n = 500 / 1000 / 2000`):** mean `22.67 / 20.75 / 21.00 µs`,
  p50 `19.48 / 19.39 / 19.62 µs`, p95 `28.08 / 27.48 / 27.47 µs`, p99 `37.73 / 38.17 / 36.40 µs`.

