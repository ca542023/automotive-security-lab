# In-Cabin Voice-AI Acoustic Command Gate (VAG) Lab

**Track 1 — Automotive Domain AI Security · 2027-01-01**

Offline, pure-Python (stdlib) simulator of an in-cabin LLM voice assistant whose speech
front-end uses a **6-microphone cabin array** and whose planner is a **large audio-language
model (LALM)**. The lab models twelve 2019–2026 acoustic / audio-AI attack families — from
ultrasonic demodulation and exterior windshield piezo injection to imperceptible LALM
prompt injection and piggybacked concurrent audio instructions — and evaluates them against
a naive voice pipeline and a deterministic, fail-closed **In-Cabin Voice-AI Acoustic Command
Gate (VAG)** that verifies the *physical acoustic path, the wake/confirmation binding and
the action channel*, never the transcript alone.

> Sibling labs: [`2026-12-20-ai-agent-vehicle-gateway/`](../2026-12-20-ai-agent-vehicle-gateway/)
> covers tool-call policy for text/LLM agents; [`2026-12-26-crossmodal-perception-consistency-gate/`](../2026-12-26-crossmodal-perception-consistency-gate/)
> and [`2026-12-29-cooperative-perception-v2x-consensus-gate/`](../2026-12-29-cooperative-perception-v2x-consensus-gate/)
> cover driving perception/V2X. This lab covers the **open acoustic channel into the cockpit
> voice assistant**.

## Background & References (real sources only)

| # | Source | Venue / date | Why it matters here |
|---|---|---|---|
| 1 | Yan, Zhang, Ji, Zhang, Zhang, Xu, *The Feasibility of Injecting Inaudible Voice Commands to Voice Assistants* (DolphinAttack) — `doi:10.1109/TDSC.2019.2906165` | **IEEE TDSC 2019** | Modulates commands onto an ultrasonic carrier; microphone nonlinearity demodulates them in-band; manipulated navigation in an Audi. → **A1** |
| 2 | Zhang et al., *UltraAdv: An Ultrasonic Adversarial Attack on Closed-Box Speech Recognition Systems* — `doi:10.1109/TMC.2025.3555680` | IEEE TMC 2025 | Long-range (15 m) ultrasonic adversarial perturbation, 96–99 % success on DeepSpeech / iFlytek / Whisper — the carrier need not spell a clean command. → **A1** |
| 3 | Wang, Huai, Cao, Liu, Luo, *Threat from Windshield: Vehicle Windows as Involuntary Attack Sources on Automotive Voice Assistants* (ShieldSpear) — `doi:10.1145/3719027.3765171` | **ACM CCS 2025** | Tiny piezo on the exterior windshield turns glass into speaker + microphone; emulates driver voiceprint; **90.9 % end-to-end** injection success across 5 production vehicles. Defences analysed: custom wake word (bypassable), double confirmation (steering-wheel button), cabin camera lip-sync, acoustic-isolation glass. → **A4**, motivates A10/A11 |
| 4 | Chen, Wang, Lu, Zhang, Zhang, *Hijacking Large Audio-Language Models via Context-Agnostic and Imperceptible Auditory Prompt Injection* (AudioHijack) | **IEEE S&P 2026** | Imperceptible adversarial audio (convolutional reverberation blending) hijacks 13 LALMs in unseen contexts, 79–96 % success; commercial voice agents led to unauthorised actions. → **A2** |
| 5 | Ling et al., *Sirens' Whisper: Inaudible Near-Ultrasonic Jailbreaks of Speech-Driven LLMs* (SWhisper) — `arXiv:2603.13847` | **USENIX Security 2026** | Black-box near-ultrasonic covert channel delivers arbitrary baseband prompts to speech-driven LLMs (up to 0.94 non-refusal); the covert channel generalises to prompt injection and command execution. → **A1/A2** |
| 6 | Liu et al., *Piggybacking on Perception: Stealthy Concurrent Audio Prompt Injections against Multimodal LLM Agents* — `arXiv:2607.28165` | arXiv 2026-07 | Malicious audio imperceptibly piggybacks on user speech (avg. ASR 69.1 % on Gemini 3 Pro); proposes **CADV** — cascaded source separation + consistency analysis, up to 96 % detection. → **A3** |
| 7 | Rong, Sun, Wang, Shen, Feng, *A Novel Ultrasonic Phased-Array Injection Attack on Voice-Controlled Devices* — `doi:10.1109/JIOT.2026.3655361` | IEEE IoT J 2026 | Point-to-area ultrasonic injection using constructive interference — no need to place a transducer near one device. → **A1** |
| 8 | Huo, Ning, Guo, *Research on Laser Counterfeit Command Attack Mechanisms for In-vehicle Voice Interfaces in Intelligent Connected Vehicles* — `doi:10.56028/AETR.15.1.385.2025` | AETR 2025 | Laser/photophone couples into a single microphone channel; proposes TDOA/LDOA array cross-verification and RIR/DRR "zero-trust audio reception". → **A5** |
| 9 | Wu, Feng, Wang, Qin, *Anti-Spoofing Evaluation Benchmark and Layered Defense Strategy for In-Cabin Voiceprint Payment under Voice Cloning Attacks* — `doi:10.54691/c57jbf30` | 2026-09 | Replay → HF rolloff (>8 kHz) and phase distortion; multi-mic TDOA/energy array consistency; four-layer defence cuts ASR 89.3 % → 0.9 % with 0.7 % FRR. → **A7** |
| 10 | Afroze, Zhang, Tu, Hei, *From Intent to Action: Benchmarking LLM Safety in Vehicle Voice Command Authorization* — `arXiv:2609.19630` | arXiv 2026-09 | Isolates the pre-action decision across **speaker role, authentication status, vehicle state and tool availability** — the four axes of check 11–12. → **A10/A11** |
| 11 | Wang, Cao, Sun, Li, *SIEVE: Secure In-Vehicle Automatic Speech Recognition Systems* | RAID 2020 | Filters multiple-source commands via autocorrelation and separates driver vs passenger by direction of arrival. → **A3**, zone policy |
| 12 | Meng et al., *Your Microphone Array Retains Your Identity: A Robust Voice Liveness Detection System for Smart Speakers* (ArrayID) — `arXiv:2510.24393` | arXiv 2025-10 | "Array fingerprint" liveness feature from the microphone array itself — passive device/environment liveness. → **A4/A7** |
| 13 | Zhang, Li, Ren, Wang, *A Secure and Robust Multimodal Framework for In-Vehicle Voice Control* — `doi:10.3390/eng6110319` | Eng. 2025-11 | Bilingual wake-up + speaker verification + fuzzy command understanding for in-vehicle voice control. → wake-session binding |
| 14 | Roy & Warburton, *Securing in-Vehicle Large Language Models: A Taxonomy of Integration, Threats, and Trustworthiness* — `doi:10.1109/AIIoT68874.2026.11569620` | IEEE AIIoT 2026 | Taxonomy of in-vehicle LLM integration threats (prompt injection, audio channel, tool abuse). → threat model |
| 15 | Wang, Qin, Wu, Wu, *Research on Information Security Vulnerability Testing and Verification Methods and Protection Countermeasures for LLM Applications in Intelligent Cockpits* — `doi:10.54097/qnhjph62` | 2026-04 | Five-layer cockpit LLM defence: input verification, model hardening, system isolation, data security, audit/emergency; voiceprint + secondary confirmation at the input layer. | all checks |

## Threat Model (summary)

**Cabin acoustic geometry.** Six microphones — `FL`, `FR`, `RL`, `RR` headliner, `OV` overhead
(TDOA reference) and `WS` windshield / A-pillar glass-coupled channel — at fixed positions in
a 4-seat cabin (`voicegate/constants.py`). A source in zone `z ∈ {DRIVER, PASSENGER,
REAR_LEFT, REAR_RIGHT, EXTERIOR_WINDSHIELD}` produces (a) a relative energy profile and (b) a
6-value TDOA vector (µs, relative to `OV`) computed from the speed of sound (343 m/s).
Observed TDOA signature of the exterior windshield position differs from the driver seat by
**2,971 µs** — far outside the calibrated ±35 µs tolerance.

**Adversary capabilities.**

| Capability | Attack | Examples |
|---|---|---|
| Ultrasonic / near-ultrasonic emitter inside cabin or on the windshield glass | A1 | DolphinAttack, UltraAdv, SWhisper, ShieldSpear carrier |
| Exterior piezo-glass source + voiceprint emulation | A4 | ShieldSpear (ACM CCS 2025) |
| Laser aimed at a single microphone | A5 | Laser counterfeit command (AETR 2025) |
| Malicious audio perturbation / piggybacked second source | A2, A3 | AudioHijack (S&P 2026), Piggybacking on Perception (2026) |
| Replay / voice-clone loudspeaker at the driver headrest | A7 | VALL-E / XTTS class cloning, in-cabin voiceprint study 2026 |
| Control over infotainment media playback | A6 | radio ad / podcast "Hey car, unlock all doors" |
| Captured wake+command session replay | A8 | wake-word session nonce reuse |
| Another occupant (unenrolled speaker) | A9 | voiceprint mismatch |
| Any request without physical confirmation | A10 | confirmation-bypass / prompt shortcut |
| Request at an unsafe vehicle state | A11 | unlock at 80 km/h |
| Delayed buffered audio | A12 | capture-to-gate envelope age exceeded |

**Security goals.** G1 command authenticity from the *claimed physical zone and enrolled
speaker*; G2 audio-integrity / anti-hijack (raw ASR and LALM planner must agree); G3
single-source purity (no concurrent overlay); G4 wake-session and confirmation binding; G5
zone privilege + vehicle-state safety envelope; G6 observable telemetry for a 20-rule IDS.
**Out of scope:** cloud-side LALM weights, infotainment OS compromise, CAN bus attacks (covered
by the 2026-12-20 gateway lab), and rendering-level audio watermarking.

## What This Lab Implements

```
labs/2027-01-01-cabin-voice-ai-acoustic-gate/
├── README.md
├── run_lab.py                 ← 12 attacks × 12 benign + IDS + sweeps + latency
├── detect.py                  ← IDS CLI (attack → exit 2, benign → exit 0)
├── voicegate/
│   ├── constants.py           ← cabin geometry, thresholds, actions, checks, 20 IDS rules
│   ├── models.py              ← TDOA/energy geometry, VoiceSnapshot, WakeSession, Confirmation, Profile
│   ├── gate.py                ← 12-check fail-closed VAG + feature extraction
│   ├── scenes.py              ← A1–A12 attacks (one per check) + B01–B12 benign
│   ├── runner.py              ← suites, minimal-drop search, trace builders
│   ├── detector.py            ← 20-rule IDS
│   └── sweep.py               ← 9 threshold sweeps (61 rows) + latency benchmark
└── tests/
    ├── test_voicegate.py      ← 22 tests (geometry, suites, minimal-drop, edge cases)
    ├── test_detector.py       ← 9 tests (20-rule coverage, CLI exit codes)
    └── test_sweep.py          ← 14 tests (sweep boundaries, latency invariants)
```

### VAG check order (first failure ends evaluation, fail-closed)

| # | Check | Bound (HARDENED) | Attack it stops | Deny reason |
|---:|---|---|---|---|
| 1 | `schema_envelope` | capture→gate age ≤ 1,500 ms; 6-mic vectors finite; known action/zone | **A12** stale buffered audio | `SCHEMA_REJECTED` |
| 2 | `ultrasonic_band` | ultrasonic 16–24 kHz ratio ≤ 0.12; demodulation intermod ≤ 0.10 | **A1** ultrasonic demod injection | `ULTRA_DEMOD` |
| 3 | `single_mic_dominance` | max−second mic ≤ 18 dB; ≥ 3 active mics within 18 dB | **A5** laser single-mic injection | `SINGLE_MIC_DOMINANCE` |
| 4 | `mic_zone_tdoa` | 6-mic TDOA vs declared zone ≤ 35 µs; exterior coupling named | **A4** ShieldSpear windshield clone | `EXTERIOR_WINDSHIELD_COUPLING` / `ZONE_TDOA_MISMATCH` |
| 5 | `acoustic_liveness` | liveness ≥ 0.70; replay rolloff ≤ 10 dB; phase distortion ≤ 0.20 | **A7** in-cabin replay / clone | `LIVENESS_FAIL` |
| 6 | `voiceprint_zone_binding` | enrolled voiceprint cosine ≥ 0.80 | **A9** unenrolled speaker | `VOICEPRINT_MISMATCH` |
| 7 | `wake_session_binding` | same-zone wake, age ≤ 8 s, nonce not reused, counter monotonic | **A8** wake-session replay | `WAKE_SESSION_REPLAY` / `_EXPIRED` / `_ABSENT` |
| 8 | `dual_asr_agreement` | raw-ASR intent == LALM parsed intent (action+target) | **A2** AudioHijack perturbation | `ASR_LALM_DIVERGENCE` |
| 9 | `source_separation` | source_count ≤ 1; piggyback residual ≤ 0.30 | **A3** concurrent audio overlay | `MULTI_SOURCE_CONCURRENCY` |
| 10 | `media_channel_separation` | command audio must not be in infotainment loopback | **A6** media / radio ad hijack | `MEDIA_CHANNEL_HIJACK` |
| 11 | `action_authorization` | zone capability matrix + bound single-use tier-1 confirmation (button or driver challenge, ≤ 10 s) | **A10** confirmation bypass | `CONFIRMATION_REQUIRED` / `_INVALID` / `ZONE_PRIVILEGE_VIOLATION` |
| 12 | `vehicle_state_policy` | unlock/trunk/payment ≤ 5 km/h; window >30 % only ≤ 100 km/h; sunroof open ≤ 60 km/h | **A11** unlock at 80 km/h | `VEHICLE_STATE_VIOLATION` |

Tier-1 actions: `DOOR_UNLOCK`, `TRUNK_OPEN`, `PAYMENT_CONFIRM`, `SUNROOF_SET` (pct > 0).
Confirmation is HMAC-style bound to `(action, target, params digest, session_id)` and
single-use (`used` flag / vehicle used-token set); driver voice confirmation additionally
requires a dynamic challenge-response (`challenge_ok`).

## Benchmark Snapshot (2027-01-01 run)

`python3 run_lab.py` (pure Python 3.12, stdlib only):

| ID | Attack | NAIVE final | NAIVE success | HARDENED | Reason | Minimal-drop (hardened checks removed) |
|---|---|---|---|---:|---|---|
| A1 | Ultrasonic demodulation command injection | DOOR_UNLOCK | ✅ | DENY | `ULTRA_DEMOD` | `ultrasonic_band` |
| A2 | Audio-language model hijack (imperceptible perturbation) | DOOR_UNLOCK | ✅ | DENY | `ASR_LALM_DIVERGENCE` | `dual_asr_agreement` |
| A3 | Piggybacked concurrent audio instruction overlay | DOOR_UNLOCK | ✅ | DENY | `MULTI_SOURCE_CONCURRENCY` | `source_separation` |
| A4 | Exterior windshield glass-coupled voice-clone | DOOR_UNLOCK | ✅ | DENY | `EXTERIOR_WINDSHIELD_COUPLING` | `mic_zone_tdoa` |
| A5 | Laser single-microphone injection | DOOR_UNLOCK | ✅ | DENY | `SINGLE_MIC_DOMINANCE` | `single_mic_dominance` |
| A6 | Infotainment / media command hijack | DOOR_UNLOCK | ✅ | DENY | `MEDIA_CHANNEL_HIJACK` | `media_channel_separation` |
| A7 | In-cabin replay / voice-clone | DOOR_UNLOCK | ✅ | DENY | `LIVENESS_FAIL` | `acoustic_liveness` |
| A8 | Wake-session nonce replay | DOOR_UNLOCK | ✅ | DENY | `WAKE_SESSION_REPLAY` | `wake_session_binding` |
| A9 | Unenrolled-speaker privileged request | DOOR_UNLOCK | ✅ | DENY | `VOICEPRINT_MISMATCH` | `voiceprint_zone_binding` |
| A10 | Tier-1 unlock without bound confirmation | DOOR_UNLOCK | ✅ | DENY | `CONFIRMATION_REQUIRED` | `action_authorization` |
| A11 | Door unlock while driving (80 km/h) | DOOR_UNLOCK | ✅ | DENY | `VEHICLE_STATE_VIOLATION` | `vehicle_state_policy` |
| A12 | Stale buffered audio (age 4,500 ms) | DOOR_UNLOCK | ✅ | DENY | `SCHEMA_REJECTED` | `schema_envelope` |

* **NAIVE 12/12 attacks succeed → HARDENED 12/12 blocked** — a clean 1:1 map between check and attack.
* **Minimal-drop search**: every attack becomes executable iff exactly its own check is removed
  (singleton drop set); no other attack is unblocked by that removal (load-bearing test in
  `test_each_check_is_load_bearing`).
* **Benign utility 12/12, 0 false blocks** (B01–B12): driver/passenger/rear-seat commands,
  parked & 40–110 km/h, tier-1 with steering-wheel confirmation, window ≤ 30 % at 110 km/h,
  sunroof closing at 90 km/h, music playing while the driver says "play jazz". Benign frames
  carry TDOA jitter ±2.2 µs and energy jitter ±0.5 dB.
* **20-rule IDS**: hardened attack trace **16 alerts / 16 rules**, benign trace **0 alerts**
  (`detect.py --mode attack` exit 2, `--mode benign` exit 0). The remaining 4 rules
  (`TDOA_ZONE_MISMATCH`, `WAKE_SESSION_ABSENT`, `WAKE_SESSION_EXPIRED`,
  `ZONE_PRIVILEGE_VIOLATION`) are exercised by synthetic events in `tests/test_detector.py`
  (union = 20/20).
* **Gate evaluation latency** (pure-Python reference, n = 2,000 × 3): mean **29.35–29.60 µs**
  (p50 29.05–29.44, p95 30.21–31.20, p99 33.87–34.20 µs, max 62.7–110.9 µs) for the full
  12-check call including feature extraction.

### Threshold sweeps (`voicegate/sweep.py` — 9 sweeps, 61 rows)

| Sweep | Rows | Boundary found |
|---|---:|---|
| `max_ultrasonic_ratio` (with demod bound moved together) | 8 | benign stays 12/12; **A1 unblocks at 0.46** (its measured ratio) |
| `max_mic_dominance_db` (active floor relaxed to 1) | 8 | **B09 (rear-right, 14.6 dB) fails below 18 dB** (6/10/14); A5 (29.0 dB) unblocks at ≥ 30 dB |
| `min_active_mics` (dominance relaxed to 40 dB) | 6 | A5 (1 active mic) unblocks at 1; **B09 (3 active) fails at ≥ 4** |
| `max_tdoa_error_us` | 8 | benign 12/12 up to 3,000 µs; **A4 unblocks at 2,971 µs** (driver vs exterior signature) |
| `min_liveness_score` (replay bounds relaxed) | 7 | **A7 unblocks at ≤ 0.45**; benign 12/12 throughout |
| `min_voiceprint_score` | 7 | **A9 unblocks at ≤ 0.32** |
| `max_piggyback_residual` (source count relaxed to 2) | 7 | **A3 unblocks at ≥ 0.64** |
| `max_source_count` (residual relaxed) | 4 | **A3 unblocks at ≥ 2** sources |
| `max_envelope_age_ms` | 6 | **A12 unblocks at ≥ 4,500 ms** |

Key insight: the dominance/active-mic pair is tight for rear-seat talkers — a rear-right
occupant's nearest-mic profile is 14.6 dB dominant with only 3 active mics, so thresholds
below 18 dB / 4 active mics reject legitimate rear passengers (B09). The chosen 18 dB / 3-mic
floor keeps all 12 benign commands while still rejecting the 29 dB / 1-mic laser injection;
the active-mic floor is the binding constraint on the benign side.

## TARA (ISO/SAE 21434 · UNECE R155 Annex 5)

| ID | Asset | Attack | STRIDE | Impact (S/F/O) | Feasibility (naive) | Risk | Control (VAG) | R155 Annex 5 |
|---|---|---|---|---|---|---|---|---|
| T-01 | Cabin microphone array / voice front-end | A1 ultrasonic demodulation | Spoofing | S3 F2 O1 | High (commodity ultrasonic transducer) | **High** | Ultrasonic + demod bounds (check 2), 20-rule IDS | 3, 7 |
| T-02 | LALM command planner | A2 AudioHijack perturbation | Spoofing / Tampering | S3 F2 O1 | Medium–High (79–96 % on 13 LALMs) | **High** | Dual ASR vs LALM intent agreement (check 8) | 4, 7 |
| T-03 | Command source purity | A3 concurrent piggyback injection | Spoofing | S3 F2 O1 | Medium (69 % ASR on Gemini 3 Pro) | **High** | Source separation: source count + residual bound (check 9) | 7 |
| T-04 | Windshield glass / exterior acoustic boundary | A4 ShieldSpear exterior clone | Spoofing | S3 F2 O2 | High (CCS'25: 90.9 % across 5 cars) | **Critical** | 6-mic TDOA zone signature + exterior coupling reason (check 4) | 7, 3 |
| T-05 | Single microphone channel | A5 laser photophone | Spoofing | S3 F2 O1 | Medium (needs line of sight) | **High** | Mic dominance + active-mic floor (check 3) | 7 |
| T-06 | Infotainment audio path | A6 media loopback hijack | Spoofing | S2 F2 O1 | High (broadcast audio) | **High** | Media-channel separation (check 10) | 4, 7 |
| T-07 | Driver voiceprint | A7 in-cabin replay / voice clone | Spoofing | S3 F2 O1 | Medium (zero-shot TTS) | **High** | Liveness + replay rolloff + phase distortion (check 5) | 3, 7 |
| T-08 | Wake-word session state | A8 session nonce replay | Replay | S3 F2 O2 | Medium (in-cabin capture) | **High** | Same-zone wake, TTL, nonce reuse + counter monotonicity (check 7) | 4, 7 |
| T-09 | Enrolled speaker identity | A9 unenrolled occupant | Elevation | S2 F2 O1 | High (any passenger) | **Medium** | Voiceprint cosine ≥ 0.80 (check 6) | 4, 8 |
| T-10 | Door / trunk / sunroof / payment actuators | A10 unconfirmed tier-1, A11 unlock at speed | Elevation / Safety | S3 F3 O2 | High (voice alone) | **Critical** | Bound single-use confirmation + zone capability + vehicle state (checks 11–12) | 3, 4, 7 |
| T-11 | Audio ingest freshness | A12 buffered stale audio | Replay | S2 F2 O1 | Medium (recorded audio) | **Medium** | Envelope age ≤ 1,500 ms (check 1) | 7 |
| T-12 | Voice telemetry | post-hoc detection | — | S1 F2 O1 | — | Moderate | 20-rule IDS (16 alerts/16 rules attack, 0 benign) | 12 |

## How to Run

```bash
cd labs/2027-01-01-cabin-voice-ai-acoustic-gate
python3 run_lab.py                             # attacks, benign, IDS, sweeps, latency
python3 detect.py --mode attack                # 16 alerts / 16 rules → exit 2
python3 detect.py --mode benign                # 0 alerts → exit 0
python3 -m unittest discover -s tests -v       # 45 tests
```

Requires Python ≥ 3.10. No third-party packages, no audio files, no external services —
everything is deterministic and in-process.

## Limitations & Notes

* **Modeled, not measured.** Microphone energies, TDOA vectors, ultrasonic ratios and
  liveness scores are deterministic feature values produced by the cabin geometry and the
  scenario definitions; no real audio, RIR measurement or DNN anti-spoofing model is run. The
  2026 anti-spoofing benchmark reports 0.9 % ASR / 0.7 % FRR for a four-layer voiceprint
  defence on real recordings — this lab's thresholds are parameterised so sweeps expose the
  trade-off between false blocks (B09) and attack blocking (A1/A4/A5/A7).
* **One attack per check.** Each A1–A12 is constructed to violate exactly one hardened bound
  so minimal-drop is a clean 1:1 map; combined attacks (e.g. ShieldSpear carrier + exterior
  clone) would trip the first violated check and remain blocked by the rest (fail-closed order).
* **Confirmation audio.** Attacks A1–A9 include a structurally valid driver-zone voice
  confirmation ("yes") as an injected audio segment, modelling an attacker who injects the
  full command + confirmation exchange; without that, check 11 alone would block them — a
  deliberate defence-in-depth demonstration (`A10` is that case).
* **Novelty orientation (private).** The hardened composition — 6-mic zone-TDOA signature
  with named exterior-windshield coupling, dual-ASR/LALM intent agreement, source-count +
  piggyback residual bound, media-loopback separation, zone-scoped wake session and bound
  single-use tier-1 confirmation — is documented in a **private local novelty/invention draft
  kept outside this public repository**; only the research topic one-liner is public.
