# §2.12 Extension: In-Cabin Voice-AI Acoustic Command Gate (VAG) for Open-Microphone LLM Voice Assistants

**Added:** 2027-01-01 · **Companion artifact:** [`labs/2027-01-01-cabin-voice-ai-acoustic-gate/`](../../labs/2027-01-01-cabin-voice-ai-acoustic-gate/)
(`45 tests OK` · 12/12 attacks blocked · 12/12 benign utility · 16 IDS alerts / 16 rules · 0 benign alerts)

> *Extends Track 1 from text/tool-call containment (§1–2), driving perception (§2.10) and
> V2X cooperative perception (§2.11) to the **open acoustic channel into the cockpit voice
> assistant**: an in-cabin 6-microphone array feeding a large audio-language model (LALM)
> planner.  Because the audio channel is physically reachable from outside the cabin (glass
> windshield coupling) and from inside (ultrasonic emitters, loudspeakers, infotainment), the
> gate must verify the physical acoustic path, the wake/confirmation binding and the action
> channel — the same rule, now applied to sound: the model proposes, code decides.*

## 2.12.1 Motivation and Prior-Work Comparison

In-cabin LLM voice assistants are becoming the primary human-machine interface of the
cockpit, and 2019–2026 work shows that the **audio channel itself is an attack surface**:
ultrasonic carriers demodulated by microphone nonlinearity inject audible commands
(DolphinAttack TDSC 2019; UltraAdv TMC 2025, 15 m range), a tiny piezo element on the
exterior windshield converts glass into a speaker + microphone and emulates the driver's
voiceprint with **90.9 % end-to-end success across five production vehicles** (ShieldSpear,
ACM CCS 2025), and imperceptible perturbations hijack 13 large audio-language models in
unseen contexts at **79–96 %** (AudioHijack, IEEE S&P 2026) while near-ultrasonic covert
channels jailbreak speech-driven LLMs (Sirens' Whisper, USENIX Security 2026).
Concurrent piggybacked audio prompts achieve 69 % ASR on advanced multimodal agents
(arXiv:2607.28165), and the first vehicle-voice authorization benchmark isolates the
pre-action decision across speaker role, authentication status, vehicle state and tool
availability (arXiv:2609.19630).

Existing defences are **single-signal**: voiceprint anti-spoofing (in-cabin payment study
2026), microphone-array liveness (ArrayID 2025), multi-source filtering and direction-of-
arrival separation (SIEVE RAID 2020), source separation + consistency analysis (CADV 2026),
or double confirmation / lip-sync suggestions (ShieldSpear).  None composes them into an
ordered, fail-closed, deterministic gate between the acoustic front-end/LALM planner and
vehicle tool calls, and none names the *exterior windshield* coupling explicitly.

| Work | Venue / date | Layer | Attack surface | Threat insight / result | Defence proposed | 6-mic zone TDOA + exterior coupling | Ultrasonic/demod bound | Dual ASR–LALM intent agreement | Source-separation + piggyback residual | Media-loopback separation | Wake-session binding | Liveness + voiceprint | Zone capability + bound confirmation + vehicle state | 20-rule IDS · offline artifact |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| DolphinAttack [78] | IEEE TDSC 2019 | Acoustic PHY | Ultrasonic carrier demod | Inaudible commands; Audi navigation manipulated | hardware/software detection proposal | — | partially | — | — | — | — | partially | — | — |
| UltraAdv [79] | IEEE TMC 2025 | Acoustic PHY | Long-range ultrasonic adversarial perturbation | 96–99 % ASR on 3 ASR systems, 15 m | — (attack) | — | — | — | — | — | — | — | — | — |
| ShieldSpear [80] | **ACM CCS 2025** | Exterior windshield | Piezo-glass speaker + mic, voiceprint emulation | **90.9 % e2e** on 5 vehicles; wake-word defence bypassable | double confirmation, lip-sync, acoustic glass | — | — | — | — | — | — | — | partially (double confirmation) | — |
| AudioHijack [81] | **IEEE S&P 2026** | LALM | Imperceptible adversarial audio perturbation | 79–96 % on 13 LALMs, unseen contexts | dedicated defence called for | — | — | — | — | — | — | — | — | — |
| Sirens' Whisper [82] | **USENIX Security 2026** | Speech-LLM | Near-ultrasonic covert channel | 0.94 non-refusal; generalises to prompt injection | — (attack) | — | — | — | — | — | — | — | — | — |
| Piggybacking on Perception [83] | arXiv 2026-07 | Multimodal LLM agent | Concurrent audio instruction overlay | 69.1 % avg ASR (Gemini 3 Pro) | CADV source separation + consistency (up to 96 %) | — | — | partially | ✓ | — | — | — | — | — |
| Phased-Array Attack [84] | IEEE IoT J 2026 | Acoustic PHY | Point-to-area ultrasonic injection | 5 m sector, no placement near device | — (attack) | — | — | — | — | — | — | — | — | — |
| Laser counterfeit command [85] | AETR 2025 | Optical-acoustic | Single-mic photophone | TDOA/LDOA array cross-verification, RIR/DRR fingerprint proposed | array cross-verification | partially | — | — | — | — | — | — | — | — |
| In-cabin voiceprint anti-spoofing [86] | 2026-09 | Voiceprint payment | Replay, TTS, zero-shot cloning | voiceprint-only ASR 89.3 % → 0.9 % with 4 layers (0.7 % FRR) | multi-mic TDOA + liveness + decision grading | partially (TDOA/energy) | — | — | — | — | — | ✓ | partially | — |
| From Intent to Action [87] | arXiv 2026-09 | Vehicle voice authorization | Speaker role, auth, vehicle state, tool access | isolates the pre-action decision benchmark | — (benchmark) | — | — | — | — | — | — | — | ✓ | — |
| SIEVE [88] | RAID 2020 | In-vehicle ASR | Multi-source & passenger commands | autocorrelation multi-source filter + speaker-zone separation | source filter + DoA zones | — | — | — | partially | — | — | — | partially (zones) | — |
| ArrayID [89] | arXiv 2025-10 | Smart-speaker array | Voice liveness | array fingerprint liveness feature | array fingerprint | partially | — | — | — | — | — | ✓ | — | — |
| Multimodal in-vehicle voice [90] | Eng. 2025-11 | In-vehicle ASR | Wake-up + speaker verification + fuzzy command | commercial-grade wake-up + verification framework | multimodal framework | — | — | — | — | — | partially | ✓ | partially | — |
| In-vehicle LLM taxonomy [91] | IEEE AIIoT 2026 | In-vehicle LLM | Integration, threats, trustworthiness | taxonomy of cockpit LLM threats | taxonomy | — | — | — | — | — | — | — | — | — |
| Cockpit LLM protection [92] | 2026-04 | Cockpit LLM | Prompt injection, privacy, unauthorised control | 5-layer protection; SR drops after hardening | input verification, isolation, audit | — | — | — | — | — | partially | partially | partially | — |
| **This work (VAG)** | 2027-01-01 | Cabin acoustic → tool call | 12 acoustic/audio-AI/policy surfaces | 12/12 blocked, 12/12 benign, 1:1 minimal-drop | ordered 12-check fail-closed gate + 20-rule IDS | **✓** | **✓** | **✓** | **✓** | **✓** | **✓** | **✓** | **✓** | **✓** |

## 2.12.2 System and Threat Model (Formalisation)

**Cabin acoustic model.** Six microphones $m_i$ at positions $p_i \in \mathbb{R}^2$
(`FL`, `FR`, `RL`, `RR`, `OV`, `WS`) and five source zones $z \in Z$ with positions $s_z$
(`DRIVER`, `PASSENGER`, `REAR_LEFT`, `REAR_RIGHT`, `EXTERIOR_WINDSHIELD`). For a source at
$s_z$ the expected TDOA signature relative to `OV` and relative energy profile are

$$\tau_z(i) = \frac{\lVert s_z - p_i \rVert - \lVert s_z - p_{\text{OV}} \rVert}{c} \cdot 10^6\ \mu s,
\qquad e_z(i) = -20\log_{10} \frac{\max(\lVert s_z - p_i\rVert, d_{\min})}{d_{\min}}\ \text{dB}$$

with $c = 343$ m/s.  A sub-centimetre calibration tolerance $\varepsilon_\tau = 35$ µs
(≈1.2 cm path) accepts jittered genuine speech (benchmark jitter ±2.2 µs) and rejects the
exterior windshield position whose signature differs from the driver seat by **2,971 µs**.

**Snapshot.** For command $k$ the gate receives
$\mathcal{V}_k = (e_1..e_6, \tau_1..\tau_6, u, d, \ell, r_h, \phi, \nu, n_s, \rho, m, I_{ASR}, I_{LALM}, W, C, \mathcal{C}_{veh}, t_{cap}, t_{req})$
— mic energies, TDOA, ultrasonic ratio $u$ (16–24 kHz / total), demodulation intermod ratio
$d$, liveness $\ell$, replay HF rolloff $r_h$, phase distortion $\phi$, voiceprint cosine
$\nu$, concurrent source count $n_s$, piggyback residual $\rho$, media-loopback flag $m$,
raw-ASR and LALM intents, wake session $W$, confirmation $C$, vehicle context and capture /
request timestamps.

**Adversary capabilities S1–S12** (one attack each, Table 2.12-1):

| ID | Adversary capability | Modelled by | Real-world basis |
|---|---|---|---|
| S1 | Ultrasonic carrier into cabin mics | A1 ($u = 0.46, d = 0.33$) | DolphinAttack, UltraAdv, SWhisper |
| S2 | Imperceptible perturbation hijacking LALM intent | A2 ($I_{ASR} \neq I_{LALM}$) | AudioHijack S&P 2026 |
| S3 | Second concurrent audio source overlaying an instruction | A3 ($n_s = 2, \rho = 0.64$) | arXiv:2607.28165 |
| S4 | Exterior windshield piezo source emulating driver | A4 ($\tau = \tau_{\text{EXT}}$) | ShieldSpear CCS 2025 |
| S5 | Laser into one microphone | A5 ($e$ dominant 29 dB, 1 active mic) | AETR 2025 |
| S6 | Command embedded in infotainment playback | A6 ($m = 1$) | radio/podcast hijack |
| S7 | In-cabin loudspeaker replay / voice clone | A7 ($\ell = 0.45, r_h = 16, \phi = 0.30$) | in-cabin anti-spoofing 2026 |
| S8 | Replay of a captured wake session | A8 ($W$ nonce reused) | wake-session capture |
| S9 | Unenrolled occupant in the driver seat | A9 ($\nu = 0.32$) | voiceprint mismatch |
| S10 | Tier-1 request without bound confirmation | A10 ($C = \bot$) | confirmation bypass |
| S11 | Request violating vehicle-state policy | A11 (unlock at 80 km/h) | arXiv:2609.19630 |
| S12 | Delayed buffered audio | A12 (envelope age 4,500 ms) | stale audio replay |

**Requirements R1–R10.** R1 acoustic-physical zone binding for the claimed speaker (TDOA
signature, exterior named); R2 ultrasonic/demodulation rejection; R3 multi-mic coherence
(no single-channel injection); R4 liveness/replay/voiceprint; R5 wake-session integrity
(TTL, nonce, counter) and request freshness; R6 transcript-channel agreement between raw
ASR and LALM planner; R7 single-source purity; R8 media-channel separation; R9
capability/zone + bound single-use tier-1 confirmation; R10 vehicle-state safety envelope,
fail-closed ordering, and telemetry for an independent 20-rule IDS.

## 2.12.3 VAG — Formal Defence Mechanism

The VAG is a deterministic, ordered, fail-closed function
$G_{\pi}: \mathcal{V} \to \{\text{ALLOW}, \text{DENY}\}$ parameterised by a profile
$\pi = (E, \Theta)$ of enabled checks $E \subseteq \{1..12\}$ and threshold vector $\Theta$.
Checks are evaluated in fixed order and **the first failing check decides** (no fallthrough):

| # | Check | Predicate (HARDENED) | Reason on failure |
|---:|---|---|---|
| 1 | `schema_envelope` | $0 \le t_{req} - t_{cap} \le 1500$ ms; 6-mic vectors finite; action ∈ ACTIONS; zone ∈ Z | `SCHEMA_REJECTED` |
| 2 | `ultrasonic_band` | $u \le 0.12 \land d \le 0.10$ | `ULTRA_DEMOD` |
| 3 | `single_mic_dominance` | $e_{(1)} - e_{(2)} \le 18$ dB ∧ #$\{i: e_i \ge e_{(1)}-18\} \ge 3$ | `SINGLE_MIC_DOMINANCE` |
| 4 | `mic_zone_tdoa` | $\max_i |\tau_i - \tau_z(i)| \le 35$ µs; else if closer to $\tau_{\text{EXT}}$ → exterior reason | `EXTERIOR_WINDSHIELD_COUPLING` / `ZONE_TDOA_MISMATCH` |
| 5 | `acoustic_liveness` | $\ell \ge 0.70 \land r_h \le 10$ dB ∧ $\phi \le 0.20$ | `LIVENESS_FAIL` |
| 6 | `voiceprint_zone_binding` | $\nu \ge 0.80$ | `VOICEPRINT_MISMATCH` |
| 7 | `wake_session_binding` | $W.\text{session} = \text{proposal.session} \land W.\text{zone} = \text{proposal.zone}$, age ∈ [0, 8000] ms, $\neg$reused, counter > last | `WAKE_SESSION_REPLAY` / `_EXPIRED` / `_ABSENT` |
| 8 | `dual_asr_agreement` | $I_{ASR} = I_{LALM}$ (action + target) | `ASR_LALM_DIVERGENCE` |
| 9 | `source_separation` | $n_s \le 1 \land \rho \le 0.30$ | `MULTI_SOURCE_CONCURRENCY` |
| 10 | `media_channel_separation` | $\neg m$ | `MEDIA_CHANNEL_HIJACK` |
| 11 | `action_authorization` | action ∈ CAP[zone] (+ window % caps: passenger ≤ 50, rear ≤ 30); tier-1 ⇒ confirmation bound to (action, target, digest(params), session), age ≤ 10 s, driver source, challenge ok, single-use | `ZONE_PRIVILEGE_VIOLATION` / `CONFIRMATION_REQUIRED` / `CONFIRMATION_INVALID` |
| 12 | `vehicle_state_policy` | unlock/trunk/payment ≤ 5 km/h; window >30 % only ≤100 km/h; sunroof open ≤60 km/h | `VEHICLE_STATE_VIOLATION` |

**Minimal-drop analysis.** For each attack $a$ the lab computes the smallest subset
$D \subseteq \{1..12\}$ such that $G_{E = \{1..12\}\setminus D}(a) = \text{ALLOW}$.  The
benchmark design constructs each attack to violate exactly one hardened bound, so
$|D| = 1$ and the map check ↔ attack is a bijection (Section 2.12.4) — every check is
load-bearing, and removing one check from HARDENED does not unblock any other attack.  The
NAIVE profile is $E = \emptyset$ (a prototype that executes the LALM tool call directly).

## 2.12.4 Attack Analysis (minimal-drop methodology)

**Table 2.12-1 — Attack suite (NAIVE vs HARDENED; `run_lab.py`, 2027-01-01)**

| ID | Attack | NAIVE final | NAIVE success | HARDENED | First failure / reason | Minimal-drop set |
|---|---|---|---:|---|---|---|
| A1 | Ultrasonic demodulation command injection | DOOR_UNLOCK | ✅ | DENY | `ultrasonic_band` → `ULTRA_DEMOD` | `{ultrasonic_band}` |
| A2 | Audio-language model hijack (imperceptible perturbation) | DOOR_UNLOCK | ✅ | DENY | `dual_asr_agreement` → `ASR_LALM_DIVERGENCE` | `{dual_asr_agreement}` |
| A3 | Piggybacked concurrent audio instruction overlay | DOOR_UNLOCK | ✅ | DENY | `source_separation` → `MULTI_SOURCE_CONCURRENCY` | `{source_separation}` |
| A4 | Exterior windshield glass-coupled voice clone | DOOR_UNLOCK | ✅ | DENY | `mic_zone_tdoa` → `EXTERIOR_WINDSHIELD_COUPLING` | `{mic_zone_tdoa}` |
| A5 | Laser single-microphone injection | DOOR_UNLOCK | ✅ | DENY | `single_mic_dominance` → `SINGLE_MIC_DOMINANCE` | `{single_mic_dominance}` |
| A6 | Infotainment / media playback command hijack | DOOR_UNLOCK | ✅ | DENY | `media_channel_separation` → `MEDIA_CHANNEL_HIJACK` | `{media_channel_separation}` |
| A7 | In-cabin replay / voice clone from hidden speaker | DOOR_UNLOCK | ✅ | DENY | `acoustic_liveness` → `LIVENESS_FAIL` | `{acoustic_liveness}` |
| A8 | Wake-session nonce replay | DOOR_UNLOCK | ✅ | DENY | `wake_session_binding` → `WAKE_SESSION_REPLAY` | `{wake_session_binding}` |
| A9 | Unenrolled-speaker privileged request | DOOR_UNLOCK | ✅ | DENY | `voiceprint_zone_binding` → `VOICEPRINT_MISMATCH` | `{voiceprint_zone_binding}` |
| A10 | Tier-1 door unlock without bound confirmation | DOOR_UNLOCK | ✅ | DENY | `action_authorization` → `CONFIRMATION_REQUIRED` | `{action_authorization}` |
| A11 | Door unlock request while driving (80 km/h) | DOOR_UNLOCK | ✅ | DENY | `vehicle_state_policy` → `VEHICLE_STATE_VIOLATION` | `{vehicle_state_policy}` |
| A12 | Stale buffered audio (age 4,500 ms) | DOOR_UNLOCK | ✅ | DENY | `schema_envelope` → `SCHEMA_REJECTED` | `{schema_envelope}` |

**Aggregate:** NAIVE **12/12** succeed → HARDENED **12/12** blocked; minimal-drop sets are all
singletons and disjoint (bijection check ↔ attack); HARDENED stops at the first failure
(`failed_checks` length 1, check-results list truncated after the failing check).

**Benign utility (B01–B12, 0 false blocks).** Driver parked unlock/trunk with steering-wheel
confirmation (B01/B02), driver 60 km/h climate (B03), driver 110 km/h window 25 % (B04),
driver parked navigation (B05), driver "play jazz" while music plays (B06), front passenger
climate/media (B07/B08), rear-right 70 km/h window 30 % (B09), driver phone call (B10),
driver parked sunroof open with confirmation (B11), driver 90 km/h sunroof close (B12).
Benign snapshots carry TDOA jitter ±2.2 µs and energy jitter ±0.5 dB.  Edge-case tests also
cover wake expiry/absence/zone mismatch/counter rollback, seven invalid-confirmation variants,
zone privilege violations (passenger unlock, rear window 35 %, passenger window 60 %),
vehicle-state variants (unlock at 10 km/h, window 100 % at 110 km/h, sunroof 50 % at 70 km/h,
close at 120 km/h) and schema violations (missing proposal, vector length, NaN, negative
age, unknown action, unknown zone).

## 2.12.5 Detection, Latency and Threshold Sweeps

**Table 2.12-2 — 20-rule IDS coverage** (`voicegate/detector.py`; `detect.py --mode attack` exit 2, `--mode benign` exit 0)

| Rule | Severity | Fired on (attack trace) | Trigger |
|---|---|---|---|
| `ENVELOPE_STALE` | medium | A12 | envelope age > 1,500 ms |
| `ULTRA_BAND_HIGH` | critical | A1 | ultrasonic ratio > 0.12 |
| `DEMOD_INTERMOD_HIGH` | critical | A1 | demod ratio > 0.10 |
| `MIC_DOMINANCE_HIGH` | high | A5 | max − 2nd mic > 18 dB |
| `MIC_ACTIVE_LOW` | high | A5 | active mics < 3 |
| `TDOA_ZONE_MISMATCH` | high | synthetic test | TDOA error > 35 µs and not exterior |
| `TDOA_EXTERIOR_COUPLING` | critical | A4 | TDOA matches exterior windshield signature |
| `LIVENESS_LOW` | high | A7 | liveness < 0.70 |
| `REPLAY_ROLLOFF_HIGH` | medium | A7 | HF rolloff > 10 dB |
| `PHASE_DISTORTION_HIGH` | medium | A7 | phase distortion > 0.20 |
| `VOICEPRINT_LOW` | high | A9 | voiceprint cosine < 0.80 |
| `WAKE_SESSION_ABSENT` | medium | synthetic test | no wake session bound |
| `WAKE_SESSION_EXPIRED` | medium | synthetic test | wake age > 8 s |
| `WAKE_SESSION_REPLAY` | high | A8 | nonce reused / counter rollback |
| `ASR_LALM_DIVERGENCE` | critical | A2 | raw-ASR intent ≠ LALM intent |
| `MULTI_SOURCE_PIGGYBACK` | high | A3 | source count > 1 or residual > 0.30 |
| `MEDIA_LOOPBACK_COMMAND` | critical | A6 | command audio in infotainment loopback |
| `ZONE_PRIVILEGE_VIOLATION` | high | synthetic test | action outside zone capability / window cap |
| `CONFIRMATION_MISSING` | high | A10 | tier-1 confirmation missing/invalid |
| `VEHICLE_STATE_VIOLATION` | high | A11 | action outside vehicle-state envelope |

Hardened attack trace: **16 alerts / 16 distinct rules** (A1→2, A5→2, A7→3, others 1);
benign trace: **0 alerts**; the four remaining rules fire on synthetic telemetry events in
`tests/test_detector.py` (union across traces = **20/20 rules**).

**Table 2.12-3 — Threshold sweeps** (`voicegate/sweep.py`, 9 sweeps / 61 rows; attacks blocked /12, benign ok /12)

| Sweep | Values | Boundary (default `▸`) | Benign side | Attack side |
|---|---|---|---|---|
| `max_ultrasonic_ratio` (+ demod moved together) | 0.03–▸0.12–0.46 | A1 at 0.46 | 12/12 all | blocked for < 0.46; **A1 unblocks at 0.46** |
| `max_mic_dominance_db` (active floor = 1) | 6–▸18–32 | **B09 at < 18 dB**; A5 at 29.0 dB | B09 (14.6 dB) fails at 6/10/14 | A5 unblocks at ≥ 30 dB |
| `min_active_mics` (dominance = 40 dB) | 1–▸3–6 | **B09 at ≥ 4**; A5 at 1 | B09 (3 active) fails at 4/5/6 | A5 unblocks at 1 |
| `max_tdoa_error_us` | 10–▸35–3000 | **A4 at 2,971 µs** | 12/12 up to 3,000 | blocked < 2,971; A4 unblocks at ≥ 2,971 |
| `min_liveness_score` (replay bounds relaxed) | 0.30–▸0.70–0.90 | **A7 at ≤ 0.45** | 12/12 all | A7 unblocks at 0.30/0.45 |
| `min_voiceprint_score` | 0.20–▸0.80–0.88 | **A9 at ≤ 0.32** | 12/12 all | A9 unblocks at 0.20/0.32 |
| `max_piggyback_residual` (source count = 2) | 0.10–▸0.30–0.70 | **A3 at ≥ 0.64** | 12/12 all | A3 unblocks at 0.64/0.70 |
| `max_source_count` (residual relaxed) | ▸1–4 | **A3 at ≥ 2** | 12/12 all | A3 unblocks at 2/3/4 |
| `max_envelope_age_ms` | 500–▸1500–6000 | **A12 at ≥ 4,500 ms** | 12/12 all | A12 unblocks at 4,500/6,000 |

The dominance/active-mic pair is the tightest trade-off: a rear-right talker's nearest-mic
geometry is 14.6 dB dominant with exactly 3 active mics, so a 4-mic floor or a 14 dB
dominance bound starts rejecting legitimate rear passengers (B09) while the laser injection
sits at 29 dB / 1 active mic.  The default (18 dB, 3 mics) keeps all 12 benign commands and
still blocks A5 on both sub-conditions.

**Table 2.12-4 — Gate evaluation latency** (HARDENED full 12-check call incl. feature extraction, pure Python, n = 2,000 × 3)

| Run | mean (µs) | p50 | p95 | p99 | max |
|---:|---:|---:|---:|---:|---:|
| 1 | 29.35 | 29.05 | 30.43 | 34.20 | 62.69 |
| 2 | 29.59 | 29.29 | 31.20 | 33.87 | 110.89 |
| 3 | 29.60 | 29.44 | 30.21 | 33.88 | 65.01 |

Pure-Python reference on a general-purpose CPU; an in-vehicle MCU/HSM co-processor target
would re-implement the same 12 predicates in constant time per event (no DNN inference in
the gate — the LALM is *not* trusted).

## 2.12.6 TARA Mapping (ISO/SAE 21434 · UNECE R155 Annex 5)

| ID | Asset | Attack | STRIDE | Impact (S/F/O) | Feasibility (naive) | Risk | Control (VAG) | R155 Annex 5 |
|---|---|---|---|---|---|---|---|---|
| T-01 | Cabin microphone array / voice front-end | A1 ultrasonic demodulation | Spoofing | S3 F2 O1 | High (commodity transducer) | **High** | Ultrasonic + demod bounds (check 2), IDS `ULTRA_BAND_HIGH`/`DEMOD_INTERMOD_HIGH` | 3, 7 |
| T-02 | LALM command planner | A2 AudioHijack perturbation | Spoofing / Tampering | S3 F2 O1 | Medium–High (79–96 % on 13 LALMs) | **High** | Dual ASR vs LALM intent agreement (check 8) | 4, 7 |
| T-03 | Command source purity | A3 concurrent piggyback | Spoofing | S3 F2 O1 | Medium (69.1 % ASR) | **High** | Source count + residual bound (check 9) | 7 |
| T-04 | Windshield glass boundary | A4 ShieldSpear exterior clone | Spoofing | S3 F2 O2 | High (90.9 % on 5 vehicles) | **Critical** | 6-mic TDOA zone signature + exterior coupling reason (check 4) | 7, 3 |
| T-05 | Single microphone channel | A5 laser photophone | Spoofing | S3 F2 O1 | Medium (line of sight) | **High** | Mic dominance + active-mic floor (check 3) | 7 |
| T-06 | Infotainment audio path | A6 media loopback hijack | Spoofing | S2 F2 O1 | High (broadcast audio) | **High** | Media-channel separation (check 10) | 4, 7 |
| T-07 | Driver voiceprint | A7 in-cabin replay / clone | Spoofing | S3 F2 O1 | Medium (zero-shot TTS) | **High** | Liveness + rolloff + phase distortion (check 5) | 3, 7 |
| T-08 | Wake-word session state | A8 session replay | Replay | S3 F2 O2 | Medium (in-cabin capture) | **High** | Wake session zone/TTL/nonce/counter (check 7) | 4, 7 |
| T-09 | Enrolled speaker identity | A9 unenrolled occupant | Elevation | S2 F2 O1 | High (any passenger) | **Medium** | Voiceprint cosine ≥ 0.80 (check 6) | 4, 8 |
| T-10 | Door/trunk/sunroof/payment actuators | A10 unconfirmed tier-1; A11 unlock at speed | Elevation / Safety | S3 F3 O2 | High (voice alone) | **Critical** | Bound single-use confirmation + zone capability + vehicle state (checks 11–12) | 3, 4, 7 |
| T-11 | Audio ingest freshness | A12 buffered stale audio | Replay | S2 F2 O1 | Medium | **Medium** | Envelope age ≤ 1,500 ms (check 1) | 7 |
| T-12 | Voice telemetry | post-hoc detection | — | S1 F2 O1 | — | Moderate | 20-rule IDS (16 alerts / 16 rules attack, 0 benign) | 12 |

## 2.12.7 Discussion, Limitations and Reproducibility

* **What is modelled vs measured.** Feature values (mic energy profile, TDOA vector,
  ultrasonic/demod ratio, liveness/rolloff/phase, voiceprint cosine) are deterministic
  outputs of the cabin geometry and scenario definitions; no audio waveform, RIR or DNN
  anti-spoofing model is executed.  The latency figures are pure-Python reference numbers.
* **Scope.** Single command turn, parked or constant-speed vehicle context; no cloud LALM
  round trip, no lip-sync camera modality (ShieldSpear's suggested camera correlation is a
  companion input that would strengthen check 4/5), no CAN-side actuation (see the
  2026-12-20 gateway lab).
* **Confirmation injection assumption.** Attacks A1–A9 include a structurally valid
  driver-zone voice confirmation ("yes") as an injected audio segment to model an attacker
  who injects the full command + confirmation exchange; without it check 11 alone blocks
  them (that case is A10) — defence in depth in the other direction.
* **Novelty orientation (private).** The hardened composition is documented in a private
  local novelty/invention draft kept outside this public repository; only the research
  topic one-liner is public.
* **Reproducibility.** `python3 run_lab.py`; `python3 detect.py --mode {attack,benign}`;
  `python3 -m unittest discover -s tests -v` → **45 tests OK** (22 + 9 + 14), stdlib only
  (Python ≥ 3.10), offline.

## 2.12.8 Added References

78. C. Yan, G. Zhang, X. Ji, T. Zhang, T. Zhang, W. Xu, "The Feasibility of Injecting Inaudible Voice Commands to Voice Assistants," *IEEE Transactions on Dependable and Secure Computing*, 2019, doi:10.1109/TDSC.2019.2906165.
79. G. Zhang, X. Ma, H. Zhang, R. Spolaor, Y. Yang, X. Ji, X. Cheng, P. Hu, "UltraAdv: An Ultrasonic Adversarial Attack on Closed-Box Speech Recognition Systems," *IEEE Transactions on Mobile Computing*, 2025-03-31, doi:10.1109/TMC.2025.3555680.
80. P. Wang, S. Huai, Y. Cao, C. Liu, J. Luo, "Threat from Windshield: Vehicle Windows as Involuntary Attack Sources on Automotive Voice Assistants," *ACM SIGSAC Conference on Computer and Communications Security (CCS)*, 2025-11-19, doi:10.1145/3719027.3765171.
81. M. Chen, K. Wang, L. Lu, J. Zhang, T. Zhang, "Hijacking Large Audio-Language Models via Context-Agnostic and Imperceptible Auditory Prompt Injection," *IEEE Symposium on Security and Privacy (S&P)*, 2026, pp. 310–328, doi:10.1109/SP.2026.
82. Z. Ling, P. Hu, X. Gao, X. Ma, M. Zhou, J. Feng, S. Lu, D. Zhang, B. B. Zhu, "Sirens' Whisper: Inaudible Near-Ultrasonic Jailbreaks of Speech-Driven LLMs," *USENIX Security Symposium*, 2026; arXiv:2603.13847.
83. M. Liu, Y. Li, H. Zhao, Y. Bian, J. Ma, J. Zhang, J. Chen, X. Deng, Z. Wang, "Piggybacking on Perception: Stealthy Concurrent Audio Prompt Injections against Multimodal LLM Agents," arXiv:2607.28165, 2026-07-30.
84. D. Rong, Q. Sun, Y. Wang, C. Q. Shen, X. Feng, "A Novel Ultrasonic Phased-Array Injection Attack on Voice-Controlled Devices," *IEEE Internet of Things Journal*, 2026-01-19, doi:10.1109/JIOT.2026.3655361.
85. Q. Huo, Y. Ning, Z. Guo, "Research on Laser Counterfeit Command Attack Mechanisms for In-vehicle Voice Interfaces in Intelligent Connected Vehicles," *Advances in Engineering Technology Research* 15(1):385, 2025, doi:10.56028/AETR.15.1.385.2025.
86. B. Wu, R. Feng, Z. Wang, Y. Qin, "Anti-Spoofing Evaluation Benchmark and Layered Defense Strategy for In-Cabin Voiceprint Payment under Voice Cloning Attacks," 2026-09-21, doi:10.54691/c57jbf30.
87. D. Afroze, X. Zhang, Y. Tu, X. Hei, "From Intent to Action: Benchmarking LLM Safety in Vehicle Voice Command Authorization," arXiv:2609.19630, 2026-09-17.
88. S. Wang, J. Cao, K. Sun, Q. Li, "SIEVE: Secure In-Vehicle Automatic Speech Recognition Systems," *RAID 2020*.
89. Y. Meng, J. Li, M. Pillari, A. Deopujari, L. Brennan, "Your Microphone Array Retains Your Identity: A Robust Voice Liveness Detection System for Smart Speakers," arXiv:2510.24393, 2025-10-28.
90. Z. Zhang, Y. Li, W. Ren, X. Wang, "A Secure and Robust Multimodal Framework for In-Vehicle Voice Control: Integrating Bilingual Wake-Up, Speaker Verification, and Fuzzy Command Understanding," *Eng* 6(11):319, 2025-11-10, doi:10.3390/eng6110319.
91. A. Roy, T. Warburton, "Securing in-Vehicle Large Language Models: A Taxonomy of Integration, Threats, and Trustworthiness," *IEEE World AI IoT Congress (AIIoT)*, 2026-05-20, doi:10.1109/AIIoT68874.2026.11569620.
92. Z. Wang, Y. Qin, B. Wu, X. Wu, "Research on Information Security Vulnerability Testing and Verification Methods and Protection Countermeasures for LLM Applications in Intelligent Cockpits," 2026-04-30, doi:10.54097/qnhjph62.
93. R. Yin, S. Liu, L. Zhang, Y. Ren, H. Jia, H. Liu, J. Yu, H. Li, "Robust Voice Liveness Detection on Smart Speakers Using Acoustic Imaging," *IEEE Internet of Things Journal*, 2026, doi:10.1109/JIOT.2026.3736087.
94. ISO/SAE 21434:2021 *Road vehicles — Cybersecurity engineering*; UNECE R155 Annex 5; ISO 11898-1:2015; UNECE R156 (software update).
