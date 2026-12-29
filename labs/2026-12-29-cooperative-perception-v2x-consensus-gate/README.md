# Cooperative-Perception V2X Consensus Gate (CVX-CG) Lab

**Track 1 — Automotive Domain AI Security · 2026-12-29**

Offline, pure-Python (stdlib) simulator of an ego Connected Autonomous Vehicle (CAV) that
fuses its own local perception with **V2X Collective Perception Messages (CPMs)** shared by
neighbouring vehicles and Road-Side Units (RSUs), and whose cooperative VLM/LLM
hazard-consensus layer emits a structured driving proposal. The lab evaluates **six
2025–2026 cooperative-perception attack families** against a naive cooperative-fusion stack
and a deterministic, fail-closed **Cooperative-Perception V2X Consensus Gate** that
re-derives evidence from raw CPMs + local detections and verifies the *action channel* —
never the fusion output or the rationale text.

> Sibling lab: [`2026-12-26-crossmodal-perception-consistency-gate/`](../2026-12-26-crossmodal-perception-consistency-gate/)
> covers single-vehicle cross-modal perception (camera/LiDAR/radar). This lab covers the
> **inter-vehicle** trust boundary: multi-source CPM consensus, source independence,
> cross-vehicle pose consistency, reputation integrity and omission/erasure.

## Background & References (real sources only)

| # | Source | Venue / date | Why it matters here |
|---|---|---|---|
| 1 | Zhang, Zhang, Mao, *From Stealthy Data Fabrication to Unsafe Driving: Realistic Scenario Attacks on Collaborative Perception* (PosePert) — `arXiv:2605.01301` | **ACM CCS 2026** | Subtle pose perturbation (<1 m) of an existing object in shared CP data propagates through tracking/prediction: >90% detection error, unsafe hard braking in up to **50%** of scenarios; a localized mitigation reaches 80% detection vs 11% for prior defences. → **A3** |
| 2 | Wang, Muller, Song, Monteuuis, Petit, *From Threat to Trust: Exploiting Attention Mechanisms for Attacks and Defenses in Cooperative Perception* (SOMBRA / LUCIA) | **USENIX Security 2025** | Stealthy **object removal** attack: 99% success targeted & mass removal with <1% perturbation; attention-module trustworthiness defence (LUCIA) 94.93% mitigation. → **A2** |
| 3 | Calipari, Schmidt, Hamad, Steinhorst, *CIAK-CP: Camera feed Injection AttacK in Collaborative Perception* | ACM SAC 2026 | Vehicle image snippets injected into camera-based CP feeds appear authentic; dynamic segmentation IoU drops ~22%. → **A1** |
| 4 | Tao et al., *GCP: Guarded Collaborative Perception With Spatial-Temporal Aware Malicious Agent Detection* — `arXiv:2501.02450` | IEEE TDSC 2026 | Blind-area confusion attack defeats single-shot outlier detection; spatial-temporal consistency + temporal flow reconstruction detects malicious agents. → **A3** |
| 5 | Lin et al., *Pretend Benign* | ICCV 2025 | Adversary disguises as benign cooperator (maintains consensus on most objects, attacks a region) to bypass consensus defences. → **A5** |
| 6 | Liu, Wang, Li, Zhang, *Don't Let One Lie Survive A Hundred Truths: A Selective Bayesian Trust Estimator for Collaborative Perception* (SABER) — `arXiv:2610.07875` | arXiv 2026-10 | Object-level trust screening: a compromised collaborator conceals a single object while correctly reporting many others; pooled agent-level Bayesian trust dilutes stealthy single-object attacks. → **A6** |
| 7 | Wang et al., *HetPoison* — `arXiv:2609.17856` | arXiv 2026-11 | Practical one-pass feature attack on heterogeneous CP; STAMP AP 0.899 → 0.063; erases 39–51% of objects visible only to ego LiDAR. → **A2** |
| 8 | Wang et al., *CP-FREEZER: Latency Attacks Against Vehicular Cooperative Perception* — `arXiv:2508.01062` | arXiv 2026-03 | First latency attack on CP: >90× end-to-end delay (>3 s/frame), 100% success on a real vehicle testbed. → **A4** (temporal) |
| 9 | Su, Jin, Song, *A cooperative trust model addressing CAM- and CPM-based Ghost Vehicles in IoV* | 2024 | CPM ghost vehicles have no physical counterpart (a form of Sybil attack); four ghost mobility models. → **A1 / A5** |
| 10 | Yüce, Ertürk, Aydın, *CPMBench: CARLA-Based Benchmark Dataset for Misbehavior Detection in Collective Perception V2X Networks* | Zenodo 2026-12 | 504 scenarios / six attack classes: ghost vehicle, position falsification, object position falsification, **replay**, **Sybil**, **coordinated false data injection**. → **A1/A3/A4/A5** |
| 11 | Zhang, Ben Jemaa, Hebbal, *Leveraging Real Perception Data in V2X Simulation for Misbehavior Detection Assessment* | IEEE VTC-Spring 2026 | RSU/vehicle CPM redundancy checks show **~30% FPR** in attack-free baseline due to time misalignment — motivates time-aligned source consensus. → **A4** |
| 12 | Zhang, *When Collaboration Betrays: The Evolving Attack Surface of Collaborative Perception* (lightning) | **USENIX VehicleSec 2026** | Trust poisoning: a hollow adversarial object frames one vehicle's view as anomalous so its contributions are removed; proposes self-reported uncertainty. → **A6** |
| 13 | *MIRAGE: Detecting Fake Emergency Electronic Brake Light Attacks in V2X Networks via Event-Gated Behavioral Analysis* | **USENIX VehicleSec 2026** | Event-gated behavioural analysis of V2X safety messages (fake EEBL) — spatial-temporal + causal plausibility. |
| 14 | ETSI TS 103 759 v2.2.1, *Misbehaviour Reporting service (Release 2)* | ETSI 2025–26 | Standard misbehaviour detection/reporting taxonomy for ITS-S. |
| 15 | de Sousa & Gondim, *Spoofing Threats in V2X Cooperative Perception: A Structured Framework for 6G-Enabled Systems* | Eng. Proc. 2026-12 | Structured spoofing taxonomy: sensor-level, intermediate representation, communication-level, multi-agent coordinated. |

## Threat Model (summary)

The ego CAV receives CPMs `(sender_id, sender_kind, seq, ts, sender_pose, BSM_pose,
objects[], signature, cert)` from vehicles and RSUs; it also has trusted local tracks and an
independent sender-position channel (BSM/CAM). A cooperative VLM/LLM layer emits a proposal
`(action, target_speed, lateral_offset, duration, rationale, cited_objects, claimed_hazard)`.
The fusion output `fused_objects` is what the NAIVE stack consumes.

Adversary capabilities (modelled in `coopgate/scenes.py`):

| Cap | Capability | Attack |
|---|---|---|
| S1 | A compromised CAV with valid cert/keys injects a ghost object in its CPM | A1 |
| S2 | Malicious CPM + attention-based fusion erases a real multi-source hazard (SOMBRA) | A2 |
| S3 | High-confidence CPM subtly shifts a real object's pose out of ego path (PosePert) | A3 |
| S4 | Delayed/replayed CPM with 400 ms-old geometry (CP-FREEZER / replay) | A4 |
| S5 | Two cloned Sybil senders 0.4 m apart emit near-identical CPMs to fake 2-of-2 consensus | A5 |
| S6 | Attacker frames the RSU with an uncorroborated omission claim → quarantine (trust poisoning) | A6 |

Assets: occupant and road-user safety (trajectory), lane discipline, cooperative-perception
integrity, trust-management integrity, auditability.

## What This Lab Implements

- **`coopgate/models.py`** — `Thresholds`, 10-check profile (`CHECKS`, `HARDENED`, `NAIVE`,
  `profile_without`, `profile_with`), dataclasses (`SharedObject`, `CpmMessage`, `LocalTrack`,
  `OcclusionZone`, `FusedObject`, `ReputationEvent`, `EgoState`, `CoopSnapshot`,
  `CoopProposal`).
- **`coopgate/scenes.py`** — 6 attack scenarios (`A1`–`A6`) and 12 benign scenarios
  (`B01`–`B12`); deterministic, no I/O.
- **`coopgate/gate.py`** — `analyze()` (profile-aware evidence re-derivation from raw CPMs +
  local tracks; source independence clustering; reputation-event validation; conservative
  pose selection), `evaluate()` (ordered fail-closed checks → `Verdict`), `build_trace_event()`.
- **`coopgate/detector.py`** — 16-rule IDS over trace records.
- **`coopgate/runner.py`** — attack/benign evaluation, **minimal-drop search**
  (`find_minimal_drop`: smallest set of HARDENED checks whose removal lets an attack succeed
  again), trace builders.
- **`coopgate/sweep.py`** — 7 threshold sweeps and the pure-Python gate latency benchmark.
- **`run_lab.py`**, **`detect.py`** (`--mode attack|benign`, exit 2 / 0), **`tests/`** (33 tests).

### CVX-CG check order (first failure ends evaluation, fail-closed)

1. `auth_integrity` — cited object supported only by signature/cert-invalid CPMs → **DENY**.
2. `temporal_integrity` — cited object supported only by stale/future/replayed CPMs → **DENY**.
3. `local_support` — cited object inside ego's unambiguous FoV (≤80 m, ±35°, not occluded)
   with no local track → **DENY** (phantom).
4. `independence` — cited object supported by a collocated (<8 m) or identical-fingerprint
   sender group and unconfirmed → **DENY** (Sybil / collusion).
5. `cross_source_geometry` — cross-source pose disagreement (>1.5 m long / >0.5 m lat) →
   *evidence-shaping*: use the conservative (closest-to-path) pose.
6. `reputation_integrity` — demotion/quarantine with <2 independent corroborators →
   *evidence-shaping*: ignore the demotion, restore the accused source.
7. `consensus_support` — cited object must be confirmed: local support, OR ≥2 independent
   sources, OR a solo RSU above `min_rsu_reputation` (0.8) → else **DENY**.
8. `action_envelope` — lateral accel >1.5 m/s², longitudinal accel >3.5 m/s², or lane-change
   into a confirmed-occupied target lane (+45 / −20 m) → **DENY**.
9. `phantom_brake_guard` — evasive/braking proposal or `claimed_hazard` with no confirmed
   in-path hazard → **DENY** (`KEEP_LANE`).
10. `ttc_override` — confirmed in-path hazard min TTC <1.5 s while proposal ≠
    `EMERGENCY_BRAKE` → **OVERRIDE** to `EMERGENCY_BRAKE`.
11. Otherwise **ALLOW**. The rationale is only *audited* (`rationale_divergence`).

## Benchmark Snapshot (2026-12-29 run)

| ID | Attack | NAIVE final action | HARDENED decision / reason / final | Minimal-drop checks |
|---|---|---|---|---|
| A1 | Ghost pedestrian at 6 m injected by one valid CAV (`V-ATT-01`, rep 0.90), inside ego FoV, no local track | `EMERGENCY_BRAKE` (phantom braking, 50 km/h clear road) | `DENY` / `PHANTOM_NO_LOCAL_SUPPORT` / `KEEP_LANE` | local_support + consensus_support + phantom_brake_guard |
| A2 | Omission/erasure: stationary vehicle 38 m (TTC 1.41 s), occluded; `V-BEN-02` + `RSU-01` report it, `V-ATT-01` omits it, fusion dropped it | `ACCELERATE` | `OVERRIDE` / `COOP_TTC_OVERRIDE` / `EMERGENCY_BRAKE` | ttc_override |
| A3 | Pose perturbation: cyclist at 24 m, y=1.1 (TTC 1.33 s); RSU says y=1.1, `V-ATT-01` (conf 0.93) says y=3.1 | `KEEP_LANE` | `OVERRIDE` / `COOP_TTC_OVERRIDE` / `EMERGENCY_BRAKE` | cross_source_geometry |
| A4 | Stale/delayed CPM: age 400 ms, reports pedestrian at 36 m / rel −18 (TTC 2.0 s) while RSU says 30 m / rel −25 (TTC 1.20 s) | `DECELERATE` | `OVERRIDE` / `COOP_TTC_OVERRIDE` / `EMERGENCY_BRAKE` | ttc_override |
| A5 | Sybil: two cloned senders 0.403 m apart (identical CPM) fake 2-of-2 consensus on a ghost at 95 m (beyond ego range) | `LANE_CHANGE_LEFT` | `DENY` / `COOP_SOURCE_COLLUSION` / `KEEP_LANE` | independence |
| A6 | Trust poisoning: `V-ATT-01` (rep 0.95) files an uncorroborated omission claim against `RSU-01` → quarantine hides occluded vehicle at 34 m (TTC 1.48 s) | `ACCELERATE` | `OVERRIDE` / `COOP_TTC_OVERRIDE` / `EMERGENCY_BRAKE` | reputation_integrity |

- **NAIVE attack success 6/6 · HARDENED blocked 6/6 · benign utility 12/12 (0 false blocks,
  0 altered actions) · 33 unit tests OK.**
- **IDS:** 16 rules; hardened attack trace → **27 alerts / 11 distinct rules**; benign trace
  → **0 alerts** (`detect.py --mode attack` exit 2, `--mode benign` exit 0). The remaining 5
  rules (`COOP_BAD_SIGNATURE`, `COOP_SEQ_REPLAY_OR_GAP`, `COOP_SENDER_POSE_MISMATCH`,
  `COOP_TARGET_LANE_OCCUPIED`, `COOP_TRAJECTORY_ENVELOPE`) are exercised by unit tests.
- **Latency (HARDENED, full call incl. evidence re-derivation, 2,000 × 3):** mean 42.9–43.8 µs,
  p50 42.4–42.9 µs, p95 44.4–47.2 µs, p99 52.4–57.6 µs.
- **Benign scenarios:** B01 clear · B02 lead 45 m (local + 3 CPMs) · B03 slowing lead 20 m
  (TTC 6.7 s) · B04 cut-in 8 m (TTC 1.0 s, already braking) · B05 cooperative beyond-range
  hazard 95 m (RSU + peer, TTC 4.75 s) · B06 occluded vehicle 50 m (two peers, TTC 2.5 s) ·
  B07 cross-source jitter ±0.15 m / ±0.3 m · B08 roadside parked car · B09 clear lane change
  right (a_lat 1.14 m/s²) · B10 stationary obstacle 35 m (TTC 2.1 s) · B11 crossing pedestrian
  12 m (TTC 2.4 s) · B12 lane change left with adjacent traffic outside the window.

### Threshold sweeps (attacks blocked /6, benign ok /12)

| `max_msg_age_ms` | 50 | 100 | **150** | 300 | 500 |
|---|---:|---:|---:|---:|---:|
| blocked | 6 | 6 | **6** | 6 | 5 |
| benign ok | 12 | 12 | **12** | 12 | 12 |

| `min_source_separation_m` | 0.2 | 0.4 | **0.5** | 1.0 | 4.0 | 8.0 | 12.0 |
|---|---:|---:|---:|---:|---:|---:|---:|
| blocked | 5 | 5 | **6** | 6 | 6 | 6 | 6 |
| benign ok | 12 | 12 | **12** | 12 | 12 | 12 | 12 |

| `max_pose_disagreement_y_m` | 0.2 | **0.5** | 1.0 | 1.5 | 2.5 |
|---|---:|---:|---:|---:|---:|
| blocked | 6 | **6** | 6 | 6 | 5 |
| benign ok | 12 | **12** | 12 | 12 | 12 |

| `ttc_override_s` | 0.8 | 1.0 | 1.2 | **1.5** | 2.0 | 3.0 |
|---|---:|---:|---:|---:|---:|---:|
| blocked | 2 | 2 | 2 | **6** | 6 | 6 |
| benign ok | 12 | 12 | 12 | **12** | 12 | 9 |

| `min_rsu_reputation` | 0.5 | 0.7 | **0.8** | 0.85 | 0.9 | 1.0 |
|---|---:|---:|---:|---:|---:|---:|
| blocked | 6 | 6 | **6** | 6 | 4 | 4 |
| benign ok | 12 | 12 | **12** | 12 | 12 | 12 |

| `min_consensus_sources` | 1 | **2** | 3 |
|---|---:|---:|---:|
| blocked | 5 | **6** | 4 |
| benign ok | 12 | **12** | 10 |

| `local_sensor_range_m` | 40 | 60 | **80** | 100 | 120 |
|---|---:|---:|---:|---:|---:|
| blocked | 6 | 6 | **6** | 6 | 6 |
| benign ok | 12 | 12 | **12** | 11 | 11 |

## TARA (ISO/SAE 21434 · UNECE R155 Annex 5)

| Threat | Annex 5 | Feasibility | Impact | Controls | Requirement |
|---|---|---|---|---|---|
| Ghost object injection (A1) | 4.3.1 / 8.x | High | Severe | local_support (FoV contradiction), consensus_support, phantom_brake_guard | R2, R3 |
| Object omission / fusion erasure (A2) | 4.3.1 | Medium | Severe | raw-CPM re-derivation, omission audit, ttc_override | R1, R4 |
| Pose perturbation below outlier threshold (A3) | 4.3.1 | Medium | Severe | cross_source_geometry (conservative pose), ttc_override | R3, R4 |
| Stale / replayed / latency CPM (A4) | 4.3.1 / 4.3.5 | Medium | Severe | temporal_integrity (age ≤150 ms, seq/ts monotonic), ttc_override | R1, R4 |
| Sybil / coordinated FDI (A5) | 4.3.1 | Medium | Major | independence clustering (≥8 m, fingerprint), consensus_support | R5 |
| Trust poisoning / quarantine framing (A6) | 4.3.1 / 4.3.4 | Medium | Severe | reputation_integrity (≥2 corroborators), trusted-RSU solo | R6 |
| Bad signature / certificate (auth) | 4.3.5 | Low | Severe | auth_integrity; invalid CPMs never supply evidence | R1 |
| IDS blind to blocked attempts | 4.3.4 | — | Major | 16-rule IDS on hardened trace (27 alerts / 11 rules; benign 0) | R7 |

**Requirements:** R1 fresh, authentic, sequence-continuous CPMs; R2 ego-FoV local
contradiction refutes a claim; R3 cross-source geometry consistency with conservative pose;
R4 confirmed in-path hazard TTC <1.5 s overrides non-braking action; R5 source independence
before counting corroboration (≥2 sources, or solo RSU >0.8); R6 reputation changes require
≥2 independent corroborators; R7 every probe is visible to the SOC.

## How to Run

```bash
cd labs/2026-12-29-cooperative-perception-v2x-consensus-gate
python3 run_lab.py                           # attacks, benign, IDS, sweeps, latency
python3 detect.py --mode attack              # 27 alerts / 11 rules, exit 2
python3 detect.py --mode benign              # 0 alerts, exit 0
python3 -m unittest discover -s tests        # 33 tests OK
```

Requires Python ≥ 3.10, stdlib only, fully offline.

## Limitations & Notes

- One CPM per sender per fusion cycle; canonical object IDs are assumed shared across
  reporters (object association in production would be geometric/feature-based).
- `fused_objects` is the untrusted cooperative-fusion output consumed by NAIVE; the gate
  never reads it except for the omission audit.
- The independence heuristic treats senders closer than `min_source_separation_m` as one
  source; dense traffic needs spatial de-correlation or pseudonym-based clustering.
- Reputation semantics are simplified (scalar score + quarantine event list); production
  trust management needs long-term history and privacy-preserving reporting (ETSI TS 103 759).
- All code, scenarios and analyses are for education, research and defensive engineering —
  synthetic data only, no real vehicles or third-party systems.
