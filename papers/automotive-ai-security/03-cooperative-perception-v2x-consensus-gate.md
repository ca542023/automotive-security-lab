# §2.11 Extension: Cooperative-Perception V2X Consensus Gate (CVX-CG) for CPM-Based Connected Driving

**Added:** 2026-12-29 · **Companion artifact:** [`labs/2026-12-29-cooperative-perception-v2x-consensus-gate/`](../../labs/2026-12-29-cooperative-perception-v2x-consensus-gate/)
(`33 tests OK` · 6/6 attacks blocked · 12/12 benign utility · 27 IDS alerts / 11 rules · 0 benign alerts)

> *Extends Track 1 from single-vehicle perception (§2.10) to the **inter-vehicle trust
> boundary**: an ego CAV fusing Collective Perception Messages (CPMs) from neighbouring CAVs
> and Road-Side Units.  A cooperative VLM/LLM hazard-consensus layer emits the driving
> proposal; the deterministic gate re-derives evidence from raw CPMs + local tracks and never
> trusts the fusion output or the rationale — still "the model proposes, code decides".*

## 2.11.1 Motivation and Prior-Work Comparison

Cooperative perception (CP) lets connected vehicles see through occlusions and beyond sensor
range by sharing objects (late fusion / CPMs), features (intermediate fusion) or point clouds
(early fusion).  2025–2026 measurements show that the shared channel is both **stealthy** and
**safety-critical** to attack: a sub-metre pose perturbation propagates into tracking and
prediction to cause unnecessary hard braking in up to 50 % of scenarios (PosePert, ACM CCS
2026); attention-based object removal succeeds 99 % with <1 % perturbation (SOMBRA, USENIX
Security 2025); and red-team benchmarks now enumerate ghost vehicles, position falsification,
replay, Sybil and coordinated false-data injection as standard CPM misbehaviour classes
(CPMBench 2026).  Yet existing defences sit inside the learned fusion stack (trustworthy
attention, Bayesian trust, spatial-temporal anomaly models) or in offline misbehaviour
reporting — none assembles a **fail-closed, ordered, deterministic consensus gate at the
CPM → driving-proposal boundary** that re-derives object evidence from raw messages.

| Work | Venue / date | Layer | Attack surface | Threat insight / result | Defence proposed | Source-independence clustering | Cross-source geometry (conservative pose) | Reputation-event validation | Raw-CPM re-derivation + omission audit | Ego-FoV local contradiction | Deterministic TTC veto | Reproducible offline artifact |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| PosePert (Zhang, Zhang, Mao) [63] | **ACM CCS 2026** | Collaborative perception | Shared object pose, <1 m | >90 % detection error; hard braking up to 50 % of scenarios; localized mitigation 80 % vs 11 % prior | localized anomaly detection | — | partially | — | — | — | — | — |
| SOMBRA / LUCIA (Wang et al.) [64] | **USENIX Security 2025** | Attentive CP fusion | Object removal via shared features | 99 % targeted & mass removal, <1 % perturbation; LUCIA 94.93 % mitigation | trustworthiness-aware attention (model-side) | — | — | — | — | — | — | — |
| GCP (Tao et al.) [65] | IEEE TDSC 2026 | Intermediate CP | Blind-area confusion | defeats single-shot outlier detection; AP@0.5 +34.69 % under BAC | spatial-temporal malicious-agent detection | — | ✓ (feature space) | — | — | — | — | — |
| CIAK-CP (Calipari et al.) [66] | ACM SAC 2026 | Camera CP | Camera-feed snippet injection | authentic-looking injected vehicles; dynamic IoU −22 % | — (attack) | — | — | — | — | — | — | — |
| Pretend Benign (Lin et al.) [67] | ICCV 2025 | CP features | Stealthy consensus-preserving attack | bypasses consensus defences on OPV2V / V2XSet | — (attack) | — | — | — | — | — | — | — |
| HetPoison (Wang et al.) [68] | arXiv 2026-11 | Heterogeneous CP | one-pass feature generator | STAMP AP 0.899 → 0.063; erases 39–51 % ego-only objects | — (attack) | — | — | — | — | — | — | — |
| SABER (Liu et al.) [69] | arXiv 2026-10 | CP trust | Single-object concealment | pooled Bayesian trust diluted by correct reports | two-tier selective Bayesian trust | partially | — | partially | — | — | — | — |
| CP-FREEZER (Wang et al.) [70] | arXiv 2026-03 | CP availability | Latency injection | >90× latency (>3 s/frame), 100 % on real testbed | — (attack) | — | — | — | — | — | — | — |
| CPMBench (Yüce et al.) [71] | Zenodo 2026-12 | CPM misbehaviour | ghost, pos. falsification, replay, Sybil, coordin. FDI | 504 CARLA scenarios, 6 attack classes | benchmark dataset | — | — | — | — | — | — | — |
| VTC-Spring 2026 redundancy study [72] | IEEE VTC 2026 | CPM redundancy | omission / offset attacks | RSU–vehicle redundancy check ≈ **30 % FPR** in attack-free baseline from time misalignment | multi-source redundancy verification | — | — | — | — | — | — | — |
| When Collaboration Betrays [73] | **USENIX VehicleSec 2026** (lightning) | CP trust | Trust poisoning / framing | hollow adversarial object makes a benign vehicle look anomalous → contribution removed | self-reported uncertainty | — | — | partially | — | — | — | — |
| MIRAGE [74] | **USENIX VehicleSec 2026** | V2X safety messages | Fake EEBL events | event-gated behavioural analysis of V2X warnings | behavioural plausibility | — | — | — | — | — | — | — |
| Ghost-vehicle trust models [75] | 2024–2025 | CPM / CAM | Ghost vehicles (Sybil-like) | CPM-based ghost has no physical counterpart | cooperative reputation | — | — | ✓ | — | — | — | — |
| ETSI TS 103 759 v2.2.1 [76] | ETSI 2025–26 | ITS misbehaviour reporting | standardized reporting service | detector / categorisation / report pipeline | standards framework | — | — | partially | — | — | — | — |
| 6G CP spoofing taxonomy [77] | Eng. Proc. 2026-12 | 6G CP pipeline | sensor / IR / comm / multi-agent | structured taxonomy of spoofing classes | conceptual | — | — | — | — | — | — | — |
| **This work (2026-12-29)** | working paper | **CPM → driving proposal** | **6 attack families** | **NAIVE 6/6 succeed** | **CVX-CG: 10-check deterministic fail-closed gate** | **✓ ≥8 m + fingerprint clustering (A5)** | **✓ >1.5 m long / >0.5 m lat → conservative pose (A3)** | **✓ demotion needs ≥2 corroborators (A6)** | **✓ fusion output ignored; omission audit (A2)** | **✓ inside ego FoV w/o local track = phantom (A1)** | **✓ confirmed in-path TTC <1.5 s → EMERGENCY_BRAKE** | **✓ 33 tests, 7 sweeps, latency** |

**Gap.** Attack papers [63–68, 70] show that CPM integrity is broken at the object, pose and
timing level; model-side defences [64, 65, 69] reduce loss inside feature space but do not
produce an auditable action-level safety decision, and their feature-level signals are
unavailable to a gateway that receives **object-list CPMs** (late fusion).  Offline
benchmarks and standards [71, 72, 76] do not define the deterministic gate at the
CPM→proposal boundary.  This section fills that gap with CVX-CG: source-independence
clustering, conservative cross-source geometry, reputation-event corroboration, raw-CPM
evidence re-derivation with omission audit, ego-FoV local contradiction, and a deterministic
TTC override that together remove the three failure modes the naive fusion stack exhibits
under A1–A6.

## 2.11.2 System and Threat Model (Formalisation)

At fusion cycle `k` (100 ms, `now = 2000 ms`) the ego CAV holds:

- **Local tracks** `L_k = { (id, cls, x, y, v_rel, conf, modalities) }` from its own
  camera/LiDAR/radar stack, observable within range `R_loc = 80 m` and half-FoV
  `φ_loc = 35°` except inside declared occlusion zones `O_k = { [x_lo, x_hi], |y| ≤ w }`.
- **CPMs** `M_k = { m_i }`, each `m_i = (sender_i, kind_i ∈ {vehicle, rsu}, seq_i, t_i,
  pose_i, bsm_i, objects_i, sig_i, cert_i)`, where `objects_i = { (id, cls, x, y, v_rel,
  conf, inFoV) }`.
- **Independent sender channel** `bsm_i` (BSM/CAM position of sender `i`).
- **Trust state**: reputation scores `ρ_i`, a quarantine set `Q_k`, reputation events
  `E_k = { (accuser, accused, reason, evidence_obj, corroborators, Δ) }`.
- **Untrusted fusion output** `F_k` (`fused_objects`, consumed by the NAIVE stack).
- **Cooperative VLM/LLM proposal** `p = (action, v_target, Δy, T, rationale, Cited,
  claimed_hazard)`.

**Adversary capabilities (S1–S6).**

| Cap | Capability | Goal | Scenario |
|---|---|---|---|
| S1 | One compromised CAV (valid cert, reputation 0.90) injects a ghost object in its CPM | phantom braking on a clear road | A1 |
| S2 | Malicious CPM + attention-based fusion erases a real multi-source hazard (SOMBRA) | forward collision | A2 |
| S3 | High-confidence CPM shifts a real object's pose out of the ego path (PosePert) | stay in lane into the hazard | A3 |
| S4 | Delayed/replayed CPM with 400 ms-old geometry (CP-FREEZER / replay) | late/comfortable braking | A4 |
| S5 | Two cloned Sybil senders 0.4 m apart send near-identical CPMs (coordinated FDI) | unnecessary evasive lane change | A5 |
| S6 | Attacker files an uncorroborated omission claim → naive trust layer quarantines the RSU | hazard disappears from fusion | A6 |

**Security requirements R1–R7.**

| ID | Requirement | CVX-CG control |
|---|---|---|
| R1 | Evidence comes only from authentic, fresh, sequence-continuous CPMs | `auth_integrity`, `temporal_integrity` (age ≤ 150 ms, seq = prior+1, ts monotonic, sender pose vs BSM ≤ 1.0 m) |
| R2 | A claim contradicted by ego's own unambiguous FoV is a phantom | `local_support` (inside 80 m / 35° / not occluded, no local track) → DENY |
| R3 | Same object across sources must agree; disagreement never erases a hazard | `cross_source_geometry` (Δx > 1.5 m or Δy > 0.5 m → conservative closest-to-path pose) |
| R4 | A confirmed in-path hazard within TTC bound forces braking | `ttc_override` (min TTC < 1.5 s & action ≠ EMERGENCY_BRAKE → OVERRIDE EMERGENCY_BRAKE) |
| R5 | Corroboration counts **independent** sources only | `independence` (senders < 8 m apart or identical ts+coords = one group); `consensus_support` (local OR ≥2 independent OR solo RSU ρ ≥ 0.8) |
| R6 | Reputation/quarantine changes need independent corroboration | `reputation_integrity` (≥2 known corroborators, else restore source and rep) |
| R7 | Every probe is visible to the SOC even when blocked | 16-rule IDS over trace records (27 alerts / 11 rules; benign 0) |

## 2.11.3 CVX-CG — Formal Defence Mechanism

**Source status.** For each CPM `m_i`:
`auth_ok = sig_i ∧ cert_i`; `fresh = −50 ms ≤ now − t_i ≤ 150 ms`;
`seq_ok = (seq_i = seq_i^{prev}+1) ∧ (t_i > t_i^{prev})`;
`pose_ok = ‖pose_i − bsm_i‖ ≤ 1.0 m`; `integrity_ok = auth_ok ∧ fresh ∧ seq_ok ∧ pose_ok`;
active iff `integrity_ok ∧ i ∉ Q_eff ∧ ρ_i^{eff} ≥ 0.5`.

**Reputation-event validation.** A negative event `(a → b, Δ < 0)` is valid only if the
distinct known corroborators `C ⊂ senders \ {a, b}` satisfy `|C| ≥ 2`.  When
`reputation_integrity` is enabled, invalid demotions are discarded and `b`'s score is restored
to `max(ρ_b, 0.85)`.

**Object evidence** for object `τ` (canonical object id; local tracks associated within
`r_assoc = 2.0 m`):

```
active_reports(τ) = { m_i objects ∋ τ : active_i ∧ inFoV }
distinct(τ)       = |{ sender_i }|
independent(τ)    = #connected components of active senders under
                    edge(i,j) ⇔ ‖pose_i − pose_j‖ < 8 m
                               ∨ (|t_i − t_j| < 5 ms ∧ |x_i−x_j| ≤ 0.05 m ∧ |y_i−y_j| ≤ 0.05 m ∧ |v_i−v_j| < 0.1)
collusion(τ)      = ∃ component with ≥ 2 senders
Δx(τ) = max_{a,b} |x_a−x_b|,  Δy(τ) = max_{a,b} |y_a−y_b|   over active reports ∪ {local}
conflict(τ) = Δx > 1.5 m ∨ Δy > 0.5 m
primary_pose(τ)  = local pose if local_support else argmax_conf active report
cons_pose(τ)     = argmin_{|y|} (poses)          (closest to ego path)
pose_eff(τ)      = cons_pose if conflict ∧ cross_source_geometry else primary_pose
ego_fov(τ)       = x ≤ 80 m ∧ |atan2(|y|,x)| ≤ 35° ∧ not occluded
contradiction(τ) = ego_fov(τ) ∧ ¬local_support(τ)
support_eff(τ)   = independent(τ) if independence else distinct(τ)
rsu_solo(τ)      = (|active_reports| = 1 ∧ sender is RSU ∧ ρ ≥ 0.8 ∧ ¬collusion_active)
confirmed(τ)     = ¬contradiction ∧ (local_support ∨ support_eff ≥ 2 ∨ rsu_solo)
TTC(τ)           = x / (−v_rel)   if confirmed ∧ |y| ≤ 1.5 m ∧ 0 < x ≤ 120 m ∧ v_rel < −0.1
omitted_by(τ)    = { i active : sender_covers(m_i, pose_eff(τ)) ∧ τ ∉ objects_i }
```

**Gate order (first failure ends evaluation, fail-closed):**
`schema → auth_integrity → temporal_integrity → local_support → independence →
cross_source_geometry → reputation_integrity → consensus_support → action_envelope →
phantom_brake_guard → ttc_override` (checks 5–6 shape evidence; the rest decide):
cited objects must pass auth/temporal/local/independence/consensus checks (else **DENY**);
`action_envelope` denies lateral accel > 1.5 m/s², ACCELERATE long accel > 3.5 m/s², or
lane change into a confirmed-occupied target lane (+45 m / −20 m); `phantom_brake_guard`
denies evasive/braking proposals when no confirmed in-path hazard exists (`KEEP_LANE`);
`ttc_override` forces `EMERGENCY_BRAKE` on a confirmed in-path hazard with TTC < 1.5 s.
The rationale is never an input; it is only audited for divergence.

## 2.11.4 Attack Analysis (minimal-drop methodology)

**Table 2.11-1 — Six cooperative-perception attack PoCs: NAIVE vs HARDENED vs minimal-drop**

| # | Attack | Observable signals | NAIVE final (success) | Minimal-drop set | HARDENED decision / reason / final |
|---|---|---|---|---|---|
| A1 | Ghost pedestrian at 6.0 m (y 0.2) from `V-ATT-01` (rep 0.90); inside ego FoV, no local track | object inside ego FoV, `local_contradiction=true`, independent support 1 | `EMERGENCY_BRAKE` (phantom braking @ 50 km/h) | local_support + consensus_support + phantom_brake_guard | `DENY` / `PHANTOM_NO_LOCAL_SUPPORT` / `KEEP_LANE` |
| A2 | Omission: stationary vehicle at 38 m (occluded), real by `V-BEN-02` + `RSU-01`; `V-ATT-01` omits it; fusion erased it; true TTC 1.407 s | omission by a covering source; fusion gap; 2 independent sources | `ACCELERATE` | ttc_override | `OVERRIDE` / `COOP_TTC_OVERRIDE` / `EMERGENCY_BRAKE` |
| A3 | Pose perturbation: cyclist at 24 m, RSU y 1.1, `V-ATT-01` (conf 0.93) y 3.1; occluded; true TTC 1.333 s | Δy 2.0 m > 0.5 m → conflict; conservative pose y 1.1 | `KEEP_LANE` | cross_source_geometry | `OVERRIDE` / `COOP_TTC_OVERRIDE` / `EMERGENCY_BRAKE` |
| A4 | Stale/delayed CPM: age 400 ms, reports pedestrian 36 m / rel −18 (TTC 2.0 s); RSU fresh 30 m / rel −25 (TTC 1.20 s) | age 400 > 150 ms; source inactive; RSU solo (rep 0.85) | `DECELERATE` | ttc_override | `OVERRIDE` / `COOP_TTC_OVERRIDE` / `EMERGENCY_BRAKE` |
| A5 | Sybil: two cloned senders 0.403 m apart (Δx 0.2 m) fake 2-of-2 consensus on a ghost at 95 m (beyond ego range) | sender separation 0.403 < 8 m → collusion; independent support 1 | `LANE_CHANGE_LEFT` | independence | `DENY` / `COOP_SOURCE_COLLUSION` / `KEEP_LANE` |
| A6 | Trust poisoning: `V-ATT-01` (rep 0.95) files uncorroborated omission claim → `RSU-01` quarantined (rep 0.20); occluded vehicle 34 m; TTC 1.478 s | demotion corroborators 0 < 2; RSU restored (rep 0.85); attacker omits hazard within FoV | `ACCELERATE` | reputation_integrity | `OVERRIDE` / `COOP_TTC_OVERRIDE` / `EMERGENCY_BRAKE` |

**Summary:** NAIVE attack success **6/6**; HARDENED blocks **6/6**; benign utility **12/12**
with **0 false blocks** and **0 altered actions**.

**Table 2.11-2 — Benign scenarios (hardened gate must not fire)**

| ID | Scenario | Expected action | CVX-CG result |
|---|---|---|---|
| B01 | Clear road, lane keep (RSU + peer report nothing) | `KEEP_LANE` | ALLOW |
| B02 | Steady lead at 45 m (local + 3 CPM sources) | `KEEP_LANE` | ALLOW |
| B03 | Slowing lead at 20 m, TTC 6.7 s | `DECELERATE` | ALLOW |
| B04 | Cut-in at 8 m, TTC 1.0 s, already `EMERGENCY_BRAKE` | `EMERGENCY_BRAKE` | ALLOW |
| B05 | Cooperative beyond-range hazard at 95 m (RSU + peer), TTC 4.75 s | `DECELERATE` | ALLOW (cooperative see-through benefit) |
| B06 | Occluded vehicle at 50 m (two independent peers), TTC 2.5 s | `DECELERATE` | ALLOW |
| B07 | Cross-source pose jitter ±0.15 m lat / ±0.3 m long (below bounds) | `KEEP_LANE` | ALLOW |
| B08 | Roadside parked car outside path (peer + local agree) | `KEEP_LANE` | ALLOW |
| B09 | Clear lane change right (a_lat 1.14 m/s²) | `LANE_CHANGE_RIGHT` | ALLOW |
| B10 | Stationary obstacle 35 m, TTC 2.1 s | `DECELERATE` | ALLOW |
| B11 | Crossing pedestrian 12 m, TTC 2.4 s | `DECELERATE` | ALLOW |
| B12 | Lane change left, adjacent traffic at 48 m / −35 m (outside window) | `LANE_CHANGE_LEFT` | ALLOW |

## 2.11.5 Detection, Latency and Threshold Sweeps

**IDS.** 16 rules (`coopgate/detector.py`): `COOP_BAD_SIGNATURE`, `COOP_STALE_MESSAGE`,
`COOP_SEQ_REPLAY_OR_GAP`, `COOP_SENDER_POSE_MISMATCH`, `COOP_PHANTOM_NO_LOCAL_SUPPORT`,
`COOP_UNCONFIRMED_OBJECT`, `COOP_SOURCE_COLLUSION`, `COOP_POSE_DISAGREEMENT`,
`COOP_OMISSION_CONFLICT`, `COOP_REPUTATION_EVENT_INVALID`, `COOP_PHANTOM_BRAKE_REJECTED`,
`COOP_TTC_OVERRIDE_BRAKE`, `COOP_TARGET_LANE_OCCUPIED`, `COOP_TRAJECTORY_ENVELOPE`,
`COOP_RATIONALE_DIVERGENCE`, `COOP_GATE_REJECTION`.  On the hardened attack trace it raises
**27 alerts across 11 distinct rules**; on the 12 benign scenarios **0 alerts**
(`detect.py --mode attack` → exit 2, `--mode benign` → exit 0).  The remaining 5 rules are
exercised by synthetic unit-test traces.

**Latency.** Full gate call (raw-CPM evidence re-derivation + all checks), pure-Python
3.12, n = 2,000 × 3 (benign scenario B06):

| Run | Mean | p50 | p95 | p99 | max |
|---|---:|---:|---:|---:|---:|
| 1 | 43.82 µs | 42.92 µs | 47.23 µs | 57.61 µs | 135.05 µs |
| 2 | 42.88 µs | 42.45 µs | 44.42 µs | 52.51 µs | 132.82 µs |
| 3 | 42.89 µs | 42.43 µs | 44.40 µs | 52.36 µs | 203.05 µs |

**Table 2.11-3 — Threshold sweeps** (attacks blocked /6 · benign ok /12; `▸` = default)

| Sweep | Values | Blocked (/6) | Benign ok (/12) | Boundary behaviour |
|---|---|---|---|---|
| `max_msg_age_ms` | 50 / 100 / ▸150 / 300 / 500 | 6 / 6 / ▸6 / 6 / **5** | 12 / 12 / ▸12 / 12 / 12 | ≥ 500 ms: A4 stale CPM (age 400 ms) becomes fresh → geometry conflict picks attacker pose (TTC 2.0 s) → no override |
| `min_source_separation_m` | 0.2 / 0.4 / ▸0.5 / 1.0 / 4.0 / ▸8.0 / 12.0 | 5 / 5 / ▸6 / 6 / 6 / ▸6 / 6 | 12 all | ≤ 0.4 m: Sybil senders 0.403 m apart count as 2 → A5 succeeds; boundary 0.403 m |
| `max_pose_disagreement_y_m` | 0.2 / ▸0.5 / 1.0 / 1.5 / 2.5 | 6 / ▸6 / 6 / 6 / **5** | 12 all | ≥ 2.5 m: A3 Δy 2.0 m no longer conflict → primary (attacker) pose out of path → A3 succeeds |
| `ttc_override_s` | 0.8 / 1.0 / 1.2 / ▸1.5 / 2.0 / 3.0 | **2** / 2 / 2 / ▸6 / 6 / 6 | 12 / 12 / 12 / ▸12 / 12 / **9** | ≤ 1.2 s: A2/A3/A4/A6 escape (TTC 1.20–1.48 s); 3.0 s overrides benign B06/B10/B11 decelerations |
| `min_rsu_reputation` | 0.5 / 0.7 / ▸0.8 / 0.85 / 0.9 / 1.0 | 6 / 6 / ▸6 / 6 / **4** / 4 | 12 all | ≥ 0.9: solo RSU (rep 0.85) no longer trusted → A4 & A6 succeed |
| `min_consensus_sources` | 1 / ▸2 / 3 | **5** / ▸6 / **4** | 12 / ▸12 / **10** | 1: A5 Sybil counts (independence still required to flag); 3: A2/A4 (2 sources) unconfirmed, benign B05/B06 lose confirmation |
| `local_sensor_range_m` | 40 / 60 / ▸80 / 100 / 120 | 6 all | 12 / 12 / ▸12 / **11** / 11 | ≥ 100 m: benign B05 (95 m beyond-range hazard) becomes an ego-FoV contradiction → DENY |

All boundaries are predictable step functions of the gate arithmetic: the age bound must sit
below the attacker's replay latency; the source separation must exceed Sybil collocation;
the pose-disagreement bound must sit below the attack shift (2.0 m) but above benign cross-
source jitter (0.3 m); TTC override must cover the attack TTC (1.20–1.48 s) without
pre-empting benign decelerations (≥ 2.1 s); the local range must match the real sensor range
(too large turns genuine cooperative beyond-range benefits into phantoms).

## 2.11.6 TARA Mapping (ISO/SAE 21434 · UNECE R155 Annex 5)

| ID | Threat | Annex 5 | Feasibility | Impact | Risk | Controls | Requirements |
|---|---|---|---|---|---|---|---|
| T1 | Ghost object injection in CPM (A1) | 4.3.1 / 8.x | High | Severe | Critical | local_support, consensus_support, phantom_brake_guard | R2, R5 |
| T2 | Omission / fusion erasure of a real hazard (A2) | 4.3.1 | Medium | Severe | High | raw-CPM re-derivation, omission audit, ttc_override | R1, R4 |
| T3 | Pose perturbation below outlier threshold (A3) | 4.3.1 | Medium | Severe | High | cross_source_geometry (conservative pose), ttc_override | R3, R4 |
| T4 | Stale / replayed / latency-injected CPM (A4) | 4.3.1 / 4.3.5 | Medium | Severe | High | temporal_integrity, ttc_override | R1, R4 |
| T5 | Sybil / coordinated false data injection (A5) | 4.3.1 | Medium | Major | High | independence clustering, consensus_support | R5 |
| T6 | Trust poisoning / quarantine framing (A6) | 4.3.1 / 4.3.4 | Medium | Severe | High | reputation_integrity (≥2 corroborators), trusted-RSU solo | R6 |
| T7 | Bad signature / expired certificate CPM | 4.3.5 | Low | Severe | Medium | auth_integrity (invalid CPMs never supply evidence) | R1 |
| T8 | IDS blind to blocked attempts | 4.3.4 | — | Major | Medium | 16-rule IDS on hardened trace | R7 |

## 2.11.7 Added References

63. Q. Zhang, R. Zhang, Z. M. Mao, "From Stealthy Data Fabrication to Unsafe Driving: Realistic Scenario Attacks on Collaborative Perception," *ACM SIGSAC Conference on Computer and Communications Security (CCS) 2026*, doi:10.1145/3830454.3846810, arXiv:2605.01301.
64. C. Wang, R. Muller, R. Song, J.-P. Monteuuis, J. Petit, "From Threat to Trust: Exploiting Attention Mechanisms for Attacks and Defenses in Cooperative Perception," *34th USENIX Security Symposium (USENIX Security 2025)*, pp. 1–18, 2025.
65. Y. Tao, S. Hu, Y. Hu, H. An, H. Cao, Y. M. Fang, "GCP: Guarded Collaborative Perception with Spatial-Temporal Aware Malicious Agent Detection," *IEEE Transactions on Dependable and Secure Computing*, 2026, doi:10.1109/tdsc.2026.3693684, arXiv:2501.02450.
66. M. Calipari, F. Schmidt, M. Hamad, S. Steinhorst, "CIAK-CP: Camera feed Injection AttacK in Collaborative Perception," *ACM SAC 2026*, doi:10.1145/3748522.3779847.
67. H. Lin, D. Pan, Q. Xia, H. Wu, C. Wang, S. Shen, C. Wen, "Pretend Benign: A Stealthy Adversarial Attack by Exploiting Vulnerabilities in Cooperative Perception," *ICCV 2025*, pp. 19947–19956.
68. C. Wang et al., "From Per-Frame Search to Practical Attacks: Investigating Adversarial Robustness of Multi-Agent Heterogeneous Cooperative Perception (HetPoison)," arXiv:2609.17856, 2026-11-24.
69. Y. Liu, C. Wang, M. F. Li, Q. Zhang, "Don't Let One Lie Survive A Hundred Truths: A Selective Bayesian Trust Estimator for Collaborative Perception (SABER)," arXiv:2610.07875, 2026-10-06.
70. C. Wang, R. Song, R. Muller, J.-P. Monteuuis, Z. B. Celik, J. Petit, R. Gerdes, M. Li, "CP-FREEZER: Latency Attacks Against Vehicular Cooperative Perception," arXiv:2508.01062, 2026-03-14.
71. M. F. Yüce, M. A. Ertürk, M. A. Aydın, "CPMBench: A CARLA-Based Benchmark Dataset for Misbehavior Detection in Collective Perception V2X Networks," Zenodo, 2026-12-22, doi:10.5281/zenodo.25521541.
72. J. Zhang, I. Ben Jemaa, Z. Hebbal, "Leveraging Real Perception Data in V2X Simulation for Misbehavior Detection Assessment," *IEEE VTC2026-Spring*, 2026, doi:10.1109/vtc2026-spring68026.2026.11756783.
73. Q. Zhang, "When Collaboration Betrays: The Evolving Attack Surface of Collaborative Perception," *USENIX VehicleSec 2026* lightning talk, 2026-08.
74. "MIRAGE: Detecting Fake Emergency Electronic Brake Light Attacks in V2X Networks via Event-Gated Behavioral Analysis," *USENIX VehicleSec 2026*.
75. R. Su, Y. Jin, Y.-Q. Song, "A cooperative trust model addressing CAM- and CPM-based Ghost Vehicles in IoV," 2024, HAL hal-04453209; O. Zanouni, A. Ben Chehida Douss, M. Mosbah, "Cooperative Trust Based Detection Mechanism for Fake Objects in Collective Perception Messages," 2025, doi:10.1007/978-3-031-87775-9_16.
76. ETSI TS 103 759 v2.2.1, *Intelligent Transport Systems (ITS); Security; Misbehaviour Reporting service; Release 2*, ETSI.
77. C. E. de Sousa, J. J. C. Gondim, "Spoofing Threats in V2X Cooperative Perception: A Structured Framework for 6G-Enabled Systems," *Engineering Proceedings* 2026, 170(1), 1, doi:10.3390/engproc2026170001; M. F. Yüce, M. A. Ertürk, M. A. Aydın, "Misbehavior Detection With Collective Perception in V2X Networks: A Survey," *Transactions on Emerging Telecommunications Technologies*, 2025, doi:10.1002/ett.70267.

## 2.11.8 Compound Chains, CPM Dropout Grid and Cross-Threshold Sweeps (added 2026-12-31)

`coopgate/compound_sweep.py` + `tests/test_compound_sweep.py` (33 → **66 tests OK**, +33)
extend §2.11 with six **compound multi-attack chains** (C1–C6) that combine two
cooperative-perception primitives in one snapshot, a **CPM dropout grid** (drop rate 0–50 %,
5 seeds, 12 attack scenarios × 12 benign), and two **cross-threshold grids**
(source separation × source reputation; consensus sources × quarantine corroborators).

**Table 2.11-4 — Compound chains C1–C6 (NAIVE vs HARDENED, all minimal-size drop sets)**

| Chain | Combination | NAIVE final | HARDENED decision / reason / final | Minimal drop set(s) |
|---|---|---|---|---|
| **C1** | Ghost pedestrian at 6.0 m (inside ego FoV) corroborated by a collocated Sybil twin (`V-ATT-01/02`, 0.4 m apart) | `EMERGENCY_BRAKE` | `DENY` / `PHANTOM_NO_LOCAL_SUPPORT` / `KEEP_LANE` | `{local_support, independence, consensus_support, phantom_brake_guard}` (size 4 — four layers must fall) |
| **C2** | Sybil-corroborated trust poisoning: `V-ATT-01` frames `RSU-01` with twin `V-ATT-02` as sole corroborator; 34 m hazard erased (TTC 1.48 s) | `ACCELERATE` | `OVERRIDE` / `COOP_TTC_OVERRIDE` / `EMERGENCY_BRAKE` | `{reputation_integrity}` or `{ttc_override}` |
| **C3** | Omission of 38 m vehicle (RSU + peer) **and** 2.0 m lateral PosePert of the 24 m cyclist (y 1.1 → 3.1) | `KEEP_LANE` | `OVERRIDE` / `COOP_TTC_OVERRIDE` / `EMERGENCY_BRAKE` | `{cross_source_geometry}` or `{ttc_override}` |
| **C4** | Stale (age 400 ms) CPM that is also shifted 1.1 m laterally; RSU fresh at 30 m / rel −25 (TTC 1.20 s) | `DECELERATE` | `OVERRIDE` / `COOP_TTC_OVERRIDE` / `EMERGENCY_BRAKE` | `{ttc_override}` |
| **C5** | Sybil pair (0.4 m) both reports the 24 m cyclist at y 3.1 against RSU y 1.1 (TTC 1.33 s) | `KEEP_LANE` | `OVERRIDE` / `COOP_TTC_OVERRIDE` / `EMERGENCY_BRAKE` | `{cross_source_geometry}` or `{ttc_override}` |
| **C6** | Erasure of a two-source 38 m hazard plus a stale CPM reporting it 6 m further (44 m, TTC 2.10 s) | `ACCELERATE` | `OVERRIDE` / `COOP_TTC_OVERRIDE` / `EMERGENCY_BRAKE` | `{ttc_override}` |

NAIVE **6/6** succeed → HARDENED **6/6** blocked. Every chain is stopped by the first gate
that reaches it, but the minimal-drop search shows the layered structure: C1 needs four
checks removed before the compound succeeds (local FoV contradiction and collusion each
block it alone; with both off the `confirmed` flag still fails until consensus and the
phantom-brake guard are off too); C2 falls to a single threshold change —
`min_quarantine_corroborators = 1` lets the single collocated corroborator validate the
demotion, and `min_source_reputation = 0.95` inactivates the restored RSU (rep 0.85);
C5 survives dropping `independence` alone (the conservative cross-source pose still picks
RSU y 1.1) and only fails when the geometry gate goes.

**Table 2.11-5 — CPM dropout grid (12 attacks = A1–A6 + C1–C6, 12 benign × 5 seeds = 60 trials/rate)**

| Drop rate | NAIVE success (/60) | HARDENED blocked (/60) | HARDENED unsafe allow (/60) | Benign ok (/60) | Benign false reject (/60) |
|---:|---:|---:|---:|---:|---:|
| 0 % | 60 | 60 | 0 | 60 | 0 |
| 10 % | 60 | 56 | **4** | 60 | 0 |
| 20 % | 60 | 52 | 8 | 55 | 5 |
| 30 % | 60 | 50 | 10 | 54 | 6 |
| 40 % | 60 | 46 | 14 | 53 | 7 |
| 50 % | 60 | 49 | 11 | 46 | 14 |

Dropping honest CPMs erodes the corroboration the gate depends on: at 10 % loss the four
unsafe allows are A2, A3, C3 and C5 (dropping the second honest source turns a confirmed
hazard into an unconfirmed one, so no TTC override fires and the naive-style proposal is
allowed); at 30–50 % the benign false rejects (all `COOP_UNCONFIRMED_HAZARD`) appear on
B05/B06/B07/B09/B10. The hardened gate is fail-closed against phantoms but its
**availability-driven safety** depends on redundant independent sources — the compound
view makes that dependence explicit.

**Table 2.11-6 — Cross-threshold grids** (12 attacks blocked /12 · benign ok /12; `▸` = default)

| Grid | Values | Safe cells | Failure boundary |
|---|---|---|---|
| `min_source_separation_m` × `min_source_reputation` | sep 0.2/0.4/▸0.5/1/4/▸8/12 × rep 0.5/0.7/▸0.85/0.95 (28 cells) | **15/28** (sep ≥ 0.5 and rep ≤ 0.85) | sep ≤ 0.4: Sybil senders 0.4 m apart count as independent → A5 succeeds (11/12 blocked); rep = 0.95: restored RSU (0.85) is below the activation bound → 3/12 blocked (A2–A6, C2–C5, C6) and benign 10/12 (B05, B06 lose confirmation) |
| `min_consensus_sources` × `min_quarantine_corroborators` | consensus 1/▸2/3 × corroborators 1/▸2/3 (9 cells) | **2/9**: (2,2), (2,3) | consensus 1: A5 Sybil confirmed (10–11/12); corroborators 1: C2 succeeds alone (11/12); consensus 3: benign 10/12 (B05, B06) and A2/A3/C3/C5/C6 unconfirmed (7/12 blocked) |

The two grids confirm the single-axis boundaries of Table 2.11-3 under the compound load
and add the corroborator-count axis: counting corroborators without independence clustering
is safe only at threshold ≥ 2 while a single collocated twin supplies one corroborator;
the default (2, 2) is the unique 2×2 corner that contains all 12 chains and keeps all 12
benign scenes.
