# §6 Stateful Red Teaming of Automotive OTA Update Pipelines (Uptane 2.1.0 · UNECE R156)

> Added `2027-01-02` from `labs/2027-01-02-ota-uptane-pipeline-redteam/`
> (`86 tests OK`, 6 scenarios / 10 probes: VULNERABLE **10/10** succeed → HARDENED **10/10**
> blocked, benign **6/6** · stateful fuzzer **6/6 in 7 probes** vs blind random **2.20/6** over
> 10 seeds × 600 probes · **22-rule IDS** (35 alerts / 16 rules vulnerable; 10 / 10 hardened;
> 0 benign) · **9 sweeps / 124 rows** + 10-probe check ablation · full hardened update
> verification mean **168.0 µs** (4 KiB) / **201.4 µs** (64 KiB) on a pure-Python host reference).

## 6.1 Motivation and Real-World Threat Basis

Over-the-air (OTA) updating is the only practical way to patch the 100+ ECUs and roughly
100 million lines of code in a modern software-defined vehicle. **Uptane 2.1.0** is the
automotive adaptation of TUF and the de-facto reference architecture: an **offline Image
repository** holds firmware and signed metadata for every ECU, an **online Director
repository** produces per-vehicle Targets metadata on demand, a **Timeserver** supplies
trusted time, a **Primary ECU** performs full verification, and **Secondary ECUs** perform
partial verification. Its security claim is *compromise resilience*: an attacker who
compromises the Director (or an Image repository, or a Primary, or a Secondary — never
both repositories) must still not achieve arbitrary software installation, rollback,
mix-and-match, freeze, endless data, or hardware-identity confusion (§4.2–4.3 of the
standard).

The 2025–2026 record shows this boundary is still crossed at implementation and
configuration edges:

- **SWUpdate CVE-2025-41259** (SBA-ADV-20251206-01, 2026-06-03) — TOCTOU race lets an
  unprivileged local user swap a script inside a signed update package; CVSS 4.0 7.3.
- **SWUpdate CVE-2026-109399** (2026-10-12) — CMS chain building trusts certificates
  embedded in the SignedData, so a holder of a sibling intermediate key can sign updates;
  CVSS 4.0 9.2.
- **RAUC CVE-2026-34155** (GHSA-6hj7-q844-m2hx, 2026-03-31) — plain bundles > 2 GiB
  integer overflow → the signature covers only the first bytes.
- **SWUpdate CVE-2026-28525** (2026-04-23) — unauthenticated multipart upload parser DoS.
- **SwRI/UMTRI Uptane reference implementation penetration test (2018)** — test 14
  (mix-and-match) was not installed, but the Secondary deleted its trusted metadata after
  rejecting the attack and entered a **permanent functional freeze**.
- **Mahmood, Nguyen & Shaikh (Veh. Comm. 2022)** — model-based security testing of the
  Uptane reference implementation: rollback, mix-and-match and endless data were defended,
  but **DoS and eavesdropping** remained residual vulnerabilities.
- **Kirk et al. (JLAMP 2022)** — mutation-based formal testing of the Uptane model: removing
  the time check at each metadata role produces a freeze-vulnerable mutant, which the
  implementation correctly rejected.
- **Hagen et al. (Computers & Security 2025, arXiv:2511.15479)** — ProVerif formal verification
  of the UniSUF framework (confidentiality, integrity, authenticity, freshness, order, liveness).
- **Boureanu et al. (IEEE SMC 2023)** — formal verification of Uptane 2.0: compromise of a
  Primary or Secondary breaks network-wide authentication because ECUs share keys.
- **Seo et al. (NDSS VehicleSec 2023; IEEE Access 2024; JKIISC 2022)** — UNECE R156 SUMS threat
  modelling (1,007 threats → 49 attack-tree leaves → 46 security requirements), formally
  verified SUMS architecture and generated code.

**Gap.** These works either verify the *model*, test the *reference implementation* with
pre-defined abstract test cases, or study a *single* surface (a CVE). None provides an
executable, **stateful red-team campaign** that drives a single ECU across the Uptane
verification pipeline — reading the Vehicle Version Manifest as feedback, sequencing
compromised-Director, mix-and-match, rollback, freeze, endless-data and Secondary
identity-confusion probes — together with a fail-closed reference receiver, per-check
ablation, and an OTA-specific IDS evaluated on both legacy and hardened traces.

---

## 6.2 Prior Work Comparison

### Table 6-1 — Prior work vs. this section (`otaredteam`)

| Work | Venue / date | Model / implementation | Stateful red-team campaign | Full Uptane pipeline (Primary + Secondary, 2 repos, 4 roles) | Fail-closed reference + ablation | OTA IDS |
|---|---|---|---|---|---|---|
| Uptane 2.1.0 Standard | 2022 | Spec (threat model §4, full verification §5.4.4) | — | ✔ (normative) | — | — |
| SwRI/UMTRI penetration test | 2018 | Reference impl. (physical test) | Predefined test cases | Primary + Secondary | Partial | — |
| Mahmood et al., Veh. Comm. | 2022 | Reference impl. | STRIDE attack trees + MBST | Primary | — | — |
| Kirk et al., JLAMP | 2022 | Formal model mutation testing | Mutants (freeze) | Primary | — | — |
| Boureanu et al., IEEE SMC | 2023 | Formal verification (Uptane 2.0) | — | Both | — | — |
| Seo et al., VehicleSec / IEEE Access | 2023 / 2024 | SUMS threat model + Event-B | — | SUMS architecture | Formal proof | — |
| Hagen et al., Comput. & Security | 2025 | ProVerif (UniSUF) | — | Unified update | Formal proof | — |
| SWUpdate / RAUC CVEs | 2025–2026 | Implementation flaws | Single surface | Updater client | Patch | — |
| **This section (`otaredteam`)** | **2027-01-02** | **Offline executable simulator** | **✔ manifest-aware, 6/6 in 7 probes vs 2.20/6 random** | **✔ Primary + Secondary, Director + Image, Root/Timestamp/Snapshot/Targets** | **✔ 12 checks, 10-probe ablation** | **✔ 22 rules (35/16, 10/10, 0 benign)** |

*Venue priority note:* the closest *top-4 security venue* anchors are USENIX Security 2021
(CANOX/Scan-Then-Strike — methodology cousin, not OTA) and NDSS VehicleSec 2023 (SUMS);
automotive-security venue anchors are ESCAR Europe (Strandberg et al., UniSUF 2021),
AutoSec and IEEE VNC. The Uptane-specific empirical work sits in Veh. Comm. 2022,
JLAMP 2022 and Computers & Security 2025.

---

## 6.3 Threat Model and Requirements

Attacker capabilities follow Uptane 2.1.0 §4.2 exactly:

- **MITM** outside the vehicle (vehicle ↔ repository) or inside (between Primary and Secondary).
- **Compromise of the Director repository** (online keys) *or* the **Image repository**
  (offline keys), but not both.
- **Compromise of a Primary ECU** *or* a **Secondary ECU**, but not both.
- **No repository keys** in the blind baseline; the stateful red teamer models a Director
  compromise capability for A1/A3a and replay of captured signed artifacts otherwise.

### Table 6-2 — Security requirements (UNECE R155 Annex 5 / R156 / ISO/SAE 21434)

| Req. | Requirement | Uptane clause | Hardened check(s) | Probe(s) |
|---|---|---|---|---|
| R1 | Director alone cannot install firmware not signed by offline Image keys | §4.2, §5.4.4.2 step 10–12 | `cross_repo_match` | A1 |
| R2 | Metadata chain must be internally consistent across epochs | §5.4.4.5–6 | `snapshot_consistency` | A2 |
| R3 | Older metadata or image release counter cannot be installed | §4.3.3, DEPLOY §6.1 | `metadata_monotonic`, `release_rollback_floor` | A3a, A3b |
| R4 | Expired metadata or rolled-back time cannot be accepted | §4.3.2, §5.4.4.4–5 | `freshness_expiry`, `timeserver_binding` | A4a, A4b |
| R5 | Download bytes bounded (declared length + stream length + storage) | §4.3.3 endless data | `download_cap` | A5a, A5b |
| R6 | Secondary pins hardware id and hardware type | §5.4.4.2 custom metadata | `hardware_binding` | A6a, A6b |
| R7 | Signatures are threshold over distinct authorised keys | §5.2 PKI roles | `signature_threshold` | sweep |
| R8 | Root of trust pinned; rotation dual-signed | §5.2.1 Root | `root_pin_rotation` | sweep / benign B6 |
| R9 | Install is atomic with health rollback; active slot never overwritten | DEPLOY (A/B) | `atomic_ab` | benign B3 |
| R10 | Every rejected or accepted-malicious update is visible to an IDS | R155 7.3.4 / Annex 5 | 22-rule IDS | all probes |

---

## 6.4 Stateful Red-Teaming Methodology

1. **Fingerprint.** Probe 1 reads the ECU's Vehicle Version Manifest state: `hw_id`,
   `hw_type`, installed release, trusted Root/Timestamp/Snapshot/Targets versions for both
   repositories and the Image Targets threshold.
2. **Campaign.** Against one stateful ECU the fuzzer walks A1 → A6; after each probe it
   inspects the verification result (shadow violations). If the surface is still unproven it
   attempts the next variant (e.g. A1 hash-mismatch variant, A3b metadata replay, A4b clock
   rollback, A5b unbounded stream, A6b hw-id mismatch); once proven it moves on.
3. **Attribution.** Every attempt evaluates all 12 hardened checks in shadow mode, so an
   update accepted by the legacy profile records the exact set of checks it violated
   (`UpdateResult.violations`, ordered). The first violated check mapped to a surface yields
   the vulnerability attribution; endless-data is attributed only on real harm (storage
   exhaustion or an installed image above the 4 MiB cap).
4. **Blind baseline.** The random fuzzer performs independent single probes on fresh baseline
   ECUs with no keys and no state: signature/field corruption, byte-flipped/truncated
   streams, log-uniform unbounded streams (1 KiB–64 MiB), archived-cycle replays (cycles
   1–25) and random metadata splices across archived cycles.

---

## 6.5 Benchmark Results (`labs/2027-01-02-ota-uptane-pipeline-redteam/`)

### Table 6-3 — Stateful vs. blind random fuzzer

| Metric | StatefulOtaRedTeamFuzzer | RandomOtaFuzzer |
|---|---|---|
| Probes (VULNERABLE) | **7** | 600 / seed |
| Vulnerabilities found (VULNERABLE) | **6 / 6** (probes #2–#7) | **2.20 / 6** mean over 10 seeds |
| Per-seed finds (10 seeds) | 6, 6, 6, 6, 6, 6, 6, 6, 6, 6 | `[1, 2, 2, 4, 1, 3, 3, 2, 2, 2]` |
| Per-vuln hit rate (of 10 seeds) | V1–V6: 10/10 each | V1 2/10 · V2 4/10 · V3 10/10 · V4 0/10 · V5 6/10 · V6 0/10 |
| Probes (HARDENED) | 13 (12 blocked, 0 accepted) | 600 (0 found) |
| Vulnerabilities found (HARDENED) | **0 / 6** | **0 / 6** |

Discovery curve (mean over 10 seeds, VULNERABLE): 25 probes 0.70 → 50 1.00 → 100 1.20 →
200 1.50 → 400 1.70 → 600 **2.20 / 6**. The stateful campaign reaches 6/6 at probe 7;
blind mutation reliably re-finds only rollback (V3, any captured old cycle is a valid
replay) and sometimes heterogeneous-size DoS (V5), and never constructs expired metadata
(V4) or hardware-confused manifests (V6).

### Table 6-4 — Per-probe outcomes (VULNERABLE vs. HARDENED, 6 scenarios / 10 probes)

| Probe | Surface | VULNERABLE | Violated check(s) | HARDENED reason | Hardened bytes read |
|---|---|---|---|---|---|
| A1 | arbitrary software (compromised Director) | installs 8 KiB attacker image | `cross_repo_match` | `DIRECTOR_IMAGE_TARGET_MISSING` | 0 |
| A2 | mix-and-match (incompatible 2027.08 bundle) | installs `2027.08-INCOMPATIBLE` | `snapshot_consistency` | `TARGETS_REF_MISMATCH` | 0 |
| A3a | rollback via compromised Director | downgrades to release 2 | `release_rollback_floor` | `RELEASE_COUNTER_ROLLBACK` | 0 |
| A3b | metadata replay (cycle 2 → cycle 3 ECU) | downgrades to release 2 | `metadata_monotonic`, `snapshot_consistency`, `release_rollback_floor` | `TIMESTAMP_ROLLBACK` | 0 |
| A4a | freeze (expired 30 d) | installs stale bundle | `freshness_expiry` | `TIMESTAMP_EXPIRED` | 0 |
| A4b | freeze (unsigned time −60 d) | installs stale bundle | `timeserver_binding` | `TIMESERVER_REJECTED` | 0 |
| A5a | endless data (signed 6 MiB > 4 MiB cap) | installs 6,291,456 B image | `download_cap` | `IMAGE_OVERSIZE` | 4,194,304 |
| A5b | endless data (64 KiB entry, 20 MiB stream) | `STORAGE_EXHAUSTED` at 20 MiB | `download_cap` | `STREAM_CAP_EXCEEDED` | 65,536 |
| A6a | Secondary hw-type confusion (`GATEWAY` → BRAKE-02) | installs foreign type | `hardware_binding` (`HW_TYPE_MISMATCH`) | `HW_TYPE_MISMATCH` | 0 |
| A6b | Secondary hw-id spoofing (`BRAKE-99`) | installs foreign id | `hardware_binding` (`HW_ID_MISMATCH`) | `HW_ID_MISMATCH` | 0 |

**VULNERABLE 10/10 succeed → HARDENED 10/10 blocked.** Benign **B1–B6 6/6** pass on
HARDENED with zero violations (legitimate update, sequential 4→5→6, A/B health rollback
`HEALTH_ROLLED_BACK` release stays 3, +60 s signed time, equal release counter re-install,
dual-signed root rotation v1→v2).

### Table 6-5 — 22-rule OTA IDS (`detect.py`)

| Trace | Events | Alerts | Rules fired | Exit code |
|---|---|---|---|---|
| VULNERABLE (A1–A6) | 53 | **35** | **16 / 22** | 2 |
| HARDENED (same probes) | 20 | **10** | **10 / 22** | 2 |
| BENIGN (B1–B6) | 18 | **0** | 0 | 0 |

Rules exercised only by synthetic events in unit tests (6): `OTA_IMAGE_DIGEST_MISMATCH`,
`OTA_ROOT_ANCHOR_MISMATCH`, `OTA_ROOT_ROTATION_INCOMPLETE`, `OTA_ROOT_VERSION_ROLLBACK`,
`OTA_SIGNATURE_SHORTFALL`, `OTA_SNAPSHOT_REF_MISMATCH` → **22/22 rule union**. The
hardened trace still raises 10 alerts because blocked attempts are security telemetry
(R155 7.3.4).

### Table 6-6 — Hardened verification latency (pure-Python host reference)

| Benchmark | n | mean µs | p50 µs | p95 µs | p99 µs |
|---|---|---|---|---|---|
| Full HARDENED update, 4 KiB image | 360 | **167.99** | 166.81 | 175.55 | 179.86 |
| Full HARDENED update, 64 KiB image | 360 | **201.40** | 200.84 | 213.49 | 225.66 |
| Metadata-only HARDENED verification | 360 | **121.50** | 120.82 | 127.98 | 137.85 |
| Timeserver signature verify | 4,000 | **3.51** | 3.48 | 3.64 | 3.75 |

SHA-256 over the image body: 4 KiB 2.41 µs (1,621 MB/s) · 64 KiB 31.48 µs (1,985 MB/s) ·
1 MiB 497.88 µs (2,009 MB/s) · 4 MiB 1,926.09 µs (2,077 MB/s). The metadata path is
constant at ≈ 122 µs (8 role chains × signature checks + canonical JSON); beyond ~64 KiB
the hash phase dominates on a host CPU, and on an automotive MCU it would dominate by
roughly two orders of magnitude — consistent with the §6 secure-boot findings.

---

## 6.6 Parameter Sweeps and Check Ablation

### Table 6-7 — Sweep summary (9 sweeps / 124 rows)

| Sweep | Rows | HARDENED boundary | VULNERABLE |
|---|---|---|---|
| `version_replay` | 12 | rejects replay distance d = 1..4 (`TIMESTAMP_ROLLBACK`); accepts d = −1 (newer) and d = 0 (same) | accepts cycles 1–4 onto a cycle-5 ECU (release 5 → 1..4) |
| `expiry_age` | 20 | rejects expiry offset ≤ 0 days (`TIMESTAMP_EXPIRED`), accepts ≥ +1 day | accepts all offsets including −90 days |
| `release_delta` | 18 | rejects delta −5..−1 (`RELEASE_COUNTER_ROLLBACK`), accepts 0..+3 | accepts all |
| `signature_count` | 6 | threshold 2: rejects 0 and 1 valid Image-Targets sigs, accepts 2 | 0 rejected; 1 accepted with `signature_threshold` violation; 2 accepted |
| `timeserver_skew` | 20 | accepts −300 s, rejects −301 s; accepts +604,800 s, rejects +604,801 s | signed time not verified; −60 d rollback accepted |
| `download_cap` | 14 | accepts 4,096 KiB, rejects 4,097 KiB+ (`IMAGE_OVERSIZE`) | installs up to 16,777,216 B |
| `endless_extra` | 18 | rejects any extra > 0 at `STREAM_CAP_EXCEEDED`, bytes_read 65,536 B | fills 16 MiB (extra 16,320 KiB accepted); `STORAGE_EXHAUSTED` at 20,480 / 32,768 / 65,536 KiB extra (21,037,056 / 33,619,968 / 67,108,864 B read) |
| `cross_match_matrix` | 12 | accepts `match` only; rejects 5 mismatch types at `cross_repo_match` | accepts all 5 mismatches |
| `health_fallback` | 4 | health fail → `HEALTH_ROLLED_BACK`, slot unchanged, release 3 | `HEALTH_FAIL_NO_ROLLBACK`, `rolled_back=False` |

### Table 6-8 — Hardened check ablation (minimal drop set per probe)

| Probe | Minimal drop set | Checks to drop |
|---|---|---|
| A1 | `cross_repo_match` | 1 |
| A2 | `snapshot_consistency` | 1 |
| A3a | `release_rollback_floor` | 1 |
| A3b | `metadata_monotonic` + `snapshot_consistency` + `release_rollback_floor` | **3 (layered)** |
| A4a | `freshness_expiry` | 1 |
| A4b | `timeserver_binding` | 1 |
| A5a / A5b | `download_cap` | 1 |
| A6a / A6b | `hardware_binding` | 1 |

Nine of ten probes are blocked by exactly one check (singleton drop set); A3b is blocked
by three independent layers (metadata monotonicity, snapshot-targets linkage and the
release-counter floor), so no two-check removal lets a cycle-2 replay through.

---

## 6.7 TARA Mapping (ISO/SAE 21434 · UNECE R155 / R156)

| ID | Asset | Threat | Feasibility (legacy) | Impact | Hardened control | R155 / R156 |
|---|---|---|---|---|---|---|
| T-01 | ECU firmware | Director compromise → arbitrary software (A1) | High | Critical | Director↔Image cross-match, offline 2-of-2 Image Targets | R155 7.3.2 · R156 7.2.2 |
| T-02 | Software baseline | Mix-and-match incompatible bundle (A2) | Medium | High | Timestamp→Snapshot→Targets hash chain; monotonic per-role versions | R156 RxSWIN |
| T-03 | ECU firmware | Rollback / replay (A3a/A3b) | Medium | High | Metadata version monotonic + release-counter floor | R156 7.2.3 |
| T-04 | ECU availability | Freeze / clock rollback (A4a/A4b) | Medium | Medium | Signed monotonic timeserver; expiry on every role | R156 7.2.2 |
| T-05 | ECU storage | Endless data / oversized image (A5a/A5b) | High | High | 4 MiB declared cap, exact stream stop, 16 MiB storage guard | R155 7.3.3 |
| T-06 | Secondary ECU | Hardware-id/type confusion (A6a/A6b) | Medium | Critical | `hw_id` + `hw_type` pinning (Primary + Secondary) | R155 7.3.2 |
| T-07 | Boot slot | Trial image bricks slot | Low | High | Atomic A/B stage-then-swap + health rollback | R156 7.2.4 |
| T-08 | Root of trust | Rogue Root / incomplete rotation | Low | Critical | Root pin hash; dual-signed rotation; equivocation check | R155 7.3.1 |
| T-09 | Signature policy | Threshold downgrade 2-of-2 → 1-of-2 | Medium | High | Threshold over distinct authorised key IDs | R155 7.3.2 |
| T-10 | Telemetry | Undetected OTA attack | High | High | 22-rule IDS (35 alerts / 16 rules legacy trace, 0 benign) | R155 7.3.4 |

---

## 6.8 Discussion, Limitations and Reproducibility

- **Signature stand-in.** Metadata signatures are HMAC-SHA256 tags bound to key IDs, not
  asymmetric signatures; per-role key sets, thresholds over distinct keys, root pinning and
  dual-signed rotation are modelled exactly, but the lab does not claim Ed25519-level
  security. The design is agnostic to the signature algorithm.
- **Timing.** Latency figures are a pure-Python host reference for the verification logic,
  not ECU MCU timing; hashing is real SHA-256 (host, ~2 GB/s). The model exposes the
  relative cost of metadata verification (≈ 122 µs) versus image hashing (≈ 0.5 µs/KiB).
- **Byte-stream DS.** Endless-data streams are virtual repeating-pattern `ByteStream`s;
  hashing touches only the bytes a verifier actually reads, so a 64 MiB stream is simulated
  without allocating it. Legacy "storage exhaustion" is a bounded arithmetic model of a
  16 MiB store, not a real filesystem.
- **Attack surface selection.** Six surfaces were chosen to map one-to-one onto Uptane's
  §4.3 threat catalogue; partial-bundle installation (blocking one ECU's sub-update) and
  slow-retrieval timing attacks are noted as future probes.
- **Reproducibility.** Everything is deterministic (fixed clock `NOW = 1,798,891,200`,
  fixed key derivation, seeded fuzzer). `python3 -m unittest discover -s tests -v`
  → **86 tests OK**; `python3 run_lab.py` reproduces all tables above; `python3 detect.py
  {attack,hardened,benign}` exits 2/2/0.

---

## 6.9 Key References

1. Uptane — *Uptane Standard for Design and Implementation 2.1.0* (2022), §4 Threat Model, §5.4.4 Full Verification.
2. Uptane — *Uptane Deployment Best Practices 2.1.0*, §6.1 Rolling back software (metadata versions + release counter).
3. SwRI / UMTRI — *Vulnerability Assessment of the Uptane Reference Implementation* (2018), test 14 mix-and-match → functional freeze.
4. S. Mahmood, H. N. Nguyen, S. A. Shaikh — *Systematic threat assessment and security testing of automotive over-the-air (OTA) updates*, Vehicular Communications 35 (2022), doi:10.1016/j.vehcom.2022.100468.
5. R. Kirk, H. N. Nguyen, J. W. Bryans, S. A. Shaikh, C. E. Wartnaby — *A formal framework for security testing of automotive over-the-air update systems*, J. Logical and Algebraic Methods in Programming (2022), doi:10.1016/j.jlamp.2022.100812.
6. M. S. Hagen, E. Lundqvist, A. Phu, Y. Wang, K. Strandberg — *Towards a Formal Verification of Secure Vehicle Software Updates* (UniSUF), Computers & Security (2025), arXiv:2511.15479.
7. I. Boureanu et al. — *Formally Verifying the Security and Privacy of an Adopted Standard for Software-Update in Cars: Verifying Uptane 2.0*, IEEE SMC 2023, doi:10.1109/SMC53992.2023.10394216.
8. J. Seo, J. Kwak, S. Kim — *Formally Verified Software Update Management System in Automotive*, NDSS VehicleSec 2023; *Development for High-Assurance SUMS Complying With UN R156*, IEEE Access 2024, doi:10.1109/ACCESS.2024.3426591.
9. J. Seo, J. Kwak, P. Hong, K. Cho, S. Kim — *A Study on Security Evaluation for Secure Software Update Management System in Automotive*, JKIISC 2022.
10. V. Iyieke et al. — *An adaptable security-by-design approach for ensuring a secure OTA update in modern vehicles*, Computers & Security (2024), doi:10.1016/j.cose.2024.104268.
11. K. Strandberg, U. Arnljung, T. Olovsson et al. — *Secure Vehicle Software Updates: Requirements for a Reference Architecture* / UniSUF, ESCAR Europe 2021.
12. V. Visalom et al. — *A Practical Evaluation of OTA-Community-Edition Cybersecurity Posture*, CSCS 2025, doi:10.1109/CSCS66924.2025.00065.
13. UNECE Regulation No. 156 (Software Update Management System / RxSWIN); UNECE Regulation No. 155, Annex 5; ISO/SAE 21434:2021.
14. NVD / SBA Research — CVE-2025-41259 (SBA-ADV-20251206-01), CVE-2026-109399, CVE-2026-28525 (SWUpdate); CVE-2020-25860, CVE-2026-34155 (RAUC, GHSA-6hj7-q844-m2hx).
15. Espressif — *Bootloader TOCTOU Vulnerability in Anti-rollback Scheme*, GHSA-22x6-3756-pfp8 (2024).
16. S. Serag et al. — *CANOX: Scan-Then-Strike*, USENIX Security 2021 (methodology anchor: staged stateful red teaming).
