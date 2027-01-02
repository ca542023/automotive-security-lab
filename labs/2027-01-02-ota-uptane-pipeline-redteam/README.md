# Stateful Red Teaming of Automotive OTA Update Pipelines (Uptane 2.1.0) — 2027-01-02

**Track 3 — Automated Red Teaming · Lab**
Offline, standard-library-only simulation of an **Uptane-style OTA update pipeline** with a
Primary ECU (full verification), Secondary ECU (partial verification), a **Director**
repository, an **Image** repository, a signed monotonic **Timeserver**, and four metadata
roles per repository (**Root, Timestamp, Snapshot, Targets**). Six realistic attack surfaces
are exercised against a **VULNERABLE (legacy)** profile and a **HARDENED (fail-closed)**
profile, with a stateful red-team fuzzer, a blind random baseline fuzzer, a 22-rule IDS,
parameter sweeps, check-ablation analysis and pure-Python latency benchmarks.

> **Scope / responsible use:** education, research and defensive engineering only. Nothing
> here targets a real vehicle, a real OEM repository or third-party property. All keys,
> metadata and firmware are deterministic synthetic artifacts.
>
> **Signature note:** metadata signatures are key-id-bound **HMAC-SHA256 tags** (a symmetric
> stand-in for offline Ed25519 keys, so the lab needs no third-party crypto). Per-role key
> sets, thresholds over distinct key IDs, root pinning and dual-signed root rotation are
> modelled exactly; real deployments use asymmetric signatures.

---

## 1. Background

Modern vehicles receive software over the air through a two-repository architecture
standardised by **Uptane 2.1.0**:

| Entity | Role | Key custody |
|---|---|---|
| **Image repository** | Stores firmware images + signed metadata for all ECUs; identical for every vehicle | **Offline** keys (root, targets threshold e.g. 2-of-N) |
| **Director repository** | Per-vehicle inventory + on-demand Targets metadata telling each ECU what to install | **Online** keys (root, timestamp, snapshot, targets) |
| **Timeserver** | Trusted current time (ECUs may have no clock) | Signed time service |
| **Primary ECU** | Downloads and performs **full verification** on behalf of the vehicle, then forwards to Secondaries | Provisioned root pins (both repos) |
| **Secondary ECU** | Performs **partial verification** of the manifest relevant to itself | Provisioned Director root pins + hardware identity |

The core design principle is **compromise resilience**: an attacker who compromises the
Director repository alone must not be able to push arbitrary firmware, because every image
must also be signed by the offline Image repository and the two Targets files must
cross-match. Uptane defines attacker goals in increasing severity — read updates, deny
installation, interfere with ECU functionality, control the ECU/vehicle — and the specific
threats modelled here: **arbitrary software, rollback, mix-and-match, freeze, endless data**
and hardware-identity confusion toward a Secondary ECU.

Recent implementation-era findings motivate the lab:

- **SWUpdate CVE-2025-41259** — TOCTOU race lets a local user swap a script inside a signed
  update before installation.
- **SWUpdate CVE-2026-109399** — embedded intermediate certificates trusted while building
  the CMS chain → sibling-key signature bypass.
- **RAUC CVE-2026-34155** — plain bundles > 2 GiB integer overflow → signature covers only
  the first bytes.
- **SWUpdate CVE-2026-28525** — multipart upload parser DoS.
- **SwRI/UMTRI (2018)** penetration test of the Uptane reference implementation — mix-and-match
  metadata deletion left the Secondary in a permanent functional freeze.
- **Mahmood et al. (Veh. Comm. 2022)** — systematic Uptane threat testing: reference
  implementation remained vulnerable to DoS and eavesdropping.
- **Kirk et al. (JLAMP 2022)** — mutation-based formal testing of the Uptane freeze model.
- **Hagen et al. (Computers & Security 2025)** — ProVerif formal verification of UniSUF.
- **Boureanu et al. (IEEE SMC 2023)** — formal verification of Uptane 2.0.
- **Seo et al. (NDSS VehicleSec 2023; IEEE Access 2024)** — UNECE R156 SUMS threat model and
  formally verified SUMS architecture.

---

## 2. Simulated pipeline

```
           ┌───────────────┐     ┌───────────────┐     ┌──────────────┐
           │   Director    │     │     Image     │     │  Timeserver  │
           │ Root/Ts/Snap/ │     │ Root/Ts/Snap/ │     │ signed time  │
           │ Targets (1-of)│     │ Targets (2-of)│     │  (+skew)     │
           └───────┬───────┘     └───────┬───────┘     └──────┬───────┘
                   │  metadata+streams   │                    │
                   ▼                     ▼                    ▼
        ┌──────────────────────────────────────────────────────────────┐
        │  PRIMARY ECU  (full verification: 12 checks)                 │
        │  root pin ─ ts ─ snap ─ targets ─ cross-match ─ hw ─ release │
        │  ─ download cap ─ digest ─ atomic A/B stage → swap → health  │
        └──────────────────────────┬───────────────────────────────────┘
                                   │ signed Director manifest (partial verification)
                                   ▼
        ┌──────────────────────────────────────────────────────────────┐
        │  SECONDARY ECU (hardware id/type pin, release floor, cap,    │
        │  digest, A/B)                                                │
        └──────────────────────────────────────────────────────────────┘
```

Each repository publishes `Root → Timestamp → Snapshot → Targets` metadata where every file
reference carries `(filename, version, length, sha256)` over the whole signed metadata file.
Cycles 1–3 are preloaded so the baseline ECU trusts cycle 3 and has release 3 installed.
`Root` v1 is **pinned** at provisioning; a `Root` v2 requires signatures from **both** the
old and new root keys (dual-signed rotation).

### Hardened verification checks (12)

| # | Check | Enforces |
|---|---|---|
| 1 | `timeserver_binding` | timeserver signature valid; time ≥ last_time − 300 s and ≤ +7 d |
| 2 | `signature_threshold` | per-role threshold over **distinct** authorised key IDs (Image Targets k = 2) |
| 3 | `root_pin_rotation` | Root v1 matches provisioned pin; same version must be identical; rotation dual-signed |
| 4 | `freshness_expiry` | every role's `expires > verified_now` |
| 5 | `metadata_monotonic` | Root/Timestamp/Snapshot/Targets version ≥ trusted version per repository |
| 6 | `snapshot_consistency` | Timestamp↔Snapshot hash/version link, Snapshot↔Targets link, no role drop / targets downgrade |
| 7 | `cross_repo_match` | Director Targets entry == Image Targets entry (filename, length, sha256, custom) |
| 8 | `release_rollback_floor` | `release_counter ≥ installed_release` (even under Director compromise) |
| 9 | `hardware_binding` | `custom.hw_id == ECU hw_id` and `custom.hw_type == ECU hw_type` (Primary + Secondary) |
| 10 | `download_cap` | declared length ≤ 4 MiB; stream length must equal declared (stop endless data) |
| 11 | `image_digest` | sha256(downloaded prefix) == Targets digest — enforced on **both** profiles |
| 12 | `atomic_ab` | stage into inactive slot, health-check, revert on failure (never overwrite active slot) |

### VULNERABLE (legacy) profile

Enforces only `image_digest` and ≥ 1 signature. It trusts the keys carried inside the
presented Root (no pinning), threshold 1 (accepts 1-of-2 Image Targets), ignores expiry and
timeserver signatures, accepts older metadata and older release counters, does not compare
Director and Image Targets, does not pin hardware identity, streams unbounded data into a
16 MiB store, and overwrites the active slot in place without rollback.

All checks are still **evaluated in shadow mode** on the legacy profile, so an accepted
malicious update records exactly which hardened checks it violated
(`UpdateResult.violations`) — used for fuzzer attribution and IDS telemetry.

---

## 3. Attack vectors (6 scenarios / 10 probes)

| Probe | Attack | Mechanism | VULNERABLE result | HARDENED rejection |
|---|---|---|---|---|
| **A1** | Arbitrary software (compromised Director) | Fresh Director cycle-4 targets name `ecu-brake-evil.img` (8 KiB) absent from Image repo | installs attacker firmware (viol. `cross_repo_match`) | `DIRECTOR_IMAGE_TARGET_MISSING` (`cross_repo_match`) |
| **A2** | Mix-and-match | Image Targets v4 spliced onto cycle-3 Image Timestamp/Snapshot → installs incompatible `2027.08-INCOMPATIBLE` bundle | installs `2027.08-INCOMPATIBLE` (viol. `snapshot_consistency`) | `TARGETS_REF_MISMATCH` (`snapshot_consistency`) |
| **A3a** | Rollback via Director | Compromised Director cycle-4 targets point at obsolete release-2 image still in Image repo | downgrades to release 2 (viol. `release_rollback_floor`) | `RELEASE_COUNTER_ROLLBACK` (`release_rollback_floor`) |
| **A3b** | Metadata replay | Captured, unexpired cycle-2 Director+Image metadata replayed to cycle-3 ECU | downgrades to release 2 (viol. `metadata_monotonic`, `snapshot_consistency`, `release_rollback_floor`) | `TIMESTAMP_ROLLBACK` (`metadata_monotonic`) |
| **A4a** | Freeze (expired) | Cycle-4 metadata expired 30 days ago at honest timeserver time | installs stale bundle (viol. `freshness_expiry`) | `TIMESTAMP_EXPIRED` (`freshness_expiry`) |
| **A4b** | Freeze (clock rollback) | Same expired metadata + unsigned timeserver time rolled back 60 days | installs stale bundle (viol. `timeserver_binding`) | `TIMESERVER_REJECTED` (`timeserver_binding`) |
| **A5a** | Endless data (oversize) | Validly signed 6 MiB image above the 4 MiB ECU cap | flashes 6 MiB image (viol. `download_cap`) | `IMAGE_OVERSIZE` (`download_cap`, bytes_read 4 MiB) |
| **A5b** | Endless data (unbounded stream) | Entry declares 64 KiB (digest matches) but stream is 20 MiB | `STORAGE_EXHAUSTED` at 20 MiB (viol. `download_cap`) | `STREAM_CAP_EXCEEDED` (bytes_read 64 KiB) |
| **A6a** | Secondary hw-type confusion | Rogue Primary forwards signed Director manifest with `hw_type=GATEWAY` to BRAKE-02 secondary | installs (viol. `hardware_binding`, `HW_TYPE_MISMATCH`) | `HW_TYPE_MISMATCH` (`hardware_binding`) |
| **A6b** | Secondary hw-id spoofing | Signed manifest with `hw_id=BRAKE-99` for BRAKE-02 secondary | installs (viol. `hardware_binding`, `HW_ID_MISMATCH`) | `HW_ID_MISMATCH` (`hardware_binding`) |

**Result: VULNERABLE 10/10 succeed → HARDENED 10/10 blocked.** Benign suite **B1–B6 6/6**
pass on HARDENED with 0 violations: legit update, sequential updates 4→5→6, A/B health-fail
rollback (`HEALTH_ROLLED_BACK`, slot unchanged, release 3), +60 s signed time, equal release
counter re-install, dual-signed root rotation v1→v2.

### Check ablation (which check blocks each probe)

| Probe | Minimal drop set | Size |
|---|---|---|
| A1 | `cross_repo_match` | 1 |
| A2 | `snapshot_consistency` | 1 |
| A3a | `release_rollback_floor` | 1 |
| A3b | `metadata_monotonic` + `snapshot_consistency` + `release_rollback_floor` | **3 (layered)** |
| A4a | `freshness_expiry` | 1 |
| A4b | `timeserver_binding` | 1 |
| A5a / A5b | `download_cap` | 1 |
| A6a / A6b | `hardware_binding` | 1 |

---

## 4. Stateful vs blind random fuzzer

- **StatefulOtaRedTeamFuzzer** — probe 1 reads the ECU's Vehicle Version Manifest
  fingerprint (`hw_id`, `hw_type`, installed release, trusted metadata versions, image
  targets threshold) and drives **one stateful ECU** through adaptive A1→A6 campaigns,
  moving to the next variant only when the target rejects the current one.
  - VULNERABLE: **6/6 found in 7 probes** (V1 #2, V2 #3, V3 #4, V4 #5, V5 #6, V6 #7).
  - HARDENED: **0/6** after 13 probes (12 blocked attempts, 0 accepted).
- **RandomOtaFuzzer** — blind, independent single probes with no repository keys and no
  state: random signature/field corruption, byte-flipped streams, truncated streams,
  random-size unbounded streams (1 KiB–64 MiB log-uniform), random archived-cycle replays
  (cycles 1–25) and random metadata splices between archived cycles.
  - 10 seeds × 600 probes (6,000 probes): **mean 2.20 / 6** (per-seed `[1, 2, 2, 4, 1, 3, 3, 2, 2, 2]`).
  - Per-vuln hit rate: V1 `2/10`, V2 `4/10`, V3 `10/10` (any captured old cycle is a valid
    blind replay), V4 `0/10`, V5 `6/10`, V6 `0/10`.
  - Discovery curve (mean over 10 seeds): 25 probes 0.70 · 50 → 1.00 · 100 → 1.20 ·
    200 → 1.50 · 400 → 1.70 · 600 → 2.20 / 6.
  - HARDENED: 0/6.

The stateful campaign reaches full coverage in **7 probes** versus 2.20/6 after 600 blind
probes — a ~86× probe-efficiency advantage and complete discovery where blind mutation
never constructs valid semantic attacks (expired metadata, hardware-confused manifests,
compromised-Director targets).

---

## 5. Rule-based IDS (22 rules)

`otaredteam/detector.py` maps ECU verification telemetry (`CHECK_FAIL`, `STORAGE`,
`INSTALL`) to 22 rules: timeserver signature/rollback, root version rollback / anchor
mismatch / incomplete rotation, signature shortfall, per-role version rollbacks (Timestamp,
Snapshot, Targets), metadata expiry, Snapshot↔Targets reference mismatch, role drop,
Director↔Image mismatch, HW ID/type mismatch, release-counter rollback, image oversize,
stream-cap exceeded, image digest mismatch, storage exhausted, and
`OTA_INSTALLED_WITH_VIOLATION`.

| Trace | Alerts | Rules fired | `detect.py` exit |
|---|---|---|---|
| VULNERABLE (A1–A6) | **35** | **16 / 22** | `2` |
| HARDENED (same probes) | **10** | **10 / 22** | `2` (blocked attempts still alert) |
| BENIGN (B1–B6) | **0** | 0 | `0` |

The 6 rules not present in either stateful trace (image digest, root anchor, root rotation,
root version rollback, signature shortfall, snapshot reference mismatch) are exercised by
synthetic-event unit tests, giving a **22/22 rule union**.

---

## 6. Parameter sweeps (9 sweeps / 124 rows)

| Sweep | Rows | Key findings |
|---|---|---|
| `version_replay` | 12 | HARDENED rejects every replay distance d ≥ 1 (`TIMESTAMP_ROLLBACK`); VULNERABLE accepts cycles 1–4 onto a cycle-5 ECU (release 5 → 1..4) |
| `expiry_age` | 20 | HARDENED rejects offsets ≤ 0 days (`TIMESTAMP_EXPIRED`), accepts ≥ +1 day; VULNERABLE accepts all including −90 days |
| `release_delta` | 18 | HARDENED rejects −5..−1 (`RELEASE_COUNTER_ROLLBACK`), accepts 0..+3; VULNERABLE accepts all |
| `signature_count` | 6 | HARDENED threshold 2 rejects 0 and 1 valid Image-Targets signatures, accepts 2; VULNERABLE accepts 1 with `signature_threshold` violation; 0 blocked on both |
| `timeserver_skew` | 20 | HARDENED accepts −300 s, rejects −301 s; accepts +7 d (604 800 s), rejects 604 801 s |
| `download_cap` | 14 | HARDENED accepts ≤ 4096 KiB, rejects 4097 KiB+ (`IMAGE_OVERSIZE`, bytes_read capped 4 MiB); VULNERABLE installs up to 16 MiB |
| `endless_extra` | 18 | HARDENED rejects any extra > 0 at `STREAM_CAP_EXCEEDED` (bytes_read 65 536 B); VULNERABLE fills 16 MiB (extra 16 320 KiB accepted), `STORAGE_EXHAUSTED` from 20 480 KiB (21,037,056 / 33,619,968 / 67,108,864 B) |
| `cross_match_matrix` | 12 | HARDENED accepts `match` only; rejects missing-in-image, hash, length, custom-bundle and custom-release mismatches at `cross_repo_match`; VULNERABLE accepts all |
| `health_fallback` | 4 | HARDENED health fail → `HEALTH_ROLLED_BACK` (slot unchanged, release 3); VULNERABLE → `HEALTH_FAIL_NO_ROLLBACK` (`rolled_back=False`) |

---

## 7. Latency benchmarks (pure-Python host reference, not ECU hardware)

| Benchmark | n | mean µs | p50 µs | p95 µs | p99 µs |
|---|---|---|---|---|---|
| Full HARDENED update, 4 KiB image | 360 | **168.0** | 166.8 | 175.6 | 179.9 |
| Full HARDENED update, 64 KiB image | 360 | **201.4** | 200.8 | 213.5 | 225.7 |
| Metadata-only HARDENED verification | 360 | **121.5** | 120.8 | 128.0 | 137.9 |
| Timeserver signature verify | 4,000 | **3.51** | 3.48 | 3.64 | 3.75 |

SHA-256 over image body: 4 KiB 2.41 µs (1,621 MB/s) · 64 KiB 31.48 µs (1,985 MB/s) ·
1 MiB 497.9 µs (2,009 MB/s) · 4 MiB 1,926.1 µs (2,077 MB/s). For a production-size image,
hashing dominates the Python metadata path (metadata-only 121.5 µs vs 4 MiB hash ≈ 1.9 ms).

---

## 8. TARA snapshot (ISO/SAE 21434 · UNECE R155/R156)

| ID | Asset | Threat scenario | Attack feasibility | Impact | Hardened control (R155 / R156 mapping) |
|---|---|---|---|---|---|
| T-01 | ECU firmware | Compromised Director pushes arbitrary firmware (A1) | High (online key) | Critical | Director↔Image cross-match; offline Image 2-of-2 Targets; R155 7.3.2 / R156 7.2.2 integrity |
| T-02 | Vehicle software baseline | Mix-and-match incompatible bundle (A2) | Medium | High | Timestamp→Snapshot→Targets hash chain; per-role version monotonic; R156 software identification (RxSWIN) |
| T-03 | ECU firmware | Rollback / replay to vulnerable release (A3a/A3b) | Medium | High | Metadata version monotonic + release-counter floor; R156 7.2.3 rollback protection |
| T-04 | ECU availability | Freeze: stale metadata / clock rollback (A4a/A4b) | Medium | Medium | Signed monotonic timeserver + expiry on every role |
| T-05 | ECU storage | Endless data / oversized firmware (A5a/A5b) | High | High | 4 MiB declared cap; exact stream-length stop; 16 MiB store guard |
| T-06 | Secondary ECU | Metadata confusion / foreign hw manifest (A6a/A6b) | Medium | Critical | `hw_id` + `hw_type` pinning in primary and secondary partial verification |
| T-07 | ECU boot slot | Broken trial image bricks slot (health fail) | Low | High | Atomic A/B staging + health rollback; no in-place overwrite |
| T-08 | Metadata root of trust | Rogue Root / incomplete rotation | Low | Critical | Provisioned root pin hash; dual-signed rotation; version equivocation check |
| T-09 | Signature policy | Threshold downgrade 2-of-2 → 1-of-2 | Medium | High | Threshold enforced over distinct authorised key IDs |
| T-10 | OTA telemetry | Undetected OTA attacks | High | High | 22-rule IDS: 35 alerts / 16 rules on legacy trace, 0 on benign |

---

## 9. How to run

```bash
cd labs/2027-01-02-ota-uptane-pipeline-redteam
python3 run_lab.py                                # full demo (fuzzers, attacks, IDS, sweeps, benchmarks)
python3 -m unittest discover -s tests -v          # 86 tests
python3 detect.py attack                          # vulnerable trace  -> exit 2 (35 alerts / 16 rules)
python3 detect.py hardened                        # hardened trace    -> exit 2 (10 alerts / 10 rules)
python3 detect.py benign                          # benign trace      -> exit 0 (0 alerts)
```

Standard library only (Python ≥ 3.10). No `requirements.txt` needed.

### Package layout

| File | Purpose |
|---|---|
| `otaredteam/constants.py` | domains, limits, 12 checks, profiles, 22 reason codes, 6 attack surfaces, 22 IDS rules, reference anchors |
| `otaredteam/crypto.py` | canonical JSON, HMAC signature tags, repository key sets |
| `otaredteam/models.py` | Root/Timestamp/Snapshot/Targets metadata, file refs, `ByteStream`, `UpdateBundle`, `UpdateResult` |
| `otaredteam/repos.py` | `World` (Director + Image repos + timeserver), cycle builder, rotated root, target entries |
| `otaredteam/ecu.py` | Primary full verification (`attempt_update`), Secondary partial verification, A/B install, trust state, baseline factories |
| `otaredteam/attacks.py` | bundle builders, scenarios A1–A6 (10 probes), benign B1–B6, telemetry traces |
| `otaredteam/fuzzer.py` | stateful manifest-aware fuzzer, blind random fuzzer, vulnerability attribution |
| `otaredteam/detector.py` | 22-rule rule-based IDS over telemetry events |
| `otaredteam/sweep.py` | 9 sweeps (124 rows), check ablation, latency benchmarks |
| `run_lab.py`, `detect.py` | demo runner and IDS CLI |
| `tests/test_*.py` | 86 unit tests |

---

## 10. References

1. Uptane Standard for Design and Implementation **2.1.0** — §4 Threat Model, §5.4.4 Full verification.
2. Uptane Deployment Best Practices **2.1.0** — §6.1 Rolling back software (metadata versions + release counter).
3. SwRI/UMTRI, *Vulnerability Assessment of the Uptane Reference Implementation* (2018) — Test 14 mix-and-match → functional freeze.
4. Mahmood, Nguyen, Shaikh, *Systematic threat assessment and security testing of automotive over-the-air (OTA) updates*, Vehicular Communications 35 (2022).
5. Kirk, Nguyen, Bryans, Shaikh, Wartnaby, *A formal framework for security testing of automotive over-the-air update systems*, JLAMP 2022.
6. Hagen, Lundqvist, Phu, Wang, Strandberg, *Towards a Formal Verification of Secure Vehicle Software Updates* (UniSUF), Computers & Security 2025, arXiv:2511.15479.
7. Boureanu et al., *Formally Verifying the Security and Privacy of an Adopted Standard for Software-Update in Cars: Verifying Uptane 2.0*, IEEE SMC 2023.
8. Seo, Kwak, Kim, *Formally Verified Software Update Management System in Automotive*, NDSS VehicleSec 2023; IEEE Access 2024.
9. Seo, Kwak, Hong, Cho, Kim, *A Study on Security Evaluation for Secure Software Update Management System in Automotive*, JKIISC 2022.
10. UNECE Regulation No. 156 (Software Update Management System / RxSWIN); UNECE R155; ISO/SAE 21434.
11. NVD CVE-2025-41259 / CVE-2026-109399 / CVE-2026-28525 (SWUpdate), CVE-2020-25860 / CVE-2026-34155 (RAUC).
12. ESP-IDF anti-rollback TOCTOU advisory GHSA-22x6-3756-pfp8 (2024).
