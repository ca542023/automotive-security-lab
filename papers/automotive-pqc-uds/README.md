# Post-Quantum Hybrid Authentication for UDS 0x29 over Constrained In-Vehicle Buses

**Working paper series — Track 2 (Post-Quantum Cryptography & Security Architecture)**
**Author:** ca542023 · **Started:** 2026-12-19 · **Status:** drafting (Section 1–2 complete; §2.8 transport/load/multi-ECU/error sweeps added 2026-12-20)

**Target venues:** ESCAR Europe · AutoSec (ACM Workshop on Automotive and Autonomous Vehicle Security) · IEEE VNC

**Companion artifact:** [`labs/2026-12-19-pqc-uds-0x29-hybrid/`](../../labs/2026-12-19-pqc-uds-0x29-hybrid/)
(`python3 -m unittest discover -s tests` → **246 tests OK** (212 from 2026-12-19 + 34 sweep tests from 2026-12-20) · 6 attack PoCs · 10-rule UDS PQC IDS · `python3 -m pqcuds.sweep`) · extensions: [`2026-12-22-pqc-secoc-ota-hybrid`](../../labs/2026-12-22-pqc-secoc-ota-hybrid/) · [`2026-12-25-pqc-v2x-1609-2-bsm-hybrid`](../../labs/2026-12-25-pqc-v2x-1609-2-bsm-hybrid/) · [`2026-12-28-pqc-digital-key-ble-uwb-hybrid`](../../labs/2026-12-28-pqc-digital-key-ble-uwb-hybrid/) · [`2026-12-31-pqc-secure-boot-hsm-hybrid`](../../labs/2026-12-31-pqc-secure-boot-hsm-hybrid/) (**122 tests OK** = 109 + 13 compound)

---

## Abstract (draft)

Vehicles remain in service for 15–20 years, while NIST IR 8547 deprecates RSA/ECDSA/EdDSA
signatures after 2030 and disallows them after 2035. Securing diagnostic access with ISO 14229-1
Service 0x29 Authentication (APCE) therefore has to migrate to post-quantum cryptography (PQC)
long before such vehicles leave the road. The naive migration fails on in-vehicle transport:
a hybrid ECDSA P-256 + ML-DSA-44 certificate is 4,169 B and a single ML-DSA-44 signature is
2,420 B, against a 4,095 B Classic CAN ISO-TP ceiling and 8-byte Classic CAN frames. This
paper formalises the transport, latency and verification-budget constraints of hybrid UDS 0x29
authentication over Classic CAN, CAN-FD and DoIP, and proposes a hybrid diagnostic authentication
profile with (i) dual-signature certificates and proof-of-ownership, (ii) a hash-bound
certificate cache reference that replaces 4,169 B with 13 B (68 → 1 CAN-FD frame; −57 % end-to-end
authentication time at 2 Mbps), (iii) a classical-first verification gate and per-certificate
rate limiting against PQC verification flooding, and (iv) fail-closed policy checks against
PQC-to-classical downgrade, ISO-TP truncation/overflow and stale or colliding cache entries.
We build an offline, reproducible simulator with real FIPS 203/204 primitives and six attack
PoCs, showing each attack succeeds on an ECU with exactly one missing check and is blocked by
the hardened profile. *(Numbers from the 2026-12-19 artifact; will be updated as evaluation
expands.)*

---

## Table of contents & progress

| § | Section | File | Status |
|---|---|---|---|
| 1 | Introduction — lifecycle vs. quantum threat, harvest-now-decrypt/forge-later, contributions | [`01-introduction-and-threat-model.md`](01-introduction-and-threat-model.md) | ✅ drafted 2026-12-19 |
| 2 | System & Threat Model — CAN / CAN-FD / ISO-TP / DoIP formalisation, prior work, threat model, requirements, lab benchmark snapshot, §2.8 bitrate/load/multi-ECU/error sweeps | [`01-introduction-and-threat-model.md`](01-introduction-and-threat-model.md) | ✅ drafted 2026-12-19 · §2.8 added 2026-12-20 |
| 3 | Hybrid UDS 0x29 APCE Profile — certificate & PoO encoding, policy negotiation, cache reference, classical-first gate, rate limiting | `02-hybrid-uds29-profile.md` | ☐ planned |
| 4 | Transport & Cache Model — frame count/latency model, design space, cost of caching | `03-transport-and-cache-model.md` | ☐ planned |
| 5 | Security Analysis — downgrade, truncation, overflow, cache stale/collision, verify flood; IDS mapping | `04-security-analysis.md` | ☐ planned |
| 6 | Evaluation — timing matrix across transports, MCU profiles, sensitivity to bus load, attack cost | `05-evaluation.md` | ☐ planned |
| 7 | Discussion & Standardisation — ISO 14229-1, ISO/SAE 21434, UNECE R155, AUTOSAR DCM, HSM/PQC provisioning | `06-discussion.md` | ☐ planned |
| 8 | Conclusion & Future Work — OTA/V2X hybrid signatures, ML-KEM-512 vs 768, FN-DSA comparison | `07-conclusion.md` | ☐ planned |
| 3 (ext) | OTA Composite Dual-Signature & Hybrid SecOC Key Distribution — Lin et al. (USENIX VehicleSec '26) comparison, ECDSA pre-check fast-fail, Table 7–8 benchmarks | [`02-ota-and-secoc-architecture.md`](02-ota-and-secoc-architecture.md) | ✅ drafted 2026-12-22 |
| 4 (ext) | Post-Quantum Hybrid V2X (IEEE 1609.2 / 5G NR-V2X PC5) — NDSS'24 / `arXiv:2612.33376` comparison, criticality-gated adaptive hybrid (`HYBRID-ADAPTIVE-FNDSA`), Table 9 density sweep, §4.4 parameter sweeps (Tables 10–14: bandwidth, PER, verification budget, criticality ratio, cert rotation) | [`03-v2x-1609-2-adaptive-hybrid.md`](03-v2x-1609-2-adaptive-hybrid.md) | ✅ drafted 2026-12-25 · §4.4 sweeps added 2026-12-27 |
| 5 (ext) | Post-Quantum Digital Key (CCC Digital Key 3.x/4.x · BLE/UWB hybrid) — Ghost Peak / UWB-SV / NCC BLE relay / CCC PQC profile comparison, `DKEY-HYBRID-v1` protocol, 6 attack PoCs (downgrade, UWB distance reduction, BLE MTU/fragment DoS, revoked re-shared key, unbound-KEX MITM, cross-session STS replay), 16-rule IDS, Tables 15–20 (transport, loss, attacks, sweeps, crypto benchmarks); §5.12 compound chains C1–C6, 75-cell BLE loss grid, 1..20 partial-round UWB sweep (Tables 21–23, 2026-12-30) | [`04-digital-key-ble-uwb-hybrid.md`](04-digital-key-ble-uwb-hybrid.md) | ✅ drafted 2026-12-28 · §5.12 added 2026-12-30 |
| 6 (ext) | **PQC Hybrid ECU Secure Boot & Hardware Root-of-Trust** (LMS/XMSS · ML-DSA-44/65 · ECDSA P-256) — SP 800-208 / FIPS 204 / IR 8547 / wolfBoot SSE26-093 / AURIX measurements comparison, 60-byte bound manifest, 12 hardened checks, 6 attacks / 8 probes (downgrade, writable-floor rollback, unbound manifest + tail append, boot-budget verify-flood DoS, HBS leaf-index reuse forgery, A/B fallback rollback), 18-rule IDS, image-size/accel/chain-depth/HBS/DoS sweeps (Tables 24–32, 2026-12-31); §6.8 compound chains C1–C6 + accel×size/retry×budget/HBS grids (140 rows, Tables 33–36, 2027-01-02) | [`05-pqc-secure-boot-hsm-hybrid.md`](05-pqc-secure-boot-hsm-hybrid.md) | ✅ drafted 2026-12-31 · §6.8 added 2027-01-02 |

---

## Contribution log

* **2027-01-02** — §6.8 added: `sboot/compound_sweep.py` + `tests/test_compound_sweep.py`
  (109 → **122 tests OK**, +13): six multi-step compound chains C1–C6 — downgrade→512 B
  tail (V step 2 boots 66,048 B; H `SUITE_DOWNGRADE_REJECTED`), writable-floor rollback→
  trial health-fail→fallback below floor (V svn 11 < 13; H `ANTI_ROLLBACK_REJECTED`),
  verify-flood→retry to unbound identity-swapped manifest (V step 1 123.3 ms
  `BOOT_BUDGET_EXCEEDED`, step 2 boots slot 1 in 35.198 ms; H 2.05 ms fast-fail,
  `CLASSICAL_SIG_INVALID`), HBS leaf reuse→forged svn 10 below floor (H `HBS_INDEX_REUSED`),
  60 kB manifest DoS→tail (V 123.3 ms + 512 B tail; H `MANIFEST_TOO_LARGE` /
  `MANIFEST_LENGTH_MISMATCH`), classical downgrade+rollback+fallback (H
  `SUITE_DOWNGRADE_REJECTED`): VULNERABLE 6/6 → HARDENED 6/6 blocked. Grids / 140 rows:
  G1 accel ×1–×64 × 5 sizes × D44/D65 (70; ×64 D44 4 MiB 6.26 ms, 100 ms ceiling 76.19 MiB),
  G2 retries 1–8 × budget 30–150 ms × profile (40; legacy 20.55 ms/attempt, 100 ms broken
  from 6 retries; hardened 2.05 ms/1 attempt always), G3 HBS height 5–25 × w 4/8/16 × 2
  engines (30; w=16 = 622,592 hash calls → 181.1 ms HSM / 3,320 ms SW, breaks budget; all
  fit 8 KiB). Existing A1–A6 8/8 and B1–B8 8/8 regression-checked. Tables 33–36.

* **2026-12-31** — §6 added: [`05-pqc-secure-boot-hsm-hybrid.md`](05-pqc-secure-boot-hsm-hybrid.md)
  paired with `labs/2026-12-31-pqc-secure-boot-hsm-hybrid` (**109 tests OK**; real FIPS 204
  ML-DSA-44/65 + ECDSA P-256 hybrid boot manifest; SP 800-208 LMS/HSS·XMSS size/cost model):
  OTP-pinned hardware root of trust (root-key hash, suite mask, monotonic rollback counter,
  HBS last-leaf index, slot-table MAC), 60-byte canonical manifest with bound vs legacy
  signing view, AND-composed hybrid verification with ECDSA fast-fail, 8 KiB pre-validation
  bounds, hash-at-use TOCTOU re-hash, trial-confirmed A/B floor advancement and fallback
  floor. 6 attack scenarios / 8 probes: VULNERABLE **8/8 succeed** → HARDENED **8/8 blocked**
  (`SUITE_DOWNGRADE_REJECTED`, `ANTI_ROLLBACK_REJECTED`, `TARGET_MISMATCH`,
  `MANIFEST_LENGTH_MISMATCH`, `CLASSICAL_SIG_INVALID` 2.05 ms, `MANIFEST_TOO_LARGE` 0.00 ms,
  `HBS_INDEX_REUSED`, `FALLBACK_ROLLBACK_REJECTED`), benign 8/8; 18-rule IDS → 17 alerts /
  10 rules (legacy attack trace), 9/9 (hardened), 0 (benign); latency model anchored on
  AURIX TC375/TC397 and S32G274A (64 KiB hybrid D44 14.65 ms; 1.5 MiB 21.50 ms; 5.9 MiB
  42.47 ms with 66 % hash share; SW_NOACCEL 1.5 MiB 179–200 ms) and sweeps over image size
  (80 rows), acceleration ×1–×64, chain depth 1–4, rollback/trial policy, 16 HBS parameter
  sets and verify-flood DoS (legacy crosses 100 ms at 5 retries; hardened 2.05 ms).

* **2026-12-30** — §5.12 added: `dkey/compound_sweep.py` + `tests/test_compound_sweep.py`
  (62 → **80 tests OK**, +18): six compound chains C1–C6 combining the BLE control plane and UWB
  measurement plane (vulnerable **6/6** goal met → hardened **0/6** blocked: C1 suite downgrade→UWB
  → `SUITE_DOWNGRADE_REJECTED`; C2 MTU-23 fragment flood→UWB → MTU upgraded 247, 462.62 ms,
  `UWB_STS_SUBTEMPLATE_MISMATCH`; C3 revocation lag→depth-2 grandchild → `KEY_REVOKED`; C4
  unbound-KEX MITM→UWB → `TRANSCRIPT_BINDING_FAILED`; C5 MITM→revoked key → `KEY_REVOKED`; C6
  cross-session STS replay→flood → `STS_INDEX_ROLLBACK`), 75-cell BLE loss grid
  (MTU 5 × interval 3 × loss 5, 100 trials; mean completion 0.653 at MTU 23 vs 0.999 at 247/517;
  only complete failures MTU 23 @ 30 ms; MTU 247 @ 15 ms 252.62 ms, 99 % at 10 % loss available),
  and 1..20 partial-round UWB sweep (vulnerable unlocks from **1 compromised round**, min 0.49 m;
  hardened denies every count `UWB_STS_SUBTEMPLATE_MISMATCH`; median crosses at ≥ 10 rounds).
  Tables 21–23.
* **2026-12-28** — §5 added: [`04-digital-key-ble-uwb-hybrid.md`](04-digital-key-ble-uwb-hybrid.md)
  paired with `labs/2026-12-28-pqc-digital-key-ble-uwb-hybrid` (**62 tests OK**, 6/6 attacks
  blocked on hardened, 16-rule IDS, 7 sweeps / 82 rows; real ML-KEM-768 + ML-DSA-44):
  `DKEY-HYBRID-v1` — hybrid KEX (`ECDH P-256 + ML-KEM-768`, 10,057 B handshake / 515 B
  classical), hybrid auth (`ECDSA P-256 + ML-DSA-44`) bound to the transcript hash, UWB STS
  session binding with SE anti-rollback index, sub-template consistency (UWB-SV), ToAₛₜₛ vs
  ToAₛᵧₙc divergence, cross-round spread and median-distance decision; ATT MTU × connection
  interval sweep (MTU 247 = 46 fragments / 252.62 ms @ 15 ms; MTU 23 @ 30 ms = 4,873 ms
  timeout), packet-loss Monte-Carlo (99.0 % completion @ 10 % loss, MTU 247/15 ms), revocation
  lag, multi-vehicle pairing (16 vehicles 1,515.72 ms), delegation depth, UWB attack strength
  and noise sweeps; crypto micro-benchmarks (end-to-end hardened session mean 1,115.2 µs).
* **2026-12-19** — Sections 1–2 drafted. Lab `2026-12-19-pqc-uds-0x29-hybrid` published:
  real hybrid certificates (ECDSA P-256 + ML-DSA-44/65), hybrid PoO, ECDH P-256 + ML-KEM-768
  + HKDF-SHA256 hybrid KEM, transport simulator (Classic CAN / CAN-FD 2 & 5 Mbps / DoIP),
  certificate hash cache model, 6 attack PoCs, 10-rule IDS, 212 unit tests.
* **2026-12-20** — §2.8 added: four deterministic sweeps (`pqcuds/sweep.py`, 34 new tests →
  246 total) — (i) bitrate sweep Classic CAN 125 k–1 M, CAN-FD 500 k/1–8 M and 1 M/5–8 M,
  DoIP 100 M/1 G (full cert 85.65 → 51.60 ms from 2 M → 8 M; cache ref 36.60 → 23.55 ms;
  DoIP compute-dominated at 31.75 / 15.85 ms); (ii) bus-load sweep 0–85 % (cache ref keeps
  CAN-FD 2 M under 200 ms at 85 % load: 113.77 ms, full cert misses at 285.86 ms);
  (iii) multi-ECU N = 1–16 on one shared segment (16 ECUs CAN-FD 2 M: 904.70 ms full vs
  352.29 ms cache ref; +61.16 % vs +23.57 % added bus load; Classic saturates ≥ 8 ECUs;
  shared-HSM DoIP 508.03 ms vs 42.28 ms parallel); (iv) CAN frame error-rate sensitivity
  p_err ≤ 1e-2 (latency inflation ≤ 1.1 %, but P(any error) at 1e-2 is 67.2 % full /
  35.7 % cache on CAN-FD 2 M — frame-count reduction is an availability control too).
* **2026-12-27** — §4.4 added: `pqcv2x/sweep.py` + `tests/test_sweep.py` (13 → **25 tests OK**,
  12 new) sweep the V2X model (124 rows): (i) density × bandwidth 20/40/80 MHz (adaptive N=75 PRR
  9.04 % → 25.16 % → 41.97 %); (ii) packet-error-rate term `per` 0–0.10 (PRR scales by `1 − per`;
  adaptive N=75 25.16 % → 22.64 %, P(≥3 misses) 41.92 % → 46.29 %); (iii) critical-first
  verification budget 50–500 verif/s (N=75 B=50 → 83.3 % critical coverage; B=100 → 100 % critical /
  5.8 % routine; one-core CPU load 0.8625 vs 1.425 for full ML-DSA-44); (iv) critical-event ratio
  0.02–0.30 (adaptive 602.3 → 698.5 B, PRR 26.02 % → 22.22 % at N=75); (v) certificate rotation
  0.5–5 s (N=75 PRR 25.16 % → 47.40 % at 1 s, 52.25 % at 5 s, revocation latency 0.5 → 5.0 s).
* **2026-12-25** — Added [`03-v2x-1609-2-adaptive-hybrid.md`](03-v2x-1609-2-adaptive-hybrid.md)
  paired with `labs/2026-12-25-pqc-v2x-1609-2-bsm-hybrid` (**13 tests OK**, 5/5 attacks blocked,
  10 IDS alerts): criticality-gated adaptive hybrid V2X (`HYBRID-ADAPTIVE-FNDSA`, 622.9 B avg,
  100% PQC coverage on critical/RSU frames vs 0% classical/CA-only, 5× PRR over full-cert
  FN-DSA-512 at N=75), 5 attack PoCs, and 7-rule V2X PQC IDS.
  paired with `labs/2026-12-22-pqc-secoc-ota-hybrid` (**11 tests OK**, 5/5 attacks blocked,
  6 IDS alerts): composite dual-signature binding (`ECDSA P-256 + ML-DSA-65`), ECDSA
  pre-check fast-fail + sliding-window limiter (`20 → 0` ML-DSA calls under DoS flood),
  hybrid `ECDH P-256 + ML-KEM-768` SecOC KDC (`2,402 B`), and bus benchmarks (`manifest 3,533 B`:
  CAN-FD 2M `38.87 ms`, Eth 100M `19.42 ms`, Eth 1G `19.09 ms`).

## Artifact citations

When citing this work before publication:

```
ca542023, "Post-Quantum Hybrid Authentication for UDS 0x29 over Constrained In-Vehicle Buses,"
working paper, 2026. Artifact: labs/2026-12-19-pqc-uds-0x29-hybrid, github.com/ca542023/automotive-security-lab
```

See `01-introduction-and-threat-model.md` §7 for the reference list.
