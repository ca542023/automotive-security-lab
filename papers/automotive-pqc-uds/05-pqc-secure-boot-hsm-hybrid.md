# §6 Extension: Post-Quantum Hybrid ECU Secure Boot & Hardware Root-of-Trust (LMS/XMSS · ML-DSA-44/65 · ECDSA P-256)

**Added:** 2026-12-31 · **Companion artifact:** [`labs/2026-12-31-pqc-secure-boot-hsm-hybrid/`](../../labs/2026-12-31-pqc-secure-boot-hsm-hybrid/) (`109 tests OK` · 6 scenarios / 8 probes: VULNERABLE 8/8 succeed → HARDENED 8/8 blocked · benign 8/8 · 18-rule IDS · 8 sweeps + real FIPS 204 micro-benchmark · **2027-01-02 refinement: 122 tests OK** = 109 + 13 compound/grid tests — §6.8 chains C1–C6 + 3 grids / 140 rows)

## 6.1 Motivation & Prior Work Comparison

Sections §1–§5 secured the diagnostic channel (UDS 0x29), the update/SecOC path (OTA
manifest, SecOC KDC), V2X beacons (IEEE 1609.2) and the phone-as-a-key. The layer that
runs **first and lives longest** is the ECU boot chain. It is also where the migration
clock is most visible: NIST IR 8547 (final 2026-10-27) deprecates quantum-vulnerable
signatures after 2030 and disallows them after 2035, while the CSRC transition table
(2026-12-30) already marks **ECDSA P-256 signing deprecated, disallowed after
2027-12-31**. An ECU signing its boot manifest with ECDSA P-256 in 2028 is out of policy
at manufacture; one built with ML-DSA today must survive an AND-composed transition
while the classical leg is still required for defence in depth.

Four threads make a dedicated treatment necessary:

1. **Hybrid is an AND, not an OR.** wolfBoot's hybrid secure boot (Lacamera, SmallSat
   Europe 2026, SSE26-093) and OpenTitan's dual-signature requirement both demand that
   *both* an ECDSA and an ML-DSA signature verify over the same manifest; an OR (accept
   if either verifies) collapses to the weaker path. The same design keeps an 8 kB image
   header budget and a trial-boot / fallback state machine.
2. **Latency is dominated by hashing, not by the signature.** Bos et al. (NXP S32G274A,
   2022) measured ECDSA-p256 verify 6.4 ms and Dilithium2-ph 11.3 ms including a 128 KiB
   SHA-256 pre-hash; Jungklass et al. (2025) measured ML-DSA-44 verify 12.3 ms
   core-local vs 41.5 ms global on AURIX TC397; the TU Delft 2026 thesis on AURIX TC375
   showed that at production image sizes (1.1–5.9 MiB) the hash phase alone is 1–5 s in
   software and that no party is feasible inside a 10–30 ms budget without a hash
   accelerator. A hybrid design must therefore be evaluated on the **image-size ×
   engine** plane, not on signature size alone.
3. **Stateful hash-based signatures (SP 800-208) trade state for size** — LMS/HSS and
   XMSS signatures are 1.4–8 kB with trivial verify for LMS w=8/4, but their security
   collapses on leaf-index reuse (SP 800-208; draft-ietf-pquip-hbs-state-04; Wagner et
   al., JCEN 2024). Secure boot is exactly the place where a backup-restored signer or a
   split-brain build farm can reuse an index, and where the bootloader can hold the last
   accepted leaf in OTP.
4. **Rollback and fallback are where validated boot chains silently break.** ESP-IDF's
   bootloader TOCTOU (GHSA-22x6-3756-pfp8, 2024) and Uptane's release-counter guidance
   show that signed-but-old images and check-then-use races defeat a correct signature
   check; Android AVB/wolfBoot guidance warns that advancing the rollback floor before a
   trial image confirms can make the fallback image ineligible — and an unchecked
   fallback re-opens the downgrade.

| Study / patent | Venue / date | Key finding | Gap addressed here |
|---|---|---|---|
| NIST SP 800-208 | 2020-10 | LMS/HSS, XMSS/XMSS^MT; state reuse breaks the key | A5 leaf reuse → OTS recovery → forged manifest; OTP leaf-index gate |
| NIST FIPS 204 / FIPS 186-5 | 2024 | ML-DSA-44/65/87 sig 2420/3309/4627 B; ECDSA P-256 point 65 B, sig 64 B | Real hybrid manifest (AND) |
| NIST IR 8547 final + CSRC table | 2026-10-27 / 2026-12-30 | ECDSA P-256 signing deprecated now, disallowed after 2027-12-31 | Suite policy fuse, no classical fallback |
| Bos et al., PQC secure boot on vehicle network processors | 2022 | ECDSA 6.4 ms; Dilithium2-ph 11.3 ms incl. 128 KiB hash; instalment-time verify + reference proof | `HSM_PQC` / `SW_NOACCEL` engines; hash-share metric |
| Jungklass et al. (IAV), AURIX TC397 | 2025 | ML-DSA-44 12.3 ms core-local / 41.5 ms global; FN-DSA-512 3.5 ms | `HSM_SHA_ECC` vs `SW_NOACCEL` |
| Kim et al., JKIIT 2026 | 2026-11-30 | AURIX TC375 ML-DSA-44 verify ~13.75 ms; streamed polynomials | Memory-layout sensitivity |
| TU Delft thesis, PQC secure boot on AURIX TC375TP | 2026 | 64 KiB: ML-DSA-44 67.96 ms incl. hash; hash 52.8–58.4 ms; 10/30/100 ms budgets | Image-size sweep and hash-share |
| Lacamera, hybrid PQC + classical secure boot (wolfBoot) | SSE26-093, 2026 | RFC 9019 manifest; AND-composed ECDSA + ML-DSA; 8 kB / 12 kB header; trial confirm + fallback | 8 KiB manifest cap; trial/fallback floor |
| Wagner, Oberhansl, Schink, "To be, or not to be stateful" | JCEN 2024 | Per-stage stateful vs stateless HBS selection; distributed state | HBS size/cost table; state safety |
| draft-ietf-pquip-hbs-state-04 | IETF, 2026-02 | ACID state, reservation, rollback-resistant counters, HSM | Monotonic HSM signer + OTP last-index |
| ESP-IDF GHSA-22x6-3756-pfp8 | 2024-03 | Bootloader TOCTOU in anti-rollback (CWE-367) | TOCTOU re-hash; length bound |
| Uptane 2.1.0 deployment guidance | — | Rollback via release counters; A/B banks | OTP monotonic floor; fallback floor |
| US12531724B2 / US20250015981A1 (Microsoft) | 2025–2026 | PQC reference signature over a signed list of classical boot-stage signatures | Differentiator: per-manifest AND-hybrid + OTP suite fuse + rollback floor + HBS index gate |
| US20220284104A1 | 2022 | Multi-stage secure boot with stateful HBS per stage | Differentiator: hybrid manifest binding + monotonic leaf state |
| US11216597B2 | 2020 | ROM + fuse-array anti-rollback | Differentiator: floor advanced only on trial confirmation; fallback floor check |
| US20240193275A1 | 2024 | OTP select bit switches pre-quantum → post-quantum verification | Differentiator: AND-composed hybrid per boot instead of a one-way switch |
| CN122053213A | 2026-05 | Embedded firmware PQC + SM2 mixed verification with cascaded digest anchoring | Differentiator: runtime identity binding + length bound + hybrid manifest |

## 6.2 Threat Model & Requirements

**Assets.** Boot ROM/bootloader integrity; OTP fuses (root-key hash, suite mask,
monotonic rollback counter, stateful-HBS last leaf index, slot-table MAC); A/B slot
images and manifests; the boot decision; boot-service availability (cold-boot budget).

**Adversary.** (i) Flash writer with physical access — may rewrite slot images,
manifests, slot metadata and the slot-table pointer, but not OTP/ROM/HSM;
(ii) supply-chain/signing-state adversary — can roll a stateful HBS signer state back
(backup restore, split-brain), producing index reuse; (iii) downgrade adversary —
replays a validly signed older image or a classical-only manifest stripped from a hybrid
one; (iv) DoS adversary — corrupts one signature leg and drives retries past the boot
budget (watchdog reset loop), or supplies an oversized manifest; (v) quantum adversary
(harvest-now-forge-later) against the classical leg.

| ID | Requirement |
|---|---|
| R1 | **AND-composed hybrid** — a hybrid manifest is accepted only if ECDSA P-256 and ML-DSA both verify over the same canonical bytes, each domain-separated. |
| R2 | **No downgrade** — the allowed suite set is fixed in OTP; a correctly signed classical-only manifest is still rejected. |
| R3 | **Full manifest binding** — the signature covers target tag, hw revision, slot, svn, image size, digest, leaf index and nonce; unbound/legacy coverage is rejected. |
| R4 | **Length bound** — the slot holds exactly `image_size` bytes; no unsigned tail is executed. |
| R5 | **Anti-rollback from hardware state** — `svn ≥` OTP monotonic counter; writable slot metadata is never authoritative; fallback slots obey the same floor. |
| R6 | **Stateful-HBS state safety** — leaf index strictly greater than the OTP last accepted leaf; monotonic signer state in the HSM. |
| R7 | **Cold-boot latency budget** — verification completes inside the budget; pre-validation bounds and classical fast-fail prevent verify-flood DoS. |
| R8 | **Hash-at-use** — the image digest is re-checked after copy (TOCTOU). |
| R9 | **Trial-boot safety** — trial attempts bounded (2); the floor advances only after health confirmation; exhaustion enters recovery rather than a below-floor fallback. |
| R10 | **Observability** — an 18-rule IDS detects all classes on boot telemetry with zero alerts on benign boots. |

## 6.3 Architecture: Manifest, Suites and the Hardened Boot Flow

```
 OTP / HSM (immutable): root_key_hash ‖ key_id ‖ suite mask ‖ min_svn ‖ hbs_last_index ‖ slot-table MAC
 Reset → ROM → verify manifest → FSBL → SSBL → Application      (A/B slots; trial → confirm → advance floor)
             ├─ manifest cap (8 KiB), 1 signature record
             ├─ ECDSA P-256 first (fast-fail)  AND  ML-DSA-44/65 (same canonical header, domain-separated)
             ├─ target_tag / hw_rev / slot == runtime; flags & FIELDS_BOUND
             ├─ SHA-256(slot) == manifest.image_sha256 and len(slot) == image_size
             ├─ svn >= OTP monotonic counter (fallback too)
             └─ HBS leaf_index > OTP last accepted; re-hash after copy (hash-at-use)
```

**Manifest header (60 B, `<BBHBB4sIHIII32s>`):** `fmt_ver(1)` · `suite(1)` · `key_id(2)` ·
`slot(1)` · `flags(1)` · `target_tag(4)` · `svn(4)` · `hw_rev(2)` · `image_size(4)` ·
`leaf_index(4)` · `nonce(4)` · `image_sha256(32)`; the signature blob follows.
Suite ids: `0x01` classical ECDSA P-256, `0x02` hybrid ECDSA + ML-DSA-44, `0x03` hybrid
ECDSA + ML-DSA-65, `0x04` stateful HBS (LMS/XMSS modelled).

**Two signing views.** The *bound* view signs the full 60 B header (`flags & 1`). The
*legacy* view zeroes `target_tag`, `hw_rev`, `slot` and `image_size` before signing —
the original in-vehicle format. The vulnerable bootloader reconstructs the signing view
from the manifest's own flag (verifier-trusted coverage); the hardened bootloader
requires the bound flag **and** compares the runtime identity fields.

**Twelve hardened checks** (`constants.CHECKS`): `otp_root_pin`, `suite_policy`,
`dual_signature`, `manifest_binding`, `image_length_bound`, `anti_rollback`,
`classical_fast_fail`, `prevalidation_bounds` (8 KiB cap, one signature record, ≤1
verification per slot), `hbs_index_monotonic`, `fallback_floor`, `toctou_rehash`,
`slot_table_auth`. The VULNERABLE (legacy) profile disables all twelve; each check is
shown load-bearing by a `profile_without(check)` test that re-enables its attack.

### Table 24 — Manifest and signature sizes against the 8 KiB header cap

| Profile | Manifest bytes | Headroom (8 KiB) | Fits |
|---|---:|---:|---|
| CLASSICAL ECDSA P-256 | 124 | 8,068 | ✅ |
| **HYBRID ECDSA P-256 + ML-DSA-44** | **2,544** | 5,648 | ✅ |
| HYBRID ECDSA P-256 + ML-DSA-65 | 3,433 | 4,759 | ✅ |
| HYBRID ECDSA P-256 + ML-DSA-87 | 4,751 | 3,441 | ✅ |
| HBS LMS H10/W8 (modelled 1,452 B) | 1,512 | 6,680 | ✅ |
| HBS HSS H10/H10 L2 (modelled 2,964 B) | 3,024 | 5,168 | ✅ |
| HBS XMSS-SHA2_10_256 (modelled 2,500 B) | 2,560 | 5,632 | ✅ |

## 6.4 Table 25 — Attack PoCs (A1–A6, 8 probes): VULNERABLE vs HARDENED

| Probe | Family | VULNERABLE (legacy) | HARDENED reason | Hardened time |
|---|---|---|---|---:|
| **A1** | Hybrid→classical downgrade (ML-DSA leg stripped, `suite=CLASSICAL`) | `BOOT_OK` classical (2.35 ms) | `SUITE_DOWNGRADE_REJECTED` | 0.05 ms |
| **A2** | Anti-rollback bypass: signed v11, writable slot floor rewritten to 11 (OTP 12) | `BOOT_OK` v11 (14.65 ms) | `ANTI_ROLLBACK_REJECTED` | 14.65 ms |
| **A3a** | Unsigned-field swap: target ECU9 / hw7 / slot1 on a legacy-signed manifest | `BOOT_OK` (14.65 ms) | `TARGET_MISMATCH` (+ `MANIFEST_UNBOUND`) | 0.05 ms |
| **A3b** | 512 B unsigned payload appended beyond signed `image_size` | `BOOT_OK` +512 B tail (14.65 ms) | `MANIFEST_LENGTH_MISMATCH` | 14.35 ms |
| **A4a** | Verify-flood DoS: bad ECDSA leg on both slots, ML-DSA first, 6 retries | `SAFE_STATE BOOT_BUDGET_EXCEEDED` **123.3 ms** | `CLASSICAL_SIG_INVALID` (fast-fail) | 2.05 ms |
| **A4b** | 60,560 B manifest on both slots, bad ECDSA leg | `BOOT_BUDGET_EXCEEDED` **123.3 ms** | `MANIFEST_TOO_LARGE` | 0.00 ms |
| **A5** | HBS leaf 42 signed twice (backup-restored signer) → OTS key recovery → forged manifest | `BOOT_OK` forged image (1.61 ms) | `HBS_INDEX_REUSED` | 1.61 ms |
| **A6** | Trial v13 unconfirmed 2/2 → A/B fallback boots v11 below floor 13 | `BOOT_OK` v11 slot B (29.30 ms) | `FALLBACK_ROLLBACK_REJECTED` (RECOVERY) | 29.30 ms |

Vulnerable **8/8 succeed** → hardened **8/8 blocked**. A5 executes a 16-bit Lamport toy
one-time signature as a stand-in for LM-OTS: two messages signed on the same leaf reveal
both branch secrets where they differ (5–9 of 16 bits); the attacker grinds a manifest
nonce so the new digest matches the shared bits, forges the signature and the legacy HBS
path boots the attacker image. The hardened path refuses first at the monotonic HSM
signer (`HbsIndexReuseError`) and then at the bootloader (`leaf 42 ≤ OTP last 42`).
Additional unit-tested controls (not among the six PoCs): TOCTOU swap, slot-table
tamper, rogue root key, corrupted ML-DSA leg, stripped PQC leg, same-length image patch,
signature-record anomaly, unknown suite.

### Table 26 — Benign boots (HARDENED) — 8/8 OK, 0 false rejects

| ID | Scenario | Result | Slot / svn | Latency |
|---|---|---|---|---:|
| B1 | cold boot v12 slot A, hybrid D44, 64 KiB | `BOOT_OK` | 0 / 12 | 14.65 ms |
| B2 | cold boot v12, hybrid D65, 256 KiB | `BOOT_OK` | 0 / 12 | 21.74 ms |
| B3 | OTA trial v13 slot B, confirmed → floor 12→13 | `BOOT_OK` | 1 / 13 | 14.65 ms |
| B4 | trial v13 unconfirmed 2/2 → permitted fallback v12 | `BOOT_OK` | 0 / 12 | 29.30 ms |
| B5 | normal v13 after floor 13 | `BOOT_OK` | 0 / 13 | 14.65 ms |
| B6 | stateful HBS fresh leaf 43 (> 42) | `BOOT_OK` | 0 / 12 | 1.61 ms |
| B7 | hybrid D44 on SW_NOACCEL, 128 KiB | `BOOT_OK` | 0 / 12 | 58.87 ms |
| B8 | hybrid D44, 1.5 MiB image (hash-dominated) | `BOOT_OK` | 0 / 13 | 21.50 ms |

### Table 27 — 18-rule boot telemetry IDS

| # | Rule | Trace | # | Rule | Trace |
|---:|---|---|---:|---|---|
| 1 | `BOOT_SUITE_CLASSICAL_ACCEPTED` | A1 vuln | 10 | `BOOT_ANTI_ROLLBACK_VIOLATION` | A2 hardened |
| 2 | `BOOT_SUITE_DOWNGRADE_ATTEMPT` | A1 both | 11 | `BOOT_FLOOR_FROM_WRITABLE_STATE` | A2/A6 vuln |
| 3 | `BOOT_PQC_LEG_MISSING` | unit | 12 | `BOOT_HBS_INDEX_REUSE` | A5 both |
| 4 | `BOOT_MANIFEST_OVERSIZE` | A4b both | 13 | `BOOT_FALLBACK_BELOW_FLOOR` | A6 hardened |
| 5 | `BOOT_SIG_RECORD_COUNT_ANOMALY` | unit | 14 | `BOOT_TRIAL_ATTEMPTS_EXCEEDED` | A6 hardened |
| 6 | `BOOT_MANIFEST_UNBOUND` | A3a both | 15 | `BOOT_BUDGET_EXCEEDED` | A4a/A4b vuln |
| 7 | `BOOT_TARGET_MISMATCH` | A3a hardened | 16 | `BOOT_VERIFY_RETRY_FLOOD` | A4a/A4b vuln |
| 8 | `BOOT_IMAGE_LENGTH_MISMATCH` | A3b both | 17 | `BOOT_TOCTOU_DIGEST_CHANGE` | unit |
| 9 | `BOOT_IMAGE_DIGEST_MISMATCH` | unit | 18 | `BOOT_UNSIGNED_PAYLOAD_EXECUTED` | A3b vuln |

Attack (legacy) trace 111 events → **17 alerts / 10 rules**; hardened attack trace 57
events → **9 alerts / 9 rules**; benign 63 events → **0 alerts**. Alerts are de-duplicated
per `(boot_id, rule_id)`. Union 14/18 rules; the remaining four fire on synthetic
telemetry in unit tests. `detect.py --mode attack|hardened|benign` → exit 2 / 2 / 0.

## 6.5 Latency Model and Sweeps

The boot-latency model is a pure-Python deterministic function
`Engine(sha256_mb_s, ecdsa_verify_ms, mldsa44_verify_ms, mldsa65_verify_ms)` anchored on
the published MCU measurements above. Verification legs are timed with the engine
values; hashing is `image_bytes / sha256_mb_s`; manifest parse is a fixed 0.05 ms.

| Engine | SHA-256 MB/s | ECDSA ms | ML-DSA-44 ms | ML-DSA-65 ms | Anchor |
|---|---:|---:|---:|---:|---|
| `SW_NOACCEL` | 12 | 6.4 | 41.5 | 62.0 | AURIX TC397 global-memory verify (Jungklass 2025) |
| `HSM_SHA_ECC` (default) | 220 | 2.0 | 12.3 | 18.5 | HSM SHA-256 + ECC; ML-DSA core-local (TC397 12.3 / TC375 ~13.75 ms) |
| `HSM_PQC` | 220 | 2.0 | 11.3 | 16.9 | S32G274A HSM Dilithium2-ph/3-ph incl. 128 KiB pre-hash (Bos 2022) |

### Table 28 — Image-size sweep (10 sizes × 4 suites × 2 engines = 80 rows; total ms)

| Engine | Suite | 64 KiB | 512 KiB | 1.5 MiB | 3 MiB | 5.9 MiB |
|---|---|---:|---:|---:|---:|---:|
| HSM_SHA_ECC | CLASSICAL | 2.35 | 4.43 | 9.20 | 16.35 | 30.17 |
| HSM_SHA_ECC | HYBRID D44 | 14.65 | 16.73 | 21.50 | 28.65 | **42.47** |
| HSM_SHA_ECC | HYBRID D65 | 20.85 | 22.93 | 27.70 | 34.85 | **48.67** |
| HSM_SHA_ECC | HBS LMS H10/W8 (modelled) | 1.61 | 3.70 | 8.46 | 15.61 | 29.44 |
| SW_NOACCEL | CLASSICAL | 11.91 | 50.14 | 137.52 | 268.59 | 522.03 |
| SW_NOACCEL | HYBRID D44 | 53.41 | 91.64 | **179.02** | 310.09 | 563.53 |
| SW_NOACCEL | HYBRID D65 | 73.91 | 112.14 | **199.52** | 330.59 | 584.03 |
| SW_NOACCEL | HBS LMS H10/W8 (modelled) | 28.69 | 66.91 | 154.30 | 285.37 | 538.81 |

Hash share (HSM_SHA_ECC, HYBRID D44): 2.0 % → 14.2 % → 33.3 % → 49.9 % → 66.2 % from
64 KiB to 5.9 MiB. On the default engine every hybrid size fits 100 ms; 64 KiB misses
the 10 ms safety budget but fits 30 ms; 5.9 MiB misses 30 ms. On a software-only MCU a
1.5 MiB hybrid image already misses 100 ms for both parameter sets, and the classical
baseline misses it too — the accelerator is the lever, not the signature scheme
(agreeing with the TU Delft 2026 and Bos 2022 conclusions).

### Table 29 — Acceleration ×1…×64 (uniform over SW_NOACCEL, 1.5 MiB) and boot-chain depth

| Factor | SHA-256 MB/s | D44 total ms | D65 total ms | Max image @100 ms (D44, MiB) |
|---:|---:|---:|---:|---:|
| ×1 | 12 | 179.02 | 199.52 | 0.62 |
| ×2 | 24 | 89.54 | 99.79 | 1.82 |
| ×4 | 48 | 44.79 | 49.92 | 4.22 |
| ×8 | 96 | 22.42 | 24.98 | 9.02 |
| ×16 | 192 | 11.24 | 12.52 | 18.62 |
| ×32 | 384 | **5.64** | 6.28 | 37.81 |
| ×64 | 768 | 2.85 | 3.17 | 76.19 |

**Chain depth** (HSM_SHA_ECC, 1.5 MiB app + 32 KiB per bootloader stage, hybrid on every
stage): D44 depth 1→4 = 21.50 / 36.00 / 50.50 / 65.00 ms; D65 = 27.70 / 48.40 / 69.10 /
**89.80 ms** (each stage ≈ 14.50 ms D44 / 20.70 ms D65). A 4-stage hybrid chain stays
inside 100 ms but not 30 ms; a ×32 hash/verify accelerator brings 1.5 MiB D44 to 5.64 ms.

### Table 30 — Verify-flood DoS model (hybrid D65, 64 KiB, HSM_SHA_ECC) and floor/trial sweeps

| Retry attempts (legacy, ML-DSA first) | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---:|---:|---:|---:|---:|---:|
| Legacy elapsed ms | 20.85 | 41.65 | 62.44 | 83.24 | **104.04** | **124.84** |
| Hardened fast-fail ms | 2.05 | 2.05 | 2.05 | 2.05 | 2.05 | 2.05 |

**Rollback-floor sweep** (floor 12, real `boot()` calls): svn 10–11 → legacy boots,
hardened `ANTI_ROLLBACK_REJECTED`; svn 12–14 → both boot. **Counter size**: 8/16/24/32-bit
OTP counter = 2^8…2^32 increments (256 … 4.29×10^9). **Trial policy (8 cells)**: confirm →
`BOOT_OK`; unconfirmed attempt 1/2 → `SAFE_STATE TRIAL_UNCONFIRMED`; attempt 2/2 with a
permitted fallback → `BOOT_OK` v12 slot A; attempt 2/2 without a permitted fallback →
`RECOVERY TRIAL_EXHAUSTED`.

### Table 31 — Stateful HBS (SP 800-208) parameter model — modelled, not executed

Sizes follow RFC 8554 §5.4 (`12 + n(p+1) + m·h`) and RFC 8391 §5.3
(`4 + n + (len+h)·n`); verify cost is a WOTS+ chain hash-call count (`p·(2^w−1)/2 + h`)
converted at one SHA-256 compression per call.

| Parameter set | Sig B | Capacity | Verify calls | HW 220 MB/s ms | SW 12 MB/s ms | Fits 8 KiB |
|---|---:|---:|---:|---:|---:|:--:|
| LMS_SHA256_M32_H10_W8 | 1,452 | 2^10 | 4,345 | 1.264 | 23.17 | ✅ |
| LMS_SHA256_M32_H10_W4 | 2,508 | 2^10 | 512 | 0.149 | 2.73 | ✅ |
| LMS_SHA256_M32_H20_W8 | 1,772 | 2^20 | 4,355 | 1.267 | 23.23 | ✅ |
| LMS_SHA256_M32_H25_W8 | 1,932 | 2^25 | 4,360 | 1.268 | 23.25 | ✅ |
| LMS_SHA256_M32_H25_W1 | 9,324 | 2^25 | 157 | 0.046 | 0.84 | ❌ |
| LMS_SHA256_M24_H20_W8 | 1,140 | 2^20 | 4,355 | 1.267 | 23.23 | ✅ |
| HSS_SHA256_H10_W8_L2 | 2,964 | 2^20 | 8,690 | 2.528 | 46.35 | ✅ |
| XMSS-SHA2_10_256 | 2,500 | 2^10 | 2,195,432 | 638.67 | 11,709 | ✅ |
| XMSS-SHA2_20_192 | 1,732 | 2^20 | 1,671,162 | 486.16 | 8,913 | ✅ |
| XMSSMT-SHA2_20/2_256 | 4,963 | 2^20 | 4,390,864 | 1,277.34 | 23,418 | ✅ |
| XMSSMT-SHA2_60/3_256 | 8,392 | 2^60 | 6,586,326 | 1,916.02 | 35,127 | ❌ |

LMS with w=8 or w=4 is the only SP 800-208 family whose verify cost fits a cold-boot
budget on an accelerated hash (1.3 ms / 0.15 ms at 220 MB/s); XMSS (w=16 chains) is two
to three orders of magnitude slower to verify and is usable only as a signing-time or
rarely-verified anchor. w=1 and XMSS^MT 60/3 also exceed the 8 KiB manifest header.

### Table 32 — Host micro-benchmark of the real primitives (cryptography 50.0.2 / OpenSSL 4.x, n = 50)

| Operation | Mean ms | Operation | Mean ms |
|---|---:|---|---:|
| ECDSA P-256 sign | 0.026 | ML-DSA-44 sign / verify | 0.657 / 0.125 |
| ECDSA P-256 verify | 0.084 | ML-DSA-65 sign / verify | 0.855 / 0.196 |
| hybrid D44 sign / verify | 0.595 / **0.213** | hybrid D65 sign / verify | — / **0.271** |

Host CPU reference only; the MCU engine values above are the design point. Hybrid
verification ≈ ECDSA verify + ML-DSA verify (0.084 + 0.125 ≈ 0.21 ms).

## 6.6 TARA Mapping (ISO/SAE 21434 · UNECE R155 Annex 5)

| ID | Threat | Annex 5 | Feasibility (legacy) | Impact | Controls | Req. |
|---|---|---|---|---|---|---|
| T1 | Firmware tamper / unauthorised image (A1, A3) | 4.3.1 | High | Severe | OTP suite mask, AND-hybrid, bound manifest, length bound, root pin | R1–R4 |
| T2 | Downgrade to vulnerable release (A2, A6) | 4.3.4 / R156 RxSWIN | High | Major | OTP monotonic floor, fallback floor, floor advance on confirm | R5, R9 |
| T3 | Signing-state compromise → HBS index reuse (A5) | 4.3.2 | Medium | Severe | HSM-monotonic signer, OTP last-leaf gate | R6 |
| T4 | Boot-loop DoS / latency exhaustion (A4) | 4.3.7 | Medium | Moderate | 8 KiB cap, ECDSA fast-fail, ≤1 verify/slot, budget-safe state | R7 |
| T5 | TOCTOU flash swap between check and use | 4.3.3 | Low | Severe | hash-at-use re-hash | R8 |
| T6 | Slot-table pointer tamper | 4.3.1 | Low | Major | OTP-authenticated slot table | R3 |
| T7 | IDS blind to blocked attempts | 4.3.4 | — | Major | 18-rule IDS on hardened trace | R10 |

## 6.7 Limitations & Threats to Validity

* **Latency figures are a deterministic model**, not silicon measurements; engine
  anchors come from three independent MCU studies that themselves vary by up to ~6× for
  the same core family (compiler, memory placement, cache). The model's purpose is the
  boundary map (image-size, acceleration, chain depth), not an absolute WCET claim.
* **HBS is modelled**, except the explicitly labelled 16-bit toy Lamport OTS used for
  A5. Real LMS/HSS/XMSS verification, LM-OTS chain math and the multi-tree state
  machinery are not executed; the leaf-index gate and HSM monotonic signer are the
  transferable mechanism.
* **HSM_PQC engine numbers include a 128 KiB pre-hash** in the cited vendor figure, so
  the model slightly double-counts hash time for that engine; `HSM_SHA_ECC` is the
  default for that reason.
* A real ECU boot chain has hardware-specific power-loss states around counter/fuse
  updates; the trial/confirmation state machine is modelled at the policy level (floor
  advances only on confirm, bounded attempts, fallback floor), not cycle-accurate.
* No real ECU, ROM, OTP fuse or OEM key material is used; all keys are generated per
  process (FIPS 204 / FIPS 186-5 via `cryptography`).

## 6.8 Compound Multi-Step Chains C1–C6 and Deeper Grids (2027-01-02 Refinement)

Added `sboot/compound_sweep.py` + `tests/test_compound_sweep.py`: **109 → 122 tests OK (+13)**.
Existing attack (A1–A6, 8 probes: VULNERABLE 8/8 → HARDENED 8/8) and benign (B1–B8) suites
are unchanged and re-verified as a regression check.

Six **chained, multi-step campaigns** combine the single surfaces (suite downgrade, rollback,
tail injection, verify-flood DoS, stateful HBS leaf-index reuse, A/B fallback). Each chain
runs the same artifacts against VULNERABLE and HARDENED bootloaders; a rejected step ends
the campaign early (fail-closed).

### Table 33 — Compound chains C1–C6 (VULNERABLE vs. HARDENED)

| Chain | Composition | VULNERABLE outcome | HARDENED outcome |
|---|---|---|---|
| **C1** | suite downgrade → 512 B unsigned tail | step 1 classical boot 2.348 ms; step 2 boots 66,048 B (64 KiB + **512 B tail**) | blocked at step 1 `SUITE_DOWNGRADE_REJECTED` (0.05 ms) |
| **C2** | writable-floor rollback → trial health-fail 2/2 → A/B fallback | step 1 boots v11 below OTP floor 13 (14.648 ms); step 2 fallback boots v11 **svn 11 < floor 13** (29.296 ms, slot 0) | blocked at step 1 `ANTI_ROLLBACK_REJECTED` (14.648 ms) |
| **C3** | verify-flood (bad-ECDSA D65) → retry to unbound identity-swapped manifest | step 1 6 retries **123.3 ms `BOOT_BUDGET_EXCEEDED`** (`dos_hit`); step 2 attempt 2 boots slot 1 image (target ECU9 / hw 7 / slot 0) in **35.198 ms** | step 1 fast-fail **2.05 ms**, 1 attempt, `CLASSICAL_SIG_INVALID`; step 2 blocked (SAFE_STATE) |
| **C4** | HBS leaf-42 reuse → forged rollback + writable-floor rewrite | step 1 forged manifest (svn 12) boots 1.612 ms; step 2 forged **svn 10 < floor 12** boots attacker image | blocked at step 1 `HBS_INDEX_REUSED` (1.612 ms) |
| **C5** | 60 kB oversized manifest DoS → length-unbound 512 B tail | step 1 6 retries **123.3 ms `BOOT_BUDGET_EXCEEDED`**; step 2 hybrid D44 + **512 B tail** boots 66,048 B (14.648 ms) | step 1 `MANIFEST_TOO_LARGE` (0.00 ms); step 2 `MANIFEST_LENGTH_MISMATCH` |
| **C6** | classical downgrade + rollback + A/B fallback | step 1 classical v11 boots (2.348 ms); step 2 health-fail 2/2 → fallback boots **classical v11 svn 11 < floor 12** (4.696 ms) | blocked at step 1 `SUITE_DOWNGRADE_REJECTED` (0.05 ms) |

**Result: VULNERABLE 6/6 chains achieve their goal → HARDENED 6/6 blocked** (every chain
stops at its first rejected step).

### Table 34 — Grid G1: acceleration × image size × hybrid suite (70 rows)

| Accel ×base | Suite | 64 KiB | 1,536 KiB | 4,096 KiB | Max image in 100 ms |
|---|---|---|---|---|---|
| ×1 | D44 | 53.411 ms | 179.022 ms | 397.475 ms | 0.62 MiB |
| ×1 | D65 | 73.911 ms | 199.522 ms | 417.975 ms | 0.38 MiB |
| ×8 | D44 | 6.720 ms | 22.422 ms | 49.728 ms | 9.02 MiB |
| ×8 | D65 | 9.283 ms | 24.984 ms | 52.291 ms | 8.77 MiB |
| ×64 | D44 | 0.884 ms | 2.846 ms | 6.260 ms | 76.19 MiB |
| ×64 | D65 | 1.204 ms | 3.167 ms | 6.580 ms | 75.94 MiB |

At ×1 (SW_NOACCEL) only 64 KiB hybrid fits the 100 ms budget; ×8 fits all sizes ≤ 4 MiB;
×64 raises the D44 100 ms ceiling to 76.19 MiB. Hash share exceeds verify time above ≈ 64 KiB
at ×1 (349.5 ms hash vs 47.9 ms verify at 4 MiB).

### Table 35 — Grid G2: verify-retry bursts × boot budget × profile (40 rows, real `boot()` calls)

| Budget | Retries | VULNERABLE | HARDENED (all retries) |
|---|---|---|---|
| 30 ms | 2 | 41.1 ms `BOOT_BUDGET_EXCEEDED` | 2.05 ms, 1 attempt, `CLASSICAL_SIG_INVALID`, within budget |
| 30 ms | 6 | 123.3 ms `BOOT_BUDGET_EXCEEDED` | 2.05 ms, 1 attempt, within budget |
| 50 ms | 6 | 123.3 ms `BOOT_BUDGET_EXCEEDED` | 2.05 ms, 1 attempt, within budget |
| 100 ms | 2 / 4 | 41.1 / 82.2 ms `CLASSICAL_SIG_INVALID` (within budget) | 2.05 ms, 1 attempt, within budget |
| 100 ms | 6 / 8 | **123.3 / 164.4 ms `BOOT_BUDGET_EXCEEDED`** | 2.05 ms, 1 attempt, within budget |
| 150 ms | 6 | 123.3 ms `CLASSICAL_SIG_INVALID` (within budget) | 2.05 ms, 1 attempt, within budget |

Legacy latency scales linearly at 20.55 ms/attempt (ML-DSA-65 18.5 + ECDSA 2.0 + parse 0.05);
it exceeds a 100 ms budget from 6 retries and 30 ms from 2 retries. Hardened ECDSA fast-fail
holds every cell at **2.05 ms, 1 attempt** regardless of the retry knob.

### Table 36 — Grid G3: HBS (LM-OTS) tree height × Winternitz w — size vs. verify time (30 rows)

| Height | w | LM-OTS chains p | Signature B | Hash calls | SW_NOACCEL ms | HSM_SHA_ECC ms | Fits 64 KiB in 100 ms | Fits 8 KiB header |
|---|---|---|---|---|---|---|---|---|
| 10 | 4 | 67 | 2,508 | 512 | 2.731 | 0.149 | ✔ | ✔ |
| 10 | 8 | 34 | 1,452 | 4,345 | 23.173 | 1.264 | ✔ | ✔ |
| 10 | 16 | 19 | 972 | 622,592 | 3,320.491 | **181.118** | ✘ | ✔ |
| 20 | 4 | 67 | 2,828 | 522 | 2.784 | 0.152 | ✔ | ✔ |
| 20 | 8 | 34 | 1,772 | 4,355 | 23.227 | 1.267 | ✔ | ✔ |
| 20 | 16 | 19 | 1,292 | 622,602 | 3,320.544 | **181.121** | ✘ | ✔ |
| 25 | 4 | 67 | 2,988 | 527 | 2.811 | 0.153 | ✔ | ✔ |
| 25 | 8 | 34 | 1,932 | 4,360 | 23.253 | 1.268 | ✔ | ✔ |
| 25 | 16 | 19 | 1,452 | 622,607 | 3,320.571 | **181.122** | ✘ | ✔ |

Winternitz w=8 is the sweet spot (1.45–1.93 kB signature, 1.26–1.27 ms on the HSM engine);
w=4 halves verify cost but inflates the signature to 2.5–3.0 kB; w=16 shrinks the signature
below 1.5 kB but explodes hash calls to 622,592 (181 ms on HSM_SHA_ECC, 3.32 s on
SW_NOACCEL), breaking the 100 ms budget at every height. All grid parameter sets fit the
8 KiB manifest header bound.

## References

1. NIST — *FIPS 204: Module-Lattice-Based Digital Signature Standard* (ML-DSA), 2024-08-13.
2. NIST — *FIPS 186-5: Digital Signature Standard (DSS)*; *SP 800-186: Recommendations for Discrete Logarithm-based Cryptography*, 2023–2024.
3. NIST — *SP 800-208: Recommendation for Stateful Hash-Based Signature Schemes* (LMS/HSS, XMSS/XMSS^MT), 2020-10-29.
4. NIST — *IR 8547 (final): Transition to Post-Quantum Cryptography Standards*, 2026-10-27; NIST CSRC, *Cryptographic Algorithm Transition Timelines*, updated 2026-12-30.
5. RFC 8554 — *Leighton-Micali Hash-Based Signatures* (LMS/HSS); RFC 8391 — *XMSS: eXtended Merkle Signature Scheme*.
6. J. W. Bos, B. Carlson, J. Renes, M. Rotaru, A. Sprenkels, G. P. Waters — *Post-Quantum Secure Boot on Vehicle Network Processors*, 2022, doi:10.13154/294-9372.
7. P. Jungklass et al. (IAV) — *Crypto-Agility in Automotive Real-Time Systems in Context of Post-Quantum Cryptography*, SOS 2025 (AURIX TC397 measurements).
8. M.-H. Kim, H. Kwon, E. Kim, K. Lee — *Secure Boot for Automotive ECUs with Resource-Efficient ML-DSA Verification and Inter-Core Memory Isolation*, JKIIT 2026, doi:10.14801/jkiit.2026.24.11.163.
9. *Post-Quantum Secure Boot on the Infineon AURIX TC375TP*, Politecnico di Torino thesis, 2026 (TU Delft repository copy, arXiv/IR 2026).
10. D. Lacamera (wolfSSL) — *Hybrid Post-Quantum + Classical Secure Boot for SmallSats*, SmallSat Europe 2026, SSE26-093; wolfBoot secure bootloader (LMS/HSS, XMSS/XMSS^MT, ML-DSA, hybrid).
11. A. Wagner, F. Oberhansl, M. Schink — *To be, or not to be stateful: post-quantum secure boot using hash-based signatures*, Journal of Cryptographic Engineering, 2024, doi:10.1007/s13389-024-00362-4.
12. T. Wiggers, K. Bashiri, S. Kölbl, J. Goodman, S. Kousidis — *Hash-based Signatures: State and Backup Management*, draft-ietf-pquip-hbs-state-04, 2026-02-27.
13. Espressif — *Bootloader TOCTOU Vulnerability in Anti-rollback Scheme*, GHSA-22x6-3756-pfp8 (CWE-367), 2024-03-25.
14. Uptane — *Uptane Standard 2.1.0* and *Deployment Best Practices v2.1.0* (rollback, A/B banks).
15. Android Verified Boot (AVB) / wolfBoot A/B trial-boot and rollback-index guidance; UNECE Regulation No. 156 (RxSWIN) and Regulation No. 155, Annex 5; ISO/SAE 21434:2021.
16. US12531724B2 (2026-01-20) / US20250015981A1 (2025-01-09) — *Post-quantum cryptography for secure boot* (PQC reference signature over a signed list of classical boot-stage signatures).
17. US20220284104A1 (2022-09-08) — *Secure Boot Process for a Computer System* (multi-stage secure boot with stateful HBS).
18. US11216597B2 (2020-05-14) — *Security system and method for preventing rollback attacks on silicon device firmware*.
19. US20240193275A1 (2024-06-13) — *Electronic device and secure booting method thereof* (OTP select bit pre-quantum → post-quantum).
20. CN122053213A (2026-05-15) — *Embedded firmware PQC and SM2 digital signature mixed verification method*.
21. `cryptography` 50.0.2 (OpenSSL 4.x) — FIPS 204 ML-DSA and ECDSA P-256 implementation used for the real hybrid signatures.
