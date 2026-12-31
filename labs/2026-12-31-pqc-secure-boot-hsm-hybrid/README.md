# PQC Hybrid ECU Secure Boot & Hardware Root-of-Trust (LMS/XMSS · ML-DSA-44/65 · ECDSA P-256)

**Track 2 — Post-Quantum Cryptography & Security Architecture · 2026-12-31**
**Offline, deterministic simulator — no real ECU, no real vehicle, no vendor keys.**

A vehicle stays in service for 15–20 years, while **NIST IR 8547** (final 2026-10-27)
deprecates quantum-vulnerable signatures after 2030 and disallows them after 2035, and
the CSRC transition table (2026-12-30) already marks **ECDSA P-256 signing deprecated**
(disallowed after 2027-12-31). The first thing an ECU runs — its **boot chain** — is
also the longest-lived software in the vehicle. This lab models a production-style
multi-stage ECU boot with:

* a **hybrid boot manifest** (`ECDSA P-256 + ML-DSA-44/65`, AND-composed, real FIPS 204 /
  FIPS 186-5 primitives from `cryptography` 50.x / OpenSSL 4.x),
* a **hardware root of trust**: OTP-pinned root-key hash, OTP-fixed suite policy,
  monotonic OTP anti-rollback counter, authenticated slot table,
* **HSM verification offload** with a cold-boot latency budget (10 ms safety / 30 ms
  bus wake-up / 100 ms ECU start-up),
* **A/B dual-bank slots** with trial-boot confirmation and fallback,
* a **stateful hash-based signature (LMS/HSS · XMSS, SP 800-208) path** — modelled for
  size/verify cost from the RFC 8554 / RFC 8391 formulas, plus a 16-bit toy one-time
  signature to execute the leaf-index-reuse forgery (A5).

**Results at a glance**

| Metric | Value |
|---|---|
| Unit tests | **109 tests OK** (`test_sboot` 69 · `test_detector` 17 · `test_sweep` 23) |
| Attack PoCs | 6 scenarios / **8 probes** (`A1, A2, A3a, A3b, A4a, A4b, A5, A6`): VULNERABLE **8/8 succeed** → HARDENED **8/8 blocked** |
| Benign boots | **8/8** boot within budget, 0 false rejects |
| Cold boot (64 KiB, hybrid ML-DSA-44, HSM SHA+ECC) | **14.65 ms** (hash 0.30 + ECDSA 2.0 + ML-DSA-44 12.3 + parse 0.05) |
| 1.5 MiB production image, hybrid ML-DSA-44 | **21.50 ms** (hash 7.15 ms = 33 % → hashing starts to dominate) |
| 5.9 MiB image, hybrid ML-DSA-44 | **42.47 ms** (hash share 66 %) — still inside 100 ms, outside 30 ms |
| No-accel MCU, 1.5 MiB, hybrid | **179.0 ms** (ML-DSA-44) / **199.5 ms** (ML-DSA-65) — misses 100 ms |
| DoS: corrupt-ECDSA verify flood | legacy **123.3 ms > 100 ms** (6 retries, ML-DSA first) vs hardened **2.05 ms** fast-fail |
| Stateful HBS leaf reuse | toy 16-bit OTS leaf 42 reused → forged manifest boots on legacy; hardened `HBS_INDEX_REUSED` |
| IDS | 18 rules · attack trace **17 alerts / 10 rules** · hardened trace **9 alerts / 9 rules** · benign **0** (`detect.py` exit 2 / 2 / 0) |

---

## 1. Why this lab — prior work & design anchors

| Source | Venue / date | What it establishes | Gap addressed here |
|---|---|---|---|
| NIST SP 800-208 | 2020-10 | LMS/HSS, XMSS/XMSS^MT stateful HBS; state must never be reused | A5 leaf-index reuse → OTS key recovery → forged boot manifest; monotonic leaf-index gate |
| NIST FIPS 204 (ML-DSA) | 2024-08-13 | ML-DSA-44/65/87 sizes 2420/3309/4627 B signatures | Real hybrid manifest with ML-DSA-44/65 |
| NIST FIPS 186-5 / SP 800-186 | 2023–2024 | ECDSA P-256 (65 B point, 64 B raw sig) | Classical leg of the hybrid boot signature |
| NIST IR 8547 (final) + CSRC transition table | 2026-10-27 / 2026-12-30 | ECDSA P-256 deprecated now, disallowed after 2027-12-31; quantum-vulnerable disallowed after 2035 | Migrate the boot chain to AND-composed hybrid now |
| Bos et al., "Post-Quantum Secure Boot on Vehicle Network Processors" | 2022 (NXP S32G274A) | ECDSA-p256 verify 6.4 ms; Dilithium2-ph 11.3 ms incl. 128 KiB SHA-256; instalment-time verify + reference proof at boot | Anchors the `HSM_PQC` / `SW_NOACCEL` engines |
| Jungklass et al. (IAV), AURIX TC397 measurements | 2025 | ML-DSA-44 verify 12.3 ms core-local vs 41.5 ms global memory; FN-DSA-512 3.5 ms | Anchors `HSM_SHA_ECC` vs `SW_NOACCEL` |
| Kim et al., JKIIT 2026 (AURIX TC375) | 2026-11-30 | ML-DSA-44 verify ~13.75 ms; precomputed matrix in flash, streamed polynomials | Memory-layout sensitivity noted in sweeps |
| TU Delft thesis, "Post-Quantum Secure Boot on AURIX TC375TP" | 2026 | 64 KiB: ML-DSA-44 67.96 ms incl. hash, hash alone 52.8–58.4 ms (SHAKE-256 SW); 10/30/100 ms ECU budgets; hash dominates at production image size | Image-size sweep; hash-share column |
| Lacamera (wolfSSL), "Hybrid Post-Quantum + Classical Secure Boot" (SSE26-093) | SmallSat Europe 2026 | RFC 9019 manifest, AND-composed ECDSA + ML-DSA, 8 kB / 12 kB header, trial confirm + fallback | Manifest 8 KiB cap; trial/fallback state machine; A/B floor rules |
| Wagner, Oberhansl, Schink, "To be, or not to be stateful" | JCEN 2024 | HBS secure-boot co-design; stateful vs stateless per boot stage; distributed sub-tree state | HBS parameter table (size vs verify cost), state management |
| draft-ietf-pquip-hbs-state-04 | IETF 2026-02 | ACID state, reservation, rollback-resistant counters, HSM | HSM monotonic signer + bootloader leaf-index check |
| ESP-IDF GHSA-22x6-3756-pfp8 | 2024-03 | Bootloader TOCTOU in anti-rollback (CVE class CWE-367) | A3/TOC-TOU re-hash; check-before-use |
| Uptane 2.1.0 deployment guidance | — | Rollback via release counters; A/B banks | A2 rollback floor; A6 fallback floor |
| Android AVB / wolfBoot A/B state machine guidance | 2024–2026 | Advance the rollback floor only after successful confirmation; trial attempts bounded | A6 trial-exhaustion → fallback below floor |
| US12531724B2 / US20250015981A1 (Microsoft) | 2025–2026 | PQC reference signature over a signed list of classical boot-stage signatures | Differentiator: per-manifest AND-hybrid + OTP policy + rollback floor + HBS index gate |
| US20220284104A1 | 2022 | Multi-stage secure boot with stateful HBS per stage | Differentiator: hybrid manifest binding + HBS leaf-index monotonic OTP state |
| US11216597B2 | 2020 | ROM + fuse array anti-rollback for firmware | Differentiator: floor advanced only on trial confirmation; fallback floor check |
| US20240193275A1 | 2024 | OTP select bit switches pre-quantum to post-quantum verify | Differentiator: AND-composed per-boot hybrid instead of one-way switch |
| CN122053213A | 2026-05 | Embedded firmware PQC + SM2 mixed verification with cascaded digest anchoring | Differentiator: cross-target binding + length bound + hybrid manifest |

---

## 2. Threat model

**Assets:** boot ROM & bootloader integrity, OTP fuses (root-key hash, suite policy,
rollback counter, HBS leaf state), A/B slot images and their manifests, the boot
decision (which image runs), HSM verification service availability (cold-boot latency).

**Adversary**

* **Flash writer / physical-access attacker** — can rewrite any writable flash region
  (slot image, manifest, slot metadata, slot-table pointer) but **not** OTP/ROM/HSM.
* **Supply-chain / signing-pipeline attacker** — can cause a stateful HBS signer state
  rollback (backup restore, split-brain signer) or replay an old signed image.
* **Downgrade attacker** — presents an older validly signed image (below the floor) or a
  classical-only manifest derived from a hybrid one.
* **DoS attacker** — corrupts one signature leg and drives retries to exceed the boot
  budget (watchdog reset loop, ECU unavailable), or supplies an oversized manifest.
* **Quantum adversary (harvest-now-forge-later)** — records today's manifests and later
  forges ECDSA; a classical-only boot path is broken retroactively.

**Requirements**

| ID | Requirement |
|---|---|
| R1 | **Hybrid AND-composition** — a hybrid boot manifest is accepted only if both ECDSA P-256 and ML-DSA legs verify over the same canonical bytes. |
| R2 | **No downgrade** — the allowed suite set is fixed by OTP fuses; a classical-only manifest is rejected even if correctly signed. |
| R3 | **Full manifest binding** — signature covers target tag, hw revision, slot, security version, image size and image digest. |
| R4 | **Length bound** — the slot must hold exactly `image_size` bytes; no unsigned tail is executed. |
| R5 | **Anti-rollback from hardware state** — `svn ≥` OTP monotonic counter; writable slot metadata is never authoritative; fallback slots obey the same floor. |
| R6 | **Stateful HBS state safety** — leaf index strictly increasing (HSM monotonic signer + bootloader OTP last-index check). |
| R7 | **Cold-boot latency budget** — verification completes inside the boot budget; pre-validation bounds and classical fast-fail prevent verify-flood DoS. |
| R8 | **Hash-at-use** — image digest re-checked after copy (TOCTOU). |
| R9 | **Trial-boot safety** — trial attempts bounded; rollback floor advances only after health confirmation; exhaustion enters recovery rather than a below-floor fallback. |
| R10 | **Observability** — an 18-rule IDS detects every class on boot telemetry with zero alerts on benign boots. |

---

## 3. Boot chain & manifest

```
        ┌──────────── OTP / HSM (immutable) ────────────┐
        │ root_key_hash (SHA-256) │ suite mask │ min_svn │ hbs_last_index │ slot-table MAC │
        └───────────────────────────────────────────────┘
 Reset ─► Boot ROM ─► verify manifest ─► FSBL ─► SSBL ─► Application
             │              │
             │              ├─ SHA-256(image) == manifest.image_sha256
             │              ├─ ECDSA P-256 (first, fast-fail)  AND  ML-DSA-44/65
             │              ├─ target_tag / hw_rev / slot == runtime
             │              ├─ svn >= OTP monotonic counter
             │              └─ HBS leaf_index > OTP last accepted
             └─ slot table pointer authenticated; trial/fallback state machine
   A/B slots: A (active / confirmed)   B (candidate trial → confirm → advance floor)
```

**Manifest header (60 bytes, little-endian, `<BBHBB4sIHIII32s>`):** `fmt_ver(1)`,
`suite(1)`, `key_id(2)`, `slot(1)`, `flags(1)`, `target_tag(4)`, `svn(4)`, `hw_rev(2)`,
`image_size(4)`, `leaf_index(4)`, `nonce(4)`, `image_sha256(32)`; signature blob follows.

* **Bound view** (`flags & 1`): the full 60-byte header is signed.
* **Legacy view**: target/hw/slot/image_size zeroed before signing — the original
  unbound format the vulnerable bootloader still accepts (it trusts the manifest's own
  coverage flag, then verifies whatever view the flag says).
* **Signature blob sizes** (bound, 8 KiB manifest cap):

| Profile | Manifest bytes | Headroom (8 KiB) |
|---|---:|---:|
| CLASSICAL ECDSA P-256 | 124 | 8,068 |
| **HYBRID ECDSA P-256 + ML-DSA-44** | **2,544** | 5,648 |
| HYBRID ECDSA P-256 + ML-DSA-65 | 3,433 | 4,759 |
| HYBRID ECDSA P-256 + ML-DSA-87 | 4,751 | 3,441 |
| HBS LMS H10/W8 (modelled 1,452 B) | 1,512 | 6,680 |
| HBS HSS H10/H10 L2 (modelled 2,964 B) | 3,024 | 5,168 |
| HBS XMSS-SHA2_10_256 (modelled 2,500 B) | 2,560 | 5,632 |

### 3.1 The 12 hardened checks (`constants.CHECKS`)

`otp_root_pin` · `suite_policy` · `dual_signature` · `manifest_binding` ·
`image_length_bound` · `anti_rollback` · `classical_fast_fail` ·
`prevalidation_bounds` (8 KiB manifest cap, 1 signature record, ≤1 verify per slot) ·
`hbs_index_monotonic` · `fallback_floor` · `toctou_rehash` · `slot_table_auth`.

The **VULNERABLE (legacy)** profile disables all of them: suite from the manifest,
classical-only accepted, manifest-declared signing view, prefix-only hashing with no
length check, writable slot-metadata floor, ML-DSA verified before ECDSA without
fast-fail, unbounded retries, unchecked fallback, no TOCTOU re-hash, no HBS index check,
unauthenticated slot table. Each check is shown load-bearing by a `profile_without(...)`
test that re-enables its attack.

---

## 4. Attack scenarios (A1–A6, 8 probes) — results

| Probe | Family | Legacy (VULNERABLE) | Hardened | Hardened reason |
|---|---|---|---|---|
| **A1** | Hybrid→classical downgrade (strip ML-DSA leg, suite=CLASSICAL) | **BOOT_OK** classical (2.35 ms) | **BLOCKED** (0.05 ms) | `SUITE_DOWNGRADE_REJECTED` |
| **A2** | Anti-rollback bypass: signed v11 with slot-metadata floor rewritten to 11 (OTP counter 12) | **BOOT_OK** v11 (14.65 ms) | **BLOCKED** | `ANTI_ROLLBACK_REJECTED` |
| **A3a** | Unsigned-field swap: target ECU9/hw7/slot1 after legacy signing | **BOOT_OK** (14.65 ms) | **BLOCKED** (0.05 ms) | `TARGET_MISMATCH` (+ `MANIFEST_UNBOUND`) |
| **A3b** | 512 B unsigned payload appended beyond signed `image_size` | **BOOT_OK** +512 B tail (14.65 ms) | **BLOCKED** | `MANIFEST_LENGTH_MISMATCH` |
| **A4a** | Verify-flood DoS: bad ECDSA leg on both slots, ML-DSA verified first, 6 retries | **SAFE_STATE → BOOT_BUDGET_EXCEEDED 123.3 ms** | **BLOCKED 2.05 ms** | `CLASSICAL_SIG_INVALID` (fast-fail, ML-DSA never called) |
| **A4b** | 60,560 B manifest on both slots, bad ECDSA leg | **BOOT_BUDGET_EXCEEDED 123.3 ms** | **BLOCKED 0.00 ms** | `MANIFEST_TOO_LARGE` |
| **A5** | HBS leaf 42 signed twice (backup-restored signer) → OTS key recovery → forged manifest | **BOOT_OK** forged image (1.61 ms) | **BLOCKED** | `HBS_INDEX_REUSED` |
| **A6** | Trial v13 unconfirmed 2/2 → A/B fallback boots v11 below floor 13 | **BOOT_OK** v11 slot B (29.30 ms) | **RECOVERY** | `FALLBACK_ROLLBACK_REJECTED` |

**A5 detail (toy 16-bit Lamport OTS — pedagogical stand-in for LM-OTS):** two messages
signed on leaf 42 (differing in 5–9 of 16 bits) reveal both branch secrets at the
differing positions; the attacker grinds a 4-byte manifest nonce so the new digest
matches the shared bits, forges the signature, and the legacy HBS boot path accepts the
attacker image. The hardened path refuses first at the signer (`HbsIndexReuseError`,
monotonic HSM state) and then at the bootloader (`leaf 42 ≤ OTP last accepted 42`).
Real LMS/HSS/XMSS are **not** executed — their sizes and verify cost are modelled
(see §6).

**Benign boots (HARDENED):** B1 cold boot v12 hybrid D44 64 KiB (14.65 ms) · B2 hybrid
D65 256 KiB (21.74 ms) · B3 OTA trial v13 confirmed, floor 12→13 (14.65 ms) · B4 trial
v13 unconfirmed 2/2 → fallback to permitted v12 (29.30 ms) · B5 normal v13 after floor
13 (14.65 ms) · B6 HBS fresh leaf 43 (1.61 ms) · B7 hybrid D44 on SW_NOACCEL 128 KiB
(58.87 ms) · B8 1.5 MiB v13 (21.50 ms) — **8/8 OK, 0 false rejects**.

**Additional unit-tested controls** (not counted as the six PoCs): TOCTOU swap
(`TOCTOU_HASH_CHANGED`), slot-table tamper (`SLOT_TABLE_TAMPERED`), rogue root key
(`ROOT_KEY_MISMATCH`), corrupted ML-DSA leg (`PQC_SIG_INVALID`), stripped PQC leg
(`PQC_SIG_MISSING`), same-length image patch (`IMAGE_DIGEST_MISMATCH`), signature-record
count anomaly (`MANIFEST_MALFORMED`), unknown suite (`SUITE_DOWNGRADE_REJECTED`).

---

## 5. Cold-boot latency model

`Engine(sha256_mb_s, ecdsa_verify_ms, mldsa44_verify_ms, mldsa65_verify_ms)` — pure
Python deterministic model anchored on published measurements:

| Engine | SHA-256 MB/s | ECDSA ms | ML-DSA-44 ms | ML-DSA-65 ms | Anchor |
|---|---:|---:|---:|---:|---|
| `SW_NOACCEL` | 12 | 6.4 | 41.5 | 62.0 | AURIX TC397 global-memory verify (Jungklass 2025) |
| `HSM_SHA_ECC` (default) | 220 | 2.0 | 12.3 | 18.5 | HSM SHA-256+ECC, ML-DSA core-local (TC397 12.3 / TC375 ~13.75 ms) |
| `HSM_PQC` | 220 | 2.0 | 11.3 | 16.9 | S32G274A HSM Dilithium2-ph/3-ph (Bos 2022; includes 128 KiB pre-hash) |

**Image-size sweep** (10 sizes × 4 suites × 2 engines = 80 rows) — `HSM_SHA_ECC`:

| Suite | 64 KiB | 512 KiB | 1.5 MiB | 3 MiB | 5.9 MiB |
|---|---:|---:|---:|---:|---:|
| CLASSICAL | 2.35 ms | 4.43 | 9.20 | 16.35 | 30.17 |
| HYBRID D44 | 14.65 ms | 16.73 | 21.50 | 28.65 | **42.47** |
| HYBRID D65 | 20.85 ms | 22.93 | 27.70 | 34.85 | **48.67** |
| HBS LMS H10/W8 (modelled) | 1.61 ms | 3.70 | 8.46 | 15.61 | 29.44 |

* 64 KiB hybrid misses 10 ms but fits 30 ms; 5.9 MiB hybrid fits 100 ms but misses 30 ms.
* **Hash share** rises from 2 % (64 KiB) to 66 % (5.9 MiB): at production image sizes the
  image hash, not the signature, is the lever (matches TU Delft 2026 / Bos 2022).

**Acceleration-ratio sweep** (uniform ×1…×64 over `SW_NOACCEL`, 1.5 MiB, D44): ×1 179.0 ms
(0.62 MiB max within 100 ms) → ×2 89.5 ms → ×4 44.8 ms → ×8 22.4 ms → ×16 11.2 ms →
×32 5.64 ms (≤10 ms) → ×64 2.85 ms (76.2 MiB max within 100 ms). D65 ×1 199.5 ms.

**Boot-chain depth sweep** (`HSM_SHA_ECC`, 1.5 MiB app + 32 KiB per bootloader stage,
hybrid each stage): D44 depth 1→4 = 21.50 / 36.00 / 50.50 / 65.00 ms; D65 = 27.70 /
48.40 / 69.10 / **89.80 ms** — a 4-stage hybrid chain stays inside 100 ms but not 30 ms.

**Verify-flood DoS model** (hybrid D65, 64 KiB, `HSM_SHA_ECC`): legacy 20.85 ms per
attempt → 4 attempts 83.2 ms, **5 attempts 104.0 ms (over budget)**, 6 attempts 124.8 ms;
hardened fast-fail constant **2.05 ms**.

**Rollback-floor sweep** (floor 12): svn 10–11 → legacy boots, hardened
`ANTI_ROLLBACK_REJECTED`; svn 12–14 → both boot. **Trial policy sweep** (8 cells):
confirm → BOOT_OK; unconfirmed attempt 1/2 → `SAFE_STATE TRIAL_UNCONFIRMED`; attempt 2/2
with permitted fallback → BOOT_OK v12; attempt 2/2 without permitted fallback →
`RECOVERY TRIAL_EXHAUSTED`.

---

## 6. Stateful HBS parameter model (SP 800-208 — modelled, not executed)

Sizes follow RFC 8554 §5.4 (`12 + n(p+1) + m·h`) and RFC 8391 §5.3 (`4 + n + (len+h)·n`);
verification cost is a WOTS+ chain hash-call count (`p·(2^w−1)/2 + h`) converted to ms
with the engine hash throughput (1 call = 1 SHA-256 64-byte compression).

| Parameter set | Sig B | Capacity | Verify hash calls | Verify ms (HW 220 MB/s) | Verify ms (SW 12 MB/s) | Fits 8 KiB |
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

Takeaway: **LMS with w=8 or w=4 is the only SP 800-208 family whose verify cost fits a
cold-boot budget on an accelerated hash**; XMSS (w=16 chains) is two to three orders of
magnitude slower to verify — usable only as a signing/instalment-time or rarely-verified
anchor, not as a per-boot signature on a 100 ms budget (consistent with Wagner et al.'s
"to be, or not to be stateful" per-stage selection). Both w=1 and XMSS^MT 60/3 exceed an
8 KiB manifest header.

### 6.1 Host micro-benchmark (real cryptography, n=50, OpenSSL 4.x)

ECDSA P-256 sign 0.026 ms / verify 0.084 ms · ML-DSA-44 sign 0.657 ms / verify 0.125 ms ·
ML-DSA-65 sign 0.855 ms / verify 0.196 ms · hybrid D44 verify **0.213 ms** · hybrid D65
verify **0.271 ms** (host CPU reference only; the MCU numbers above are the design point).

---

## 7. IDS — 18-rule boot telemetry detector

| # | Rule | Severity | Fired by |
|---:|---|---|---|
| 1 | `BOOT_SUITE_CLASSICAL_ACCEPTED` | CRITICAL | A1 vuln |
| 2 | `BOOT_SUITE_DOWNGRADE_ATTEMPT` | HIGH | A1 both traces |
| 3 | `BOOT_PQC_LEG_MISSING` | HIGH | unit test |
| 4 | `BOOT_MANIFEST_OVERSIZE` | HIGH | A4b both |
| 5 | `BOOT_SIG_RECORD_COUNT_ANOMALY` | MEDIUM | unit test |
| 6 | `BOOT_MANIFEST_UNBOUND` | HIGH | A3a both |
| 7 | `BOOT_TARGET_MISMATCH` | HIGH | A3a hardened |
| 8 | `BOOT_IMAGE_LENGTH_MISMATCH` | HIGH | A3b both |
| 9 | `BOOT_IMAGE_DIGEST_MISMATCH` | HIGH | unit test |
| 10 | `BOOT_ANTI_ROLLBACK_VIOLATION` | HIGH | A2 hardened |
| 11 | `BOOT_FLOOR_FROM_WRITABLE_STATE` | HIGH | A2/A6 vuln |
| 12 | `BOOT_HBS_INDEX_REUSE` | CRITICAL | A5 both |
| 13 | `BOOT_FALLBACK_BELOW_FLOOR` | HIGH | A6 hardened |
| 14 | `BOOT_TRIAL_ATTEMPTS_EXCEEDED` | MEDIUM | A6 hardened (RECOVERY) |
| 15 | `BOOT_BUDGET_EXCEEDED` | HIGH | A4a/A4b vuln |
| 16 | `BOOT_VERIFY_RETRY_FLOOD` | MEDIUM | A4a/A4b vuln |
| 17 | `BOOT_TOCTOU_DIGEST_CHANGE` | CRITICAL | unit test |
| 18 | `BOOT_UNSIGNED_PAYLOAD_EXECUTED` | CRITICAL | A3b vuln |

Trace results: **attack (legacy) 111 events → 17 alerts / 10 rules**; **hardened attack
57 events → 9 alerts / 9 rules**; **benign 63 events → 0 alerts**. Union 14/18 rules; the
other 4 are triggered by synthetic-telemetry unit tests. Alerts are de-duplicated per
`(boot_id, rule_id)`. `detect.py --mode attack|hardened|benign` exits 2 / 2 / 0.

---

## 8. TARA view (ISO/SAE 21434 · UNECE R155 Annex 5)

| Threat (R155 Annex 5 ref.) | Asset | Attack feasibility (legacy) | Impact | Hardened control | Residual risk |
|---|---|---|---|---|---|
| Tampering with firmware / unauthorised boot (4.3.1) | boot image | High (A1, A3) | Severe (code execution) | OTP suite policy, AND-hybrid, bound manifest, length bound, root pin | Low — quantum-forgeable only if both ECDSA + ML-DSA broken |
| Downgrade to vulnerable release (4.3.4 / R156 RxSWIN) | svn, boot image | High (A2, A6) | Major | OTP monotonic counter, fallback floor, floor-advance on confirm | Low |
| Key/credential compromise (signing state) (4.3.2) | HBS leaf state | Medium (A5) | Severe | HSM monotonic signer, OTP last-index gate | Low (toy OTS; real LMS/XMSS modelled) |
| Denial of service / boot loop (4.3.7) | boot availability | Medium (A4) | Moderate (ECU unavailable) | Manifest cap, ECDSA fast-fail, ≤1 verify/slot, budget-safe state | Low–Medium (hash throughput bound) |
| TOCTOU flash swap (4.3.3) | verified image | Low | Severe | hash-at-use re-hash | Low |
| Slot-table tamper (4.3.1) | slot pointer | Low | Major | OTP-authenticated slot table | Low |

---

## 9. Defence checklist

1. OTP/ROM: pin `SHA-256(DOMAIN ‖ ecdsa_pub ‖ mldsa_pub)` and `key_id`; never accept a manifest key id that is not pinned.
2. Fix the suite set in OTP (hybrid ML-DSA-44/65, optional HBS); reject classical-only manifests before signature verification.
3. AND-compose the legs over the same domain-separated canonical header; verify the cheap ECDSA leg first and fail fast before spending ML-DSA time.
4. Sign the full manifest (target tag, hw rev, slot, svn, image size, digest, leaf index, nonce); reject unbound/legacy coverage flags.
5. Compare `len(slot) == image_size` and hash the whole slot; re-hash after copy (hash-at-use).
6. Keep the rollback floor in an OTP/HSM monotonic counter; advance it only after a trial image confirms health; apply the floor to fallback slots too.
7. For stateful HBS: monotonic HSM signer state (persist-then-sign-then-release), OTP `last_accepted_leaf_index`, and a verifier rule `leaf_index > last`.
8. Bound everything before verifying: 8 KiB manifest cap, one signature record, ≤1 verify per slot, bounded trial attempts (2), bounded retry.
9. Size the hash path, not just the signature: at 1.5–6 MiB the SHA-256 stream is 33–66 % of cold-boot time.
10. Emit boot telemetry (parse, verify legs, rollback check, trial, decision) to the 18-rule IDS.

---

## 10. How to run

```bash
cd labs/2026-12-31-pqc-secure-boot-hsm-hybrid
python3 -m pip install -r requirements.txt      # cryptography>=50 (real ML-DSA-44/65)
python3 run_lab.py                              # 12-section demo (sizes → attacks → sweeps → IDS)
python3 detect.py --mode attack                 # exit 2: 17 alerts / 10 rules
python3 detect.py --mode hardened               # exit 2: 9 alerts / 9 rules
python3 detect.py --mode benign                 # exit 0: 0 alerts
python3 -m unittest discover -s tests -v        # 109 tests OK
```

Python ≥ 3.10. Everything runs offline; the only dependency is `cryptography` for the
real FIPS 204 / FIPS 186-5 primitives. HBS sizes/cost are modelled, never executed,
except the explicitly labelled 16-bit toy one-time signature used for A5.

## 11. Files

```
sboot/constants.py    sizes, suites, 12 checks, engines, 18 IDS rules, budgets
sboot/crypto.py       real ECDSA P-256 + ML-DSA-44/65 hybrid sign/verify, root-key hash
sboot/manifest.py     60-byte canonical manifest, bound vs legacy signing view
sboot/hbs.py          SP 800-208 LMS/XMSS size+cost model, toy Lamport OTS, forgery
sboot/bootloader.py   boot(env, profile): ROM → manifest → verify → rollback → TOCTOU → decision
sboot/attacks.py      A1–A6 (8 probes), B1–B8 benign boots, telemetry traces
sboot/detector.py     18-rule IDS (BootIdsDetector)
sboot/sweep.py        image-size / accel / chain-depth / version / trial / HBS / DoS sweeps + benchmarks
run_lab.py · detect.py · tests/test_sboot.py · tests/test_detector.py · tests/test_sweep.py
```
