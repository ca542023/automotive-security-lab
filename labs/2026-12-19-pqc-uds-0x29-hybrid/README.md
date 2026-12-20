# Post-Quantum Hybrid UDS 0x29 (ECDSA P-256 + ML-DSA-44 / ML-KEM-768) & In-Vehicle Bus Constraint Lab

**Lab ID:** `2026-12-19-pqc-uds-0x29-hybrid` · **Date:** 2026-12-19 · **Track 2 — PQC & security architecture**
**Scope:** ISO 14229-1 Service 0x29 APCE · hybrid classical + PQC certificates/PoO · Classic CAN / CAN-FD / DoIP transport constraints · offline simulator
**Status:** ✅ `python3 -m unittest discover -s tests` → **246 tests, OK** (212 from 2026-12-19 + 34 sweep tests added 2026-12-20) · ✅ 6/6 attack PoCs succeed on intentionally vulnerable ECU profiles and are blocked by the hardened ECU · ✅ 10-rule UDS PQC IDS (23 alerts across the attack traces) · ✅ `python3 -m pqcuds.sweep` — bitrate / bus-load / multi-ECU / error-rate sweeps (paper §2.8)

---

## 1. TL;DR

Vehicles live 15–20 years. NIST IR 8547 (Oct 2026) deprecates RSA / ECDSA / EdDSA signatures
after 2030 and disallows them after 2035 — so a car built today will outlive its diagnostic
cryptography. **UDS 0x29 Authentication (APCE)** is the modern, certificate-based diagnostic
login; making it post-quantum means carrying NIST FIPS 204 **ML-DSA** certificates and
proof-of-ownership signatures (and FIPS 203 **ML-KEM** for session keys) over in-vehicle buses
that were sized for 8-byte frames.

The arithmetic does not fit naively:

| Artifact | Bytes | Classic CAN (8 B, ISO-TP ≤ 4095 B) | CAN-FD 2 Mbps (64 B) | DoIP (MTU 1500) |
|---|---:|---:|---:|---:|
| ECDSA P-256 certificate (classical) | 437 | 64 frames · 15.7 ms | 9 frames · 2.7 ms | 1 frame · 0.05 ms |
| **ML-DSA-44 signature** | 2,420 | 347 frames · 85.4 ms | 40 frames · 13.8 ms | 2 frames · 0.22 ms |
| **Hybrid cert ECDSA + ML-DSA-44** | **4,169** | **INFEASIBLE (> 4095 B)** | **68 frames · 23.6 ms** | 3 frames · 0.37 ms |
| Hybrid cert ECDSA + ML-DSA-65 | 5,698 | INFEASIBLE | 92 frames · 32.3 ms | 4 frames · 0.51 ms |
| ML-KEM-512 ciphertext (FIPS 203) | 768 | 111 frames · 27.3 ms | 14 frames · 4.5 ms | 1 frame |
| ML-KEM-768 ciphertext (FIPS 203) | 1,088 | 157 frames · 38.6 ms | 19 frames · 6.3 ms | 1 frame |

*(Certificate sizes are a transparent lab model: 300 B X.509 envelope + ECDSA key/signature +
ML-DSA key/signature. The real DER certificates generated in §3 are 464 B classical and
4,204 B / 5,733 B hybrid containers — within ~1 % of the model. Frame counts include the
ISO-TP flow-control frame.)*

This lab models the whole problem end to end:

1. **Transport constraint simulator** (`pqcuds/bus.py`, `pqcuds/sim.py`) — Classic CAN,
   CAN-FD (2 / 5 Mbps data phase) and DoIP framing, ISO-TP segmentation, frame counts, wire
   time and bus load, plus an ECU compute profile for ML-DSA verification.
2. **Real hybrid cryptography** (`pqcuds/crypto.py`, `pqcuds/pki.py`) — ECDSA P-256 + ML-DSA-44/65
   hybrid certificates (both signatures verified), hybrid proof-of-ownership, hybrid key
   exchange ECDH P-256 + ML-KEM-768 + HKDF-SHA256 — all executed with `cryptography` 50 /
   OpenSSL 4. ML-KEM-512 is size-modelled only (the Python package exposes ML-KEM-768/1024).
3. **Certificate hash caching / pre-provisioning** — a 13-byte hash-bound cache reference
   replaces the 4,169 B certificate: **68 → 1 frame**, end-to-end authentication on CAN-FD 2 M
   drops **85.7 ms → 36.6 ms (−57 %)**.
4. **Six attack PoCs vs a hardened ECU** and a **10-rule UDS PQC IDS** (`pqcuds/attacks.py`,
   `pqcuds/detector.py`).

> ⚠️ **Educational / defensive use only.** Everything runs offline in-process against a
> simulator. No real vehicle, ECU, diagnostic adapter or third-party system is touched.

---

## 2. Background

### 2.1 Why diagnostic authentication becomes a quantum problem

| Year | Event |
|---|---|
| 2020 | ISO 14229-1 adds Service 0x29 *Authentication* (APCE / ACR) |
| 2024 | NIST publishes FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA) |
| 2025–26 | Automotive reports: PQC crypto-stack patent applications (EP 4518242), CAN-FD PQC transport simulation (Applied Sciences, Apr 2026), GlobalPlatform HSM PQC guidance (Jun 2026), GSMA automotive PQC impact assessment (Oct 2026) |
| Oct 2026 | NIST IR 8547: RSA / ECDSA / EdDSA signatures deprecated after 2030, disallowed after 2035 |
| Dec 2026 | Dongfeng announces quantum-resistant secure-boot verification on its DF30 chip platform |

A vehicle produced in 2026 may still be in service in 2041. Two threats matter:

* **Harvest-Now-Decrypt-Later (HNDL)** — a classical diagnostic session key derived from ECDH
  P-256 is recorded today and recovered once a cryptographically relevant quantum computer
  exists. This lab's hybrid key exchange (ECDH P-256 + ML-KEM) keeps the session key secret
  as long as *either* primitive holds.
* **Harvest-Now-Forge-Later** — a tester certificate captured from the bus today can be
  re-used to forge signatures after 2030. Hybrid certificates (ECDSA **and** ML-DSA) close
  this only if the ECU *requires both*, which is exactly what the downgrade PoC breaks.

### 2.2 UDS 0x29 APCE in one page

```
 Tester (cert + private keys)                         ECU (trust anchors, CRLs, cache)
   │  29 08  ── authenticationConfiguration ───────────►│  69 08 02 | algs [0x44,0x65]
   │  29 01 | COCO | cert(certART)                      │
   │  ──────────────────────────────────────────────────►│  1. strict TLV length check
   │                                                     │  2. parse hybrid certificate
   │                                                     │  3. cache lookup by cert_id (hash binding!)
   │                                                     │  4. ECDSA chain verify + ML-DSA verify
   │  ◄── 69 01 11 | challenge(32 B, fresh, single-use) ─│
   │  29 03 | hybrid proof = ECDSA(PoO) || ML-DSA(PoO)   │
   │  ──────────────────────────────────────────────────►│  5. ECDSA leg (cheap gate) → ML-DSA leg
   │  ◄──────────────────────────────── 69 03 12         │  6. grant role from the signed certificate
```

The lab wire format follows the earlier
[`2026-12-19-uds-0x29-pki-auth-lab`](../2026-12-19-uds-0x29-pki-auth-lab/) APCE lab:
`29 01 | COCO | u16 len | cert_field`, `69 01 11 | u16 len | challenge`,
`29 03 | u16 len | proof`, `69 03 12`, negative `7F 29 <NRC>`.

**Hybrid certificate container** (`HybridCert.to_bytes()`):
`u8 version=1 | u16 der_len | DER(X.509 ECDSA P-256 cert) | u8 alg_id (0x44/0x65) |
u16 pqc_pub_len | ML-DSA public key | u16 pqc_sig_len | ML-DSA signature by the CA over
"CERT_PQC_SIG_CONTEXT" || DER`.

**Hybrid proof-of-ownership** (`HybridSignature.to_bytes()`):
`u8 ver=1 | u8 alg_id | u16 cl_len | ECDSA raw r||s (64 B) | u16 pqc_len | ML-DSA sig`, both
over `POWN_CONTEXT || challenge || SHA-256(hybrid certificate)`.

**Cache reference (lab extension, 13 B)** carried in the `certificateClient` field:
`0xC1 | cert_id(4) | cert_hash_prefix(8)`.

### 2.3 In-vehicle transport limits (formalised in `pqcuds/bus.py`)

| Transport | Data field | ISO-TP payload capacity | Max reassembled payload | Frame time model | Default background load |
|---|---:|---|---:|---|---:|
| Classic CAN 500 kbps | 8 B | SF 7 B / FF 6 B + CF 7 B | **4,095 B** (12-bit FF length) | `ceil((47 + 8·D) · 1.10)` bits @ 500 kbps → 0.246 ms for D=8 | 30 % |
| CAN-FD 500 k / 2 Mbps | 64 B | SF 62 B / FF 58 B + CF 63 B | 4 GiB (32-bit escape FF) | 29 nominal bits @ 500 kbps + `ceil((8·D + 26) · 1.10)` data bits @ 2 Mbps → 0.354 ms for D=64 | 30 % |
| CAN-FD 500 k / 5 Mbps | 64 B | same | same | same, data phase 5 Mbps → 0.176 ms for D=64 | 30 % |
| DoIP / 100BASE-TX | TCP 1460 B (MTU 1500 − 40 B IP/TCP) | — | 4 GiB | 8 B DoIP header + UDS payload over 100 Mbps, 0.01 ms per segment | 10 % |

Two structural facts drive the design:

* **Classic CAN cannot carry a hybrid certificate at all.** ECDSA + ML-DSA-44 cert = 4,169 B
  (model; 4,204 B real container) + 5 B UDS header = 4,174 B > 4,095 B. Only a PQC-only
  ML-DSA-44 cert (4,032 B model) or a **cache reference** fits.
* **CAN-FD 2 M is dominated by the signature, not the certificate** once caching is used:
  111 frames full-cert vs 44 frames with a cache reference (the 40-frame ML-DSA-44 proof is
  the floor). On DoIP the transport is negligible (0.6 ms) and **ECU compute (31 ms) dominates**.

---

## 3. Real hybrid cryptography (executed, not mocked)

`python3 run_lab.py --scenario happy` — sample run on the development host (2026-12-19):

```
[ML-DSA-44] authenticated=True role=OEM_ENGINEER cert_req=4209B proof_req=2494B host_total=1.52ms
    real DER cert=464B, ML-DSA sig=2420B, hybrid cert container=4204B
[ML-DSA-65] authenticated=True role=OEM_ENGINEER cert_req=5738B proof_req=3383B host_total=1.63ms
    real DER cert=464B, ML-DSA sig=3309B, hybrid cert container=5733B
[cache_ref] authenticated=True role=DEALER_TECH cert_req=18B proof_req=2494B host_total=0.92ms
[hybrid KEM] ECDH P-256 + ML-KEM-768 + HKDF-SHA256: session keys match=True (32 B), client message=1155 B
```

| Primitive (host CPU, single run) | Time |
|---|---:|
| ECDSA P-256 verify / sign | 0.07 ms / 0.03 ms |
| ML-DSA-44 verify / sign | 0.12 ms / 0.36 ms |
| ML-DSA-65 verify / sign | 0.18 ms / 2.28 ms |
| ML-KEM-768 encapsulate / decapsulate | 0.04 ms / 0.03 ms |
| ML-KEM-1024 encapsulate / decapsulate | 0.06 ms / 0.04 ms |
| ECDH P-256 | 0.06 ms |

* Sizes are checked against FIPS 203 / 204 in tests: ML-DSA-44 signature is exactly **2,420 B**,
  ML-DSA-65 **3,309 B**, ML-KEM-768 ciphertext **1,088 B**.
* The **hybrid KEM** combines ECDH P-256 and ML-KEM-768 with
  `HKDF-SHA256(salt=SHA256(ecdh_pub || ct), ikm=ecdh_ss || mlkem_ss, info="UDS29-PQC-HYBRID-KEM-v1")`.
  Tampering either share yields a different key (ML-KEM implicit rejection is covered by a test).
* **ECU compute profile** (`AURIX_300MHZ`, a documented order-of-magnitude model, not a
  silicon measurement): ECDSA verify 0.5 ms, ML-DSA-44 verify 15 ms, ML-DSA-65 verify 30 ms,
  ML-KEM-768 decap 1.8 ms. Public AURIX-class measurements range from a few ms (FN-DSA) to
  ~120 ms (ML-DSA-87) depending on compiler/memory placement and hash acceleration.

---

## 4. Benchmark: UDS 0x29 hybrid authentication end-to-end

`python3 run_lab.py --scenario bench` — ECU = AURIX-class 300 MHz model, bus load 30 %
(DoIP 10 %), end-to-end = wire time ÷ (1 − load) + ECU certificate + proof verification.

| Transport | Certificate / path | Cert req | Proof req | Frames | Wire | +load | ECU compute | **End-to-end** |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Classic CAN | classical / full cert | 442 B | 74 B | 85 | 20.91 ms | 29.87 ms | 1.1 ms | 30.92 ms |
| Classic CAN | ML-DSA-44 / full cert | 4,174 B | 2,494 B | — | — | — | — | **INFEASIBLE (4095 B limit)** |
| Classic CAN | ML-DSA-65 / full cert | 5,703 B | 3,383 B | — | — | — | — | **INFEASIBLE** |
| Classic CAN | ML-DSA-44 / **cache ref** | 18 B | 2,494 B | 370 | 91.02 ms | 130.03 ms | 15.6 ms | 145.58 ms |
| CAN-FD 2 M | classical / full cert | 442 B | 74 B | 14 | 3.69 ms | 5.27 ms | 1.1 ms | 6.32 ms |
| CAN-FD 2 M | ML-DSA-44 / full cert | 4,174 B | 2,494 B | 111 | 38.22 ms | 54.60 ms | 31.1 ms | **85.65 ms** |
| CAN-FD 2 M | ML-DSA-65 / full cert | 5,703 B | 3,383 B | 149 | 51.85 ms | 74.07 ms | 61.0 ms | 135.12 ms |
| CAN-FD 2 M | ML-DSA-44 / **cache ref** | 18 B | 2,494 B | 44 | 14.73 ms | 21.05 ms | 15.6 ms | **36.60 ms** |
| CAN-FD 5 M | classical / full cert | 442 B | 74 B | 14 | 1.96 ms | 2.80 ms | 1.1 ms | 3.85 ms |
| CAN-FD 5 M | ML-DSA-44 / full cert | 4,174 B | 2,494 B | 111 | 19.15 ms | 27.36 ms | 31.1 ms | 58.41 ms |
| CAN-FD 5 M | ML-DSA-65 / full cert | 5,703 B | 3,383 B | 149 | 25.93 ms | 37.04 ms | 61.0 ms | 98.09 ms |
| CAN-FD 5 M | ML-DSA-44 / **cache ref** | 18 B | 2,494 B | 44 | 7.42 ms | 10.61 ms | 15.6 ms | **26.16 ms** |
| DoIP 100 M | classical / full cert | 442 B | 74 B | 4 | 0.10 ms | 0.11 ms | 1.1 ms | 1.16 ms |
| DoIP 100 M | ML-DSA-44 / full cert | 4,174 B | 2,494 B | 7 | 0.63 ms | 0.70 ms | 31.1 ms | 31.75 ms |
| DoIP 100 M | ML-DSA-65 / full cert | 5,703 B | 3,383 B | 9 | 0.85 ms | 0.95 ms | 61.0 ms | 62.00 ms |
| DoIP 100 M | ML-DSA-44 / **cache ref** | 18 B | 2,494 B | 5 | 0.27 ms | 0.30 ms | 15.6 ms | **15.85 ms** |

**Derived**

* CAN-FD 2 M: hybrid ML-DSA-44 full certificate **85.7 ms** → cache reference **36.6 ms**
  (**−57 %**) → classical baseline 6.3 ms (×5.8 slower than classical with caching, ×13.5 full).
* A cache reference replaces a 4,169 B certificate with 13 B: **68 → 1 frame** for the
  `verifyCertificateUnidirectional` request, and saves ~30 ms of ECU verification
  (15 ms ML-DSA certificate signature + ~23 ms transfer at 2 M).
* CAN-FD 5 M helps throughput-bound scenarios (85.7 → 58.4 ms full) but cannot beat ECU
  compute (~31 ms); DoIP is compute-bound.
* **Design guidance:** during transition, provision tester certificates on the ECU
  (cache/pre-provision), use the cache reference where possible, reserve the full hybrid
  certificate path for CAN-FD (≥ 2 M) or DoIP, and plan P95 end-to-end budgets against
  P2Server_max (typical 5,000 ms) with `0x78 responsePending` if the ECU is loaded.

---

## 5. Attacks (vulnerable ECU profile vs hardened ECU)

Each PoC runs against an ECU that flips **exactly one** check, then against the hardened ECU.

| # | Attack | Root-cause flaw | Vulnerable result | Hardened answer | IDS alerts |
|---|---|---|---|---|---|
| A | **PQC → classical downgrade** (MITM strips ML-DSA from 0x29 0x08) | `allow_classical_downgrade=True` | classical-only session, role `OEM_ENGINEER` (quantum-vulnerable) | `0x55` invalidContent | PQC_DOWNGRADE_ATTEMPT, PQC_NEGOTIATION_STRIPPED, UDS29_CLASSICAL_AUTH |
| B | **Classic CAN ISO-TP truncation** of hybrid cert (4,212 B → 4,095 B) | lenient TLV length + classical fallback | drops ML-DSA tail, falls back to ECDSA DER → `OEM_ENGINEER` | `0x13` incorrectMessageLengthOrInvalidFormat | ISOTP_LENGTH_MISMATCH, UDS29_TRUNCATED_PQC_FIELD, UDS29_CLASSICAL_AUTH |
| C | **ISO-TP receive-buffer overflow** (CAN-FD 4,213 B into 2,048 B ECU buffer) | `EcuReassembler(strict=False)` + fallback | silently truncates to 2,048 B → `OEM_ENGINEER` | `0x13` (EcuBufferOverflow before copy) | ISOTP_OVERFLOW_ATTEMPT, ISOTP_LENGTH_MISMATCH, UDS29_TRUNCATED_PQC_FIELD |
| D | **Stale certificate cache** after revocation-epoch bump | `cache_check_epoch=False` | revoked laptop authenticates as `OEM_ENGINEER` | `0x57` invalidCertificate | UDS29_STALE_CACHE_USE |
| E | **32-bit `cert_id` collision** against cache | `cache_bind_full_hash=False` | rogue (non-pinned CA) cert receives cached `OEM_ENGINEER` | `0x52` invalidChainOfTrust | UDS29_CERT_CACHE_HASH_MISMATCH |
| F | **PQC verification flood** (valid ECDSA leg + garbage ML-DSA leg) over DoIP | `rate_limit_enabled=False` | legit tester waits **100,331 ms** (P2 5,000 ms exceeded; 33,001 verifications queued) | legit wait **0 ms**; attacker limited to 5 verifications / 10 s | UDS29_PQC_VERIFY_FLOOD, UDS29_PQC_FAILURE_BURST |

Key details:

* **A — downgrade.** The ECU advertises `[hybrid-44, hybrid-65]`. A MITM rewrites the
  0x29 0x08 response to `[classical]`; a policy-compliant tester falls back to its legacy
  ECDSA certificate. Hardening is not "prefer PQC" but **fail-closed policy**: a classical
  certificate presented while hybrid is required is rejected (`0x55`).
* **B — truncation.** A hybrid `verifyCertificateUnidirectional` request is 4,212 B (real
  container) — 117 B over the Classic CAN ISO-TP 4,095 B ceiling. Sending the first 4,095 B
  removes 74 B of the ML-DSA-44 signature. A lenient parser sees `declared length > received`,
  falls back to the classical DER prefix, verifies only ECDSA, and authenticates. The hardened
  ECU requires `declared == received` (`0x13`).
* **C — buffer overflow.** CAN-FD ISO-TP natively carries > 4,095 B, but a diagnostic receive
  buffer is often much smaller (2,048 B modelled). A naive receiver copies what fits, silently
  truncates and hands the partial certificate to the UDS parser. Hardened: check declared
  length against the buffer **before** copying.
* **D — stale cache.** Pre-provisioned entries bind to a **revocation epoch**. When the CRL
  epoch advances (1 → 2) and a certificate is revoked, a cached entry that predates the epoch
  must be re-validated. `cache_check_epoch=False` keeps accepting the revoked laptop.
* **E — cache id collision.** `cert_id` is only 4 bytes (32-bit preimage ≈ 2³² SHA-256 work —
  feasible on a GPU). If the cache trusts the 32-bit id without comparing the full 256-bit
  certificate hash, a rogue-CA certificate with the same id inherits the cached role. Hardened:
  full hash binding, then normal chain validation → `0x52`.
* **F — verify flood.** The attacker holds a *valid low-privilege* certificate, so the cheap
  ECDSA gate passes; each proof carries a valid ECDSA leg + a 2,420 B garbage ML-DSA leg.
  Over DoIP the attack cycle is ~0.30 ms while one ML-DSA verification costs 15.5 ms on the
  modelled ECU (50× amplification) → a single-server queue grows without bound and a
  legitimate tester at t = 2 s waits ~100 s. Hardening: (1) **classical-first gate** — verify
  the 0.5 ms ECDSA leg before the 15 ms ML-DSA leg, so random garbage proofs cost 0.5 ms;
  (2) **per-certificate rate limit** (5 attempts / 10 s) that bounds a valid-cert holder to
  ~8 % crypto occupancy, keeping the legitimate tester at 0 ms wait; (3) a global verification
  budget and `0x78 responsePending` for slow paths.
* **Cache reference security.** The 13-byte reference is bound to 8 bytes of SHA-256 and the
  full hash is checked on the cached entry; validity window and revocation epoch are enforced
  on every use; the fresh 32-byte challenge and hybrid PoO are still required (the cache skips
  the *certificate* transfer/validation, never the proof-of-possession).

---

## 6. Mini-TARA (ISO/SAE 21434 Clause 15 · UNECE R155 Annex 5)

Attack feasibility follows ISO/SAE 21434 Annex G (High / Medium / Low); impact is rated on
Safety (S), Financial (F), Operational (O) and Privacy (P): 0–3. Risk = impact vs feasibility.

| Asset | Threat (R155 Annex 5 Part I, comm. channels / update) | Attack feasibility | Impact (S/F/O/P) | Risk | Defensive controls in this lab |
|---|---|---|---|---|---|
| Tester diagnostic identity (0x29 cert) | HNDL / harvest-now-forge-later of ECDSA cert & PoO | Medium (passive bus/DoIP capture) | 0 / 3 / 3 / 1 | **High** | Hybrid ECDSA + ML-DSA cert & PoO (both must verify); ML-DSA-44/65 |
| Algorithm negotiation (0x29 0x08) | PQC → classical downgrade via MITM | Medium (MITM on centralized gateway/DoIP) | 0 / 3 / 3 / 1 | **High** | Fail-closed hybrid policy (`0x55`), signed/authenticated capability list, monitor config rewrite |
| 0x29 0x01 certificate transport | ISO-TP truncation / buffer overflow → classical fallback | Medium (malformed ISO-TP from tester or gateway) | 0 / 3 / 2 / 1 | **High** | Strict TLV length == received; buffer check before copy; never fall back from hybrid to classical (`0x13`); ISO-TP sequence/overflow guards |
| ECU crypto engine (ML-DSA verify) | PQC verification flood → diagnostic DoS | High (valid low-priv cert or compromised tester) | 1 / 1 / 3 / 0 | **Medium-High** | Classical-first gate (0.5 ms vs 15 ms), per-cert rate limit, verification queue budget, `0x78` pending, IDS flood rule |
| Provisioned certificate cache | Stale cache after CRL epoch bump (revoked tester) | Low-Medium (requires revoked/lost tool) | 0 / 3 / 3 / 1 | **Medium** | Revocation-epoch check on every cache use, TTL, immediate invalidation on CRL update (`0x57`) |
| Certificate cache index (4 B `cert_id`) | 32-bit id collision → cached role spoof | Low-Medium (2³² preimage) | 0 / 3 / 3 / 1 | **Medium** | Full 256-bit certificate hash binding; fall back to full chain validation; IDS hash-mismatch rule |
| Session key agreement (if used) | HNDL on ECDH P-256 session secret | Medium (passive capture) | 0 / 2 / 2 / 1 | **Medium** | Hybrid KEM ECDH P-256 + ML-KEM-768/512 + HKDF-SHA256; transcript hash as salt |
| Diagnostic continuity (P2Server_max) | Availability loss from PQC latency | Medium | 1 / 1 / 3 / 0 | **Medium** | Cache/pre-provision certs, CAN-FD ≥ 2 M or DoIP for full certs, ECU compute budget, test P95 |

**Residual-risk notes**

* ML-KEM-512 is the smallest FIPS 203 set (NIST category 1); ML-KEM-768 (category 3) is the
  recommended default for automotive session keys.
* ML-DSA-44 (category 2) is the smallest ML-DSA set and is viable on AURIX-class MCUs per
  public benchmarks; ML-DSA-65 (category 3) doubles verification time and adds ~1,500 B.
* Hybrid signatures are *not* a reason to skip migration of root CAs / HSM: provision both
  keys at manufacturing (see GSMA PQ.08 and GlobalPlatform HSM PQC guidance).
* Certificate parsing must be constant-time/fail-closed on DER (out of scope of the byte
  model but covered by the strict-length rules here).

---

## 7. UDS PQC IDS rules (`pqcuds/detector.py`)

| Rule | Trigger | Severity |
|---|---|---|
| `PQC_DOWNGRADE_ATTEMPT` | classical-only certificate after hybrid advertised in 0x29 0x08 | high |
| `PQC_NEGOTIATION_STRIPPED` | 0x29 0x08 response rewritten (hybrid algs removed) | high |
| `UDS29_CLASSICAL_AUTH` | authenticated session with classical-only algorithm | medium |
| `ISOTP_OVERFLOW_ATTEMPT` | ISO-TP declared length > ECU receive buffer | high |
| `ISOTP_LENGTH_MISMATCH` | UDS TLV length ≠ bytes received / truncated ISO-TP | high |
| `UDS29_TRUNCATED_PQC_FIELD` | ECU fell back to classical after truncated hybrid PQC cert | high |
| `UDS29_PQC_VERIFY_FLOOD` | ≥ 5 full PQC verifications failing within 10 s | high |
| `UDS29_PQC_FAILURE_BURST` | ≥ 3 proof-of-ownership failures within 10 s | medium |
| `UDS29_CERT_CACHE_HASH_MISMATCH` | cache id matched but full certificate hash differs | high |
| `UDS29_STALE_CACHE_USE` | cache ref accepted/used after revocation epoch advanced | high |

`python3 detect.py` runs the detector over all attack traces (vulnerable + hardened) and
exits 2 when alerts are raised: **23 alerts** across the 12 traces.

---

## 8. How to run

```bash
cd labs/2026-12-19-pqc-uds-0x29-hybrid
python3 -m pip install -r requirements.txt        # cryptography>=45 (tested: 50.0.2 / OpenSSL 4.0)
python3 run_lab.py                                # all sections
python3 run_lab.py --scenario sizes               # artifact sizes vs frame counts
python3 run_lab.py --scenario bench               # UDS 0x29 timing matrix
python3 run_lab.py --scenario happy               # real hybrid cert / PoO / KEM
python3 run_lab.py --scenario attacks             # 6 PoCs, vulnerable vs hardened
python3 run_lab.py --scenario detect              # IDS alerts
python3 detect.py                                 # IDS CLI over attack traces (exit 2 if alerts)
python3 -m pqcuds.sweep                           # 2026-12-20 sweeps: bitrate, load, multi-ECU, error rate
python3 -m unittest discover -s tests -v          # 246 tests
```

### 2026-12-20 sweep results (selected; full tables in paper §2.8)

| Sweep | Headline result |
|---|---|
| Bitrate | CAN-FD 2 M → 8 M (500 k nominal): full cert 85.65 → 51.60 ms (−40 %), cache ref 36.60 → 23.55 ms; ECU verification is the floor (31.05 / 15.55 ms). Classic CAN 125 k cached = 535.66 ms; Classic 1 M cached = 80.56 ms; DoIP 100 M vs 1 G = 31.75 vs 31.19 ms (compute-bound) |
| Bus load 0–85 % | CAN-FD 2 M cache ref stays ≤ 200 ms at 85 % (113.77 ms); full cert misses at 85 % (285.86 ms); Classic cached crosses 200 ms between 50 % (197.59) and 70 % (318.95) |
| Multi-ECU (N = 1–16) | 16 ECUs, CAN-FD 2 M: 904.70 ms full vs 352.29 ms cache ref; added bus load 61.16 % vs 23.57 %; Classic saturates from ~8 ECUs; shared-HSM DoIP 508.03 ms vs 42.28 ms parallel |
| CAN error rate | p_err = 1e-2: latency inflation only +0.53…+1.09 %, but P(any error) = 35.7 % (cache, 44 frames) vs 67.2 % (full, 111 frames) vs 97.6 % (Classic, 370 frames) — frame-count reduction also helps availability |

Requirements: Python ≥ 3.10, `cryptography` ≥ 45 with ML-DSA/ML-KEM support (the lab was
verified on `cryptography` 50.0.2 built against OpenSSL 4.0.3). ML-KEM-512 is size-modelled
from FIPS 203 because the Python bindings expose only ML-KEM-768/1024.

### Repository map

```
labs/2026-12-19-pqc-uds-0x29-hybrid/
├── README.md
├── requirements.txt
├── run_lab.py                ← demo runner (sizes, bench, happy, attacks, detect)
├── detect.py                 ← UDS PQC IDS CLI
├── pqcuds/
│   ├── constants.py          ← FIPS 203/204 sizes, UDS 0x29 codes, bus & ECU profiles
│   ├── bus.py                ← Classic CAN / CAN-FD / DoIP framing, ISO-TP encode/decode, timing
│   ├── crypto.py             ← real ECDSA P-256 + ML-DSA-44/65, ML-KEM-768, ECDH+HKDF hybrid KEM
│   ├── pki.py                ← certificate hash cache, pre-provisioning, revocation epochs
│   ├── protocol.py           ← UDS 0x29 APCE state machine (hybrid policy, cache ref, rate limit)
│   ├── sim.py                ← end-to-end timing matrix, artifact table, verify-flood queue model
│   ├── attacks.py            ← 6 PoCs (downgrade, truncation, overflow, stale cache, id collision, DoS)
│   ├── detector.py           ← 10-rule UDS PQC IDS
│   └── sweep.py              ← 2026-12-20 parameter sweeps (bitrate, bus load, multi-ECU, error rate)
└── tests/
    ├── test_constants.py     (31)
    ├── test_bus.py           (35)
    ├── test_crypto.py        (38)
    ├── test_pki.py           (17)
    ├── test_protocol.py      (26)
    ├── test_attacks.py       (12)
    ├── test_detector.py      (27)
    ├── test_sim.py           (26)
    └── test_sweep.py         (34)
```

---

## 9. References

* NIST **FIPS 203** — *Module-Lattice-Based Key-Encapsulation Mechanism Standard* (ML-KEM), Aug 2024.
* NIST **FIPS 204** — *Module-Lattice-Based Digital Signature Standard* (ML-DSA), Aug 2024.
* NIST **IR 8547** — *Transition to Post-Quantum Cryptography Standards* (Oct 2026): RSA/ECDSA/EdDSA deprecated after 2030, disallowed after 2035.
* **ISO 14229-1:2020 / ISO 14229-1:2026 (4th ed.)** — UDS, Service 0x29 Authentication (APCE / ACR).
* **ISO/SAE 21434:2021** — Road vehicles — Cybersecurity engineering (Clause 15, Annex G).
* **UNECE R155** — Cyber Security Management System, Annex 5.
* **ISO 15765-2:2016** — Diagnostic communication over CAN (ISO-TP, incl. CAN-FD extended length).
* **ISO 13400-2** — DoIP.
* Lee, Sim, Eum, Song, Seo, *Design-Space Mapping of Post-Quantum Cryptographic Artifact Transport on CAN-FD: A Discrete-Event Simulation Study*, Applied Sciences 16(8):3705, 2026-04-10 — https://doi.org/10.3390/app16083705 (ML-DSA-44 sig = 39 CAN-FD frames; ML-DSA-65 84 frames incl. pk; pre-provisioned keys reduce to signature-only frames).
* SEONENS, *차량 제어기와 차량 내부 네트워크의 양자 내성 암호 적용 연구 동향* (2019–Dec 2026 review) — ML-DSA-44 signature = 346 classic CAN frames / 39 CAN-FD frames; MCU verification 3–120 ms — https://seonens.com/wp-content/uploads/seonens-pqc-automotive-ecu-network-review.pdf
* Cultice, Thapliyal, *PUF-Based Post-Quantum CAN-FD Framework for Vehicular Security*, Information 13(8):382, 2022 — https://www.mdpi.com/2078-2489/13/8/382
* GlobalPlatform, *HSM Evolution Towards PQC*, 2026-06 — AURIX TC399XP benchmarks; hybrid ECDH P-256 + ML-KEM via KDF; ECDSA + ML-DSA both verified — https://globalplatform.org/wp-content/uploads/2026/06/11_HSM_evolution_towards_PQC_EN_v2.pdf
* GSMA, *Post-Quantum Cryptography for Automotive — Impact Assessment* (PQ.08), Oct 2026 — https://www.gsma.com/solutions-and-impact/technologies/security/wp-content/uploads/2026/10/PQ.08_Post-Quantum-Cryptography-for-Automotive-Impact-Assessment.pdf
* SAE 2025-01-0451, *Post Quantum Cryptography on Intravehicular Networks*, 2025 — https://doi.org/10.4271/2025-01-0451
* Oka, Jungklass, *Secure Boot in Automotive Real-Time Systems in Context of Post-Quantum Cryptography*, ACM Cyber Security in CarS Workshop, 2025 — https://doi.org/10.1145/3736130.3764513
* EP 4518242 A1 — *Electronic control unit, apparatus, data carrier, computer program, and method for securing a vehicle against quantum computer-based security threats* (2025-03-05) — ECU crypto stack with PQC primitives.
* US 2026/0270054 A1 — Qualcomm, *Classical cryptography and post-quantum cryptography authentication for V2X communication* (2026-09-10).
* US 2026/0180784 A1 — Toyota, *Quantum resistant asymmetric key* (2026-06-25) — HMAC key sharing / session establishment.
* WO 2026/135007 — *Method for issuing and using ML-DSA implicit certificate for V2X communication* (2026-06-25).
* Diadrom, *UDS 0x29 authentication and ISO 21434: securing diagnostics*, 2026-06-28 — https://diadrom.com/insights/securing-the-diagnostic-channel/
* Dongfeng quantum-resistant secure boot on DF30 chip platform (2026-12-15) — https://cnevpost.com/2026/12/15/dongfeng-bringing-quantum-resistant-security-mass-produced-cars/
* Companion lab: [`2026-12-19-uds-0x29-pki-auth-lab`](../2026-12-19-uds-0x29-pki-auth-lab/) (classical ECDSA 0x29 APCE, 114 tests).
