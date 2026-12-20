# 1. Introduction

> Draft 2026-12-19 · This file contains **Section 1 (Introduction)** and **Section 2 (System &
> Threat Model)** of the working paper *"Post-Quantum Hybrid Authentication for UDS 0x29 over
> Constrained In-Vehicle Buses"*. See [`README.md`](README.md) for the full outline.

## 1.1 The vehicle is a 15–20-year cryptographic commitment

Modern vehicles are software-intensive, connected, and updated over the air (ISO 24089,
UNECE R156). At the same time, the physical platform remains in service for 15–20 years:
a passenger car produced in 2026 is expected to be on the road into the 2040s and may still
be presented at an authorised dealer for diagnostics, repair or parts replacement long after
the manufacturer has moved on.

Cryptography embedded in that platform has to survive the same horizon. NIST's transition
guidance (NIST IR 8547, October 2026) deprecates RSA, ECDSA and EdDSA signatures after
2030 and disallows them after 2035; NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205
(SLH-DSA) were published in August 2024. The automotive industry is already reacting:
regulatory impact assessments (GSMA PQ.08, October 2026), HSM/crypto-stack guidance
(GlobalPlatform, June 2026), patent filings for PQC-ready ECU crypto stacks (EP 4518242),
CAN-FD PQC transport design-space studies (Applied Sciences, April 2026) and, in December
2026, the first series-production announcements of quantum-resistant secure boot on an
automotive SoC (Dongfeng DF30). A vehicle whose diagnostic authentication today relies on
ECDSA P-256 and ECDH P-256 carries a cryptographic debt that cannot be re-flashed into
every ECU in the field.

## 1.2 Why UDS 0x29 Authentication is the immediate battleground

Diagnostic access is the highest-privilege, routinely exposed interface of a vehicle. The
legacy mechanism, UDS 0x27 SecurityAccess, is a shared-secret seed/key challenge whose
compromise unlocks every ECU that shares the algorithm. ISO 14229-1:2020 introduced Service
**0x29 Authentication** and retained it in the 2026 fourth edition. Its PKI mode, **Authentication
with PKI Certificate Exchange (APCE)**, replaces the shared secret with an X.509 certificate
and a fresh challenge signed by the tester's private key (proof-of-ownership, PoO). Roles
(OEM engineer, dealer technician, supplier test bench) are carried in the certificate and can
be revoked. AUTOSAR Classic DCM implements the APCE sub-functions (0x00, 0x01, 0x02, 0x03,
0x08) as the production profile.

Applying PQC to APCE is not a drop-in algorithm swap:

| | Classical APCE | Hybrid PQC APCE (ECDSA P-256 + ML-DSA-44) |
|---|---:|---:|
| Certificate | ~437 B (model; 464 B real DER) | **4,169 B (model; 4,204 B real container)** |
| Proof-of-ownership | 64 B raw ECDSA (+ overhead) | **2,490 B container (2,420 B ML-DSA-44 + 64 B ECDSA + framing)** |
| Session key exchange | ECDH P-256 (65 B public key) | ECDH P-256 + **ML-KEM-768 (1,088 B ciphertext)** |
| Classic CAN ISO-TP limit | fits (64 frames, ~16 ms wire) | **does not fit (> 4,095 B)** |
| CAN-FD 2 Mbps | 9 frames | **68 frames (certificate) + 41 frames (PoO proof)** |
| ECU verification | ~0.5 ms (ECDSA) | **~0.5 ms ECDSA + ~15 ms ML-DSA-44 (modelled AURIX-class MCU)** |

The numbers create three coupled problems: **transport feasibility**, **latency / verification
budget**, and **new cryptographic attack surface** (downgrade negotiation, truncated hybrid
certificates, cache poisoning, verification-flood DoS). Solving only the algorithm substitution
leaves the protocol broken.

## 1.3 Threat model motivation: harvest-now, forge/decrypt-later

Even before a cryptographically relevant quantum computer (CRQC) exists, a passive adversary
who records diagnostic traffic — on the OBD-II port, a workshop tool, a telematics gateway,
or an in-vehicle Ethernet backbone — accumulates material that becomes dangerous later:

* **Harvest-Now-Decrypt-Later (HNDL).** If UDS 0x29 APCE establishes a session key with ECDH
  P-256 and the traced diagnostic traffic is encrypted with it, the recorded session key
  material can be recovered post-CRQC. A hybrid KEM (ECDH P-256 **and** ML-KEM) keeps the
  session key secret as long as *either* primitive survives.
* **Harvest-Now-Forge-Later (HNFL).** A tester certificate and proof-of-ownership signature
  captured today reveal the ECDSA public key and signed messages; post-CRQC an attacker can
  derive the private key and authenticate to ECUs that still trust classical certificates.
  Only a hybrid certificate whose **both** signatures are required is safe; if the ECU
  accepts the classical leg alone (a downgrade), the PQC upgrade is cosmetic.

## 1.4 Contributions

This work makes four contributions, all backed by a public, reproducible offline artifact
([`labs/2026-12-19-pqc-uds-0x29-hybrid/`](../../labs/2026-12-19-pqc-uds-0x29-hybrid/)):

1. **Constraint formalisation and simulator for hybrid UDS 0x29 across in-vehicle transports.**
   Frame-level models for Classic CAN (8 B, ISO-TP 4,095 B limit), CAN-FD (64 B, 2 and 5 Mbps
   data phase) and DoIP (1,500 B MTU), with ISO-TP segmentation, flow control, per-frame bit
   timing, bus-load derating and an ECU compute profile. We evaluate the FIPS 203/204 artifact
   sizes from the standards rather than treating them as opaque blobs.
2. **A hybrid UDS 0x29 APCE profile with real cryptography.** Hybrid certificates (ECDSA P-256
   X.509 + attached ML-DSA-44/65 CA signature and subject public key), hybrid proof-of-ownership
   (both signatures required, domain-separated over challenge and certificate hash), and a
   hybrid key exchange ECDH P-256 + ML-KEM-768 + HKDF-SHA256 — executed with `cryptography`
   50 / OpenSSL 4.
3. **Certificate hash caching / pre-provisioning as a transport-layer optimisation.** A
   13-byte hash-bound cache reference (32-bit `cert_id`, 8-byte hash prefix) replaces the
   4,169 B hybrid certificate: 68 → 1 CAN-FD frame and 85.7 ms → 36.6 ms end-to-end
   authentication at 2 Mbps (−57 %); on Classic CAN it turns an infeasible exchange into a
   feasible one (the ML-DSA proof still needs 347 frames). The cache skips certificate transfer
   and validation, never the fresh challenge / PoO.
4. **Six attack PoCs, a hardened ECU profile, and a 10-rule IDS.** PQC-to-classical downgrade,
   Classic CAN ISO-TP truncation, CAN-FD receive-buffer overflow, stale cache after revocation
   epoch bump, 32-bit `cert_id` cache collision, and PQC verification-flood DoS (a 50×
   amplification that makes a legitimate tester wait ~100 s over DoIP). Each PoC succeeds when
   exactly one check is removed and is blocked by the hardened ECU with a specific ISO 14229
   NRC; the rule-based detector raises alerts on the same traces.

## 1.5 Paper organisation

Section 2 formalises the system, the transport and threat models, compares prior work, and
reports the benchmark snapshot produced by the 2026-12-19 artifact. Section 3 (planned) specifies
the hybrid UDS 0x29 profile and cache reference wire format. Section 4 analyses the transport
and cache design space. Section 5 gives the security analysis and IDS mapping. Section 6
expands the evaluation (MCU profiles, sensitivity, attack cost). Section 7 discusses
standardisation (ISO 14229-1, ISO/SAE 21434, UNECE R155, AUTOSAR DCM, HSM provisioning) and
Section 8 concludes.

---

# 2. System and Threat Model

## 2.1 System model

We consider an offline/on-board diagnostic tester (client) authenticating to an in-vehicle ECU
(server) using ISO 14229-1 Service 0x29 in APCE mode. The tester may be a workshop scan tool
connected through a central gateway (Classic CAN or CAN-FD) or an engineering tester on
Automotive Ethernet (DoIP). The ECU holds:

* a pinned trust anchor (Root CA) with **both** an ECDSA P-256 certificate and an ML-DSA
  public key;
* a revocation list / CRL with a monotonically increasing **revocation epoch**;
* optionally, a pre-provisioned **certificate cache** (see §2.6);
* an HSM / crypto service that performs ECDSA, ML-DSA and (for session keys) ECDH / ML-KEM.

The tester holds an ECDSA P-256 private key, an ML-DSA private key, and a hybrid certificate
issued by the OEM diagnostic CA carrying its role. The APCE exchange is:

```
 Tester                                                ECU
   |  0x29 0x08 authenticationConfiguration  ---------->|  advertised algs: [hybrid-44, hybrid-65]
   |  0x29 0x01 verifyCertificateUnidirectional ------->|  strict TLV length check
   |      COCO | cert_field (hybrid cert or cache ref)  |  parse -> cache lookup (hash-bound)
   |                                                    |  ECDSA chain verify + ML-DSA verify
   |  <--------- 0x69 0x01 0x11 | challenge(32 B) ------|  fresh single-use challenge, TTL
   |  0x29 0x03 proofOfOwnership ---------------------->|  ECDSA leg (cheap gate) -> ML-DSA leg
   |      hybrid proof container                        |  grant role from certificate
   |  <------------------------- 0x69 0x03 0x12 --------|
```

`cert_field` is one of: (a) the compact hybrid certificate container
`version | u16 der_len | DER | alg_id | u16 pk_len | ML-DSA pk | u16 sig_len | ML-DSA sig`
(4,204 B for ML-DSA-44 in our implementation); (b) a classical X.509 DER certificate (legacy
path, rejected under hybrid policy); or (c) the 13-byte **cache reference**
`0xC1 | cert_id(4) | SHA-256(cert)[0:8]`.

Failure responses use ISO 14229-1 NRCs: `0x13` incorrectMessageLengthOrInvalidFormat, `0x50`
certificateVerificationFailed-invalidTimePeriod, `0x52` invalidChainOfTrust, `0x55`
invalidContent, `0x56` invalidScope, `0x57` invalidCertificate, `0x58` ownershipVerificationFailed.

## 2.2 Transport formalisation

Let a UDS request payload have `P` bytes. Frame counts (including one ISO-TP flow-control frame,
block size 0) are:

```
Classic CAN (8 B):     N_tx(P) = 1                                  if P <= 7
                               = 1 + ceil((P - 6) / 7)              if 8 <= P <= 4095
                       N_total = N_tx + 1 (FC)
                       feasible  iff  P <= 4095

CAN-FD (64 B):         N_tx(P) = 1                                  if P <= 62
                               = 1 + ceil((P - 58) / 63)            if 63 <= P <= 4095
                               = 1 + ceil((P - 58) / 63)            if P > 4095 (escape FF)
                       N_total = N_tx + 1 (FC)

DoIP (MTU 1500 B):     N_total = max(1, ceil((8 + P) / 1460))       (8 B DoIP header)
```

Frame wire times:

```
Classic CAN (500 kbps):  t_frame(D) = ceil((47 + 8D) * 1.10) / 500k          [D = 8 → 0.246 ms]
CAN-FD (500k/2M or 5M):  t_frame(D) = 29 / 500k + ceil((8D + 26) * 1.10)/r   [D = 64, r = 2M → 0.354 ms]
DoIP (100BASE-TX):       t = (8P + N_total * 40 * 8) / 100M + 0.01 ms * N_total
```

with a 1.10 bit-stuffing allowance, and the contention-derated wire time
`T_wire / (1 - rho_bg)` for background bus load `rho_bg` (default 30 % on CAN/FD, 10 % on
DoIP). End-to-end authentication time is

```
T_e2e = T_wire_total / (1 - rho_bg) + T_ECU_cert + T_ECU_PoO + T_ECU_other
```

where `T_ECU_cert = T_ECDSA_verify + T_MLDSA_verify + T_SHA256` (or a single hash lookup for a
cache reference) and `T_ECU_PoO = T_ECDSA_verify + T_MLDSA_verify`.

**Constraints.** Hybrid authentication is feasible iff all hold:

* **(C1) Transport payload** — `P_cert_field + 5 <= ISO-TP_max` (4,095 B on Classic CAN).
  A hybrid ECDSA + ML-DSA-44 certificate gives `P = 5 + 4,169 = 4,174 B` → **violated**.
* **(C2) Diagnostic response deadline** — `T_e2e <= P2Server_max` (typically 5,000 ms; OEM
  latency budgets for automation are often 50–500 ms).
* **(C3) ECU compute budget** — `T_ECU_cert + T_ECU_PoO <= B_ECU` for the ECU's real-time class.
* **(C4) Bus load contribution** — `T_wire / T_window <= rho_max - rho_bg`; a PQC burst
  must not starve periodic safety traffic.

## 2.3 Threat model

We use a Dolev–Yao adversary with an additional **resource-bounded** dimension for denial of
service. The adversary can read, inject, drop and reorder messages on the diagnostic path
(OBD-II, gateway forwarding, DoIP Ethernet), and is computationally bounded except that it
may store transcripts indefinitely (HNDL/HNFL).

**Adversary capabilities**

| ID | Capability | Concrete channel |
|---|---|---|
| A1 | **Negotiation tampering** — rewrite 0x29 0x08 capability list to remove PQC algs | MITM on gateway / DoIP / tester cable |
| A2 | **Fragmentation abuse** — send malformed or truncated ISO-TP messages (truncated FF length, oversized buffer) | tester or compromised gateway |
| A3 | **Verification amplification** — submit many proofs that force full ML-DSA verification | valid low-privilege certificate (e.g. supplier/dealer) or compromised tool |
| A4 | **Cache attacks** — present a colliding `cert_id`, or reuse a cached entry after revocation epoch advance | revoked/lost tool, rogue CA, GPU grinding |
| A5 | **Passive capture** — record certificate, PoO signatures, session key exchanges | Any diagnostic session |
| A6 | **Relay / replay** — replay old challenges/proofs | Any diagnostic session |

**Assets:** OEM diagnostic role (flash, write DID, routine control), diagnostic availability,
session keys, tester private keys / certificates, ECU trust anchors and CRL state.

**Security goals (derived requirements)**

| ID | Requirement | Primary countermeasure |
|---|---|---|
| R1 | Hybrid authentication is **mandatory**: both ECDSA and ML-DSA must verify; classical-only cert/proof is rejected while hybrid is advertised | fail-closed policy, `0x55` / `0x56` |
| R2 | Negotiation cannot be downgraded by an active MITM | policy pinning per ECU, authenticated capability exchange, IDS PQC_DOWNGRADE_ATTEMPT |
| R3 | Parsing is fail-closed: TLV lengths, ISO-TP lengths and buffer sizes checked **before** parsing/copy | strict TLV length (`0x13`), EcuReassembler overflow guard |
| R4 | Proof-of-ownership remains fresh and hybrid (never skipped by cache hit) | 32-byte single-use challenge, TTL, hybrid PoO |
| R5 | Cache entries are bound to the **full** certificate hash, a freshness TTL, and the current revocation epoch | 256-bit hash binding, epoch check, `0x57` |
| R6 | PQC verification cannot be used as a cheap DoS amplifier | classical-first gate (0.5 ms vs 15 ms), per-certificate rate limit (5 / 10 s), queue budget, `0x78` |
| R7 | Transport budget met on supported buses | cache/pre-provision, CAN-FD ≥ 2 M / DoIP for full certs, ML-DSA-44 default |
| R8 | Detection: trace-visible anomalies raise IDS alerts | 10-rule UDS PQC IDS (§5) |

**Out of scope:** side-channel attacks on the HSM, fault injection, DER parser memory-safety
beyond length rules, and OTA/V2X signature migration (future work; cf. §8).

## 2.4 Prior work

| Work | Scope | Hybrid PQC | Transport modelled | Cache / pre-provision | Downgrade / DoS | UDS 0x29 |
|---|---|---|---|---|---|---|
| EP 4518242 A1 (2025) | ECU crypto stack with PQC primitives (crypto service manager + driver) | generic | — | — | — | — |
| US 2026/0270054 A1 (Qualcomm, 2026) | V2X classical + PQC authentication codes per message type | yes | V2X | — | — | no |
| US 2026/0180784 A1 (Toyota, 2026) | Quantum-resistant asymmetric key via HMAC key sharing | session | — | — | — | — |
| WO 2026/135007 (2026) | ML-DSA implicit certificates for V2X | PQC-only | V2X | implicit cert | — | no |
| Cultice & Thapliyal (2022) | PUF-based PQC CAN-FD framework | PQC CAN-FD | CAN-FD | PUF keys | — | no |
| Lee et al., Applied Sciences 16(8):3705 (2026) | Design-space mapping of PQC artifact transport on CAN-FD (29 parameter sets) | PQC-only transport | CAN-FD | notes signature-only for pre-provisioned | — | DSA workload (one UDS response) |
| GlobalPlatform HSM PQC (2026) | HSM evolution, AURIX TC399XP benchmarks, hybrid ECDH + ML-KEM / ECDSA + ML-DSA guidance | yes | — | — | general hybrid rationale | diagnostics mentioned |
| GSMA PQ.08 (Oct 2026) | Automotive PQC impact assessment, legacy fleet, crypto-agility | policy | — | — | — | — |
| SAE 2025-01-0451 (2025) | PQC on intravehicular networks (CAN 8 B fragmentation) | — | CAN | — | — | — |
| Oka & Jungklass (2025) | PQC secure boot on automotive MCUs | — | — | — | — | no |
| Diadrom (2026-06) | UDS 0x29 + ISO 21434 guidance (APCE/ACR, NRCs, time) | — | — | — | — | APCE overview |
| **This work (2026-12-19)** | **Hybrid UDS 0x29 APCE end-to-end over Classic CAN / CAN-FD / DoIP** | **ECDSA + ML-DSA-44/65 cert & PoO; ECDH + ML-KEM-768 KEM** | **Classic CAN, CAN-FD 2/5 M, DoIP** | **13 B hash-bound cache ref (68→1 frame; −57 %)** | **6 PoCs + hardened profile + 10-rule IDS** | **APCE 0x01/0x03/0x08** |

**Gap.** Prior transport studies (Lee et al. 2026; SEONENS 2026) quantify PQC artifact
transport on CAN-FD but treat a generic UDS response, not the two-message 0x29 APCE
handshake with certificates, policy negotiation and proof-of-ownership. Patent filings cover
PQC crypto stacks or V2X message authentication but not diagnostic authentication over
constrained buses. No prior work combines (i) hybrid 0x29 APCE, (ii) a hash-bound certificate
cache as a transport optimisation, and (iii) an adversarial evaluation of downgrade,
fragmentation/overflow, cache staleness/collision and verification-flood DoS with a matching
IDS.

## 2.5 Benchmark snapshot (artifact 2026-12-19)

ECU profile: AURIX-class 300 MHz model (ECDSA verify 0.5 ms, ML-DSA-44 verify 15 ms,
ML-DSA-65 verify 30 ms, SHA-256 0.05 ms). Bus load 30 % (DoIP 10 %). Certificate sizes are
the lab model (300 B envelope + keys + signatures); real DER containers generated by the
artifact are 4,204 B (ML-DSA-44) and 5,733 B (ML-DSA-65), within ~1 % of the model.

**Table 1 — PQC artifact sizes and frame counts**

| Artifact | Bytes | Classic CAN (frames · ms) | CAN-FD 2 M | CAN-FD 5 M | DoIP |
|---|---:|---:|---:|---:|---:|
| ECDSA P-256 cert (classical) | 437 | 64 · 15.7 | 9 · 2.7 | 9 · 1.4 | 1 · 0.05 |
| ML-DSA-44 signature | 2,420 | 347 · 85.4 | 40 · 13.8 | 40 · 6.9 | 2 · 0.22 |
| ML-DSA-65 signature | 3,309 | 474 · 116.6 | 54 · 18.8 | 54 · 9.4 | 3 · 0.30 |
| Hybrid cert ECDSA+ML-DSA-44 | 4,169 | **OVER (4,095 B)** | 68 · 23.6 | 68 · 11.8 | 3 · 0.37 |
| Hybrid cert ECDSA+ML-DSA-65 | 5,698 | **OVER** | 92 · 32.3 | 92 · 16.1 | 4 · 0.51 |
| ML-KEM-512 ciphertext | 768 | 111 · 27.3 | 14 · 4.5 | 14 · 2.3 | 1 · 0.08 |
| ML-KEM-768 ciphertext | 1,088 | 157 · 38.6 | 19 · 6.3 | 19 · 3.2 | 1 · 0.10 |
| Hybrid PoO (ECDSA+ML-DSA-44) | 2,490 | 357 · 87.8 | 41 · 14.2 | 41 · 7.1 | 2 · 0.23 |

*Frame counts include the ISO-TP flow-control frame. Our ML-DSA-44 signature count (346 data
frames / 39 CAN-FD data frames) matches SEONENS (346 / 39) and Lee et al. (39 CAN-FD frames).*

**Table 2 — UDS 0x29 hybrid authentication end-to-end**

| Transport | Certificate path | Frames | Wire | +load | ECU compute | End-to-end |
|---|---|---:|---:|---:|---:|---:|
| Classic CAN | classical cert | 85 | 20.91 ms | 29.87 ms | 1.1 ms | 30.92 ms |
| Classic CAN | hybrid ML-DSA-44 full cert | — | — | — | — | **infeasible (C1)** |
| Classic CAN | hybrid ML-DSA-44 + cache ref | 370 | 91.02 ms | 130.03 ms | 15.6 ms | 145.58 ms |
| CAN-FD 2 M | classical cert | 14 | 3.69 ms | 5.27 ms | 1.1 ms | 6.32 ms |
| CAN-FD 2 M | hybrid ML-DSA-44 full cert | 111 | 38.22 ms | 54.60 ms | 31.1 ms | 85.65 ms |
| CAN-FD 2 M | hybrid ML-DSA-65 full cert | 149 | 51.85 ms | 74.07 ms | 61.0 ms | 135.12 ms |
| CAN-FD 2 M | hybrid ML-DSA-44 + **cache ref** | 44 | 14.73 ms | 21.05 ms | 15.6 ms | **36.60 ms** |
| CAN-FD 5 M | hybrid ML-DSA-44 full cert | 111 | 19.15 ms | 27.36 ms | 31.1 ms | 58.41 ms |
| CAN-FD 5 M | hybrid ML-DSA-44 + cache ref | 44 | 7.42 ms | 10.61 ms | 15.6 ms | 26.16 ms |
| DoIP 100 M | hybrid ML-DSA-44 full cert | 7 | 0.63 ms | 0.70 ms | 31.1 ms | 31.75 ms |
| DoIP 100 M | hybrid ML-DSA-44 + cache ref | 5 | 0.27 ms | 0.30 ms | 15.6 ms | 15.85 ms |

**Observations for the threat model**

1. On CAN-FD 2 M, caching cuts end-to-end authentication from 85.7 ms to 36.6 ms (−57 %);
   the remaining cost is dominated by the 40-frame ML-DSA-44 proof and its 15 ms verification.
2. On DoIP the transport is < 1 ms; the ECU's ML-DSA verification (15 ms) dominates, which
   makes the *verification-flood* attack (capability A3) disproportionately effective:
   a 0.30 ms attack cycle yields a ~50× amplification on a 15.5 ms verification, and a
   legitimate tester arriving at t = 2 s behind 33,001 queued verifications waits ~100 s.
   Classical-first gating turns random garbage proofs into 0.5 ms checks, and a per-certificate
   rate limit of 5 attempts / 10 s keeps legitimate authentication at 0 ms wait.
3. Classic CAN cannot carry a hybrid certificate at all (C1). A naive fallback to the
   classical DER prefix when the TLV is truncated (attack B) or when the ISO-TP buffer
   overflows (attack C) converts a transport constraint into an authentication bypass.

## 2.6 Certificate cache model

A pre-provisioned cache entry binds `cert_id = SHA-256(DER)[0:4]` to

```
entry = (cert_id, cert_hash = SHA-256(hybrid cert), role, not_after,
         ec_public, mldsa_public, revocation_epoch)
```

A cache reference `0xC1 | cert_id | cert_hash[0:8]` is accepted iff: the entry exists, the
hash prefix matches, the entry's `revocation_epoch` equals the ECU's current epoch, the
certificate is within its validity window, and the entry is not revoked. The ECU then issues
a **fresh** 32-byte challenge and requires the normal hybrid proof-of-ownership. The cache
therefore saves certificate transport and chain validation only — never possession proof.

Two failure modes are analysed in Section 5: a stale entry (epoch bumped, cache not
invalidated) and a 32-bit `cert_id` collision (2³² preimage grinding against a cached OEM
entry when the full hash is not compared).

## 2.7 Security requirements summary

The eight requirements R1–R8 of §2.3 are the design basis of the hybrid UDS 0x29 profile
(Section 3) and the evaluation criteria for the six attack PoCs (Section 5). The artifact's
hardened ECU profile (`pqcuds.protocol.HARDENED`) implements R1–R7 and the detector
(`pqcuds.detector.PqcIdsDetector`) implements R8 with ten rules. In testing, each of the
six attacks succeeds only against an ECU profile that relaxes exactly one of these checks,
and all six are blocked by the hardened profile with a defined NRC (`0x55`, `0x13`, `0x13`,
`0x57`, `0x52`, or rate-limit / deadline protection).

## 2.8 Transport parameter sweeps and error sensitivity (2026-12-20 update)

This subsection extends the benchmark snapshot with four deterministic sweeps run by
`pqcuds/sweep.py` (`python3 -m pqcuds.sweep`) on 2026-12-20; all figures use ML-DSA-44
and the AURIX-class 300 MHz ECU model of §2.5. The artifact test suite grew from 212 to
**246 tests** (34 new sweep tests) with the 2026-12-19 tests unchanged and passing.

### 2.8.1 Bitrate sweep — where the transport stops mattering

Default background load (30 % CAN/FD, 10 % DoIP); full hybrid certificate is infeasible on
every Classic CAN bitrate (4,174 B > 4,095 B ISO-TP limit), so only the 13-byte cache
reference path is feasible there.

**Table 3 — End-to-end hybrid UDS 0x29 authentication across bitrates (ML-DSA-44)**

| Transport profile | Cert path | Frames | Wire ms | +background ms | ECU ms | End-to-end ms | ≤200 ms? |
|---|---|---:|---:|---:|---:|---:|:---:|
| Classic CAN 125 kbps | cache ref | 370 | 364.08 | 520.11 | 15.55 | **535.66** | ✗ |
| Classic CAN 250 kbps | cache ref | 370 | 182.04 | 260.06 | 15.55 | 275.61 | ✗ |
| Classic CAN 500 kbps | cache ref | 370 | 91.02 | 130.03 | 15.55 | 145.58 | ✓ |
| Classic CAN 1 Mbps | cache ref | 370 | 45.51 | 65.01 | 15.55 | 80.56 | ✓ |
| CAN-FD 500 k / 1 M | full cert | 111 | 70.01 | 100.01 | 31.05 | 131.06 | ✓ |
| CAN-FD 500 k / 1 M | cache ref | 44 | 26.91 | 38.45 | 15.55 | 54.00 | ✓ |
| CAN-FD 500 k / 2 M | full cert | 111 | 38.22 | 54.60 | 31.05 | 85.65 | ✓ |
| CAN-FD 500 k / 2 M | cache ref | 44 | 14.73 | 21.05 | 15.55 | 36.60 | ✓ |
| CAN-FD 500 k / 5 M | full cert | 111 | 19.15 | 27.36 | 31.05 | 58.41 | ✓ |
| CAN-FD 500 k / 5 M | cache ref | 44 | 7.42 | 10.61 | 15.55 | 26.16 | ✓ |
| CAN-FD 500 k / 8 M | full cert | 111 | 14.38 | 20.55 | 31.05 | 51.60 | ✓ |
| CAN-FD 500 k / 8 M | cache ref | 44 | 5.60 | 8.00 | 15.55 | 23.55 | ✓ |
| CAN-FD 1 M / 5 M | full cert | 111 | 15.93 | 22.76 | 31.05 | 53.81 | ✓ |
| CAN-FD 1 M / 5 M | cache ref | 44 | 6.15 | 8.78 | 15.55 | 24.33 | ✓ |
| CAN-FD 1 M / 8 M | full cert | 111 | 11.16 | 15.95 | 31.05 | 47.00 | ✓ |
| CAN-FD 1 M / 8 M | cache ref | 44 | 4.32 | 6.17 | 15.55 | 21.72 | ✓ |
| DoIP 100BASE-TX | full cert | 7 | 0.63 | 0.70 | 31.05 | 31.75 | ✓ |
| DoIP 100BASE-TX | cache ref | 5 | 0.27 | 0.30 | 15.55 | 15.85 | ✓ |
| DoIP 1000BASE-T | full cert | 7 | 0.13 | 0.14 | 31.05 | 31.19 | ✓ |
| DoIP 1000BASE-T | cache ref | 5 | 0.07 | 0.08 | 15.55 | 15.63 | ✓ |

*Observations.*

1. **Amdahl limit on bitrate.** Raising CAN-FD data phase from 2 M to 8 M (500 k nominal)
   saves 34.05 ms on the full certificate (−40 %, 85.65 → 51.60 ms) and 13.05 ms with the
   cache reference (−36 %, 36.60 → 23.55 ms); the e2e floor is the ECU verification
   (31.05 ms full / 15.55 ms cache). Beyond 5 M the returns are modest: 5 M → 8 M buys
   only 6.81 ms (full) / 2.61 ms (cache). Raising the nominal phase to 1 M saves a further
   4.60 ms (full) / 1.83 ms (cache) at 5 M data.
2. **Classic CAN remains transport-bound.** Even at 1 Mbps, 370 frames yield 80.56 ms —
   worse than the 85.65 ms CAN-FD 2 M full-certificate exchange while still being unable
   to carry the certificate. The cache reference is what makes Classic CAN viable at all
   (145.58 ms at 500 kbps); below 250 kbps it misses a 200 ms automation budget (275.61 ms).
3. **DoIP is compute-dominated.** 100BASE-TX → 1000BASE-T changes end-to-end time by
   0.56 ms (full) / 0.22 ms (cache); the remaining 31.19 / 15.63 ms is ML-DSA verification.
   This is precisely why the verification-flood PoC is effective on DoIP.

### 2.8.2 Bus-load sweep — headroom of the cache reference

**Table 4 — End-to-end ms vs background bus load (ML-DSA-44)**

| Load | Classic 500 k cache | CAN-FD 2 M full | CAN-FD 2 M cache | CAN-FD 5 M full | CAN-FD 5 M cache | DoIP full | DoIP cache |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 % | 106.57 | 69.27 | 30.28 | 50.20 | 22.97 | 31.68 | 15.82 |
| 10 % | 116.68 | 73.52 | 31.92 | 52.33 | 23.80 | 31.75 | 15.85 |
| 30 % | 145.58 | 85.65 | 36.60 | 58.41 | 26.16 | 31.95 | 15.94 |
| 50 % | 197.59 | 107.49 | 45.02 | 69.35 | 30.40 | 32.31 | 16.09 |
| 70 % | **318.95** | 158.46 | 64.66 | 94.89 | 40.30 | 33.16 | 16.46 |
| 85 % | **622.35** | **285.86** | 113.77 | 158.73 | 65.05 | 35.26 | 17.37 |

Bold = misses a 200 ms automation latency budget. With contention derating
`T_wire / (1 − ρ_bg)`, the cache reference stays under 200 ms at CAN-FD 2 M even at 85 %
bus load (113.77 ms), while the full-certificate exchange crosses the budget between
70 % and 85 % (158.46 → 285.86 ms). On Classic CAN the cached exchange crosses 200 ms
between 50 % and 70 % load (197.59 → 318.95 ms). DoIP is essentially load-insensitive
(< 3.5 ms spread across 0–85 %).

### 2.8.3 Multi-ECU concurrent authentication

N ECUs behind one shared diagnostic segment authenticate at t = 0; the bus is FIFO
serialised using each session's contention-derated time, and verification is either
parallel per ECU (each ECU's MCU) or serialised on a shared HSM. "Added load" is the raw
wire time of N sessions over a 1 s window.

**Table 5 — Last-session completion time (ms) for N concurrent ECUs (ML-DSA-44)**

| Transport / path | N=1 | N=2 | N=4 | N=8 | N=16 | Added bus load at N=16 | Shared-HSM at N=16 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Classic 500 k / cache | 145.58 | 275.61 | 535.66 | 1,055.78 | 2,096.01 | 145.63 % ⚠ saturated | 2,329.26 |
| CAN-FD 2 M / full cert | 85.65 | 140.26 | 249.46 | 467.87 | 904.70 | 61.16 % | 1,370.45 |
| CAN-FD 2 M / cache ref | 36.60 | 57.64 | 99.74 | 183.92 | 352.29 | 23.57 % | 585.54 |
| CAN-FD 5 M / cache ref | 26.16 | 36.76 | 57.97 | 100.40 | 185.25 | 11.88 % | 418.50 |
| DoIP 100 M / full cert | 31.75 | 32.45 | 33.86 | 36.66 | 42.28 | 1.01 % | 508.03 |
| DoIP 100 M / cache ref | 15.85 | 16.16 | 16.76 | 17.97 | 20.40 | 0.44 % | 253.65 |

*Observations.*

1. **P2Server deadline (5,000 ms) holds in every case**, but the safety margin differs by
   two orders of magnitude: at 16 ECUs, CAN-FD 2 M full certificate takes 904.70 ms and
   consumes 61.16 % of the 1 s window on top of 30 % background (91.2 % total bus load);
   the cache reference reduces added load 2.6× (23.57 %) and bus time 2.6× (352.29 ms).
2. **Classic CAN saturates** from ~8 ECUs upward (72.82 % + 30 % background > 100 %),
   confirming that a fleet/workshop batch-authentication burst is not feasible on Classic CAN
   without cache references and scheduling (e.g. paced sessions).
3. **Shared HSM is the next bottleneck.** If 16 ECUs share one HSM, DoIP completion rises to
   508.03 ms (vs 42.28 ms with per-ECU verification); 253.65 ms with the cache reference.
   This motivates per-ECU verification (or cached certificate path) for fleet workflows.

### 2.8.4 CAN error-rate and retransmission sensitivity

First-order model: every frame fails independently with probability `p_err`; the affected
frame is retransmitted, and each error adds a 25-bit error-flag/delimiter recovery at the
500 kbps nominal phase (0.05 ms). Expected retransmissions per exchange `= N·p/(1−p)`;
effective wire time `= T_wire/(1−p) + retrans·0.05 ms`. Burst errors, error counters and
bus-off are not modelled (a threat we return to in §8).

**Table 6 — Latency inflation vs frame error rate (ML-DSA-44, default background load)**

| Transport / path | Frames | p_err = 1e-4 | p_err = 1e-3 | p_err = 1e-2 | P(any error) at 1e-2 |
|---|---:|---:|---:|---:|---:|
| Classic 500 k / cache ref | 370 | 145.59 (+0.01 %) | 145.74 (+0.11 %) | 147.16 (+1.09 %) | 97.57 % |
| CAN-FD 2 M / full cert | 111 | 85.66 (+0.01 %) | 85.72 (+0.07 %) | 86.28 (+0.74 %) | 67.23 % |
| CAN-FD 2 M / cache ref | 44 | 36.60 (+0.01 %) | 36.62 (+0.07 %) | 36.84 (+0.67 %) | 35.74 % |
| CAN-FD 5 M / full cert | 111 | 58.41 (+0.01 %) | 58.45 (+0.06 %) | 58.77 (+0.61 %) | 67.23 % |
| CAN-FD 5 M / cache ref | 44 | 26.16 (+0.01 %) | 26.17 (+0.05 %) | 26.30 (+0.53 %) | 35.74 % |

*Observations.* Latency is remarkably robust — inflation stays ≤ 1.1 % even at a 1 % frame
error rate — because one retransmitted frame (0.18–0.35 ms) is small against a 15–146 ms
exchange. The real risk at high error rates is **availability**, not deadline: at p = 1e-2
the probability of at least one error in a full-certificate exchange is 67.2 % (97.6 % for
the 370-frame Classic CAN cached exchange), and repeated errors advance an ECU's transmit
error counter toward error-passive. The cache reference helps here too: it cuts the frame
count from 111 to 44 (CAN-FD 2 M), reducing P(any error) from 67.2 % to 35.7 % at p = 1e-2.
A burst-error / bus-off simulation is left for future work (§8).

---

## 7. References (Sections 1–2)

1. NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, Aug 2024.
2. NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard*, Aug 2024.
3. NIST FIPS 205, *Stateless Hash-Based Digital Signature Standard*, Aug 2024.
4. NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*, Oct 2026.
5. ISO 14229-1:2020 / ISO 14229-1:2026, *Road vehicles — Unified diagnostic services (UDS) — Part 1: Application layer* (Service 0x29 Authentication).
6. ISO/SAE 21434:2021, *Road vehicles — Cybersecurity engineering* (Clause 15, Annex G).
7. UNECE Regulation No. 155, *Cyber Security and Cyber Security Management System*, Annex 5.
8. ISO 15765-2:2016, *Diagnostic communication over Controller Area Network (DoCAN)* — ISO-TP incl. CAN-FD.
9. ISO 13400-2, *Diagnostic communication over Internet Protocol (DoIP)*.
10. ISO 24089:2023, *Software update engineering*.
11. M.-W. Lee, M. Sim, S. Eum, G. Song, H. Seo, "Design-Space Mapping of Post-Quantum Cryptographic Artifact Transport on CAN-FD: A Discrete-Event Simulation Study," *Applied Sciences* 16(8):3705, 2026-04-10. https://doi.org/10.3390/app16083705
12. SEONENS, "차량 제어기와 차량 내부 네트워크의 양자 내성 암호 적용 연구 동향: 마이크로컨트롤러 서명 검증 성능과 버스 전송 부담을 중심으로," review (2019–Dec 2026). https://seonens.com/wp-content/uploads/seonens-pqc-automotive-ecu-network-review.pdf
13. T. Cultice, H. Thapliyal, "PUF-Based Post-Quantum CAN-FD Framework for Vehicular Security," *Information* 13(8):382, 2022. https://www.mdpi.com/2078-2489/13/8/382
14. GlobalPlatform, *HSM Evolution Towards PQC*, June 2026. https://globalplatform.org/wp-content/uploads/2026/06/11_HSM_evolution_towards_PQC_EN_v2.pdf
15. GSMA, *Post-Quantum Cryptography for Automotive — Impact Assessment* (PQ.08), Oct 2026. https://www.gsma.com/solutions-and-impact/technologies/security/wp-content/uploads/2026/10/PQ.08_Post-Quantum-Cryptography-for-Automotive-Impact-Assessment.pdf
16. SAE 2025-01-0451, "Post Quantum Cryptography on Intravehicular Networks," 2025. https://doi.org/10.4271/2025-01-0451
17. D. K. Oka, P. Jungklass, "Secure Boot in Automotive Real-Time Systems in Context of Post-Quantum Cryptography," *Proc. 2nd Cyber Security in CarS Workshop*, ACM, 2025. https://doi.org/10.1145/3736130.3764513
18. European Patent Application EP 4518242 A1, "Electronic control unit, apparatus, data carrier, computer program, and method for securing a vehicle against quantum computer-based security threats," 2025-03-05.
19. US Patent Application 2026/0270054 A1 (Qualcomm), "Classical cryptography and post-quantum cryptography authentication for V2X communication," 2026-09-10.
20. US Patent Application 2026/0180784 A1 (Toyota), "Quantum resistant asymmetric key," 2026-06-25.
21. WO 2026/135007, "Method for issuing and using ML-DSA implicit certificate for V2X communication," 2026-06-25.
22. Diadrom, "UDS 0x29 authentication and ISO 21434: securing diagnostics," 2026-06-28. https://diadrom.com/insights/securing-the-diagnostic-channel/
23. Dongfeng quantum-resistant secure boot on DF30 chip platform, news, 2026-12-15. https://cnevpost.com/2026/12/15/dongfeng-bringing-quantum-resistant-security-mass-produced-cars/
24. P. Jungklass et al., "Crypto-agility in automotive real-time systems in context of post-quantum-cryptography," 2025. https://doi.org/10.13154/294-13649
25. W. Zhao, Z. Wang, L. Zhao, Z. Yu, "Research on Security for Software Updates of Intelligent Connected Vehicles Based on Post-Quantum Cryptography," EEAIS 2025. https://doi.org/10.1109/eeais66172.2025.11171168
