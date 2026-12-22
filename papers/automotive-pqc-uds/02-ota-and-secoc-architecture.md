# 3. Extending Hybrid PQC to OTA Verification and SecOC Key Distribution

*Added 2026-12-22 — paired with [`labs/2026-12-22-pqc-secoc-ota-hybrid/`](../../labs/2026-12-22-pqc-secoc-ota-hybrid/).*

## 3.1 Motivation and Literature Positioning

While diagnostic authentication (UDS `0x29`, Sections 1–2) addresses intermittent tester-to-ECU sessions, Software-Defined Vehicles (SDVs) also expose two long-lived cryptographic planes:

1. **OTA Firmware Manifest Verification** (15–20 year OEM root-of-trust lifetime; vulnerable to future quantum signature forgery).
2. **In-Vehicle SecOC Session Key Distribution** (`ECDH + ML-KEM` epoch rotation feeding truncated 24-bit MAC frame authenticators).

Recent work demonstrates practical interest in quantum-safe automotive OTA:

| Work | Venue | Signature / KEM | DoS / Queue Mitigation | Composite Binding | SecOC Hybrid KDC |
|---|---|---|---|---|---|
| Bos et al. (2023) | IACR ePrint 2023/965 | Dilithium (AUTOSAR Adaptive) | Not modeled | Single PQ | No |
| Oka & Jungklass (2025) | ACM 2025 | ML-DSA / FN-DSA / SLH-DSA (Secure Boot) | N/A | Classical/PQ eval | No |
| Chung et al. (2025) | IEEE ICCE-Asia 2025 | Hybrid PQC TLS 1.3 (Zonal OTA) | Zonal offload | TLS-level | No |
| Lin, Chen, Karati (2026) | **USENIX VehicleSec '26** (pp. 331–347) | LMS + ML-KEM (V2C) | One-time ticket-gating (OEM server) | Single PQ | No |
| **This Work (`pqc_ota`)** | — | **ECDSA P-256 + ML-DSA-65 / ECDH + ML-KEM-768** | **ECU-side ECDSA pre-check fast-fail + sliding-window limiter** | **Domain-separated composite digest** | **Yes (epoch-bound HKDF)** |

## 3.2 Composite Dual-Signature Binding

A naive hybrid OTA verifier checks `ECDSA(M)` and `ML-DSA(M)` independently. While valid under honest signing, independent signatures permit **cross-package mix-and-match** when randomized signatures or reused manifests are combined. We bind the classical signature inside the post-quantum signed digest:

```
d_pq = SHA-256("PQC-OTA-V1|ML-DSA-65|" || canonical_manifest(M) || uint16(len(sig_ec)) || sig_ec)
sig_pq = ML-DSA-65.Sign(sk_pq, d_pq)
```

Verifying on the ECU follows a strict cost-ordered fail-closed pipeline:
1. Sliding-window rate limit (protects HSM/MCU verification queue)
2. Target `ecu_id` match
3. Monotonic anti-rollback (`version > current_version` and `security_epoch >= current_epoch`)
4. Cheap SHA-256 firmware integrity check
5. Presence checks (`sig_ec` and `sig_pq` both mandatory)
6. **ECDSA P-256 pre-check fast-fail** (rejects forged manifests before invoking ML-DSA-65)
7. ML-DSA-65 verification over composite digest `d_pq`

## 3.3 Experimental Results (2026-12-22)

Environment: Python 3 + `cryptography` 50.0.2 (OpenSSL 4.0.3), offline simulator.

### Table 7 — Attack PoC Matrix (Vulnerable vs. Hardened)

| Attack ID | Vulnerable | Hardened | Notes |
|---|---|---|---|
| `A1_DOWNGRADE_CLASSIC_ONLY` | Accepted | Blocked (`DOWNGRADE_MISSING_MLDSA`) | ML-DSA stripped |
| `A2_ROLLBACK_VERSION` | Accepted | Blocked (`ROLLBACK_DETECTED`) | Validly signed v9 vs v10 |
| `A3_COMPOSITE_SIG_SWAP` | Accepted | Blocked (`INVALID_MLDSA_OR_COMPOSITE_MISMATCH`) | Unbound randomized ECDSA swap |
| `A4_SECOC_FRESHNESS_REPLAY` | Accepted | Blocked (`FRESHNESS_REPLAY`) | Epoch 1, replayed `fv=5` |
| `A5_HSM_PQC_VERIFY_FLOOD` | 20 ML-DSA calls | **0 ML-DSA calls** (`RATE_LIMITED`) | 8 fast-fails + 12 rate-limited |

### Table 8 — Wire Overhead & End-to-End Latency (`manifest = 3,533 B`, `KDC = 2,402 B`)

| Bus Profile | OTA Frames | Fits ISO-TP (4,095 B) | OTA E2E (ms) | KDC Frames | KDC E2E (ms) |
|---|---:|:---:|---:|---:|---:|
| CAN-FD 2M | 56 | Yes | 38.87 | 38 | 16.75 |
| CAN-FD 5M | 56 | Yes | 28.91 | 38 | 9.99 |
| Eth 100M (DoIP/SOME-IP) | 3 | Yes | 19.42 | 2 | 3.54 |
| Eth 1G (DoIP/SOME-IP) | 3 | Yes | 19.09 | 2 | 3.32 |

*Host x86_64 OpenSSL 4.0.3 micro-benchmark: mean `ML-DSA-65` verify = `0.185 ms` (50 iterations). Embedded ECU latency model uses `ECDSA=0.85 ms`, `ML-DSA-65=18.2 ms`, `ECDH=0.90 ms`, `ML-KEM-768 encap/decap=1.15/1.25 ms`.*

## 3.4 References (Section 3)

- Wei-Lun Lin, Ting-Yu Chen, and Arijit Karati. *"Beyond Classical PKI: A Quantum-Safe Authentication Framework for Automotive OTA Updates."* In *Proc. 4th USENIX Symposium on Vehicle Security and Privacy (VehicleSec '26)*, pp. 331–347, Aug. 2026. https://www.usenix.org/conference/vehiclesec26/presentation/lin
- Jiseong Chung, Sungkwon Park, and Songnam Hong. *"Design of an Automotive OTA System with Zonal Gateways and PQC-Hybrid TLS."* *IEEE ICCE-Asia*, Oct. 2025. https://ieeexplore.ieee.org/document/11263681
- Joppe W. Bos, Alexander Dima, Alexander Kiening, and Joost Renes. *"Post-Quantum Secure Over-the-Air Update of Automotive Systems."* *IACR Cryptology ePrint Archive*, 2023/965. https://eprint.iacr.org/2023/965
- Dennis Kengo Oka and Philipp Jungklass. *"Secure Boot in Automotive Real-Time Systems in Context of Post-Quantum Cryptography."* *ACM*, Oct. 2025. https://doi.org/10.1145/3736130.3764513
