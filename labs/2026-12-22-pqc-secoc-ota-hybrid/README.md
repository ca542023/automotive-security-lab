# Post-Quantum Hybrid OTA Verification & SecOC Key Distribution Lab

**Track 2 — Next-Generation Post-Quantum Cryptography (PQC) for Automotive**  
Date: 2026-12-22 · Offline defensive simulator using real OpenSSL 4.0.3 / `cryptography` 50.0.2 (`ECDSA P-256`, `ML-DSA-65`, `ECDH P-256`, `ML-KEM-768`, `HKDF-SHA256`).

## Overview

Modern Software-Defined Vehicles (SDVs) keep OTA firmware verification keys and in-vehicle SecOC session-key establishment infrastructures deployed for 15+ years. This lab implements and benchmarks:

1. **Composite Dual-Signature OTA Manifest Verification** (`ECDSA P-256 + ML-DSA-65`):
   - Domain-separated composite digest binds the canonical manifest *and* the classical ECDSA signature bytes into the ML-DSA-65 signed input, preventing cross-package signature mix-and-match attacks.
   - **ECDSA Pre-Check Fast-Fail + Rate Limiting**: Cheap classical verification and a sliding-window rate limiter shield the MCU/HSM ML-DSA verification queue from forged-manifest DoS floods.
   - **Anti-Rollback Monotonic Version & Security Epoch Counters**.
2. **Hybrid SecOC Key Distribution (`ECDH P-256 + ML-KEM-768 + HKDF-SHA256`)**:
   - Fresh epoch-bound symmetric keys authenticate truncated 24-bit MAC SecOC frames with monotonic freshness checks.
3. **5 Attack PoCs & 8-Rule IDS** (`pqc_ota/attacks.py`, `pqc_ota/detector.py`).

## ISO/SAE 21434 & UNECE R155 Mapping

| Attack ID | Threat / Asset | Vulnerable Result | Hardened Control |
|---|---|---|---|
| `A1_DOWNGRADE_CLASSIC_ONLY` | Strip ML-DSA signature (UNECE R155 Annex 5 §21.1) | Accepted | Reject (`DOWNGRADE_MISSING_MLDSA`) |
| `A2_ROLLBACK_VERSION` | Re-flash validly signed older firmware | Accepted | Monotonic version/epoch (`ROLLBACK_DETECTED`) |
| `A3_COMPOSITE_SIG_SWAP` | Mix ECDSA/ML-DSA sigs across manifests | Accepted | Composite digest binding (`INVALID_MLDSA_OR_COMPOSITE_MISMATCH`) |
| `A4_SECOC_FRESHNESS_REPLAY` | Replay SecOC frame | Accepted | Epoch + freshness check (`FRESHNESS_REPLAY`) |
| `A5_HSM_PQC_VERIFY_FLOOD` | 20 forged manifests DoS | 20 ML-DSA calls | ECDSA fast-fail + rate limit (0 ML-DSA calls) |

## References

- Lin, Chen, Karati, *"Beyond Classical PKI: A Quantum-Safe Authentication Framework for Automotive OTA Updates"*, **USENIX VehicleSec 2026**, pp. 331–347.
- Chung, Park, Hong, *"Design of an Automotive OTA System with Zonal Gateways and PQC-Hybrid TLS"*, **IEEE ICCE-Asia 2025**.
- Bos, Dima, Kiening, Renes, *"Post-Quantum Secure Over-the-Air Update of Automotive Systems"*, **IACR ePrint 2023/965**.
- Oka & Jungklass, *"Secure Boot in Automotive Real-Time Systems in Context of Post-Quantum Cryptography"*, **ACM 2025**.

## Run

```bash
python3 run_lab.py
python3 -m unittest discover -s tests -v
```
