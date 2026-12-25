# §4 Extension: Post-Quantum Hybrid V2X (IEEE 1609.2 / 5G NR-V2X PC5)

**Added:** 2026-12-25 · **Companion artifact:** [`labs/2026-12-25-pqc-v2x-1609-2-bsm-hybrid/`](../../labs/2026-12-25-pqc-v2x-1609-2-bsm-hybrid/) (`13 tests OK`, 5/5 attacks blocked, 10 IDS alerts)

## 4.1 Motivation & Prior Work Comparison

While §§1–3 addressed in-vehicle buses (Classic CAN, CAN-FD, DoIP) and OTA/SecOC, **external V2X safety beacons (10 Hz BSMs)** face strict wireless spectrum limits. Recent empirical studies confirm spectrum—not CPU—is the dominant barrier:

| Study | Venue / Date | Focus | Key Finding |
|---|---|---|---|
| Twardokus et al. | **NDSS 2024** | Partially Hybrid V2V (Falcon + ECDSA) | First practical PQ V2V evaluation |
| Twardokus & Rahbari | TechRxiv 2025-09 | **CHASM** + MCS enhancement (C-V2X) | Cert fragmentation alone >10 s delay; cross-layer MCS restores near-IEEE-1609.2 delay |
| Chen et al. | IEEE CJECE 2026 (`arXiv:2606.14008`) | Hybrid SCMS pseudonym cert | CA PQC sig + EE ECC VKI stays < 1,400 B (EE remains quantum-vulnerable) |
| 3GPP/SAE J3161 study | `arXiv:2608.05087` (2026-08) | C-V2X Mode 4 urban mobility | Dilithium-2/SPHINCS+ exceed TB; Falcon-512 meets 90% PDR only at LoS A |
| Amaral et al. | `arXiv:2612.33376` (2026-12-20) | 5G NR-V2X PC5 Mode 2 (`ns-3.42` + `5G-LENA`, N=9–75) | ECDSA (300 B) & FN-DSA-512 (900 B) stay ~50% PRR / ~235 ms PIR at N=75; ML-DSA-44 (2,720 B) drops to 14.0% PRR / 944 ms PIR |

## 4.2 Criticality-Gated Adaptive Hybrid Profile (`HYBRID-ADAPTIVE-FNDSA`)

Instead of applying uniform PQC signatures to every 10 Hz routine beacon or leaving safety-critical events classically signed (as in `HYBRID-CA-PQC`), we propose a **criticality-gated adaptive hybrid scheme**:

1. **Routine BSMs (`ROUTINE`)**: Signed with `ECDSA P-256` + `HashedId8` + 4-byte rolling **epoch binding tag** (`273 B` wire size). Periodic implicit certificate broadcasts carry the hybrid CA binding (`1,885 B` every 5th frame).
2. **Safety-Critical & Infrastructure Frames (`SAFETY_EVENT`, `INFRASTRUCTURE`)**: Fail-closed escalation to full dual-signature **`ECDSA P-256 + FN-DSA-512`** (`939 B` with digest), guaranteeing **100% post-quantum coverage** for high-impact events (EEBL, FCW, RSU SPaT/MAP).
3. **Hardening & 7-Rule IDS**: Rate-caps cert requests (≤4 Hz), enforces fresh epoch tags on pseudonym rotation, rejects PQC downgrade on critical frames, invalidates revoked/stale `HashedId8` entries, and raises alerts on payload overflow (>2,200 B) or PIR safety gaps (>500 ms).

## 4.3 Table 9 — PC5 Mode 2 Analytical Density Sweep (`N = 9..75`)

| Scheme | Avg BSM (B) | PRR @ N=9 | PRR @ N=75 | PIR @ N=75 (ms) | Miss3x @ N=75 | Crit PQC |
|---|---:|---:|---:|---:|---:|---:|
| `ECDSA-P256` | 288.5 | 68.04% | 55.23% | 181.05 | 8.97% | 0% |
| `HYBRID-CA-PQC` | 477.6 | 66.78% | 47.28% | 211.49 | 14.65% | 0% |
| `HYBRID-ADAPTIVE-FNDSA` | **622.9** | **61.91%** | **25.16%** | **531.35** | **41.92%** | **100%** |
| `FN-DSA-512` (full periodic cert) | 1,161.1 | 49.66% | 5.00% | 4,871.16 | 85.74% | 100% |
| `HYBRID-FULL-MLDSA44` | 3,418.3 | 5.00% | 5.00% | 28,308.29 | 85.74% | 100% |

*Note: Analytical contention model calibrated to directional trends of `arXiv:2612.33376`. Full packet-level `ns-3`/`5G-LENA` co-simulation with dual-channel offloading (`US12737484B2`) is planned for the evaluation section.*
