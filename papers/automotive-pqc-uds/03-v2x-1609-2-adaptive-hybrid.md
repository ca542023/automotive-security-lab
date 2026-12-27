# §4 Extension: Post-Quantum Hybrid V2X (IEEE 1609.2 / 5G NR-V2X PC5)

**Added:** 2026-12-25 · **Companion artifact:** [`labs/2026-12-25-pqc-v2x-1609-2-bsm-hybrid/`](../../labs/2026-12-25-pqc-v2x-1609-2-bsm-hybrid/) (`25 tests OK` — 13 base + 12 sweep tests added 2026-12-27; 5/5 attacks blocked, 10 IDS alerts)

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

## 4.4 Parameter Sweeps (Added 2026-12-27)

`pqcv2x/sweep.py` + `tests/test_sweep.py` (13 → **25 tests OK**, 12 new) extend the PC5 Mode 2 model
with a residual packet-error-rate term (`ChannelConfig.per`, PRR scaled by `1 − per`) and sweep five
additional axes (`python3 -m pqcv2x.sweep`, 124 rows). All sweeps are deterministic and offline.

### Table 10 — Density × Channel Bandwidth (subchannels 10/20/40 = 20/40/80 MHz, 48 rows)

PRR (PIR) at N = 51 and 75. Wider bandwidth buys back the adaptive scheme's congestion penalty;
full ML-DSA-44 is floor-clamped (5 %) at every bandwidth.

| Scheme | N | 20 MHz (10 subch) | 40 MHz (20 subch) | 80 MHz (40 subch) |
|---|---:|---|---|---|
| `ECDSA-P256` | 51 | 50.72% (197.2 ms) | 59.58% (167.8 ms) | 64.58% (154.8 ms) |
| `ECDSA-P256` | 75 | 43.58% (231.4 ms) | 55.23% (181.1 ms) | 62.18% (160.8 ms) |
| `FN-DSA-512` | 51 | 5.00% (6,102.8 ms) | 10.00% (1,887.8 ms) | 26.46% (493.8 ms) |
| `FN-DSA-512` | 75 | 5.00% (8,292.3 ms) | 5.00% (4,871.2 ms) | 16.74% (944.0 ms) |
| `HYBRID-ADAPTIVE-FNDSA` | 51 | 17.41% (894.5 ms) | 34.91% (326.9 ms) | 49.43% (202.3 ms) |
| `HYBRID-ADAPTIVE-FNDSA` | 75 | 9.04% (2,155.0 ms) | 25.16% (531.4 ms) | **41.97% (245.7 ms)** |
| `HYBRID-FULL-MLDSA44` | 51 | 5.00% (37,977.3 ms) | 5.00% (19,713.6 ms) | 5.00% (10,581.8 ms) |
| `HYBRID-FULL-MLDSA44` | 75 | 5.00% (55,166.6 ms) | 5.00% (28,308.3 ms) | 5.00% (14,879.1 ms) |

### Table 11 — Packet Error Rate Sensitivity (`HYBRID-ADAPTIVE-FNDSA`, `per ∈ {0, 0.01, 0.05, 0.10}`, 16 rows)

Cells: PRR / PIR (ms) / P(≥3 consecutive misses, >300 ms awareness gap). The PRR ratio vs. the clean
channel is exactly `1 − per` (0.9901 / 0.9499 / 0.8998 at `per` = 0.01 / 0.05 / 0.10).

| N | per = 0 | per = 0.01 | per = 0.05 | per = 0.10 |
|---:|---|---|---|---|
| 9 | 61.91% / 161.5 / 5.53% | 61.29% / 163.2 / 5.80% | 58.82% / 170.0 / 6.99% | 55.72% / 179.5 / 8.68% |
| 27 | 48.43% / 206.5 / 13.72% | 47.94% / 208.6 / 14.11% | 46.01% / 217.4 / 15.74% | 43.59% / 229.4 / 17.95% |
| 51 | 34.91% / 326.9 / 27.58% | 34.56% / 330.2 / 28.03% | 33.16% / 344.1 / 29.86% | 31.41% / 363.2 / 32.26% |
| 75 | 25.16% / 531.4 / 41.92% | 24.91% / 536.7 / 42.35% | 23.90% / 559.3 / 44.07% | 22.64% / 590.4 / 46.29% |

### Table 12 — Verification Budget with Critical-First Queue (32 rows)

Verification budget B in verifications/s; critical frames (ratio 0.08 → 60 verif/s demand at N = 75)
are served first. Cells: critical PQC coverage / routine acceptance. `cpu` = `arrivals × verify_ms`
as a fraction of one core at N.

| Scheme | N | cpu (core) | B = 50 | B = 100 | B = 200 | B = 500 |
|---|---:|---:|---|---|---|---|
| `HYBRID-ADAPTIVE-FNDSA` | 27 | 0.3105 | 100% / 11.4% | 100% / 31.6% | 100% / 71.8% | 100% / 100% |
| `HYBRID-ADAPTIVE-FNDSA` | 51 | 0.5865 | 100% / 2.0% | 100% / 12.6% | 100% / 33.9% | 100% / 97.9% |
| `HYBRID-ADAPTIVE-FNDSA` | 75 | **0.8625** | **83.3% / 0.0%** | 100% / 5.8% | 100% / 20.3% | 100% / 63.8% |
| `HYBRID-FULL-MLDSA44` | 27 | 0.5130 | 100% / 11.4% | 100% / 31.6% | 100% / 71.8% | 100% / 100% |
| `HYBRID-FULL-MLDSA44` | 51 | 0.9690 | 100% / 2.0% | 100% / 12.6% | 100% / 33.9% | 100% / 97.9% |
| `HYBRID-FULL-MLDSA44` | 75 | **1.4250** | **83.3% / 0.0%** | 100% / 5.8% | 100% / 20.3% | 100% / 63.8% |

At N = 75, one core cannot carry full ML-DSA-44 verification (1.425 core) whereas the adaptive
profile fits in 0.8625 core; a 100 verif/s node keeps critical coverage at 100 % but admits only
5.8 % of routine beacons.

### Table 13 — Critical-Event Ratio (sweep of the criticality threshold, 20 rows)

Cells: avg BSM bytes / PRR (PQC coverage on critical frames is 100 % for both schemes).

| Scheme | N | r = 0.02 | r = 0.05 | r = 0.08 (default) | r = 0.15 | r = 0.30 |
|---|---:|---|---|---|---|---|
| `HYBRID-ADAPTIVE-FNDSA` | 51 | 602.3 / 35.72% | 612.6 / 35.31% | 622.9 / 34.91% | 646.9 / 33.98% | 698.5 / 32.08% |
| `HYBRID-ADAPTIVE-FNDSA` | 75 | 602.3 / 26.02% | 612.6 / 25.59% | 622.9 / 25.16% | 646.9 / 24.18% | 698.5 / 22.22% |
| `FN-DSA-512` | 51 | 1,179.8 / 9.69% | 1,170.5 / 9.85% | 1,161.1 / 10.00% | 1,139.3 / 10.37% | 1,092.7 / 11.22% |
| `FN-DSA-512` | 75 | 1,179.8 / 5.00% | 1,170.5 / 5.00% | 1,161.1 / 5.00% | 1,139.3 / 5.00% | 1,092.7 / 5.00% |

Adaptive size grows 602.3 → 698.5 B (+16 %) from r = 0.02 to r = 0.30 as more events escalate to
full `ECDSA + FN-DSA-512`; pure FN-DSA-512 shrinks slightly (1,179.8 → 1,092.7 B) because critical
frames carry only a digest, yet stays floor-clamped at N = 75.

### Table 14 — Certificate Rotation Period (8 rows, `HYBRID-ADAPTIVE-FNDSA`)

Cells: avg BSM bytes / PRR / PIR (ms) / revocation latency (s).

| N | P = 5 frames (0.5 s) | P = 10 (1.0 s) | P = 20 (2.0 s) | P = 50 (5.0 s) |
|---:|---|---|---|---|
| 51 | 622.9 / 34.91% / 326.9 / 0.5 s | 474.6 / 53.70% / 186.2 / 1.0 s | 400.4 / 55.97% / 178.7 / 2.0 s | 355.9 / 57.38% / 174.3 / 5.0 s |
| 75 | 622.9 / 25.16% / 531.4 / 0.5 s | 474.6 / **47.40%** / 211.0 / 1.0 s | 400.4 / 50.38% / 198.5 / 2.0 s | 355.9 / **52.25%** / 191.4 / 5.0 s |

Stretching the implicit-certificate cadence from 0.5 s to 1 s nearly doubles PRR at N = 75
(25.16 % → 47.40 %) at the cost of doubling revocation latency (0.5 → 1.0 s); beyond 2 s the returns
flatten, so a 1–2 s rotation is the practical knee.
