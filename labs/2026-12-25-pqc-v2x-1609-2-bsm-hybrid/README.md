# PQC Hybrid V2X (IEEE 1609.2 / 5G NR-V2X PC5) Lab

**Track 2 — Post-Quantum Cryptography & Security Architecture · 2026-12-25**

Offline, standard-library Python simulator comparing classical `ECDSA-P256`, `FN-DSA-512` (Falcon-512),
`HYBRID-CA-PQC` (CA PQC + EE ECC), `HYBRID-FULL-MLDSA44` (`ECDSA + ML-DSA-44`), and a proposed
**criticality-gated adaptive hybrid scheme (`HYBRID-ADAPTIVE-FNDSA`)** for 10 Hz Basic Safety Messages (BSMs).

## Background & References

- **Amaral et al. (2026-12-20, `arXiv:2612.33376`)** — 5G NR-V2X PC5 Mode 2 (`ns-3.42` + `5G-LENA`, 40 MHz, MCS 14, N=9–75): `ECDSA` (300 B) and `FN-DSA-512` (900 B) remain near PRR 68%→50% (PIR ~235 ms at N=75), whereas `ML-DSA-44` (2,720 B) drops to PRR **14.01%** (PIR **943.95 ms**, +302%).
- **Twardokus et al. (NDSS 2024)** — *When Cryptography Needs a Hand: Practical Post-Quantum Authentication for V2V Communications* (Partially Hybrid with Falcon vs ECDSA).
- **Twardokus & Rahbari (TechRxiv 2025-09)** — **CHASM** cross-layer certificate fragmentation + MCS enhancement for C-V2X.
- **`arXiv:2608.05087` (2026-08)** — SAE J3161 / C-V2X PC5 Mode 4: Dilithium-2 & SPHINCS+ exceed TB capacity; Falcon-512 meets 90% PDR only at LoS A.
- **Chen et al. (IEEE CJECE 2026, `arXiv:2606.14008`)** — Hybrid IEEE 1609.2 pseudonym certificate (`CA PQC sig + EE ECC VKI` < 1,400 B).

## Mini-TARA (ISO/SAE 21434 · UNECE R155)

| ID | Threat | Attack Path | Impact | Mitigation |
|---|---|---|---|---|
| A1 | Cert-request flood DoS | Force full explicit cert broadcasts, stripping `HashedId8` cache | Availability / Safety | Rate-cap cert requests (≤4 Hz) + cooldown |
| A2 | Pseudonym linkability | Reuse static epoch tag across pseudonym rotation | Privacy | Derive fresh epoch binding tag on every rotation |
| A3 | Critical PQC downgrade | Strip PQC signature on `SAFETY_EVENT` / `INFRASTRUCTURE` frame | Integrity / Safety | Fail-closed criticality gate requiring PQC sig |
| A4 | Revoked/stale digest replay | Replay cached `HashedId8` across epoch rollover | Integrity | Epoch check + CRL invalidation |
| A5 | Sidelink congestion blackout | Oversized ML-DSA BSMs drive PIR > 800 ms | Availability / Safety | Adaptive routine digest scheduling + PIR alert |

## Parameter Sweeps (added 2026-12-27)

`pqcv2x/sweep.py` + `tests/test_sweep.py` (13 → **25 tests OK**, 12 new) extend the contention model
with a residual packet-error-rate term (`ChannelConfig.per`) and sweep five additional axes:

| Sweep | Grid | Key result |
|---|---|---|
| Density × bandwidth (1) | 4 schemes × densities 9–75 × subchannels 10/20/40 (20/40/80 MHz), 48 rows | adaptive N=75: 20 MHz PRR **9.04 %** (PIR 2,155 ms) → 40 MHz **25.16 %** (531 ms) → 80 MHz **41.97 %** (245.7 ms); full ML-DSA floor-clamped at 5 % on all |
| Packet error rate (2) | `per ∈ {0, 0.01, 0.05, 0.10}` × N=9–75, 16 rows | PRR scales exactly by `(1 − per)`: N=75 0.2516 → 0.2491 / 0.2390 / 0.2264 (ratio 0.9901 / 0.9499 / 0.8998) |
| Verification budget (3) | critical-first queue, budgets 50/100/200/500 verif/s × N=9–75 × 2 schemes, 32 rows | N=75 (60 critical verif/s demand): budget 50 → **critical coverage 83.33 %**, 100 → 100 % (routine 5.80 %), 200 → routine 20.29 %, 500 → 63.77 %; CPU utilization at N=75: adaptive 0.8625 core vs full ML-DSA 1.425 core |
| Critical-event ratio (4) | `r ∈ {0.02, 0.05, 0.08, 0.15, 0.30}` × N=51/75 × adaptive vs FN-DSA, 20 rows | adaptive avg BSM 602.3 → **698.5 B** (N=75 PRR 26.02 % → 22.22 %, crit PQC 100 %); pure FN-DSA avg 1,179.8 → 1,092.7 B (critical frames carry digests) but PRR floor 5 % at N=75 |
| Certificate rotation (5) | period 5/10/20/50 frames (0.5–5 s) × N=51/75, 8 rows | N=75: 0.5 s cert → avg 622.9 B, PRR 25.16 %; 1 s → 474.6 B, **47.40 %**; 5 s → 355.9 B, **52.25 %** (revocation latency 0.5 → 5.0 s) |

## How to Run

```bash
cd labs/2026-12-25-pqc-v2x-1609-2-bsm-hybrid
python3 run_lab.py
python3 detect.py --mode attack   # exits 2 with alerts
python3 detect.py --mode benign   # exits 0
python3 -m pqcv2x.sweep           # parameter sweeps (2026-12-27)
python3 -m unittest discover -s tests -v
```
