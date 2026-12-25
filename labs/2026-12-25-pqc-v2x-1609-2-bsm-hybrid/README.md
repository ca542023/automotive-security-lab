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

## How to Run

```bash
cd labs/2026-12-25-pqc-v2x-1609-2-bsm-hybrid
python3 run_lab.py
python3 detect.py --mode attack   # exits 2 with alerts
python3 detect.py --mode benign   # exits 0
python3 -m unittest discover -s tests -v
```
