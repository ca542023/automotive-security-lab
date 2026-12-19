# Post-Quantum Hybrid Authentication for UDS 0x29 over Constrained In-Vehicle Buses

**Working paper series — Track 2 (Post-Quantum Cryptography & Security Architecture)**
**Author:** ca542023 · **Started:** 2026-12-19 · **Status:** drafting (Section 1–2 complete)

**Target venues:** ESCAR Europe · AutoSec (ACM Workshop on Automotive and Autonomous Vehicle Security) · IEEE VNC

**Companion artifact:** [`labs/2026-12-19-pqc-uds-0x29-hybrid/`](../../labs/2026-12-19-pqc-uds-0x29-hybrid/)
(`python3 -m unittest discover -s tests` → 212 tests OK · 6 attack PoCs · 10-rule UDS PQC IDS)

---

## Abstract (draft)

Vehicles remain in service for 15–20 years, while NIST IR 8547 deprecates RSA/ECDSA/EdDSA
signatures after 2030 and disallows them after 2035. Securing diagnostic access with ISO 14229-1
Service 0x29 Authentication (APCE) therefore has to migrate to post-quantum cryptography (PQC)
long before such vehicles leave the road. The naive migration fails on in-vehicle transport:
a hybrid ECDSA P-256 + ML-DSA-44 certificate is 4,169 B and a single ML-DSA-44 signature is
2,420 B, against a 4,095 B Classic CAN ISO-TP ceiling and 8-byte Classic CAN frames. This
paper formalises the transport, latency and verification-budget constraints of hybrid UDS 0x29
authentication over Classic CAN, CAN-FD and DoIP, and proposes a hybrid diagnostic authentication
profile with (i) dual-signature certificates and proof-of-ownership, (ii) a hash-bound
certificate cache reference that replaces 4,169 B with 13 B (68 → 1 CAN-FD frame; −57 % end-to-end
authentication time at 2 Mbps), (iii) a classical-first verification gate and per-certificate
rate limiting against PQC verification flooding, and (iv) fail-closed policy checks against
PQC-to-classical downgrade, ISO-TP truncation/overflow and stale or colliding cache entries.
We build an offline, reproducible simulator with real FIPS 203/204 primitives and six attack
PoCs, showing each attack succeeds on an ECU with exactly one missing check and is blocked by
the hardened profile. *(Numbers from the 2026-12-19 artifact; will be updated as evaluation
expands.)*

---

## Table of contents & progress

| § | Section | File | Status |
|---|---|---|---|
| 1 | Introduction — lifecycle vs. quantum threat, harvest-now-decrypt/forge-later, contributions | [`01-introduction-and-threat-model.md`](01-introduction-and-threat-model.md) | ✅ drafted 2026-12-19 |
| 2 | System & Threat Model — CAN / CAN-FD / ISO-TP / DoIP formalisation, prior work, threat model, requirements, lab benchmark snapshot | [`01-introduction-and-threat-model.md`](01-introduction-and-threat-model.md) | ✅ drafted 2026-12-19 |
| 3 | Hybrid UDS 0x29 APCE Profile — certificate & PoO encoding, policy negotiation, cache reference, classical-first gate, rate limiting | `02-hybrid-uds29-profile.md` | ☐ planned |
| 4 | Transport & Cache Model — frame count/latency model, design space, cost of caching | `03-transport-and-cache-model.md` | ☐ planned |
| 5 | Security Analysis — downgrade, truncation, overflow, cache stale/collision, verify flood; IDS mapping | `04-security-analysis.md` | ☐ planned |
| 6 | Evaluation — timing matrix across transports, MCU profiles, sensitivity to bus load, attack cost | `05-evaluation.md` | ☐ planned |
| 7 | Discussion & Standardisation — ISO 14229-1, ISO/SAE 21434, UNECE R155, AUTOSAR DCM, HSM/PQC provisioning | `06-discussion.md` | ☐ planned |
| 8 | Conclusion & Future Work — OTA/V2X hybrid signatures, ML-KEM-512 vs 768, FN-DSA comparison | `07-conclusion.md` | ☐ planned |

---

## Contribution log

* **2026-12-19** — Sections 1–2 drafted. Lab `2026-12-19-pqc-uds-0x29-hybrid` published:
  real hybrid certificates (ECDSA P-256 + ML-DSA-44/65), hybrid PoO, ECDH P-256 + ML-KEM-768
  + HKDF-SHA256 hybrid KEM, transport simulator (Classic CAN / CAN-FD 2 & 5 Mbps / DoIP),
  certificate hash cache model, 6 attack PoCs, 10-rule IDS, 212 unit tests.

## Artifact citations

When citing this work before publication:

```
ca542023, "Post-Quantum Hybrid Authentication for UDS 0x29 over Constrained In-Vehicle Buses,"
working paper, 2026. Artifact: labs/2026-12-19-pqc-uds-0x29-hybrid, github.com/ca542023/automotive-security-lab
```

See `01-introduction-and-threat-model.md` §7 for the reference list.
