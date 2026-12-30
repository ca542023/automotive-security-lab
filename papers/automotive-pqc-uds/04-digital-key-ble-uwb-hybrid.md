# §5 Extension: Post-Quantum Digital Key (CCC Digital Key 3.x/4.x · BLE/UWB Hybrid)

**Added:** 2026-12-28 · **Companion artifact:** [`labs/2026-12-28-pqc-digital-key-ble-uwb-hybrid/`](../../labs/2026-12-28-pqc-digital-key-ble-uwb-hybrid/) (`62 tests OK` · 6/6 attacks success on VULNERABLE, 6/6 blocked on HARDENED · 16-rule IDS · 7 sweeps / 82 rows · real ML-KEM-768 + ML-DSA-44)

## 5.1 Motivation & Prior Work Comparison

Sections §2–§4 covered in-vehicle buses, OTA/SecOC and V2X beacons. The remaining external
interface of a modern vehicle is the **phone-as-a-key**: CCC Digital Key 3.x/4.x combines
**BLE** as the control plane (discovery, connection, authentication) with **UWB** as the
measurement plane (IEEE 802.15.4z HRP secure ranging / distance bounding), plus NFC as the
battery-independent fallback. Digital Key 4.0 (July 2025) adds server-based owner devices
(fleet/rental) and **multi-level key delegation** (a friend can re-share a key).

Three independent research threads make a post-quantum, cross-layer treatment necessary:

1. **UWB is not unconditionally relay-proof.** Ghost Peak (Leu et al., USENIX Security 2022)
   reduced ranges of commercial HRP UWB chips (Apple U1, NXP, Qorvo) from 12 m to 0 m with
   2–4 % per-round success using selective overshadowing and no key material. Anliker et al.
   (USENIX Security 2023) broke IEEE 802.15.4z and 802.15.4ab via transceiver clock
   imperfections (Mix-Down / Stretch-and-Advance). Joo et al. (CCS 2023, UWB-SV) showed that
   STS sub-template cross-correlation detects reductions (96.24 % DR, 0.32 % FP), and
   Joo & Choi (IoT-J 2024) added CIR-distribution checks (1 % FAR). FiRa's dynamic-STS model
   (per-slot STS index + monotonic counter) is the MAC-layer replay defence; **static STS
   carries no security claim**.
2. **BLE proximity is relayable at the link layer.** NCC Group (2022) relayed encrypted Tesla
   Phone-as-a-Key BLE connections within one connection event (~8 ms added RTT); Xie et al.
   (NDSS 2023, `CVE-2022-37709`) performed a BLE Phone Key MITM and found missing certificate
   verification in key-card pairing; Bianchi et al. (VehicleSec 2025 SoK) and Yu et al.
   (USENIX Security 2026, *BLE Theft Auto*, ~1.4 M vehicles, shared pairing keys) document
   BLE-layer weaknesses across the ecosystem. Distance bounding — not LE encryption or
   latency bounds — is the proximity anchor.
3. **The digital key has a 15-year crypto lifetime and PQC artifacts do not fit BLE easily.**
   A hybrid CCC profile (Lv 2026, doi:10.5281/zenodo.24575455) must replace ECDH→ML-KEM-768
   and ECDSA→ML-DSA-44, redesign suite negotiation and error mapping (ML-KEM implicit
   rejection vs CCC status words `6982h/6400h`), and accept that SPAKE2+ pairing has no
   standardized PQ replacement. Measured BLE PQC studies: Kyber-512 PQKE takes 8.37 s at
   ATT MTU 23 vs 0.49 s at MTU 404 (Liu et al., IoTDI 2024); at MTU 247 an ML-KEM handshake
   needs 7–13 packets (Sakk et al., Future Internet 2026); PQ-EDHOC on nRF52840 over BLE
   identifies ML-KEM as the only suitable KEM (Pocero Fraile et al., IEEE Access 2025).

| Study | Venue / Date | Layer | Key Finding | Gap addressed here |
|---|---|---|---|---|
| Leu et al. (Ghost Peak) | USENIX Security 2022 | UWB PHY | Distance reduction 12→0 m, 2–4 % per round, keyless | Our hardened gate combines sub-template, ToAₛₜₛ/ToAₛᵧₙc, spread and median |
| Joo et al. (UWB-SV) | ACM CCS 2023 | UWB PHY | STS sub-field correlation detects reduction (96.24 %/0.32 %) | Adopted as a per-round gate (`subtemplate_corr ≥ 0.85`) |
| Anliker et al. | USENIX Security 2023 | UWB clock | Mix-Down / Stretch-and-Advance (10→0 m) | Motivated clock-noise sweep in the companion Track 1 lab |
| Joo, Seo & Choi | ACM CSUR 2026 | Survey | 103 papers; key sharing & backend are new attack surface | A4 revoked/re-shared depth-2 key with revocation-lag window |
| NCC Group | 2022 | BLE LL | Link-layer relay ≈8 ms, relays encrypted PDUs | BLE relay is out of scope for BLE; gate is UWB-anchored (A5/A6) |
| Xie et al. | NDSS 2023 | BLE app | Phone Key MITM (`CVE-2022-37709`) | A5 unbound hybrid KEX/auth MITM |
| Yu et al. (BLE Theft Auto) | USENIX Security 2026 | BLE app | Shared pairing keys, app-layer auth flaws | Shared-key scope & delegation depth (A4, sweep 5) |
| Liu et al. | IEEE/ACM IoTDI 2024 | BLE PQC | Kyber-512 PQKE 8.37 s @ MTU 23 vs 0.49 s @ MTU 404 | MTU × CI sweep 1 + hardened MTU upgrade (A3) |
| Sakk et al. | Future Internet 2026 | IoT PQC | ML-KEM needs 7–13 BLE packets @ MTU 247 | Measured 46 fragments / 14 connection events (252.62 ms @ 15 ms) |
| Pocero Fraile et al. | IEEE Access 2025 | BLE/LPWAN | PQ-EDHOC on nRF52840; ML-KEM only suitable KEM | ML-KEM-768 chosen for the KEX leg |
| Lv | Zenodo preprint 2026-11-27 | CCC PQC | Non-downgrading hybrid profile, ML-KEM-768/ML-DSA-44, SPAKE2+ gap | Suite downgrade gate (A1), transcript binding (A5), session-bound STS (A6) |
| FiRa whitepaper | 2022 | UWB MAC | Static STS = no security claim; dynamic STS + STS index; ToA comparison | Session-bound STS seed + SE anti-rollback index (A6) |
| Bluetooth SIG | 2024-09 | BLE | Channel Sounding (PBR + RTT) as future BLE distance bounding | Noted as complement; CCC HRP UWB remains the default |
| IEEE P802.15.4ab/D03 | 2025-09 | UWB PHY/MAC | Multi-millisecond ranging, NB-assisted UWB | Future work; lab follows 802.15.4z HRP |

## 5.2 Threat Model & Requirements

**Assets**: digital key credential (owner/friend/valet/server-issued), BLE session keys
(`k_ble`, `k_auth`), UWB ranging session key / STS seed, unlock/start authorization decisions,
key-sharing delegation chain and revocation state.

**Adversary**: Dolev-Yao on BLE (MITM capable, can strip/alter messages, downgrade ATT MTU,
inject GATT fragments), keyless UWB attacker (selective overshadowing / ED-LC / relay),
malicious or compromised sharing party (revoked key replay, over-delegation), and a
harvest-now-decrypt-later (HNDL) quantum adversary recording today's BLE handshakes.

**Requirements**

| ID | Requirement |
|---|---|
| R1 | Hybrid KEX: session keys must depend on both `ECDH P-256` and `ML-KEM-768` shared secrets; a classical-only offer must be rejected when the vehicle policy requires hybrid. |
| R2 | Hybrid authentication: every authentication signature must carry both `ECDSA P-256` and `ML-DSA-44` legs. |
| R3 | Channel binding: the authentication signature must cover the full key-exchange transcript (ephemeral keys, ciphertext, session IDs, nonces, STS anchor). |
| R4 | UWB session binding: the STS seed must be derived from the session key `k_uwb`, the session ID and a monotonic `sts_index_start`; static/reused STS seeds must be rejected. |
| R5 | Distance-reduction resistance: the unlock decision must not be dominated by a single ranging round; sub-template consistency, ToAₛₜₛ vs ToAₛᵧₙc and cross-round spread must be checked. |
| R6 | Transport robustness: hybrid artifacts (≈10 KB handshake) must complete inside the 3 s passive-entry deadline at realistic ATT MTU, and GATT reassembly must be bounded. |
| R7 | Key lifecycle: chain-aware synchronous revocation, delegation-depth cap, validity window and permission scope per action (UNLOCK vs START). |
| R8 | Observability: an in-vehicle IDS must detect all of the above attack classes on session telemetry with zero alerts on benign traffic. |

## 5.3 Hybrid Digital Key Protocol (`DKEY-HYBRID-v1`, lab model)

1. **Suite negotiation** — phone offers `CLASSICAL | HYBRID`. Hardened vehicle: HYBRID if offered,
   otherwise `SUITE_DOWNGRADE_REJECTED`. Vulnerable: falls back to CLASSICAL.
2. **Hybrid KEX** — phone ephemeral `ECDH P-256` public key (65 B) + ephemeral `ML-KEM-768`
   encapsulation key (1,184 B); vehicle replies with ephemeral `ECDH P-256` key + ML-KEM-768
   ciphertext (1,088 B). Both compute `IKM = ECDH_ss ‖ ML-KEM_ss` (64 B) and derive via
   HKDF-SHA256 with `salt = transcript_hash`:
   `k_ble (32) ‖ k_auth (32) ‖ k_uwb (32)`.
   `transcript_hash = SHA-256(DOMAIN ‖ version ‖ suite ‖ vin ‖ key_id ‖ sid_p ‖ sid_v ‖
   nonce_p ‖ nonce_v ‖ ecdh_p ‖ ek_p ‖ ecdh_v ‖ ct ‖ sts_index_start)`.
3. **Hybrid authentication** — three dual signatures per handshake (PHONE_KEX, VEHICLE_KEX,
   PHONE_AUTH): `ECDSA P-256 (64 B r‖s) + ML-DSA-44 (2,420 B)`.
   PHONE_AUTH signs `DOMAIN_AUTH ‖ transcript_hash ‖ challenge ‖ sts_index_start`.
   The vehicle compares the phone's transcript hash with its own (A5).
4. **UWB secure ranging** — 20 DS-TWR rounds; per-round STS digest
   `PRF(STS_seed, sts_index)`, `STS_seed = HKDF(k_uwb, salt = sid, info = "URSK-STS|vin|sid|
   sts_index_start")`; the SE keeps `last_sts_index` (anti-rollback). Distance decision:
   median over rounds ≤ 1.5 m (UNLOCK) / ≤ 0.8 m (START), plus STS sub-template correlation
   ≥ 0.85, |ToAₛₜₛ − ToAₛᵧₙc| ≤ 4 ns, cross-round spread ≤ 0.6 m.

## 5.4 Table 15 — Handshake Size & BLE Transport (HYBRID vs CLASSICAL)

| Message | CLASSICAL (B) | HYBRID (B) |
|---|---:|---:|
| HELLO | 40 | 40 |
| VEHICLE_ACCEPT | 29 | 29 |
| PHONE_KEX | 147 | 3,755 |
| VEHICLE_KEX | 147 | 3,659 |
| PHONE_AUTH | 119 | 2,541 |
| VEHICLE_CONFIRM | 33 | 33 |
| **TOTAL** | **515** | **10,057** |

Latency = connection events × connection interval + 2M PHY airtime (42.6 ms for 10,057 B at
MTU 247); 14 events at MTU 247.

| ATT MTU | Fragments | 7.5 ms CI | 15 ms CI | 30 ms CI |
|---:|---:|---:|---:|---:|
| 23 | 631 | 1,273.04 ms | 2,473.04 ms | 4,873.04 ms ✗ (>3 s) |
| 65 | 176 | 401.88 ms | 754.38 ms | 1,459.38 ms |
| 185 | 61 | 185.90 ms | 328.40 ms | 613.40 ms |
| **247** | **46** | **147.62 ms** | **252.62 ms** | **462.62 ms** |
| 517 | 24 (62 LL pkts) | 185.50 ms | 328.00 ms | 613.00 ms |

Classical reference: 6 fragments, 92.37 ms at MTU 247 / 15 ms. **Finding**: MTU 247
optimises the hybrid handshake; 517 is slower (3 LL packets per 510 B fragment); MTU 23 at
30 ms misses the passive-entry deadline by 1.87× (confirms Liu et al., IoTDI 2024).

## 5.5 Table 16 — Packet Loss (HYBRID, 200 Monte-Carlo trials/cell)

Cells: completion inside 3 s / mean latency. Per-fragment loss, ≤ 3 retransmissions.

| MTU | CI | 0 % | 1 % | 2 % | 5 % | 10 % |
|---:|---:|---|---|---|---|---|
| 247 | 15 ms | 100 % / 252.62 ms | 100 % / 257.64 | 100 % / 261.62 | 99.5 % / 271.84 | 99.0 % / 283.53 |
| 247 | 30 ms | 100 % / 462.62 ms | 100 % / 470.57 | 100 % / 479.42 | 99.5 % / 500.91 | 98.5 % / 522.16 |
| 185 | 15 ms | 100 % / 328.40 ms | 100 % / 328.40 | 100 % / 329.23 | 100 % / 334.10 | 99.5 % / 347.02 |
| 185 | 30 ms | 100 % / 613.40 ms | 100 % / 613.55 | 100 % / 614.75 | 100 % / 624.05 | 100 % / 650.60 |

## 5.6 Table 17 — Attack PoCs (VULNERABLE vs HARDENED)

| ID | Attack | VULNERABLE result | HARDENED result | Hardened reason |
|---|---|---|---|---|
| A1 | Classical-only downgrade | UNLOCK, classical, 515 B, 92.37 ms | DENY | `SUITE_DOWNGRADE_REJECTED` |
| A2 | UWB distance reduction (3/20 rounds; 12.0 m → 0.6 m) | UNLOCK at min 0.517 m (median 11.973, spread 11.591) | DENY | `UWB_STS_SUBTEMPLATE_MISMATCH` |
| A3 | ATT MTU 23 + 300-fragment flood, declared 65,535 B | TIMEOUT at 3,000 ms (631 fragments) | flood rejected, MTU→247, UNLOCK 462.62 ms | `OK` (attempt alerts only) |
| A4 | Revoked re-shared depth-2 key (revoke epoch 42, view 41) | UNLOCK | DENY | `KEY_REVOKED` |
| A5 | Unbound hybrid KEX/auth MITM | auth_ok, keys differ → UNLOCK | DENY | `TRANSCRIPT_BINDING_FAILED` |
| A6 | Cross-session UWB STS replay (phone at 30 m) | UNLOCK at 0.865 m | DENY | `STS_INDEX_ROLLBACK` |

## 5.7 Table 18 — 16-Rule IDS (`dkey/detector.py`)

| Trace | Events | Alerts | Distinct rules | `detect.py` exit |
|---|---:|---:|---:|---:|
| attack (vulnerable) | 159 | 30 | 16 / 16 | 2 |
| attack (hardened) | 115 | 20 | 12 | 2 |
| benign (hardened, 8 sessions) | 208 | 0 | 0 | 0 |

Rules: `DKEY_SUITE_DOWNGRADE`, `DKEY_CLASSICAL_SUITE_ACCEPTED`, `DKEY_BLE_ARTIFACT_OVERSIZE`,
`DKEY_BLE_FRAGMENT_DUPLICATE`, `DKEY_BLE_FRAGMENT_FLOOD`, `DKEY_BLE_HANDSHAKE_TIMEOUT`,
`DKEY_KEY_REVOKED_USE`, `DKEY_REVOCATION_EPOCH_STALE`, `DKEY_DELEGATION_DEPTH_EXCEEDED`,
`DKEY_AUTH_TRANSCRIPT_UNBOUND`, `DKEY_TRANSCRIPT_HASH_MISMATCH`, `DKEY_UWB_TOF_ADVANCE`,
`DKEY_UWB_STS_SUBTEMPLATE_MISMATCH`, `DKEY_UWB_TOF_SYNC_DIVERGENCE`,
`DKEY_UWB_DISTANCE_SPREAD`, `DKEY_STS_INDEX_REPLAY_OR_DIGEST_MISMATCH`.

## 5.8 Table 19 — Parameter Sweeps (7 axes, 82 rows)

| Sweep | Grid | Result |
|---|---|---|
| BLE MTU × CI | 5 × 3 × 2 = 30 rows | see Table 15 |
| Packet loss | 2 MTU × 2 CI × 5 loss = 20 rows | see Table 16 |
| Revocation lag | 0/1/2/3/5/10 epochs = 6 rows | lag 0: both DENY `KEY_REVOKED`; lag ≥ 1: vulnerable UNLOCK, hardened DENY at every lag |
| Multi-vehicle | 1/2/4/8/16 × 2 suites = 10 rows | HYBRID 252.62 → 1,515.72 ms (6 batches @ 16, ≤3 s); CLASSICAL 92.37 → 554.22 ms |
| Delegation depth | 0–3 = 4 rows | hardened allows depth 0–1 only; depth ≥ 2 `DELEGATION_DEPTH_EXCEEDED` |
| UWB attack strength | 0/1/2/3/5/10/20 of 20 rounds = 7 rows | 0 rounds: both deny 12 m; ≥1 attacked round: vulnerable UNLOCK (~0.47–0.53 m), hardened DENY for every count |
| UWB benign noise | ±0.2/0.45/0.8/1.2/2.0 ns = 5 rows × 500 trials | spread gate false-reject: 0 % @ ≤0.8 ns, 85.6 % @ 1.2 ns, 100 % @ 2.0 ns |

## 5.9 Table 20 — Real-Primitive Micro-Benchmarks (cryptography 50 / OpenSSL 4, n = 30)

| Operation | Mean | Operation | Mean |
|---|---:|---|---:|
| ECDH P-256 keygen | 9.1 µs | ML-DSA-44 keygen | 76.4 µs |
| ECDH P-256 exchange | 36.8 µs | ML-DSA-44 sign | 421.9 µs |
| ML-KEM-768 keygen | 65.7 µs | ML-DSA-44 verify | 93.8 µs |
| ML-KEM-768 encapsulate | 15.4 µs | Hybrid sign+verify | 648.9 µs |
| ML-KEM-768 decapsulate | 23.2 µs | HKDF-SHA256 (96 B) | 3.4 µs |

End-to-end HARDENED session (KEX + auth + 20 UWB rounds, n = 20): **mean 1,115.2 µs**,
p50 968.4 µs, p95 1,607.5 µs, max 2,061.2 µs.

**Finding**: crypto is ≈1 ms; transport is ≈253 ms at MTU 247 / 15 ms. BLE transport —
not PQC compute — is the latency bottleneck, so optimization (ATT MTU, DLE, connection
interval, key pre-provisioning) belongs there.

## 5.10 TARA (ISO/SAE 21434 · UNECE R155 Annex 5)

| ID | R155 threat type | Attack path | Impact | Mitigation |
|---|---|---|---|---|
| A1 | Tampering / Elevation | Strip HYBRID → classical HNDL session | Confidentiality (future) | Suite gate + IDS |
| A2 | Spoofing / Tampering | Selective overshadowing UWB ToA advancement | Integrity / Safety (theft) | Median distance + STS sub-template + ToA divergence + spread |
| A3 | Denial of Service | ATT MTU 23 + GATT fragment flood | Availability | MTU upgrade + 4,096 B cap + duplicate/overlap rejection + 256-fragment budget |
| A4 | Spoofing / Elevation | Revoked re-shared depth-2 key in revocation lag | Access control | Synchronous chain-aware revocation + depth cap 1 + permissions |
| A5 | Spoofing | Unknown key-share MITM on hybrid KEX/auth | Confidentiality / Integrity | Transcript-bound hybrid signatures + transcript hash comparison |
| A6 | Spoofing / Replay | Cross-session UWB STS replay | Integrity (theft) | Session-bound STS seed + SE anti-rollback STS index |

## 5.11 Limitations & Future Work

- UWB is modelled at the measurement level (ToF, sub-template correlation, ToA divergence);
  pulse-level validation (Ghost Peak / UWB-SV / FAST) is future work.
- SPAKE2+ pairing is out of scope (no standardized PQ replacement yet, Lv 2026).
- ML-KEM-512 and ML-DSA-65/87 are only size-modelled; ML-KEM-768 + ML-DSA-44 are real.
- Next: **Bluetooth Channel Sounding** RTT distance bounding as a BLE-native second layer;
  **IEEE 802.15.4ab** multi-millisecond ranging and its lattice scheduling on the CCC v4 MAC
  grid; energy measurements on a Cortex-M33/nRF52840 class target.

## 5.12 Compound Attack Chains and Parameter Sweeps (added 2026-12-30)

`dkey/compound_sweep.py` + `tests/test_compound_sweep.py` (62 → **80 tests OK**, +18) extend §5
with six multi-step chains that combine the BLE control plane and the UWB measurement plane, a
75-cell BLE packet-loss × MTU × connection-interval grid and a 1..20 partial-round UWB
distance-reduction sweep.

### Table 21 — Compound chains C1–C6 (VULNERABLE vs HARDENED)

| Chain | Combination | VULNERABLE outcome | Chain goal met | HARDENED outcome | Hardened reason |
|---|---|---|---|---|---|
| **C1** | classical suite downgrade → UWB distance reduction (12 m) | `UNLOCK`, suite `CLASSICAL`, min distance 0.592 m | ✅ | `DENY` | `SUITE_DOWNGRADE_REJECTED` |
| **C2** | BLE ATT-MTU 23 fragment flood (300 fragments, 65,535 B declared) → UWB distance reduction (12 m) | `TIMEOUT` (`HANDSHAKE_TIMEOUT`, 3,000 ms) | ✅ (DoS) | `DENY`, MTU upgraded to 247, 462.62 ms | `UWB_STS_SUBTEMPLATE_MISMATCH` |
| **C3** | revocation-propagation lag (1 epoch) → depth-2 re-shared grandchild key (revoked @42, vehicle view @41) | `UNLOCK` (depth 2) | ✅ | `DENY` | `KEY_REVOKED` |
| **C4** | unbound-KEX MITM → UWB distance reduction (12 m, 3/20 rounds) | `UNLOCK` (`keys_equal=false`, `auth_ok=true`, min 0.643 m) | ✅ | `DENY` | `TRANSCRIPT_BINDING_FAILED` |
| **C5** | unbound-KEX MITM → revoked depth-2 key in the revocation lag window | `UNLOCK` (`keys_equal=false`) | ✅ | `DENY` | `KEY_REVOKED` |
| **C6** | cross-session UWB STS replay → BLE fragment flood (session 1 captured at 1.0 m; session 2 at 30 m, MTU 23 + 300 fragments) | `TIMEOUT` (`HANDSHAKE_TIMEOUT`) | ✅ (DoS) | `DENY`, MTU upgraded to 247, `sts_digest_match=false` | `STS_INDEX_ROLLBACK` |

Vulnerable: **6/6** chain goals met. Hardened: **0/6** — each chain is stopped by the *first*
gate it reaches (suite policy, MTU upgrade + flood rejection then UWB sub-template gate, synchronous
revocation, transcript binding, revocation, STS anti-rollback). C2/C6 confirm that the hardened
reassembler negates the flood (MTU upgraded to 247, handshake completes in 462.62 ms) so the later
gate still runs.

### Table 22 — BLE handshake grid: ATT MTU × connection interval × packet loss (100 Monte-Carlo trials/cell, 75 cells)

| MTU (fragments) | Conn. interval | 0 % loss | 1 % | 2 % | 5 % | 10 % |
|---|---:|---:|---:|---:|---:|---:|
| 23 (631) | 7.5 ms | 1,273.04 ms · 100 % | 100 % | 100 % | 0.97 | 0.94 (1,400.78 ms) |
| 23 (631) | 15 ms | 2,473.04 ms · 100 % | 100 % | 100 % | 100 % | **0.88** (2,734.52 ms) |
| 23 (631) | 30 ms | **4,873.04 ms · 0/100** | 0/100 | 0/100 | 0/100 | 0/100 |
| 65 (176) | 15 ms | 754.38 ms · 100 % | 100 % | 100 % | 0.99 | 0.99 |
| 185 (61) | 15 ms | 328.40 ms · 100 % | 100 % | 100 % | 100 % | 0.99 |
| **247 (46)** | **15 ms** | **252.62 ms · 100 %** | 100 % | 100 % | 100 % | 0.99 (282.32 ms) |
| 247 (46) | 30 ms | 462.62 ms · 100 % | 100 % | 100 % | 100 % | 100 % (521.42 ms) |
| 517 (24) | 15 ms | 328.00 ms · 100 % | 100 % | 100 % | 100 % | 100 % (195.70 ms) |

Mean completion rate across all 15 (MTU × interval × loss) cells per MTU: **23 B = 0.653**, 65 B =
0.997, 185 B = 0.998, 247 B = 0.999, 517 B = 0.999. Sixteen of 75 cells fall below 100 %; the only
complete failures are MTU 23 @ 30 ms (all loss rates: 631 fragments × 30 ms > 3 s deadline). MTU 517
uses fewer fragments (24) than 247 B (46) but is slower at the same interval because each fragment
spans more LL packets (airtime vs connection-event trade-off); MTU 247 @ 15 ms remains the optimum
(252.62 ms, 99–100 % completion up to 10 % loss).

### Table 23 — UWB partial-round distance reduction (1..20 of 20 compromised rounds, 12 m → 0.6 m)

| Attacked rounds | 1 | 2 | 3 | 5 | 9 | 10 | 11 | 15 | 20 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Vulnerable decision distance (min) | 0.486 | 0.484 | 0.527 | 0.526 | 0.468 | 0.536 | 0.544 | 0.488 | 0.482 |
| Vulnerable median distance | 11.977 | 11.946 | 11.974 | 11.919 | 11.877 | 6.320 | 0.703 | 0.691 | 0.596 |
| Vulnerable decision | **UNLOCK** | UNLOCK | UNLOCK | UNLOCK | UNLOCK | UNLOCK | UNLOCK | UNLOCK | UNLOCK |
| Hardened decision | **DENY** | DENY | DENY | DENY | DENY | DENY | DENY | DENY | DENY |
| Hardened reason | `UWB_STS_SUBTEMPLATE_MISMATCH` (all 20 rows) | | | | | | | | |
| Hardened anomalous rounds | 1 | 2 | 3 | 5 | 9 | 10 | 11 | 15 | 20 |
| Cross-round spread | 11.645 | 11.634 | 11.589 | 11.586 | 11.664 | 11.557 | 11.557 | 11.624 | 0.249 |

A **single** compromised round (1/20 = 5 %) is enough to drive the vulnerable min-distance decision
to 0.49 m and unlock; the hardened sub-template consistency gate rejects every partial-round count
(anomalous rounds = attacked rounds, violation at the first compromised round). The median only
moves past 12 m once ≥ 10 rounds are attacked, which is why the hardened profile does not rely on a
median alone (it already requires 0 anomalous rounds).

## References

1. Car Connectivity Consortium — *Digital Key Technical Specification v3.1.6 & v4.1.0* (spec page); CCC press release, 2025-03-25 (BLE/UWB certification coverage); CCC interview 2025-12-12 (v4 server-based owner device, multi-level delegation).
2. Lv, L. — *Toward a Non-Downgrading Post-Quantum Profile for CCC Digital Key*, Zenodo preprint, 2026-11-27, doi:10.5281/zenodo.24575455.
3. Leu, P., Camurati, G., Heinrich, A., Roeschlin, M., Anliker, C., Hollick, M., Capkun, S., Classen, J. — *Ghost Peak: Practical Distance Reduction Attacks Against HRP UWB Ranging*, USENIX Security 2022.
4. Joo, K., Lee, D. H., Jeong, Y., Choi, W. — *Protecting HRP UWB Ranging System Against Distance Reduction Attacks* (UWB-SV), ACM CCS 2023, doi:10.1145/3576915.3623145.
5. Anliker, C., Camurati, G., Capkun, S. — *Time for Change: How Clocks Break UWB Secure Ranging*, USENIX Security 2023, arXiv:2305.09433.
6. Joo, K., Choi, W. — *Enhancing Security of HRP UWB Ranging System Based on Channel Characteristic Analysis*, IEEE IoT-J 2024, doi:10.1109/JIOT.2024.3453910.
7. Joo, K., Seo, Y., Choi, W. — *Security of Keyless Entry Systems in Modern Automobiles*, ACM Computing Surveys, 2026, doi:10.1145/3863940.
8. NCC Group — *Technical Advisory: Tesla BLE Phone-as-a-Key Passive Entry Vulnerable to Relay Attacks*, 2022-05-15.
9. Xie, X., Jiang, K., Dai, R., Lu, J., Wang, L., Li, Q., Yu, J. — *Access Your Tesla without Your Awareness: Compromising Keyless Entry System of Model 3*, NDSS 2023, doi:10.14722/ndss.2023.24082 (`CVE-2022-37709`).
10. Bianchi, T., Brighente, A., Conti, M., Pavan, E. — *SoK: Stealing Cars Since Remote Keyless Entry Introduction and How to Defend From It*, USENIX VehicleSec 2025, arXiv:2505.02713.
11. Yu, J., Wei, Y., Rao, S., Vaswani, M., Chien, J., Dameff, C., Bhaskar, N., Schulman, A. — *BLE Theft Auto: Evaluating the Security of Aftermarket BLE-based Automotive Remote Control Systems*, USENIX Security 2026.
12. Liu, T., Ramachandran, G. S., Jurdak, R. — *Towards Quantum Resilient IoT: A Backward-Compatible Approach to Secure BLE Key Exchange Against Quantum Threats*, IEEE/ACM IoTDI 2024, doi:10.1109/IOTDI61053.2024.00019.
13. Sakk, E., Xu, G., Mao, J., Wang, S. — *Evaluating Post-Quantum Cryptography in IoT Networks: Communication, Fragmentation, and Reliability*, Future Internet 2026, 18(6):316.
14. Pocero Fraile, L. et al. — *Enabling Quantum-Resistant EDHOC: Design and Performance Evaluation*, IEEE Access 2025, doi:10.1109/ACCESS.2025.3554375 (document 10937704); *Design and Evaluation of a PQ/Traditional Hybrid Scheme for EDHOC*, 2025.
15. FiRa Consortium — *UWB Secure Ranging* whitepaper, August 2022.
16. Bluetooth SIG — *Bluetooth Channel Sounding* announcement, 2024-09-03.
17. IEEE — *P802.15.4ab/D03 (Sept 2025): Enhanced UWB PHYs and MAC sublayer enhancements*.
18. NIST — FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), NIST IR 8547.
19. ISO/SAE 21434:2021; UNECE Regulation No. 155, Annex 5.
20. Gou, W., Yu, C., Wu, G. — *Resilient Random Time-hopping Reply against Distance Attacks in UWB Ranging*, arXiv:2406.06252 (2025-05).
