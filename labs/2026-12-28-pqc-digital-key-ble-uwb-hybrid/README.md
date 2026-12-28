# PQC Digital Key (CCC Digital Key 3.x/4.x · BLE/UWB Hybrid) Lab

**Track 2 — Post-Quantum Cryptography & Security Architecture · 2026-12-28**

Offline simulator of a next-generation **post-quantum hybrid digital key** in the CCC Digital Key
3.x/4.x architecture: **BLE is the control plane** (discovery, connection, authentication) and
**UWB is the measurement plane** (time-of-flight secure ranging / distance bounding).

- **Hybrid key exchange**: `ECDH P-256 + ML-KEM-768` → HKDF-SHA256 → `k_ble / k_auth / k_uwb`
  (real ML-KEM-768 from `cryptography` 50 / OpenSSL 4).
- **Hybrid authentication**: `ECDSA P-256 + ML-DSA-44`, channel-bound to the key-exchange
  transcript (real ML-DSA-44).
- **UWB STS session binding**: URSK → STS seed derived from `k_uwb` per session, anti-rollback
  STS index in the secure element, sub-template consistency (UWB-SV), ToAₛₜₛ vs ToAₛᵧₙc
  divergence, cross-round spread.
- **6 attack PoCs** (downgrade, UWB distance reduction, BLE MTU/fragment DoS, revoked re-shared
  key, unbound-KEX MITM, cross-session STS replay), **16-rule IDS**, **7 parameter sweeps**,
  latency micro-benchmarks.

## Background & References (web-verified)

| Source | What it establishes |
|---|---|
| **CCC Digital Key 3.0 / 4.0** — Car Connectivity Consortium (v3.1.6 & v4.1.0 spec page; v4 announced July 2025, server-based owner device + multi-level key delegation; certification expanded to BLE & UWB March 2025) | BLE = control plane, UWB (IEEE 802.15.4z HRP) = secure ranging; v4 adds re-sharing and cross-platform sharing |
| **Lv, L. (2026-11-27)** — *Toward a Non-Downgrading Post-Quantum Profile for CCC Digital Key*, doi:`10.5281/zenodo.24575455` | CCC PQC migration is structural: ECDH→ML-KEM-768, ECDSA→ML-DSA-44 smooth; suite negotiation, error mapping, cert size need redesign; SPAKE2+ pairing has no standardized PQ replacement; componentwise (classical, PQ) meet condition; downgrade rejection |
| **Leu et al. (USENIX Security 2022)** — *Ghost Peak: Practical Distance Reduction Attacks Against HRP UWB Ranging* | First over-the-air distance reduction on IEEE 802.15.4z HRP UWB (Apple U1, NXP, Qorvo): 12 m → 0 m, 2–4 % success per ranging round, USD 65 hardware; selective overshadowing needs no key material |
| **Joo, Lee, Jeong & Choi (ACM CCS 2023)** — *Protecting HRP UWB Ranging System Against Distance Reduction Attacks* (UWB-SV) | STS sub-field cross-correlation consistency detects distance-reduction attacks: 96.24 % detection, 0.32 % FP on 4,096-pulse STS |
| **Anliker, Camurati & Čapkun (USENIX Security 2023 / arXiv:2305.09433)** — *Time for Change: How Clocks Break UWB Secure Ranging* | Mix-Down / Stretch-and-Advance abuse transceiver clock imperfections (10 m → 0 m) |
| **Joo, Choi (IEEE IoT-J 2024)**; **Joo, Seo & Choi (ACM Computing Surveys 2026, doi:10.1145/3863940)** | CIR-based distance-reduction detection (1 % FAR); 103-paper survey of keyless entry incl. key sharing and backend vulnerabilities |
| **NCC Group (2022)** — BLE link-layer relay advisory (Tesla Phone-as-a-Key) | Link-layer relay forwards encrypted PDUs within one connection event (~8 ms added RTT); latency bounds and LE encryption are not relay defences → UWB distance bounding is required |
| **Xie et al. (NDSS 2023)** — *Access Your Tesla without Your Awareness* (`CVE-2022-37709`) | BLE Phone Key MITM and missing certificate verification in key-card pairing |
| **Bianchi et al. (USENIX VehicleSec 2025, arXiv:2505.02713)** | SoK: relay, UWB distance reduction, BLE/UWB implementation flaws across PKES generations |
| **Yu et al. (USENIX Security 2026)** — *BLE Theft Auto* | Aftermarket BLE remote-control systems: shared pairing keys, app-layer auth weaknesses (~1.4 M vehicles) |
| **Liu, Ramachandran & Jurdak (IEEE/ACM IoTDI 2024)** | Backward-compatible BLE PQ key exchange with Kyber-512: ATT MTU 23 → 8.37 s vs ATT MTU 404 → 0.49 s (≈94 % reduction); larger ATT MTU is essential |
| **Sakk et al. (Future Internet 2026, 18(6):316)** | PQC in IoT networks: at BLE MTU 247 B, ML-KEM handshakes need 7–13 packets |
| **Pocero Fraile et al. (IEEE Access 2025)** — *Enabling Quantum-Resistant EDHOC* | PQ-EDHOC on nRF52840 over 6LoWPAN/BLE (MTU 512, 251 B LE packets): ML-KEM emerges as the only suitable KEM; ML-DSA/Hawk/Falcon trade-offs |
| **arXiv:2602.18708 (2026-02)** | Energy cost of ML-KEM-512/768/1024 in wireless low-power PANs |
| **FiRa UWB Secure Ranging whitepaper (2022)** | Dynamic vs static STS: static STS reuses key material every round (no security claim); STS index monotonic counter prevents replay; ToAₛₜₛ vs ToAₛᵧₙc divergence countermeasure |
| **Anliker et al. / IEEE P802.15.4ab/D03 (Sept 2025)** | Next-gen UWB PHY/MAC enhancements (multi-millisecond ranging, NB-assisted UWB); HRP remains the CCC secure default |
| **Bluetooth SIG Channel Sounding (Sept 2024)** | PBR + RTT distance bounding as a BLE-native anti-relay layer (not yet the CCC default) |
| **NIST FIPS 203 / FIPS 204 / NIST IR 8547** | ML-KEM, ML-DSA parameter sizes; transition guidance (HNDL/HNFL) |
| **ISO/SAE 21434 · UNECE R155 Annex 5** | TARA structure and threat-type mapping used in the mini-TARA below |

## Protocol Model (lab structural model)

```
Phone (BLE peripheral / UWB initiator)                     Vehicle (BLE central / UWB responder)
  HELLO  {suites=CLASSICAL|HYBRID, key_id, nonce, sid_p, eph_ecdh_pub, eph_mlkem_ek}  ──▶
                                                              suite selection (hardened: HYBRID required)
  ◀──  ACCEPT {suite, sid_v, nonce_v, sts_index_start}
  PHONE_KEX   {eph_ecdh_pub(65), ML-KEM-768 ek(1184), ECDSA sig(64), ML-DSA-44 sig(2420), cert_ref(12)} ──▶
  ◀──  VEHICLE_KEX {veh_ecdh_pub(65), ML-KEM-768 ct(1088), ECDSA sig(64), ML-DSA-44 sig(2420), cert_ref(12)}
        both: ECDH_ss || ML-KEM_ss → HKDF-SHA256(salt=transcript_hash) → k_ble(32) | k_auth(32) | k_uwb(32)
        transcript_hash = SHA-256(version, suite, vin, key_id, sid_p, sid_v, nonces,
                                  eph keys, ct, sts_index_start)
  PHONE_AUTH  {transcript_hash(32), challenge(16), sts_anchor(4), ECDSA sig, ML-DSA-44 sig} ──▶
        hardened: verify both legs + phone transcript_hash == vehicle transcript_hash
  ◀──  VEHICLE_CONFIRM {HMAC(k_ble, …)}
  UWB: STS seed = HKDF(k_uwb, salt=sid, info="URSK-STS|vin|sid|sts_index_start")
       20 DS-TWR rounds → distance decision (median) → UNLOCK (≤1.5 m) / START (≤0.8 m)
```

### Message sizes (bytes)

| Message | CLASSICAL (ECDH+ECDSA) | HYBRID (ECDH+ML-KEM-768 / ECDSA+ML-DSA-44) |
|---|---:|---:|
| HELLO | 40 | 40 |
| VEHICLE_ACCEPT | 29 | 29 |
| PHONE_KEX | 147 | 3,755 |
| VEHICLE_KEX | 147 | 3,659 |
| PHONE_AUTH | 119 | 2,541 |
| VEHICLE_CONFIRM | 33 | 33 |
| **TOTAL** | **515** | **10,057** |

Hybrid − classical = 1,184 (ML-KEM ek) + 1,088 (ct) + 3 × 2,420 (three ML-DSA-44 signatures:
PHONE_KEX, VEHICLE_KEX, PHONE_AUTH) + 10 length-prefix bytes = **9,542 B (18.5×)**.

## BLE Transport Model

| Parameter | Value used |
|---|---|
| ATT MTU sweep | 23 / 65 / 185 / 247 / 517 B |
| GATT fragment payload | `att_mtu − 3 (ATT) − 4 (lab chunk header)` → 16 B @ 23, 240 B @ 247 |
| LL payload (DLE) | 251 B; L2CAP header 4 B; per-LL-packet overhead 10 B (lab model) |
| Connection interval | 7.5 / 15 / 30 ms; 4 LL packets per connection event |
| PHY | LE 2M (1M optional) — airtime included in every latency number |
| Passive-entry deadline | 3,000 ms |

### Measured: HYBRID handshake latency vs ATT MTU × connection interval (2M PHY, 0 % loss)

| ATT MTU | Fragments | LL pkts (15 ms) | 7.5 ms | 15 ms | 30 ms |
|---:|---:|---:|---:|---:|---:|
| 23 | 631 | 631 | 1,273.04 ms | 2,473.04 ms | **4,873.04 ms (TIMEOUT)** |
| 65 | 176 | 176 | 401.88 ms | 754.38 ms | 1,459.38 ms |
| 185 | 61 | 61 | 185.90 ms | 328.40 ms | 613.40 ms |
| **247** | **46** | **46** | **147.62 ms** | **252.62 ms** | **462.62 ms** |
| 517 | 24 | 62 | 185.50 ms | 328.00 ms | 613.00 ms |

> MTU 247 is the sweet spot (14 connection events, 42.6 ms airtime). MTU 517 lowers fragment
> count to 24 but each 510 B fragment needs 3 LL packets (62 LL pkts, 19 events) — slower than 247.
> MTU 23 at 30 ms exceeds the 3 s deadline by 1.87× (Liu et al., IoTDI 2024 reported the same
> effect: 8.37 s @ MTU 23 vs 0.49 s @ MTU 404).

### Measured: packet loss (HYBRID, 200 Monte-Carlo trials per cell, per-fragment loss, ≤3 retransmissions)

| MTU | CI | loss 0 % | 1 % | 2 % | 5 % | 10 % |
|---:|---:|---:|---:|---:|---:|---:|
| 247 | 15 ms | 100 % / 252.62 ms | 100 % / 257.64 | 100 % / 261.62 | 99.5 % / 271.84 | 99.0 % / 283.53 |
| 247 | 30 ms | 100 % / 462.62 ms | 100 % / 470.57 | 100 % / 479.42 | 99.5 % / 500.91 | 98.5 % / 522.16 |
| 185 | 15 ms | 100 % / 328.40 ms | 100 % / 328.40 | 100 % / 329.23 | 100 % / 334.10 | 99.5 % / 347.02 |
| 185 | 30 ms | 100 % / 613.40 ms | 100 % / 613.55 | 100 % / 614.75 | 100 % / 624.05 | 100 % / 650.60 |

(completion rate inside 3 s / mean latency)

### Measured: multi-vehicle simultaneous pairing (phone max 3 concurrent BLE connections, MTU 247, 15 ms)

| Vehicles | Batches | HYBRID last-batch latency | CLASSICAL last-batch latency | Within 3 s |
|---:|---:|---:|---:|---|
| 1 | 1 | 252.62 ms | 92.37 ms | ✅ |
| 2 | 1 | 252.62 ms | 92.37 ms | ✅ |
| 4 | 2 | 505.24 ms | 184.74 ms | ✅ |
| 8 | 3 | 757.86 ms | 277.11 ms | ✅ |
| 16 | 6 | 1,515.72 ms | 554.22 ms | ✅ |

## Threat Model (mini-TARA · ISO/SAE 21434 / UNECE R155 Annex 5)

| ID | Threat (R155 type) | Attack path | Asset / Impact | Likelihood | Mitigation (hardened) |
|---|---|---|---|---|---|
| A1 | Cryptographic downgrade (Tampering / Elevation) | MITM strips `HYBRID` from HELLO; vehicle accepts classical-only session → HNDL exposure | Digital key session keys (confidentiality, future quantum) | Med | Suite negotiation requires HYBRID (`require_hybrid_suite`); reject CLASSICAL-only offer; IDS `DKEY_SUITE_DOWNGRADE` |
| A2 | UWB distance reduction (Spoofing / Tampering) | Selective overshadowing / ED-LC advances ToA on a few rounds; vehicle takes min distance | Unlock/start authorization (integrity, theft) | High | Median distance over 20 rounds + STS sub-template correlation ≥ 0.85 + ToAₛₜₛ vs ToAₛᵧₙc ≤ 4 ns + spread ≤ 0.6 m |
| A3 | BLE fragmentation / retransmission DoS (Denial of Service) | Force ATT MTU 23 + 300 duplicate/superfluous GATT fragments with declared length 65,535 B | Availability (passive entry failure) | Med | Request MTU 247 for HYBRID; cap artifact 4,096 B; reject duplicate/overlapping fragments; 256-fragment budget |
| A4 | Revoked / over-delegated shared key (Spoofing / Elevation) | Re-shared depth-2 friend key replayed during revocation lag (view epoch 41 vs revoke 42) | Access control (unauthorized unlock) | Med | Synchronous chain-aware revocation check + delegation depth ≤ 1 + permission scope |
| A5 | Unknown key-share MITM (Spoofing) | Attacker substitutes own ECDH + ML-KEM ephemeral keys on both sides; auth signature not bound to transcript | Session keys / unlock (theft) | Med | Hybrid auth signature covers `transcript_hash`; vehicle compares phone transcript hash with its own |
| A6 | Cross-session UWB STS replay (Spoofing / Replay) | Record UWB frames from a proximity session; replay during a relayed BLE session (phone is 30 m away) | Unlock authorization (theft) | Med | Session-bound STS seed from `k_uwb` + session id + `sts_index_start`; SE anti-rollback STS index; digest check |
| — | Link-layer BLE relay (Spoofing) | NCC Group 2022 relay within one connection event (~8 ms) | Proximity claim | High | Not solvable at BLE layer → UWB distance bounding is mandatory (gate is UWB-anchored) |
| — | Leaked/compromised phone key (Info disclosure) | Extract key from phone, clone identity | Access control | Low–Med | Key revocation epoch, short validity window (`not_after_epoch`), owner-issued delegation |

## Attack PoCs — Vulnerable vs Hardened (measured)

| ID | Attack | Vulnerable | Hardened | Hardened reason |
|---|---|---|---|---|
| A1 | Classical-only downgrade (suite stripping) | **SUCCEED** — classical session UNLOCK, 515 B, 6 fragments, 92.37 ms | **BLOCKED** | `SUITE_DOWNGRADE_REJECTED` |
| A2 | UWB distance reduction (3/20 rounds advanced; true 12.0 m → fake 0.6 m) | **SUCCEED** — min 0.517 m (median 11.973 m, spread 11.591 m) → UNLOCK | **BLOCKED** | `UWB_STS_SUBTEMPLATE_MISMATCH` |
| A3 | ATT MTU 23 + 300-fragment flood, declared 65,535 B, 30 ms CI | **SUCCEED** — TIMEOUT at 3,000 ms (631 fragments) | **BLOCKED** — flood rejected, MTU upgraded to 247, UNLOCK in 462.62 ms | `OK` (attack rejected; `ARTIFACT_OVERSIZE` + `FRAGMENT_DUPLICATE` + `FRAGMENT_FLOOD` alerts) |
| A4 | Revoked re-shared depth-2 friend key in revocation lag (revoke epoch 42, view 41) | **SUCCEED** — UNLOCK | **BLOCKED** | `KEY_REVOKED` |
| A5 | Unbound hybrid-KEX/auth MITM (unknown key-share) | **SUCCEED** — auth_ok, `keys_equal=false` → UNLOCK | **BLOCKED** | `TRANSCRIPT_BINDING_FAILED` |
| A6 | Cross-session UWB STS replay (phone at 30 m, frames replayed from 1.0 m session) | **SUCCEED** — UNLOCK at 0.865 m | **BLOCKED** | `STS_INDEX_ROLLBACK` (also STS digest mismatch) |

**6/6 attacks succeed on VULNERABLE · 6/6 blocked on HARDENED.**

## Hardened Controls (fail-closed, fixed order)

1. **Suite gate** — HYBRID required; classical-only offer rejected (`SUITE_DOWNGRADE_REJECTED`).
2. **BLE transport gate** — request ATT MTU ≥ 185 (247) for hybrid; artifact cap 4,096 B;
   reject duplicate/overlapping fragments; 256-fragment per-connection budget; 3 s deadline.
3. **Key authorization** — key present, VIN match, validity window, authoritative chain-aware
   revocation (synchronous), delegation depth ≤ 1, permission (UNLOCK vs START).
4. **Hybrid KEX** — `ECDH P-256 + ML-KEM-768` both legs required; transcript hash binds all
   handshake fields.
5. **Hybrid authentication** — `ECDSA P-256 + ML-DSA-44` over
   `DOMAIN_AUTH || transcript_hash || challenge || sts_index_start`; phone/vehicle transcript
   hashes must match.
6. **UWB anti-spoof** — session-bound STS seed, STS digest verification, anti-rollback STS index,
   STS sub-template correlation ≥ 0.85, ToAₛₜₛ vs ToAₛᵧₙc ≤ 4 ns, round spread ≤ 0.6 m,
   median-distance decision (UNLOCK ≤ 1.5 m, START ≤ 0.8 m).
7. **IDS** — 16 rules over the session telemetry trace.

## IDS — 16 Rules (`dkey/detector.py`)

| # | Rule | Fires on |
|---:|---|---|
| 1 | `DKEY_SUITE_DOWNGRADE` | phone offered HYBRID but CLASSICAL negotiated |
| 2 | `DKEY_CLASSICAL_SUITE_ACCEPTED` | session granted with classical-only crypto |
| 3 | `DKEY_BLE_ARTIFACT_OVERSIZE` | GATT declared length > 4,096 B |
| 4 | `DKEY_BLE_FRAGMENT_DUPLICATE` | duplicate GATT fragment sequence |
| 5 | `DKEY_BLE_FRAGMENT_FLOOD` | fragment count > 256 per connection |
| 6 | `DKEY_BLE_HANDSHAKE_TIMEOUT` | handshake missed 3 s deadline |
| 7 | `DKEY_KEY_REVOKED_USE` | revoked key presented |
| 8 | `DKEY_REVOCATION_EPOCH_STALE` | vehicle revocation view epoch < revoked epoch |
| 9 | `DKEY_DELEGATION_DEPTH_EXCEEDED` | delegation depth > 1 |
| 10 | `DKEY_AUTH_TRANSCRIPT_UNBOUND` | auth accepted without transcript binding |
| 11 | `DKEY_TRANSCRIPT_HASH_MISMATCH` | phone vs vehicle transcript hashes differ |
| 12 | `DKEY_UWB_TOF_ADVANCE` | a round's ToA advanced > 2 ns (≈0.6 m) |
| 13 | `DKEY_UWB_STS_SUBTEMPLATE_MISMATCH` | STS sub-template correlation < 0.85 |
| 14 | `DKEY_UWB_TOF_SYNC_DIVERGENCE` | ToAₛₜₛ vs ToAₛᵧₙc divergence > 4 ns |
| 15 | `DKEY_UWB_DISTANCE_SPREAD` | cross-round distance spread > 0.6 m |
| 16 | `DKEY_STS_INDEX_REPLAY_OR_DIGEST_MISMATCH` | STS index repeated/rolled back or STS digest mismatch |

**Measured IDS output**

| Trace | Events | Alerts | Distinct rules | `detect.py` exit |
|---|---:|---:|---:|---:|
| attack (vulnerable, 6 PoCs) | 159 | **30** | **16 / 16** | 2 |
| attack (hardened, same 6 PoCs) | 115 | 20 | 12 | 2 |
| benign (hardened, 8 normal sessions) | 208 | **0** | 0 | 0 |

## Parameter Sweeps (7 axes, 82 rows)

| Sweep | Grid | Key result |
|---|---|---|
| 1. BLE MTU × CI | 5 MTU × 3 CI × 2 suites = 30 rows | HYBRID: 46 frags @ 247 (252.62 ms @ 15 ms) vs 631 @ 23 (4,873 ms @ 30 ms → timeout); classical 6 frags (92.37 ms @ 247/15 ms) |
| 2. Packet loss | 2 MTU × 2 CI × 5 loss = 20 rows × 200 trials | MTU 247/15 ms completion 100 % @ 0–2 %, 99.5 % @ 5 %, 99.0 % @ 10 % (mean 252.62 → 283.53 ms) |
| 3. Revocation lag | lags 0/1/2/3/5/10 epochs = 6 rows | lag 0: both deny `KEY_REVOKED`; lag ≥ 1: vulnerable UNLOCK, hardened DENY `KEY_REVOKED` at every lag |
| 4. Multi-vehicle | 1/2/4/8/16 vehicles × 2 suites = 10 rows | HYBRID 252.62 → 1,515.72 ms (6 batches @ 16 vehicles) — still under 3 s; classical 92.37 → 554.22 ms |
| 5. Delegation depth | depth 0–3 = 4 rows | depth 0–1 allowed on hardened; depth 2–3 DENY `DELEGATION_DEPTH_EXCEEDED`; vulnerable allows all |
| 6. UWB attack strength | attacked rounds 0/1/2/3/5/10/20 of 20 = 7 rows | 0 rounds: both deny (12 m); ≥ 1 advanced round: vulnerable UNLOCK (min ≈ 0.47–0.53 m), hardened DENY `UWB_STS_SUBTEMPLATE_MISMATCH` for all counts |
| 7. UWB benign noise | noise ±0.2/0.45/0.8/1.2/2.0 ns = 5 rows × 500 trials | spread gate (0.6 m) false-reject: 0 % @ ≤ 0.8 ns, 85.6 % @ 1.2 ns, 100 % @ 2.0 ns |

## Latency / Crypto Micro-Benchmarks (real primitives, n = 30)

| Operation | Mean |
|---|---:|
| ECDH P-256 keygen | 9.1 µs |
| ECDH P-256 exchange | 36.8 µs |
| ML-KEM-768 keygen | 65.7 µs |
| ML-KEM-768 encapsulate | 15.4 µs |
| ML-KEM-768 decapsulate | 23.2 µs |
| HKDF-SHA256 (96 B) | 3.4 µs |
| ML-DSA-44 keygen | 76.4 µs |
| ML-DSA-44 sign | 421.9 µs |
| ML-DSA-44 verify | 93.8 µs |
| Hybrid sign + verify (ECDSA + ML-DSA-44) | 648.9 µs |
| **End-to-end HARDENED session** (KEX + auth + 20 UWB rounds, n = 20) | **mean 1,115.2 µs**, p50 968.4, p95 1,607.5, max 2,061.2 µs |

> Crypto is not the bottleneck: the hybrid handshake costs ≈1 ms of CPU while BLE transport at
> MTU 247 / 15 ms costs ≈253 ms. Optimization effort belongs in the transport (ATT MTU, DLE,
> connection interval) and in caching/pre-provisioning long-term keys, not in the PQC primitives.

## How to Run

```bash
cd labs/2026-12-28-pqc-digital-key-ble-uwb-hybrid
python3 -m pip install -r requirements.txt   # cryptography>=50 (real ML-KEM-768 / ML-DSA-44)
python3 run_lab.py                           # sizes, sweeps, attacks, IDS, benchmarks
python3 detect.py --mode attack              # exit 2 with alerts (30 alerts / 16 rules)
python3 detect.py --mode hardened            # exit 2 with alerts (20 alerts / 12 rules)
python3 detect.py --mode benign              # exit 0 (0 alerts)
python3 -m unittest discover -s tests -v     # 62 tests
```

## Files

```
dkey/
  constants.py   FIPS sizes, BLE/UWB constants, reason codes, 16 IDS rule names
  transport.py   BLE ATT MTU fragmentation, LL packing, connection-event latency, bounded reassembler
  crypto.py      hybrid KEX/sign (real ML-KEM-768 + ML-DSA-44), transcript hash, STS seed/digest, BLE MAC
  keys.py        DigitalKey record, owner→friend→grandchild delegation, epoch-based revocation, vehicle SE store
  protocol.py    VULNERABLE / HARDENED profiles, message sizes, full session flow (suite→BLE→auth→UWB→decision)
  attacks.py     A1–A6 PoCs, attack suite, attack/hardened/benign telemetry traces
  detector.py    16-rule stateful IDS
  sweep.py       7 parameter sweeps + crypto/session latency benchmarks
run_lab.py · detect.py · tests/test_dkey.py · tests/test_attacks_detector.py · tests/test_sweep.py
```

## Notes & Limitations

- Offline, in-process simulation only; no real vehicles, ECUs, phones or radios. Hand-rolled
  message encodings and the STS PRF model are structural lab models based on published sizes and
  the FiRa dynamic-STS design — not byte-exact CCC specification APDUs.
- ML-KEM-512 is size-modelled only (not exposed by `cryptography` 50); ML-KEM-768 and ML-DSA-44
  are real.
- The UWB physical layer is modelled at the measurement level (ToF, STS sub-template correlation,
  ToAₛₜₛ vs ToAₛᵧₙc divergence), not at the pulse/waveform level; see Leu et al. (2022),
  Joo et al. (2023, 2024), Anliker et al. (2023) and Aad et al. (TCHES 2026, FAST) for hardware
  validation.
- SPAKE2+ pairing has no standardized post-quantum replacement yet (Lv 2026); this lab covers
  the transaction (key exchange + authentication + ranging) stage only.
