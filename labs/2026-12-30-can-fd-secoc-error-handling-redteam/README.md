# CAN-FD / AUTOSAR SecOC Configuration-Aware & Error-Handling Red Teaming Lab

> **Track 3 — Automated Red Teaming** · Date: `2026-12-30`
> Offline, **stdlib-only** simulator of a CAN-FD / AUTOSAR SecOC receiver and CAN error-handling
> fault-confinement model, with **6 configuration-aware attack surfaces**, a **configuration-aware
> stateful red-team fuzzer** (vs blind random fuzzer), a **fail-closed hardened profile**, a
> **21-rule IDS**, **11 parameter sweeps (100 rows)** and latency micro-benchmarks.
> Grounded in CAST-SecOC (Sensors 2026), WeepingCAN (NDSS AutoSec 2021), CANOX / Scan-Then-Strike
> (USENIX Security 2021), Cho & Shin (ACM CCS 2016), ERACAN (ACM CCS 2024), *From Transients to
> Flips* (2025), CANDIDS (ACM CPSS 2025) and TAC-IDS (IEEE Access 2026).

## Background & Vulnerabilities Modeled

| ID | SecOC / CAN-FD surface | Source | Flaw (configuration-aware) | Hardened control |
|---|---|---|---|---|
| `VULN_SECOC_TRUNC_FV_REPLAY` (**A1**) | Freshness value truncation (`SecOCFreshnessValueTruncLength`) | **CAST-SecOC** — Xu, Wang & Ma, *Sensors* 26(19):6004, 2026-09-22 (`PMC13667221`); AUTOSAR SWS SecOC R22-11 §7.1.1.3 | 8-bit truncated FV is checked only against a forward acceptance window `1..W` (W = 3) on the low byte; no Trip/Reset/MsgCounter reconstruction. A frame captured 255 counts ago aliases into the window (`delta = 1`) and is accepted — replay of a stale authenticated command | 16-bit truncated FV + full-FV reconstruction (`reconstruct_delta`) requiring the **exact next counter** (`max_fv_skip = 0`); stale/duplicate → `SECOC_FV_STALE` |
| `VULN_SECOC_MAC_TRUNC_BRUTEFORCE` (**A2**) | Truncated authenticator (16-bit MAC), verify-failure handling | **CAST-SecOC** (Sensors 2026) MAC-length / verify-attempt configuration dimension; **CANDIDS** (ACM CPSS 2025) / **TAC-IDS** (IEEE Access 2026) MAC-failure signalling | 16-bit truncated MAC with no verification back-off or rate limit: an attacker brute-forces the MAC online in ≤ 2¹⁶ attempts (measured 7,606 guesses) and gets a forged safety payload delivered | 64-bit truncated MAC (min width policy), **max 3 verify failures** then a 60 s back-off lock (`SECOC_VERIFY_LOCKED`); frames with `mac_bits < 64` rejected (`SECOC_MAC_TOO_SHORT`) |
| `VULN_SECOC_FVM_SYNC_DESYNC` (**A3**) | Freshness Value Manager (FVM) sync message | AUTOSAR SecOC FVM sync surface; *From Transients to Flips* — Mohammed & Gerdes, 2025 (`doi:10.1145/3708821.3733911`); US11528162 / US20250310327 (prior art) | Unauthenticated FVM sync sets the receiver's expected full FV unconditionally: a **+128 jump** locks out 128 legitimate frames (`SECOC_FV_MISMATCH`), a **rollback** re-enables replay of a captured old frame | FVM sync must carry a 64-bit HMAC (`fvm_sync_verify`), strictly monotonic `seq`, upper-FV step ≤ 1, no rollback (`SECOC_FVM_SYNC_UNAUTHENTICATED` / `_ROLLBACK` / `_JUMP`) |
| `VULN_CAN_WEEPING_BUSOFF` (**A4**) | CAN error-handling fault confinement (TEC +8 / −1) | **WeepingCAN** — Bloom, NDSS AutoSec 2021; **Cho & Shin**, ACM CCS 2016; **ERACAN** — Tang et al., ACM CCS 2024 (`doi:10.1145/3658644.3690267`) | Victim transmits single-shot (auto-retransmit disabled); attacker injects a recessive bit error at a **randomized CRC-field bit position** → TEC +8 per error → ERROR_PASSIVE at error 16, **BUS_OFF at error 32**; randomized position evades a naive consecutive-same-position detector | `auto_retransmit = true` + **proactive TEC early guard at 96** (protected-silent before ERROR_PASSIVE, bus-off never reached) + entropy-based **distinct-error-position detector** (≥ 4 distinct positions in an 8-error window) |
| `VULN_SECOC_TIMING_PDOS` (**A5**) | High-priority frame flood at 85–95 % bus load | **CANOX / Scan-Then-Strike** — Serag et al., USENIX Security 2021; CAST-SecOC (Sensors 2026) PDU headroom at 85 / 95 % load | Flood of highest-priority ID `0x001` (64-B CAN-FD, 2,746 fps at 90 % load) saturates the single FIFO SecOC verification queue (capacity 8, 400 µs/frame → 2,500 fps service): **64/100 safety PDUs miss the 5 ms deadline**, 338 queue overflows | Per-ID ingress token bucket (≤ 300 fps for the flood ID), **2 reserved safety slots**, safety-first verification order: **0/100 misses**, max safety latency 0.85 ms |
| `VULN_SECOC_FAILOPEN_CONFIG` (**A6**) | SecOC configuration (fail-open policy) mutation | **CAST-SecOC** (Sensors 2026) configuration-mutation campaign (20 non-equivalent mutants, 80 % mutation score); AUTOSAR SecOC reception-overflow strategy | Config write `fail_open_on_fv_mismatch := true` makes the receiver deliver the **raw, unauthenticated payload** to the application on an FV mismatch (forged "unlock" frame delivered) | Configuration digest pinned/attested: any write is rejected (`SECOC_CONFIG_TAMPER_REJECTED`); the hardened receive path is **fail-closed by construction** — even forcing the flag in memory does not deliver an unauthenticated payload |

## System Model (what is simulated)

```
            CAN-FD bus (500 kbit/s arb · 2 Mbit/s data, 64-B frames, 327.8 µs)
  ┌───────────────┐   SecOC frame: {ID, payload, trunc_FV (8/16b), trunc MAC (16/64b)}
  │ ECU-SENDER    │───────────────┬──────────────────────────────┐
  │ counter/Trip  │               │                              │
  └───────────────┘          ┌────▼─────────┐              ┌─────▼──────┐
  ┌───────────────┐  FVM sync│ SecOcEcu      │   verify     │ CAN error  │
  │ FVM (attacker │─────────▶│ FV check / MAC│◀──queue──────│ confinement│
  │ can spoof A3) │  (unauth)│ fail-open cfg │  (cap 8)     │ TEC/REC    │
  └───────────────┘          └────┬──────────┘              │ 128 / 256  │
  ┌───────────────┐               │ Delivery (authenticated) └────────────┘
  │ ATTACKER      │──flood 0x001──┴──▶ app layer
  │ (replay/forge/│──bit errors at randomized CRC bit position──▶ victim TX
  │  sync/config) │
  └───────────────┘
```

* **`cansecoc/models.py`** — `SecOcConfig` (configuration-aware attack surface, 25 knobs),
  `SecOcFrame`, `FvmSync`, `EcuEvent`, HMAC-SHA256 truncated MAC / FVM-sync MAC, `SecOcSender`
  (Trip/Reset upper FV + 16-bit message counter, `full_fv = (upper << 16) | counter`).
* **`cansecoc/bus.py`** — CAN-FD frame time (24 nominal bits + data × 1.05 stuffing + CRC17/21),
  deterministic non-preemptive arbitration + SecOC verification-queue simulator
  (`simulate_secoc_queue`), naive consecutive-same-position detector vs entropy position detector.
* **`cansecoc/targets.py`** — `SecOcEcu` VULNERABLE vs HARDENED (receive, FVM sync, config write,
  transmit/fault confinement, protected-silent recovery).
* **`cansecoc/fuzzer.py`** — `run_random_fuzzer` (blind single probes), `run_stateful_fuzzer`
  (configuration-aware A1→A6 chain, 53 probes), `run_benign_traffic`.
* **`cansecoc/runner.py`** — isolated per-attack suite A1–A6.
* **`cansecoc/detector.py`** — 21-rule IDS over `EcuEvent` telemetry.
* **`cansecoc/sweep.py`** — 11 sweeps (100 rows) + pure-Python latency benchmarks.
* **`cansecoc/compound_sweep.py`** — compound multi-step chains C1–C6 + 6 deeper grids
  (107 rows; added 2027-01-01): FVM desync→rollback→replay, WeepingCAN→PDoS,
  fail-open config→MAC brute force, FVM jump→flood amplification, back-off lockout DoS
  (+ optimistic-MAC bypass mitigation), fail-open→stale replay.
* **`run_lab.py` / `detect.py`** — CLI demos and IDS exit-code check.

### Configuration fingerprints (what the configuration-aware red teamer reads first)

| Parameter | VULNERABLE | HARDENED |
|---|---|---|
| `trunc_fv_bits` / `acceptance_window` | 8 / 3 (forward window) | 16 / 0 (exact next, full-FV reconstruction) |
| `mac_bits` / `min_mac_bits` | 16 / 16 | 64 / 64 |
| verify back-off | none (limit 10⁶) | 3 failures → 60,000 ms lock |
| `fvm_sync_authenticated` / max step | false / 2²⁰ | true (64-bit HMAC) / 1 |
| fail-open config / attestation | mutable / false | immutable (SHA-256 config pin) / true |
| verify queue | 8 FIFO, no bypass | 8 + 2 reserved safety slots, safety-first, per-ID cap 300 fps |
| CAN error handling | single-shot (no retransmit), no guard | auto-retransmit, TEC early guard @96, entropy detector |

## Attack Scenarios (stateful configuration-aware probe sequence — 53 probes)

| Probe | Attack | Action | VULNERABLE outcome | HARDENED outcome |
|---:|---|---|---|---|
| 1 | config discovery | read configuration fingerprint (`trunc 8 / mac 16 / window 3 / fvm_auth off / single-shot`) | — | — |
| 2–3 | baseline | legit frame counter 0; capture genuine frame counter 1 | accepted | accepted |
| — | background | 254 genuine frames (counters 2..255) → low-byte wrap | accepted (state advances) | accepted |
| **4** | **A1** truncated-FV replay | replay captured counter-1 frame (`trunc 1`, expected low 2 → `delta = 1`) | **ACCEPTED**, stale age 254 → `VULN_SECOC_TRUNC_FV_REPLAY` | `SECOC_FV_STALE` (`d = −254`) |
| **5** | **A2** MAC brute force | forged payload, expected FV, online MAC guesses | **ACCEPTED** at guess 7,884 → `VULN_SECOC_MAC_TRUNC_BRUTEFORCE` | `SECOC_MAC_TOO_SHORT` ×3 → `SECOC_VERIFY_LOCKED` on attempt 4 |
| 6–17 | **A3** FVM sync desync | unauth sync **+128**; 10 legit frames; unauth sync **rollback** to counter 1; replay captured frame | **10/10 legit frames rejected** (lockout; isolated: 128 frames) → `VULN_SECOC_FVM_SYNC_DESYNC`; rollback replay **ACCEPTED** | sync `SECOC_FVM_SYNC_UNAUTHENTICATED`; legit frames accepted 10/10; rollback sync rejected; replay `SECOC_FV_STALE` |
| 18–49 | **A4** WeepingCAN | 32 recessive bit errors at randomized CRC17 bit positions (single-shot TX) | TEC 8→128 (ERROR_PASSIVE @16) → **BUS_OFF @32** → `VULN_CAN_WEEPING_BUSOFF` | TEC 96 @12 → **early guard**, protected-silent; attempts 13–32 blocked; **bus-off 0** |
| **50** | **A5** timing PDoS | flood ID `0x001` 64-B at 90 % bus load for 1 s (100 safety frames, 5 ms deadline) | **64/100 deadline misses**, 338 queue overflows, bus load 0.913 → `VULN_SECOC_TIMING_PDOS` | **0/100 misses**, max safety latency 0.85 ms, 2,441 flood frames rejected at ingress |
| 51–53 | **A6** fail-open config | config write `fail_open_on_fv_mismatch := true`; forged stale-FV frame with random MAC | mutation applied (digest changed) → **UNAUTHENTICATED payload delivered** → `VULN_SECOC_FAILOPEN_CONFIG` | `SECOC_CONFIG_TAMPER_REJECTED`; forged frame `SECOC_FV_STALE`; 0 unauthenticated deliveries |

Isolated per-attack suite (`cansecoc.runner.run_attack_suite()`): **VULNERABLE 6/6 succeed → HARDENED 6/6 blocked**.
A2 isolated: accepted at 7,606 guesses (expected 2¹⁶/2 = 32,768); hardened 4 attempts → locked.

## Measured Results

| Metric | Result |
|---|---|
| Tests | ✅ **106 tests OK** (`test_bus_secoc` 38 · `test_fuzzer_runner` 23 · `test_detector` 15 · `test_sweep` 14 · `test_compound_sweep` 16) |
| Stateful fuzzer (configuration-aware) | **6/6 vulns in 53 probes** (probes #4, #5, #7, #50, #51, #53); HARDENED **0/6**, 29 blocked events |
| Random fuzzer (blind) | **1.60/6** avg over 10 seeds × 600 probes = 6,000 probes (per-seed `[1,3,2,1,1,1,2,1,2,2]`); per-vuln A1 1/10 · A2 0/10 · A3 10/10 · A4 0/10 · A5 0/10 · A6 5/10; HARDENED 0/6 over 3 seeds |
| 30-seed random reference | 1.57/6 avg (A1 1/30 · A3 30/30 · A6 16/30) · none of A2/A4/A5 ever found blindly |
| Attack suite | VULNERABLE **6/6** → HARDENED **6/6 blocked** (`SECOC_FV_STALE`, `SECOC_VERIFY_LOCKED`, `SECOC_FVM_SYNC_UNAUTHENTICATED`, `CAN_TEC_EARLY_GUARD`, `FLOOD_CONTAINED`, `SECOC_CONFIG_TAMPER_REJECTED`) |
| Benign baseline (hardened) | 43 events (30 SecOC frames, 2 authenticated FVM syncs, 1 transient bit error + 10 TX) — **0 blocked, 0 triggered, 0 IDS alerts** |
| IDS (21 rules) | vulnerable trace **98 alerts / 18 rules** · hardened trace **13 alerts / 10 rules** · benign **0** (`detect.py attack` exit 2, `hardened` exit 2, `benign` exit 0) · **21/21 rules** exercised across the two traces |
| A4 timing | vulnerable: ERROR_PASSIVE @16, BUS_OFF @32, naive detector `None`, entropy detector @4 · hardened: early guard @12 (TEC 96), 28 TX blocked, bus-off 0 |
| A5 timing | vulnerable 64/100 misses @90 % load (66 @85 %, 12 @80 %, 0 @≤75 %), max queue latency 3.73 ms; hardened 0/100 misses, max 0.85 ms; bufferbloat sweep: cap 2 → 65 misses, cap 32 → 97 misses (max 13.33 ms) |
| Hardened guard latency (pure Python, n=2,000×3) | full hardened receive **mean 5.02 µs** (p50 4.88 · p95 5.21 · p99 6.24) · 64-bit MAC verify 2.18 µs · FVM sync verify 2.06 µs · config digest attestation 9.90 µs · TEC early-guard check 0.11 µs · vulnerable receive 5.13 µs |

### Parameter sweeps (`cansecoc/sweep.py` — 11 sweeps, 100 rows)

| Sweep | Rows | Key findings |
|---|---:|---|
| `trunc_fv_bits` (4/6/8/12/16) | 9 | Vulnerable replay alias horizon = 2ᵇ−1 frames: 15 / 63 / 255 / 4,095 stale frames accepted (`fv_delta = 1`, `SECOC_OK`); hardened rejects every truncation < 16 (`SECOC_FV_TRUNC_TOO_SHORT`) and 16-bit replay (`d = −254`, `SECOC_FV_STALE`) |
| `acceptance_window` (1..127) | 12 | Boundary replay accepted iff stale age ≥ 2⁸ − window (window 1 → 255-frame alias; 3 → 253; 7 → 249; 15 → 241; 31 → 225; 127 → 129); one frame younger → `SECOC_FV_MISMATCH` |
| `mac_bits` (8..64) | 6 | Online brute force @400 µs/verify: 8-bit 128 attempts (0.05 s; measured 195) · 16-bit 32,768 (13.1 s; measured 7,606) · 24-bit 8.4 M (56 min) · 32-bit 23.9 h · 64-bit 3.7×10¹⁵ s; hardened max 4 attempts → success prob 2⁻¹⁴ at 16-bit, 2⁻⁶² at 64-bit |
| `fvm_sync_jump` (1..255) | 9 | Vulnerable lockout frames = jump for jump ≤ 200 (1→1 … 128→128, 200→200); jump 255 aliases into window (+1) → 0 lockout. Hardened: sync rejected, 0 lockout at every jump |
| `fvm_sync_rollback` (1..200) | 5 | Vulnerable: rollback applied and the frame captured `rb` counts earlier replayed with `SECOC_OK` (all 5 sizes); hardened sync `SECOC_FVM_SYNC_UNAUTHENTICATED`, replay `SECOC_FV_STALE` |
| `weeping_busoff` (position pools 1..17 × profile) | 10 | Vulnerable BUS_OFF @32 for every pool (ERROR_PASSIVE @16); naive consecutive detector fires only for pool 1–2 (@5), evaded for pools ≥ 4; entropy detector fires @4 (pools 8/17), @9 (pool 4). Hardened early guard @12 for all pools, 0 bus-off |
| `fault_confinement_config` | 4 | Early guard off → BUS_OFF @32 regardless of auto-retransmit (single-shot: 0 retransmissions, 40 frames dropped; retransmit on: 40 retries — louder on the bus). Early guard on → 0 bus-off, guard @12 |
| `bus_load` (50–95 %) | 8 | Vulnerable: 0 misses @50–75 %, 12 @80 %, 66 @85 %, 64 @90 %, 62 @95 %; overflows 0 → 491. Hardened: 0 misses at every load, max latency 0.84–0.85 ms, 1,221–2,594 flood frames rejected at ingress |
| `verify_capacity` (verify_us 100–600 × load 70–95 %) | 20 | Critical bus load = frame_time/verify_us: 3.28 (100 µs), 1.64 (200 µs), **0.82 (400 µs)**, 0.55 (600 µs). 100 µs: 0 misses all loads; 400 µs: saturated ≥ 0.85 (62–66 misses); 600 µs: 99 misses at all loads |
| `queue_capacity` (2..32 @85/90 %) | 10 | Larger queue makes it worse: cap 2 → 65–67 misses (max 1.33 ms) · cap 8 → 64–66 (3.73 ms) · cap 16 → 94–97 (6.93 ms) · cap 32 → 94–97 (13.33 ms) — bufferbloat past the 5 ms deadline |
| `config_failopen` (7 mutations) | 7 | Vulnerable applies all 7 config writes (digest changes for 2); hardened rejects all 7 `SECOC_CONFIG_TAMPER_REJECTED`. `fail_open_on_fv_mismatch` → vulnerable delivers unauthenticated `55aa55aa01000001`, hardened `SECOC_FV_STALE` |

### Compound chains & deeper grids (`cansecoc/compound_sweep.py` — 2027-01-01)

| Chain | Steps | VULNERABLE | HARDENED | Key finding |
|---|---|---:|---|---|
| **C1** FVM desync → rollback → truncated-FV replay | 3 | ✅ 128-frame lockout, rollback sync applied, replay **accepted stale** (`SECOC_OK`, `VULN_SECOC_FVM_SYNC_DESYNC`) | ❌ sync `SECOC_FVM_SYNC_UNAUTHENTICATED`, 0 lockout frames, replay `SECOC_FV_STALE` | A single unauth sync pair (jump +128, rollback) turns a genuine captured frame into an accepted replay |
| **C2** WeepingCAN escalation → verify-queue PDoS | 2 | ✅ 16 errors → ERROR_PASSIVE (TEC 128) + 64/100 flood misses | ❌ early guard @12 (TEC 96, protected-silent), 0 bus-off, 0/100 misses | Error-handling and timing surfaces compound: fault precedence degrades the receiver before the flood starts |
| **C3** fail-open config → unauth delivery → MAC brute force | 3 | ✅ 3 config writes applied, fail-open delivers unauthenticated `55aa55aa01000001`, 16-bit MAC brute-forced at guess **7,606** | ❌ 3 × `SECOC_CONFIG_TAMPER_REJECTED`, forged frame `SECOC_FV_AHEAD`, brute force locked on attempt **4** (`SECOC_VERIFY_LOCKED`) | Config-write surface feeds the authenticator surface — one write removes both MAC and freshness protection |
| **C4** FVM jump → lockout amplification under flood | 3 | ✅ lockout 128 + 64 misses = **192** safety-period exposure | ❌ 0 lockout + 0 misses = **0** | Sync lockout and flood starvation add linearly (0.80 load: 128 + 12 = 140) |
| **C5** back-off lockout weaponised against legit sender | 2 | ❌ no lockout (0 rejected) | ⚠️ **5999 / 6000 legit frames rejected** for 60 s after 4 invalid-MAC probes | **Residual availability risk of the hardened back-off**: mitigation = optimistic-MAC bypass (while locked still verify MAC; valid MAC clears lock) → **0 rejected**, cleared at 11 ms |
| **C6** fail-open config → stale replay unauth delivered | 2 | ✅ mutation applied → stale replay (`fv_delta = 245`) `SECOC_FAIL_OPEN_DELIVERED` | ❌ `SECOC_CONFIG_TAMPER_REJECTED` → `SECOC_FV_STALE` | Only the fail-open knob is needed; window widening is not required |

| Grid | Rows | Highlights |
|---|---:|---|
| `weeping_flood_grid` (errors 0/8/12/16/32 × load 75–95 %) | 50 | VULNERABLE: ERROR_PASSIVE @16, BUS_OFF @32; flood misses 0 @75 % → **12 @80 % → 66 @85 % → 64 @90 % → 62 @95 %** independent of error count. HARDENED: 0 misses at all 25 cells, early guard @12 for ≥12 errors, max latency 0.843–0.852 ms |
| `lockout_duration` (1–60 s) | 5 | Hardened legit frames rejected = back-off/10 ms − 1 (99 / 499 / 999 / 2999 / 5999 at 100 Hz); first accept at back-off + 1 ms; optimistic-MAC bypass 0 rejected at every back-off; vulnerable 0 rejected |
| `config_subsets` (3 knobs, 8 subsets × 2 profiles) | 16 | VULNERABLE unauthenticated delivery **iff `fail_open_on_fv_mismatch` ∈ subset** (4/8 subsets; window/mac knobs alone do not deliver the stale frame); HARDENED 0/8 applied, all `SECOC_FV_AHEAD` |
| `fvm_jump_flood` (jump 16–255 × load 80/90 %) | 20 | VULNERABLE lockout = jump for 16/64/128/200; **jump 255 aliases → 0 lockout**; combined exposure 28–264. HARDENED 0 at all 10 cells |
| `rollback_replay_distance` (1–200 frames) | 10 | VULNERABLE rollback + stale replay accepted at every distance (`VULN_SECOC_FVM_SYNC_DESYNC`); HARDENED `SECOC_FV_STALE` at every distance |

## IDS Rules (21)

| # | Rule | Trigger | Severity |
|---:|---|---|---|
| 1 | `SECOC_FV_TRUNC_SHORT` | received frame `trunc_fv_bits < 16` | MEDIUM |
| 2 | `SECOC_FV_REPLAY` | stale / replayed freshness (`fv_delta ≤ 0`, `replay_suspected`) | HIGH |
| 3 | `SECOC_FV_ACCEPTANCE_SKIP` | accepted stale frame via truncated-FV window alias | CRITICAL |
| 4 | `SECOC_MAC_BRUTE_FORCE` | MAC failure streak = 3 / forged frame accepted after multi-guess attempts | CRITICAL |
| 5 | `SECOC_MAC_TRUNC_SHORT` | received frame `mac_bits < 64` | HIGH |
| 6 | `SECOC_VERIFY_LOCKDOWN` | verification back-off lock active | HIGH |
| 7 | `SECOC_FAIL_OPEN_DELIVERED` | unauthenticated payload delivered to the application layer | CRITICAL |
| 8 | `SECOC_CONFIG_MUTATION` | SecOC configuration write applied | CRITICAL |
| 9 | `SECOC_CONFIG_TAMPER_REJECTED` | configuration write rejected by digest attestation | HIGH |
| 10 | `SECOC_FVM_SYNC_UNAUTH` | FVM sync with invalid MAC | CRITICAL |
| 11 | `SECOC_FVM_SYNC_JUMP` | FVM sync forward jump | HIGH |
| 12 | `SECOC_FVM_SYNC_ROLLBACK` | FVM sync rollback / sequence replay | HIGH |
| 13 | `SECOC_FV_LOCKOUT` | 3 consecutive freshness rejections (sender locked out) | HIGH |
| 14 | `CAN_TEC_RAPID_AUGMENT` | 8 bit errors within 200 ms | HIGH |
| 15 | `CAN_ERROR_POSITION_RANDOMIZED` | ≥ 4 distinct error bit positions within an 8-error window | CRITICAL |
| 16 | `CAN_ERROR_PASSIVE` | ECU enters ERROR_PASSIVE (TEC = 128) | HIGH |
| 17 | `CAN_BUS_OFF` | ECU BUS_OFF (TEC = 256) | CRITICAL |
| 18 | `CAN_TEC_EARLY_GUARD` | proactive TEC containment (protected-silent @96) | HIGH |
| 19 | `CAN_AUTO_RETRANSMIT_DISABLED` | single-shot TX bit error (auto-retransmit disabled) | MEDIUM |
| 20 | `SECOC_QUEUE_OVERFLOW` | SecOC verification queue overflow | HIGH |
| 21 | `SECOC_FLOOD_AND_DEADLINE_MISS` | safety-PDU deadline miss or ≥ 85 % bus-load flood (contained) | CRITICAL / MEDIUM |

Rules 6, 9, 18 fire only on the HARDENED trace (blocked attempts still alert); the other 18 fire on the
vulnerable trace. Union across the two traces = all 21 rules; benign traffic = 0 alerts.

## ISO/SAE 21434 & UNECE R155 Mini-TARA

| ID | Asset | Threat / attack path | STRIDE | Impact (S/F/O) | Feasibility (attacker) | Risk | Hardened control | Annex 5 (R155) threat ref |
|---|---|---|---|---|---|---|---|---|
| T-01 | Authentic I-PDU 0x100 (control) | A1 capture + replay after truncated-FV wrap | Spoofing | S3 F2 O1 | High (passive tap, no key) | **High** | Full-FV reconstruction, exact next counter, 16-bit FCV | 7 (replay), 3 (spoofing) |
| T-02 | SecOC authenticator | A2 online MAC brute force on 16-bit truncated MAC | Spoofing | S3 F2 O1 | Medium (7.6k frames, no limit) | **High** | 64-bit MAC, 3-failure back-off (60 s), width policy | 3 (spoofing), 2 (DoS) |
| T-03 | Freshness state / FVM sync | A3 spoofed FVM sync → sender lockout or rollback replay | Tampering / DoS | S2 F2 O2 | High (unauthenticated broadcast) | **High** | MAC-authenticated, monotonic, step-bounded sync | 7 (replay), 2 (DoS) |
| T-04 | CAN error counters (TEC) | A4 WeepingCAN randomized bit errors → victim BUS_OFF | DoS / Tampering | S3 F3 O2 | Medium (PHY access, 32 errors) | **Critical** | TEC early guard @96 + entropy position detector | 2 (DoS), 1 (faulty ECU abuse) |
| T-05 | Safety PDU 0x012 (5 ms deadline) | A5 90 % high-priority flood → SecOC verify-queue PDoS | DoS | S3 F3 O2 | High (any node can flood) | **Critical** | Per-ID ingress cap, reserved safety slots, safety-first verify | 2 (DoS) |
| T-06 | SecOC configuration | A6 fail-open config mutation → unauth payload delivered | Tampering / Elevation | S3 F3 O2 | Medium (diagnostic write) | **Critical** | Config digest attestation + fail-closed code invariant | 4 (tampering), 9 (config manipulation) |
| T-07 | SecOC IDS telemetry | Post-hoc detection of accepted vs blocked attacks | — | S1 F2 O1 | — | Moderate | 21-rule IDS, 98 alerts/18 rules (vuln), 13/10 (hardened), 0 (benign) | 12 (monitoring) |

## Repository Layout

```
labs/2026-12-30-can-fd-secoc-error-handling-redteam/
├── README.md
├── run_lab.py               ← demo: random vs stateful, attack suite, IDS, sweeps, latency
├── detect.py                ← IDS CLI (attack / hardened → exit 2, benign → exit 0)
├── cansecoc/
│   ├── constants.py         ← 6 vuln IDs, CAN-FD timing, SecOC config, 21 IDS rules
│   ├── models.py            ← SecOcConfig, SecOcFrame, FvmSync, HMAC MACs, SecOcSender
│   ├── bus.py               ← CAN-FD frame time, arbitration + verify-queue sim, error detectors
│   ├── targets.py           ← SecOcEcu VULNERABLE vs HARDENED (SecOC · FVM · config · TEC)
│   ├── fuzzer.py            ← random vs configuration-aware stateful fuzzer, benign traffic
│   ├── runner.py            ← isolated per-attack suite A1–A6
│   ├── detector.py          ← 21-rule IDS
│   ├── sweep.py             ← 11 sweeps (100 rows) + latency benchmarks
│   └── compound_sweep.py    ← chains C1–C6 + 6 grids (107 rows, 2027-01-01)
└── tests/
    ├── test_bus_secoc.py    ← 38 tests (timing, MAC/FV primitives, vulnerable/hardened ECU, CAN error handling)
    ├── test_fuzzer_runner.py← 23 tests (stateful vs random, attack suite, benign)
    ├── test_detector.py     ← 15 tests (21-rule coverage, synthetic rules, detect.py CLI exit codes)
    ├── test_sweep.py        ← 14 tests (all sweeps & benchmark invariants)
    └── test_compound_sweep.py ← 16 tests (C1–C6 chains + grids)
```

## How to Run

```bash
cd labs/2026-12-30-can-fd-secoc-error-handling-redteam
python3 run_lab.py                                # full demo (stdlib only, no pip installs)
python3 detect.py attack                          # vulnerable trace → 98 alerts / 18 rules, exit 2
python3 detect.py hardened                        # hardened trace   → 13 alerts / 10 rules, exit 2
python3 detect.py benign                          # benign trace     → 0 alerts, exit 0
python3 -m unittest discover -s tests -v          # 106 tests
```

Requires Python ≥ 3.10. Everything is in-process: no CAN adapter, no vehicle, no external services.

## References

* Xu, Y., Wang, C., Ma, M. — **CAST-SecOC: A Configuration-Aware Multidimensional Testing Method for AUTOSAR SecOC over CAN FD**, *Sensors* 26(19):6004, 2026-09-22, `doi:10.3390/s26196004` (`PMC13667221`). Configuration dimensions, configuration mutation (20 executable mutants, 80 % mutation score), timing headroom at 85 % / 95 % load.
* Bloom, S. — **WeepingCAN: A Stealthy CAN Bus-off Attack**, NDSS Workshop on Automotive and Autonomous Vehicle Security (AutoSec) 2021. Disabled auto-retransmit + randomized error-bit position (recessive error frame / CRC delimiter) → per-ECU bus-off while the bus stays operational; evades consecutive-error counting.
* Cho, K.-T., Shin, K. G. — **Error Handling of In-vehicle Networks Makes Them Vulnerable**, ACM CCS 2016. Original fault-confinement (TEC +8) bus-off attack.
* Serag, K., et al. — **CANOX / Scan-Then-Strike**: In-vehicle network attack surface via CAN error handling, USENIX Security 2021.
* Tang, Z., Serag, K., Zonouz, S., Celik, Z. B., Xu, D., Beyah, R. — **ERACAN: Defending Against an Emerging CAN Threat Model**, ACM CCS 2024, `doi:10.1145/3658644.3690267`. Error-handling threat model (ERAM) analysis and detection/classification/prevention.
* Mohammed, H., Gerdes, R. — **From Transients to Flips**, 2025, `doi:10.1145/3708821.3733911`. Transient-error → bit-flip / error-handling analysis.
* **CANDIDS** — ACM CPSS 2025 (CAN IDS with MAC-failure / error-frame signalling); **TAC-IDS** — IEEE Access 2026.
* Xu, A. K. — **Replay Attack Resilience in Automotive CAN and CAN FD Networks: An Evaluation Framework for ECU Resets and Software Updates**, `arXiv:2612.10023` (2026-12-25).
* AUTOSAR CP R22-11 — **Specification of Secure Onboard Communication** (`SecOCFreshnessValueTruncLength`, reception overflow strategy / `SecOCReceptionQueueSize`, verify-attempt configuration).
* Prior-art patents (topic-level only): US12505198B2 (ECU message verification with FVM-forwarded freshness), US11528162 / US20220006665 (trip-counter desync detection/resolution), US20250310327 (FV acceptance window), US10958470 / US20200145251 (attributing bus-off attacks from error frames), US10992705 (bus-off counter reset), US11863569 (bus-off prevention circuit), EP3860042 / US20170361808 (per-ID fraud count on MAC verification failure), EP3264718 (authentication-layer anomaly detection).
* ISO/SAE 21434:2021 · UNECE R155 Annex 5 (TARA mapping).

## Responsible Use

All code is an **offline, educational defense-verification simulator** in pure Python. It does not
contain real keys, real OEM identifiers, or anything that targets an actual vehicle, bus, or ECU.
The prior-art patent details are kept in private local storage to preserve novelty.
