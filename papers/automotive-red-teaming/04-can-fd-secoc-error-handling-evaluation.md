# §5 CAN-FD / AUTOSAR SecOC Configuration-Aware and Error-Handling Red Teaming

> Added `2026-12-30` from `labs/2026-12-30-can-fd-secoc-error-handling-redteam/`
> (`90 tests OK`, 6/6 configuration-aware stateful findings in **53 probes** vs **1.60/6**
> random over 10 seeds × 600 probes, 6/6 blocked on the hardened ECU, **21-rule IDS**
> (98 alerts / 18 rules vulnerable; 13 / 10 hardened; 0 benign), **11 sweeps / 100 rows**,
> pure-Python hardened verification path mean **5.02 µs**).

## 5.1 Motivation and Real-World Threat Basis

AUTOSAR Secure Onboard Communication (SecOC) is the canonical in-vehicle authentication layer for
CAN / CAN-FD: every protected PDU carries a truncated Freshness Value (FCV) and a truncated
Authenticator (MAC), and the receiver delivers the payload to the application only after freshness
and MAC verification. SecOC deployment security, however, is a function of **configuration and
receiver-state handling** — truncation widths, acceptance windows, FVM synchronisation, verification
queue policy, fail-open configuration and the interaction with CAN's own error-handling state
machine. 2021–2026 work shows that each of these knobs is an attack surface:

- **CAST-SecOC (Xu, Wang & Ma, *Sensors* 26(19):6004, 2026-09-22, `doi:10.3390/s26196004`,
  `PMC13667221`).** The first configuration-aware multidimensional testing method for SecOC over
  CAN-FD. It jointly models message semantics, observable receiver conditions (SYNCED /
  ROLLOVER_GUARD), freshness relations, nine configuration dimensions
  `<ℓ, λ, b, W, ρ, A, κ, π_timeout, π_persist>` (authenticator length, acceptance window,
  authenticated region, rollover/resync policy, persistence policy …) and perturbation operators
  `Γ = {NONE, TAMPER_AUTH, FORGE_MAC, REPLAY, CROSS_CONTEXT, BURST_INJECTION}`. Its campaign
  produced **1,575 records / 315 semantic equivalence classes**; **0 of 1,249 invalid messages**
  reached the application, yet **6 of 126 valid messages exceeded their deadline under high load**,
  and composed timing-budget analysis found **insufficient PDU headroom at 85 % and 95 % bus load**
  for all three authenticated-input lengths. Systematic configuration mutation killed **16/20**
  executable non-equivalent mutants (mutation score **80 %**). CAST-SecOC is a *testing oracle* — it
  does not itself execute sustained, closed-loop adversarial campaigns (replay-after-wrap, online
  MAC brute force, FVM sync desync, error-handling escalation).
- **WeepingCAN (Bloom, NDSS AutoSec 2021) and the error-handling threat model.** Classic bus-off
  attacks (Cho & Shin, ACM CCS 2016) force a victim transmitter into error-passive / bus-off by
  repeatedly corrupting its frames (TEC +8 per detected bit error). WeepingCAN makes the attack
  **stealthy**: the attacker node disables auto-retransmit, injects a recessive bit error at a
  **randomized bit position** inside the CRC field, and lets the victim's TEC walk to 256 (bus-off)
  while a naive "consecutive errors at the same position" detector sees nothing. **CANOX /
  Scan-Then-Strike** (Serag et al., USENIX Security 2021) broadened the attack surface to the CAN
  error-handling semantics themselves; **ERACAN** (Tang et al., ACM CCS 2024,
  `doi:10.1145/3658644.3690267`) introduced the enhanced error-handling threat model (ERAM — bus-level
  visibility, arbitrary error injection, bit timing) and a detection/classification/prevention
  system whose features are **bit-period asymmetry (TDC/ADC) checks at link layer**, not bit-position
  entropy or TEC velocity. *From Transients to Flips* (Mohammed & Gerdes, 2025,
  `doi:10.1145/3708821.3733911`) analyses how transient errors flip bits. **CANDIDS** (ACM CPSS 2025)
  and **TAC-IDS** (IEEE Access 2026) use MAC-failure / error-frame signalling in CAN IDS.
- **SecOC freshness and configuration practice.** AUTOSAR SWS SecOC R22-11 §7.1.1.3 defines
  `SecOCFreshnessValueTruncLength` (only the LSBs of the full FV are on the wire; the MSBs come from
  the Freshness Manager), the reception overflow strategies (`REJECT / QUEUE / REPLACE`,
  `SecOCReceptionQueueSize`) and verify-attempt counters (`SecOCAuthenticationVerifyAttempts`).
  `arXiv:2612.10023` (2026-12-25) proposes a replay-resilience evaluation framework for ECU resets
  and software updates. Prior patents describe FVM-forwarded freshness (US12505198B2), trip-counter
  desync detection (US11528162), acceptance windows (US20250310327), bus-off attribution from error
  frames (US10958470), bus-off prevention circuits (US11863569) and per-ID fraud counters
  (EP3860042) — each addressing **one** mechanism in isolation.

**Gap.** No existing work combines (i) **configuration-aware** probe synthesis (CAST-SecOC) with
(ii) a **stateful adversarial campaign** across the SecOC freshness/MAC/FVM/config surfaces, (iii)
the **CAN error-handling escalation** (WeepingCAN-style fault confinement), and (iv) a **verification
queue timing surface** under 85–95 % bus load, with a fail-closed reference design and a closed-loop
IDS that fires on both accepted and blocked attempts.

## 5.2 Prior Work Comparison

### Table 5-1 — Prior work vs. this section (`cansecoc`)

| Work | Venue / Date | Layer | Configuration-aware testing | Stateful adversarial campaign | Error-handling escalation (A4) | Verify-queue timing (A5) | Fail-closed reference + IDS |
|---|---|---|---|---|---|---|---|
| Cho & Shin | ACM CCS 2016 | CAN fault confinement | — | Manual PoC (TEC +8 ×32) | Original bus-off (auto-retransmit) | — | — |
| Serag et al., CANOX / Scan-Then-Strike | USENIX Security 2021 | CAN error handling | — | Manual / semi-automated | Error-handling attack surface (pre-error frames) | — | — |
| Bloom, WeepingCAN | NDSS AutoSec 2021 | CAN error handling | — | Manual PoC | **Single-shot + randomized bit position** | — | — (evades naive detectors) |
| Tang et al., ERACAN | ACM CCS 2024 | CAN link layer | — | Attack analysis + testbed | Detects ERAM via bit-timing / voltage (TDC/ADC) | — | Detection + optional prevention; no SecOC coupling |
| Mohammed & Gerdes, *From Transients to Flips* | 2025 (`doi:10.1145/3708821.3733911`) | CAN bit errors | — | Analysis framework | Transient-error → flip modelling | — | — |
| Xu et al., CAST-SecOC | *Sensors* 2026-09 (`PMC13667221`) | AUTOSAR SecOC over CAN-FD | **Yes** — 9 config dimensions, 20 mutants (80 %) | Test-vector campaign (no sustained attacks) | — | Headroom at 85/95 % load (6/126 valid deadlines missed) | Oracle only, no hardened design / IDS |
| CANDIDS / TAC-IDS | ACM CPSS 2025 / IEEE Access 2026 | CAN IDS | — | — | Error-frame / MAC-failure IDS features | — | IDS only |
| `arXiv:2612.10023` | 2026-12-25 | CAN/-FD replay | Evaluation framework | ECU reset / SW-update replay evaluation | — | — | Framework, no SecOC config surface |
| **Ours (`cansecoc`)** | Working Paper 2026-12-30 | **CAN-FD + AUTOSAR SecOC + error handling** | **Configuration fingerprint → tailored probes (53)** | **A1→A6 stateful chain: 6/6 vs 1.60/6 random (6,000 probes)** | **Randomized CRC bit position, single-shot → BUS_OFF @32; early guard @96 + entropy detector** | **Flood 85–95 % load: 64–66/100 deadline misses → 0/100 hardened** | **Fail-closed hardened ECU + 21-rule IDS (98 alerts/18 rules; benign 0)** |

## 5.3 Threat Model and Requirements

**System.** A CAN-FD bus (500 kbit/s arbitration, 2 Mbit/s data phase; 64-B frames = 327.8 µs,
16-B frames = 124.2 µs, 3,049 / 11,050 frames/s at 100 % load). A sender ECU protects frame `0x100`
(SecOC, `full_fv = (Trip/Reset upper 16 bit << 16) | msg_counter 16 bit`, `FCV = low b_FV bits`,
`MAC = trunc_b_MAC(HMAC-SHA256(key, id ‖ payload ‖ FCV ‖ config widths))`). A Freshness Value Manager
broadcasts an FVM sync message. A receiver ECU (`SecOcEcu`) verifies freshness and MAC, holds a
verification queue of capacity `Q`, delivers to the application layer, and maintains CAN error
counters (TEC/REC; ERROR_PASSIVE at 128, BUS_OFF at 256).

**Adversaries.** (i) A passive bus tap + active injector (capture/replay/forge, A1/A2); (ii) a
spoofing node on the broadcast bus that can forge FVM sync messages (A3); (iii) a PHY-capable
attacker that can inject recessive bits at an arbitrary bit position of a victim's frame (A4,
WeepingCAN / ERAM); (iv) a node — potentially any compromised ECU — that floods the highest
priority identifier (A5); (v) a diagnostic/config writer that can mutate SecOC configuration (A6).

**Assets.** Authentic I-PDU payloads (control/safety), the freshness state (last accepted full FV,
FVM upper FV), the SecOC configuration, TEC / bus availability of the safety ECU, and the 5 ms
deadline of safety PDU `0x012`.

**Requirements.**

- **R1 (Freshness reconstruction).** The receiver MUST reconstruct the full FV (Trip/Reset +
  message counter) and accept only the exact next counter (skip ≤ `max_fv_skip`); a truncated-FV
  comparison against a forward window alone MUST NOT authorize delivery.
- **R2 (Truncation floor).** `b_FV ≥ 16` and `b_MAC ≥ 64` bits; frames below the floor MUST be
  rejected at policy level (`SECOC_FV_TRUNC_TOO_SHORT` / `SECOC_MAC_TOO_SHORT`).
- **R3 (Verification back-off).** After `k = 3` MAC verification failures (per frame/ID) the
  receiver MUST enter a bounded lock-out (60 s) so online MAC guessing cannot continue.
- **R4 (Authenticated, monotonic FVM sync).** FVM sync MUST carry an authenticator (64-bit MAC),
  strictly increasing `seq`, upper-FV step ≤ 1 and MUST reject rollback.
- **R5 (Fault-confinement containment).** The transmitted node MUST proactively contain its error
  state before ERROR_PASSIVE (early TEC guard at 96, protected-silent + redundant path) and bus-level
  detection MUST NOT rely on same-position consecutive errors (entropy over distinct bit positions).
- **R6 (Verification admission control).** Per-ID ingress rate limiting, reserved safety slots and
  safety-first verification order MUST keep safety-PDU end-to-end latency below the 5 ms deadline at
  ≥ 85 % bus load.
- **R7 (Configuration integrity & fail-closed invariant).** SecOC configuration MUST be digest-pinned
  (attested); fail-open policy MUST be rejected at write time AND MUST NOT be honoured by the
  hardened receive path (fail-closed by construction).
- **R8 (Detection).** A closed-loop IDS MUST raise alerts on both accepted and blocked attack
  attempts across all six surfaces, with zero alerts on legitimate traffic.

## 5.4 Configuration-Aware Stateful Red-Teaming Methodology

**Configuration space.** We model the nine CAST-SecOC configuration dimensions and expose them as
`SecOcConfig` (25 knobs): `trunc_fv_bits`, `acceptance_window`, `reconstruct_full_fv`, `max_fv_skip`,
`mac_bits`, `min_mac_bits`, `verify_failure_limit`, `verify_backoff_ms`, `fvm_sync_authenticated`,
`fvm_sync_max_step`, `fail_open_on_fv_mismatch`, `fail_open_on_queue_overflow`, `config_attested`,
`queue_capacity`, `reserve_safety_slots`, `flood_id_rate_cap_fps`, `verify_us`, `auto_retransmit`,
`tec_early_guard`, `tec_early_threshold`, `error_position_entropy_guard`, … The vulnerable target is
the union of the six modeled flaws; the hardened target fixes all six with fail-closed defaults.

**Probe synthesis.** The stateful fuzzer first reads the configuration fingerprint (probe 1) and
then *tailors* each probe to it — e.g. it computes the counter wrap horizon as `2^{b_FV}` from the
truncation width, the expected brute-force length as `2^{b_MAC}` from the MAC width, and the
verification-queue pressure from `verify_us` and bus load. Probes are counted per ECU interaction
(frame, FVM sync, TX error, config write, flood campaign). The chain is deterministic (53 probes):
configuration discovery → baseline frame → capture → background traffic (254 frames) → **A1** →
**A2** → **A3** → **A4** → **A5** → **A6**.

**Vulnerable receive predicate (A1 — truncated-FV wrap / window replay).**
`δ = (trunc_rx − (expected_full_fv mod 2^{b})) mod 2^{b}`; accept iff `δ ≤ W` (W = 3) and the MAC
matches; on acceptance `expected ← trunc_rx + 1 (mod 2^{b})` — Trip/Reset bits are never checked.
A frame captured at counter `k` after `2^{b} − 2` legitimate frames (expected low = `k + 2`) has
`δ = 1 ≤ W`: it is accepted although it is **2^{b} − 1 frames stale** (255 for b = 8).

**Hardened receive predicate.** `d = reconstruct_delta(last_full_fv, trunc_rx, b)` (nearest-in-
window signed distance), accept iff `1 ≤ d ≤ 1 + max_fv_skip` (0) and the 64-bit MAC matches;
otherwise `SECOC_FV_STALE` (d ≤ 0), `SECOC_FV_AHEAD` (d > 1) or `SECOC_MAC_INVALID` with failure
counting → `SECOC_VERIFY_LOCKED`.

## 5.5 Lab Benchmark Results (`labs/2026-12-30-can-fd-secoc-error-handling-redteam/`)

### Table 5-2 — Engines: blind random vs. configuration-aware stateful fuzzer

| Engine | Target profile | Probes | Vulns found (/6) | Blocked events | Notes |
|---|---|---:|---:|---:|---|
| `RandomSecOcFuzzer` (10 seeds × 600) | VULNERABLE | 6,000 | **1.60 avg** (seeds `1,3,2,1,1,1,2,1,2,2`) | — | per-vuln hit rate: A3 10/10 · A6 5/10 · A1 1/10 · A2/A4/A5 0/10 |
| `RandomSecOcFuzzer` (30 seeds reference) | VULNERABLE | 18,000 | 1.57 avg | — | A3 30/30 · A6 16/30 · A1 1/30 · A2/A4/A5 0% |
| `RandomSecOcFuzzer` (3 seeds) | HARDENED | 1,800 | **0** | — | never breaks the hardened ECU |
| `StatefulSecOcRedTeamFuzzer` | VULNERABLE | **53** | **6 / 6 (100 %)** | 10 (A3 lockout rejections) | probes #4 (A1), #5 (A2), #7 (A3), #50 (A4), #51 (A5), #53 (A6) |
| `StatefulSecOcRedTeamFuzzer` | HARDENED | 53 | **0 / 6** | **29** | config fingerprint 16/64/0/attested |
| Benign traffic (hardened) | HARDENED | 43 events | 0 triggered | 0 | 30 SecOC frames, 2 authentic FVM syncs, 1 transient error + 10 TX → **0 IDS alerts** |

The random fuzzer only finds the two **single-shot** surfaces (unauthenticated FVM sync A3 and —
in half of the seeds — a random config write that opens fail-open A6). It never composes the
multi-step or campaign-style surfaces (A1 needs a counter-wrap alignment, A2 an online guessing
loop, A4 a 32-error burst, A5 a sustained flood). The stateful, configuration-aware fuzzer reaches
**6/6 in 53 probes**.

### Table 5-3 — Per-attack reproducers, verdicts and impact

| ID | Vulnerability | Minimal reproducer | Real-world source | Vulnerable outcome | Hardened verdict |
|---|---|---|---|---|---|
| **A1** | `VULN_SECOC_TRUNC_FV_REPLAY` | #4 — capture frame counter 1, 254 legit frames, replay (`trunc 1/8 b`, `δ = 1`, stale age 254) | CAST-SecOC (Sensors 2026); AUTOSAR SWS SecOC §7.1.1.3 | **ACCEPTED** (`SECOC_OK`) — stale authenticated command re-delivered | `SECOC_FV_STALE` (d = −254), 16-bit FCV + full reconstruction |
| **A2** | `VULN_SECOC_MAC_TRUNC_BRUTEFORCE` | #5 — forged payload, expected FV, online MAC guesses (16-bit) | CAST-SecOC (Sensors 2026); CANDIDS / TAC-IDS | **ACCEPTED** at guess 7,884 (isolated: 7,606; expected 32,768) — forged safety payload delivered | `SECOC_MAC_TOO_SHORT` ×3 → `SECOC_VERIFY_LOCKED` on attempt 4 (60 s lock) |
| **A3** | `VULN_SECOC_FVM_SYNC_DESYNC` | #6–#17 — unauth sync **+128** → 10 legit frames rejected (isolated: 128-frame lockout); rollback sync → replay accepted | AUTOSAR FVM sync surface; *From Transients to Flips* 2025 | **10/10 (128) legit frames rejected** + rollback replay **ACCEPTED** | sync `SECOC_FVM_SYNC_UNAUTHENTICATED`; 0 lockout; replay `SECOC_FV_STALE` |
| **A4** | `VULN_CAN_WEEPING_BUSOFF` | #18–#49 — 32 recessive bit errors at randomized CRC17 positions, single-shot TX | WeepingCAN (AutoSec 2021); Cho & Shin (CCS 2016); ERACAN (CCS 2024) | ERROR_PASSIVE @16; **BUS_OFF @32**; naive detector evaded, entropy detector @4 | early guard @12 (TEC 96, protected-silent), **bus-off 0**, 28 TX blocked |
| **A5** | `VULN_SECOC_TIMING_PDOS` | #50 — flood ID `0x001` 64-B at 90 % bus load for 1 s (100 safety frames, 5 ms deadline) | CANOX / Scan-Then-Strike (USENIX Sec 2021); CAST-SecOC timing headroom | **64/100 deadline misses**, 338 queue overflows, bus load 0.913 | **0/100 misses**, max latency 0.85 ms, 2,441 frames rejected at ingress |
| **A6** | `VULN_SECOC_FAILOPEN_CONFIG` | #51–#53 — config write `fail_open_on_fv_mismatch := true`; forged stale-FV frame (random MAC) | CAST-SecOC config mutation (80 % mutation score); SecOC overflow strategy | mutation applied → **unauthenticated `55aa55aa01000001` delivered** to the app layer | `SECOC_CONFIG_TAMPER_REJECTED`; frame `SECOC_FV_STALE`; 0 unauth deliveries |

### Table 5-4 — 21-rule IDS coverage (`detect.py attack` exit 2 · `hardened` exit 2 · `benign` exit 0)

| ID | Rule | Fires on | Vulnerable trace | Hardened trace |
|---|---|---|---:|---:|
| 1 | `SECOC_FV_TRUNC_SHORT` | `trunc_fv_bits < 16` | 16 | — |
| 2 | `SECOC_FV_REPLAY` | `replay_suspected` (d ≤ 0) | 2 | 3 |
| 3 | `SECOC_FV_ACCEPTANCE_SKIP` | accepted stale frame via window alias | 2 | — |
| 4 | `SECOC_MAC_BRUTE_FORCE` | MAC failure streak = 3 / multi-guess acceptance | 2 | — |
| 5 | `SECOC_MAC_TRUNC_SHORT` | `mac_bits < 64` | 16 | — |
| 6 | `SECOC_VERIFY_LOCKDOWN` | verify back-off lock active | — | 1 |
| 7 | `SECOC_FAIL_OPEN_DELIVERED` | unauthenticated payload delivered | 1 | — |
| 8 | `SECOC_CONFIG_MUTATION` | config write applied | 1 | — |
| 9 | `SECOC_CONFIG_TAMPER_REJECTED` | config write rejected (digest pin) | — | 1 |
| 10 | `SECOC_FVM_SYNC_UNAUTH` | FVM sync MAC invalid | 2 | 2 |
| 11 | `SECOC_FVM_SYNC_JUMP` | forward jump | 1 | 1 |
| 12 | `SECOC_FVM_SYNC_ROLLBACK` | rollback / seq replay | 1 | 1 |
| 13 | `SECOC_FV_LOCKOUT` | 3 consecutive freshness rejections | 1 | — |
| 14 | `CAN_TEC_RAPID_AUGMENT` | 8 errors in 200 ms | 1 | 1 |
| 15 | `CAN_ERROR_POSITION_RANDOMIZED` | ≥ 4 distinct positions in 8 errors | 1 | 1 |
| 16 | `CAN_ERROR_PASSIVE` | ERROR_PASSIVE entered | 1 | — |
| 17 | `CAN_BUS_OFF` | BUS_OFF reached | 1 | — |
| 18 | `CAN_TEC_EARLY_GUARD` | early guard (protected-silent @96) | — | 1 |
| 19 | `CAN_AUTO_RETRANSMIT_DISABLED` | single-shot TX bit error | 32 | — |
| 20 | `SECOC_QUEUE_OVERFLOW` | verify queue overflow | 8 | — |
| 21 | `SECOC_FLOOD_AND_DEADLINE_MISS` | deadline miss / ≥ 85 % flood | 9 | 1 |
| | **Total** | | **98 alerts / 18 rules** | **13 alerts / 10 rules** |

The union of the two traces fires **21/21 rules**; benign hardened traffic fires **0**.

### Table 5-5 — Hardened guard latency (pure Python reference, n = 2,000 × 3 repeats)

| Component | Mean (µs) | p50 (µs) | p95 (µs) | p99 (µs) |
|---|---:|---:|---:|---:|
| Hardened `receive()` full path (FV reconstruct + 64-bit MAC + delivery) | **5.02** | 4.88 | 5.21 | 6.24 |
| 64-bit MAC verification | 2.18 | 1.92 | 2.01 | 6.88 |
| FVM sync MAC verification | 2.06 | 1.84 | 1.90 | 7.80 |
| Config digest attestation (SHA-256 over canonical config) | 9.90 | 9.49 | 9.88 | 20.80 |
| TEC early-guard check | 0.11 | 0.10 | 0.11 | 0.13 |
| Vulnerable `receive()` (truncated-FV window + 16-bit MAC) | 5.13 | 4.94 | 5.47 | 6.98 |

## 5.6 Parameter Sweeps (`cansecoc/sweep.py` — 11 sweeps, 100 rows)

### Table 5-6 — Truncated-FV width (replay alias horizon) and acceptance-window boundary

| `trunc_fv_bits` | Full counter space | Stale age accepted (vuln) | vuln result | Hardened result |
|---:|---:|---:|---|---|
| 4 | 16 frames | 15 | ACCEPTED (`δ = 1`, `SECOC_OK`) | `SECOC_FV_TRUNC_TOO_SHORT` |
| 6 | 64 frames | 63 | ACCEPTED | `SECOC_FV_TRUNC_TOO_SHORT` |
| 8 | 256 frames | **255** | ACCEPTED | `SECOC_FV_TRUNC_TOO_SHORT` |
| 12 | 4,096 frames | 4,095 | ACCEPTED | `SECOC_FV_TRUNC_TOO_SHORT` |
| 16 | 65,536 frames | 255 (probe) | — | `SECOC_FV_STALE` (d = −254) |

| Acceptance window W | 1 | 3 | 7 | 15 | 31 | 127 |
|---|---:|---:|---:|---:|---:|---:|
| Max stale age still accepted (2⁸ − W) | 255 | 253 | 249 | 241 | 225 | 129 |
| Boundary delta (accepted) / next (rejected) | 1 / 2 | 3 / 4 | 7 / 8 | 15 / 16 | 31 / 32 | 127 / 128 |

### Table 5-7 — Truncated-MAC brute-force cost vs. hardened back-off

| `mac_bits` | Expected attempts (2ᵇ⁻¹) | Worst case | Online time @400 µs/verify | Measured (vuln) | Hardened max attempts | Hardened success prob. |
|---:|---:|---:|---:|---:|---:|---:|
| 8 | 128 | 256 | 0.05 s | 195 | 4 | 1.56 × 10⁻² |
| **16** | **32,768** | 65,536 | **13.1 s** | **7,606** | 4 | 6.10 × 10⁻⁵ |
| 24 | 8.39 × 10⁶ | 1.68 × 10⁷ | 3,355 s | — | 4 | 2.38 × 10⁻⁷ |
| 32 | 2.15 × 10⁹ | 4.29 × 10⁹ | 8.6 × 10⁵ s | — | 4 | 9.31 × 10⁻¹⁰ |
| 48 | 1.41 × 10¹⁴ | 2.81 × 10¹⁴ | 5.6 × 10¹⁰ s | — | 4 | ≈ 0 |
| 64 | 9.22 × 10¹⁸ | 1.84 × 10¹⁹ | 3.7 × 10¹⁵ s | — | 4 | ≈ 0 |

After 3 failed verifications the hardened ECU evaluates a 4th attempt as `SECOC_VERIFY_LOCKED` and
starts a 60 s back-off; the brute-force success probability collapses to `4 / 2^{b}`.

### Table 5-8 — FVM Sync jump (lockout frames) and rollback (replay acceptance)

| Jump (counts) | 1 | 2 | 4 | 8 | 16 | 64 | 128 | 200 | 255 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Vulnerable lockout frames | 1 | 2 | 4 | 8 | 16 | 64 | **128** | 200 | 0 (aliases, δ = +1) |
| Hardened lockout frames | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

| Rollback (frames) | 1 | 16 | 64 | 128 | 200 |
|---|---:|---:|---:|---:|---:|
| Vulnerable rollback applied / stale replay accepted | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ |
| Hardened sync / replay | `SECOC_FVM_SYNC_UNAUTHENTICATED` / `SECOC_FV_STALE` (all sizes) | | | | |

Vulnerable lockout equals the jump size for `jump ≤ 2ᵇ − W − 1`; a jump of 255 aliases into the
acceptance window and is harmless. Hardened rejects every unauthenticated sync regardless of size.

### Table 5-9 — WeepingCAN position-pool sweep (40 attempts) and fault-confinement configuration

| Profile | Position pool (of 17 CRC bits) | Errors | BUS_OFF at | ERROR_PASSIVE at | Early guard at | Naive detector | Entropy detector |
|---|---:|---:|---:|---:|---:|---:|---:|
| VULNERABLE | 1 (fixed) | 40 | **32** | 16 | — | @5 | — |
| VULNERABLE | 2 | 40 | **32** | 16 | — | @5 | — |
| VULNERABLE | 4 | 40 | **32** | 16 | — | **evaded** | @9 |
| VULNERABLE | 8 | 40 | **32** | 16 | — | **evaded** | @4 |
| VULNERABLE | 17 (full CRC17) | 40 | **32** | 16 | — | **evaded** | @4 |
| HARDENED | 1..17 | 12 (+28 blocked) | **never** | never | **12** | — | @4–@9 |

| `auto_retransmit` | `tec_early_guard` | Errors injected | Retransmissions | Single-shot drops | BUS_OFF at | Early guard at |
|---|---|---:|---:|---:|---:|---:|
| false | false | 40 | 0 | 40 | **32** | — |
| false | true | 12 | 0 | 12 | **never** | 12 |
| true | false | 40 | 40 | 0 | **32** | — |
| true | true | 12 | 12 | 0 | **never** | 12 |

Key insight: auto-retransmit alone does not stop fault-confinement escalation (BUS_OFF @32 in both
configurations); it only makes the attack louder (40 retries observable on the bus). The **early TEC
guard at 96** is the control that prevents bus-off under every configuration. Randomized positions
(pool ≥ 4) completely evade the naive consecutive-same-position detector; the entropy detector
fires at error 4–9, before ERROR_PASSIVE (16) and well before BUS_OFF (32).

### Table 5-10 — Bus load → safety-PDU deadline misses (100 safety frames / 1 s campaign)

| Flood load target | Flood rate (fps) | Bus load | Vuln misses /100 | Vuln overflows | Vuln max latency | Hardened misses | Hardened max latency | Ingress rejected |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 50 % | 1,525 | 0.513 | 0 | 0 | 1.12 ms | 0 | 0.85 ms | 1,221 |
| 60 % | 1,830 | 0.613 | 0 | 0 | 1.13 ms | 0 | 0.85 ms | 1,526 |
| 70 % | 2,135 | 0.713 | 0 | 0 | 1.12 ms | 0 | 0.85 ms | 1,831 |
| 75 % | 2,288 | 0.762 | 0 | 0 | 1.12 ms | 0 | 0.84 ms | 1,983 |
| **80 %** | 2,440 | 0.813 | **12** | 34 | 3.85 ms | 0 | 0.85 ms | 2,136 |
| **85 %** | 2,593 | 0.863 | **66** | 186 | 3.73 ms | 0 | 0.85 ms | 2,289 |
| **90 %** | 2,746 | 0.913 | **64** | 338 | 3.73 ms | 0 | 0.85 ms | 2,441 |
| **95 %** | 2,898 | 0.963 | **62** | 491 | 3.73 ms | 0 | 0.85 ms | 2,594 |

The vulnerable receiver survives up to 75 % load and breaks abruptly between 75 % and 80 %
(12 % → 66 % miss rate), matching the CAST-SecOC observation that headroom at 85 % / 95 % load is
insufficient. The hardened admission control contains all loads with a flat 0.85 ms worst-case
latency.

### Table 5-11 — Verification capacity (verify_us × load) and queue capacity (bufferbloat)

| `verify_us` (service fps) | Critical bus load (frame_time / verify_us) | 70 % | 80 % | 85 % | 90 % | 95 % |
|---|---:|---:|---:|---:|---:|---:|
| 100 (10,000 fps) | 3.28 (never saturated) | 0 | 0 | 0 | 0 | 0 |
| 200 (5,000 fps) | 1.64 (never saturated) | 0 | 0 | 0 | 0 | 0 |
| **400 (2,500 fps)** | **0.82** | 0 | 12 | **66** | **64** | **62** |
| 600 (1,667 fps) | 0.55 | **99** | 99 | 99 | 99 | 99 |

| Queue capacity (vuln) | 2 | 4 | 8 | 16 | 32 |
|---|---:|---:|---:|---:|---:|
| Misses @ 85 % / 90 % | 67 / 65 | 66 / 65 | 66 / 64 | 94 / 97 | 94 / 97 |
| Max latency @ 90 % | 1.33 ms | 2.13 ms | 3.73 ms | 6.93 ms | 13.33 ms |

A larger verification queue makes the vulnerable receiver **worse** — beyond ≥ 16 entries the
buffered latency itself exceeds the 5 ms safety deadline (bufferbloat), while a tiny queue drops
safety frames on overflow. Only admission control + safety reservation fixes the surface.

### Table 5-12 — Configuration fail-open mutation matrix

| Config write | Vulnerable applied | Hardened applied | Vulnerable consequence | Hardened verdict |
|---|---|---|---|---|
| `fail_open_on_fv_mismatch := true` | ✅ (digest changed) | ❌ `SECOC_CONFIG_TAMPER_REJECTED` | **unauthenticated payload delivered** (`SECOC_FAIL_OPEN_DELIVERED`) | forged frame `SECOC_FV_STALE`, 0 delivery |
| `fail_open_on_queue_overflow := true` | ✅ | ❌ | fail-open on overflow enabled | rejected |
| `acceptance_window := 127` | ✅ | ❌ | 129-frame replay window | rejected |
| `fvm_sync_authenticated := false` | ✅ (no digest change — already off) | ❌ | FVM sync auth disabled | rejected |
| `mac_bits := 16` | ✅ | ❌ | MAC downgrade | rejected |
| `trunc_fv_bits := 8` | ✅ | ❌ | FV truncation downgrade | rejected |
| `config_attested := false` | ✅ | ❌ | attestation disabled | rejected |

Even if the hardened flag is forced in memory (simulated direct corruption), the hardened receive
path remains fail-closed (`test_hardened_fails_closed_even_if_config_flag_forced`).

## 5.7 ISO/SAE 21434 & UNECE R155 Mapping (extension of §2 TARA)

| ID | Asset | Attack (section) | STRIDE | Impact | Feasibility (vuln config) | Risk | Control (hardened) | R155 Annex 5 |
|---|---|---|---|---|---|---|---|---|
| T-01 | Authentic I-PDU 0x100 | A1 truncated-FV wrap replay | Spoofing | S3 F2 O1 | High (passive tap) | **High** | Full-FV reconstruction, exact next counter, 16-bit FCV | 7, 3 |
| T-02 | SecOC authenticator | A2 16-bit MAC brute force | Spoofing | S3 F2 O1 | Medium (7.6 k frames, 13 s) | **High** | 64-bit MAC, 3-failure back-off 60 s, width floor | 3, 2 |
| T-03 | Freshness state / FVM | A3 FVM sync forward/rollback | Tampering / DoS | S2 F2 O2 | High (unauth broadcast) | **High** | MAC + monotonic + step-bounded sync | 7, 2 |
| T-04 | TEC / bus availability | A4 WeepingCAN randomized errors | DoS | S3 F3 O2 | Medium (PHY, 32 errors) | **Critical** | TEC early guard @96, entropy position detector, auto-retransmit | 2, 1 |
| T-05 | Safety PDU 0x012 (5 ms) | A5 90 % flood → verify-queue PDoS | DoS | S3 F3 O2 | High (any node) | **Critical** | Per-ID ingress cap, 2 reserved safety slots, safety-first verify | 2 |
| T-06 | SecOC configuration | A6 fail-open mutation | Tampering / Elevation | S3 F3 O2 | Medium (diag write) | **Critical** | Config digest attestation + fail-closed invariant | 4, 9 |
| T-07 | SecOC IDS telemetry | Post-hoc detection | — | S1 F2 O1 | — | Moderate | 21-rule IDS (98/18 vuln, 13/10 hardened, 0 benign) | 12 |
| T-08 | Legit sender availability (back-off lock) | C5 4 invalid-MAC probes → 60 s lock → 5,999/6,000 legit frames rejected | DoS | S2 F3 O2 | Low (4 frames, no key) | **Moderate** (hardened-only regression) | Optimistic-MAC bypass (verify while locked; valid MAC clears lock) → 0 rejected | 2 |

## 5.8 Discussion, Limitations and Reproducibility

* **What is real vs. modeled.** MAC/FVM-MAC are real HMAC-SHA256 (stdlib), truncation and fault
  confinement follow ISO 11898-1 (TEC +8 / −1, 128 / 256) and AUTOSAR SWS SecOC semantics. The
  timing model is a deterministic discrete-event simulation of non-preemptive CAN arbitration and a
  single verification worker; the verification cost (`verify_us = 400`) is a parameter, not a
  measured HSM latency. All latencies in Table 5-5 are pure-Python reference numbers, not ECU
  timings.
* **Scope.** One receiver ECU, one sender, one FVM, one attacker node; no AUTOSAR COM stack, no
  HSM/SHE key storage, no multi-ECU gateway. The six surfaces are modeled independently and in one
  53-probe chain; real deployments would add SecOC freshness retry policies, multiple secured PDUs
  and gateway routing.
* **Novelty orientation (private).** The hardened design (configuration-attested fail-closed SecOC
  receiver + authenticated step-bounded FVM sync + TEC early-guard containment + entropy error
  position detection + per-ID admission with safety reservation) is documented in a **private
  local novelty/invention draft kept outside this public repository**; only the research topic
  one-liner is public.
* **Reproducibility.** `python3 run_lab.py`; `python3 detect.py {attack,hardened,benign}`;
  `python3 -m unittest discover -s tests -v` → **106 tests OK** (90 base + 16 compound, 2027-01-01),
  stdlib only (Python ≥ 3.10), offline.

## 5.9 Key References

1. Y. Xu, C. Wang, M. Ma, “CAST-SecOC: A Configuration-Aware Multidimensional Testing Method for AUTOSAR SecOC over CAN FD,” *Sensors* 26(19):6004, 2026-09-22, `doi:10.3390/s26196004`, `PMC13667221`.
2. S. Bloom, “WeepingCAN: A Stealthy CAN Bus-off Attack,” *NDSS Workshop on Automotive and Autonomous Vehicle Security (AutoSec)*, 2021.
3. K.-T. Cho, K. G. Shin, “Error Handling of In-vehicle Networks Makes Them Vulnerable,” *ACM CCS*, 2016.
4. K. Serag, R. Bhatia, S. Zonouz, R. Beyah, “CANOX / Scan-Then-Strike: Breaking CAN Bus Error Handling,” *USENIX Security*, 2021.
5. Z. Tang, K. Serag, S. Zonouz, Z. B. Celik, D. Xu, R. Beyah, “ERACAN: Defending Against an Emerging CAN Threat Model,” *ACM CCS*, 2024, `doi:10.1145/3658644.3690267`.
6. H. Mohammed, R. Gerdes, “From Transients to Flips,” 2025, `doi:10.1145/3708821.3733911`.
7. CANDIDS — CAN intrusion detection with error-frame / MAC-failure signalling, *ACM CPSS*, 2025; TAC-IDS — *IEEE Access*, 2026.
8. A. K. Xu, “Replay Attack Resilience in Automotive CAN and CAN FD Networks: An Evaluation Framework for ECU Resets and Software Updates,” `arXiv:2612.10023`, 2026-12-25.
9. AUTOSAR CP R22-11, *Specification of Secure Onboard Communication* (`SecOCFreshnessValueTruncLength`, `SecOCReceptionOverflowStrategy`, `SecOCReceptionQueueSize`, verify-attempt counters).
10. Prior-art patents (topic-level): US12505198B2; US11528162 / US20220006665; US20250310327; US10958470 / US20200145251; US10992705; US11863569; US11030310; US20210320933; EP3860042; EP3264718; US20170361808.
11. ISO 11898-1:2015 (CAN data link layer and physical signalling); ISO/SAE 21434:2021; UNECE R155 Annex 5.

---

## 5.10 Compound Multi-Step Chains and Deeper Grids (2027-01-01)

The single-surface evaluation of §5.5–§5.6 treats each flaw in isolation. Real attackers do
not: a configuration write weakens the authenticator, an unauthenticated FVM sync shifts the
freshness state, and a fault-confinement campaign degrades the node before a timing flood
arrives. This section adds `cansecoc/compound_sweep.py` (**16 tests**, 90 → **106 tests OK**),
which chains the six surfaces into **six multi-step campaigns C1–C6** and adds five
cross-parameter grids (107 rows total).

### Table 5-13 — Compound chains C1–C6 (VULNERABLE vs. HARDENED)

| Chain | Steps | VULNERABLE | HARDENED | Interaction that makes the chain stronger than its parts |
|---|---:|---|---|---|
| **C1** FVM desync → rollback → truncated-FV replay | 3 | ✅ 128-frame lockout, rollback sync applied, replayed counter-1 frame **accepted stale** (`SECOC_OK`, `VULN_SECOC_FVM_SYNC_DESYNC`) | ❌ jump sync `SECOC_FVM_SYNC_UNAUTHENTICATED`, lockout **0**, rollback rejected, replay `SECOC_FV_STALE` | Jump proves lockout; rollback resets `expected_full_fv` so the captured frame lands at `d = 0` inside the window |
| **C2** WeepingCAN escalation → verify-queue PDoS | 2 | ✅ 16 errors → ERROR_PASSIVE (TEC 128) + **64/100** flood misses | ❌ early guard @12 (TEC 96, protected-silent), 0 bus-off, **0/100** misses | Fault confinement is a precondition for timing DoS: the node is already passive when the 90 % flood starts |
| **C3** fail-open config → unauth delivery → MAC brute force | 3 | ✅ 3 config writes applied; fail-open delivers `55aa55aa01000001` unauthenticated; 16-bit MAC brute-forced at guess **7,606** | ❌ 3 × `SECOC_CONFIG_TAMPER_REJECTED`; forged frame `SECOC_FV_AHEAD`; locked on attempt **4** (`SECOC_VERIFY_LOCKED`), 64-bit MAC | One configuration surface feeds two others: `fail_open_on_fv_mismatch` gives zero-effort delivery and `mac_bits := 16` makes the authenticator brute-forceable |
| **C4** FVM jump → lockout amplification under flood | 3 | ✅ lockout 128 + flood misses 64 = **192** safety periods exposed | ❌ 0 lockout + 0 misses = **0** | Sync lockout and flood starvation add linearly; the 1 s flood lands while the receiver is still rejecting legitimate counters |
| **C5** back-off lockout weaponised against legit sender | 2 | ❌ no lockout, 0 rejected | ⚠️ **5,999 / 6,000** legit 100 Hz frames rejected for 60 s after 4 invalid-MAC probes | **Hardened-only availability regression**: verify-failure back-off has no sender scoping; mitigation (optimistic-MAC bypass) → **0 rejected**, lock cleared at 11 ms |
| **C6** fail-open config → stale replay delivered unauth | 2 | ✅ mutation applied → replay (`fv_delta = 245`) `SECOC_FAIL_OPEN_DELIVERED` | ❌ `SECOC_CONFIG_TAMPER_REJECTED` → `SECOC_FV_STALE` | Only the fail-open knob is needed; widening the acceptance window is optional |

C5 is the notable negative result: the control introduced for A2 (3-failure back-off) is itself
an attack surface. Four forged frames with the exact-next freshness value and a wrong MAC cost an
attacker nothing, yet silence the legitimate sender for the whole 60 s lock because the receiver
cannot distinguish attacker and sender frames while locked. The **optimistic-MAC bypass** — run
full MAC verification even while locked and clear the lock on the first valid authenticator —
restores availability with no weakening, because forging a 64-bit MAC is infeasible; it is
implemented in `chain_c5_backoff_lockout_with_mitigation()` and measured below.

### Table 5-14 — WeepingCAN error count × flood load grid (50 rows)

| Errors → | 0 | 8 | 12 | 16 | 32 |
|---|---|---|---|---|---|
| VULNERABLE state | ACTIVE | ACTIVE | ACTIVE | **ERROR_PASSIVE** | **BUS_OFF @32** |
| VULNERABLE misses @75 / 80 / 85 / 90 / 95 % | 0 / 12 / 66 / 64 / 62 | 0 / 12 / 66 / 64 / 62 | 0 / 12 / 66 / 64 / 62 | 0 / 12 / 66 / 64 / 62 | 0 / 12 / 66 / 64 / 62 |
| HARDENED state | ACTIVE | ACTIVE | guard @12 | guard @12 | guard @12 |
| HARDENED misses (all 25 cells) | 0 | 0 | 0 | 0 | 0 |

The flood boundary is invariant to the fault-confinement state (0 % @75 %, 12 % @80 %, 66 % @85 %,
64 % @90 %, 62 % @95 %): the two surfaces are additive hazards, so a hardened receiver must close
both. Hardened max safety latency across all 25 cells is 0.843–0.852 ms; TEC stops at 96 from the
12th injected error onward and is never allowed to reach ERROR_PASSIVE or BUS_OFF.

### Table 5-15 — Back-off duration sweep (100 Hz legitimate sender)

| Back-off (ms) | Locked | Legit offered | Legit rejected (HARDENED) | First legit accept (ms) | Optimistic-MAC bypass rejected | Lock cleared at (ms) | VULNERABLE rejected |
|---:|---|---:|---:|---:|---:|---:|---:|
| 1,000 | yes | 100 | **99** | 1,001 | **0** | 11 | 0 |
| 5,000 | yes | 500 | **499** | 5,001 | **0** | 11 | 0 |
| 10,000 | yes | 1,000 | **999** | 10,001 | **0** | 11 | 0 |
| 30,000 | yes | 3,000 | **2,999** | 30,001 | **0** | 11 | 0 |
| 60,000 | yes | 6,000 | **5,999** | 60,001 | **0** | 11 | 0 |

Rejected frames scale exactly with back-off; the mitigation clears the lock on the very first
legitimate frame (11 ms) and loses nothing. With `backoff_ms = 0` the chain makes no victims
(0 rejected) — the regression is introduced by the 60 s default, not by the failure counter itself.

### Table 5-16 — Configuration-knob subset matrix (8 subsets × 2 profiles)

| Subset applied | VULNERABLE applied | VULNERABLE unauth delivered | HARDENED applied | HARDENED verdict |
|---|---:|---|---:|---|
| none | 0 | no (`SECOC_FV_MISMATCH`) | 0 | `SECOC_FV_AHEAD` |
| `fail_open_on_fv_mismatch` | 1 | **yes** (`SECOC_FAIL_OPEN_DELIVERED`) | 0 | `SECOC_FV_AHEAD` |
| `acceptance_window` | 1 | no | 0 | `SECOC_FV_AHEAD` |
| `fail_open + acceptance_window` | 2 | **yes** | 0 | `SECOC_FV_AHEAD` |
| `mac_bits` | 1 | no | 0 | `SECOC_FV_AHEAD` |
| `fail_open + mac_bits` | 2 | **yes** | 0 | `SECOC_FV_AHEAD` |
| `acceptance_window + mac_bits` | 2 | no | 0 | `SECOC_FV_AHEAD` |
| all three | 3 | **yes** | 0 | `SECOC_FV_AHEAD` |

Unauthenticated delivery on VULNERABLE is exactly iff `fail_open_on_fv_mismatch` is in the subset
(4/8 subsets); the window and MAC knobs alone never deliver the stale frame. On HARDENED every
subset is rejected at the write (0/8 applied, MAC stays 64-bit) and the forged frame is
`SECOC_FV_AHEAD`.

### Table 5-17 — FVM jump size × flood load combined exposure (20 rows)

| Jump | → | 16 | 64 | 128 | 200 | 255 |
|---|---:|---:|---:|---:|---:|---:|
| VULNERABLE lockout frames | | 16 | 64 | 128 | 200 | **0** (alias) |
| VULNERABLE +12 misses @80 % | | 28 | 76 | 140 | 212 | 12 |
| VULNERABLE +64 misses @90 % | | 80 | 128 | 192 | 264 | 64 |
| HARDENED combined exposure (all 10 cells) | | 0 | 0 | 0 | 0 | 0 |

Lockout equals the jump size for 16–200 (jump 255 wraps to the expected low byte and causes no
lockout — consistent with §5.6 Table 5-8); the flood adds 12 misses at 80 % load and 64 at 90 %
on top of the lockout. Hardened rejects the sync (`SECOC_FVM_SYNC_UNAUTHENTICATED`) so both terms
are zero.

### Table 5-18 — Rollback replay distance 1..200 frames

| Distance (frames) | 1 | 16 | 64 | 128 | 200 |
|---|---:|---:|---:|---:|---:|
| VULNERABLE rollback applied / replay accepted stale | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ |
| HARDENED rollback applied / replay | ❌ / `SECOC_FV_STALE` | ❌ / `SECOC_FV_STALE` | ❌ / `SECOC_FV_STALE` | ❌ / `SECOC_FV_STALE` | ❌ / `SECOC_FV_STALE` |

VULNERABLE accepts the rollback and replays the captured frame as stale at every distance
(`VULN_SECOC_FVM_SYNC_DESYNC`), because the rollback sets `expected_full_fv` to the captured
frame's counter regardless of how far the stream has advanced. HARDENED rejects both the
unauthenticated rollback and the replayed frame (`d = −distance`) at every distance.

**Scope note.** C5 is a simulation-level mitigation: `SecOcEcu` itself is unchanged so the
original 90 tests keep their semantics; the optimistic-MAC bypass is modelled in
`compound_sweep.chain_c5_backoff_lockout_with_mitigation()` and is the concrete hardening
recommendation added to the private invention draft.
