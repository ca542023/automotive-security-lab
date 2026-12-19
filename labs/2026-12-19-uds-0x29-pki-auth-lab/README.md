# UDS 0x29 Authentication (APCE) — PKI-based Diagnostic Access Control

**Lab ID:** `2026-12-19-uds-0x29-pki-auth-lab` · **Date:** 2026-12-19
**Scope:** ISO 14229-1 Service 0x29 *Authentication* (APCE mode) · UDS-on-CAN diagnostics · offline simulator
**Status:** ✅ `python3 -m unittest discover -s tests` → **114 tests, OK** · ✅ 7/7 attack PoCs succeed on intentionally vulnerable ECU profiles and are blocked by the hardened ECU

---

## 1. TL;DR

UDS **0x27 SecurityAccess** asks *"do you know the secret?"* — one leaked seed/key algorithm unlocks a whole fleet.
UDS **0x29 Authentication** (introduced in ISO 14229-1:2020 and retained in the 2026 fourth edition) asks
*"who are you, what role does your certificate carry, is it still valid and not revoked, and can you prove
you own the private key right now?"*

This lab builds a faithful, **offline** simulator of the 0x29 **APCE** (Authentication with PKI Certificate
Exchange) flow — virtual CAN bus, a test PKI with Root CA → Diagnostic CA → role-bearing tester certificates,
CRLs, an ECU state machine, and a diagnostic tester — and then breaks it on purpose in the seven ways
real ECU implementations most often get it wrong:

| # | Attack (PoC) | Vulnerable implementation flaw | Hardened ECU answer |
|---|---|---|---|
| A | UDS 0x27 seed/key **secret recovery** from one captured pair | shared-secret algorithm (legacy) | `0x11` serviceNotSupported (0x27 disabled) |
| B | **Self-signed certificate** claiming `OEM_ENGINEER` | skips chain-of-trust validation | `0x52` invalidChainOfTrust |
| C | Certificate from a **rogue CA** | skips chain-of-trust validation | `0x52` invalidChainOfTrust |
| D | **Expired** tester certificate reuse | skips validity-period check | `0x50` invalidTimePeriod |
| E | **Revoked** tester certificate reuse | skips CRL check | `0x57` invalidCertificate |
| F | **Forged proof-of-ownership** (public certificate only, no private key) | never verifies the PoO signature | `0x58` ownershipVerificationFailed |
| G | **Static challenge replay** in a new session | nonce repeats across sessions | `0x58` ownershipVerificationFailed |

A rule-based UDS intrusion detector (`uds29/detector.py`) then sits on the generated traces and raises
alerts for the trace-visible behaviour: self-signed certificates, challenge reuse, proof replay, certificate /
proof failure bursts, 0x27 seed harvesting and 0x27 brute force.

> ⚠️ **Educational / defensive use only.** Everything runs against an in-process simulator
> (`VirtualBus`). No real vehicle, ECU, diagnostic adapter or third-party system is touched, and no
> real-world OEM secret or exploit is included.

---

## 2. Background: why 0x29 exists

### 2.1 What 0x27 cannot do

| Property | 0x27 SecurityAccess | 0x29 Authentication (APCE) |
|---|---|---|
| What it proves | knowledge of a secret (seed/key algorithm) | cryptographic identity (X.509 certificate) + possession of its private key |
| Blast radius of one leak | every ECU that shares the algorithm / secret | one certificate (revocable) |
| Expiry | none | certificate validity window |
| Revocation | re-flash the fleet | CRL / revocation list |
| Per-user rights | binary "locked/unlocked" | role carried in the certificate (OEM / dealer / supplier …) |
| MITM protection | none (uni-directional) | bidirectional mode: tester also verifies the ECU |
| Replay resistance | depends on seed randomness | fresh ECU nonce + signed proof, single use |

Attack **A** in this lab shows the classic 0x27 failure concretely: the algorithm
`key = ROL32(seed, 7) XOR SECRET` is recoverable from a *single* legitimate seed/key pair seen on the bus,
after which any ECU running that algorithm opens with a freshly computed key.

### 2.2 The regulatory frame

* **UNECE R155** (CSMS) requires that vehicle manufacturers detect and respond to cyber threats over the
  lifetime of the vehicle; diagnostic authentication and access control are a core mitigation for threats
  involving the vehicle's communication channels and its update process (Annex 5).
* **ISO/SAE 21434** Clause 15 requires a Threat Analysis and Risk Assessment (TARA) per asset; Annex G
  describes attack-feasibility rating. Section 8 of this lab does a mini-TARA for the diagnostic channel.
* **ISO 14229-1:2020** added service 0x29; the **2026 fourth edition (ISO 14229-1:2026)** retains it.
  AUTOSAR Classic **DCM** implements the APCE sub-functions (0x00, 0x01, 0x02, 0x03, 0x08) and leaves ACR
  out of scope — which is why this lab models an APCE-only ECU, like most production DCM setups.

### 2.3 December 2026 context (why certificate validation bugs keep mattering)

On 2026-12-07 Google published the Android Automotive OS (AAOS) December 2026 bulletin. Among the fixes is
**CVE-2026-58922** (A-515783384, AAOS 17): a *parser asymmetry* that lets a remote attacker bypass
**mTLS** client-certificate authentication (CWE-436 interpretation conflict; CISA's Vulnrichment enrichment
scores it CVSS 3.1 **9.8**; Google rates it High; no public PoC or known exploitation at the time).
The same lesson applies to 0x29: the strength of a certificate-based protocol is exactly the strength of
the *verification logic* on the ECU — chain, validity, usage, revocation, nonce freshness and the
proof-of-ownership check all have to be enforced, fail-closed. Attacks B–G are the 0x29 equivalent of the
same "parsed but not validated" mistake.

---

## 3. Protocol reference (ISO 14229-1 Service 0x29)

### 3.1 Sub-functions (`authenticationTask`)

| Sub | Name | Mode | Lab ECU |
|---|---|---|---|
| `0x00` | deAuthenticate | both | ✅ |
| `0x01` | verifyCertificateUnidirectional | APCE | ✅ |
| `0x02` | verifyCertificateBidirectional | APCE | ✅ |
| `0x03` | proofOfOwnership | APCE | ✅ |
| `0x04` | transmitCertificate | APCE | ✅ (stores, never trusts) |
| `0x05` | requestChallengeForAuthentication | ACR | `0x12` subFunctionNotSupported |
| `0x06` | verifyProofOfOwnershipUnidirectional | ACR | `0x12` subFunctionNotSupported |
| `0x07` | verifyProofOfOwnershipBidirectional | ACR | `0x12` subFunctionNotSupported |
| `0x08` | authenticationConfiguration | both | ✅ → return `0x02` (APCE) |

Positive response SID is `0x69`, negative `7F 29 <NRC>`.
Bit 7 of the sub-function byte is `suppressPosRspMsgIndicationBit` (positive responses are suppressed,
negative responses are not).

### 3.2 Wire format used by the simulator

```
request  = 29 <task> [parameters]
response = 69 <task> <authenticationReturnParameter> [parameters]
negative = 7F 29 <NRC>

0x01 verifyCertificateUnidirectional : communicationConfiguration(u8)
                                      certificateClient   (u16 len + bytes)
                                      challengeClient     (u16 len + bytes)
0x02 verifyCertificateBidirectional  : same as 0x01 (challengeClient >= 8 bytes required in this lab)

  69 01 11 | challengeServer(tlv) | ephemeralPublicKeyServer(tlv: empty — no session key)
  69 02 11 | challengeServer(tlv) | certificateServer(tlv) | proofOfOwnershipServer(tlv) | ephemeralPublicKeyServer(tlv)

0x03 proofOfOwnership : proofOfOwnershipClient (u16 len + bytes)
                        ephemeralPublicKeyClient (u16 len + bytes)
  69 03 12 | sessionKeyInfo(tlv: empty)

0x04 transmitCertificate : certificateEvaluationId(u16) | certificateData(tlv)
  69 04 00

0x08 authenticationConfiguration : (no parameters)
  69 08 02      (authenticationReturnParameter 0x02 = APCE)

0x00 deAuthenticate : (no parameters)
  69 00 10      (0x10 = deAuthentication successful)
```

`tlv` = 2-byte big-endian length + payload. Field order mirrors the reference
`udsoncan.services.Authentication` implementation of ISO 14229-1:2020.

### 3.3 `authenticationReturnParameter` values used

| Value | Name |
|---|---|
| `0x00` | requestAccepted (used by transmitCertificate) |
| `0x02` | authenticationConfiguration: APCE |
| `0x03` / `0x04` | ACR with asymmetric / symmetric crypto (not supported in this ECU) |
| `0x10` | deAuthentication successful |
| `0x11` | certificate verified, ownership verification necessary |
| `0x12` | ownership verified, authentication complete |
| `0x13` | certificate verified |

### 3.4 Negative response codes

Standard NRCs used: `0x11` serviceNotSupported, `0x12` subFunctionNotSupported, `0x13`
incorrectMessageLengthOrInvalidFormat, `0x24` requestSequenceError, `0x31` requestOutOfRange (COCO ≠ 0x00),
`0x33` securityAccessDenied (role too low), `0x35` invalidKey (legacy 0x27), `0x36`
exceedNumberOfAttempts, `0x37` requiredTimeDelayNotExpired.

Service-0x29-specific NRCs (0x50–0x5D) — how this lab maps verification failures:

| NRC | Name | Raised when |
|---|---|---|
| `0x50` | certificateVerificationFailed — invalidTimePeriod | not-yet-valid / expired certificate (or issuer outside its window) |
| `0x51` | … invalidSignature | certificate signature does not verify under its issuer |
| `0x52` | … invalidChainOfTrust | issuer is not a pinned CA (self-signed, rogue CA) |
| `0x53` | … invalidType | end-entity certificate has CA BasicConstraints |
| `0x54` | … invalidFormat | not a parsable DER X.509 certificate |
| `0x55` | … invalidContent | missing / unknown role extension |
| `0x56` | … invalidScope | KeyUsage/EKU does not allow diagnostic authentication |
| `0x57` | … invalidCertificate | revoked (CRL), CRL missing/stale/forged (fail-closed) |
| `0x58` | ownershipVerificationFailed | PoO signature invalid |
| `0x59`–`0x5D` | challenge / access-rights / session-key / config / deAuth failures | defined by ISO, not triggered in this lab |

NRC selection for a particular failure is OEM policy; ISO lists the supported NRCs, AUTOSAR DCM also offers a
**generic NRC mode** (`DcmDspAuthenticationGeneralNRC`) so the ECU does not tell an attacker *which* check
failed. The lab implements that with `generic_cert_nrc=0x52`.

---

## 4. APCE flows in this lab

### 4.1 Unidirectional (ECU verifies the tester)

```
 Tester (holds cert + private key)                         ECU (holds trust anchors + CRLs)
   │  29 08  ── authenticationConfiguration ───────────────►│
   │  ◄──────────────────────────────────── 69 08 02 (APCE) │
   │  29 01 | COCO=00 | cert_tester | challengeClient       │
   │  ──────────────────────────────────────────────────────►│ 1. parse DER
   │                                                         │ 2. validity window (trusted time!)
   │                                                         │ 3. type / KeyUsage / EKU
   │                                                         │ 4. chain → pinned root
   │                                                         │ 5. role extension
   │                                                         │ 6. revocation (fresh CRL, fail-closed)
   │  ◄── 69 01 11 | challengeServer(16B) | (ephemeral ∅) ───│ 7. fresh CSPRNG nonce, single use, TTL 10 s
   │  29 03 | proof = Sign(privKey, POWN_MSG)                │
   │  ──────────────────────────────────────────────────────►│ 8. Verify(sig, cert.pubKey, POWN_MSG)
   │  ◄────────────────────────────── 69 03 12 | (sessionKey ∅)│ 9. grant role from the signed certificate
```

### 4.2 Bidirectional (mutual — anti-MITM / anti-spoofed ECU)

Same as above, but `29 02` carries the tester's `challengeClient` and the ECU answers with its own
certificate, its own proof-of-ownership signature over the same message, and its challenge:

```
   │  29 02 | COCO=00 | cert_tester | challengeClient(16B)   │
   │  ──────────────────────────────────────────────────────►│ verify tester cert (steps 1–6)
   │  ◄── 69 02 11 | challengeServer | cert_ecu | proof_ecu | (ephemeral ∅)
   │  tester verifies: cert_ecu chains to a pinned root (EKU uds29EcuAuth)
   │                   proof_ecu = Sign(ecuKey, POWN_MSG(challengeServer, challengeClient))
   │  29 03 | proof = Sign(testerKey, POWN_MSG(challengeServer, challengeClient))  ──►
   │  ◄────────────────────────────────────────────── 69 03 12                        │
```

If the ECU were a spoofed / relayed device, its certificate would not chain to the pinned root (or its proof
would not match the tester's fresh `challengeClient`) and the tester aborts **before** revealing its own
proof.

### 4.3 ECU state machine

```
             ┌───────────────┐  29 01/02 ok    ┌──────────────────────┐
             │ UNAUTHENTICATED│ ───────────────►│ CERTIFICATE_VERIFIED │
             └───────────────┘                 └──────────────────────┘
                     ▲                             │ 29 03 ok          │ 29 03 fail / expired /
                     │                             ▼                   │ new session / 0x10 session change
                     │                     ┌───────────────┐           │
                     └── 29 00 deAuth ─────│ AUTHENTICATED │◄──────────┘ (challenge burned)
                       or session change   └───────────────┘
```

* Changing the diagnostic session (`0x10`) **resets** the authentication level (ISO 14229).
* The challenge is valid for `challenge_ttl_s` (10 s) and is **burned** after a failed proof attempt.
* After `max_attempts` (3) verification failures the ECU locks authentication for `lockout_delay_s` (30 s):
  the offending attempt gets `0x36` exceedNumberOfAttempts, later attempts get `0x37`
  requiredTimeDelayNotExpired until the delay passes. A success resets the counter.

### 4.4 Lab PKI and certificate profile

```
AutoSecLab Root CA                (pinned, root of trust)
 ├─ AutoSecLab Diagnostic CA 1    (pinned intermediate, signs tester certs; publishes CRL)
 │    ├─ OEM Engineering Tester 01     role = OEM_ENGINEER      valid
 │    ├─ Dealer Diagnostic Tool 07     role = DEALER_TECH       valid
 │    ├─ Supplier Test Bench 42        role = SUPPLIER_TEST     valid
 │    ├─ Archived Engineering Laptop    role = OEM_ENGINEER      EXPIRED  → 0x50
 │    └─ Field Service Laptop 09        role = OEM_ENGINEER      REVOKED  → 0x57
 └─ AutoSecLab ECU Identity CA 1  (pinned intermediate, signs ECU identity certs)
      └─ BMS ECU 01                   EKU = uds29EcuAuth (no role)
      Rogue Diagnostics CA         (NOT pinned — attacker CA)        → 0x52
```

| Item | Value |
|---|---|
| Keys / signatures | ECDSA P-256, SHA-256 (`cryptography`) |
| Role extension | OID `1.3.6.1.4.1.55555.1.1`, lab encoding: raw UTF-8 role string (signed by the CA as part of the certificate — never read the role from the CN!) |
| Tester EKU | OID `1.3.6.1.4.1.55555.2.1` (`id-kp-uds29Auth`) |
| ECU EKU | OID `1.3.6.1.4.1.55555.2.2` (`id-kp-uds29EcuAuth`) |
| KeyUsage | leaf: `digitalSignature`; CAs: `keyCertSign`, `crlSign` |
| Revocation | X.509 **CRL** signed by the issuing intermediate (and root); a missing/stale/forged CRL fails closed with `0x57` |
| Proof-of-ownership message | `POWN_CONTEXT (b"UDS29-APCE-POWN-v1") || tlv(challengeServer) || tlv(challengeClient)` — ISO leaves the PoO algorithm OEM-specific; both directions sign the same message so both nonces are bound |

### 4.5 Access-control demo (role → rights)

| Operation | Minimum role |
|---|---|
| `0x22 ReadDataByIdentifier` | unauthenticated |
| extended session `0x10 0x03` | unauthenticated |
| programming session `0x10 0x02` | `DEALER_TECH` (1) |
| `0x31 RoutineControl` | `DEALER_TECH` |
| `0x2E WriteDataByIdentifier` | `SUPPLIER_TEST` (2) |
| `0x34 RequestDownload` (flash) | `OEM_ENGINEER` (3) |
| `0x27 SecurityAccess` | **disabled** → `0x11` serviceNotSupported |

Lower role → `0x33` securityAccessDenied. (Role ordering is lab policy; real OEMs map roles to individual
services/DIDs in the DCM configuration.)

---

## 5. Attacks in detail

Each attack runs against a **fresh ECU whose `VulnerabilityProfile` flips exactly one check** — so a test can
prove the attack succeeds *only* because of that flaw — and then against the hardened ECU.

### A. Legacy 0x27: shared-secret recovery (`legacy-0x27`)
1. A normal diagnostic session is recorded: `27 01` → seed, `27 02 <key>` → `67 02`.
2. The attacker recovers `SECRET = ROL32(seed, 7) XOR key` from that one pair.
3. ECU power cycle → new seed → attacker computes the key with the recovered secret → `67 02` → writes
   protected DID `0xC000`.
*Root cause:* seed/key algorithms are shared secrets. *Hardening:* disable 0x27, use 0x29 (hardened ECU
answers `7F 27 11`).

### B. Self-signed certificate with elevated role (`self-signed`)
Attacker mints `CN=OEM Engineering Tester 01`, role extension `OEM_ENGINEER`, self-signed, and runs the
normal APCE flow (they own the key, so the proof-of-ownership is genuinely valid). A vulnerable ECU with
`skip_chain_of_trust=True` trusts it → role `OEM_ENGINEER` → `0x34 RequestDownload` accepted. Hardened ECU:
`0x52`.

### C. Rogue-CA certificate (`rogue-ca`)
Same, but the leaf is issued by "Rogue Diagnostics CA", a CA the ECU never pinned. `skip_chain_of_trust`
accepts it; hardened → `0x52`. (A CA *name* is not trust — the anchored public key / certificate is.)

### D. Expired certificate reuse (`expired-cert`)
An old engineering laptop's certificate (expired 10 days ago) but its key still exists on a decommissioned
machine. `skip_validity_check=True` → accepted → OEM rights. Hardened → `0x50`. Note: the ECU needs a
trusted time source for this check; without one the standard's answer is also `0x50`
(certificateVerificationFailed – invalidTimePeriod).

### E. Revoked certificate reuse (`revoked-cert`)
A certificate listed in the Diagnostic CA's CRL (compromised / lost laptop). `skip_revocation_check=True` →
accepted. Hardened → `0x57` (fail-closed: missing, stale or forged CRL also gives `0x57`).

### F. Proof-of-ownership not verified (`forged-proof`)
The attacker only has a legitimate tester's **public certificate** (captured from the bus). The certificate
is valid, so `29 01` succeeds and the ECU issues a challenge — then the attacker sends 64 random bytes as
"proof" without owning the private key. `skip_ownership_verification=True` → `69 03 12` → authenticated as
the certificate's role (`OEM_ENGINEER`) → download accepted. Hardened → `0x58`.

### G. Static challenge replay (`nonce-replay`)
1. A legitimate tester authenticates once; the attacker records `29 01` (certificate, challengeClient) and
   `29 03` (proof).
2. ECU power cycle (= new diagnostic session, volatile state lost).
3. Attacker replays both messages. On the vulnerable ECU (`static_challenge=True` — the "nonce" is the same
   every session) the ECU issues the same challenge, the captured proof verifies against the certificate's
   public key, and authentication succeeds without the private key. Hardened ECU issues a fresh 16-byte
   CSPRNG nonce (and refuses to re-issue a previously used one) → replayed proof fails with `0x58`.

---

## 6. Defence checklist (lessons for implementation & review)

| # | Control | Attacks closed |
|---|---|---|
| 1 | Verify the chain to **pinned trust anchors** (root + intermediates in the ECU trust store); never trust a CA because its *name* matches, never accept a client-supplied root | B, C |
| 2 | Check the validity window against a **trusted time** (secure time source / monotonic clock); decide and document behaviour when no trusted time exists | D |
| 3 | Bind **KeyUsage (digitalSignature)**, **EKU (uds29Auth)** and BasicConstraints (CA must not authenticate as a tester) | B, D–G (scope abuse) |
| 4 | Read the **role from the signed certificate extension** — never from CN/subject text, never from a request parameter | B, C |
| 5 | Check **revocation** (CRL) with a signature-verified, fresh CRL; **fail closed** if CRL is missing, stale or unverifiable; refresh via secure OTA | E |
| 6 | Actually **verify the proof-of-ownership signature** over a domain-separated message; reject zero-length/empty proofs; reject on verify-not-ok | F |
| 7 | Use a **fresh CSPRNG nonce** (≥16 bytes) per attempt, never reuse across sessions/power cycles; store/compare with care | G |
| 8 | **Single use** + short TTL for the challenge; burn it after success *and* after failure; sequence enforcement (`0x24`) | F, G |
| 9 | Bind **both nonces** (server + client) in the PoO message; support **bidirectional APCE** on the tester so the tester verifies the ECU too (anti-MITM) | G, fake ECU |
| 10 | Rate limiting: attempt counter → `0x36`, delay → `0x37`; reset counter only on success | brute force |
| 11 | Consider **generic NRC mode** to avoid leaking which check failed (oracle hardening) | info disclosure |
| 12 | **Reset authentication state on session change / power cycle / deAuthenticate**; keep lockout counters non-volatile or fail safe | state confusion |
| 13 | **Disable legacy 0x27** (return `0x11`) once 0x29 is in place; don't leave a downgrade path | A |
| 14 | Log authentication events (certificate subject/serial, role, result NRC) and ship to the vehicle IDS / SOC | all |
| 15 | Optional: APCE with COCO ≠ 0x00 to derive a **session key** for `0x84 SecuredDataTransmission` for the rest of the session (this lab answers `0x31` for COCO ≠ 0, like AUTOSAR DCM) | eavesdrop / injection |

---

## 7. Detection — rules in `uds29/detector.py`

| Rule | Severity | Trigger |
|---|---|---|
| `UDS27_SEED_HARVEST` | MEDIUM | ≥ 10 `27 01` requestSeed within 10 s |
| `UDS27_BRUTE_FORCE` | HIGH | ≥ 5 `7F 27 35` invalidKey replies within 60 s |
| `UDS29_CERT_FAILURE_BURST` | HIGH | ≥ 3 `7F 29 50..57` within 60 s |
| `UDS29_POWN_FAILURE_BURST` | HIGH | ≥ 2 `7F 29 58` within 60 s |
| `UDS29_SELF_SIGNED_CERT` | HIGH | a `29 01/02` request carries an X.509 certificate with `issuer == subject` |
| `UDS29_CHALLENGE_REUSE` | HIGH | the same `challengeServer` appears in two authentication responses |
| `UDS29_POWN_REPLAY` | HIGH | byte-identical `proofOfOwnership` presented in two requests |

Thresholds live in `DetectorConfig`. Detection demo trace (`python3 run_lab.py --scenario detect`) yields
7 alerts; a clean unidirectional/bidirectional legitimate session yields 0.

The detector works on the lab's trace format (`time_s can_id uds_hex`, one record = one UDS message). On a
real bus you would first reassemble ISO-TP (single/multi-frame) per arbitration ID, and pin the certificate
parser to the same strict rules as the ECU.

---

## 8. Mini-TARA (ISO/SAE 21434 perspective)

**Asset:** diagnostic authentication state of the ECU and the protected services behind it (DID `0xC000`,
`0x34` download, programming session). **Damage scenarios (impact):** S3 (disabling/damaging a safety
function possible via calibration write), F3 (loss of diagnostic/update function), O2–O3, P1–P2. **Attack
path / feasibility (ISO/SAE 21434 Annex G qualitative):**

| Attack path | Elapsed time | Expertise | Knowledge | Opportunity | Equipment | Feasibility | Risk (impact × feasibility) |
|---|---|---|---|---|---|---|---|
| A. 0x27 algorithm recovery from bus capture | < 1 day | Proficient | public/reverse | Window of opportunity | Standard | **High** (no flaw in the vehicle — inherent to 0x27) | Medium–High → migrate to 0x29 |
| B. Self-signed cert (ECU skips chain) | < 1 day | Proficient | restricted | Window of opportunity | Standard | High *only if* flawed → **Low** with controls 1/3/4 | treated by control 1 |
| C. Rogue CA cert | < 1 day | Proficient | restricted | Window of opportunity | Standard | same as B | treated by control 1 |
| D. Expired cert reuse | < 1 hour | Basic | restricted (old laptop) | Window of opportunity | Standard | Low→Medium, **High if no validity check** | control 2 |
| E. Revoked cert reuse | < 1 hour | Basic | restricted (stolen tool) | Window of opportunity | Standard | High if no CRL check | control 5 |
| F. Forged PoO with public cert | minutes | Skilled | restricted (bus capture) | Window of opportunity | Standard | **High if proof not verified** | control 6 |
| G. Replay with static challenge | minutes | Skilled | restricted (bus capture) | Window of opportunity | Standard | High if nonce reused | controls 7–9 |

**Threat treatment → requirements** (traceability): each row maps to a control in §6 (e.g. "the ECU shall
reject certificates whose chain does not terminate at a provisioned anchor with NRC 0x52" → verification
test `test_self_signed_certificate_nrc`). **UNECE R155 Annex 5 link:** threats involving the vehicle's
communication channels (diagnostic access), the update process (0x34 download), and the mitigations
"authentication / access control" and "secure update"; monitoring requirement → the §7 detector + event
logging (control 14).

---

## 9. Lab structure

```
2026-12-19-uds-0x29-pki-auth-lab/
├── README.md                     ← this file
├── requirements.txt              ← cryptography>=42
├── run_lab.py                    ← end-to-end demo: certs → happy path → attacks → detection
├── detect.py                     ← CLI: python3 detect.py <trace.log> [--json] [--fail-on-high]
├── uds29/
│   ├── constants.py              ← SID, AuthTask, AuthReturn, NRC, Role, OIDs, POWN context
│   ├── codec.py                  ← UDS wire format: builders, parsers, TLV, pown_message()
│   ├── transport.py              ← VirtualBus (0x7E0/0x7E8), Clock, trace save/load
│   ├── pki.py                    ← test PKI: issue CA/leaf, CRL, verify_certificate() → NRC
│   ├── lab_pki.py                ← builds the standard lab PKI (5 tester certs, ECU cert, CRLs)
│   ├── ecu.py                    ← UDS29ECU state machine + VulnerabilityProfile (6 flaw switches)
│   ├── tester.py                 ← APCEAuthenticationTester (unidirectional / bidirectional client)
│   ├── attacks.py                ← 7 attack PoCs + ATTACK_CASES registry
│   ├── legacy_0x27.py            ← toy 0x27 seed/key ECU for Attack A
│   └── detector.py               ← 7-rule UDS intrusion detector over the trace
└── tests/
    ├── test_codec.py             ← wire-format / parser round trips (26 tests)
    ├── test_pki.py               ← every certificate failure → NRC mapping (25 tests)
    ├── test_ecu_apce.py          ← APCE flows, access rights, NRCs, lockout, hardening (38 tests)
    ├── test_attacks.py           ← each attack: vulnerable profile succeeds, hardened blocks (8 tests)
    └── test_detector.py          ← rule thresholds, attack traces, trace I/O, CLI (17 tests)
```

## 10. How to run

```bash
cd labs/2026-12-19-uds-0x29-pki-auth-lab
python3 -m pip install -r requirements.txt      # cryptography (tested with 50.0.2)

python3 run_lab.py                             # everything
python3 run_lab.py --scenario certs            # lab PKI overview
python3 run_lab.py --scenario happy            # unidirectional + bidirectional APCE + access control
python3 run_lab.py --scenario attacks --verbose
python3 run_lab.py --scenario detect

python3 -m unittest discover -s tests -v       # 114 tests
```

Observed results (Python 3.12, cryptography 50.0.2):

```
Ran 114 tests in 0.06s
OK

7/7 attacks succeed against the vulnerable profile and are blocked by the hardened ECU.

trace: 120 UDS messages -> 7 alert(s)
  UDS29_SELF_SIGNED_CERT, UDS29_POWN_REPLAY, UDS29_CHALLENGE_REUSE,
  UDS29_CERT_FAILURE_BURST, UDS29_POWN_FAILURE_BURST,
  UDS27_SEED_HARVEST, UDS27_BRUTE_FORCE
```

### Test matrix

| Suite | What it proves |
|---|---|
| `test_codec.py` | exact request/response byte layout for every APCE sub-function; truncation/trailing-byte rejection; PoO message binds both nonces |
| `test_pki.py` | valid chains accepted; expiry→0x50, tampered sig→0x51, self-signed/rogue CA→0x52, CA-as-leaf→0x53, garbage→0x54, no role→0x55, EKU/KeyUsage→0x56, revoked/missing CRL/stale CRL/forged CRL→0x57; the four `check_*` switches behave as the vulnerable profiles expect |
| `test_ecu_apce.py` | happy paths (uni + bidir), bidirectional rejects untrusted ECU cert / bad ECU proof, role→rights matrix, session change resets auth, 0x24 sequence errors, 0x12/0x13/0x31, bad proof burns the challenge, challenge expiry, replay fails with fresh challenge, all cert NRCs through the ECU, lockout (0x36→0x37→recovery), generic NRC mode, suppress bit, transmitCertificate stores but never trusts, 0x27 disabled |
| `test_attacks.py` | every attack succeeds on its vulnerable profile and is blocked with the expected NRC on the hardened ECU; the hardened ECU's DID stays untouched; a profile only skips its own check |
| `test_detector.py` | thresholds, sliding windows, cooldown, attack-trace alerts, hardened replay flags only proof replay (not challenge reuse), clean session → 0 alerts, trace round-trip, CLI `--json` / `--fail-on-high` exit codes |

---

## 11. What is simplified (honest limitations)

* **Transport:** one `BusRecord` = one complete UDS message. No ISO-TP framing/segmentation, no CAN-FD.
* **PoO algorithm:** ISO 14229-1 leaves it OEM-specific. This lab signs
  `POWN_CONTEXT || tlv(challengeServer) || tlv(challengeClient)` with ECDSA P-256/SHA-256.
  Real OEMs may add session-key derivation (COCO ≠ 0x00) and `0x84 SecuredDataTransmission` — out of scope.
* **Role encoding:** raw UTF-8 string inside a private-extension OID (documented lab profile), not an ASN.1
  `UTF8String` and not an OEM certificate template.
* **Time:** the ECU uses the test clock; trusted time provisioning (e.g. SHE/HSM-backed time) is only
  discussed (control 2).
* **Revocation:** CRL delivered in the trust store; real vehicles need an authenticated OTA channel to
  refresh it.
* **ACR (0x05–0x07):** not implemented (replies 0x12) — matching AUTOSAR DCM's APCE-only scope.
* The “legacy 0x27” ECU is a toy algorithm to make the recovery math visible; it is not an actual OEM algorithm.

## 12. References

* ISO 14229-1:2020 / ISO 14229-1:2026 (4th edition, 2026-06) — Road Vehicles — UDS — Part 1: Application layer, service 0x29 Authentication (preview: ANSI webstore `preview_ISO+14229-1-2026.pdf`).
* AUTOSAR CP SWS Diagnostic Communication Manager R20-11, §7.6.2.10 "Service 0x29 – Authentication" (APCE-only DCM: sub-functions 0x00/0x01/0x02/0x03/0x08; COCO must be 0x00 → NRC 0x31).
* `udsoncan` 1.26 `services/Authentication.py` — reference field ordering and return parameters used in §3.2.
* diadrom, "UDS 0x29 authentication and ISO 21434: securing diagnostics" (2026-06-28) — sub-function overview.
* Floating ECU, "UDS 0x29 Authentication" — NRC summary (0x50–0x58).
* piembsystech, "UDS 0x29 Authentication Service" — APCE vs ACR, role metadata.
* Android Open Source Project, "Android Automotive OS Update Bulletin — December 2026" (published 2026-12-07) and CVE-2026-58922 (A-515783384): mTLS parser-asymmetry bypass in AAOS 17 (CWE-436, CVSS 3.1 9.8 enrichment by CISA Vulnrichment) — context for §2.3.
* UNECE Regulation No. 155 (Cyber Security Management System) Annex 5; ISO/SAE 21434:2021 Clause 15 & Annex G.

---

*Lab created 2026-12-19 for the `automotive-security-lab` daily series. Offline simulator only — no real
vehicle or third-party system is targeted.*
