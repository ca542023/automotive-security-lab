"""Constants for the PQC Digital Key (CCC Digital Key 3.x/4.x · BLE/UWB) lab.

All primitive sizes come from the published NIST standards:

* FIPS 203 (ML-KEM) — Table 2/3: public key, decapsulation key, ciphertext, shared secret.
* FIPS 204 (ML-DSA) — Table 1: public key, signing key, signature.

BLE numbers follow the Bluetooth Core Specification:
* ATT MTU range 23..517 bytes; ATT PDU header 3 bytes (opcode + handle), so a
  notification/write carries ``att_mtu - 3`` bytes of attribute value.
* Data Length Extension (DLE, Bluetooth 4.2+) allows up to 251 bytes of LL payload.
* Connection intervals 7.5 ms .. 4 s (we model the typical 7.5 / 15 / 30 ms bands used
  by Phone-as-a-Key connections, cf. NCC Group 2022: "typical connection intervals in
  proximity authentication systems are 30 ms or longer").
* LE 1M / 2M PHY line rates.

UWB numbers follow IEEE 802.15.4z HRP UWB / FiRa / CCC Digital Key 3.0:
* STS field = 4,096 BPSK pulses, 62.4 MHz PRF, ~2 ns pulses (Leu et al., USENIX Sec 2022;
  Joo et al., CCS 2023).
* Speed of light 299,792,458 m/s → 1 ns of time-of-flight ≈ 0.2998 m one way.
* CCC Digital Key 3.0/4.0: BLE is the control plane (discovery, connection, authentication)
  and UWB is the measurement plane (time-of-flight based secure ranging).

The hand-rolled message encodings and the UWB/STS digest construction are *lab
structural models* — they follow the published sizes and the FiRa dynamic-STS model
(STS index + AES-like PRG per slot), not byte-exact CCC specification APDUs.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# NIST FIPS 203 / 204 primitive sizes (bytes)
# ---------------------------------------------------------------------------

MLKEM_SIZES: dict[str, dict[str, int]] = {
    "ML-KEM-512": {"ek": 800, "dk": 1632, "ct": 768, "ss": 32},
    "ML-KEM-768": {"ek": 1184, "dk": 2400, "ct": 1088, "ss": 32},
    "ML-KEM-1024": {"ek": 1568, "dk": 3168, "ct": 1568, "ss": 32},
}

MLDSA_SIZES: dict[str, dict[str, int]] = {
    "ML-DSA-44": {"pk": 1312, "sk": 2560, "sig": 2420},
    "ML-DSA-65": {"pk": 1952, "sk": 4032, "sig": 3309},
    "ML-DSA-87": {"pk": 2592, "sk": 4896, "sig": 4627},
}

ECDH_P256_PUB_BYTES = 65       # 0x04 || X(32) || Y(32) uncompressed
ECDH_P256_SHARED_BYTES = 32
ECDSA_P256_SIG_RAW = 64        # r || s
SHA256_BYTES = 32
AES_KEY_BYTES = 16
NONCE_BYTES = 16
SESSION_ID_BYTES = 8
CHALLENGE_BYTES = 16
STS_INDEX_BYTES = 4
CERT_REF_BYTES = 12            # key_id(4) || cert_hash prefix(8): provisioned-key reference

# ---------------------------------------------------------------------------
# BLE transport model
# ---------------------------------------------------------------------------

ATT_HEADER_BYTES = 3           # ATT opcode (1) + attribute handle (2)
CHUNK_HEADER_BYTES = 4         # lab GATT fragmentation header: seq(u16) | flags(u16)
LL_MAX_PAYLOAD = 251           # DLE max LL data payload (Bluetooth 4.2+)
LL_OVERHEAD_BYTES = 10         # lab model: preamble + access address + header + MIC + CRC
PHY_1M_BPS = 1_000_000
PHY_2M_BPS = 2_000_000
DEFAULT_PACKETS_PER_EVENT = 4  # LL packets the scheduler drains per connection event

ATT_MTU_MIN = 23               # BLE minimum ATT MTU
ATT_MTU_SMP_MIN = 65           # minimum MTU when SMP (LESC) is enabled
ATT_MTU_IOS_MAX = 185
ATT_MTU_DLE_TYPICAL = 247      # 251 B LL payload - 4 B L2CAP header
ATT_MTU_MAX = 517

# Typical ATT MTU sizes exercised by the MTU sweep + latency benchmark
MTU_SWEEP = (23, 65, 185, 247, 517)
CONN_INTERVAL_SWEEP_MS = (7.5, 15.0, 30.0)
DEFAULT_CONN_INTERVAL_MS = 15.0
DEFAULT_MTU = ATT_MTU_DLE_TYPICAL
UNLOCK_DEADLINE_MS = 3000.0    # user-perceived passive-entry latency budget

# Hardened transport bounds
MAX_ARTIFACT_BYTES = 4096      # large enough for any single hybrid KEX/auth message
MAX_FRAGMENTS_PER_CONNECTION = 256
MIN_ATT_MTU_FOR_HYBRID = 185   # hardened vehicle requests MITM upgrade if lower

# ---------------------------------------------------------------------------
# UWB secure ranging model (IEEE 802.15.4z HRP / FiRa dynamic STS)
# ---------------------------------------------------------------------------

STS_BITS = 4096
STS_BYTES = STS_BITS // 8
UWB_PULSE_NS = 2.0             # ~2 ns BPSK pulse
SPEED_OF_LIGHT_M_PER_S = 299_792_458.0
NS_PER_METER = 1e9 / SPEED_OF_LIGHT_M_PER_S  # 3.3356 ns per metre (one way)

UWB_ROUNDS_PER_MEASUREMENT = 20
UWB_ROUND_INTERVAL_MS = 5.0    # 200 Hz round cadence (lab model)
UWB_STS_PRF_MHZ = 62.4

# Benign channel model
UWB_BENIGN_NOISE_NS = 0.45     # ~0.13 m one-way jitter per round
UWB_BENIGN_SUBTEMPLATE_CORR = 0.97
UWB_BENIGN_SYNC_DIVERGENCE_NS = 0.15

# Attack (selective overshadowing / Ghost Peak / ED-LC) model
UWB_ATTACK_SUBTEMPLATE_CORR = 0.55
UWB_ATTACK_ADVANCE_TOLERANCE_NS = 2.0

# Hardened UWB anti-spoof bounds
UWB_MIN_STS_SUBTEMPLATE_CORR = 0.85
UWB_MAX_TOF_SYNC_DIVERGENCE_NS = 4.0
UWB_MAX_ROUND_SPREAD_M = 0.6
UWB_MAX_ANOMALOUS_ROUNDS = 0

# CCC Digital Key proximity thresholds (lab values)
UNLOCK_MAX_DISTANCE_M = 1.5
START_MAX_DISTANCE_M = 0.8

# ---------------------------------------------------------------------------
# Digital key / CCC Digital Key 4.0 key model
# ---------------------------------------------------------------------------

SUITE_CLASSICAL = 0x01        # ECDH P-256 + ECDSA P-256
SUITE_HYBRID = 0x02           # ECDH P-256 + ML-KEM-768  ·  ECDSA P-256 + ML-DSA-44
SUITE_BOTH = SUITE_CLASSICAL | SUITE_HYBRID
SUITE_NAMES = {SUITE_CLASSICAL: "CLASSICAL", SUITE_HYBRID: "HYBRID"}

ROLE_OWNER = "OWNER"
ROLE_FRIEND = "FRIEND"
ROLE_VALET = "VALET"
ROLE_SERVER = "SERVER"         # CCC Digital Key 4.0 server-based owner device (fleet/rental)

PERM_UNLOCK = 0x01
PERM_START = 0x02
PERM_TRUNK = 0x04
PERM_ALL = PERM_UNLOCK | PERM_START | PERM_TRUNK
PERM_NAMES = {PERM_UNLOCK: "UNLOCK", PERM_START: "START", PERM_TRUNK: "TRUNK"}

MAX_DELEGATION_DEPTH_HARDENED = 1   # owner -> friend; friend re-share is rejected
MAX_DELEGATION_DEPTH_VULNERABLE = 3

DOMAIN_TRANSCRIPT = b"CCC-DKEY-TRANSCRIPT-v1"
DOMAIN_SESSION_KEY = b"CCC-DKEY-HYBRID-v1"
DOMAIN_AUTH = b"CCC-DKEY-AUTH-v1"
DOMAIN_STS = b"CCC-DKEY-URSK-STS-v1"
DOMAIN_STS_STATIC = b"CCC-DKEY-STATIC-STS-v1"
DOMAIN_BLE_MAC = b"CCC-DKEY-BLE-MAC-v1"

# ---------------------------------------------------------------------------
# Denial / decision reason codes
# ---------------------------------------------------------------------------

REASON_OK = "OK"
REASON_SUITE_DOWNGRADE = "SUITE_DOWNGRADE_REJECTED"
REASON_ARTIFACT_OVERSIZE = "ARTIFACT_OVERSIZE"
REASON_FRAGMENT_DUPLICATE = "FRAGMENT_DUPLICATE"
REASON_FRAGMENT_FLOOD = "FRAGMENT_FLOOD"
REASON_MTU_TOO_SMALL = "ATT_MTU_TOO_SMALL_FOR_HYBRID"
REASON_HANDSHAKE_TIMEOUT = "HANDSHAKE_TIMEOUT"
REASON_KEY_UNKNOWN = "KEY_UNKNOWN"
REASON_KEY_VIN_MISMATCH = "KEY_VIN_MISMATCH"
REASON_KEY_REVOKED = "KEY_REVOKED"
REASON_KEY_EXPIRED = "KEY_EXPIRED"
REASON_KEY_NOT_YET_VALID = "KEY_NOT_YET_VALID"
REASON_DELEGATION_DEPTH = "DELEGATION_DEPTH_EXCEEDED"
REASON_PERMISSION = "PERMISSION_DENIED"
REASON_SIGNATURE = "SIGNATURE_INVALID"
REASON_LEG_CLASSICAL_ONLY = "HYBRID_LEG_MISSING"
REASON_TRANSCRIPT_BINDING = "TRANSCRIPT_BINDING_FAILED"
REASON_TRANSCRIPT_MISMATCH = "TRANSCRIPT_HASH_MISMATCH"
REASON_STS_INDEX_ROLLBACK = "STS_INDEX_ROLLBACK"
REASON_STS_DIGEST_MISMATCH = "STS_DIGEST_MISMATCH"
REASON_UWB_SUBTEMPLATE = "UWB_STS_SUBTEMPLATE_MISMATCH"
REASON_UWB_SYNC_DIV = "UWB_TOF_SYNC_DIVERGENCE"
REASON_UWB_SPREAD = "UWB_ROUND_SPREAD"
REASON_UWB_DISTANCE = "UWB_DISTANCE_EXCEEDED"
REASON_BLE_MAC = "BLE_UWB_START_MAC_INVALID"

# ---------------------------------------------------------------------------
# IDS rule identifiers (16 rules)
# ---------------------------------------------------------------------------

RULES: tuple[str, ...] = (
    "DKEY_SUITE_DOWNGRADE",
    "DKEY_CLASSICAL_SUITE_ACCEPTED",
    "DKEY_BLE_ARTIFACT_OVERSIZE",
    "DKEY_BLE_FRAGMENT_DUPLICATE",
    "DKEY_BLE_FRAGMENT_FLOOD",
    "DKEY_BLE_HANDSHAKE_TIMEOUT",
    "DKEY_KEY_REVOKED_USE",
    "DKEY_REVOCATION_EPOCH_STALE",
    "DKEY_DELEGATION_DEPTH_EXCEEDED",
    "DKEY_AUTH_TRANSCRIPT_UNBOUND",
    "DKEY_TRANSCRIPT_HASH_MISMATCH",
    "DKEY_UWB_TOF_ADVANCE",
    "DKEY_UWB_STS_SUBTEMPLATE_MISMATCH",
    "DKEY_UWB_TOF_SYNC_DIVERGENCE",
    "DKEY_UWB_DISTANCE_SPREAD",
    "DKEY_STS_INDEX_REPLAY_OR_DIGEST_MISMATCH",
)
