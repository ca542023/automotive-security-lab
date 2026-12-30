"""Constants for the CAN-FD / AUTOSAR SecOC configuration-aware & error-handling red-team lab.

Grounded in:
  * CAST-SecOC (Xu et al., Sensors 2026, PMC13667221) — configuration-aware multidimensional
    testing over CAN-FD.
  * WeepingCAN (Bloom, NDSS AutoSec 2021) — stealthy recessive-bit bus-off with disabled
    auto-retransmit and randomized error bit position.
  * CANOX / Scan-Then-Strike (Serag et al., USENIX Security 2021).
  * Cho & Shin (ACM CCS 2016) — original bus-off fault-confinement attack.
  * ERACAN (Tang et al., ACM CCS 2024) — defending against enhanced CAN error-handling threats.
  * From Transients to Flips (Mohammed & Gerdes, 2025, doi:10.1145/3708821.3733911).
  * CANDIDS (ACM CPSS 2025) & TAC-IDS (IEEE Access 2026).
"""

from __future__ import annotations

LAB_DATE = "2026-12-30"
LAB_SLUG = "2026-12-30-can-fd-secoc-error-handling-redteam"

# --- Vulnerability identifiers (one per modeled attack surface) -------------
VULN_SECOC_TRUNC_FV_REPLAY = "VULN_SECOC_TRUNC_FV_REPLAY"            # A1
VULN_SECOC_MAC_TRUNC_BRUTEFORCE = "VULN_SECOC_MAC_TRUNC_BRUTEFORCE"  # A2
VULN_SECOC_FVM_SYNC_DESYNC = "VULN_SECOC_FVM_SYNC_DESYNC"            # A3
VULN_CAN_WEEPING_BUSOFF = "VULN_CAN_WEEPING_BUSOFF"                  # A4
VULN_SECOC_TIMING_PDOS = "VULN_SECOC_TIMING_PDOS"                    # A5
VULN_SECOC_FAILOPEN_CONFIG = "VULN_SECOC_FAILOPEN_CONFIG"            # A6

ALL_VULNS = (
    VULN_SECOC_TRUNC_FV_REPLAY,
    VULN_SECOC_MAC_TRUNC_BRUTEFORCE,
    VULN_SECOC_FVM_SYNC_DESYNC,
    VULN_CAN_WEEPING_BUSOFF,
    VULN_SECOC_TIMING_PDOS,
    VULN_SECOC_FAILOPEN_CONFIG,
)

VULN_SHORT = {
    VULN_SECOC_TRUNC_FV_REPLAY: "A1",
    VULN_SECOC_MAC_TRUNC_BRUTEFORCE: "A2",
    VULN_SECOC_FVM_SYNC_DESYNC: "A3",
    VULN_CAN_WEEPING_BUSOFF: "A4",
    VULN_SECOC_TIMING_PDOS: "A5",
    VULN_SECOC_FAILOPEN_CONFIG: "A6",
}

# --- CAN-FD bus timing -------------------------------------------------------
ARB_BITRATE_BPS = 500_000          # nominal (arbitration) phase
DATA_BITRATE_BPS = 2_000_000       # CAN-FD data phase (BRS = 1)
STUFF_FACTOR = 1.05                # ~5 % dynamic bit-stuffing overhead on data phase
IFS_BITS = 3                       # interframe space (nominal rate)


def frame_bits_arbitration(extended_id: bool = False) -> int:
    """SOF + ID + RRS + IDE + FDF + res + BRS + DLC(4) + IFS(3)."""
    id_bits = 32 if extended_id else 11
    return 1 + id_bits + 1 + 1 + 1 + 1 + 1 + 4 + IFS_BITS


# --- SecOC configuration -----------------------------------------------------
FULL_FV_BITS = 48                  # 16-bit upper (trip/reset) + 16-bit message counter
UPPER_FV_BITS = 16
MSG_COUNTER_BITS = 16

# Vulnerable configuration (configuration-aware attack surface)
DEFAULT_TRUNC_FV_BITS_VULN = 8
DEFAULT_MAC_BITS_VULN = 16
DEFAULT_ACCEPTANCE_WINDOW_VULN = 3      # forward window in truncated-FV counts (1..W)
DEFAULT_QUEUE_CAPACITY_VULN = 8
DEFAULT_FLOOD_LOAD_VULN = 0.90

# Hardened configuration
DEFAULT_TRUNC_FV_BITS_HARDENED = 16
DEFAULT_MAC_BITS_HARDENED = 64
MIN_TRUNC_FV_BITS_HARDENED = 16
MIN_MAC_BITS_HARDENED = 64
MAX_FV_SKIP_HARDENED = 0                # strict next counter (no silent gaps)
VERIFY_FAILURE_LIMIT_HARDENED = 3
VERIFY_BACKOFF_MS_HARDENED = 60_000.0
FVM_SYNC_MAX_STEP_HARDENED = 1          # upper-FV may advance at most 1 per sync
RESERVED_SAFETY_SLOTS_HARDENED = 2
FLOOD_ID_RATE_CAP_FPS_HARDENED = 300.0  # per-ID admission cap at the receiver gateway

# --- SecOC verification cost / timing DoS (A5) -------------------------------
VERIFY_US_DEFAULT = 400.0               # software SecOC verification per frame
SAFETY_FRAME_ID = 0x012
FLOOD_FRAME_ID = 0x001                  # highest-priority attacker flood ID
SAFETY_FRAME_PAYLOAD_LEN = 16
FLOOD_FRAME_PAYLOAD_LEN = 64
SAFETY_PERIOD_MS = 10.0                 # 100 Hz safety PDU
SAFETY_DEADLINE_MS = 5.0
TIMING_DURATION_MS = 1_000.0            # 1 s campaign = 100 safety frames

# --- CAN error-handling / fault confinement (A4) ------------------------------
TEC_ERROR_PENALTY = 8                   # transmitter detects bit error → TEC += 8
TEC_SUCCESS_DECREMENT = 1               # successful transmit → TEC -= 1
TEC_ERROR_PASSIVE = 128
TEC_BUS_OFF = 256
TEC_EARLY_GUARD_THRESHOLD = 96          # hardened proactive containment threshold
WEEPING_FRAME_ID = 0x0A0                # victim ECU periodic frame attacked by WeepingCAN
WEEPING_TARGET_ATTEMPTS = 32            # 32 × 8 = 256 → bus-off
WEEPING_CRC_FIELD_POSITIONS = tuple(range(0, 17))   # 17 bit positions inside CRC17 field
WEEPING_FRAME_BITS = 24 + 1 + 152 + 17  # nominal frame bit length for 16-B payload (model)

# Naive error detector: k consecutive errors at the identical bit position
NAIVE_SAME_POSITION_CONSECUTIVE = 5
# Hardened detector: >= N distinct error bit positions within a window of M errors
DISTINCT_POSITION_WINDOW_ERRORS = 8
DISTINCT_POSITION_THRESHOLD = 4

# --- Lab keys (deterministic educational test material — not secrets) -------
SECOC_KEY = bytes(range(0x10, 0x20))        # 16-byte symmetric MAC key (lab)
FVM_KEY = bytes(range(0x30, 0x40))          # 16-byte FVM sync authentication key (lab)

# --- Frame identifiers for the modeled SecOC bus ------------------------------
SENDER_FRAME_ID = 0x100                     # protected control frame (SecOC)
SAFETY_PAYLOAD = bytes([0x01, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
CAPTURE_PAYLOAD = bytes([0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77])
FORGED_PAYLOAD = bytes([0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01, 0x02, 0x03])
FORGED_UNLOCK_PAYLOAD = bytes([0x55, 0xAA, 0x55, 0xAA, 0x01, 0x00, 0x00, 0x01])

# --- Reason codes -------------------------------------------------------------
REASON_OK = "SECOC_OK"
REASON_FV_MISMATCH = "SECOC_FV_MISMATCH"
REASON_FV_STALE = "SECOC_FV_STALE"
REASON_FV_AHEAD = "SECOC_FV_AHEAD"
REASON_FV_TRUNC_TOO_SHORT = "SECOC_FV_TRUNC_TOO_SHORT"
REASON_MAC_INVALID = "SECOC_MAC_INVALID"
REASON_MAC_TOO_SHORT = "SECOC_MAC_TOO_SHORT"
REASON_VERIFY_LOCKED = "SECOC_VERIFY_LOCKED"
REASON_FAIL_OPEN_DELIVERED = "SECOC_FAIL_OPEN_DELIVERED"
REASON_FV_MISMATCH_DROPPED = "SECOC_FV_MISMATCH_DROPPED"
REASON_FVM_SYNC_ACCEPTED = "FVM_SYNC_ACCEPTED"
REASON_FVM_SYNC_UNAUTH = "SECOC_FVM_SYNC_UNAUTHENTICATED"
REASON_FVM_SYNC_ROLLBACK = "SECOC_FVM_SYNC_ROLLBACK"
REASON_FVM_SYNC_JUMP = "SECOC_FVM_SYNC_JUMP"
REASON_CONFIG_APPLIED = "SECOC_CONFIG_MUTATION_APPLIED"
REASON_CONFIG_TAMPER = "SECOC_CONFIG_TAMPER_REJECTED"
REASON_CAN_TX_OK = "CAN_TX_OK"
REASON_CAN_BIT_ERROR = "CAN_BIT_ERROR"
REASON_CAN_EARLY_GUARD = "CAN_TEC_EARLY_GUARD"
REASON_CAN_PROTECTED_SILENT = "CAN_PROTECTED_SILENT"
REASON_CAN_BUS_OFF = "CAN_BUS_OFF"
REASON_QUEUE_OVERFLOW = "SECOC_QUEUE_OVERFLOW"
REASON_INGRESS_RATE_LIMITED = "SECOC_INGRESS_RATE_LIMITED"

# --- IDS rule identifiers (21 rules) -------------------------------------------
RULES = (
    "SECOC_FV_TRUNC_SHORT",
    "SECOC_FV_REPLAY",
    "SECOC_FV_ACCEPTANCE_SKIP",
    "SECOC_MAC_BRUTE_FORCE",
    "SECOC_MAC_TRUNC_SHORT",
    "SECOC_VERIFY_LOCKDOWN",
    "SECOC_FAIL_OPEN_DELIVERED",
    "SECOC_CONFIG_MUTATION",
    "SECOC_CONFIG_TAMPER_REJECTED",
    "SECOC_FVM_SYNC_UNAUTH",
    "SECOC_FVM_SYNC_JUMP",
    "SECOC_FVM_SYNC_ROLLBACK",
    "SECOC_FV_LOCKOUT",
    "CAN_TEC_RAPID_AUGMENT",
    "CAN_ERROR_POSITION_RANDOMIZED",
    "CAN_ERROR_PASSIVE",
    "CAN_BUS_OFF",
    "CAN_TEC_EARLY_GUARD",
    "CAN_AUTO_RETRANSMIT_DISABLED",
    "SECOC_QUEUE_OVERFLOW",
    "SECOC_FLOOD_AND_DEADLINE_MISS",
)
