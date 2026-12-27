"""Constants for the EV charging (ISO 15118-20 Plug & Charge / V2G · OCPP 2.0.1) lab."""

from __future__ import annotations

# --- Vulnerability identifiers (one per modeled real-world flaw) --------------
VULN_PNC_RELAY_UNBOUND = "VULN_PNC_RELAY_UNBOUND"
VULN_SDP_HIJACK_DOWNGRADE = "VULN_SDP_HIJACK_DOWNGRADE"
VULN_SESSION_RESUME_REPLAY = "VULN_SESSION_RESUME_REPLAY"
VULN_OCPP_STOP_RACE_CONTINUATION = "VULN_OCPP_STOP_RACE_CONTINUATION"
VULN_OCPP_PROFILE_FLOAT_OVERFLOW = "VULN_OCPP_PROFILE_FLOAT_OVERFLOW"
VULN_OCPP_UNAUTH_WS_IMPERSONATION = "VULN_OCPP_UNAUTH_WS_IMPERSONATION"

ALL_VULNS = (
    VULN_PNC_RELAY_UNBOUND,
    VULN_SDP_HIJACK_DOWNGRADE,
    VULN_SESSION_RESUME_REPLAY,
    VULN_OCPP_STOP_RACE_CONTINUATION,
    VULN_OCPP_PROFILE_FLOAT_OVERFLOW,
    VULN_OCPP_UNAUTH_WS_IMPERSONATION,
)

# --- ISO 15118-20 (V2G) -------------------------------------------------------
STATION_ID = "EVSE-DE-ABC-0001"
STATION_IP = "fe80::1511:8001"
V2G_VERSION = "ISO15118-20"
V2G_LEGACY_VERSIONS = ("ISO15118-2", "DIN70121")
SECURITY_TLS = "TLS"
SECURITY_PLAINTEXT = "NO_TLS"

# Context-binding field set a hardened Plug & Charge signature must cover.
REQUIRED_PNC_SIGNED_FIELDS = frozenset({"challenge", "session_id", "station_id", "evccid", "timestamp"})
MAX_PNC_AGE_S = 30.0
MAX_RESUME_AGE_S = 600.0
OVERCURRENT_TOLERANCE = 0.05
PACK_VOLTAGE_V = 400.0

# --- OCPP 2.0.1 ---------------------------------------------------------------
OCPP_KNOWN_CHARGE_POINTS = frozenset({"CP-001", "CP-002", "CP-003"})
ACTIVE_TRANSACTION_ID = "TX-1001"
DEFAULT_MAX_PROFILE_LIMIT_W = 1_000_000.0   # 1 MW sanity ceiling (sweepable)
DEFAULT_MAX_BOOT_FIELD_LEN = 512            # BootNotification vendor/model cap
OCPP_PARSER_BOOT_FIELD_BUF = 512            # vulnerable unbounded copy threshold (CVE-2025-5517)

# --- Peers --------------------------------------------------------------------
PEER_ATTACKER = "fe80::9a10:bad0:0001"
PEER_BACKEND = "10.20.0.5"
PEER_EV = "fe80::1511:0002"
