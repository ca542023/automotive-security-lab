"""Protocol constants, sizes, and bus timing parameters for PQC OTA & SecOC."""

from __future__ import annotations

DOMAIN_OTA_ECDSA = b"PQC-OTA-V1|ECDSA-P256|"
DOMAIN_OTA_MLDSA = b"PQC-OTA-V1|ML-DSA-65|"
DOMAIN_SECOC_KDF = b"PQC-SECOC-V1|HYBRID-HKDF|"

# Representative on-wire sizes (bytes)
ECDSA_P256_SIG_MAX = 72
MLDSA65_SIG_LEN = 3309
MLKEM768_CT_LEN = 1088
MLKEM768_PK_LEN = 1184
ECDH_P256_PK_LEN = 65  # uncompressed SEC1 point

# SecOC AUTOSAR-style profile (Profile 1 truncated MAC + freshness value)
SECOC_FRESHNESS_TRUNC_BYTES = 2
SECOC_MAC_TRUNC_BYTES = 3  # 24-bit truncated authenticator

# Nominal frame overhead / transmission times (ms) consistent with Track 2 model
BUS_PROFILES: dict[str, dict[str, float | int]] = {
    "CAN-FD 2M": {"payload": 64, "frame_ms": 0.354, "isotp_max": 4095},
    "CAN-FD 5M": {"payload": 64, "frame_ms": 0.176, "isotp_max": 4095},
    "Eth 100M (DoIP/SOME-IP)": {"payload": 1460, "frame_ms": 0.122, "isotp_max": 1_000_000},
    "Eth 1G (DoIP/SOME-IP)": {"payload": 1460, "frame_ms": 0.012, "isotp_max": 1_000_000},
}

# Realistic embedded ECU crypto latency model (ms) for bus simulation
# (Actual host Python OpenSSL timings are also measured directly in sim.py.)
ECU_VERIFY_MS = {
    "ecdsa_p256_verify_ms": 0.85,
    "mldsa65_verify_ms": 18.2,
    "ecdh_p256_ms": 0.90,
    "mlkem768_encap_ms": 1.15,
    "mlkem768_decap_ms": 1.25,
}
