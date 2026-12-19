"""NIST PQC parameter sets, UDS 0x29 constants and transport profiles.

All byte counts are taken from the published standards:

* NIST FIPS 203 (ML-KEM) Table 2/3 — public key, decapsulation key, ciphertext, shared secret.
* NIST FIPS 204 (ML-DSA) Table 1 — private signing key, public verification key, signature.
* NIST FIPS 205 (SLH-DSA) — only referenced for comparison in documentation.

The certificate size and signature container sizes are *lab structural models*: they are
built from the standard primitive sizes plus a fixed X.509 envelope constant so that frame
counts are reproducible.  They are not byte-exact DER encodings of a particular OEM
certificate profile — real DER sizes vary by tens of bytes with subject/issuer names,
OIDs, validity encodings and extensions.
"""

from __future__ import annotations

from dataclasses import dataclass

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

# Classical comparison baselines
ECDSA_P256_PUB_UNCOMPRESSED = 65   # 0x04 || X(32) || Y(32)
ECDSA_P256_SIG_DER_MAX = 72        # DER SEQUENCE{INTEGER r, INTEGER s}, ≤72 bytes
ECDSA_P256_SIG_RAW = 64            # r || s
SHA256_BYTES = 32

# Certificate envelope model: issuer, subject, serial, validity, role/EKU extensions.
# A real ECDSA P-256 X.509 client cert is usually ~450–650 B; we pick 300 B for the
# envelope so the comparison between classical and hybrid certificates is transparent.
CERT_ENVELOPE_BYTES = 300

# ---------------------------------------------------------------------------
# Hybrid signature container (lab encoding)
#
#   version(u8=1) | alg_id(u8) | classical_sig_len(u16) | classical_sig |
#   pqc_sig_len(u16) | pqc_sig
#
# alg_id: 0x00 = ECDSA-P256 only (classical), 0x44 = ECDSA-P256 + ML-DSA-44,
#         0x65 = ECDSA-P256 + ML-DSA-65, 0x87 = ECDSA-P256 + ML-DSA-87.
# ---------------------------------------------------------------------------

HYBRID_SIG_VERSION = 1

ALG_ID_CLASSICAL = 0x00
ALG_ID_HYBRID_44 = 0x44
ALG_ID_HYBRID_65 = 0x65
ALG_ID_HYBRID_87 = 0x87

ALG_ID_TO_MLDSA: dict[int, str | None] = {
    ALG_ID_CLASSICAL: None,
    ALG_ID_HYBRID_44: "ML-DSA-44",
    ALG_ID_HYBRID_65: "ML-DSA-65",
    ALG_ID_HYBRID_87: "ML-DSA-87",
}

MLDSA_TO_ALG_ID: dict[str, int] = {v: k for k, v in ALG_ID_TO_MLDSA.items() if v}

# Algorithm policy labels used in negotiation / traces
PQC_ALG_HYBRID_44 = "hybrid-ecdsa-p256-mldsa44"
PQC_ALG_HYBRID_65 = "hybrid-ecdsa-p256-mldsa65"
PQC_ALG_CLASSICAL = "classical-ecdsa-p256"

# Cache reference tag (lab extension carried in the certificateClient field)
CACHE_REF_TAG = 0xC1
CACHE_REF_ID_BYTES = 4
CACHE_REF_HASH_PREFIX_BYTES = 8
CACHE_REF_BYTES = 1 + CACHE_REF_ID_BYTES + CACHE_REF_HASH_PREFIX_BYTES  # 13 B

# ---------------------------------------------------------------------------
# UDS 0x29 (ISO 14229-1) constants reused from the 2026-12-19 APCE lab
# ---------------------------------------------------------------------------

SID_AUTHENTICATION = 0x29
POSITIVE_SID_OFFSET = 0x40  # 0x69
SID_NEGATIVE_RESPONSE = 0x7F

TASK_DEAUTHENTICATE = 0x00
TASK_VERIFY_CERT_UNIDIRECTIONAL = 0x01
TASK_VERIFY_CERT_BIDIRECTIONAL = 0x02
TASK_PROOF_OF_OWNERSHIP = 0x03
TASK_TRANSMIT_CERTIFICATE = 0x04
TASK_AUTHENTICATION_CONFIGURATION = 0x08

# authenticationReturnParameter values
RET_REQUEST_ACCEPTED = 0x00
RET_CONFIG_APCE = 0x02
RET_DEAUTH_OK = 0x10
RET_CERT_VERIFIED_NEED_POO = 0x11
RET_OWNERSHIP_VERIFIED = 0x12

# Negative response codes (subset relevant to this lab)
NRC_SERVICE_NOT_SUPPORTED = 0x11
NRC_SUBFUNCTION_NOT_SUPPORTED = 0x12
NRC_INCORRECT_MESSAGE_LENGTH = 0x13
NRC_REQUEST_SEQUENCE_ERROR = 0x24
NRC_REQUEST_OUT_OF_RANGE = 0x31
NRC_SECURITY_ACCESS_DENIED = 0x33
NRC_EXCEED_NUMBER_OF_ATTEMPTS = 0x36
NRC_REQUIRED_TIME_DELAY_NOT_EXPIRED = 0x37
NRC_CERT_VERIFICATION_FAILED = 0x50          # invalidTimePeriod
NRC_CERT_INVALID_SIGNATURE = 0x51
NRC_CERT_INVALID_CHAIN_OF_TRUST = 0x52
NRC_CERT_INVALID_TYPE = 0x53
NRC_CERT_INVALID_FORMAT = 0x54
NRC_CERT_INVALID_CONTENT = 0x55              # e.g. classical-only cert under hybrid policy
NRC_CERT_INVALID_SCOPE = 0x56                # e.g. algorithm not permitted by policy
NRC_CERT_INVALID_CERTIFICATE = 0x57          # revoked
NRC_OWNERSHIP_VERIFICATION_FAILED = 0x58
NRC_CHALLENGE_INVALID = 0x59

# Domain separation labels
CERT_PQC_SIG_CONTEXT = b"UDS29-PQC-HYBRID-CERT-v1"
POWN_CONTEXT = b"UDS29-PQC-POWN-v1"
KEM_CONTEXT = b"UDS29-PQC-HYBRID-KEM-v1"

# ---------------------------------------------------------------------------
# Structural size helpers
# ---------------------------------------------------------------------------


def classical_cert_bytes() -> int:
    """ECDSA P-256 X.509 certificate size model (bytes)."""
    return CERT_ENVELOPE_BYTES + ECDSA_P256_PUB_UNCOMPRESSED + ECDSA_P256_SIG_DER_MAX


def pqc_cert_bytes(dsa: str = "ML-DSA-44", with_classical: bool = True) -> int:
    """Hybrid (or PQC-only) certificate size model (bytes).

    Hybrid certificate = X.509 envelope + classical ECDSA public key + ECDSA CA signature
    + ML-DSA public key + ML-DSA CA signature (attached).
    """
    if dsa not in MLDSA_SIZES:
        raise ValueError(f"unknown ML-DSA parameter set: {dsa}")
    size = CERT_ENVELOPE_BYTES + MLDSA_SIZES[dsa]["pk"] + MLDSA_SIZES[dsa]["sig"]
    if with_classical:
        size += ECDSA_P256_PUB_UNCOMPRESSED + ECDSA_P256_SIG_DER_MAX
    return size


def hybrid_sig_bytes(dsa: str = "ML-DSA-44", with_classical: bool = True) -> int:
    """Encoded hybrid proof-of-ownership signature container size (bytes)."""
    alg_id = MLDSA_TO_ALG_ID[dsa] if dsa else ALG_ID_CLASSICAL
    size = 1 + 1 + 2 + 2  # version, alg_id, two length fields
    if with_classical:
        size += ECDSA_P256_SIG_RAW
    if dsa:
        size += MLDSA_SIZES[dsa]["sig"]
    assert alg_id in ALG_ID_TO_MLDSA
    return size


def uds_verify_cert_request_bytes(cert_len: int, bidirectional: bool = False) -> int:
    """UDS payload bytes for 29 01 / 29 02: SID+task+COCO(3) + u16 len + cert [+ client challenge]."""
    return 3 + 2 + cert_len + ((2 + 16) if bidirectional else 0)


def uds_cache_ref_request_bytes(bidirectional: bool = False) -> int:
    """UDS payload bytes when the certificateClient field carries a cache reference (13 B)."""
    return 3 + 2 + CACHE_REF_BYTES + ((2 + 16) if bidirectional else 0)


def uds_proof_request_bytes(sig_container_len: int) -> int:
    """UDS payload bytes for 29 03: SID+task(2) + u16 len + proof container."""
    return 2 + 2 + sig_container_len


def kem_hybrid_artifact_sizes(kem: str = "ML-KEM-768") -> dict[str, int]:
    """Sizes of a hybrid ECDH P-256 + ML-KEM key-exchange message (client -> server).

    client message = ephemeral ECDH P-256 public key (65 B) + ML-KEM ciphertext (+ framing).
    """
    if kem not in MLKEM_SIZES:
        raise ValueError(f"unknown ML-KEM parameter set: {kem}")
    ct = MLKEM_SIZES[kem]["ct"]
    return {
        "ecdh_ephemeral_pub": ECDSA_P256_PUB_UNCOMPRESSED,
        "mlkem_public_key": MLKEM_SIZES[kem]["ek"],
        "mlkem_ciphertext": ct,
        "shared_secret": MLKEM_SIZES[kem]["ss"],
        "client_message": ECDSA_P256_PUB_UNCOMPRESSED + 2 + ct,
        "server_static_public": ECDSA_P256_PUB_UNCOMPRESSED + MLKEM_SIZES[kem]["ek"],
    }


# ---------------------------------------------------------------------------
# Transport profiles
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BusProfile:
    name: str
    kind: str                    # "classic_can" | "can_fd" | "doip"
    max_frame_payload: int       # bytes of data field per frame (8 | 64 | TCP payload)
    isotp_sf_payload: int        # single-frame payload capacity (PCI removed)
    isotp_ff_payload: int        # first-frame payload capacity
    isotp_cf_payload: int        # consecutive-frame payload capacity
    isotp_max_payload: int       # maximum reassembled ISO-TP payload
    isotp_extended_ff_payload: int = 0  # CAN-FD >4095 escape FF payload capacity
    has_flow_control: bool = True
    nominal_bitrate_bps: int = 500_000
    data_bitrate_bps: int = 500_000
    mtu: int | None = None
    tcp_ip_header_bytes: int = 40
    doip_header_bytes: int = 8
    default_background_load: float = 0.30
    ethernet_bitrate_bps: int = 100_000_000


CLASSIC_CAN_500K = BusProfile(
    name="Classic CAN 500 kbps (8 B, ISO-TP max 4095 B)",
    kind="classic_can",
    max_frame_payload=8,
    isotp_sf_payload=7,
    isotp_ff_payload=6,
    isotp_cf_payload=7,
    isotp_max_payload=4095,
    has_flow_control=True,
    nominal_bitrate_bps=500_000,
    data_bitrate_bps=500_000,
)

CAN_FD_2M = BusProfile(
    name="CAN-FD 500 kbps / 2 Mbps data (64 B)",
    kind="can_fd",
    max_frame_payload=64,
    isotp_sf_payload=62,
    isotp_ff_payload=58,
    isotp_cf_payload=63,
    isotp_max_payload=0xFFFFFFFF,
    isotp_extended_ff_payload=58,
    has_flow_control=True,
    nominal_bitrate_bps=500_000,
    data_bitrate_bps=2_000_000,
)

CAN_FD_5M = BusProfile(
    name="CAN-FD 500 kbps / 5 Mbps data (64 B)",
    kind="can_fd",
    max_frame_payload=64,
    isotp_sf_payload=62,
    isotp_ff_payload=58,
    isotp_cf_payload=63,
    isotp_max_payload=0xFFFFFFFF,
    isotp_extended_ff_payload=58,
    has_flow_control=True,
    nominal_bitrate_bps=500_000,
    data_bitrate_bps=5_000_000,
)

DOIP_100M = BusProfile(
    name="Automotive Ethernet DoIP 100BASE-TX (MTU 1500)",
    kind="doip",
    max_frame_payload=1460,          # 1500 MTU - 20 IP - 20 TCP
    isotp_sf_payload=0,
    isotp_ff_payload=0,
    isotp_cf_payload=0,
    isotp_max_payload=0xFFFFFFFF,
    has_flow_control=False,
    nominal_bitrate_bps=100_000_000,
    data_bitrate_bps=100_000_000,
    mtu=1500,
    tcp_ip_header_bytes=40,
    doip_header_bytes=8,
    default_background_load=0.10,
    ethernet_bitrate_bps=100_000_000,
)

BUS_PROFILES: dict[str, BusProfile] = {
    "classic": CLASSIC_CAN_500K,
    "canfd2m": CAN_FD_2M,
    "canfd5m": CAN_FD_5M,
    "doip": DOIP_100M,
}

# ---------------------------------------------------------------------------
# ECU compute profile (AURIX-class 300 MHz MCU estimates from public literature)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EcuProfile:
    name: str
    ecdsa_verify_ms: float
    ecdsa_sign_ms: float
    mldsa44_verify_ms: float
    mldsa65_verify_ms: float
    mldsa44_sign_ms: float
    mldsa65_sign_ms: float
    mlkem512_decap_ms: float
    mlkem768_encap_ms: float
    mlkem768_decap_ms: float
    ecdh_ms: float
    hkdf_ms: float
    sha256_verify_ms: float = 0.05  # per certificate hash (small input)

    def verify_ms(self, dsa: str | None, with_classical: bool = True) -> float:
        t = self.ecdsa_verify_ms if with_classical else 0.0
        if dsa == "ML-DSA-44":
            t += self.mldsa44_verify_ms
        elif dsa == "ML-DSA-65":
            t += self.mldsa65_verify_ms
        elif dsa == "ML-DSA-87":
            t += self.mldsa65_verify_ms * 2.2  # rough scaling, not separately benchmarked
        elif dsa is not None:
            raise ValueError(f"unknown ML-DSA parameter set: {dsa}")
        return t


# 300 MHz automotive MCU order-of-magnitude estimates (public measurements on AURIX-class
# devices range from a few ms for ECDSA to tens of ms for lattice verification).
AURIX_300MHZ = EcuProfile(
    name="AURIX-class 300 MHz MCU (model)",
    ecdsa_verify_ms=0.5,
    ecdsa_sign_ms=0.8,
    mldsa44_verify_ms=15.0,
    mldsa65_verify_ms=30.0,
    mldsa44_sign_ms=22.0,
    mldsa65_sign_ms=45.0,
    mlkem512_decap_ms=1.2,
    mlkem768_encap_ms=0.9,
    mlkem768_decap_ms=1.8,
    ecdh_ms=0.6,
    hkdf_ms=0.1,
)

# Host CPU profile (measured on the development machine at run time; placeholders here)
HOST_REFERENCE = EcuProfile(
    name="Host CPU reference (measured)",
    ecdsa_verify_ms=0.05,
    ecdsa_sign_ms=0.05,
    mldsa44_verify_ms=0.20,
    mldsa65_verify_ms=0.35,
    mldsa44_sign_ms=0.82,
    mldsa65_sign_ms=1.4,
    mlkem512_decap_ms=0.01,
    mlkem768_encap_ms=0.03,
    mlkem768_decap_ms=0.12,
    ecdh_ms=0.05,
    hkdf_ms=0.02,
)
