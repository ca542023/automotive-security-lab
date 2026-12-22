"""Wire-overhead & embedded latency simulation across CAN-FD and Automotive Ethernet."""

from __future__ import annotations

import math
import time

from .constants import BUS_PROFILES, ECU_VERIFY_MS
from .package import OemSigningKeys, sign_ota_package
from .secoc_kdc import establish_hybrid_secoc_pair


def _frames_needed(total_bytes: int, payload: int) -> int:
    return math.ceil(total_bytes / payload)


def benchmark_bus_overhead() -> dict:
    keys = OemSigningKeys.generate()
    pkg = sign_ota_package(keys, "TCU-01", 11, 1, b"x" * 64)
    _, _, kdc_meta = establish_hybrid_secoc_pair("TCU-01", epoch=1)

    manifest_wire = pkg.wire_size_bytes()
    kdc_wire = kdc_meta["handshake_wire_bytes"]

    rows = []
    for name, prof in BUS_PROFILES.items():
        payload = int(prof["payload"])
        frame_ms = float(prof["frame_ms"])
        isotp_max = int(prof["isotp_max"])

        m_frames = _frames_needed(manifest_wire, payload)
        k_frames = _frames_needed(kdc_wire, payload)
        m_tx_ms = m_frames * frame_ms
        k_tx_ms = k_frames * frame_ms

        total_ota_ms = (
            m_tx_ms
            + ECU_VERIFY_MS["ecdsa_p256_verify_ms"]
            + ECU_VERIFY_MS["mldsa65_verify_ms"]
        )
        total_kdc_ms = (
            k_tx_ms
            + ECU_VERIFY_MS["ecdh_p256_ms"]
            + ECU_VERIFY_MS["mlkem768_encap_ms"]
            + ECU_VERIFY_MS["mlkem768_decap_ms"]
        )
        rows.append(
            {
                "bus": name,
                "manifest_bytes": manifest_wire,
                "manifest_frames": m_frames,
                "manifest_fits_isotp": manifest_wire <= isotp_max,
                "manifest_e2e_ms": round(total_ota_ms, 2),
                "kdc_bytes": kdc_wire,
                "kdc_frames": k_frames,
                "kdc_e2e_ms": round(total_kdc_ms, 2),
            }
        )

    # Host Python/OpenSSL micro-benchmark (100 iterations)
    t0 = time.perf_counter()
    for _ in range(50):
        keys.pq_pub.verify(pkg.mldsa_sig, bytes.fromhex(pkg.composite_digest))
    mldsa_host_ms = ((time.perf_counter() - t0) / 50) * 1000.0

    return {
        "manifest_wire_bytes": manifest_wire,
        "kdc_handshake_wire_bytes": kdc_wire,
        "host_mldsa65_verify_ms": round(mldsa_host_ms, 3),
        "bus_rows": rows,
    }
