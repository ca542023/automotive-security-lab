"""Parameter sweep tests for ECDSA pre-check fast-fail DoS shielding."""

from __future__ import annotations

import dataclasses
import unittest

from pqc_ota.package import OemSigningKeys, sign_ota_package
from pqc_ota.verifier import EcuOtaVerifier, VerifierPolicy


class TestPqcOtaFastFailSweep(unittest.TestCase):
    def test_burst_sizes_block_all_mldsa_calls(self) -> None:
        keys = OemSigningKeys.generate()
        good = sign_ota_package(keys, "TCU-01", 11, 1, b"firmware-v11")
        # Corrupt ECDSA signature so pre-check fails while ML-DSA remains expensive if unshielded
        bad_sig = bytes([good.ecdsa_sig[0] ^ 0xFF]) + good.ecdsa_sig[1:]
        forged = dataclasses.replace(good, ecdsa_sig=bad_sig)

        for burst in (10, 20, 50, 100):
            vuln = EcuOtaVerifier(
                ecu_id="TCU-01",
                ec_pub=keys.ec_pub,
                pq_pub=keys.pq_pub,
                current_version=10,
                current_epoch=1,
                policy=VerifierPolicy(
                    require_mldsa=True,
                    require_composite_binding=True,
                    enforce_anti_rollback=True,
                    ecdsa_precheck_fast_fail=False,
                    max_requests_per_window=0,
                ),
            )
            hard = EcuOtaVerifier(
                ecu_id="TCU-01",
                ec_pub=keys.ec_pub,
                pq_pub=keys.pq_pub,
                current_version=10,
                current_epoch=1,
                policy=VerifierPolicy(
                    require_mldsa=True,
                    require_composite_binding=True,
                    enforce_anti_rollback=True,
                    ecdsa_precheck_fast_fail=True,
                    max_requests_per_window=8,
                    window_s=1.0,
                ),
            )
            for i in range(burst):
                t = 10.0 + i * 0.001
                vuln.verify(forged, now=t)
                hard.verify(forged, now=t)

            self.assertEqual(vuln.mldsa_invocations, burst)
            self.assertEqual(hard.mldsa_invocations, 0)


if __name__ == "__main__":
    unittest.main()
