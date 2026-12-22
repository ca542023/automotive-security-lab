"""Unit tests for PQC Hybrid OTA verification & SecOC KDC lab."""

from __future__ import annotations

import dataclasses
import unittest

from pqc_ota.attacks import run_all_attacks
from pqc_ota.detector import detect_alerts
from pqc_ota.package import OemSigningKeys, sign_ota_package
from pqc_ota.secoc_kdc import establish_hybrid_secoc_pair
from pqc_ota.sim import benchmark_bus_overhead
from pqc_ota.verifier import EcuOtaVerifier, VerifierPolicy


class TestPqcOtaAndSecOc(unittest.TestCase):
    def setUp(self) -> None:
        self.keys = OemSigningKeys.generate()

    def test_valid_composite_ota_accepted(self) -> None:
        v = EcuOtaVerifier("TCU-01", self.keys.ec_pub, self.keys.pq_pub, current_version=10, current_epoch=1)
        pkg = sign_ota_package(self.keys, "TCU-01", 11, 1, b"firmware-v11")
        res = v.verify(pkg, now=1.0)
        self.assertTrue(res.accepted)
        self.assertEqual(res.reason, "ACCEPTED")
        self.assertEqual(v.current_version, 11)
        self.assertTrue(res.ecdsa_checked)
        self.assertTrue(res.mldsa_checked)

    def test_downgrade_missing_mldsa_blocked(self) -> None:
        v = EcuOtaVerifier("TCU-01", self.keys.ec_pub, self.keys.pq_pub)
        pkg = sign_ota_package(self.keys, "TCU-01", 11, 1, b"fw")
        stripped = dataclasses.replace(pkg, mldsa_sig=None)
        res = v.verify(stripped, now=1.0)
        self.assertFalse(res.accepted)
        self.assertEqual(res.reason, "DOWNGRADE_MISSING_MLDSA")

    def test_rollback_blocked(self) -> None:
        v = EcuOtaVerifier("TCU-01", self.keys.ec_pub, self.keys.pq_pub, current_version=10)
        old = sign_ota_package(self.keys, "TCU-01", 10, 1, b"fw-same")
        self.assertEqual(v.verify(old, now=1.0).reason, "ROLLBACK_DETECTED")
        older = sign_ota_package(self.keys, "TCU-01", 8, 1, b"fw-old")
        self.assertEqual(v.verify(older, now=2.0).reason, "ROLLBACK_DETECTED")

    def test_tampered_firmware_fast_fails(self) -> None:
        v = EcuOtaVerifier("TCU-01", self.keys.ec_pub, self.keys.pq_pub)
        pkg = sign_ota_package(self.keys, "TCU-01", 11, 1, b"good")
        bad = dataclasses.replace(pkg, firmware=b"evil")
        res = v.verify(bad, now=1.0)
        self.assertFalse(res.accepted)
        self.assertEqual(res.reason, "FIRMWARE_HASH_MISMATCH")
        self.assertEqual(v.mldsa_invocations, 0)

    def test_wrong_ecu_id_rejected(self) -> None:
        v = EcuOtaVerifier("TCU-01", self.keys.ec_pub, self.keys.pq_pub)
        pkg = sign_ota_package(self.keys, "ADAS-02", 11, 1, b"fw")
        res = v.verify(pkg, now=1.0)
        self.assertFalse(res.accepted)
        self.assertEqual(res.reason, "ECU_ID_MISMATCH")

    def test_fast_fail_skips_mldsa_on_bad_ecdsa(self) -> None:
        v = EcuOtaVerifier(
            "TCU-01",
            self.keys.ec_pub,
            self.keys.pq_pub,
            policy=VerifierPolicy(ecdsa_precheck_fast_fail=True, max_requests_per_window=50),
        )
        pkg = sign_ota_package(self.keys, "TCU-01", 11, 1, b"fw")
        bad = dataclasses.replace(pkg, ecdsa_sig=b"\x30\x06\x02\x01\x01\x02\x01\x01")
        res = v.verify(bad, now=1.0)
        self.assertFalse(res.accepted)
        self.assertEqual(res.reason, "INVALID_ECDSA_FAST_FAIL")
        self.assertEqual(v.mldsa_invocations, 0)

    def test_rate_limit_enforced(self) -> None:
        v = EcuOtaVerifier(
            "TCU-01",
            self.keys.ec_pub,
            self.keys.pq_pub,
            policy=VerifierPolicy(max_requests_per_window=2, window_s=1.0),
        )
        pkg = sign_ota_package(self.keys, "TCU-01", 11, 1, b"fw")
        self.assertTrue(v.verify(pkg, now=1.0).accepted)
        pkg2 = sign_ota_package(self.keys, "TCU-01", 12, 1, b"fw2")
        self.assertTrue(v.verify(pkg2, now=1.1).accepted)
        pkg3 = sign_ota_package(self.keys, "TCU-01", 13, 1, b"fw3")
        self.assertEqual(v.verify(pkg3, now=1.2).reason, "RATE_LIMITED")

    def test_secoc_hybrid_exchange_and_replay(self) -> None:
        kdc, ecu, meta = establish_hybrid_secoc_pair("TCU-01", epoch=1)
        self.assertEqual(meta["mlkem_ct_len"], 1088)
        self.assertEqual(kdc.session_key, ecu.session_key)
        f1 = kdc.send(0x100, b"\xaa\xbb", freshness=1)
        self.assertEqual(ecu.receive(f1), (True, "OK"))
        self.assertEqual(ecu.receive(f1), (False, "FRESHNESS_REPLAY"))

    def test_secoc_epoch_mismatch_rejected(self) -> None:
        kdc1, _, _ = establish_hybrid_secoc_pair("TCU-01", epoch=1)
        _, ecu2, _ = establish_hybrid_secoc_pair("TCU-01", epoch=2)
        f_old = kdc1.send(0x100, b"\x01\x02", freshness=10)
        self.assertEqual(ecu2.receive(f_old), (False, "EPOCH_MISMATCH"))

    def test_all_attacks_and_ids(self) -> None:
        attacks = run_all_attacks()
        self.assertEqual(len(attacks), 5)
        for a in attacks:
            if a["id"] == "A5_HSM_PQC_VERIFY_FLOOD":
                self.assertEqual(a["vuln_mldsa_calls"], 20)
                self.assertEqual(a["hard_mldsa_calls"], 0)
            else:
                self.assertTrue(a["vuln_accepted"], a["id"])
                self.assertFalse(a["hard_accepted"], a["id"])

        events = []
        for a in attacks:
            events.extend(a.get("events", []))
        alerts = detect_alerts(events)
        rules = {al.rule for al in alerts}
        self.assertIn("OTA_PQC_DOWNGRADE_ATTEMPT", rules)
        self.assertIn("OTA_ROLLBACK_ATTEMPT", rules)
        self.assertIn("OTA_COMPOSITE_SIG_MISMATCH", rules)
        self.assertIn("SECOC_FRESHNESS_REPLAY", rules)
        self.assertIn("OTA_VERIFY_RATE_LIMITED", rules)

    def test_benchmark_output(self) -> None:
        bench = benchmark_bus_overhead()
        self.assertGreater(bench["manifest_wire_bytes"], 3400)
        self.assertEqual(bench["kdc_handshake_wire_bytes"], 65 + 65 + 1184 + 1088)
        self.assertEqual(len(bench["bus_rows"]), 4)


if __name__ == "__main__":
    unittest.main()
