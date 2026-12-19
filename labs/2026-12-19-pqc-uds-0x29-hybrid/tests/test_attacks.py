import unittest

from pqcuds import constants as C
from pqcuds.attacks import (
    ATTACK_CASES,
    attack_cache_id_collision,
    attack_cache_stale_revoked,
    attack_downgrade,
    attack_isotp_buffer_overflow,
    attack_pqc_verify_flood,
    attack_truncated_cert,
    run_attack_case,
    run_all_attacks,
)
from pqcuds.crypto import LabPQC
from pqcuds.detector import PqcIdsDetector


class TestAllAttacks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = LabPQC()
        cls.results = {r.attack: r for r in run_all_attacks(cls.lab)}
        cls.detector = PqcIdsDetector()

    def test_all_six_attacks_present(self):
        self.assertEqual(
            set(self.results),
            {"downgrade", "truncated-cert", "isotp-overflow", "stale-cache",
             "cache-id-collision", "pqc-verify-flood"},
        )
        self.assertEqual(len(ATTACK_CASES), 6)

    def test_every_attack_succeeds_on_vulnerable_and_blocked_on_hardened(self):
        for name, r in self.results.items():
            with self.subTest(attack=name):
                self.assertTrue(r.succeeded_vulnerable, f"{name} did not succeed on vulnerable ECU")
                self.assertTrue(r.blocked_hardened, f"{name} was not blocked by hardened ECU")

    def test_downgrade_nrc_0x55(self):
        r = self.results["downgrade"]
        self.assertEqual(r.vulnerable["session_algo"], C.PQC_ALG_CLASSICAL)
        self.assertEqual(r.hardened["nrc"], C.NRC_CERT_INVALID_CONTENT)
        rules = [a.rule for a in self.detector.analyze(r.vulnerable_trace)]
        self.assertIn("PQC_DOWNGRADE_ATTEMPT", rules)
        self.assertIn("PQC_NEGOTIATION_STRIPPED", rules)
        self.assertIn("UDS29_CLASSICAL_AUTH", rules)

    def test_truncated_cert_request_exceeds_isotp_limit(self):
        r = self.results["truncated-cert"]
        self.assertGreater(r.vulnerable["full_request_bytes"], 4095)
        self.assertEqual(r.vulnerable["truncated_bytes"], 4095)
        self.assertEqual(r.vulnerable["role"], "OEM_ENGINEER")
        self.assertEqual(r.hardened["nrc"], C.NRC_INCORRECT_MESSAGE_LENGTH)
        rules = [a.rule for a in self.detector.analyze(r.vulnerable_trace)]
        self.assertIn("UDS29_TRUNCATED_PQC_FIELD", rules)
        self.assertIn("ISOTP_LENGTH_MISMATCH", rules)
        rules_h = [a.rule for a in self.detector.analyze(r.hardened_trace)]
        self.assertNotIn("UDS29_TRUNCATED_PQC_FIELD", rules_h)

    def test_isotp_overflow_delivers_truncated_bytes_to_vulnerable(self):
        r = self.results["isotp-overflow"]
        self.assertEqual(r.vulnerable["delivered_bytes"], 2048)
        self.assertEqual(r.vulnerable["buffer_bytes"], 2048)
        self.assertEqual(r.vulnerable["role"], "OEM_ENGINEER")
        self.assertEqual(r.hardened["delivered_bytes"], 0)
        self.assertEqual(r.hardened["stage"], "transport")
        self.assertEqual(r.hardened["nrc"], C.NRC_INCORRECT_MESSAGE_LENGTH)
        self.assertEqual(r.hardened["error"], "EcuBufferOverflow")
        rules = [a.rule for a in self.detector.analyze(r.hardened_trace)]
        self.assertIn("ISOTP_OVERFLOW_ATTEMPT", rules)

    def test_stale_cache_revoked(self):
        r = self.results["stale-cache"]
        self.assertTrue(r.vulnerable["baseline_ok"])
        self.assertEqual(r.vulnerable["role"], "OEM_ENGINEER")
        self.assertEqual(r.hardened["nrc"], C.NRC_CERT_INVALID_CERTIFICATE)
        self.assertEqual(r.hardened["stage"], "verify_cert")
        for trace in (r.vulnerable_trace, r.hardened_trace):
            rules = [a.rule for a in self.detector.analyze(trace)]
            self.assertIn("UDS29_STALE_CACHE_USE", rules)

    def test_cache_id_collision(self):
        r = self.results["cache-id-collision"]
        self.assertEqual(r.vulnerable["role"], "OEM_ENGINEER")
        self.assertEqual(r.hardened["nrc"], C.NRC_CERT_INVALID_CHAIN_OF_TRUST)
        rules = [a.rule for a in self.detector.analyze(r.vulnerable_trace)]
        self.assertIn("UDS29_CERT_CACHE_HASH_MISMATCH", rules)
        rules_h = [a.rule for a in self.detector.analyze(r.hardened_trace)]
        self.assertIn("UDS29_CERT_CACHE_HASH_MISMATCH", rules_h)

    def test_pqc_verify_flood_blocks_legit_without_rate_limit(self):
        r = self.results["pqc-verify-flood"]
        self.assertFalse(r.vulnerable["legit_within_deadline"])
        self.assertGreater(r.vulnerable["legit_wait_ms"], 5000.0)
        self.assertGreater(r.vulnerable["attacker_serviced_requests"], 1000)

    def test_pqc_verify_flood_rate_limit_protects_legit(self):
        r = self.results["pqc-verify-flood"]
        self.assertTrue(r.hardened["legit_within_deadline"])
        self.assertEqual(r.hardened["attacker_serviced_requests"], 5)
        self.assertLess(r.hardened["legit_wait_ms"], 1000.0)

    def test_flood_detected(self):
        r = self.results["pqc-verify-flood"]
        rules = [a.rule for a in self.detector.analyze(r.vulnerable_trace)]
        self.assertIn("UDS29_PQC_VERIFY_FLOOD", rules)
        self.assertIn("UDS29_PQC_FAILURE_BURST", rules)
        rules_h = [a.rule for a in self.detector.analyze(r.hardened_trace)]
        self.assertNotIn("UDS29_PQC_VERIFY_FLOOD", rules_h)

    def test_run_attack_case_by_name(self):
        r = run_attack_case("downgrade", self.lab)
        self.assertEqual(r.attack, "downgrade")
        with self.assertRaises(KeyError):
            run_attack_case("nope", self.lab)

    def test_attack_functions_direct(self):
        self.assertIsNotNone(attack_downgrade(self.lab))
        self.assertIsNotNone(attack_truncated_cert(self.lab))
        self.assertIsNotNone(attack_isotp_buffer_overflow(self.lab))
        self.assertIsNotNone(attack_cache_stale_revoked(self.lab))
        self.assertIsNotNone(attack_cache_id_collision(self.lab))
        r = attack_pqc_verify_flood(duration_s=1.0, legit_arrival_s=0.2)
        self.assertIn("legit_wait_ms", r.vulnerable)


if __name__ == "__main__":
    unittest.main()
