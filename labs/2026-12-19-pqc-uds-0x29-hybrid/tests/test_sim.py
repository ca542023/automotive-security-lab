import math
import unittest

from pqcuds import constants as C
from pqcuds.sim import (
    CryptoQueue,
    artifact_frame_table,
    simulate_uds29_exchange,
    simulate_verify_flood,
)


class TestExchangeSimulation(unittest.TestCase):
    def test_classic_hybrid_full_cert_infeasible(self):
        e = simulate_uds29_exchange("classic", "ML-DSA-44")
        self.assertFalse(e.feasible)
        self.assertEqual(e.end_to_end_ms, float("inf"))

    def test_classic_classical_feasible(self):
        e = simulate_uds29_exchange("classic", "classical")
        self.assertTrue(e.feasible)
        self.assertLess(e.end_to_end_ms, 60.0)

    def test_classic_cache_ref_hybrid_feasible(self):
        e = simulate_uds29_exchange("classic", "ML-DSA-44", cert_path="cache_ref")
        self.assertTrue(e.feasible)
        self.assertEqual(e.verify_cert_request_bytes, 5 + 13)

    def test_canfd2m_hybrid_44_feasible(self):
        e = simulate_uds29_exchange("canfd2m", "ML-DSA-44")
        self.assertTrue(e.feasible)
        self.assertGreater(e.end_to_end_ms, e.contention_ms)
        self.assertLess(e.end_to_end_ms, 150.0)

    def test_canfd_cache_ref_faster_than_full(self):
        full = simulate_uds29_exchange("canfd2m", "ML-DSA-44")
        cached = simulate_uds29_exchange("canfd2m", "ML-DSA-44", cert_path="cache_ref")
        self.assertLess(cached.end_to_end_ms, full.end_to_end_ms)
        self.assertLess(cached.frames_total, full.frames_total)

    def test_canfd5m_faster_than_canfd2m(self):
        e2 = simulate_uds29_exchange("canfd2m", "ML-DSA-44")
        e5 = simulate_uds29_exchange("canfd5m", "ML-DSA-44")
        self.assertLess(e5.end_to_end_ms, e2.end_to_end_ms)

    def test_doip_compute_dominated(self):
        e = simulate_uds29_exchange("doip", "ML-DSA-44")
        self.assertTrue(e.feasible)
        self.assertLess(e.contention_ms, 2.0)
        self.assertGreater(e.ecu_proof_verify_ms, 10.0)

    def test_ml_dsa_65_slower_than_44(self):
        e44 = simulate_uds29_exchange("canfd2m", "ML-DSA-44")
        e65 = simulate_uds29_exchange("canfd2m", "ML-DSA-65")
        self.assertGreater(e65.end_to_end_ms, e44.end_to_end_ms)
        self.assertGreater(e65.proof_request_bytes, e44.proof_request_bytes)

    def test_custom_background_load(self):
        e0 = simulate_uds29_exchange("canfd2m", "ML-DSA-44", background_load=0.0)
        e5 = simulate_uds29_exchange("canfd2m", "ML-DSA-44", background_load=0.5)
        self.assertAlmostEqual(e5.contention_ms, e0.contention_ms * 2, places=4)

    def test_unknown_transport(self):
        with self.assertRaises(KeyError):
            simulate_uds29_exchange("flexray", "ML-DSA-44")

    def test_unknown_cert_alg(self):
        with self.assertRaises(ValueError):
            simulate_uds29_exchange("doip", "ML-DSA-99")

    def test_bidirectional_adds_challenge_bytes(self):
        e1 = simulate_uds29_exchange("doip", "ML-DSA-44", bidirectional=False)
        e2 = simulate_uds29_exchange("doip", "ML-DSA-44", bidirectional=True)
        self.assertEqual(e2.verify_cert_request_bytes, e1.verify_cert_request_bytes + 18)

    def test_ecu_cert_verify_cost(self):
        e = simulate_uds29_exchange("doip", "ML-DSA-44")
        self.assertAlmostEqual(e.ecu_cert_verify_ms, C.AURIX_300MHZ.verify_ms("ML-DSA-44") + 0.05)
        self.assertAlmostEqual(e.ecu_proof_verify_ms, C.AURIX_300MHZ.verify_ms("ML-DSA-44"))

    def test_cache_ref_cert_verify_cheap(self):
        e = simulate_uds29_exchange("doip", "ML-DSA-44", cert_path="cache_ref")
        self.assertEqual(e.ecu_cert_verify_ms, C.AURIX_300MHZ.sha256_verify_ms)


class TestArtifactTable(unittest.TestCase):
    def setUp(self):
        self.rows = {r["artifact"]: r for r in artifact_frame_table()}

    def test_table_has_rows(self):
        self.assertGreaterEqual(len(self.rows), 12)

    def test_ml_dsa_44_signature_frames(self):
        r = self.rows["ML-DSA-44 signature"]
        self.assertEqual(r["bytes"], 2420)
        self.assertEqual(r["classic_frames"], 347)
        self.assertEqual(r["canfd2m_frames"], 40)

    def test_hybrid_cert_classic_none(self):
        r = self.rows["Hybrid cert ECDSA+ML-DSA-44"]
        self.assertIsNone(r["classic_frames"])
        self.assertIsNotNone(r["canfd2m_frames"])

    def test_hybrid_cert_canfd_frames(self):
        r = self.rows["Hybrid cert ECDSA+ML-DSA-44"]
        self.assertEqual(r["bytes"], 4169)
        self.assertEqual(r["canfd2m_frames"], 68)
        self.assertEqual(r["doip_frames"], 3)

    def test_mlkem512_ciphertext_frames(self):
        r = self.rows["ML-KEM-512 ciphertext"]
        self.assertEqual(r["bytes"], 768)
        self.assertEqual(r["canfd2m_frames"], 14)

    def test_every_row_has_doip_and_canfd(self):
        for name, r in self.rows.items():
            self.assertIsNotNone(r["canfd2m_frames"], name)
            self.assertIsNotNone(r["doip_frames"], name)

    def test_wire_ms_monotonic_classic_gt_fd(self):
        r = self.rows["ML-DSA-44 signature"]
        self.assertGreater(r["classic_wire_ms"], r["canfd2m_wire_ms"])
        self.assertLess(r["doip_wire_ms"], 1.0)


class TestFloodModel(unittest.TestCase):
    def test_crypto_queue_fifo(self):
        q = CryptoQueue()
        s1, f1 = q.submit(0.0, 10.0)
        s2, f2 = q.submit(5.0, 10.0)
        self.assertEqual(s1, 0.0)
        self.assertEqual(f1, 10.0)
        self.assertEqual(s2, 10.0)
        self.assertEqual(f2, 20.0)
        self.assertEqual(q.serviced, 2)

    def test_doip_no_rate_limit_exceeds_deadline(self):
        r = simulate_verify_flood("doip", rate_limit=False, duration_s=5.0, legit_arrival_s=1.0)
        self.assertFalse(r.legit_within_deadline)
        self.assertGreater(r.legit_wait_ms, r.p2_deadline_ms)

    def test_doip_rate_limit_protects(self):
        r = simulate_verify_flood("doip", rate_limit=True, duration_s=5.0, legit_arrival_s=1.0)
        self.assertTrue(r.legit_within_deadline)
        self.assertLessEqual(r.serviced_requests, 5)

    def test_canfd5m_flood_characteristic(self):
        r = simulate_verify_flood("canfd5m", rate_limit=False, duration_s=3.0, legit_arrival_s=1.0)
        self.assertGreater(r.offered_requests, 50)

    def test_small_legit_delay_with_rate_limit(self):
        r = simulate_verify_flood("doip", rate_limit=True, legit_arrival_s=2.0)
        self.assertLess(r.legit_wait_ms, 100.0)


if __name__ == "__main__":
    unittest.main()
