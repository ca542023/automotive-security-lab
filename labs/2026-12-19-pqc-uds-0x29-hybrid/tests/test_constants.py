import unittest

from pqcuds import constants as C


class TestNistSizes(unittest.TestCase):
    def test_mlkem_512_sizes_fips203(self):
        self.assertEqual(C.MLKEM_SIZES["ML-KEM-512"], {"ek": 800, "dk": 1632, "ct": 768, "ss": 32})

    def test_mlkem_768_sizes_fips203(self):
        self.assertEqual(C.MLKEM_SIZES["ML-KEM-768"], {"ek": 1184, "dk": 2400, "ct": 1088, "ss": 32})

    def test_mlkem_1024_sizes_fips203(self):
        self.assertEqual(C.MLKEM_SIZES["ML-KEM-1024"], {"ek": 1568, "dk": 3168, "ct": 1568, "ss": 32})

    def test_mldsa_44_sizes_fips204(self):
        self.assertEqual(C.MLDSA_SIZES["ML-DSA-44"], {"pk": 1312, "sk": 2560, "sig": 2420})

    def test_mldsa_65_sizes_fips204(self):
        self.assertEqual(C.MLDSA_SIZES["ML-DSA-65"], {"pk": 1952, "sk": 4032, "sig": 3309})

    def test_mldsa_87_sizes_fips204(self):
        self.assertEqual(C.MLDSA_SIZES["ML-DSA-87"], {"pk": 2592, "sk": 4896, "sig": 4627})

    def test_unknown_mldsa_raises(self):
        with self.assertRaises(ValueError):
            C.pqc_cert_bytes("ML-DSA-99")


class TestSizeModels(unittest.TestCase):
    def test_classical_cert_size(self):
        self.assertEqual(C.classical_cert_bytes(), 300 + 65 + 72)

    def test_hybrid_cert_44_size(self):
        self.assertEqual(C.pqc_cert_bytes("ML-DSA-44"), 300 + 65 + 72 + 1312 + 2420)

    def test_hybrid_cert_65_size(self):
        self.assertEqual(C.pqc_cert_bytes("ML-DSA-65"), 300 + 65 + 72 + 1952 + 3309)

    def test_pqc_only_cert_44_below_isotp_limit(self):
        self.assertLess(C.pqc_cert_bytes("ML-DSA-44", with_classical=False), 4095)

    def test_hybrid_cert_44_exceeds_classic_isotp_limit(self):
        self.assertGreater(C.pqc_cert_bytes("ML-DSA-44"), 4095)

    def test_hybrid_cert_65_exceeds_classic_isotp_limit(self):
        self.assertGreater(C.pqc_cert_bytes("ML-DSA-65"), 4095)

    def test_hybrid_sig_44_size(self):
        # version + alg + 2 lengths + raw ECDSA 64 + ML-DSA-44 2420
        self.assertEqual(C.hybrid_sig_bytes("ML-DSA-44"), 1 + 1 + 2 + 64 + 2 + 2420)

    def test_hybrid_sig_65_size(self):
        self.assertEqual(C.hybrid_sig_bytes("ML-DSA-65"), 1 + 1 + 2 + 64 + 2 + 3309)

    def test_classical_proof_container_size(self):
        self.assertEqual(C.hybrid_sig_bytes(None), 1 + 1 + 2 + 64 + 2)

    def test_uds_verify_cert_request_overhead(self):
        self.assertEqual(C.uds_verify_cert_request_bytes(437), 5 + 437)

    def test_uds_verify_cert_request_bidirectional_adds_challenge(self):
        self.assertEqual(C.uds_verify_cert_request_bytes(437, bidirectional=True), 5 + 437 + 18)

    def test_uds_cache_ref_request_bytes(self):
        self.assertEqual(C.uds_cache_ref_request_bytes(), 5 + 13)

    def test_uds_proof_request_bytes(self):
        self.assertEqual(C.uds_proof_request_bytes(2490), 4 + 2490)

    def test_cache_ref_constant(self):
        self.assertEqual(C.CACHE_REF_BYTES, 13)

    def test_kem_sizes_512(self):
        s = C.kem_hybrid_artifact_sizes("ML-KEM-512")
        self.assertEqual(s["mlkem_ciphertext"], 768)
        self.assertEqual(s["mlkem_public_key"], 800)
        self.assertEqual(s["client_message"], 65 + 2 + 768)

    def test_kem_sizes_768(self):
        s = C.kem_hybrid_artifact_sizes("ML-KEM-768")
        self.assertEqual(s["mlkem_ciphertext"], 1088)
        self.assertEqual(s["mlkem_public_key"], 1184)

    def test_kem_unknown_raises(self):
        with self.assertRaises(ValueError):
            C.kem_hybrid_artifact_sizes("ML-KEM-999")

    def test_alg_id_mapping(self):
        self.assertEqual(C.ALG_ID_TO_MLDSA[C.ALG_ID_HYBRID_44], "ML-DSA-44")
        self.assertEqual(C.ALG_ID_TO_MLDSA[C.ALG_ID_HYBRID_65], "ML-DSA-65")
        self.assertIsNone(C.ALG_ID_TO_MLDSA[C.ALG_ID_CLASSICAL])
        self.assertEqual(C.MLDSA_TO_ALG_ID["ML-DSA-44"], 0x44)


class TestProfiles(unittest.TestCase):
    def test_bus_profile_names(self):
        self.assertEqual(set(C.BUS_PROFILES), {"classic", "canfd2m", "canfd5m", "doip"})

    def test_classic_isotp_limit_4095(self):
        self.assertEqual(C.CLASSIC_CAN_500K.isotp_max_payload, 4095)

    def test_canfd_data_rates(self):
        self.assertEqual(C.CAN_FD_2M.data_bitrate_bps, 2_000_000)
        self.assertEqual(C.CAN_FD_5M.data_bitrate_bps, 5_000_000)

    def test_doip_mtu_1500(self):
        self.assertEqual(C.DOIP_100M.mtu, 1500)
        self.assertEqual(C.DOIP_100M.max_frame_payload, 1460)

    def test_ecu_verify_ms(self):
        self.assertEqual(C.AURIX_300MHZ.verify_ms("ML-DSA-44"), 0.5 + 15.0)
        self.assertEqual(C.AURIX_300MHZ.verify_ms(None), 0.5)
        self.assertEqual(C.AURIX_300MHZ.verify_ms("ML-DSA-65", with_classical=False), 30.0)

    def test_ecu_verify_ms_unknown(self):
        with self.assertRaises(ValueError):
            C.AURIX_300MHZ.verify_ms("ML-DSA-00")


if __name__ == "__main__":
    unittest.main()
