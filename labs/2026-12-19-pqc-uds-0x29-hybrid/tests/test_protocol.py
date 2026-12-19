import unittest

from pqcuds import constants as C
from pqcuds.crypto import LabPQC, cert_hash_bytes, sign_proof_of_ownership
from pqcuds.pki import CertificateCache
from pqcuds.protocol import (
    HARDENED,
    VULN_ALLOW_DOWNGRADE,
    VULN_CACHE_NO_EPOCH,
    VULN_TRUNCATED_FALLBACK,
    EcuPolicy,
    PqcUds29Ecu,
    Trace,
    authenticate_tester,
    build_config_request,
    build_proof_request,
    build_verify_cert_request,
    nrc_response,
    parse_challenge,
    parse_negative,
)


class TestHappyPath(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = LabPQC()
        cls.id44 = cls.lab.issue_identity("Happy 44", role="OEM_ENGINEER", dsa="ML-DSA-44")
        cls.id65 = cls.lab.issue_identity("Happy 65", role="DEALER_TECH", dsa="ML-DSA-65")

    def test_hybrid_44_authentication(self):
        ecu = PqcUds29Ecu(self.lab, HARDENED)
        trace = Trace()
        res = authenticate_tester(ecu, self.id44, trace)
        self.assertTrue(res["authenticated"])
        self.assertEqual(res["role"], "OEM_ENGINEER")
        self.assertEqual(ecu.authenticated_role, "OEM_ENGINEER")
        self.assertEqual(ecu.session_algo, "ML-DSA-44")
        self.assertIn("uds29.authenticated", [e.event for e in trace.events])

    def test_hybrid_65_authentication(self):
        ecu = PqcUds29Ecu(self.lab, HARDENED)
        res = authenticate_tester(ecu, self.id65)
        self.assertTrue(res["authenticated"])
        self.assertEqual(res["role"], "DEALER_TECH")
        self.assertEqual(ecu.session_algo, "ML-DSA-65")

    def test_cache_ref_authentication(self):
        ecu_cache = CertificateCache(1)
        ecu_cache.provision(self.id44.cert)
        ecu = PqcUds29Ecu(self.lab, HARDENED, cache=ecu_cache)
        trace = Trace()
        res = authenticate_tester(ecu, self.id44, trace, use_cache_ref=True)
        self.assertTrue(res["authenticated"])
        self.assertEqual(res["role"], "OEM_ENGINEER")
        self.assertLess(res["request_cert_bytes"], 20)
        events = [e.event for e in trace.events]
        self.assertIn("uds29.cache_ref", events)
        self.assertIn("uds29.challenge_issued", events)

    def test_config_response_advertises_hybrid(self):
        ecu = PqcUds29Ecu(self.lab, HARDENED)
        trace = Trace()
        ecu.bind_trace(trace)
        resp = ecu.handle_configuration()
        self.assertEqual(resp[:4], bytes([0x69, 0x08, 0x02, 2]))
        self.assertEqual(list(resp[4:]), [C.ALG_ID_HYBRID_44, C.ALG_ID_HYBRID_65])
        cfg = [e for e in trace.events if e.event == "uds29.config"][0]
        self.assertTrue(cfg.data["advertises_hybrid"])
        self.assertFalse(cfg.data["advertises_classical"])

    def test_deauthenticate_resets(self):
        ecu = PqcUds29Ecu(self.lab, HARDENED)
        authenticate_tester(ecu, self.id44)
        resp = ecu.handle_deauthenticate()
        self.assertEqual(resp, bytes([0x69, 0x00, 0x10]))
        self.assertIsNone(ecu.authenticated_role)
        self.assertEqual(ecu.state, "UNAUTHENTICATED")

    def test_proof_without_cert_returns_sequence_error(self):
        ecu = PqcUds29Ecu(self.lab, HARDENED)
        resp = ecu.handle_proof_of_ownership(build_proof_request(bytes(100)))
        self.assertEqual(parse_negative(resp), C.NRC_REQUEST_SEQUENCE_ERROR)

    def test_unsupported_subfunction(self):
        ecu = PqcUds29Ecu(self.lab, HARDENED)
        resp = ecu.handle_verify_certificate(bytes([0x29, 0x07, 0x00, 0x00, 0x00]))
        self.assertEqual(parse_negative(resp), C.NRC_SUBFUNCTION_NOT_SUPPORTED)

    def test_wrong_challenge_proof_rejected(self):
        ecu = PqcUds29Ecu(self.lab, HARDENED)
        trace = Trace()
        ecu.bind_trace(trace)
        resp = ecu.handle_verify_certificate(build_verify_cert_request(self.id44.cert.to_bytes()))
        challenge = parse_challenge(resp)
        bad_proof = sign_proof_of_ownership(self.id44, challenge + b"\x00", self.id44.cert.cert_hash)
        resp2 = ecu.handle_proof_of_ownership(build_proof_request(bad_proof))
        self.assertEqual(parse_negative(resp2), C.NRC_OWNERSHIP_VERIFICATION_FAILED)
        self.assertEqual(ecu.state, "UNAUTHENTICATED")

    def test_classical_cert_rejected_hardened(self):
        classical = self.lab.issue_identity("Legacy", role="OEM_ENGINEER", dsa=None)
        ecu = PqcUds29Ecu(self.lab, HARDENED)
        trace = Trace()
        ecu.bind_trace(trace)
        resp = ecu.handle_verify_certificate(build_verify_cert_request(classical.cert.to_bytes()))
        self.assertEqual(parse_negative(resp), C.NRC_CERT_INVALID_CONTENT)
        self.assertIn("uds29.classical_under_hybrid_policy", [e.event for e in trace.events])

    def test_classical_cert_accepted_by_downgrade_policy(self):
        classical = self.lab.issue_identity("Legacy", role="OEM_ENGINEER", dsa=None)
        ecu = PqcUds29Ecu(self.lab, VULN_ALLOW_DOWNGRADE)
        res = authenticate_tester(ecu, classical)
        self.assertTrue(res["authenticated"])
        self.assertEqual(ecu.session_algo, C.PQC_ALG_CLASSICAL)

    def test_rogue_ca_rejected(self):
        rogue = self.lab.issue_identity("Rogue", role="OEM_ENGINEER", dsa="ML-DSA-44", rogue=True)
        ecu = PqcUds29Ecu(self.lab, HARDENED)
        resp = ecu.handle_verify_certificate(build_verify_cert_request(rogue.cert.to_bytes()))
        self.assertEqual(parse_negative(resp), C.NRC_CERT_INVALID_CHAIN_OF_TRUST)

    def test_tlv_length_mismatch_rejected_hardened(self):
        ecu = PqcUds29Ecu(self.lab, HARDENED)
        trace = Trace()
        ecu.bind_trace(trace)
        req = build_verify_cert_request(self.id44.cert.to_bytes())
        truncated = req[:-10]
        resp = ecu.handle_verify_certificate(truncated)
        self.assertEqual(parse_negative(resp), C.NRC_INCORRECT_MESSAGE_LENGTH)
        self.assertIn("uds29.tlv_length_mismatch", [e.event for e in trace.events])

    def test_tlv_trailing_bytes_rejected_hardened(self):
        ecu = PqcUds29Ecu(self.lab, HARDENED)
        req = build_verify_cert_request(self.id44.cert.to_bytes()) + b"\x00\x00"
        resp = ecu.handle_verify_certificate(req)
        self.assertEqual(parse_negative(resp), C.NRC_INCORRECT_MESSAGE_LENGTH)

    def test_rate_limit_after_max_failures(self):
        ecu = PqcUds29Ecu(self.lab, HARDENED)
        trace = Trace()
        ecu.bind_trace(trace)
        for _ in range(HARDENED.max_proof_attempts_per_window):
            resp = ecu.handle_verify_certificate(build_verify_cert_request(self.id44.cert.to_bytes()))
            challenge = parse_challenge(resp)
            bad = sign_proof_of_ownership(self.id44, challenge + b"\x01", self.id44.cert.cert_hash)
            r = ecu.handle_proof_of_ownership(build_proof_request(bad))
            self.assertEqual(parse_negative(r), C.NRC_OWNERSHIP_VERIFICATION_FAILED)
        resp = ecu.handle_verify_certificate(build_verify_cert_request(self.id44.cert.to_bytes()))
        challenge = parse_challenge(resp)
        good = sign_proof_of_ownership(self.id44, challenge, self.id44.cert.cert_hash)
        r = ecu.handle_proof_of_ownership(build_proof_request(good))
        self.assertEqual(parse_negative(r), C.NRC_EXCEED_NUMBER_OF_ATTEMPTS)
        self.assertIn("uds29.rate_limited", [e.event for e in trace.events])

    def test_vulnerable_no_rate_limit_allows_more_attempts(self):
        policy = HARDENED.vulnerable(rate_limit_enabled=False, max_proof_attempts_per_window=2)
        ecu = PqcUds29Ecu(self.lab, policy)
        for _ in range(4):
            resp = ecu.handle_verify_certificate(build_verify_cert_request(self.id44.cert.to_bytes()))
            challenge = parse_challenge(resp)
            bad = sign_proof_of_ownership(self.id44, challenge + b"\x01", self.id44.cert.cert_hash)
            r = ecu.handle_proof_of_ownership(build_proof_request(bad))
            self.assertEqual(parse_negative(r), C.NRC_OWNERSHIP_VERIFICATION_FAILED)

    def test_challenge_ttl_expiry(self):
        ecu = PqcUds29Ecu(self.lab, HARDENED)
        resp = ecu.handle_verify_certificate(build_verify_cert_request(self.id44.cert.to_bytes()))
        challenge = parse_challenge(resp)
        proof = sign_proof_of_ownership(self.id44, challenge, self.id44.cert.cert_hash)
        future = ecu._now() + 30.0
        r = ecu.handle_proof_of_ownership(build_proof_request(proof), now=future)
        self.assertEqual(parse_negative(r), C.NRC_OWNERSHIP_VERIFICATION_FAILED)

    def test_proof_replay_after_deauth_rejected(self):
        ecu = PqcUds29Ecu(self.lab, HARDENED)
        res = authenticate_tester(ecu, self.id44)
        self.assertTrue(res["authenticated"])
        proof = sign_proof_of_ownership(self.id44, res["challenge"], self.id44.cert.cert_hash)
        r = ecu.handle_proof_of_ownership(build_proof_request(proof))
        self.assertEqual(parse_negative(r), C.NRC_REQUEST_SEQUENCE_ERROR)

    def test_cache_ref_unknown_id(self):
        cache = CertificateCache(1)
        cache.provision(self.id65.cert)
        ecu = PqcUds29Ecu(self.lab, HARDENED, cache=cache)
        resp = ecu.handle_verify_certificate(
            build_verify_cert_request(CertificateCache.make_ref(self.id44.cert))
        )
        self.assertEqual(parse_negative(resp), C.NRC_CERT_INVALID_CERTIFICATE)

    def test_cache_ref_stale_rejected_hardened(self):
        cache = CertificateCache(1)
        cache.provision(self.id44.cert, epoch=1)
        cache.revocation_epoch = 2
        ecu = PqcUds29Ecu(self.lab, HARDENED, cache=cache)
        trace = Trace()
        ecu.bind_trace(trace)
        resp = ecu.handle_verify_certificate(
            build_verify_cert_request(CertificateCache.make_ref(self.id44.cert))
        )
        self.assertEqual(parse_negative(resp), C.NRC_CERT_INVALID_CERTIFICATE)
        self.assertIn("uds29.cache_stale_epoch", [e.event for e in trace.events])

    def test_cache_ref_stale_accepted_vulnerable(self):
        cache = CertificateCache(1)
        cache.provision(self.id44.cert, epoch=1)
        cache.revocation_epoch = 2
        ecu = PqcUds29Ecu(self.lab, VULN_CACHE_NO_EPOCH, cache=cache)
        res = authenticate_tester(ecu, self.id44, use_cache_ref=True)
        self.assertTrue(res["authenticated"])

    def test_full_cert_cache_hit(self):
        cache = CertificateCache(1)
        cache.provision(self.id44.cert)
        ecu = PqcUds29Ecu(self.lab, HARDENED, cache=cache)
        trace = Trace()
        res = authenticate_tester(ecu, self.id44, trace)
        self.assertTrue(res["authenticated"])
        ch = [e for e in trace.events if e.event == "uds29.challenge_issued"][0]
        self.assertEqual(ch.data["via"], "full_cert_cache")

    def test_revoked_full_cert_rejected(self):
        cache = CertificateCache(1)
        cache.provision(self.id44.cert)
        ecu = PqcUds29Ecu(self.lab, HARDENED, cache=cache)
        ecu.revoke(self.id44.cert, new_epoch=2)
        resp = ecu.handle_verify_certificate(build_verify_cert_request(self.id44.cert.to_bytes()))
        self.assertEqual(parse_negative(resp), C.NRC_CERT_INVALID_CERTIFICATE)

    def test_negative_response_format(self):
        self.assertEqual(nrc_response(C.NRC_CERT_INVALID_FORMAT), b"\x7f\x29\x54")
        self.assertEqual(parse_negative(b"\x7f\x29\x54"), C.NRC_CERT_INVALID_FORMAT)
        self.assertIsNone(parse_negative(b"\x69\x01\x11"))

    def test_config_request_bytes(self):
        self.assertEqual(build_config_request(), b"\x29\x08")

    def test_truncated_fallback_disabled(self):
        ecu = PqcUds29Ecu(self.lab, HARDENED)
        req = build_verify_cert_request(self.id44.cert.to_bytes())[:-50]
        resp = ecu.handle_verify_certificate(req)
        self.assertEqual(parse_negative(resp), C.NRC_INCORRECT_MESSAGE_LENGTH)

    def test_empty_request(self):
        ecu = PqcUds29Ecu(self.lab, HARDENED)
        self.assertEqual(parse_negative(ecu.handle_verify_certificate(b"")), C.NRC_INCORRECT_MESSAGE_LENGTH)


if __name__ == "__main__":
    unittest.main()
