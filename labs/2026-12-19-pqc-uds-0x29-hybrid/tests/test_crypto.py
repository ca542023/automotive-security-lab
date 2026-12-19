import hashlib
import unittest
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidSignature

from pqcuds import constants as C
from pqcuds.crypto import (
    CertificateError,
    HybridCert,
    HybridCryptoError,
    HybridKemServer,
    HybridSignature,
    LabPQC,
    ProofError,
    _ecdsa_raw_to_der,
    benchmark_host_crypto,
    cert_hash_bytes,
    cert_public_keys,
    hybrid_kem_client_init,
    hybrid_kem_server_finish,
    identity_public_keys,
    proof_message,
    sign_proof_of_ownership,
    verify_certificate,
    verify_proof_of_ownership,
)


class TestHybridCertificates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = LabPQC()

    def test_ca_both_keys(self):
        self.assertIsNotNone(self.lab.ca_cert)
        pub44 = self.lab.ca_mldsa_pub("ML-DSA-44")
        self.assertEqual(len(pub44.public_bytes_raw()), 1312)

    def test_issue_hybrid_44_cert(self):
        ident = self.lab.issue_identity("Tester 44", role="OEM_ENGINEER", dsa="ML-DSA-44")
        cert = ident.cert
        self.assertTrue(cert.is_hybrid)
        self.assertEqual(cert.pqc_alg, "ML-DSA-44")
        self.assertEqual(cert.role, "OEM_ENGINEER")
        self.assertEqual(len(cert.pqc_pub), 1312)
        self.assertEqual(len(cert.pqc_sig), 2420)
        self.assertEqual(len(cert.cert_id), 4)
        self.assertEqual(len(cert.cert_hash), 32)

    def test_issue_hybrid_65_cert(self):
        ident = self.lab.issue_identity("Tester 65", role="DEALER_TECH", dsa="ML-DSA-65")
        self.assertEqual(ident.cert.pqc_alg, "ML-DSA-65")
        self.assertEqual(len(ident.cert.pqc_pub), 1952)
        self.assertEqual(len(ident.cert.pqc_sig), 3309)

    def test_verify_hybrid_44(self):
        ident = self.lab.issue_identity("Tester A", role="OEM_ENGINEER", dsa="ML-DSA-44")
        verify_certificate(
            ident.cert, self.lab.ca_ec_priv, self.lab.ca_cert,
            self.lab.ca_mldsa_keys, require_pqc=True,
        )

    def test_verify_hybrid_65(self):
        ident = self.lab.issue_identity("Tester B", role="OEM_ENGINEER", dsa="ML-DSA-65")
        verify_certificate(
            ident.cert, self.lab.ca_ec_priv, self.lab.ca_cert,
            self.lab.ca_mldsa_keys, require_pqc=True,
        )

    def test_classical_cert_verified_if_not_required(self):
        ident = self.lab.issue_identity("Legacy", role="DEALER_TECH", dsa=None)
        self.assertFalse(ident.cert.is_hybrid)
        verify_certificate(
            ident.cert, self.lab.ca_ec_priv, self.lab.ca_cert,
            self.lab.ca_mldsa_keys, require_pqc=False,
        )

    def test_classical_cert_rejected_when_pqc_required(self):
        ident = self.lab.issue_identity("Legacy", role="DEALER_TECH", dsa=None)
        with self.assertRaises(CertificateError) as ctx:
            verify_certificate(
                ident.cert, self.lab.ca_ec_priv, self.lab.ca_cert,
                self.lab.ca_mldsa_keys, require_pqc=True,
            )
        self.assertEqual(ctx.exception.nrc, C.NRC_CERT_INVALID_CONTENT)

    def test_rogue_ca_rejected_chain(self):
        ident = self.lab.issue_identity("Rogue", role="OEM_ENGINEER", dsa="ML-DSA-44", rogue=True)
        with self.assertRaises(CertificateError) as ctx:
            verify_certificate(
                ident.cert, self.lab.ca_ec_priv, self.lab.ca_cert,
                self.lab.ca_mldsa_keys, require_pqc=True,
            )
        self.assertEqual(ctx.exception.nrc, C.NRC_CERT_INVALID_CHAIN_OF_TRUST)

    def test_expired_cert_rejected(self):
        past = datetime.now(timezone.utc) - timedelta(days=30)
        ident = self.lab.issue_identity(
            "Expired", role="OEM_ENGINEER", dsa="ML-DSA-44",
            not_before=past - timedelta(days=30), not_after=past,
        )
        with self.assertRaises(CertificateError) as ctx:
            verify_certificate(
                ident.cert, self.lab.ca_ec_priv, self.lab.ca_cert,
                self.lab.ca_mldsa_keys, require_pqc=True,
            )
        self.assertEqual(ctx.exception.nrc, C.NRC_CERT_VERIFICATION_FAILED)

    def test_tampered_pqc_signature_rejected(self):
        ident = self.lab.issue_identity("Tamper PQC", role="OEM_ENGINEER", dsa="ML-DSA-44")
        bad_sig = bytearray(ident.cert.pqc_sig)
        bad_sig[10] ^= 0xFF
        cert = HybridCert(
            ident.cert.x509_obj, ident.cert.der, ident.cert.pqc_alg,
            ident.cert.pqc_pub, bytes(bad_sig), ident.cert.cert_id, ident.cert.cert_hash,
        )
        with self.assertRaises(CertificateError) as ctx:
            verify_certificate(
                cert, self.lab.ca_ec_priv, self.lab.ca_cert,
                self.lab.ca_mldsa_keys, require_pqc=True,
            )
        self.assertEqual(ctx.exception.nrc, C.NRC_CERT_INVALID_SIGNATURE)

    def test_tampered_der_signature_rejected(self):
        ident = self.lab.issue_identity("Tamper DER", role="OEM_ENGINEER", dsa="ML-DSA-44")
        obj = ident.cert.x509_obj
        # flip the last byte of the ECDSA signature value inside the DER certificate copy
        import dataclasses
        sig = bytearray(obj.signature)
        sig[-1] ^= 0xFF
        # construct a copy via x509 parsing is not possible without re-encoding; instead
        # verify the raw signature against TBS to prove tampering is detected
        from cryptography.hazmat.primitives.asymmetric import ec
        with self.assertRaises(InvalidSignature):
            self.lab.ca_ec_pub.verify(bytes(sig), obj.tbs_certificate_bytes,
                                      ec.ECDSA(obj.signature_hash_algorithm))
        # and confirm original passes
        self.lab.ca_ec_pub.verify(obj.signature, obj.tbs_certificate_bytes,
                                  ec.ECDSA(obj.signature_hash_algorithm))

    def test_algorithm_not_in_allowed_set(self):
        ident = self.lab.issue_identity("Only 44", role="OEM_ENGINEER", dsa="ML-DSA-44")
        with self.assertRaises(CertificateError) as ctx:
            verify_certificate(
                ident.cert, self.lab.ca_ec_priv, self.lab.ca_cert,
                self.lab.ca_mldsa_keys, require_pqc=True, allowed_algs={"ML-DSA-65"},
            )
        self.assertEqual(ctx.exception.nrc, C.NRC_CERT_INVALID_SCOPE)

    def test_serialize_roundtrip_hybrid(self):
        ident = self.lab.issue_identity("Roundtrip", role="SUPPLIER_TEST", dsa="ML-DSA-44")
        blob = ident.cert.to_bytes()
        cert2 = HybridCert.from_bytes(blob)
        self.assertEqual(cert2.cert_hash, ident.cert.cert_hash)
        self.assertEqual(cert2.cert_id, ident.cert.cert_id)
        self.assertEqual(cert2.role, "SUPPLIER_TEST")
        self.assertEqual(cert2.pqc_alg, "ML-DSA-44")
        verify_certificate(
            cert2, self.lab.ca_ec_priv, self.lab.ca_cert,
            self.lab.ca_mldsa_keys, require_pqc=True,
        )

    def test_serialize_roundtrip_classical(self):
        ident = self.lab.issue_identity("Classic", role="DEALER_TECH", dsa=None)
        cert2 = HybridCert.from_bytes(ident.cert.to_bytes())
        self.assertFalse(cert2.is_hybrid)
        self.assertEqual(cert2.cert_hash, ident.cert.cert_hash)
        self.assertEqual(cert2.role, "DEALER_TECH")

    def test_serialize_bad_version(self):
        ident = self.lab.issue_identity("Bad ver", role="DEALER_TECH", dsa="ML-DSA-44")
        blob = bytearray(ident.cert.to_bytes())
        blob[0] = 9
        with self.assertRaises(CertificateError) as ctx:
            HybridCert.from_bytes(bytes(blob))
        self.assertEqual(ctx.exception.nrc, C.NRC_CERT_INVALID_FORMAT)

    def test_serialize_truncated(self):
        ident = self.lab.issue_identity("Trunc", role="DEALER_TECH", dsa="ML-DSA-44")
        blob = ident.cert.to_bytes()
        with self.assertRaises(CertificateError) as ctx:
            HybridCert.from_bytes(blob[:-100])
        self.assertEqual(ctx.exception.nrc, C.NRC_CERT_INVALID_FORMAT)

    def test_cert_public_keys(self):
        ident = self.lab.issue_identity("Keys", role="OEM_ENGINEER", dsa="ML-DSA-65")
        ec_pub, mldsa_pub = cert_public_keys(ident.cert)
        self.assertEqual(ec_pub.public_numbers(), ident.ec_public.public_numbers())
        self.assertEqual(mldsa_pub.public_bytes_raw(), ident.mldsa_public.public_bytes_raw())

    def test_cert_hash_binds_pqc_note(self):
        ident = self.lab.issue_identity("Hash", role="OEM_ENGINEER", dsa="ML-DSA-44")
        h1 = cert_hash_bytes(ident.cert.der, ident.cert.pqc_alg, ident.cert.pqc_pub, ident.cert.pqc_sig)
        h2 = cert_hash_bytes(ident.cert.der, None, b"", b"")
        self.assertNotEqual(h1, h2)
        self.assertEqual(h1, ident.cert.cert_hash)


class TestHybridProofOfOwnership(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = LabPQC()
        cls.ident44 = cls.lab.issue_identity("PoO 44", role="OEM_ENGINEER", dsa="ML-DSA-44")
        cls.ident65 = cls.lab.issue_identity("PoO 65", role="OEM_ENGINEER", dsa="ML-DSA-65")
        cls.ident_cl = cls.lab.issue_identity("PoO classical", role="DEALER_TECH", dsa=None)
        cls.challenge = hashlib.sha256(b"challenge-1").digest()

    def test_hybrid_44_proof_verifies(self):
        ident = self.ident44
        proof = sign_proof_of_ownership(ident, self.challenge, ident.cert.cert_hash)
        ec_pub, mldsa_pub = identity_public_keys(ident)
        verify_proof_of_ownership(proof, ec_pub, mldsa_pub, self.challenge, ident.cert.cert_hash)
        sig = HybridSignature.from_bytes(proof)
        self.assertTrue(sig.is_hybrid)
        self.assertEqual(len(sig.classical_sig), 64)
        self.assertEqual(len(sig.pqc_sig), 2420)

    def test_hybrid_65_proof_verifies(self):
        ident = self.ident65
        proof = sign_proof_of_ownership(ident, self.challenge, ident.cert.cert_hash)
        ec_pub, mldsa_pub = identity_public_keys(ident)
        verify_proof_of_ownership(proof, ec_pub, mldsa_pub, self.challenge, ident.cert.cert_hash)
        self.assertEqual(len(HybridSignature.from_bytes(proof).pqc_sig), 3309)

    def test_proof_wrong_challenge(self):
        ident = self.ident44
        proof = sign_proof_of_ownership(ident, self.challenge, ident.cert.cert_hash)
        ec_pub, mldsa_pub = identity_public_keys(ident)
        with self.assertRaises(ProofError) as ctx:
            verify_proof_of_ownership(proof, ec_pub, mldsa_pub, bytes(32), ident.cert.cert_hash)
        self.assertEqual(ctx.exception.nrc, C.NRC_OWNERSHIP_VERIFICATION_FAILED)

    def test_proof_wrong_cert_hash(self):
        ident = self.ident44
        proof = sign_proof_of_ownership(ident, self.challenge, ident.cert.cert_hash)
        ec_pub, mldsa_pub = identity_public_keys(ident)
        with self.assertRaises(ProofError):
            verify_proof_of_ownership(proof, ec_pub, mldsa_pub, self.challenge, bytes(32))

    def test_corrupted_classical_leg_rejected(self):
        ident = self.ident44
        proof = bytearray(sign_proof_of_ownership(ident, self.challenge, ident.cert.cert_hash))
        proof[10] ^= 0xFF  # inside classical signature
        ec_pub, mldsa_pub = identity_public_keys(ident)
        with self.assertRaises(ProofError) as ctx:
            verify_proof_of_ownership(bytes(proof), ec_pub, mldsa_pub, self.challenge, ident.cert.cert_hash)
        self.assertEqual(ctx.exception.nrc, C.NRC_OWNERSHIP_VERIFICATION_FAILED)

    def test_corrupted_pqc_leg_rejected(self):
        ident = self.ident44
        proof = bytearray(sign_proof_of_ownership(ident, self.challenge, ident.cert.cert_hash))
        proof[-1] ^= 0xFF  # last byte of ML-DSA signature
        ec_pub, mldsa_pub = identity_public_keys(ident)
        with self.assertRaises(ProofError) as ctx:
            verify_proof_of_ownership(bytes(proof), ec_pub, mldsa_pub, self.challenge, ident.cert.cert_hash)
        self.assertEqual(ctx.exception.nrc, C.NRC_OWNERSHIP_VERIFICATION_FAILED)

    def test_classical_only_proof_rejected_when_pqc_required(self):
        ident = self.ident44
        proof = sign_proof_of_ownership(ident, self.challenge, ident.cert.cert_hash, include_pqc=False)
        ec_pub, mldsa_pub = identity_public_keys(ident)
        with self.assertRaises(ProofError) as ctx:
            verify_proof_of_ownership(proof, ec_pub, mldsa_pub, self.challenge, ident.cert.cert_hash,
                                      require_pqc=True)
        self.assertEqual(ctx.exception.nrc, C.NRC_CERT_INVALID_SCOPE)

    def test_classical_only_proof_accepted_when_allowed(self):
        ident = self.ident44
        proof = sign_proof_of_ownership(ident, self.challenge, ident.cert.cert_hash, include_pqc=False)
        ec_pub, mldsa_pub = identity_public_keys(ident)
        verify_proof_of_ownership(proof, ec_pub, mldsa_pub, self.challenge, ident.cert.cert_hash,
                                  require_pqc=False)

    def test_classical_identity_cannot_produce_hybrid_proof(self):
        ident = self.ident_cl
        proof = sign_proof_of_ownership(ident, self.challenge, ident.cert.cert_hash, include_pqc=False)
        ec_pub, _ = identity_public_keys(ident)
        with self.assertRaises(ProofError) as ctx:
            verify_proof_of_ownership(proof, ec_pub, None, self.challenge, ident.cert.cert_hash,
                                      require_pqc=True)
        self.assertEqual(ctx.exception.nrc, C.NRC_CERT_INVALID_SCOPE)

    def test_algorithm_key_type_mismatch(self):
        # ML-DSA-65 proof checked against an ML-DSA-44 public key
        ident44 = self.ident44
        proof65 = sign_proof_of_ownership(self.ident65, self.challenge, ident44.cert.cert_hash)
        ec_pub, mldsa44_pub = identity_public_keys(ident44)
        with self.assertRaises(ProofError) as ctx:
            verify_proof_of_ownership(proof65, ec_pub, mldsa44_pub, self.challenge, ident44.cert.cert_hash)
        self.assertEqual(ctx.exception.nrc, C.NRC_OWNERSHIP_VERIFICATION_FAILED)

    def test_malformed_container(self):
        with self.assertRaises(ProofError):
            HybridSignature.from_bytes(b"\x01\x44\x00")
        with self.assertRaises(ProofError):
            HybridSignature.from_bytes(b"\x09\x44" + bytes(10))

    def test_proof_message_domain_sep(self):
        m = proof_message(b"abc", b"def")
        self.assertTrue(m.startswith(C.POWN_CONTEXT))

    def test_ecdsa_raw_der_roundtrip(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        key = ec.generate_private_key(ec.SECP256R1())
        der = key.sign(b"x", ec.ECDSA(hashes.SHA256()))
        from pqcuds.crypto import _ecdsa_sig_to_raw
        raw = _ecdsa_sig_to_raw(der)
        self.assertEqual(len(raw), 64)
        key.public_key().verify(_ecdsa_raw_to_der(raw), b"x", ec.ECDSA(hashes.SHA256()))


class TestHybridKem(unittest.TestCase):
    def test_handshake_equal_session_key(self):
        server = HybridKemServer.generate()
        msg = hybrid_kem_client_init(server.public_material())
        key = hybrid_kem_server_finish(server, msg)
        self.assertEqual(len(key), 32)
        self.assertEqual(key, msg.session_key)

    def test_message_sizes(self):
        server = HybridKemServer.generate()
        msg = hybrid_kem_client_init(server.public_material())
        self.assertEqual(len(msg.ecdh_public), 65)
        self.assertEqual(len(msg.mlkem_ciphertext), 1088)
        self.assertEqual(len(msg.session_key), 32)

    def test_tampered_mlkem_ciphertext_changes_key(self):
        server = HybridKemServer.generate()
        msg = hybrid_kem_client_init(server.public_material())
        bad_ct = bytearray(msg.mlkem_ciphertext)
        bad_ct[0] ^= 0x01
        tampered = type(msg)(msg.ecdh_public, bytes(bad_ct), msg.session_key)
        # ML-KEM uses implicit rejection: decapsulation returns a different key, no exception
        key = hybrid_kem_server_finish(server, tampered)
        self.assertNotEqual(key, msg.session_key)

    def test_tampered_ecdh_public_changes_key(self):
        server = HybridKemServer.generate()
        msg = hybrid_kem_client_init(server.public_material())
        # replace client's ephemeral ECDH public key with another valid key
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        other = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        tampered = type(msg)(other, msg.mlkem_ciphertext, msg.session_key)
        key = hybrid_kem_server_finish(server, tampered)
        self.assertNotEqual(key, msg.session_key)

    def test_bad_ecdh_length_raises(self):
        server = HybridKemServer.generate()
        msg = hybrid_kem_client_init(server.public_material())
        bad = type(msg)(b"\x04" * 10, msg.mlkem_ciphertext, msg.session_key)
        with self.assertRaises(HybridCryptoError):
            hybrid_kem_server_finish(server, bad)

    def test_server_public_material_sizes(self):
        server = HybridKemServer.generate()
        pub = server.public_material()
        self.assertEqual(len(pub["ecdh_public"]), 65)
        self.assertEqual(len(pub["mlkem_public"]), 1184)


class TestHostBenchmark(unittest.TestCase):
    def test_benchmark_keys_and_positive(self):
        res = benchmark_host_crypto()
        for k in ("ecdsa_sign_ms", "ecdsa_verify_ms", "ML-DSA-44_sign_ms", "ML-DSA-44_verify_ms",
                  "ML-DSA-65_verify_ms", "ML-KEM-768_encap_ms", "ML-KEM-768_decap_ms", "ecdh_p256_ms"):
            self.assertIn(k, res)
            self.assertGreater(res[k], 0.0)
        self.assertLess(res["ML-DSA-44_verify_ms"], 50.0)


if __name__ == "__main__":
    unittest.main()
