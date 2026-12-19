import time
import unittest

from pqcuds import constants as C
from pqcuds.crypto import LabPQC
from pqcuds.pki import CertificateCache, cert_id_preimage_work_factor_bytes, short_id


class TestCertificateCache(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = LabPQC()
        cls.tester = cls.lab.issue_identity("Cache Tester 01", role="OEM_ENGINEER", dsa="ML-DSA-44")
        cls.other = cls.lab.issue_identity("Cache Tester 02", role="DEALER_TECH", dsa="ML-DSA-44")

    def test_provision_and_resolve_ref(self):
        cache = CertificateCache(revocation_epoch=1)
        cache.provision(self.tester.cert, now=time.time())
        ref = cache.make_ref(self.tester.cert)
        self.assertEqual(len(ref), C.CACHE_REF_BYTES)
        self.assertEqual(ref[0], C.CACHE_REF_TAG)
        res = cache.resolve_ref(ref, now=time.time())
        self.assertTrue(res.ok)
        self.assertEqual(res.reason, "ok")
        self.assertEqual(res.entry.role, "OEM_ENGINEER")
        self.assertEqual(res.entry.hits, 1)

    def test_parse_ref_roundtrip(self):
        ref = CertificateCache.make_ref(self.tester.cert)
        cid, prefix = CertificateCache.parse_ref(ref)
        self.assertEqual(cid, self.tester.cert.cert_id)
        self.assertEqual(prefix, self.tester.cert.cert_hash[:8])

    def test_parse_ref_malformed(self):
        self.assertIsNone(CertificateCache.parse_ref(b"\x00" * 13))
        self.assertIsNone(CertificateCache.parse_ref(b"\xC1\x00"))

    def test_unknown_id(self):
        cache = CertificateCache(1)
        ref = cache.make_ref(self.tester.cert)
        res = cache.resolve_ref(ref)
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, "unknown_id")

    def test_hash_prefix_mismatch(self):
        cache = CertificateCache(1)
        cache.provision(self.tester.cert)
        ref = bytearray(cache.make_ref(self.tester.cert))
        ref[-1] ^= 0xFF
        res = cache.resolve_ref(bytes(ref))
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, "hash_mismatch")

    def test_hash_check_disabled_accepts_wrong_prefix(self):
        cache = CertificateCache(1)
        cache.provision(self.tester.cert)
        ref = bytearray(cache.make_ref(self.tester.cert))
        ref[-1] ^= 0xFF
        res = cache.resolve_ref(bytes(ref), check_hash=False)
        self.assertTrue(res.ok)

    def test_stale_epoch_detected(self):
        cache = CertificateCache(1)
        cache.provision(self.tester.cert, epoch=1)
        cache.advance_revocation_epoch(2)
        res = cache.resolve_ref(cache.make_ref(self.tester.cert))
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, "stale_epoch")

    def test_stale_epoch_ignored_if_check_disabled(self):
        cache = CertificateCache(1)
        cache.provision(self.tester.cert, epoch=1)
        cache.advance_revocation_epoch(2)
        res = cache.resolve_ref(cache.make_ref(self.tester.cert), check_epoch=False)
        self.assertTrue(res.ok)

    def test_revoked_by_epoch_advance(self):
        cache = CertificateCache(1)
        cache.provision(self.tester.cert)
        cache.advance_revocation_epoch(2, revoked_cert_ids={self.tester.cert.cert_id})
        self.assertNotIn(self.tester.cert.cert_id, cache.entries)
        res = cache.resolve_ref(cache.make_ref(self.tester.cert))
        self.assertEqual(res.reason, "unknown_id")

    def test_revoked_id_flag(self):
        cache = CertificateCache(1)
        cache.provision(self.tester.cert)
        cache.revoked_ids.add(self.tester.cert.cert_id)
        res = cache.resolve_ref(cache.make_ref(self.tester.cert))
        self.assertEqual(res.reason, "revoked")

    def test_expired_entry(self):
        cache = CertificateCache(1)
        cache.provision(self.tester.cert, now=time.time())
        # simulate 200 days later (certificate is valid for 90 days)
        res = cache.resolve_ref(cache.make_ref(self.tester.cert), now=time.time() + 200 * 86400)
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, "expired")

    def test_lookup_full_cert_binding(self):
        cache = CertificateCache(1)
        cache.provision(self.tester.cert)
        res = cache.lookup_full_cert(self.tester.cert, bind_full_hash=True)
        self.assertTrue(res.ok)
        # a different cert with a colliding 32-bit id and different hash
        from copy import copy
        fake = copy(self.other.cert)
        fake.cert_id = self.tester.cert.cert_id
        res2 = cache.lookup_full_cert(fake, bind_full_hash=True)
        self.assertFalse(res2.ok)
        self.assertEqual(res2.reason, "hash_mismatch")
        res3 = cache.lookup_full_cert(fake, bind_full_hash=False)
        self.assertTrue(res3.ok)
        self.assertEqual(res3.entry.role, "OEM_ENGINEER")

    def test_lookup_full_cert_stale_epoch(self):
        cache = CertificateCache(1)
        cache.provision(self.tester.cert, epoch=1)
        cache.revocation_epoch = 2
        res = cache.lookup_full_cert(self.tester.cert, check_epoch=True)
        self.assertEqual(res.reason, "stale_epoch")
        res2 = cache.lookup_full_cert(self.tester.cert, check_epoch=False)
        self.assertTrue(res2.ok)

    def test_invalidate(self):
        cache = CertificateCache(1)
        cache.provision(self.tester.cert)
        self.assertTrue(cache.invalidate(self.tester.cert.cert_id))
        self.assertFalse(cache.invalidate(self.tester.cert.cert_id))

    def test_max_entries_eviction(self):
        cache = CertificateCache(1, max_entries=2)
        cache.provision(self.tester.cert, now=100)
        cache.provision(self.other.cert, now=200)
        third = self.lab.issue_identity("Third", role="SUPPLIER_TEST", dsa="ML-DSA-44")
        cache.provision(third.cert, now=300)
        self.assertEqual(len(cache.entries), 2)
        self.assertIn(third.cert.cert_id, cache.entries)
        self.assertIn(self.other.cert.cert_id, cache.entries)

    def test_stats(self):
        cache = CertificateCache(3)
        cache.provision(self.tester.cert)
        st = cache.stats()
        self.assertEqual(st["entries"], 1)
        self.assertEqual(st["revocation_epoch"], 3)

    def test_short_id_helper(self):
        blob = b"some-certificate-bytes"
        self.assertEqual(short_id(blob), __import__("hashlib").sha256(blob).digest()[:4])
        self.assertEqual(cert_id_preimage_work_factor_bytes(), 4)


if __name__ == "__main__":
    unittest.main()
