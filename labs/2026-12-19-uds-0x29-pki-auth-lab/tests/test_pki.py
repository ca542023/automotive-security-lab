"""PKI / certificate verification tests (NRC mapping of every failure mode)."""

import unittest
from datetime import timedelta

from uds29.constants import NRC, UDS29_ECU_EKU_OID, Role
from uds29.lab_pki import build_lab_pki
from uds29.pki import (
    CertificateVerifyError,
    TrustStore,
    get_role,
    issue_leaf_certificate,
    issue_self_signed_certificate,
    make_crl,
    verify_certificate,
)

PKI = None


def setUpModule():
    global PKI
    PKI = build_lab_pki()


class CertificateTestBase(unittest.TestCase):
    def assertVerifyNrc(self, der: bytes, expected: NRC, trust_store=None, now=None, **kwargs):
        store = trust_store if trust_store is not None else PKI.trust_store
        with self.assertRaises(CertificateVerifyError) as ctx:
            verify_certificate(der, store, now or PKI.now, **kwargs)
        self.assertEqual(ctx.exception.nrc, expected, msg=f"detail: {ctx.exception.detail}")
        return ctx.exception


class TestValidCertificates(CertificateTestBase):
    def test_valid_oem_tester(self):
        cert, role = verify_certificate(PKI.oem_tester.der, PKI.trust_store, PKI.now)
        self.assertEqual(role, Role.OEM_ENGINEER)
        self.assertEqual(cert.subject.rfc4514_string(), "CN=OEM Engineering Tester 01,O=AutoSecLab")

    def test_valid_dealer_and_supplier_roles(self):
        _, dealer_role = verify_certificate(PKI.dealer_tester.der, PKI.trust_store, PKI.now)
        _, supplier_role = verify_certificate(PKI.supplier_tester.der, PKI.trust_store, PKI.now)
        self.assertEqual(dealer_role, Role.DEALER_TECH)
        self.assertEqual(supplier_role, Role.SUPPLIER_TEST)

    def test_root_signed_leaf_is_accepted(self):
        bundle = issue_leaf_certificate(
            "Root-signed Tester", Role.DEALER_TECH, PKI.root_cert, PKI.root_key,
            not_before=PKI.now - timedelta(days=1), not_after=PKI.now + timedelta(days=10),
            serial=0x3001,
        )
        _cert, role = verify_certificate(bundle.der, PKI.trust_store, PKI.now)
        self.assertEqual(role, Role.DEALER_TECH)

    def test_role_extension_reader(self):
        self.assertEqual(get_role(PKI.dealer_tester.certificate), Role.DEALER_TECH)
        self.assertIsNone(get_role(PKI.ecu_identity.certificate))

    def test_ecu_identity_cert_verifies_only_with_ecu_eku_and_no_role(self):
        cert, role = verify_certificate(
            PKI.ecu_identity.der, PKI.trust_store, PKI.now,
            required_eku_oid=UDS29_ECU_EKU_OID, require_role=False,
        )
        self.assertIsNone(role)
        self.assertEqual(cert.subject.rfc4514_string(), "CN=BMS ECU 01,O=AutoSecLab")

    def test_ecu_identity_cert_rejected_as_tester_cert(self):
        # wrong EKU (uds29EcuAuth instead of uds29Auth)
        self.assertVerifyNrc(PKI.ecu_identity.der, NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_SCOPE)


class TestCertificateFailures(CertificateTestBase):
    def test_expired_certificate(self):
        self.assertVerifyNrc(PKI.expired_tester.der, NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_TIME_PERIOD)

    def test_not_yet_valid_certificate(self):
        bundle = issue_leaf_certificate(
            "Future Tester", Role.DEALER_TECH, PKI.diag_ca_cert, PKI.diag_ca_key,
            not_before=PKI.now + timedelta(days=5), not_after=PKI.now + timedelta(days=30),
            serial=0x4001,
        )
        self.assertVerifyNrc(bundle.der, NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_TIME_PERIOD)

    def test_tampered_signature(self):
        tampered = bytearray(PKI.oem_tester.der)
        tampered[-1] ^= 0xFF
        self.assertVerifyNrc(bytes(tampered), NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_SIGNATURE)

    def test_unknown_ca(self):
        bundle = issue_leaf_certificate(
            "Rogue CA Tester", Role.OEM_ENGINEER, PKI.rogue_ca_cert, PKI.rogue_ca_key,
            not_before=PKI.now - timedelta(days=1), not_after=PKI.now + timedelta(days=10),
            serial=0x4002,
        )
        self.assertVerifyNrc(bundle.der, NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_CHAIN_OF_TRUST)

    def test_self_signed_certificate(self):
        bundle = issue_self_signed_certificate("OEM Engineering Tester 01", Role.OEM_ENGINEER, serial=0xE001)
        self.assertVerifyNrc(bundle.der, NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_CHAIN_OF_TRUST)

    def test_ca_certificate_presented_as_leaf(self):
        bundle = issue_leaf_certificate(
            "Misused CA Leaf", Role.OEM_ENGINEER, PKI.diag_ca_cert, PKI.diag_ca_key,
            not_before=PKI.now - timedelta(days=1), not_after=PKI.now + timedelta(days=10),
            serial=0x4003, is_ca=True,
        )
        self.assertVerifyNrc(bundle.der, NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_TYPE)

    def test_missing_eku(self):
        bundle = issue_leaf_certificate(
            "No-EKU Tester", Role.DEALER_TECH, PKI.diag_ca_cert, PKI.diag_ca_key,
            not_before=PKI.now - timedelta(days=1), not_after=PKI.now + timedelta(days=10),
            serial=0x4004, include_eku=False,
        )
        self.assertVerifyNrc(bundle.der, NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_SCOPE)

    def test_wrong_eku(self):
        bundle = issue_leaf_certificate(
            "ECU-EKU Tester", Role.DEALER_TECH, PKI.diag_ca_cert, PKI.diag_ca_key,
            not_before=PKI.now - timedelta(days=1), not_after=PKI.now + timedelta(days=10),
            serial=0x4005, eku_oid=UDS29_ECU_EKU_OID,
        )
        self.assertVerifyNrc(bundle.der, NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_SCOPE)

    def test_missing_key_usage(self):
        bundle = issue_leaf_certificate(
            "No-KeyUsage Tester", Role.DEALER_TECH, PKI.diag_ca_cert, PKI.diag_ca_key,
            not_before=PKI.now - timedelta(days=1), not_after=PKI.now + timedelta(days=10),
            serial=0x4006, include_key_usage=False,
        )
        self.assertVerifyNrc(bundle.der, NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_SCOPE)

    def test_missing_role_extension(self):
        bundle = issue_leaf_certificate(
            "Roleless Tester", None, PKI.diag_ca_cert, PKI.diag_ca_key,
            not_before=PKI.now - timedelta(days=1), not_after=PKI.now + timedelta(days=10),
            serial=0x4007, include_role_extension=False,
        )
        self.assertVerifyNrc(bundle.der, NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_CONTENT)

    def test_revoked_certificate(self):
        self.assertVerifyNrc(PKI.revoked_tester.der, NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_CERTIFICATE)

    def test_malformed_der(self):
        self.assertVerifyNrc(b"not-a-certificate", NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_FORMAT)

    def test_missing_crl_fails_closed(self):
        store = PKI.fresh_trust_store()
        store.crls = [c for c in store.crls if c.issuer != PKI.diag_ca_cert.subject]
        self.assertVerifyNrc(PKI.oem_tester.der, NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_CERTIFICATE,
                             trust_store=store)

    def test_stale_crl_fails_closed(self):
        stale = make_crl(
            PKI.diag_ca_cert, PKI.diag_ca_key, [PKI.revoked_tester.certificate.serial_number],
            this_update=PKI.now - timedelta(days=2), next_update=PKI.now - timedelta(hours=1),
        )
        store = PKI.fresh_trust_store()
        store.add_crl(stale)
        err = self.assertVerifyNrc(PKI.oem_tester.der,
                                   NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_CERTIFICATE,
                                   trust_store=store)
        self.assertIn("stale", err.detail)

    def test_forged_crl_signature_fails_closed(self):
        forged = make_crl(
            PKI.diag_ca_cert, PKI.rogue_ca_key, [],  # signed by the wrong key
            this_update=PKI.now - timedelta(minutes=5), next_update=PKI.now + timedelta(days=1),
        )
        store = PKI.fresh_trust_store()
        store.add_crl(forged)
        err = self.assertVerifyNrc(PKI.oem_tester.der,
                                   NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_CERTIFICATE,
                                   trust_store=store)
        self.assertIn("signature", err.detail)


class TestCheckSwitches(CertificateTestBase):
    """The switches that the vulnerable ECU profiles flip are real."""

    def test_skip_validity_accepts_expired(self):
        _cert, role = verify_certificate(PKI.expired_tester.der, PKI.trust_store, PKI.now, check_validity=False)
        self.assertEqual(role, Role.OEM_ENGINEER)

    def test_skip_revocation_accepts_revoked(self):
        _cert, role = verify_certificate(PKI.revoked_tester.der, PKI.trust_store, PKI.now, check_revocation=False)
        self.assertEqual(role, Role.OEM_ENGINEER)

    def test_skip_usage_accepts_missing_eku(self):
        bundle = issue_leaf_certificate(
            "No-EKU Tester", Role.DEALER_TECH, PKI.diag_ca_cert, PKI.diag_ca_key,
            not_before=PKI.now - timedelta(days=1), not_after=PKI.now + timedelta(days=10),
            serial=0x4008, include_eku=False,
        )
        _cert, role = verify_certificate(bundle.der, PKI.trust_store, PKI.now, check_usage=False)
        self.assertEqual(role, Role.DEALER_TECH)

    def test_skip_chain_accepts_self_signed(self):
        bundle = issue_self_signed_certificate("x", Role.OEM_ENGINEER, serial=0xE009)
        _cert, role = verify_certificate(bundle.der, PKI.trust_store, PKI.now, check_chain_of_trust=False)
        self.assertEqual(role, Role.OEM_ENGINEER)


if __name__ == "__main__":
    unittest.main()
