"""ECU-side tests: UDS 0x29 APCE state machine, access control, NRCs."""

import unittest
from datetime import timedelta
from unittest import mock

from uds29 import codec
from uds29.codec import parse_response, pown_message
from uds29.constants import NRC, UDS29_ECU_EKU_OID, AuthTask, Role, Session
from uds29.ecu import AuthState
from uds29.lab_pki import build_lab_pki, make_ecu
from uds29.pki import issue_leaf_certificate, issue_self_signed_certificate, sign
from uds29.tester import APCEAuthenticationTester
from uds29.transport import ECU_TX_ID, TESTER_TX_ID, Clock, VirtualBus

PKI = None


def setUpModule():
    global PKI
    PKI = build_lab_pki()


class ECUTestBase(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.ecu = make_ecu(PKI, now=self.clock)
        self.bus = VirtualBus(self.ecu, self.clock)

    def fresh(self, **kwargs):
        clock = Clock()
        ecu = make_ecu(PKI, now=clock, **kwargs)
        bus = VirtualBus(ecu, clock)
        return clock, ecu, bus

    def make_tester(self, bundle, bus=None):
        return APCEAuthenticationTester(bus or self.bus, bundle, trust_store_for_ecu=PKI.fresh_trust_store())

    def assertNrc(self, resp, nrc, sid=0x29):
        self.assertIsNotNone(resp, "expected a negative response, got none")
        self.assertEqual(resp[0], 0x7F, msg=f"not a negative response: {resp.hex()}")
        self.assertEqual(resp[1], sid)
        self.assertEqual(resp[2], int(nrc), msg=f"NRC mismatch: {resp.hex()}")


class TestAuthenticationFlow(ECUTestBase):
    def test_authentication_configuration_reports_apce(self):
        resp = self.bus.request(codec.auth_configuration())
        self.assertEqual(resp, b"\x69\x08\x02")

    def test_unauthenticated_access_control(self):
        resp = self.bus.request(codec.read_did(0xF190))
        self.assertEqual(resp[0], 0x62)
        self.assertTrue(resp.endswith(b"LABVIN00000000001"))
        self.assertNrc(self.bus.request(codec.write_did(0xC000, b"x")), NRC.SECURITY_ACCESS_DENIED, sid=0x2E)
        self.assertNrc(self.bus.request(codec.request_download()), NRC.SECURITY_ACCESS_DENIED, sid=0x34)
        self.assertEqual(self.ecu.role, Role.UNAUTHENTICATED)

    def test_unidirectional_apce_happy_path(self):
        outcome = self.make_tester(PKI.oem_tester).authenticate(bidirectional=False)
        self.assertTrue(outcome.authenticated, outcome.describe())
        self.assertEqual(outcome.role, Role.OEM_ENGINEER)
        self.assertEqual(self.ecu.role, Role.OEM_ENGINEER)
        self.assertIs(self.ecu.auth_state, AuthState.AUTHENTICATED)
        self.assertEqual(outcome.return_value, 0x12)
        self.assertEqual(len(outcome.challenge_server), 16)
        # privileged operations now succeed
        self.assertEqual(self.bus.request(codec.write_did(0xC000, b"NEW-DATA")), b"\x6E\xC0\x00")
        self.assertEqual(self.bus.request(codec.request_download())[0], 0x74)

    def test_bidirectional_apce_happy_path(self):
        outcome = self.make_tester(PKI.dealer_tester).authenticate(bidirectional=True)
        self.assertTrue(outcome.authenticated, outcome.describe())
        self.assertEqual(outcome.role, Role.DEALER_TECH)
        self.assertEqual(self.ecu.role, Role.DEALER_TECH)
        # the tester verified the ECU cert + PoO along the way
        self.assertTrue(any("ECU certificate + proof" in label for label, _ in outcome.steps))

    def test_bidirectional_rejects_untrusted_ecu_certificate(self):
        tester = APCEAuthenticationTester(self.bus, PKI.oem_tester, trust_store_for_ecu=None)  # empty trust store
        outcome = tester.authenticate(bidirectional=True)
        self.assertFalse(outcome.authenticated)
        self.assertIn("ECU certificate verification failed", outcome.error)
        # the ECU never got the proof it needed, so it is not authenticated either
        self.assertIsNot(self.ecu.auth_state, AuthState.AUTHENTICATED)
        self.assertEqual(self.ecu.role, Role.UNAUTHENTICATED)

    def test_bidirectional_rejects_bad_ecu_proof_signature(self):
        tester = self.make_tester(PKI.oem_tester)
        with mock.patch("uds29.ecu.sign", return_value=b"\x30\x06\x02\x01\x01\x02\x01\x02"):
            outcome = tester.authenticate(bidirectional=True)
        self.assertFalse(outcome.authenticated)
        self.assertEqual(outcome.error, "ECU proof-of-ownership signature is invalid")
        self.assertEqual(self.ecu.role, Role.UNAUTHENTICATED)

    def test_deauthenticate_sequence(self):
        self.assertNrc(self.bus.request(codec.deauthenticate()), NRC.REQUEST_SEQUENCE_ERROR)
        self.assertTrue(self.make_tester(PKI.oem_tester).authenticate().authenticated)
        resp = self.bus.request(codec.deauthenticate())
        self.assertEqual(resp, b"\x69\x00\x10")
        self.assertEqual(self.ecu.role, Role.UNAUTHENTICATED)
        self.assertNrc(self.bus.request(codec.deauthenticate()), NRC.REQUEST_SEQUENCE_ERROR)

    def test_session_change_resets_authentication(self):
        self.assertTrue(self.make_tester(PKI.oem_tester).authenticate().authenticated)
        self.assertEqual(self.ecu.role, Role.OEM_ENGINEER)
        resp = self.bus.request(codec.session_control(Session.EXTENDED))
        self.assertEqual(resp[0], 0x50)
        self.assertEqual(self.ecu.role, Role.UNAUTHENTICATED)
        self.assertNrc(self.bus.request(codec.write_did(0xC000, b"x")), NRC.SECURITY_ACCESS_DENIED, sid=0x2E)

    def test_power_cycle_clears_volatile_state(self):
        self.assertTrue(self.make_tester(PKI.oem_tester).authenticate().authenticated)
        self.ecu.power_cycle()
        self.assertEqual(self.ecu.role, Role.UNAUTHENTICATED)
        self.assertIs(self.ecu.auth_state, AuthState.UNAUTHENTICATED)
        self.assertIs(self.ecu.session, Session.DEFAULT)


class TestAccessRightsMatrix(ECUTestBase):
    def test_dealer_rights(self):
        self.assertTrue(self.make_tester(PKI.dealer_tester).authenticate().authenticated)
        self.assertNrc(self.bus.request(codec.write_did(0xC000, b"x")), NRC.SECURITY_ACCESS_DENIED, sid=0x2E)
        self.assertEqual(self.bus.request(codec.routine_control(0x0202))[0], 0x71)
        self.assertEqual(self.bus.request(codec.session_control(Session.PROGRAMMING))[0], 0x50)
        # session change wiped the authentication
        self.assertEqual(self.ecu.role, Role.UNAUTHENTICATED)

    def test_programming_session_requires_dealer(self):
        self.assertNrc(self.bus.request(codec.session_control(Session.PROGRAMMING)),
                       NRC.SECURITY_ACCESS_DENIED, sid=0x10)

    def test_supplier_rights(self):
        self.assertTrue(self.make_tester(PKI.supplier_tester).authenticate().authenticated)
        self.assertEqual(self.bus.request(codec.write_did(0xC000, b"SUPPLIER")), b"\x6E\xC0\x00")
        self.assertNrc(self.bus.request(codec.request_download()), NRC.SECURITY_ACCESS_DENIED, sid=0x34)
        self.assertEqual(self.bus.request(codec.routine_control(0x0202))[0], 0x71)

    def test_oem_rights(self):
        self.assertTrue(self.make_tester(PKI.oem_tester).authenticate().authenticated)
        self.assertEqual(self.bus.request(codec.write_did(0xC000, b"OEM")), b"\x6E\xC0\x00")
        self.assertEqual(self.bus.request(codec.request_download())[0], 0x74)
        self.assertEqual(self.bus.request(codec.routine_control(0x0202))[0], 0x71)


class TestNegativeResponses(ECUTestBase):
    def test_proof_of_ownership_without_verify_certificate(self):
        resp = self.bus.request(codec.proof_of_ownership(b"\x01\x02"))
        self.assertNrc(resp, NRC.REQUEST_SEQUENCE_ERROR)

    def test_acr_subfunctions_not_supported(self):
        resp = self.bus.request(codec.request_challenge(bytes(range(16))))
        self.assertNrc(resp, NRC.SUB_FUNCTION_NOT_SUPPORTED)

    def test_unknown_authentication_task(self):
        self.assertNrc(self.bus.request(b"\x29\x09"), NRC.SUB_FUNCTION_NOT_SUPPORTED)

    def test_malformed_authentication_requests(self):
        self.assertNrc(self.bus.request(b"\x29"), NRC.INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT)
        self.assertNrc(self.bus.request(b"\x29\x01\x00\x00\x10\xAA"),
                       NRC.INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT)

    def test_communication_configuration_must_be_zero(self):
        req = codec.verify_certificate(False, PKI.oem_tester.der, b"\x00" * 16, communication_configuration=0x05)
        self.assertNrc(self.bus.request(req), NRC.REQUEST_OUT_OF_RANGE)

    def test_bidirectional_requires_client_challenge(self):
        req = codec.verify_certificate(True, PKI.oem_tester.der, b"\x00" * 4)
        self.assertNrc(self.bus.request(req), NRC.INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT)

    def test_empty_certificate_is_rejected(self):
        req = codec.verify_certificate(False, b"", b"\x00" * 16)
        self.assertNrc(self.bus.request(req), NRC.INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT)

    def test_bad_proof_signature_burns_the_challenge(self):
        challenge_client = b"\x11" * 16
        resp = self.bus.request(codec.verify_certificate(False, PKI.oem_tester.der, challenge_client))
        parsed = parse_response(resp)
        self.assertEqual(parsed.return_value, 0x11)
        challenge_server = parsed.challenge_server

        bogus_signature = b"\x30\x06\x02\x01\x01\x02\x01\x02"
        self.assertNrc(self.bus.request(codec.proof_of_ownership(bogus_signature)),
                       NRC.OWNERSHIP_VERIFICATION_FAILED)
        self.assertIs(self.ecu.auth_state, AuthState.UNAUTHENTICATED)

        # The correct proof for the old challenge is no longer accepted: sequence error.
        proof = sign(PKI.oem_tester.private_key, pown_message(challenge_server, challenge_client))
        self.assertNrc(self.bus.request(codec.proof_of_ownership(proof)), NRC.REQUEST_SEQUENCE_ERROR)

    def test_challenge_expires(self):
        challenge_client = b"\x22" * 16
        resp = self.bus.request(codec.verify_certificate(False, PKI.oem_tester.der, challenge_client))
        challenge_server = parse_response(resp).challenge_server
        self.clock.advance(11.0)  # challenge_ttl_s = 10 s
        proof = sign(PKI.oem_tester.private_key, pown_message(challenge_server, challenge_client))
        self.assertNrc(self.bus.request(codec.proof_of_ownership(proof)), NRC.REQUEST_SEQUENCE_ERROR)
        self.assertIs(self.ecu.auth_state, AuthState.UNAUTHENTICATED)

    def test_replayed_proof_fails_with_fresh_challenge(self):
        outcome = self.make_tester(PKI.oem_tester).authenticate()
        self.assertTrue(outcome.authenticated)
        first_challenge = outcome.challenge_server
        verify_req = proof_req = None
        for record in self.bus.records:
            if record.can_id == TESTER_TX_ID and record.data[0] == 0x29:
                task = record.data[1] & 0x7F
                if task in (1, 2):
                    verify_req = record.data
                elif task == 3:
                    proof_req = record.data
        self.assertIsNotNone(verify_req)
        self.assertIsNotNone(proof_req)

        self.ecu.power_cycle()
        # replay the old verifyCertificate request (same cert, same client challenge)
        resp1 = self.bus.request(verify_req)
        parsed1 = parse_response(resp1)
        self.assertEqual(parsed1.return_value, 0x11)
        # challenge must be fresh
        self.assertNotEqual(parsed1.challenge_server, first_challenge)
        # replaying the captured proof fails
        resp2 = self.bus.request(proof_req)
        self.assertNrc(resp2, NRC.OWNERSHIP_VERIFICATION_FAILED)
        self.assertEqual(self.ecu.role, Role.UNAUTHENTICATED)


class TestCertificateRejectionsThroughECU(ECUTestBase):
    def _verify(self, cert_der, ecu=None, bus=None):
        bus = bus or self.bus
        return bus.request(codec.verify_certificate(False, cert_der, b"\x33" * 16))

    def test_expired_certificate_nrc(self):
        self.assertNrc(self._verify(PKI.expired_tester.der),
                       NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_TIME_PERIOD)

    def test_revoked_certificate_nrc(self):
        self.assertNrc(self._verify(PKI.revoked_tester.der),
                       NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_CERTIFICATE)

    def test_self_signed_certificate_nrc(self):
        bundle = issue_self_signed_certificate("OEM Engineering Tester 01", Role.OEM_ENGINEER, serial=0xE101)
        self.assertNrc(self._verify(bundle.der), NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_CHAIN_OF_TRUST)

    def test_rogue_ca_certificate_nrc(self):
        bundle = issue_leaf_certificate(
            "OEM Engineering Tester 01", Role.OEM_ENGINEER, PKI.rogue_ca_cert, PKI.rogue_ca_key,
            not_before=PKI.now - timedelta(days=1), not_after=PKI.now + timedelta(days=10), serial=0xE102,
        )
        self.assertNrc(self._verify(bundle.der), NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_CHAIN_OF_TRUST)

    def test_tampered_signature_nrc(self):
        bad = bytearray(PKI.oem_tester.der)
        bad[-1] ^= 0xFF
        self.assertNrc(self._verify(bytes(bad)), NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_SIGNATURE)

    def test_missing_role_nrc(self):
        bundle = issue_leaf_certificate(
            "Roleless", None, PKI.diag_ca_cert, PKI.diag_ca_key,
            not_before=PKI.now - timedelta(days=1), not_after=PKI.now + timedelta(days=10),
            serial=0xE103, include_role_extension=False,
        )
        self.assertNrc(self._verify(bundle.der), NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_CONTENT)

    def test_missing_eku_nrc(self):
        bundle = issue_leaf_certificate(
            "No-EKU", Role.DEALER_TECH, PKI.diag_ca_cert, PKI.diag_ca_key,
            not_before=PKI.now - timedelta(days=1), not_after=PKI.now + timedelta(days=10),
            serial=0xE104, include_eku=False,
        )
        self.assertNrc(self._verify(bundle.der), NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_SCOPE)

    def test_ca_leaf_nrc(self):
        bundle = issue_leaf_certificate(
            "CA leaf", Role.OEM_ENGINEER, PKI.diag_ca_cert, PKI.diag_ca_key,
            not_before=PKI.now - timedelta(days=1), not_after=PKI.now + timedelta(days=10),
            serial=0xE105, is_ca=True,
        )
        self.assertNrc(self._verify(bundle.der), NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_TYPE)

    def test_garbage_certificate_nrc(self):
        self.assertNrc(self._verify(b"garbage"), NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_FORMAT)


class TestLockoutAndHardening(ECUTestBase):
    def test_lockout_after_max_attempts_then_recovery(self):
        # max_attempts=3, lockout_delay_s=30 by default
        for _ in range(2):
            resp = self.bus.request(codec.verify_certificate(False, PKI.expired_tester.der, b"\x44" * 16))
            self.assertNrc(resp, NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_TIME_PERIOD)
        resp = self.bus.request(codec.verify_certificate(False, PKI.expired_tester.der, b"\x44" * 16))
        self.assertNrc(resp, NRC.EXCEED_NUMBER_OF_ATTEMPTS)

        # Even a valid tester is refused during the delay: 0x37
        resp = self.bus.request(codec.verify_certificate(False, PKI.oem_tester.der, b"\x44" * 16))
        self.assertNrc(resp, NRC.REQUIRED_TIME_DELAY_NOT_EXPIRED)

        self.clock.advance(31.0)
        outcome = self.make_tester(PKI.oem_tester).authenticate()
        self.assertTrue(outcome.authenticated, outcome.describe())

    def test_success_resets_failed_attempt_counter(self):
        for _ in range(2):
            self.assertNrc(self.bus.request(codec.verify_certificate(False, PKI.expired_tester.der, b"\x55" * 16)),
                           NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_TIME_PERIOD)
        self.assertTrue(self.make_tester(PKI.oem_tester).authenticate().authenticated)
        self.ecu.power_cycle()
        # after a success the counter restarted: this is failure #1, not #3
        self.assertNrc(self.bus.request(codec.verify_certificate(False, PKI.expired_tester.der, b"\x55" * 16)),
                       NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_TIME_PERIOD)

    def test_generic_cert_nrc_mode_hides_failure_reason(self):
        _, _ecu, bus = self.fresh(generic_cert_nrc=0x52)
        resp = bus.request(codec.verify_certificate(False, PKI.expired_tester.der, b"\x66" * 16))
        self.assertNrc(resp, NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_CHAIN_OF_TRUST)

    def test_suppress_positive_response_bit(self):
        resp = self.bus.request(codec.auth_configuration(suppress=True))
        self.assertIsNone(resp)
        # negative responses are never suppressed
        resp = self.bus.request(b"\x29\x80")  # deAuthenticate with suppress bit, unauthenticated
        self.assertNrc(resp, NRC.REQUEST_SEQUENCE_ERROR)

    def test_transmit_certificate_stores_but_does_not_trust(self):
        resp = self.bus.request(codec.transmit_certificate(0x0001, PKI.oem_tester.der))
        self.assertEqual(resp, b"\x69\x04\x00")
        self.assertIn(0x0001, self.ecu.transmitted_certificates)
        self.assertEqual(self.ecu.role, Role.UNAUTHENTICATED)
        resp = self.bus.request(codec.transmit_certificate(0x0002, b"not-a-cert"))
        self.assertNrc(resp, NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_FORMAT)

    def test_legacy_0x27_disabled_and_unknown_services(self):
        self.assertNrc(self.bus.request(codec.security_access_request_seed(0x01)),
                       NRC.SERVICE_NOT_SUPPORTED, sid=0x27)
        self.assertNrc(self.bus.request(b"\x3D\x00"), NRC.SERVICE_NOT_SUPPORTED, sid=0x3D)
        self.assertEqual(self.bus.request(codec.tester_present()), b"\x7E\x00")


if __name__ == "__main__":
    unittest.main()
