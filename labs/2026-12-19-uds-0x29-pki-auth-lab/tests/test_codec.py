"""Wire-format tests for uds29.codec (ISO 14229-1 service 0x29 layout)."""

import unittest

from uds29 import codec
from uds29.codec import CodecError, parse_request, parse_response, pown_message
from uds29.constants import AuthReturn, AuthTask, NRC, SID


class TestRequestBuilders(unittest.TestCase):
    def test_auth_configuration_bytes(self):
        self.assertEqual(codec.auth_configuration(), b"\x29\x08")
        self.assertEqual(codec.auth_configuration(suppress=True), b"\x29\x88")

    def test_deauthenticate_bytes(self):
        self.assertEqual(codec.deauthenticate(), b"\x29\x00")

    def test_verify_certificate_unidirectional_layout(self):
        req = codec.verify_certificate(False, b"\x01\x02\x03", b"\xAA\xBB")
        self.assertEqual(
            req,
            bytes([SID.AUTHENTICATION, AuthTask.VERIFY_CERTIFICATE_UNIDIRECTIONAL, 0x00])
            + b"\x00\x03\x01\x02\x03"
            + b"\x00\x02\xAA\xBB",
        )

    def test_verify_certificate_bidirectional_task_byte(self):
        req = codec.verify_certificate(True, b"\x01", b"\x02")
        self.assertEqual(req[1], AuthTask.VERIFY_CERTIFICATE_BIDIRECTIONAL)

    def test_verify_certificate_communication_configuration_passthrough(self):
        req = codec.verify_certificate(False, b"\x01", b"", communication_configuration=0x07)
        self.assertEqual(req[2], 0x07)

    def test_proof_of_ownership_layout(self):
        req = codec.proof_of_ownership(b"\xDE\xAD", b"")
        self.assertEqual(req, b"\x29\x03\x00\x02\xDE\xAD\x00\x00")

    def test_transmit_certificate_layout(self):
        req = codec.transmit_certificate(0x1234, b"\xAA\xBB")
        self.assertEqual(req, b"\x29\x04\x12\x34\x00\x02\xAA\xBB")

    def test_request_challenge_requires_16_byte_algorithm_indicator(self):
        with self.assertRaises(CodecError):
            codec.request_challenge(b"\x00" * 15)
        req = codec.request_challenge(bytes(range(16)))
        self.assertEqual(req[:3], b"\x29\x05\x00")
        self.assertEqual(len(req), 3 + 16)

    def test_tlv_too_long(self):
        with self.assertRaises(CodecError):
            codec.encode_tlv(b"\x00" * 0x10000)


class TestRequestParsing(unittest.TestCase):
    def test_parse_verify_request_roundtrip(self):
        req = codec.verify_certificate(True, b"\x11\x22\x33", b"\x44\x55\x66")
        parsed = parse_request(req)
        self.assertEqual(parsed.sid, SID.AUTHENTICATION)
        self.assertEqual(parsed.sub, AuthTask.VERIFY_CERTIFICATE_BIDIRECTIONAL)
        self.assertEqual(parsed.params["communication_configuration"], 0x00)
        self.assertEqual(parsed.params["certificate_client"], b"\x11\x22\x33")
        self.assertEqual(parsed.params["challenge_client"], b"\x44\x55\x66")

    def test_parse_proof_of_ownership(self):
        req = codec.proof_of_ownership(b"\x01\x02", b"\x03")
        parsed = parse_request(req)
        self.assertEqual(parsed.params["proof_of_ownership_client"], b"\x01\x02")
        self.assertEqual(parsed.params["ephemeral_public_key_client"], b"\x03")

    def test_parse_transmit_certificate(self):
        req = codec.transmit_certificate(0xBEEF, b"\x01")
        parsed = parse_request(req)
        self.assertEqual(parsed.params["certificate_evaluation_id"], 0xBEEF)
        self.assertEqual(parsed.params["certificate_data"], b"\x01")

    def test_parse_rejects_truncated_tlv(self):
        with self.assertRaises(CodecError):
            parse_request(b"\x29\x01\x00\x00\x10\xAA")  # says 16 bytes, has 1

    def test_parse_rejects_missing_subfunction(self):
        with self.assertRaises(CodecError):
            parse_request(b"\x29")

    def test_parse_rejects_trailing_bytes(self):
        with self.assertRaises(CodecError):
            parse_request(b"\x29\x08\x00")

    def test_parse_non_authentication_request(self):
        parsed = parse_request(codec.read_did(0xF190))
        self.assertEqual(parsed.sid, SID.READ_DATA_BY_IDENTIFIER)
        self.assertIsNone(parsed.sub)
        self.assertEqual(parsed.params["data"], b"\xF1\x90")


class TestResponseParsing(unittest.TestCase):
    def test_negative_response(self):
        resp = parse_response(b"\x7F\x29\x52")
        self.assertFalse(resp.positive)
        self.assertEqual(resp.sid, 0x29)
        self.assertEqual(resp.nrc, 0x52)

    def test_negative_response_wrong_length(self):
        with self.assertRaises(CodecError):
            parse_response(b"\x7F\x29")

    def test_authentication_configuration_response(self):
        resp = parse_response(b"\x69\x08\x02")
        self.assertTrue(resp.positive)
        self.assertEqual(resp.sub, AuthTask.AUTHENTICATION_CONFIGURATION)
        self.assertEqual(resp.return_value, AuthReturn.AUTHENTICATION_CONFIGURATION_APCE)

    def test_verify_certificate_unidirectional_response(self):
        raw = b"\x69\x01\x11" + codec.encode_tlv(b"\xAB" * 16) + codec.encode_tlv(b"")
        resp = parse_response(raw)
        self.assertEqual(resp.return_value, AuthReturn.CERTIFICATE_VERIFIED_OWNERSHIP_VERIFICATION_NECESSARY)
        self.assertEqual(resp.challenge_server, b"\xAB" * 16)
        self.assertEqual(resp.ephemeral_public_key_server, b"")

    def test_verify_certificate_bidirectional_response(self):
        raw = (
            b"\x69\x02\x11"
            + codec.encode_tlv(b"\x01" * 16)   # challengeServer
            + codec.encode_tlv(b"CERT")        # certificateServer
            + codec.encode_tlv(b"SIG")         # proofOfOwnershipServer
            + codec.encode_tlv(b"")            # ephemeralPublicKeyServer
        )
        resp = parse_response(raw)
        self.assertEqual(resp.challenge_server, b"\x01" * 16)
        self.assertEqual(resp.certificate_server, b"CERT")
        self.assertEqual(resp.proof_of_ownership_server, b"SIG")

    def test_proof_of_ownership_response(self):
        resp = parse_response(b"\x69\x03\x12\x00\x00")
        self.assertEqual(resp.return_value, AuthReturn.OWNERSHIP_VERIFIED_AUTHENTICATION_COMPLETE)
        self.assertEqual(resp.session_key_info, b"")

    def test_deauthenticate_response(self):
        resp = parse_response(b"\x69\x00\x10")
        self.assertEqual(resp.return_value, AuthReturn.DEAUTHENTICATION_SUCCESSFUL)

    def test_trailing_bytes_raise(self):
        with self.assertRaises(CodecError):
            parse_response(b"\x69\x08\x02\x00")

    def test_generic_positive_response(self):
        resp = parse_response(codec.read_did(0xF190)[:0] + b"\x62\xF1\x90AB")
        self.assertTrue(resp.positive)
        self.assertEqual(resp.sid, 0x62)
        self.assertEqual(resp.payload, b"\xF1\x90AB")


class TestPownMessage(unittest.TestCase):
    def test_binds_both_challenges(self):
        a, b, c = b"\x01" * 16, b"\x02" * 16, b"\x03" * 16
        self.assertNotEqual(pown_message(a, b), pown_message(a, c))
        self.assertNotEqual(pown_message(a, b), pown_message(b, a))
        self.assertNotEqual(pown_message(a, b), pown_message(a, b""))


if __name__ == "__main__":
    unittest.main()
