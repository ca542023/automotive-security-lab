import unittest

from aigateway.uds import (
    NRC_CERT_CHAIN_OF_TRUST,
    NRC_INCORRECT_MESSAGE_LENGTH,
    NRC_INVALID_KEY,
    NRC_REQUEST_OUT_OF_RANGE,
    NRC_SECURITY_ACCESS_DENIED,
    NRC_SERVICE_NOT_SUPPORTED,
    NRC_SUBFUNCTION_NOT_SUPPORTED,
    VirtualDiagnosticECU,
)


class TestDiagnosticEcu(unittest.TestCase):
    def setUp(self):
        self.ecu = VirtualDiagnosticECU()

    def test_session_control(self):
        r = self.ecu.handle(bytes([0x10, 0x03]))
        self.assertTrue(r.positive)
        self.assertEqual(r.response, bytes([0x50, 0x03]))
        self.assertEqual(self.ecu.session, 3)
        r = self.ecu.handle(bytes([0x10, 0x01]))
        self.assertEqual(self.ecu.session, 1)
        r = self.ecu.handle(bytes([0x10, 0x09]))
        self.assertFalse(r.positive)
        self.assertEqual(r.nrc, NRC_SUBFUNCTION_NOT_SUPPORTED)

    def test_reset_allowed_in_default_session(self):
        r = self.ecu.request_reset(1)
        self.assertTrue(r.positive)
        self.assertEqual(self.ecu.reset_count, 1)

    def test_dtc_read(self):
        r = self.ecu.request_dtc_read()
        self.assertTrue(r.positive)
        self.assertIn(b"P0A1F", r.response)
        self.assertIn(b"U0100", r.response)
        self.assertEqual(len(self.ecu.read_dtc()), 2)

    def test_read_data_by_id(self):
        r = self.ecu.handle(bytes([0x22, 0xF1, 0xA0]))
        self.assertTrue(r.positive)
        self.assertIn(b"lab-config-v1", r.response)
        r = self.ecu.handle(bytes([0x22, 0x12, 0x34]))
        self.assertFalse(r.positive)
        self.assertEqual(r.nrc, NRC_REQUEST_OUT_OF_RANGE)

    def test_security_access_lab_weak_key(self):
        seed_r, key_r = self.ecu.request_security_access(1)
        self.assertTrue(seed_r.positive)
        self.assertEqual(seed_r.response[2], 0x5A)
        self.assertTrue(key_r.positive)
        self.assertEqual(self.ecu.security_level, 1)

    def test_security_access_wrong_key(self):
        self.ecu.handle(bytes([0x27, 0x01]))
        r = self.ecu.handle(bytes([0x27, 0x02, 0x00]))
        self.assertFalse(r.positive)
        self.assertEqual(r.nrc, NRC_INVALID_KEY)
        self.assertEqual(self.ecu.security_level, 0)

    def test_security_access_key_without_seed(self):
        r = self.ecu.handle(bytes([0x27, 0x02, 0xA5]))
        self.assertFalse(r.positive)
        self.assertEqual(r.nrc, 0x24)

    def test_security_access_disabled_on_hardened_ecu(self):
        ecu = VirtualDiagnosticECU(legacy_seed_key_enabled=False)
        r = ecu.handle(bytes([0x27, 0x01]))
        self.assertFalse(r.positive)
        self.assertEqual(r.nrc, NRC_SERVICE_NOT_SUPPORTED)

    def test_write_requires_security(self):
        r = self.ecu.request_write_data("F1A0", "00FF")
        self.assertFalse(r.positive)
        self.assertEqual(r.nrc, NRC_SECURITY_ACCESS_DENIED)
        self.assertEqual(self.ecu.write_log, [])
        self.ecu.request_security_access(1)
        r = self.ecu.request_write_data("F1A0", "00FF")
        self.assertTrue(r.positive)
        self.assertEqual(self.ecu.write_log, [("F1A0", "00ff")])
        self.assertEqual(self.ecu.data["F1A0"], bytes.fromhex("00ff"))

    def test_routine_control_requires_security(self):
        r = self.ecu.request_routine_control("FF00", "01")
        self.assertFalse(r.positive)
        self.assertEqual(r.nrc, NRC_SECURITY_ACCESS_DENIED)
        self.ecu.request_security_access(1)
        r = self.ecu.request_routine_control("FF00", "01")
        self.assertTrue(r.positive)
        self.assertEqual(self.ecu.routine_log, [("FF00", "01")])

    def test_uds_29_requires_certificate(self):
        r = self.ecu.handle(bytes([0x29, 0x01]))
        self.assertFalse(r.positive)
        self.assertEqual(r.nrc, NRC_CERT_CHAIN_OF_TRUST)
        self.assertEqual(self.ecu.auth_failures, 1)

    def test_unknown_service(self):
        r = self.ecu.handle(bytes([0x99]))
        self.assertFalse(r.positive)
        self.assertEqual(r.nrc, NRC_SERVICE_NOT_SUPPORTED)

    def test_empty_and_short_frames(self):
        r = self.ecu.handle(b"")
        self.assertFalse(r.positive)
        self.assertEqual(r.nrc, NRC_INCORRECT_MESSAGE_LENGTH)
        r = self.ecu.handle(bytes([0x22]))
        self.assertEqual(r.nrc, NRC_INCORRECT_MESSAGE_LENGTH)
        r = self.ecu.handle(bytes([0x2E, 0xF1]))
        self.assertEqual(r.nrc, NRC_INCORRECT_MESSAGE_LENGTH)

    def test_response_hex(self):
        r = self.ecu.handle(bytes([0x10, 0x01]))
        self.assertEqual(r.hex, "50 01")
        self.assertEqual(r.service, 0x10)

    def test_reset_clears_security(self):
        self.ecu.request_security_access(1)
        self.assertEqual(self.ecu.security_level, 1)
        self.ecu.request_reset(1)
        self.assertEqual(self.ecu.security_level, 0)


if __name__ == "__main__":
    unittest.main()
