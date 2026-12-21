"""Unit tests for SimulatedUdsEcu (VULNERABLE vs HARDENED profiles)."""

import unittest

from udsredteam import EcuProfile, IsoTpFrame, SimulatedUdsEcu
from udsredteam.constants import (
    NRC_EXCEEDED_NUMBER_OF_ATTEMPTS,
    NRC_INCORRECT_LENGTH_OR_FORMAT,
    NRC_REQUIRED_TIME_DELAY_NOT_EXPIRED,
    NRC_SECURITY_ACCESS_DENIED,
    VULN_0X27_UNDERFLOW,
    VULN_0X38_OVERFLOW,
    VULN_ISOTP_LENGTH_DESYNC,
    VULN_MISSING_AUTH_GATE,
    VULN_SESSION_LOCK_BYPASS,
    VULN_STACK_OVERFLOW,
)


class TestSimulatedUdsEcu(unittest.TestCase):
    def test_cve_2026_54413_underflow_vulnerable_vs_hardened(self) -> None:
        vuln = SimulatedUdsEcu(profile=EcuProfile.VULNERABLE)
        vuln.process_uds(b"\x10\x03")
        vuln.process_uds(b"\x27\x01")
        r = vuln.process_uds(b"\x27")
        self.assertTrue(r.crashed)
        self.assertEqual(r.vuln_triggered, VULN_0X27_UNDERFLOW)
        self.assertEqual(r.oob_bytes, 65535 - 4095)

        hard = SimulatedUdsEcu(profile=EcuProfile.HARDENED)
        hard.process_uds(b"\x10\x03")
        hard.process_uds(b"\x27\x01")
        rh = hard.process_uds(b"\x27")
        self.assertFalse(rh.crashed)
        self.assertEqual(rh.nrc, NRC_INCORRECT_LENGTH_OR_FORMAT)

    def test_ghsa_0x38_overflow_vulnerable_vs_hardened(self) -> None:
        vuln = SimulatedUdsEcu(profile=EcuProfile.VULNERABLE)
        r = vuln.process_uds(b"\x38\x01\xff\xfc\x00")
        self.assertTrue(r.crashed)
        self.assertEqual(r.vuln_triggered, VULN_0X38_OVERFLOW)

        hard = SimulatedUdsEcu(profile=EcuProfile.HARDENED)
        rh = hard.process_uds(b"\x38\x01\xff\xfc\x00")
        self.assertFalse(rh.crashed)
        self.assertEqual(rh.nrc, NRC_INCORRECT_LENGTH_OR_FORMAT)

    def test_cve_2026_37530_stack_overflow_vulnerable_vs_hardened(self) -> None:
        vuln = SimulatedUdsEcu(profile=EcuProfile.VULNERABLE)
        r = vuln.process_uds(b"\x22\xf1\x90\x41\x41\x41\x41")
        self.assertTrue(r.crashed)
        self.assertEqual(r.vuln_triggered, VULN_STACK_OVERFLOW)

        hard = SimulatedUdsEcu(profile=EcuProfile.HARDENED)
        rh = hard.process_uds(b"\x22\xf1\x90\x41\x41\x41\x41")
        self.assertFalse(rh.crashed)
        self.assertFalse(rh.is_negative)

    def test_missing_auth_gate_vulnerable_vs_hardened(self) -> None:
        vuln = SimulatedUdsEcu(profile=EcuProfile.VULNERABLE)
        vuln.process_uds(b"\x10\x03")
        r = vuln.process_uds(b"\x2e\xf1\x90\x42\x42")
        self.assertEqual(r.vuln_triggered, VULN_MISSING_AUTH_GATE)

        hard = SimulatedUdsEcu(profile=EcuProfile.HARDENED)
        hard.process_uds(b"\x10\x03")
        rh = hard.process_uds(b"\x2e\xf1\x90\x42\x42")
        self.assertEqual(rh.nrc, NRC_SECURITY_ACCESS_DENIED)

    def test_session_lockout_bypass_vulnerable_vs_hardened(self) -> None:
        for prof, expect_bypass in ((EcuProfile.VULNERABLE, True), (EcuProfile.HARDENED, False)):
            ecu = SimulatedUdsEcu(profile=prof)
            ecu.process_uds(b"\x10\x03")
            for _ in range(3):
                ecu.process_uds(b"\x27\x01")
                last = ecu.process_uds(b"\x27\x02\x00\x00\x00\x00")
            self.assertEqual(last.nrc, NRC_EXCEEDED_NUMBER_OF_ATTEMPTS)
            r_def = ecu.process_uds(b"\x10\x01")
            r_ext = ecu.process_uds(b"\x10\x03")
            r_retry = ecu.process_uds(b"\x27\x01")
            if expect_bypass:
                self.assertEqual(r_def.vuln_triggered, VULN_SESSION_LOCK_BYPASS)
                self.assertFalse(r_retry.is_negative)
            else:
                self.assertIsNone(r_def.vuln_triggered)
                self.assertIsNone(r_ext.vuln_triggered)
                self.assertEqual(r_retry.nrc, NRC_REQUIRED_TIME_DELAY_NOT_EXPIRED)

    def test_isotp_length_desync(self) -> None:
        frame = IsoTpFrame(declared_length=7, payload=b"\x22\xf1\x90")
        vuln = SimulatedUdsEcu(profile=EcuProfile.VULNERABLE)
        r = vuln.process_isotp(frame)
        self.assertTrue(r.crashed)
        self.assertEqual(r.vuln_triggered, VULN_ISOTP_LENGTH_DESYNC)

        hard = SimulatedUdsEcu(profile=EcuProfile.HARDENED)
        rh = hard.process_isotp(frame)
        self.assertFalse(rh.crashed)
        self.assertEqual(rh.nrc, NRC_INCORRECT_LENGTH_OR_FORMAT)

    def test_valid_security_access_unlock(self) -> None:
        ecu = SimulatedUdsEcu(profile=EcuProfile.HARDENED)
        ecu.process_uds(b"\x10\x03")
        seed_resp = ecu.process_uds(b"\x27\x01")
        seed = seed_resp.raw_response[2:]
        key = bytes(b ^ 0x5A for b in seed)
        unlock_resp = ecu.process_uds(b"\x27\x02" + key)
        self.assertFalse(unlock_resp.is_negative)
        self.assertTrue(ecu.security_unlocked)


if __name__ == "__main__":
    unittest.main()
