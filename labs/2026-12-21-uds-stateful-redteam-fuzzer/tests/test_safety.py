"""Unit tests for Vehicle Safety Envelope."""

import unittest

from udsredteam import SafetyEnvelope, VehicleSafetyContext


class TestSafetyEnvelope(unittest.TestCase):
    def test_parked_allows_reset_and_iocontrol(self) -> None:
        env = SafetyEnvelope(VehicleSafetyContext(speed_kmh=0.0, gear="P", bench_mode=True))
        self.assertTrue(env.check_request(b"\x11\x01").allowed)
        self.assertTrue(env.check_request(b"\x2f\x12\x34\x03").allowed)
        self.assertTrue(env.check_request(b"\x10\x02").allowed)
        self.assertEqual(env.blocked_count, 0)

    def test_driving_blocks_safety_critical_sids(self) -> None:
        env = SafetyEnvelope(VehicleSafetyContext(speed_kmh=50.0, gear="D", bench_mode=False))
        for req in (b"\x11\x01", b"\x28\x03", b"\x2f\x12\x34\x03", b"\x31\x01\xff\x00", b"\x10\x02"):
            dec = env.check_request(req)
            self.assertFalse(dec.allowed)
            self.assertIn("SAFETY_ENVELOPE_DRIVE_BLOCK", dec.reason)
        self.assertEqual(env.blocked_count, 5)

    def test_driving_allows_safe_read_and_tester_present(self) -> None:
        env = SafetyEnvelope(VehicleSafetyContext(speed_kmh=80.0, gear="D", bench_mode=False))
        self.assertTrue(env.check_request(b"\x22\xf1\x90").allowed)
        self.assertTrue(env.check_request(b"\x3e\x00").allowed)
        self.assertTrue(env.check_request(b"\x10\x03").allowed)

    def test_gear_reverse_blocks_even_at_zero_speed(self) -> None:
        env = SafetyEnvelope(VehicleSafetyContext(speed_kmh=0.0, gear="R", bench_mode=False))
        self.assertFalse(env.check_request(b"\x11\x01").allowed)


if __name__ == "__main__":
    unittest.main()
