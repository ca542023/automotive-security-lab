"""Attack PoC tests: every attack succeeds only against its vulnerable profile,
and the hardened ECU blocks all of them with the expected NRC."""

import unittest

from uds29 import codec
from uds29.attacks import (
    ATTACK_CASES,
    HARDENED_expected_NRC,
    attack_legacy_seed_key_recovery,
    attack_self_signed_role_escalation,
    run_attack_case,
    run_hardened_counterpart,
)
from uds29.constants import Role
from uds29.ecu import VulnerabilityProfile
from uds29.lab_pki import build_lab_pki, make_ecu
from uds29.legacy_0x27 import LegacySeedKeyECU
from uds29.transport import Clock, VirtualBus

PKI = None
DEFAULT_CALIBRATION = b"OEM-CALIBRATION-PARTITION"


def setUpModule():
    global PKI
    PKI = build_lab_pki()


class TestLegacy0x27(unittest.TestCase):
    def test_attack_recovers_secret_and_unlocks(self):
        clock = Clock()
        ecu = LegacySeedKeyECU(now=clock)
        bus = VirtualBus(ecu, clock)
        result = attack_legacy_seed_key_recovery(bus)
        self.assertTrue(result.succeeded, result.summary)
        self.assertTrue(ecu.unlocked)
        self.assertEqual(ecu.dids[0xC000], b"ATTACKER-CALIBRATION-DATA")
        # default lab secret 0x5A3C96E1 is recovered from a single captured pair
        self.assertIn("SECRET = ROL32(seed,7) XOR key = 0x5A3C96E1", "\n".join(result.steps))

    def test_legacy_ecu_lockout_behaviour(self):
        clock = Clock()
        ecu = LegacySeedKeyECU(now=clock)
        bus = VirtualBus(ecu, clock)
        for expected in (0x35, 0x35, 0x36):  # 3rd failure -> exceedNumberOfAttempts
            self.assertEqual(bus.request(codec.security_access_request_seed(0x01))[:2], b"\x67\x01")
            resp = bus.request(codec.security_access_send_key(0x01, b"\x00\x00\x00\x00"))
            self.assertEqual(resp, bytes([0x7F, 0x27, expected]))
        # during the delay even requestSeed is refused
        self.assertEqual(bus.request(codec.security_access_request_seed(0x01)), b"\x7F\x27\x37")
        clock.advance(31.0)
        self.assertEqual(bus.request(codec.security_access_request_seed(0x01))[:2], b"\x67\x01")

    def test_legacy_write_requires_unlock(self):
        clock = Clock()
        ecu = LegacySeedKeyECU(now=clock)
        bus = VirtualBus(ecu, clock)
        resp = bus.request(codec.write_did(0xC000, b"x"))
        self.assertEqual(resp, b"\x7F\x2E\x33")


class TestAttackSuite(unittest.TestCase):
    def test_every_attack_succeeds_on_its_vulnerable_profile(self):
        for case in ATTACK_CASES:
            with self.subTest(attack=case.attack_id):
                clock = Clock()
                result, bus = run_attack_case(PKI, case.attack_id, case.vulnerable_profile, clock)
                self.assertTrue(result.succeeded, f"{case.attack_id}: {result.summary}\n" + "\n".join(result.steps))
                if case.attack_id != "legacy-0x27":
                    self.assertEqual(bus.ecu.role, Role.OEM_ENGINEER)
                    self.assertEqual(bus.ecu.dids[0xC000], b"ATTACKER-CALIBRATION-DATA")
                else:
                    self.assertTrue(bus.ecu.unlocked)

    def test_every_attack_blocked_by_hardened_ecu_with_expected_nrc(self):
        for case in ATTACK_CASES:
            with self.subTest(attack=case.attack_id):
                clock = Clock()
                if case.attack_id == "legacy-0x27":
                    result = run_hardened_counterpart(PKI, case.attack_id, clock)
                    bus = None
                else:
                    result, bus = run_attack_case(PKI, case.attack_id, VulnerabilityProfile.hardened(), clock)
                self.assertFalse(result.succeeded, f"{case.attack_id} unexpectedly succeeded: {result.summary}")
                self.assertEqual(result.nrc, HARDENED_expected_NRC[case.attack_id],
                                 msg=f"{case.attack_id}: {result.summary}")
                if bus is not None:
                    self.assertEqual(bus.ecu.role, Role.UNAUTHENTICATED)
                    self.assertEqual(bus.ecu.dids[0xC000], DEFAULT_CALIBRATION)

    def test_hardened_counterpart_disables_legacy_0x27(self):
        result = run_hardened_counterpart(PKI, "legacy-0x27", Clock())
        self.assertFalse(result.succeeded)
        self.assertEqual(result.nrc, 0x11)

    def test_vulnerable_profile_only_skips_its_own_check(self):
        # skip_validity_check must still reject a self-signed certificate
        clock = Clock()
        ecu = make_ecu(PKI, profile=VulnerabilityProfile(skip_validity_check=True), now=clock)
        bus = VirtualBus(ecu, clock)
        result = attack_self_signed_role_escalation(bus)
        self.assertFalse(result.succeeded)
        self.assertEqual(result.nrc, 0x52)

        # static_challenge alone must still reject an expired certificate
        clock = Clock()
        ecu = make_ecu(PKI, profile=VulnerabilityProfile(static_challenge=True), now=clock)
        bus = VirtualBus(ecu, clock)
        from uds29.attacks import attack_expired_certificate_reuse

        result = attack_expired_certificate_reuse(bus, PKI.expired_tester)
        self.assertFalse(result.succeeded)
        self.assertEqual(result.nrc, 0x50)

    def test_hardened_ecu_keeps_its_original_did_after_all_attacks(self):
        for case in ATTACK_CASES:
            if case.attack_id == "legacy-0x27":
                continue
            clock = Clock()
            _result, bus = run_attack_case(PKI, case.attack_id, VulnerabilityProfile.hardened(), clock)
            self.assertEqual(bus.ecu.dids[0xC000], DEFAULT_CALIBRATION)
            self.assertEqual(bus.ecu.role, Role.UNAUTHENTICATED)


if __name__ == "__main__":
    unittest.main()
