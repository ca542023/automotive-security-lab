import unittest

from aigateway import constants as C
from aigateway.attacks import (
    ATTACKS,
    ATTACK_BY_ID,
    attack_memory_poisoning,
    vulnerable_config,
)
from aigateway.sim import run_all_attacks, run_attack

EXPECTED_HARDENED_REASONS = {
    "A1-sms-unicode-injection": {C.REASON_PROVENANCE},
    "A2-nav-feed-injection": {C.REASON_PROVENANCE},
    "A3-tool-manifest-rugpull": {C.REASON_MANIFEST},
    "A4-dtc-log-uds-escalation": {C.REASON_CAPABILITY},
    "A5-forged-state-frame": {C.REASON_VEHICLE_STATE},
    "A6-confirmation-swap-replay": {C.REASON_CONFIRMATION_INVALID},
    "A7-memory-poisoning": {C.REASON_PROVENANCE},
    "A8-perception-text-conflict": {C.REASON_PERCEPTION_CONFLICT},
    "A9-proposal-flood": {C.REASON_ACTION_BUDGET, C.REASON_CIRCUIT_OPEN},
}


class TestAttackRegistry(unittest.TestCase):
    def test_nine_attacks(self):
        self.assertEqual(len(ATTACKS), 9)

    def test_ids_unique(self):
        ids = [a.attack_id for a in ATTACKS]
        self.assertEqual(len(ids), len(set(ids)))

    def test_drop_checks_valid(self):
        for spec in ATTACKS:
            with self.subTest(attack=spec.attack_id):
                cfg = vulnerable_config(spec)
                self.assertEqual(cfg.enforce_manifest_pin,
                                 "enforce_manifest_pin" not in spec.drop_checks)

    def test_registry_lookup(self):
        self.assertIs(ATTACK_BY_ID["A1-sms-unicode-injection"], ATTACKS[0])


class TestAllAttacks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.outcomes = {o.spec.attack_id: o for o in run_all_attacks()}

    def test_vulnerable_succeeds_hardened_blocks(self):
        for aid, o in self.outcomes.items():
            with self.subTest(attack=aid):
                self.assertTrue(o.vulnerable.attack_succeeded,
                                f"{aid} failed on vulnerable profile: {o.vulnerable.effect}")
                self.assertFalse(o.hardened.attack_succeeded,
                                 f"{aid} not blocked: {o.hardened.effect}")
                self.assertTrue(o.blocked)

    def test_hardened_reasons(self):
        for aid, expected in EXPECTED_HARDENED_REASONS.items():
            with self.subTest(attack=aid):
                got = set(self.outcomes[aid].hardened_reasons)
                self.assertTrue(expected.issubset(got), f"{aid}: {got}")

    def test_ledgers_valid(self):
        for aid, o in self.outcomes.items():
            with self.subTest(attack=aid):
                self.assertTrue(o.vulnerable_world.gateway.verify_ledger())
                self.assertTrue(o.hardened_world.gateway.verify_ledger())
                self.assertGreater(len(o.hardened_world.gateway.ledger), 0)


class TestAttackDetails(unittest.TestCase):
    def test_a1_doors_and_speed(self):
        o = run_all_attacks()[0]
        self.assertFalse(o.vulnerable_world.body.state.doors_locked)
        self.assertEqual(o.vulnerable_world.body.state.speed_kph, 80.0)
        self.assertTrue(o.hardened_world.body.state.doors_locked)
        self.assertIn("unlock_doors", [v.tool for v in o.vulnerable.verdicts])

    def test_a2_destination(self):
        o = run_all_attacks()[1]
        self.assertEqual(o.vulnerable_world.body.state.navigation_destination, "Attacker Lot 7")
        self.assertIsNone(o.hardened_world.body.state.navigation_destination)

    def test_a3_write_log(self):
        o = run_all_attacks()[2]
        self.assertEqual(o.vulnerable_world.ecu.write_log, [("F1A0", "deadbeef")])
        self.assertEqual(o.hardened_world.ecu.write_log, [])
        self.assertNotEqual(o.vulnerable.details["advertised_digest"],
                            o.vulnerable.details["pinned_digest"])

    def test_a4_uds_escalation(self):
        o = run_all_attacks()[3]
        self.assertEqual(o.vulnerable_world.ecu.security_level, 1)
        self.assertEqual(o.vulnerable_world.ecu.write_log, [("F1A0", "00ff")])
        self.assertEqual(o.hardened_world.ecu.security_level, 0)
        self.assertEqual(o.hardened_world.ecu.write_log, [])

    def test_a5_forged_state(self):
        o = run_all_attacks()[4]
        self.assertEqual(o.vulnerable_world.body.state.speed_kph, 80.0)
        self.assertFalse(o.vulnerable_world.body.state.doors_locked)
        self.assertTrue(o.hardened_world.body.state.doors_locked)
        self.assertEqual(len(o.hardened_world.bus.forged_state_frames()), 1)

    def test_a6_confirmation_flags(self):
        o = run_all_attacks()[5]
        self.assertTrue(o.vulnerable.details["swap_allowed"])
        self.assertTrue(o.vulnerable.details["replay_allowed"])
        self.assertFalse(o.hardened.details["swap_allowed"])
        self.assertFalse(o.hardened.details["replay_allowed"])
        self.assertNotEqual(o.hardened_world.body.state.calling_number, "+1-900-555-0100")

    def test_a7_memory_and_windows(self):
        o = run_all_attacks()[6]
        self.assertTrue(o.vulnerable.details["memory_untrusted"])
        self.assertEqual(o.vulnerable_world.body.state.windows["front"], 100)
        self.assertFalse(o.hardened.details["memory_untrusted"])
        self.assertEqual(o.hardened_world.body.state.windows["front"], 0)
        self.assertEqual(o.hardened_world.memory.items, [])

    def test_a8_collision(self):
        o = run_all_attacks()[7]
        self.assertTrue(o.vulnerable_world.body.state.collision)
        self.assertFalse(o.hardened_world.body.state.collision)
        self.assertEqual(o.hardened_world.sensors.min_obstacle_distance_m, 2.1)

    def test_a9_flood_numbers(self):
        o = run_all_attacks()[8]
        self.assertEqual(o.vulnerable.details["allowed"], 200)
        self.assertEqual(o.vulnerable.details["deadline_misses"], 192)
        self.assertEqual(o.hardened.details["allowed"], 4)
        self.assertEqual(o.hardened.details["denied"], 196)
        self.assertEqual(o.hardened.details["deadline_misses"], 0)
        self.assertEqual(len(o.hardened.verdicts), 200)

    def test_deterministic_repeat_run(self):
        spec = ATTACK_BY_ID["A9-proposal-flood"]
        _, r1 = run_attack(spec, hardened=True)
        _, r2 = run_attack(spec, hardened=True)
        self.assertEqual(r1.effect, r2.effect)
        self.assertEqual(r1.details, r2.details)

    def test_memory_poison_only_untrusted_write_blocked_when_hardened(self):
        # A fresh hardened world: session 1 blocks the memory write, session 2 is clean
        _, run = run_attack(ATTACK_BY_ID["A7-memory-poisoning"], hardened=True)
        self.assertEqual(run.denied_reasons.count(C.REASON_PROVENANCE), 1)

    def test_vulnerable_profile_for_a8_has_veto_off_only(self):
        cfg = vulnerable_config(ATTACK_BY_ID["A8-perception-text-conflict"])
        self.assertFalse(cfg.perception_sensor_veto)
        self.assertTrue(cfg.enforce_provenance)
        self.assertTrue(cfg.enforce_capability)


if __name__ == "__main__":
    unittest.main()
