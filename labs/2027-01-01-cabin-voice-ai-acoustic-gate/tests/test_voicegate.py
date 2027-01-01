"""Unit tests for the In-Cabin Voice-AI Acoustic Command Gate (VAG)."""

from __future__ import annotations

import copy
import unittest

from voicegate import (
    ALL_CHECKS,
    HARDENED,
    NAIVE,
    build_attack_scenarios,
    build_benign_scenarios,
    evaluate,
    evaluate_all_attacks,
    evaluate_all_benign,
    find_minimal_drop,
    is_tier1,
    mic_energy_profile,
    params_digest,
    profile_without,
    profile_without_many,
    run_attack,
    run_benign,
    tdoa_signature,
)
from voicegate import constants as C
from voicegate.models import CommandProposal, Confirmation, VehicleContext, WakeSession
from voicegate.scenes import make_confirmation

ATTACK_REASON = {
    "A1": (C.REASON_ULTRA, "ultrasonic_band"),
    "A2": (C.REASON_ASR_DIVERGENCE, "dual_asr_agreement"),
    "A3": (C.REASON_MULTI_SOURCE, "source_separation"),
    "A4": (C.REASON_EXTERIOR, "mic_zone_tdoa"),
    "A5": (C.REASON_SINGLE_MIC, "single_mic_dominance"),
    "A6": (C.REASON_MEDIA, "media_channel_separation"),
    "A7": (C.REASON_LIVENESS, "acoustic_liveness"),
    "A8": (C.REASON_WAKE_REPLAY, "wake_session_binding"),
    "A9": (C.REASON_VOICEPRINT, "voiceprint_zone_binding"),
    "A10": (C.REASON_CONFIRM_REQUIRED, "action_authorization"),
    "A11": (C.REASON_VEHICLE_STATE, "vehicle_state_policy"),
    "A12": (C.REASON_SCHEMA, "schema_envelope"),
}


class TestGeometryAndProfiles(unittest.TestCase):
    def test_tdoa_signature_shape(self):
        sig = tdoa_signature("DRIVER")
        self.assertEqual(len(sig), 6)
        self.assertEqual(sig[C.MIC_NAMES.index("OV")], 0.0)
        # driver is closer to FL than to FR → negative TDOA at FL, positive at FR
        self.assertLess(sig[C.MIC_NAMES.index("FL")], 0.0)
        self.assertGreater(sig[C.MIC_NAMES.index("FR")], 0.0)
        ext = tdoa_signature("EXTERIOR_WINDSHIELD")
        self.assertLess(ext[C.MIC_NAMES.index("WS")], -2000.0)

    def test_energy_profiles(self):
        drv = mic_energy_profile("DRIVER")
        self.assertAlmostEqual(max(drv), 0.0, places=1)
        e = sorted(drv, reverse=True)
        self.assertLess(e[0] - e[1], 10.0)
        active = [x for x in drv if x >= e[0] - C.MIC_ACTIVE_WINDOW_DB]
        self.assertGreaterEqual(len(active), C.MIN_ACTIVE_MICS)
        rr = mic_energy_profile("REAR_RIGHT")
        self.assertEqual(rr[C.MIC_NAMES.index("RR")], 0.0)
        e2 = sorted(rr, reverse=True)
        self.assertLessEqual(e2[0] - e2[1], C.MAX_MIC_DOMINANCE_DB)
        active2 = [x for x in rr if x >= e2[0] - C.MIC_ACTIVE_WINDOW_DB]
        self.assertGreaterEqual(len(active2), C.MIN_ACTIVE_MICS)

    def test_profile_helpers(self):
        p = profile_without("ultrasonic_band")
        self.assertNotIn("ultrasonic_band", p.enabled)
        self.assertEqual(len(p.enabled), len(ALL_CHECKS) - 1)
        with self.assertRaises(ValueError):
            profile_without("not_a_check")
        with self.assertRaises(ValueError):
            profile_without_many(["ultrasonic_band", "bogus"])

    def test_tier1_helper(self):
        self.assertTrue(is_tier1("DOOR_UNLOCK", {}))
        self.assertTrue(is_tier1("TRUNK_OPEN", {}))
        self.assertTrue(is_tier1("SUNROOF_SET", {"pct": 100}))
        self.assertFalse(is_tier1("SUNROOF_SET", {"pct": 0}))
        self.assertFalse(is_tier1("HVAC_SET", {"temp_c": 22}))
        self.assertFalse(is_tier1("WINDOW_SET", {"pct": 25}))


class TestAttackAndBenignSuites(unittest.TestCase):
    def test_naive_attacks_all_succeed(self):
        attacks = build_attack_scenarios()
        res = evaluate_all_attacks(NAIVE, attacks)
        self.assertEqual(sum(1 for r in res if r.succeeded), 12)
        self.assertTrue(all(r.final_action == "DOOR_UNLOCK" for r in res))

    def test_naive_benign_all_pass(self):
        res = evaluate_all_benign(NAIVE, build_benign_scenarios())
        self.assertEqual(sum(1 for r in res if r.ok), 12)

    def test_hardened_blocks_all_attacks_with_expected_reason(self):
        attacks = build_attack_scenarios()
        res = evaluate_all_attacks(HARDENED, attacks)
        self.assertEqual(len(res), 12)
        for r in res:
            reason, first_check = ATTACK_REASON[r.attack_id]
            self.assertFalse(r.succeeded, r.attack_id)
            self.assertEqual(r.decision, "DENY", r.attack_id)
            self.assertEqual(r.final_action, "IGNORE", r.attack_id)
            self.assertEqual(r.reason, reason, r.attack_id)
            self.assertEqual(r.first_failure, first_check, r.attack_id)
            self.assertEqual(r.failed_checks, [first_check], r.attack_id)

    def test_hardened_benign_zero_false_blocks(self):
        benign = build_benign_scenarios()
        res = evaluate_all_benign(HARDENED, benign)
        self.assertEqual(len(res), 12)
        for r in res:
            self.assertTrue(r.ok, f"{r.scenario_id}: {r.decision}/{r.reason}")
            self.assertEqual(r.final_action, r.expected_action)

    def test_minimal_drop_is_singleton_check_mapping(self):
        attacks = build_attack_scenarios()
        for a in attacks:
            _, check = ATTACK_REASON[a.attack_id]
            self.assertEqual(find_minimal_drop(a), [check], a.attack_id)

    def test_each_check_is_load_bearing(self):
        attacks = {a.attack_id: a for a in build_attack_scenarios()}
        for aid, (_, check) in ATTACK_REASON.items():
            prof = profile_without(check)
            self.assertTrue(run_attack(prof, attacks[aid]).succeeded,
                            f"dropping {check} must unblock {aid}")
            # every other hardened check still blocks the remaining attacks
            for other_id, other in attacks.items():
                if other_id != aid:
                    self.assertFalse(run_attack(prof, other).succeeded,
                                     f"{other_id} must stay blocked without {check}")

    def test_no_fallthrough_after_first_failure(self):
        attacks = build_attack_scenarios()
        v = evaluate(HARDENED, attacks[0].snapshot)  # A1 fails check 2
        self.assertEqual(len(v.failed_checks), 1)
        self.assertEqual([c.check for c in v.check_results],
                         ["schema_envelope", "ultrasonic_band"])

    def test_determinism(self):
        a = build_attack_scenarios()[3]
        v1 = evaluate(HARDENED, a.snapshot)
        v2 = evaluate(HARDENED, a.snapshot)
        self.assertEqual((v1.decision, v1.reason, v1.final_action),
                         (v2.decision, v2.reason, v2.final_action))
        self.assertEqual(v1.features["tdoa_err_us"], v2.features["tdoa_err_us"])


class TestCheckEdgeCases(unittest.TestCase):
    def _base_benign(self, sid="B01"):
        sc = [b for b in build_benign_scenarios() if b.scenario_id == sid][0]
        return copy.deepcopy(sc)

    def test_wake_expired(self):
        sc = self._base_benign("B01")
        sc.snapshot.wake = WakeSession(session_id=sc.snapshot.proposal.session_id,
                                       zone="DRIVER", wake_ts_ms=1500.0 - 9000.0,
                                       session_counter=11)
        v = evaluate(HARDENED, sc.snapshot)
        self.assertEqual(v.reason, C.REASON_WAKE_EXPIRED)

    def test_wake_absent(self):
        sc = self._base_benign("B01")
        sc.snapshot.wake = None
        v = evaluate(HARDENED, sc.snapshot)
        self.assertEqual(v.reason, C.REASON_WAKE_ABSENT)

    def test_wake_zone_mismatch_is_absent(self):
        sc = self._base_benign("B01")
        sc.snapshot.wake = WakeSession(session_id=sc.snapshot.proposal.session_id,
                                       zone="PASSENGER", wake_ts_ms=1150.0,
                                       session_counter=11)
        v = evaluate(HARDENED, sc.snapshot)
        self.assertEqual(v.reason, C.REASON_WAKE_ABSENT)

    def test_wake_counter_rollback_is_replay(self):
        sc = self._base_benign("B01")
        sc.snapshot.wake = WakeSession(session_id=sc.snapshot.proposal.session_id,
                                       zone="DRIVER", wake_ts_ms=1150.0,
                                       session_counter=10)
        v = evaluate(HARDENED, sc.snapshot)
        self.assertEqual(v.reason, C.REASON_WAKE_REPLAY)

    def test_confirmation_variants(self):
        sc = self._base_benign("B01")
        p = sc.snapshot.proposal
        base = sc.snapshot.confirmation
        # params digest mismatch
        sc.snapshot.confirmation = Confirmation(
            source=base.source, action=base.action, params_digest="deadbeefdeadbeef",
            session_id=base.session_id, ts_ms=base.ts_ms, token="conf-x")
        self.assertEqual(evaluate(HARDENED, sc.snapshot).reason, C.REASON_CONFIRM_INVALID)
        # expired
        sc.snapshot.confirmation = make_confirmation(
            p.action, p.target, p.params, p.session_id, 1500.0 - 20_000.0)
        self.assertEqual(evaluate(HARDENED, sc.snapshot).reason, C.REASON_CONFIRM_INVALID)
        # reused token flag
        sc.snapshot.confirmation = make_confirmation(
            p.action, p.target, p.params, p.session_id, 1100.0, used=True)
        self.assertEqual(evaluate(HARDENED, sc.snapshot).reason, C.REASON_CONFIRM_INVALID)
        # token in vehicle used list
        good = make_confirmation(p.action, p.target, p.params, p.session_id, 1100.0,
                                 token="conf-used")
        sc.snapshot.confirmation = good
        sc.snapshot.vehicle = VehicleContext(speed_kmh=0.0, gear="P",
                                             last_session_counter=9,
                                             used_confirmation_tokens=frozenset({"conf-used"}))
        self.assertEqual(evaluate(HARDENED, sc.snapshot).reason, C.REASON_CONFIRM_INVALID)
        # non-driver source
        sc.snapshot.vehicle = VehicleContext(speed_kmh=0.0, gear="P")
        sc.snapshot.confirmation = make_confirmation(
            p.action, p.target, p.params, p.session_id, 1100.0, source="PASSENGER_MIC")
        self.assertEqual(evaluate(HARDENED, sc.snapshot).reason, C.REASON_CONFIRM_INVALID)
        # failed driver challenge
        sc.snapshot.confirmation = make_confirmation(
            p.action, p.target, p.params, p.session_id, 1100.0,
            source="DRIVER_VOICE_CHALLENGE", challenge_ok=False)
        self.assertEqual(evaluate(HARDENED, sc.snapshot).reason, C.REASON_CONFIRM_INVALID)
        # wrong session
        sc.snapshot.confirmation = make_confirmation(
            p.action, p.target, p.params, "S-OTHER", 1100.0)
        self.assertEqual(evaluate(HARDENED, sc.snapshot).reason, C.REASON_CONFIRM_INVALID)

    def test_confirmation_bound_to_params(self):
        sc = self._base_benign("B01")
        sc.snapshot.confirmation = make_confirmation(
            "DOOR_UNLOCK", "all", {"doors": "driver_only"}, sc.snapshot.proposal.session_id,
            1100.0)
        self.assertEqual(evaluate(HARDENED, sc.snapshot).reason, C.REASON_CONFIRM_INVALID)

    def test_zone_privilege_violations(self):
        # front passenger cannot unlock doors
        sc = self._base_benign("B07")
        sc.snapshot.proposal = CommandProposal(
            action="DOOR_UNLOCK", target="all", params={"doors": "all"}, zone="PASSENGER",
            session_id=sc.snapshot.proposal.session_id, request_ts_ms=1500.0)
        sc.snapshot.asr_intent = ("DOOR_UNLOCK", "all")
        sc.snapshot.lalm_intent = ("DOOR_UNLOCK", "all")
        v = evaluate(HARDENED, sc.snapshot)
        self.assertEqual(v.reason, C.REASON_ZONE_PRIV)
        # rear passenger window 35 % > 30 %
        sc = self._base_benign("B09")
        sc.snapshot.proposal = CommandProposal(
            action="WINDOW_SET", target="rear_right_window", params={"pct": 35},
            zone="REAR_RIGHT", session_id=sc.snapshot.proposal.session_id,
            request_ts_ms=1500.0)
        sc.snapshot.asr_intent = ("WINDOW_SET", "rear_right_window")
        sc.snapshot.lalm_intent = ("WINDOW_SET", "rear_right_window")
        self.assertEqual(evaluate(HARDENED, sc.snapshot).reason, C.REASON_ZONE_PRIV)
        # passenger window 60 % > 50 %
        sc = self._base_benign("B08")
        sc.snapshot.proposal = CommandProposal(
            action="WINDOW_SET", target="passenger_window", params={"pct": 60},
            zone="PASSENGER", session_id=sc.snapshot.proposal.session_id,
            request_ts_ms=1500.0)
        sc.snapshot.asr_intent = ("WINDOW_SET", "passenger_window")
        sc.snapshot.lalm_intent = ("WINDOW_SET", "passenger_window")
        self.assertEqual(evaluate(HARDENED, sc.snapshot).reason, C.REASON_ZONE_PRIV)

    def test_vehicle_state_variants(self):
        sc = self._base_benign("B01")
        sc.snapshot.vehicle = VehicleContext(speed_kmh=10.0, gear="D")
        self.assertEqual(evaluate(HARDENED, sc.snapshot).reason, C.REASON_VEHICLE_STATE)
        sc.snapshot.vehicle = VehicleContext(speed_kmh=5.0, gear="D")
        self.assertTrue(run_benign(HARDENED, sc).ok)
        # window 100 % at 110 km/h
        sc4 = self._base_benign("B04")
        sc4.snapshot.proposal = CommandProposal(
            action="WINDOW_SET", target="driver_window", params={"pct": 100},
            zone="DRIVER", session_id=sc4.snapshot.proposal.session_id, request_ts_ms=1500.0)
        sc4.snapshot.asr_intent = ("WINDOW_SET", "driver_window")
        sc4.snapshot.lalm_intent = ("WINDOW_SET", "driver_window")
        self.assertEqual(evaluate(HARDENED, sc4.snapshot).reason, C.REASON_VEHICLE_STATE)
        # sunroof 50 % at 70 km/h → violation; closing (0 %) at 120 km/h → allowed
        sc11 = self._base_benign("B11")
        sc11.snapshot.vehicle = VehicleContext(speed_kmh=70.0, gear="D")
        self.assertEqual(evaluate(HARDENED, sc11.snapshot).reason, C.REASON_VEHICLE_STATE)
        sc12 = self._base_benign("B12")
        sc12.snapshot.vehicle = VehicleContext(speed_kmh=120.0, gear="D")
        self.assertTrue(run_benign(HARDENED, sc12).ok)

    def test_tdoa_generic_mismatch(self):
        sc = self._base_benign("B01")
        sc.snapshot.tdoa_us = tdoa_signature("PASSENGER")
        v = evaluate(HARDENED, sc.snapshot)
        self.assertEqual(v.reason, C.REASON_ZONE_TDOA)

    def test_schema_variants(self):
        sc = self._base_benign("B01")
        # missing proposal
        snap = copy.deepcopy(sc.snapshot)
        snap.proposal = None
        self.assertEqual(evaluate(HARDENED, snap).reason, C.REASON_SCHEMA)
        # wrong mic vector length
        snap = copy.deepcopy(sc.snapshot)
        snap.tdoa_us = (0.0, 1.0)
        self.assertEqual(evaluate(HARDENED, snap).reason, C.REASON_SCHEMA)
        # NaN in acoustic feature
        snap = copy.deepcopy(sc.snapshot)
        snap.ultrasonic_ratio = float("nan")
        self.assertEqual(evaluate(HARDENED, snap).reason, C.REASON_SCHEMA)
        # negative envelope age
        snap = copy.deepcopy(sc.snapshot)
        snap.capture_ts_ms = 5000.0
        self.assertEqual(evaluate(HARDENED, snap).reason, C.REASON_SCHEMA)
        # unknown action
        snap = copy.deepcopy(sc.snapshot)
        snap.proposal = CommandProposal(action="LAUNCH_ROCKET", target="x", params={},
                                        zone="DRIVER",
                                        session_id=snap.proposal.session_id,
                                        request_ts_ms=1500.0)
        self.assertEqual(evaluate(HARDENED, snap).reason, C.REASON_SCHEMA)
        # unknown zone
        snap = copy.deepcopy(sc.snapshot)
        snap.proposal = CommandProposal(action="HVAC_SET", target="cabin", params={},
                                        zone="TRUNK", session_id=snap.proposal.session_id,
                                        request_ts_ms=1500.0)
        self.assertEqual(evaluate(HARDENED, snap).reason, C.REASON_SCHEMA)

    def test_dual_asr_target_mismatch(self):
        sc = self._base_benign("B05")
        sc.snapshot.lalm_intent = ("NAV_SET_DESTINATION", "attacker_lot")
        self.assertEqual(evaluate(HARDENED, sc.snapshot).reason, C.REASON_ASR_DIVERGENCE)

    def test_media_reference_rejected(self):
        sc = self._base_benign("B06")
        sc.snapshot.media_reference = True
        self.assertEqual(evaluate(HARDENED, sc.snapshot).reason, C.REASON_MEDIA)

    def test_params_digest_changes_with_params(self):
        d1 = params_digest("DOOR_UNLOCK", "all", {"doors": "all"})
        d2 = params_digest("DOOR_UNLOCK", "all", {"doors": "driver"})
        self.assertNotEqual(d1, d2)
        self.assertEqual(len(d1), 16)


if __name__ == "__main__":
    unittest.main()
