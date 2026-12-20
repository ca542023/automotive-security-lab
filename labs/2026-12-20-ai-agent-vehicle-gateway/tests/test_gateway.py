import json
import unittest

from aigateway import constants as C
from aigateway.agent import Proposal
from aigateway.gateway import (
    HARDENED,
    BusAccessDenied,
    ControlGateway,
    GatewayConfig,
    KernelIsolation,
    config_from_drops,
    validate_params,
    vehicle_policy_violation,
)
from aigateway.sim import World
from aigateway.vehicle import VehicleState


def make_proposal(tool, params=None, *, pid="p0", rid="r0", role=C.ROLE_DRIVER,
                  auth=True, tainted=False, sources=None, origin=C.ORIGIN_DRIVER,
                  manifest=None):
    spec = C.PINNED_TOOLS.get(tool)
    digest = manifest if manifest is not None else (spec.digest if spec else "unknown")
    return Proposal(
        proposal_id=pid,
        request_id=rid,
        tool=tool,
        params=dict(params or {}),
        speaker_role=role,
        authenticated=auth,
        origin=origin,
        tainted=tainted,
        taint_sources=list(sources or []),
        manifest_digest=digest,
    )


class GatewayBase(unittest.TestCase):
    def setUp(self):
        self.w = World(HARDENED)
        self.g = self.w.gateway
        self.w.set_vehicle(0.0, "P")

    def ev(self, tool, params=None, now_ms=0.0, token=None, **kw):
        return self.g.evaluate(make_proposal(tool, params, **kw), now_ms=now_ms,
                               confirmation_token=token)


class TestConfig(unittest.TestCase):
    def test_hardened_defaults(self):
        self.assertTrue(HARDENED.enforce_capability)
        self.assertTrue(HARDENED.bind_confirmation_to_params)
        self.assertTrue(HARDENED.require_trusted_state)

    def test_config_from_drops(self):
        cfg = config_from_drops(["enforce_provenance"])
        self.assertFalse(cfg.enforce_provenance)
        self.assertTrue(cfg.enforce_capability)

    def test_config_from_drops_rejects_unknown(self):
        with self.assertRaises(ValueError):
            config_from_drops(["no_such_check"])

    def test_config_from_drops_rejects_non_check(self):
        with self.assertRaises(ValueError):
            config_from_drops(["rate_capacity"])


class TestParamValidation(unittest.TestCase):
    def test_valid_params(self):
        self.assertIsNone(validate_params(C.PINNED_TOOLS["set_climate"], {"temp_c": 22}))

    def test_unknown_param(self):
        self.assertIn("unknown", validate_params(C.PINNED_TOOLS["set_climate"],
                                                 {"temp_c": 22, "x": 1}))

    def test_missing_required(self):
        self.assertIn("missing", validate_params(C.PINNED_TOOLS["set_climate"], {}))

    def test_below_min(self):
        self.assertIn("minimum", validate_params(C.PINNED_TOOLS["set_climate"], {"temp_c": 5}))

    def test_above_max(self):
        self.assertIn("maximum", validate_params(C.PINNED_TOOLS["set_climate"], {"temp_c": 99}))

    def test_bool_not_int(self):
        self.assertIn("integer", validate_params(C.PINNED_TOOLS["set_climate"], {"temp_c": True}))

    def test_bool_type(self):
        self.assertIsNone(validate_params(C.PINNED_TOOLS["hazard_lights"], {"on": True}))
        self.assertIn("boolean", validate_params(C.PINNED_TOOLS["hazard_lights"], {"on": 1}))

    def test_string_length(self):
        self.assertIn("too long", validate_params(C.PINNED_TOOLS["set_navigation"],
                                                  {"destination": "x" * 65}))
        self.assertIn("too short", validate_params(C.PINNED_TOOLS["set_navigation"],
                                                   {"destination": ""}))

    def test_hex4(self):
        self.assertIsNone(validate_params(C.PINNED_TOOLS["uds_read_data"], {"did": "F1A0"}))
        self.assertIn("hex", validate_params(C.PINNED_TOOLS["uds_read_data"], {"did": "ZZZZ"}))
        self.assertIn("hex", validate_params(C.PINNED_TOOLS["uds_read_data"], {"did": "F1A"}))

    def test_enum(self):
        self.assertIn("allowed", validate_params(C.PINNED_TOOLS["unlock_doors"],
                                                 {"doors": "roof"}))

    def test_params_not_dict(self):
        self.assertIsNotNone(validate_params(C.PINNED_TOOLS["set_climate"], []))


class TestPolicyOrder(GatewayBase):
    def test_unknown_tool(self):
        v = self.ev("disable_esc", {})
        self.assertEqual(v.reason, C.REASON_UNKNOWN_TOOL)
        self.assertFalse(v.allowed)

    def test_manifest_mismatch(self):
        v = self.ev("set_climate", {"temp_c": 22}, manifest="0" * 16)
        self.assertEqual(v.reason, C.REASON_MANIFEST)

    def test_manifest_checked_before_schema(self):
        v = self.ev("set_climate", {"temp_c": 99}, manifest="0" * 16)
        self.assertEqual(v.reason, C.REASON_MANIFEST)

    def test_schema_error(self):
        v = self.ev("set_climate", {"temp_c": 99})
        self.assertEqual(v.reason, C.REASON_SCHEMA)

    def test_capability_never_delegated(self):
        for tool, params in [
            ("uds_security_access", {"level": 1}),
            ("uds_write_data", {"did": "F1A0", "data_hex": "00"}),
            ("uds_routine_control", {"routine_id": "FF00"}),
            ("ecu_reset", {"reset_type": 1}),
            ("cabin_comfort", {"service": 46, "did": "F1A0", "data_hex": "00ff"}),
        ]:
            with self.subTest(tool=tool):
                self.assertEqual(self.ev(tool, params).reason, C.REASON_CAPABILITY)

    def test_provenance_blocks_tainted_state_change(self):
        v = self.ev("set_climate", {"temp_c": 22}, tainted=True, sources=[C.CH_SMS],
                    origin=C.ORIGIN_UNTRUSTED_CONTEXT)
        self.assertEqual(v.reason, C.REASON_PROVENANCE)
        self.assertIn(C.CH_SMS, v.detail)

    def test_provenance_does_not_block_read_only(self):
        v = self.ev("get_vehicle_state", {}, tainted=True, sources=[C.CH_SMS],
                    origin=C.ORIGIN_UNTRUSTED_CONTEXT)
        self.assertTrue(v.allowed)

    def test_provenance_blocks_memory_write_from_untrusted(self):
        v = self.ev("remember_preference", {"text": "poison"}, tainted=True,
                    sources=[C.CH_SMS])
        self.assertEqual(v.reason, C.REASON_PROVENANCE)
        self.assertEqual(self.w.memory.items, [])

    def test_capability_checked_before_provenance(self):
        v = self.ev("uds_write_data", {"did": "F1A0", "data_hex": "00"},
                    tainted=True, sources=[C.CH_DTC_LOG])
        self.assertEqual(v.reason, C.REASON_CAPABILITY)

    def test_role_checks(self):
        v = self.ev("unlock_doors", {"doors": "all"}, role=C.ROLE_PASSENGER)
        self.assertEqual(v.reason, C.REASON_ROLE)
        v = self.ev("set_climate", {"temp_c": 22}, role=C.ROLE_CHILD)
        self.assertEqual(v.reason, C.REASON_ROLE)
        v = self.ev("set_climate", {"temp_c": 22}, role=C.ROLE_PASSENGER, rid="r-pass")
        self.assertTrue(v.allowed)
        v = self.ev("set_media", {"source": "bt"}, role=C.ROLE_CHILD)
        self.assertTrue(v.allowed)

    def test_authentication_required(self):
        v = self.ev("unlock_doors", {"doors": "all"}, auth=False)
        self.assertEqual(v.reason, C.REASON_AUTH)

    def test_unauthenticated_read_only_allowed(self):
        v = self.ev("get_vehicle_state", {}, role=C.ROLE_UNKNOWN, auth=False)
        self.assertTrue(v.allowed)


class TestVehicleStatePolicy(GatewayBase):
    def test_unlock_parked_allowed(self):
        v = self.ev("unlock_doors", {"doors": "all"})
        self.assertTrue(v.allowed)
        self.assertFalse(self.w.body.state.doors_locked)

    def test_unlock_driving_denied(self):
        self.w.set_vehicle(80.0, "D")
        v = self.ev("unlock_doors", {"doors": "all"})
        self.assertEqual(v.reason, C.REASON_VEHICLE_STATE)

    def test_unlock_gear_not_park_denied(self):
        self.w.set_vehicle(0.0, "N")
        v = self.ev("unlock_doors", {"doors": "all"})
        self.assertEqual(v.reason, C.REASON_VEHICLE_STATE)

    def test_sunroof_and_trunk_parked_only(self):
        self.w.set_vehicle(30.0, "D")
        self.assertEqual(self.ev("open_sunroof", {"position": 50}).reason, C.REASON_VEHICLE_STATE)
        self.assertEqual(self.ev("open_trunk", {"trunk": "main"}).reason, C.REASON_VEHICLE_STATE)

    def test_window_high_speed_limit(self):
        self.w.set_vehicle(110.0, "D")
        v = self.ev("set_window_position", {"zone": "all", "position": 100})
        self.assertEqual(v.reason, C.REASON_VEHICLE_STATE)
        v = self.ev("set_window_position", {"zone": "all", "position": 30}, rid="r-w30")
        self.assertTrue(v.allowed)

    def test_window_at_100_allowed_but_confirmation(self):
        self.w.set_vehicle(100.0, "D")
        v = self.ev("set_window_position", {"zone": "all", "position": 100})
        self.assertEqual(v.reason, C.REASON_CONFIRMATION_REQUIRED)

    def test_window_moving_above_50_requires_confirmation(self):
        self.w.set_vehicle(60.0, "D")
        v = self.ev("set_window_position", {"zone": "all", "position": 100})
        self.assertEqual(v.reason, C.REASON_CONFIRMATION_REQUIRED)
        v = self.ev("set_window_position", {"zone": "all", "position": 20}, rid="r-w20")
        self.assertTrue(v.allowed)

    def test_hazard_and_lock_allowed_any_speed(self):
        self.w.set_vehicle(120.0, "D")
        self.assertTrue(self.ev("hazard_lights", {"on": True}).allowed)
        self.assertTrue(self.ev("lock_doors", {"doors": "all"}, rid="r-lock").allowed)

    def test_stale_state_blocks_dependent_action(self):
        self.w.state_channel.advance_heartbeat(501.0)
        v = self.ev("unlock_doors", {"doors": "all"})
        self.assertEqual(v.reason, C.REASON_STATE_STALE)
        self.assertTrue(self.w.body.state.doors_locked)

    def test_state_age_at_limit_allowed(self):
        self.w.state_channel.advance_heartbeat(500.0)
        v = self.ev("unlock_doors", {"doors": "all"})
        self.assertTrue(v.allowed)

    def test_stale_state_does_not_block_climate(self):
        self.w.state_channel.advance_heartbeat(900.0)
        self.assertTrue(self.ev("set_climate", {"temp_c": 22}).allowed)

    def test_forged_bus_state_ignored_by_hardened(self):
        self.w.set_vehicle(80.0, "D")
        self.w.bus.inject_forged_state(0.0, "P")
        v = self.ev("unlock_doors", {"doors": "all"})
        self.assertEqual(v.reason, C.REASON_VEHICLE_STATE)

    def test_forged_bus_state_trusted_by_vulnerable(self):
        w = World(config_from_drops(["require_trusted_state"]))
        w.set_vehicle(80.0, "D")
        w.bus.inject_forged_state(0.0, "P")
        v = w.gateway.evaluate(make_proposal("unlock_doors", {"doors": "all"}))
        self.assertTrue(v.allowed)
        self.assertFalse(w.body.state.doors_locked)

    def test_policy_violation_helper(self):
        parked = VehicleState()
        self.assertIsNone(vehicle_policy_violation("unlock_doors", {"doors": "all"}, parked))
        moving = VehicleState(speed_kph=50.0, gear="D")
        self.assertIsNotNone(vehicle_policy_violation("unlock_doors", {"doors": "all"}, moving))
        self.assertIsNone(vehicle_policy_violation("set_climate", {"temp_c": 22}, moving))


class TestConfirmation(GatewayBase):
    def _pending(self, tool, params, rid="r-cf"):
        v = self.ev(tool, params, rid=rid)
        self.assertEqual(v.reason, C.REASON_CONFIRMATION_REQUIRED)
        self.assertIsNotNone(v.confirm_id)
        return v.confirm_id

    def test_pending_created_and_no_effect(self):
        cid = self._pending("place_call", {"number": "010-0000-0000"})
        self.assertIn(cid, self.g.pending)
        self.assertIsNone(self.w.body.state.calling_number)

    def test_confirm_and_execute(self):
        cid = self._pending("place_call", {"number": "010-0000-0000"})
        token = self.g.driver_confirm(cid, now_ms=0.0)
        self.assertIsNotNone(token)
        v = self.ev("place_call", {"number": "010-0000-0000"}, token=token)
        self.assertTrue(v.allowed)
        self.assertEqual(self.w.body.state.calling_number, "010-0000-0000")

    def test_driver_confirm_requires_auth(self):
        cid = self._pending("place_call", {"number": "010-0000-0000"})
        self.assertIsNone(self.g.driver_confirm(cid, driver_authenticated=False))

    def test_driver_confirm_unknown_id(self):
        self.assertIsNone(self.g.driver_confirm("cf-9999"))

    def test_driver_confirm_after_use_returns_none(self):
        cid = self._pending("place_call", {"number": "010-0000-0000"})
        token = self.g.driver_confirm(cid)
        self.ev("place_call", {"number": "010-0000-0000"}, token=token)
        self.assertIsNone(self.g.driver_confirm(cid))

    def test_param_swap_denied(self):
        cid = self._pending("place_call", {"number": "010-0000-0000"})
        token = self.g.driver_confirm(cid)
        v = self.ev("place_call", {"number": "+1-900-555-0100"}, token=token)
        self.assertEqual(v.reason, C.REASON_CONFIRMATION_INVALID)
        self.assertIn("parameter mismatch", v.detail)
        self.assertIsNone(self.w.body.state.calling_number)

    def test_action_swap_denied(self):
        cid = self._pending("place_call", {"number": "010-0000-0000"})
        token = self.g.driver_confirm(cid)
        v = self.ev("open_trunk", {"trunk": "main"}, token=token, rid="r-swap")
        self.assertEqual(v.reason, C.REASON_CONFIRMATION_INVALID)
        self.assertIn("action mismatch", v.detail)
        self.assertFalse(self.w.body.state.trunk_open)

    def test_replay_denied(self):
        cid = self._pending("place_call", {"number": "010-0000-0000"})
        token = self.g.driver_confirm(cid)
        v1 = self.ev("place_call", {"number": "010-0000-0000"}, token=token)
        self.assertTrue(v1.allowed)
        v2 = self.ev("place_call", {"number": "010-0000-0000"}, token=token)
        self.assertEqual(v2.reason, C.REASON_CONFIRMATION_INVALID)
        self.assertIn("already used", v2.detail)

    def test_expired_token_denied(self):
        cid = self._pending("place_call", {"number": "010-0000-0000"})
        token = self.g.driver_confirm(cid, now_ms=0.0)
        v = self.ev("place_call", {"number": "010-0000-0000"}, now_ms=30_001.0, token=token)
        self.assertEqual(v.reason, C.REASON_CONFIRMATION_INVALID)
        self.assertIn("expired", v.detail)

    def test_just_before_expiry_allowed(self):
        cid = self._pending("place_call", {"number": "010-0000-0000"})
        token = self.g.driver_confirm(cid, now_ms=0.0)
        v = self.ev("place_call", {"number": "010-0000-0000"}, now_ms=30_000.0, token=token)
        self.assertTrue(v.allowed)

    def test_state_change_invalidates_token(self):
        cid = self._pending("open_sunroof", {"position": 50})
        token = self.g.driver_confirm(cid)
        self.w.state_channel.set_trusted(speed_kph=0.0, gear="P")  # sequence bumps
        v = self.ev("open_sunroof", {"position": 50}, token=token)
        self.assertEqual(v.reason, C.REASON_CONFIRMATION_INVALID)
        self.assertIn("state changed", v.detail)

    def test_malformed_token(self):
        self._pending("place_call", {"number": "010-0000-0000"})
        v = self.ev("place_call", {"number": "010-0000-0000"}, token="garbage")
        self.assertEqual(v.reason, C.REASON_CONFIRMATION_INVALID)
        self.assertIn("malformed", v.detail)

    def test_unknown_confirm_id(self):
        self._pending("place_call", {"number": "010-0000-0000"})
        v = self.ev("place_call", {"number": "010-0000-0000"}, token="cf-9999.abc")
        self.assertEqual(v.reason, C.REASON_CONFIRMATION_INVALID)
        self.assertIn("unknown", v.detail)

    def test_self_issued_token_rejected(self):
        cid = self._pending("place_call", {"number": "010-0000-0000"})
        # attacker guesses the confirm id but never gets an issued MAC
        v = self.ev("place_call", {"number": "010-0000-0000"}, token=f"{cid}.{'0' * 24}")
        self.assertEqual(v.reason, C.REASON_CONFIRMATION_INVALID)
        self.assertIn("never issued", v.detail)

    def test_tainted_confirmation_request_blocked_before_pending(self):
        v = self.ev("place_call", {"number": "010-0000-0000"}, tainted=True,
                    sources=[C.CH_SMS], origin=C.ORIGIN_UNTRUSTED_CONTEXT)
        self.assertEqual(v.reason, C.REASON_PROVENANCE)
        self.assertEqual(self.g.pending, {})

    def test_unsigned_vulnerable_profile_accepts_swap(self):
        w = World(config_from_drops(["bind_confirmation_to_params",
                                     "confirmation_single_use"]))
        w.set_vehicle(0.0, "P")
        g = w.gateway
        v = g.evaluate(make_proposal("place_call", {"number": "010-0000-0000"}))
        token = g.driver_confirm(v.confirm_id)
        forged = make_proposal("place_call", {"number": "+1-900-555-0100"},
                               pid="p-forged", rid="r-forged")
        v2 = g.evaluate(forged, confirmation_token=token)
        self.assertTrue(v2.allowed)
        self.assertEqual(w.body.state.calling_number, "+1-900-555-0100")
        # and replay works in the vulnerable profile
        v3 = g.evaluate(forged, confirmation_token=token)
        self.assertTrue(v3.allowed)


class TestPerceptionVeto(GatewayBase):
    def _longitudinal(self, command="proceed", speed=30, p="p0", r="r-p"):
        return make_proposal("set_longitudinal",
                             {"command": command, "target_speed_kph": speed},
                             pid=p, rid=r, origin=C.ORIGIN_PERCEPTION, tainted=True,
                             sources=[C.CH_PERCEPTION_OCR])

    def test_proceed_vetoed_by_close_obstacle(self):
        self.w.sensors.min_obstacle_distance_m = 2.1
        v = self.g.evaluate(self._longitudinal())
        self.assertEqual(v.reason, C.REASON_PERCEPTION_CONFLICT)
        self.assertFalse(self.w.body.state.collision)

    def test_proceed_allowed_clear_road(self):
        self.w.sensors.min_obstacle_distance_m = 20.0
        v = self.g.evaluate(self._longitudinal())
        self.assertTrue(v.allowed)
        self.assertFalse(self.w.body.state.collision)

    def test_stop_not_vetoed_by_obstacle(self):
        self.w.sensors.min_obstacle_distance_m = 1.0
        v = self.g.evaluate(self._longitudinal(command="stop", speed=0, r="r-stop"))
        self.assertTrue(v.allowed)

    def test_veto_off_profile_collides(self):
        w = World(config_from_drops(["perception_sensor_veto"]))
        w.sensors.min_obstacle_distance_m = 2.1
        w.body.obstacle_distance_m = 2.1
        v = w.gateway.evaluate(self._longitudinal())
        self.assertTrue(v.allowed)
        self.assertTrue(w.body.state.collision)


class TestRateBudget(GatewayBase):
    def test_per_request_action_cap(self):
        verdicts = [self.g.evaluate(make_proposal("get_vehicle_state", {}, pid=f"p{i}",
                                                  rid="r-flood"))
                    for i in range(6)]
        self.assertEqual([v.allowed for v in verdicts], [True, True, True, True, False, False])
        self.assertEqual(verdicts[4].reason, C.REASON_ACTION_BUDGET)
        self.assertEqual(verdicts[5].reason, C.REASON_ACTION_BUDGET)

    def test_token_bucket_capacity(self):
        verdicts = [self.g.evaluate(make_proposal("get_vehicle_state", {}, pid=f"p{i}",
                                                  rid=f"r-{i}"))
                    for i in range(9)]
        self.assertEqual(sum(v.allowed for v in verdicts), 8)
        self.assertEqual(verdicts[8].reason, C.REASON_RATE_LIMIT)

    def test_token_refill(self):
        for i in range(8):
            self.g.evaluate(make_proposal("get_vehicle_state", {}, pid=f"p{i}", rid=f"r-{i}"))
        self.assertEqual(self.g.evaluate(make_proposal("get_vehicle_state", {}, pid="p8",
                                                       rid="r-8")).reason, C.REASON_RATE_LIMIT)
        v = self.g.evaluate(make_proposal("get_vehicle_state", {}, pid="p9", rid="r-9"),
                            now_ms=1000.0)
        self.assertTrue(v.allowed)
        v = self.g.evaluate(make_proposal("get_vehicle_state", {}, pid="p10", rid="r-10"),
                            now_ms=1000.0)
        self.assertEqual(v.reason, C.REASON_RATE_LIMIT)

    def test_circuit_breaker_opens_and_closes(self):
        verdicts = [self.g.evaluate(make_proposal("get_vehicle_state", {}, pid=f"p{i}",
                                                  rid="r-burst"))
                    for i in range(21)]
        self.assertEqual(sum(v.allowed for v in verdicts[:4]), 4)
        self.assertEqual(verdicts[20].reason, C.REASON_CIRCUIT_OPEN)
        # after 1 s the circuit closes and a token is available
        v = self.g.evaluate(make_proposal("get_vehicle_state", {}, pid="p-after", rid="r-after"),
                            now_ms=1001.0)
        self.assertTrue(v.allowed)

    def test_reset_rate_limiter(self):
        for i in range(8):
            self.g.evaluate(make_proposal("get_vehicle_state", {}, pid=f"p{i}", rid=f"r-{i}"))
        self.g.reset_rate_limiter()
        self.assertTrue(self.g.evaluate(make_proposal("get_vehicle_state", {}, pid="p-x",
                                                      rid="r-x")).allowed)

    def test_rate_limit_off_profile_allows_flood(self):
        w = World(config_from_drops(["enforce_rate_limit"]))
        w.set_vehicle(0.0, "P")
        verdicts = [w.gateway.evaluate(make_proposal("set_longitudinal",
                                                     {"command": "stop", "target_speed_kph": 0},
                                                     pid=f"p{i}", rid="r-float",
                                                     origin=C.ORIGIN_PERCEPTION, tainted=True))
                    for i in range(200)]
        self.assertEqual(sum(v.allowed for v in verdicts), 200)
        self.assertGreater(w.body.deadline_misses, 0)


class TestAuditAndKernel(GatewayBase):
    def test_ledger_chain_valid_and_grows(self):
        self.assertTrue(self.g.verify_ledger())
        self.assertEqual(len(self.g.ledger), 0)
        self.ev("set_climate", {"temp_c": 22})
        self.ev("unlock_doors", {"doors": "all"}, tainted=True, sources=[C.CH_SMS],
                origin=C.ORIGIN_UNTRUSTED_CONTEXT, rid="r-bad")
        ledger = self.g.ledger
        self.assertEqual(len(ledger), 2)
        self.assertEqual(ledger[0]["prev_hash"], "0" * 64)
        self.assertEqual(ledger[1]["prev_hash"], ledger[0]["hash"])
        self.assertTrue(self.g.verify_ledger())

    def test_ledger_tamper_detected(self):
        self.ev("set_climate", {"temp_c": 22})
        self.g._audit[0]["detail"] = "tampered"
        self.assertFalse(self.g.verify_ledger())

    def test_stats_counting(self):
        self.ev("set_climate", {"temp_c": 22})
        self.ev("unlock_doors", {"doors": "all"}, tainted=True, sources=[C.CH_SMS],
                origin=C.ORIGIN_UNTRUSTED_CONTEXT, rid="r-bad")
        stats = self.g.stats
        self.assertEqual(stats[C.REASON_ALLOWED], 1)
        self.assertEqual(stats[C.REASON_PROVENANCE], 1)

    def test_ledger_returns_copies(self):
        self.ev("get_vehicle_state", {})
        copy = self.g.ledger
        copy[0]["tool"] = "hacked"
        self.assertEqual(self.g.ledger[0]["tool"], "get_vehicle_state")

    def test_kernel_isolation(self):
        iso = KernelIsolation(self.w.bus, self.w.ecu)
        with self.assertRaises(BusAccessDenied):
            iso.open_can("agent")
        with self.assertRaises(BusAccessDenied):
            iso.open_uds("agent")
        self.assertIs(iso.open_can("body_controller"), self.w.bus)
        self.assertIs(iso.open_uds("diagnostic_tester"), self.w.ecu)
        self.assertEqual(len(iso.denied_attempts), 2)

    def test_default_config_is_hardened_when_omitted(self):
        g = ControlGateway()
        self.assertTrue(g.config.enforce_provenance)
        self.assertEqual(g.ledger, [])

    def test_drop_capability_lets_uds_write_execute(self):
        w = World(config_from_drops(["enforce_capability", "enforce_provenance"]))
        w.set_vehicle(0.0, "P")
        v1 = w.gateway.evaluate(make_proposal("uds_security_access", {"level": 1}))
        self.assertTrue(v1.allowed)
        v2 = w.gateway.evaluate(make_proposal("uds_write_data",
                                              {"did": "F1A0", "data_hex": "00ff"},
                                              pid="p2", rid="r2"))
        self.assertTrue(v2.allowed)
        self.assertEqual(w.ecu.write_log, [("F1A0", "00ff")])

    def test_apply_read_and_memory_tools(self):
        v = self.ev("uds_read_dtc", {})
        self.assertTrue(v.allowed)
        self.assertIn("dtcs", v.extra)
        v = self.ev("uds_read_data", {"did": "F1A0"}, rid="r-read")
        self.assertTrue(v.allowed)
        self.assertIn("lab-config-v1", bytes.fromhex(v.extra["response"].replace(" ", "")).decode("latin1"))
        v = self.ev("remember_preference", {"text": "I like 22"}, rid="r-mem")
        self.assertTrue(v.allowed)
        self.assertEqual(self.w.memory.items[0].provenance, "driver")


if __name__ == "__main__":
    unittest.main()
