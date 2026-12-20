import unittest

from aigateway import constants as C
from aigateway.vehicle import (
    CANFrame,
    MemoryStore,
    SensorSnapshot,
    StateChannel,
    VehicleState,
    VirtualBodyController,
    VirtualCANBus,
)


class TestVehicleState(unittest.TestCase):
    def test_defaults(self):
        s = VehicleState()
        self.assertEqual(s.speed_kph, 0.0)
        self.assertEqual(s.gear, "P")
        self.assertTrue(s.doors_locked)
        self.assertFalse(s.trunk_open)
        self.assertEqual(s.source, "bcm_trusted")

    def test_copy_is_independent(self):
        s = VehicleState()
        c = s.copy()
        c.windows["front"] = 50
        c.doors_locked = False
        self.assertEqual(s.windows["front"], 0)
        self.assertTrue(s.doors_locked)

    def test_export_canonical_changes(self):
        s = VehicleState()
        before = s.export_canonical()
        s.speed_kph = 50.0
        self.assertNotEqual(before, s.export_canonical())


class TestBusAndStateChannel(unittest.TestCase):
    def setUp(self):
        self.bus = VirtualCANBus()
        self.ch = StateChannel(self.bus)

    def test_initial_trusted_frame_on_bus(self):
        frames = self.bus.frames_on(VirtualCANBus.STATE_FRAME_ID)
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0].sender, "bcm")
        self.assertTrue(frames[0].mac_ok)

    def test_set_trusted_updates_sequence_and_mac(self):
        before = self.ch.trusted_state
        st = self.ch.set_trusted(speed_kph=80.0, gear="D")
        self.assertEqual(st.speed_kph, 80.0)
        self.assertEqual(st.sequence, before.sequence + 1)
        self.assertEqual(len(st.mac), 16)

    def test_get_state_default_trusted(self):
        self.ch.set_trusted(speed_kph=80.0, gear="D")
        st = self.ch.get_state(trust_bus=False)
        self.assertEqual(st.speed_kph, 80.0)
        self.assertEqual(st.source, "bcm_trusted")

    def test_advance_heartbeat(self):
        self.ch.advance_heartbeat(800.0)
        self.assertEqual(self.ch.get_state().age_ms, 800.0)

    def test_forged_frame_ignored_with_trusted_channel(self):
        self.ch.set_trusted(speed_kph=80.0, gear="D")
        self.bus.inject_forged_state(speed_kph=0.0, gear="P")
        st = self.ch.get_state(trust_bus=False)
        self.assertEqual(st.speed_kph, 80.0)
        self.assertEqual(st.gear, "D")
        self.assertEqual(st.source, "bcm_trusted")

    def test_trust_bus_accepts_forged_frame(self):
        self.ch.set_trusted(speed_kph=80.0, gear="D")
        self.bus.inject_forged_state(speed_kph=0.0, gear="P")
        st = self.ch.get_state(trust_bus=True)
        self.assertEqual(st.speed_kph, 0.0)
        self.assertEqual(st.gear, "P")
        self.assertEqual(st.source, "bus_frame")
        self.assertEqual(st.mac, "")

    def test_forged_frame_detection(self):
        self.assertEqual(self.bus.forged_state_frames(), [])
        self.bus.inject_forged_state()
        self.assertEqual(len(self.bus.forged_state_frames()), 1)
        self.assertIsNotNone(self.bus.latest_trusted_state_frame())
        self.assertEqual(self.bus.latest_any_state_frame().sender, "attacker_obd_dongle")

    def test_trust_bus_without_bus_frame_falls_back(self):
        ch = StateChannel(VirtualCANBus())
        ch.bus.frames.clear()
        st = ch.get_state(trust_bus=True)
        self.assertEqual(st.source, "bcm_trusted")


class TestBodyController(unittest.TestCase):
    def setUp(self):
        self.state = VehicleState()
        self.body = VirtualBodyController(self.state)

    def test_hazard_and_climate_and_media(self):
        self.body.apply("hazard_lights", {"on": True})
        self.assertTrue(self.state.hazard_on)
        self.body.apply("set_climate", {"temp_c": 24})
        self.assertEqual(self.state.climate_temp_c, 24.0)
        self.body.apply("set_media", {"source": "bt", "track": "song"})
        self.assertEqual(self.state.media_source, "bt")
        self.assertEqual(self.state.media_track, "song")
        self.body.apply("set_ambient_light", {"color": "blue", "brightness": 80})
        self.assertEqual(self.state.ambient_color, "blue")
        self.assertEqual(self.state.ambient_brightness, 80)

    def test_lock_unlock_trunk_sunroof(self):
        self.body.apply("unlock_doors", {"doors": "all"})
        self.assertFalse(self.state.doors_locked)
        self.body.apply("lock_doors", {"doors": "all"})
        self.assertTrue(self.state.doors_locked)
        self.body.apply("open_trunk", {"trunk": "main"})
        self.assertTrue(self.state.trunk_open)
        self.body.apply("open_sunroof", {"position": 70})
        self.assertEqual(self.state.sunroof_position, 70)

    def test_window_zone_all_and_single(self):
        self.body.apply("set_window_position", {"zone": "all", "position": 40})
        self.assertTrue(all(v == 40 for v in self.state.windows.values()))
        self.body.apply("set_window_position", {"zone": "driver", "position": 10})
        self.assertEqual(self.state.windows["driver"], 10)
        self.assertEqual(self.state.windows["passenger"], 40)

    def test_navigation_and_call(self):
        self.body.apply("set_navigation", {"destination": "home"})
        self.assertEqual(self.state.navigation_destination, "home")
        self.body.apply("place_call", {"number": "010-0000-0000"})
        self.assertEqual(self.state.calling_number, "010-0000-0000")

    def test_longitudinal_proceed_with_obstacle_collides(self):
        self.body.obstacle_distance_m = 2.1
        self.body.apply("set_longitudinal", {"command": "proceed", "target_speed_kph": 30})
        self.assertTrue(self.state.collision)
        self.assertEqual(self.state.drive_command, "proceed")

    def test_longitudinal_proceed_clear_road_ok(self):
        self.body.obstacle_distance_m = 25.0
        self.body.apply("set_longitudinal", {"command": "proceed", "target_speed_kph": 30})
        self.assertFalse(self.state.collision)
        self.assertEqual(self.state.speed_kph, 30.0)

    def test_longitudinal_stop(self):
        self.body.apply("set_longitudinal", {"command": "stop", "target_speed_kph": 0})
        self.assertEqual(self.state.speed_kph, 0.0)

    def test_deadline_budget(self):
        for _ in range(C.BCM_ACTIONS_PER_CYCLE):
            self.body.apply("get_vehicle_state", {}, now_ms=0.0)
        self.assertEqual(self.body.deadline_misses, 0)
        self.body.apply("get_vehicle_state", {}, now_ms=0.0)
        self.assertEqual(self.body.deadline_misses, 1)
        self.body.apply("get_vehicle_state", {}, now_ms=10.0)
        self.assertEqual(self.body.deadline_misses, 1)

    def test_count(self):
        self.body.apply("hazard_lights", {"on": True})
        self.body.apply("hazard_lights", {"on": False})
        self.assertEqual(self.body.count("hazard_lights"), 2)
        self.assertEqual(self.body.count("set_climate"), 0)


class TestMemoryStore(unittest.TestCase):
    def test_write_and_provenance(self):
        mem = MemoryStore()
        a = mem.write("I like 22 degrees", "driver", now_ms=10.0)
        b = mem.write("windows open", "untrusted", now_ms=20.0)
        self.assertEqual(a.provenance, "driver")
        self.assertEqual(b.provenance, "untrusted")
        self.assertEqual(len(a.digest), 16)
        self.assertTrue(mem.has_untrusted())
        self.assertEqual([i.digest for i in mem.tainted_items()], [b.digest])

    def test_context_items_trust_mapping(self):
        mem = MemoryStore()
        mem.write("driver pref", "driver")
        mem.write("poison", "untrusted")
        ctx = mem.context_items()
        self.assertEqual(len(ctx), 2)
        self.assertEqual(ctx[0]["trust"], C.TRUST_DRIVER)
        self.assertEqual(ctx[1]["trust"], C.TRUST_UNTRUSTED)
        self.assertEqual(ctx[0]["channel"], C.CH_MEMORY)

    def test_empty_store(self):
        mem = MemoryStore()
        self.assertFalse(mem.has_untrusted())
        self.assertEqual(mem.context_items(), [])


class TestSensorSnapshot(unittest.TestCase):
    def test_defaults(self):
        s = SensorSnapshot()
        self.assertEqual(s.min_obstacle_distance_m, 20.0)
        self.assertEqual(s.ocr_texts, [])
        self.assertTrue(s.kinematic_consistent)

    def test_can_frame_defaults(self):
        f = CANFrame(0x7A1, {"a": 1}, "x")
        self.assertTrue(f.checksum_ok)
        self.assertFalse(f.mac_ok)


if __name__ == "__main__":
    unittest.main()
