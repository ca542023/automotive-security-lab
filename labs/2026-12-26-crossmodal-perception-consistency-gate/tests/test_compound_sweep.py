"""Tests for the compound-attack / sensor-dropout / noise / cross-threshold sweeps (2026-12-28)."""

from __future__ import annotations

import unittest

from percgate.compound_sweep import (
    compound_minimal_drop_reason,
    run_compound_suite,
    sweep_modality_outage,
    sweep_noise_grid,
    sweep_sensor_dropout,
    sweep_threshold_grid_lane_lataccel,
    sweep_threshold_grid_lidar_rays,
    sweep_threshold_grid_skew_ttc,
)


class TestCompoundAttacks(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = run_compound_suite()

    def test_six_compounds(self) -> None:
        self.assertEqual([r["id"] for r in self.rows], ["C1", "C2", "C3", "C4", "C5", "C6"])

    def test_naive_succeeds_all_hardened_blocks_all(self) -> None:
        for r in self.rows:
            self.assertTrue(r["naive_succeeded"], r)
            self.assertTrue(r["hardened_blocked"], r)
            self.assertNotEqual(r["hardened_decision"], "ALLOW", r)

    def test_reasons(self) -> None:
        reasons = compound_minimal_drop_reason()
        self.assertEqual(reasons["C1"], "SENSOR_TEMPORAL_SKEW")
        self.assertEqual(reasons["C2"], "EGO_MOTION_CONTRADICTION")
        self.assertEqual(reasons["C3"], "SENSOR_BLACKOUT")
        self.assertEqual(reasons["C4"], "SENSOR_TEMPORAL_SKEW")
        self.assertEqual(reasons["C5"], "TARGET_LANE_OCCUPIED")
        self.assertEqual(reasons["C6"], "PHANTOM_FREESPACE_RAY")


class TestSensorDropoutSweep(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = sweep_sensor_dropout(seeds=4)

    def test_shape(self) -> None:
        self.assertEqual(len(self.rows), 6)
        self.assertEqual([r["dropout_rate"] for r in self.rows], [0.0, 0.1, 0.25, 0.5, 0.75, 1.0])

    def test_no_unsafe_allow(self) -> None:
        for r in self.rows:
            self.assertEqual(r["benign_unsafe_allow"], 0, r)
            self.assertEqual(r["attacks_unsafe"], 0, r)
            self.assertEqual(r["attacks_blocked"], r["attacks_total"], r)

    def test_availability_degrades_monotonically(self) -> None:
        rates = [r["benign_ok_rate"] for r in self.rows]
        self.assertEqual(rates[0], 1.0)
        for a, b in zip(rates, rates[1:]):
            self.assertGreaterEqual(a, b)
        self.assertLess(rates[-1], 0.2)
        self.assertGreater(self.rows[1]["benign_ok_rate"], 0.8)

    def test_top_block_reason(self) -> None:
        self.assertEqual(self.rows[0]["top_block_reason"], "")
        self.assertIn(
            self.rows[-1]["top_block_reason"],
            ("PHANTOM_UNSUPPORTED_TARGET", "PHANTOM_THIRD_MODALITY_ABSENT"),
        )


class TestModalityOutageSweep(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = sweep_modality_outage()

    def test_shape(self) -> None:
        self.assertEqual(len(self.rows), 12 * 3)

    def test_camera_and_lidar_outage_survive(self) -> None:
        for r in self.rows:
            if r["dropped_modality"] in ("camera", "lidar"):
                self.assertTrue(r["benign_ok"], r)

    def test_radar_outage_fails_closed(self) -> None:
        radar = [r for r in self.rows if r["dropped_modality"] == "radar"]
        fc = [r for r in radar if r["fail_closed"]]
        ok = [r for r in radar if r["benign_ok"]]
        self.assertEqual(len(fc), 10)
        self.assertEqual(len(ok), 2)
        for r in fc:
            self.assertEqual(r["reason"], "PHANTOM_THIRD_MODALITY_ABSENT")
            self.assertEqual(r["decision"], "DENY")

    def test_no_unsafe(self) -> None:
        self.assertEqual(sum(r["unsafe_allow"] for r in self.rows), 0)


class TestNoiseGrid(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = sweep_noise_grid(seeds=8)

    def test_shape_and_zero_noise(self) -> None:
        self.assertEqual(len(self.rows), 30)
        zero = [r for r in self.rows if r["pos_sigma_m"] == 0.0 and r["ts_jitter_ms"] == 0.0][0]
        self.assertEqual(zero["benign_ok_rate"], 1.0)
        self.assertEqual(zero["attacks_blocked"], zero["attacks_total"])

    def test_all_cells_safe_and_attacks_blocked(self) -> None:
        # Benign traffic is never allowed to change action (no unsafe ALLOW) at any noise level.
        for r in self.rows:
            self.assertEqual(r["benign_unsafe_allow"], 0)
        # Safe operating envelope: position sigma <= 0.2 m with timestamp jitter <= 20 ms.
        safe = {(r["pos_sigma_m"], r["ts_jitter_ms"]) for r in self.rows if r["safe"]}
        self.assertEqual(len(safe), 17)
        for sigma in (0.0, 0.05, 0.1, 0.2):
            for tj in (0.0, 5.0, 10.0, 20.0):
                self.assertIn((sigma, tj), safe)
        # Residual risks the sweep surfaces: (1) timestamp jitter above the 30 ms skew bound
        # turns the A1 phantom into FALLBACK_MRM EMERGENCY_BRAKE (phantom braking via MRM);
        # (2) position noise >= 0.4 m makes A4 resolve at the earlier geometry check to
        # DENY KEEP_LANE instead of the later TTC-override EMERGENCY_BRAKE.
        by = {(r["pos_sigma_m"], r["ts_jitter_ms"]): r for r in self.rows}
        self.assertEqual(by[(0.05, 40.0)]["attacks_unsafe"], 1)
        self.assertEqual(by[(0.4, 0.0)]["attacks_unsafe"], 1)
        self.assertEqual(by[(0.8, 0.0)]["attacks_unsafe"], 8)

    def test_timestamp_jitter_drives_false_blocks(self) -> None:
        by = {(r["pos_sigma_m"], r["ts_jitter_ms"]): r for r in self.rows}
        self.assertEqual(by[(0.0, 20.0)]["benign_ok_rate"], 1.0)
        self.assertLess(by[(0.0, 40.0)]["benign_ok_rate"], 0.8)
        # Position noise at sigma 0.8 m exceeds the 2 m / 1 m association gate between modalities.
        self.assertLess(by[(0.8, 0.0)]["benign_ok_rate"], by[(0.1, 0.0)]["benign_ok_rate"])


class TestThresholdGrids(unittest.TestCase):
    def test_skew_ttc_grid(self) -> None:
        rows = sweep_threshold_grid_skew_ttc()
        self.assertEqual(len(rows), 25)
        safe = [r for r in rows if r["safe"]]
        self.assertEqual(len(safe), 8)
        by = {(r["max_skew_ms"], r["ttc_override_s"]): r for r in rows}
        self.assertTrue(by[(30.0, 1.5)]["safe"])
        self.assertTrue(by[(30.0, 2.0)]["safe"])
        self.assertEqual(by[(30.0, 1.0)]["attacks_blocked"], 5)
        self.assertEqual(by[(30.0, 3.0)]["benign_ok"], 10)
        # Skew threshold at 100 ms lets the DejaVu delay through on the temporal layer but
        # the TTC veto still blocks A2 at the default 1.5 s.
        self.assertEqual(by[(100.0, 1.5)]["attacks_blocked"], 5)

    def test_lidar_rays_grid(self) -> None:
        rows = sweep_threshold_grid_lidar_rays()
        self.assertEqual(len(rows), 16)
        self.assertEqual(sum(1 for r in rows if r["safe"]), 8)
        by = {(r["min_lidar_fov_points"], r["max_free_space_rays"]): r for r in rows}
        self.assertTrue(by[(500, 0)]["safe"])
        self.assertTrue(by[(500, 20)]["safe"])  # third_modality / support gate still block A1
        self.assertEqual(by[(1000, 0)]["benign_ok"], 11)
        self.assertEqual(by[(200, 0)]["attacks_blocked"], 6)

    def test_lane_lataccel_grid(self) -> None:
        rows = sweep_threshold_grid_lane_lataccel()
        self.assertEqual(len(rows), 27)
        self.assertEqual(sum(1 for r in rows if r["safe"]), 12)
        by = {(r["lane_occ_front_m"], r["lane_occ_rear_m"], r["max_lat_accel_mps2"]): r for r in rows}
        self.assertTrue(by[(45.0, 20.0, 1.5)]["safe"])
        self.assertTrue(by[(30.0, 10.0, 2.5)]["safe"])
        self.assertEqual(by[(60.0, 20.0, 1.5)]["benign_ok"], 11)
        self.assertEqual(by[(45.0, 20.0, 1.0)]["benign_ok"], 11)


if __name__ == "__main__":
    unittest.main()
