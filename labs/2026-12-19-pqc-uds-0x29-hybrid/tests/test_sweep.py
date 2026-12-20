import unittest

from pqcuds import constants as C
from pqcuds.sweep import (
    BUS_LOAD_LEVELS,
    CAN_ERROR_RECOVERY_MS,
    ERROR_RATES,
    MULTI_ECU_COUNTS,
    bitrate_sweep,
    bus_load_sweep,
    effective_can_wire_ms,
    error_rate_sweep,
    multi_ecu_sweep,
    run_all_sweeps,
)


class TestBitrateSweep(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = bitrate_sweep()

    def _find(self, label, path):
        return next(r for r in self.rows if r["label"] == label and r["cert_path"] == path)

    def test_row_count(self):
        # 4 classic x 1 + 6 CAN-FD x 2 + 2 DoIP x 2 = 20
        self.assertEqual(len(self.rows), 20)

    def test_classic_full_cert_infeasible_paths_are_skipped(self):
        classic = [r for r in self.rows if r["kind"] == "classic_can"]
        self.assertEqual(len(classic), 4)
        self.assertTrue(all(r["cert_path"] == "cache_ref" for r in classic))

    def test_known_baselines(self):
        self.assertAlmostEqual(self._find("Classic CAN 500k", "cache_ref")["end_to_end_ms"], 145.58, places=2)
        self.assertAlmostEqual(self._find("CAN-FD 500k/2M", "full_cert")["end_to_end_ms"], 85.65, places=2)
        self.assertAlmostEqual(self._find("CAN-FD 500k/2M", "cache_ref")["end_to_end_ms"], 36.60, places=2)
        self.assertAlmostEqual(self._find("CAN-FD 500k/5M", "cache_ref")["end_to_end_ms"], 26.16, places=2)
        self.assertAlmostEqual(self._find("DoIP 100BASE-TX", "full_cert")["end_to_end_ms"], 31.75, places=2)
        self.assertAlmostEqual(self._find("DoIP 100BASE-TX", "cache_ref")["end_to_end_ms"], 15.85, places=2)

    def test_classic_bitrate_scaling(self):
        e125 = self._find("Classic CAN 125k", "cache_ref")["end_to_end_ms"]
        e250 = self._find("Classic CAN 250k", "cache_ref")["end_to_end_ms"]
        e500 = self._find("Classic CAN 500k", "cache_ref")["end_to_end_ms"]
        e1m = self._find("Classic CAN 1M", "cache_ref")["end_to_end_ms"]
        self.assertGreater(e125, e250)
        self.assertGreater(e250, e500)
        self.assertGreater(e500, e1m)
        self.assertAlmostEqual(e125, 535.66, places=2)

    def test_canfd_data_phase_scaling_cache_ref(self):
        vals = [self._find(lbl, "cache_ref")["end_to_end_ms"]
                for lbl in ("CAN-FD 500k/1M", "CAN-FD 500k/2M", "CAN-FD 500k/5M", "CAN-FD 500k/8M")]
        self.assertEqual(vals, sorted(vals, reverse=True))
        self.assertAlmostEqual(vals[0], 54.00, places=2)
        self.assertAlmostEqual(vals[-1], 23.55, places=2)

    def test_canfd_nominal_phase_effect(self):
        e500 = self._find("CAN-FD 500k/5M", "cache_ref")["end_to_end_ms"]
        e1m = self._find("CAN-FD 1M/5M", "cache_ref")["end_to_end_ms"]
        self.assertLess(e1m, e500)
        self.assertAlmostEqual(e1m, 24.33, places=2)

    def test_doip_1g_not_compute_dominated_improvement_is_small(self):
        e100 = self._find("DoIP 100BASE-TX", "full_cert")["end_to_end_ms"]
        e1000 = self._find("DoIP 1000BASE-T", "full_cert")["end_to_end_ms"]
        self.assertLess(e1000, e100)
        self.assertAlmostEqual(e1000, 31.19, places=2)
        # ECU compute alone is ~31.05 ms, so gains are < 1 ms
        self.assertLess(e100 - e1000, 1.0)

    def test_automation_budget_flags(self):
        self.assertFalse(self._find("Classic CAN 125k", "cache_ref")["within_automation_budget_200ms"])
        self.assertFalse(self._find("Classic CAN 250k", "cache_ref")["within_automation_budget_200ms"])
        self.assertTrue(self._find("Classic CAN 500k", "cache_ref")["within_automation_budget_200ms"])
        for r in self.rows:
            if r["kind"] in ("can_fd", "doip"):
                self.assertTrue(r["within_automation_budget_200ms"], r["label"])

    def test_all_within_p2server(self):
        self.assertTrue(all(r["within_p2server_5000ms"] for r in self.rows))


class TestBusLoadSweep(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = bus_load_sweep()

    def test_row_count(self):
        self.assertEqual(len(self.rows), 7 * len(BUS_LOAD_LEVELS))

    def test_monotonic_per_combo(self):
        combos = {(r["transport"], r["cert_path"]) for r in self.rows}
        for key in combos:
            vals = [r["end_to_end_ms"] for r in self.rows
                    if (r["transport"], r["cert_path"]) == key]
            self.assertEqual(vals, sorted(vals), key)

    def test_default_load_row_matches_baseline(self):
        r = next(r for r in self.rows
                 if r["transport"] == "canfd2m" and r["cert_path"] == "cache_ref"
                 and r["background_load_pct"] == 30.0)
        self.assertAlmostEqual(r["end_to_end_ms"], 36.60, places=2)

    def test_high_load_breaks_classic_budget(self):
        r = next(r for r in self.rows
                 if r["transport"] == "classic" and r["background_load_pct"] == 70.0)
        self.assertFalse(r["within_automation_budget_200ms"])
        r2 = next(r for r in self.rows
                  if r["transport"] == "classic" and r["background_load_pct"] == 50.0)
        self.assertTrue(r2["within_automation_budget_200ms"])

    def test_cache_ref_survives_85pct_on_canfd(self):
        r = next(r for r in self.rows
                 if r["transport"] == "canfd2m" and r["cert_path"] == "cache_ref"
                 and r["background_load_pct"] == 85.0)
        self.assertTrue(r["within_automation_budget_200ms"])
        self.assertAlmostEqual(r["end_to_end_ms"], 113.77, places=2)

    def test_full_cert_breaks_200ms_at_85pct(self):
        r = next(r for r in self.rows
                 if r["transport"] == "canfd2m" and r["cert_path"] == "full_cert"
                 and r["background_load_pct"] == 85.0)
        self.assertFalse(r["within_automation_budget_200ms"])

    def test_doip_load_insensitive(self):
        rows = [r for r in self.rows if r["transport"] == "doip" and r["cert_path"] == "cache_ref"]
        self.assertLess(rows[-1]["end_to_end_ms"] - rows[0]["end_to_end_ms"], 2.0)
        self.assertAlmostEqual(rows[-1]["end_to_end_ms"], 17.37, places=2)


class TestMultiEcuSweep(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = multi_ecu_sweep()

    def test_row_count(self):
        self.assertEqual(len(self.rows), 7 * len(MULTI_ECU_COUNTS))

    def test_n1_equals_single_exchange(self):
        r = next(r for r in self.rows
                 if r["transport"] == "canfd2m" and r["cert_path"] == "cache_ref" and r["n_ecus"] == 1)
        self.assertAlmostEqual(r["last_session_parallel_ecu_ms"], 36.60, places=2)
        r2 = next(r for r in self.rows
                  if r["transport"] == "canfd2m" and r["cert_path"] == "full_cert" and r["n_ecus"] == 1)
        self.assertAlmostEqual(r2["last_session_parallel_ecu_ms"], 85.65, places=2)

    def test_serialisation_growth(self):
        rows = [r for r in self.rows if r["transport"] == "canfd2m" and r["cert_path"] == "cache_ref"]
        lasts = [r["last_session_parallel_ecu_ms"] for r in rows]
        self.assertEqual(lasts, sorted(lasts))
        self.assertAlmostEqual(lasts[-1], 352.29, places=2)
        self.assertAlmostEqual(rows[-1]["last_session_shared_hsm_ms"], 585.54, places=2)

    def test_shared_hsm_cost_grows_faster(self):
        rows = [r for r in self.rows if r["transport"] == "doip" and r["cert_path"] == "full_cert"]
        r8 = next(r for r in rows if r["n_ecus"] == 8)
        r16 = next(r for r in rows if r["n_ecus"] == 16)
        self.assertAlmostEqual(r8["last_session_shared_hsm_ms"], 254.01, places=2)
        self.assertAlmostEqual(r16["last_session_shared_hsm_ms"], 508.03, places=2)
        self.assertAlmostEqual(r16["last_session_parallel_ecu_ms"], 42.28, places=2)

    def test_added_bus_load_scales_with_n(self):
        r1 = next(r for r in self.rows
                  if r["transport"] == "canfd2m" and r["cert_path"] == "full_cert" and r["n_ecus"] == 1)
        r16 = next(r for r in self.rows
                   if r["transport"] == "canfd2m" and r["cert_path"] == "full_cert" and r["n_ecus"] == 16)
        self.assertAlmostEqual(r16["added_bus_load_1s_pct"], r1["added_bus_load_1s_pct"] * 16, places=1)
        self.assertAlmostEqual(r16["added_bus_load_1s_pct"], 61.16, places=1)

    def test_classic_saturates_at_16_ecus(self):
        r = next(r for r in self.rows
                 if r["transport"] == "classic" and r["n_ecus"] == 16)
        self.assertTrue(r["bus_saturated"])
        r8 = next(r for r in self.rows if r["transport"] == "classic" and r["n_ecus"] == 8)
        self.assertTrue(r8["bus_saturated"])  # 72.82 + 30 % background > 100 %
        r4 = next(r for r in self.rows if r["transport"] == "classic" and r["n_ecus"] == 4)
        self.assertFalse(r4["bus_saturated"])

    def test_all_within_p2server_parallel(self):
        self.assertTrue(all(r["within_p2server_parallel"] for r in self.rows))

    def test_throughput_formula(self):
        r = next(r for r in self.rows
                 if r["transport"] == "canfd5m" and r["cert_path"] == "cache_ref" and r["n_ecus"] == 4)
        expected = 4 / (r["last_session_parallel_ecu_ms"] / 1000.0)
        self.assertAlmostEqual(r["throughput_parallel_per_s"], expected, delta=0.01)


class TestErrorRateSweep(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = error_rate_sweep()

    def test_row_count(self):
        self.assertEqual(len(self.rows), 5 * len(ERROR_RATES))

    def test_zero_error_matches_baseline(self):
        r = next(r for r in self.rows
                 if r["transport"] == "canfd2m" and r["cert_path"] == "cache_ref" and r["p_err"] == 0.0)
        self.assertAlmostEqual(r["end_to_end_ms"], 36.60, places=2)
        self.assertEqual(r["inflation_pct_vs_zero_error"], 0.0)
        self.assertEqual(r["expected_retransmissions"], 0.0)
        self.assertEqual(r["p_any_error_pct"], 0.0)

    def test_monotonic_and_small_inflation(self):
        for key in {("classic", "cache_ref"), ("canfd2m", "full_cert"),
                    ("canfd2m", "cache_ref"), ("canfd5m", "full_cert"),
                    ("canfd5m", "cache_ref")}:
            vals = [r["end_to_end_ms"] for r in self.rows
                    if (r["transport"], r["cert_path"]) == key]
            self.assertEqual(vals, sorted(vals), key)
            max_infl = max(r["inflation_pct_vs_zero_error"] for r in self.rows
                           if (r["transport"], r["cert_path"]) == key)
            self.assertLess(max_infl, 2.0, key)

    def test_known_values(self):
        r = next(r for r in self.rows
                 if r["transport"] == "classic" and r["cert_path"] == "cache_ref" and r["p_err"] == 1e-2)
        self.assertAlmostEqual(r["end_to_end_ms"], 147.16, places=2)
        self.assertAlmostEqual(r["inflation_pct_vs_zero_error"], 1.09, places=2)
        self.assertAlmostEqual(r["p_any_error_pct"], 97.57, places=2)
        r2 = next(r for r in self.rows
                  if r["transport"] == "canfd2m" and r["cert_path"] == "cache_ref" and r["p_err"] == 1e-2)
        self.assertAlmostEqual(r2["end_to_end_ms"], 36.84, places=2)

    def test_retransmission_formula(self):
        r = next(r for r in self.rows
                 if r["transport"] == "canfd2m" and r["cert_path"] == "full_cert" and r["p_err"] == 1e-3)
        expected = 111 * 1e-3 / (1 - 1e-3)
        self.assertAlmostEqual(r["expected_retransmissions"], expected, places=3)

    def test_effective_wire_helper(self):
        retrans, wire = effective_can_wire_ms(100, 10.0, 0.0)
        self.assertEqual((retrans, wire), (0.0, 10.0))
        retrans, wire = effective_can_wire_ms(100, 10.0, 0.5)
        self.assertAlmostEqual(retrans, 100.0)
        self.assertAlmostEqual(wire, 10.0 / 0.5 + 100.0 * CAN_ERROR_RECOVERY_MS)
        with self.assertRaises(ValueError):
            effective_can_wire_ms(10, 1.0, 1.0)

    def test_error_recovery_constant(self):
        self.assertAlmostEqual(CAN_ERROR_RECOVERY_MS, 0.05, places=6)

    def test_all_within_budget(self):
        self.assertTrue(all(r["within_automation_budget_200ms"] for r in self.rows))


class TestAggregate(unittest.TestCase):
    def test_run_all_sweeps_keys(self):
        data = run_all_sweeps()
        self.assertEqual(set(data), {"bitrate", "bus_load", "multi_ecu", "error_rate"})
        self.assertEqual(len(data["bitrate"]), 20)
        self.assertEqual(len(data["bus_load"]), 42)
        self.assertEqual(len(data["multi_ecu"]), 35)
        self.assertEqual(len(data["error_rate"]), 30)

    def test_deterministic(self):
        a = run_all_sweeps()
        b = run_all_sweeps()
        self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main()
