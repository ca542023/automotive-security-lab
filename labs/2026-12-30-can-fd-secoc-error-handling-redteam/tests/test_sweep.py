"""Unit tests for the parameter sweeps and latency benchmarks."""

from __future__ import annotations

import unittest

from cansecoc import constants as C
from cansecoc.bus import frame_time_us
from cansecoc.sweep import (
    benchmark_guard_latency,
    run_all_sweeps,
    sweep_acceptance_window,
    sweep_bus_load,
    sweep_config_failopen,
    sweep_fault_confinement_config,
    sweep_fvm_sync_jump,
    sweep_fvm_sync_rollback,
    sweep_mac_bits,
    sweep_queue_capacity,
    sweep_trunc_fv_bits,
    sweep_verify_capacity,
    sweep_weeping_busoff,
)


class TestTruncAndWindowSweeps(unittest.TestCase):
    def test_trunc_fv_bits(self):
        rows = sweep_trunc_fv_bits()
        self.assertEqual(len(rows), 9)
        vuln = [r for r in rows if r["profile"] == "VULNERABLE"]
        hard = [r for r in rows if r["profile"] == "HARDENED"]
        self.assertEqual(len(vuln), 4)
        self.assertEqual(len(hard), 5)
        for r in vuln:
            self.assertTrue(r["replay_accepted"])
            self.assertTrue(r["window_alias"])
            self.assertEqual(r["stale_age_frames"], (1 << r["trunc_fv_bits"]) - 1)
        for r in hard:
            self.assertFalse(r["replay_accepted"])
        self.assertEqual(hard[-1]["trunc_fv_bits"], 16)
        self.assertEqual(hard[-1]["reason"], C.REASON_FV_STALE)
        for r in hard[:-1]:
            self.assertEqual(r["reason"], C.REASON_FV_TRUNC_TOO_SHORT)

    def test_acceptance_window_boundary(self):
        rows = sweep_acceptance_window()
        self.assertEqual(len(rows), 12)
        for r in rows:
            if r["boundary"] == "accept":
                self.assertTrue(r["accepted"], r)
                self.assertEqual(r["fv_delta"], r["window"])
            else:
                self.assertFalse(r["accepted"], r)
                self.assertEqual(r["fv_delta"], r["window"] + 1)

    def test_alias_horizon_shrinks_as_window_grows(self):
        rows = sweep_acceptance_window()
        acc = {r["window"]: r["alias_age_frames"] for r in rows if r["boundary"] == "accept"}
        self.assertEqual(acc[1], 255)
        self.assertEqual(acc[127], 129)
        self.assertEqual(acc[1] - acc[127], 254 - 128)


class TestMacSweep(unittest.TestCase):
    def test_mac_bits_rows(self):
        rows = sweep_mac_bits()
        self.assertEqual([r["mac_bits"] for r in rows], [8, 16, 24, 32, 48, 64])
        by = {r["mac_bits"]: r for r in rows}
        self.assertLessEqual(by[8]["vulnerable_measured_attempts"], 256)
        self.assertLessEqual(by[16]["vulnerable_measured_attempts"], 65536)
        self.assertIsNone(by[24]["vulnerable_measured_attempts"])
        self.assertTrue(by[8]["vulnerable_online_feasible"])
        self.assertTrue(by[16]["vulnerable_online_feasible"])
        self.assertFalse(by[24]["vulnerable_online_feasible"])
        for r in rows:
            self.assertEqual(r["hardened_max_attempts"], 4)
            self.assertEqual(r["expected_attempts"], 1 << (r["mac_bits"] - 1))
        self.assertLess(by[64]["hardened_success_prob"], by[16]["hardened_success_prob"])


class TestFvmSyncSweeps(unittest.TestCase):
    def test_jump_lockout_equals_jump(self):
        rows = sweep_fvm_sync_jump()
        self.assertEqual(len(rows), 9)
        by = {r["jump"]: r for r in rows}
        for jump in (1, 2, 4, 8, 16, 64, 128, 200):
            self.assertEqual(by[jump]["vulnerable_lockout_frames"], jump)
            self.assertTrue(by[jump]["vulnerable_sync_applied"])
        # jump 255 aliases into the acceptance window (+1) → no lockout
        self.assertEqual(by[255]["vulnerable_lockout_frames"], 0)
        for r in rows:
            self.assertFalse(r["hardened_sync_applied"])
            self.assertEqual(r["hardened_lockout_frames"], 0)
            self.assertEqual(r["hardened_sync_reason"], C.REASON_FVM_SYNC_UNAUTH)

    def test_rollback_enables_replay_only_when_vulnerable(self):
        rows = sweep_fvm_sync_rollback()
        self.assertEqual(len(rows), 5)
        for r in rows:
            self.assertTrue(r["vulnerable_sync_applied"])
            self.assertTrue(r["vulnerable_replay_accepted"])
            self.assertEqual(r["vulnerable_replay_reason"], C.REASON_OK)
            self.assertFalse(r["hardened_sync_applied"])
            self.assertFalse(r["hardened_replay_accepted"])
            self.assertEqual(r["hardened_replay_reason"], C.REASON_FV_STALE)


class TestWeepingSweeps(unittest.TestCase):
    def test_weeping_busoff_pools(self):
        rows = sweep_weeping_busoff()
        self.assertEqual(len(rows), 10)
        for r in rows:
            if r["profile"] == "VULNERABLE":
                self.assertTrue(r["bus_off_reached"])
                self.assertEqual(r["bus_off_at_attempt"], 32)
                self.assertEqual(r["error_passive_at_attempt"], 16)
            else:
                self.assertFalse(r["bus_off_reached"])
                self.assertEqual(r["early_guard_at_attempt"], 12)
                self.assertEqual(r["bus_off_count"], 0)
                self.assertEqual(r["tech_final"] if "tech_final" in r else r["tec_final"], 96)
                self.assertEqual(r["attempts_blocked_after_guard"], 28)
            if r["position_pool"] == 1:
                self.assertEqual(r["naive_alert_at_error"], 5)
            if r["position_pool"] >= 8:
                self.assertIsNone(r["naive_alert_at_error"])
                self.assertIsNotNone(r["entropy_alert_at_error"])
                self.assertLessEqual(r["entropy_alert_at_error"], 8)

    def test_fault_confinement_matrix(self):
        rows = sweep_fault_confinement_config()
        self.assertEqual(len(rows), 4)
        for r in rows:
            if r["tec_early_guard"]:
                self.assertIsNone(r["bus_off_at_attempt"])
                self.assertEqual(r["early_guard_at_attempt"], 12)
            else:
                self.assertEqual(r["bus_off_at_attempt"], 32)
            if r["auto_retransmit"]:
                self.assertGreater(r["retransmissions_total"], 0)
                self.assertEqual(r["frames_dropped_single_shot"], 0)
            else:
                self.assertEqual(r["retransmissions_total"], 0)
                self.assertEqual(r["frames_dropped_single_shot"], r["errors_injected"])


class TestTimingSweeps(unittest.TestCase):
    def test_bus_load_transition(self):
        rows = sweep_bus_load()
        self.assertEqual(len(rows), 8)
        by = {r["flood_load_target"]: r for r in rows}
        for load in (0.50, 0.60, 0.70, 0.75):
            self.assertEqual(by[load]["vulnerable_misses"], 0)
        for load in (0.80, 0.85, 0.90, 0.95):
            self.assertGreater(by[load]["vulnerable_misses"], 0)
        for r in rows:
            self.assertEqual(r["hardened_misses"], 0)
            self.assertLess(r["hardened_max_latency_ms"], C.SAFETY_DEADLINE_MS)
            self.assertGreater(r["hardened_ingress_rejected"], 0)

    def test_verify_capacity_saturation(self):
        rows = sweep_verify_capacity()
        self.assertEqual(len(rows), 20)
        for r in rows:
            self.assertAlmostEqual(r["critical_bus_load"],
                                   frame_time_us(C.FLOOD_FRAME_PAYLOAD_LEN) / r["verify_us"], places=2)
            self.assertEqual(r["saturated"], r["verify_utilization"] >= 1.0)
            if not r["saturated"] and r["verify_utilization"] < 0.8:
                self.assertEqual(r["misses"], 0)
            if r["saturated"] and r["verify_utilization"] > 1.2:
                self.assertGreater(r["misses"], 50)
        # 100 µs verification survives every modeled load
        fast = [r for r in rows if r["verify_us"] == 100.0]
        self.assertTrue(all(r["misses"] == 0 for r in fast))
        # 600 µs verification is saturated at every load > 0.55
        slow = [r for r in rows if r["verify_us"] == 600.0]
        self.assertTrue(all(r["saturated"] for r in slow))
        self.assertTrue(all(r["misses"] >= 99 for r in slow))

    def test_queue_capacity_bufferbloat(self):
        rows = sweep_queue_capacity()
        self.assertEqual(len(rows), 10)
        at90 = {r["queue_capacity"]: r for r in rows if r["flood_load_target"] == 0.90}
        self.assertGreater(at90[32]["vulnerable_misses"], at90[2]["vulnerable_misses"])
        self.assertGreater(at90[32]["vulnerable_max_latency_ms"], at90[2]["vulnerable_max_latency_ms"])
        self.assertGreater(at90[32]["vulnerable_max_latency_ms"], C.SAFETY_DEADLINE_MS)


class TestConfigFailopenSweep(unittest.TestCase):
    def test_matrix(self):
        rows = sweep_config_failopen()
        self.assertEqual(len(rows), 7)
        for r in rows:
            self.assertTrue(r["vulnerable_applied"])
            self.assertFalse(r["hardened_applied"])
            self.assertEqual(r["hardened_reason"], C.REASON_CONFIG_TAMPER)
        by = {r["field"]: r for r in rows}
        self.assertTrue(by["fail_open_on_fv_mismatch"]["vulnerable_unauth_delivered"])
        self.assertFalse(by["fail_open_on_fv_mismatch"]["hardened_unauth_delivered"])
        self.assertEqual(by["fail_open_on_fv_mismatch"]["vulnerable_receive_reason"],
                         C.REASON_FAIL_OPEN_DELIVERED)
        self.assertEqual(by["acceptance_window"]["new_value"], 127)


class TestAllSweepsAndBenchmark(unittest.TestCase):
    def test_run_all_sweeps_keys_and_counts(self):
        s = run_all_sweeps()
        expected = {
            "trunc_fv_bits": 9, "acceptance_window": 12, "mac_bits": 6,
            "fvm_sync_jump": 9, "fvm_sync_rollback": 5, "weeping_busoff": 10,
            "fault_confinement_config": 4, "bus_load": 8, "verify_capacity": 20,
            "queue_capacity": 10, "config_failopen": 7,
        }
        self.assertEqual({k: len(v) for k, v in s.items()}, expected)
        self.assertEqual(sum(len(v) for v in s.values()), 100)

    def test_benchmark_shape(self):
        rows = benchmark_guard_latency(n=150, repeats=1)
        self.assertEqual(len(rows), 6)
        guards = {r["guard"] for r in rows}
        self.assertEqual(guards, {
            "hardened_receive_full", "mac_verify_64bit", "fvm_sync_verify",
            "config_digest_attestation", "tec_early_guard_check", "vulnerable_receive_full",
        })
        for r in rows:
            self.assertGreater(r["mean_us"], 0.0)
            self.assertLessEqual(r["p50_us"], r["p99_us"])
            self.assertLess(r["mean_us"], 500.0)   # pure-Python reference, not real-time MCU


if __name__ == "__main__":
    unittest.main()
