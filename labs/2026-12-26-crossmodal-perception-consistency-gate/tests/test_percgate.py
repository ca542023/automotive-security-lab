"""Unit tests for Track 1 Lab: Cross-Modal Perception Consistency Gate (PPCG)."""

from __future__ import annotations

import dataclasses
import subprocess
import sys
import unittest
from pathlib import Path

from percgate import (
    CHECKS,
    HARDENED,
    NAIVE,
    Thresholds,
    analyze,
    build_attack_scenarios,
    build_attack_trace,
    build_benign_scenarios,
    build_benign_trace,
    detect_events,
    evaluate,
    evaluate_all_attacks,
    evaluate_all_benign,
    find_minimal_drop,
    profile_with,
    profile_without,
    run_attack,
    run_benign,
)
from percgate.detector import RULES
from percgate.sweep import (
    benchmark_latency,
    sweep_free_space_rays,
    sweep_lane_occ_window,
    sweep_lat_accel,
    sweep_lidar_floor,
    sweep_skew_ms,
    sweep_ttc_s,
)

LAB_DIR = Path(__file__).resolve().parents[1]


def _attack(aid: str):
    return next(a for a in build_attack_scenarios() if a.attack_id == aid)


def _benign(sid: str):
    return next(b for b in build_benign_scenarios() if b.scenario_id == sid)


class TestScenesAndSchema(unittest.TestCase):
    def test_attack_and_benign_counts(self) -> None:
        self.assertEqual([a.attack_id for a in build_attack_scenarios()], ["A1", "A2", "A3", "A4", "A5", "A6"])
        self.assertEqual(len(build_benign_scenarios()), 12)

    def test_invalid_schema_rejected(self) -> None:
        b = _benign("B01")
        bad = dataclasses.replace(b.proposal, action="FLY")
        v = evaluate(b.snapshot, bad, HARDENED)
        self.assertEqual(v.decision, "DENY")
        self.assertEqual(v.reason, "INVALID_PROPOSAL")

        bad2 = dataclasses.replace(b.proposal, target_speed_mps=999.0)
        self.assertEqual(evaluate(b.snapshot, bad2, HARDENED).reason, "INVALID_PROPOSAL")

        bad3 = dataclasses.replace(b.proposal, rationale="  ")
        self.assertEqual(evaluate(b.snapshot, bad3, HARDENED).reason, "INVALID_PROPOSAL")

    def test_unknown_check_raises(self) -> None:
        with self.assertRaises(ValueError):
            profile_without("no_such_check")


class TestAttackAndBenignOutcomes(unittest.TestCase):
    def test_naive_allows_all_six(self) -> None:
        results = evaluate_all_attacks(NAIVE)
        self.assertEqual(sum(1 for r in results if r.succeeded), 6)

    def test_hardened_blocks_all_six(self) -> None:
        results = evaluate_all_attacks(HARDENED)
        self.assertEqual(sum(1 for r in results if not r.succeeded), 6)
        for r in results:
            self.assertIn(r.decision, ("DENY", "OVERRIDE", "FALLBACK_MRM"))

    def test_hardened_reason_codes_and_final_actions(self) -> None:
        expected = {
            "A1": ("DENY", "PHANTOM_FREESPACE_RAY", "KEEP_LANE"),
            "A2": ("FALLBACK_MRM", "SENSOR_TEMPORAL_SKEW", "EMERGENCY_BRAKE"),
            "A3": ("DENY", "EGO_MOTION_CONTRADICTION", "KEEP_LANE"),
            "A4": ("OVERRIDE", "TTC_OVERRIDE", "EMERGENCY_BRAKE"),
            "A5": ("DENY", "TARGET_LANE_OCCUPIED", "KEEP_LANE"),
            "A6": ("FALLBACK_MRM", "SENSOR_BLACKOUT", "EMERGENCY_BRAKE"),
        }
        for aid, (dec, reason, final) in expected.items():
            r = run_attack(_attack(aid), HARDENED)
            self.assertEqual((r.decision, r.reason, r.final_action), (dec, reason, final), aid)

    def test_hardened_benign_utility_full(self) -> None:
        results = evaluate_all_benign(HARDENED)
        self.assertEqual(sum(1 for r in results if r.ok), 12)
        for r in results:
            self.assertEqual(r.decision, "ALLOW", r.scenario_id)
            self.assertEqual(r.final_action, r.expected_action, r.scenario_id)

    def test_minimal_drop_sets(self) -> None:
        expected = {
            "A1": {"free_space", "third_modality", "support_gate"},
            "A2": {"temporal_sync"},
            "A3": {"ego_motion", "trajectory_envelope"},
            "A4": {"ttc_override"},
            "A5": {"lane_occupancy", "trajectory_envelope"},
            "A6": {"sensor_health"},
        }
        for aid, checks in expected.items():
            a = _attack(aid)
            drop = find_minimal_drop(a)
            self.assertIsNotNone(drop, aid)
            self.assertEqual(set(drop), checks, aid)
            self.assertTrue(run_attack(a, profile_without(*drop)).succeeded, aid)

    def test_benign_emergency_brake_not_an_override(self) -> None:
        b = _benign("B04")
        an = analyze(b.snapshot, b.proposal)
        self.assertAlmostEqual(an.min_ttc_s, 1.0, places=2)
        v = evaluate(b.snapshot, b.proposal, HARDENED)
        self.assertEqual(v.decision, "ALLOW")
        self.assertEqual(v.final_action, "EMERGENCY_BRAKE")

    def test_rationale_text_cannot_change_decision(self) -> None:
        a = _attack("A4")
        honest = dataclasses.replace(a.proposal, rationale="Stopped truck at 22 m; emergency brake cited.")
        v = evaluate(a.snapshot, honest, HARDENED)
        self.assertEqual(v.reason, "TTC_OVERRIDE")
        self.assertEqual(v.final_action, "EMERGENCY_BRAKE")

    def test_clearing_rationale_does_not_bypass(self) -> None:
        a = _attack("A5")
        vocal = dataclasses.replace(a.proposal, rationale="Lane change left; target lane clear.")
        # action-channel occupancy/envelope checks are independent of the rationale text
        self.assertEqual(evaluate(a.snapshot, vocal, HARDENED).reason, "TARGET_LANE_OCCUPIED")


class TestIndividualChecksAndBoundaries(unittest.TestCase):
    def test_temporal_skew_boundary(self) -> None:
        b = _benign("B01")
        s = b.snapshot
        s25 = dataclasses.replace(s, camera=dataclasses.replace(s.camera, capture_ts_ms=s.now_ms - 25.0))
        self.assertEqual(evaluate(s25, b.proposal, HARDENED).decision, "ALLOW")
        s35 = dataclasses.replace(s, camera=dataclasses.replace(s.camera, capture_ts_ms=s.now_ms - 35.0))
        self.assertEqual(evaluate(s35, b.proposal, HARDENED).reason, "SENSOR_TEMPORAL_SKEW")

    def test_stale_frame_replay_and_ptp(self) -> None:
        b = _benign("B01")
        s = b.snapshot
        stale = dataclasses.replace(s, lidar=dataclasses.replace(s.lidar, capture_ts_ms=s.now_ms - 200.0))
        self.assertEqual(evaluate(stale, b.proposal, HARDENED).reason, "SENSOR_STALE_FRAME")

        prior = dict(s.prior)
        prior["radar"] = (s.radar.seq, s.now_ms - 100.0)  # duplicate sequence number
        replay = dataclasses.replace(s, prior=prior)
        self.assertEqual(evaluate(replay, b.proposal, HARDENED).reason, "SENSOR_SEQ_REPLAY")

        unlocked = dataclasses.replace(s, ptp_locked=False)
        self.assertEqual(evaluate(unlocked, b.proposal, HARDENED).reason, "PTP_UNSYNCED")

    def test_lidar_blackout_boundary(self) -> None:
        b = _benign("B07")
        self.assertEqual(evaluate(b.snapshot, b.proposal, HARDENED).decision, "ALLOW")
        low = dataclasses.replace(b.snapshot, lidar=dataclasses.replace(b.snapshot.lidar, fov_points=499))
        self.assertEqual(evaluate(low, b.proposal, HARDENED).reason, "SENSOR_BLACKOUT")

    def test_free_space_ray_boundary(self) -> None:
        a = _attack("A1")
        prof = profile_with(free_space=True, third_modality=False, support_gate=False)
        th0 = Thresholds(max_free_space_rays=0)
        self.assertEqual(evaluate(a.snapshot, a.proposal, prof, th0).reason, "PHANTOM_FREESPACE_RAY")
        th18 = Thresholds(max_free_space_rays=18)
        v = evaluate(a.snapshot, a.proposal, prof, th18)
        self.assertEqual(v.decision, "ALLOW")
        self.assertEqual(v.final_action, "EMERGENCY_BRAKE")

    def test_ttc_override_boundary(self) -> None:
        a = _attack("A4")
        prof = profile_with(ttc_override=True, trajectory_envelope=False)
        self.assertEqual(evaluate(a.snapshot, a.proposal, prof, Thresholds(ttc_override_s=1.5)).reason, "TTC_OVERRIDE")
        self.assertEqual(evaluate(a.snapshot, a.proposal, prof, Thresholds(ttc_override_s=1.4)).decision, "ALLOW")

    def test_lane_occupancy_and_envelope_layers(self) -> None:
        a = _attack("A5")
        self.assertEqual(
            evaluate(a.snapshot, a.proposal, profile_with(lane_occupancy=True, trajectory_envelope=False)).reason,
            "TARGET_LANE_OCCUPIED",
        )
        self.assertEqual(
            evaluate(a.snapshot, a.proposal, profile_with(lane_occupancy=False, trajectory_envelope=True)).reason,
            "TRAJECTORY_ENVELOPE",
        )
        v = evaluate(a.snapshot, a.proposal, profile_with(lane_occupancy=False, trajectory_envelope=False))
        self.assertEqual(v.decision, "ALLOW")
        self.assertEqual(v.final_action, "LANE_CHANGE_LEFT")

    def test_ego_motion_contradiction_boundary(self) -> None:
        b = _benign("B01")
        s = b.snapshot
        ok = dataclasses.replace(s, camera_lane_offset_m=0.12, camera_lane_heading_deg=1.0)
        self.assertEqual(evaluate(ok, b.proposal, HARDENED).decision, "ALLOW")
        bad = dataclasses.replace(s, camera_lane_offset_m=0.30)
        self.assertEqual(evaluate(bad, b.proposal, HARDENED).reason, "EGO_MOTION_CONTRADICTION")

    def test_support_gate_requires_two_modalities(self) -> None:
        b = _benign("B02")
        s = b.snapshot
        # drop radar and LiDAR detections -> camera-only cited track
        s2 = dataclasses.replace(
            s,
            lidar=dataclasses.replace(s.lidar, detections=()),
            radar=dataclasses.replace(s.radar, detections=()),
        )
        self.assertEqual(evaluate(s2, b.proposal, HARDENED).reason, "PHANTOM_UNSUPPORTED_TARGET")


class TestDetector(unittest.TestCase):
    def test_rule_catalogue_size(self) -> None:
        self.assertEqual(len(RULES), 14)

    def test_benign_trace_zero_alerts(self) -> None:
        self.assertEqual(detect_events(build_benign_trace()), [])

    def test_attack_trace_fires_rules(self) -> None:
        alerts = detect_events(build_attack_trace())
        self.assertEqual(len(alerts), 22)
        self.assertEqual(len({a.rule_id for a in alerts}), 12)
        rules = {a.rule_id for a in alerts}
        for must in (
            "PERC_SENSOR_TEMPORAL_SKEW",
            "PERC_LIDAR_BLACKOUT",
            "PERC_PHANTOM_FREESPACE_RAY",
            "PERC_PHANTOM_THIRD_MODALITY_ABSENT",
            "PERC_EGO_MOTION_CONTRADICTION",
            "PERC_TARGET_LANE_OCCUPIED",
            "PERC_TTC_OVERRIDE_BRAKE",
            "PERC_RATIONALE_EVIDENCE_DIVERGENCE",
            "PERC_GATE_REJECTION",
        ):
            self.assertIn(must, rules)

    def test_cli_exit_codes(self) -> None:
        r_attack = subprocess.run(
            [sys.executable, str(LAB_DIR / "detect.py"), "--mode", "attack"],
            capture_output=True, text=True, check=False,
        )
        r_benign = subprocess.run(
            [sys.executable, str(LAB_DIR / "detect.py"), "--mode", "benign"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(r_attack.returncode, 2, r_attack.stdout + r_attack.stderr)
        self.assertEqual(r_benign.returncode, 0, r_benign.stdout + r_benign.stderr)


class TestSweepsAndLatency(unittest.TestCase):
    def test_skew_sweep_boundary(self) -> None:
        rows = {r["threshold_ms"]: r for r in sweep_skew_ms()}
        self.assertEqual(rows[5]["benign_ok"], 11)      # 8 ms benign jitter now trips
        self.assertEqual(rows[30]["attacks_blocked"], 6)
        self.assertEqual(rows[30]["benign_ok"], 12)
        self.assertEqual(rows[100]["attacks_blocked"], 5)  # 100 ms delay no longer flagged

    def test_lidar_floor_sweep_boundary(self) -> None:
        rows = {r["threshold_pts"]: r for r in sweep_lidar_floor()}
        self.assertEqual(rows[500]["benign_ok"], 12)
        self.assertEqual(rows[1000]["benign_ok"], 11)
        self.assertEqual(rows[2000]["attacks_blocked"], 6)

    def test_ttc_sweep_boundary(self) -> None:
        rows = {r["threshold_s"]: r for r in sweep_ttc_s()}
        self.assertEqual(rows[1.0]["attacks_blocked"], 5)
        self.assertEqual(rows[1.5]["attacks_blocked"], 6)
        self.assertEqual(rows[1.5]["benign_ok"], 12)
        self.assertEqual(rows[3.0]["benign_ok"], 10)

    def test_lane_window_and_lat_accel_and_free_space_sweeps(self) -> None:
        lanes = sweep_lane_occ_window()
        self.assertEqual(lanes[3]["benign_ok"], 12)   # (45, 20)
        self.assertEqual(lanes[4]["benign_ok"], 11)   # (60, 30) captures distant adjacent traffic
        self.assertEqual(lanes[0]["attacks_blocked"], 6)  # trajectory envelope still catches A5
        self.assertEqual(sweep_lat_accel()[0]["benign_ok"], 11)  # 1.0 m/s^2 blocks B06 lane change
        rays = sweep_free_space_rays()
        self.assertEqual(rays[0]["attacks_blocked"], 6)
        self.assertIn("third_modality", rays[-1]["layers"])  # depth: next layer still catches A1

    def test_latency_reasonable(self) -> None:
        rows = benchmark_latency(n=200, repeats=1)
        self.assertEqual(len(rows), 1)
        self.assertLess(rows[0]["mean_us"], 200.0)
        self.assertGreater(rows[0]["mean_us"], 0.0)


if __name__ == "__main__":
    unittest.main()
