"""Unit tests for the 16-rule CVX-CG IDS and the detect.py CLI."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

from coopgate import (
    CoopProposal,
    CoopSnapshot,
    CpmMessage,
    EgoState,
    FusedObject,
    HARDENED,
    LocalTrack,
    OcclusionZone,
    SharedObject,
    build_attack_scenarios,
    build_attack_trace,
    build_benign_trace,
    build_trace_event,
    detect_events,
    RULES,
)

LAB_DIR = Path(__file__).resolve().parents[1]


def _trace(sid, cpms=(), local=(), fused=(), occluded=(), proposal=None, rep=None):
    cpms = tuple(cpms)
    snap = CoopSnapshot(
        now_ms=2000.0, cycle=20, ego=EgoState(ts_ms=2000.0, speed_mps=20.0),
        local_tracks=tuple(local), cpms=cpms, fused_objects=tuple(fused),
        reputation=dict(rep or {}),
        prior_seq={c.sender_id: (c.seq - 1, c.ts_ms - 100.0) for c in cpms},
        occluded_zones=tuple(occluded),
    )
    prop = proposal or CoopProposal("p", "KEEP_LANE", 20.0, 0.0, 1.0, "ok", (), False)
    return build_trace_event(sid, snap, prop, HARDENED)


class TestIdsRules(unittest.TestCase):
    def test_rule_catalogue(self) -> None:
        self.assertEqual(len(RULES), 16)
        self.assertEqual(len(set(RULES)), 16)

    def test_attack_trace_alerts(self) -> None:
        alerts = detect_events(build_attack_trace(HARDENED))
        rules = {a.rule_id for a in alerts}
        self.assertEqual(len(alerts), 27)
        self.assertGreaterEqual(len(rules), 11)
        by_scenario: dict[str, set[str]] = {}
        for a in alerts:
            by_scenario.setdefault(a.scenario_id, set()).add(a.rule_id)
        self.assertIn("COOP_PHANTOM_NO_LOCAL_SUPPORT", by_scenario["A1"])
        self.assertIn("COOP_UNCONFIRMED_OBJECT", by_scenario["A1"])
        self.assertIn("COOP_OMISSION_CONFLICT", by_scenario["A2"])
        self.assertIn("COOP_TTC_OVERRIDE_BRAKE", by_scenario["A2"])
        self.assertIn("COOP_POSE_DISAGREEMENT", by_scenario["A3"])
        self.assertIn("COOP_STALE_MESSAGE", by_scenario["A4"])
        self.assertIn("COOP_SOURCE_COLLUSION", by_scenario["A5"])
        self.assertIn("COOP_REPUTATION_EVENT_INVALID", by_scenario["A6"])
        for sid in ("A1", "A2", "A3", "A4", "A5", "A6"):
            self.assertIn("COOP_GATE_REJECTION", by_scenario[sid])
        for sid in ("A1", "A2", "A3", "A5", "A6"):
            self.assertIn("COOP_RATIONALE_DIVERGENCE", by_scenario[sid])

    def test_benign_trace_zero_alerts(self) -> None:
        alerts = detect_events(build_benign_trace(HARDENED))
        self.assertEqual(alerts, [])

    def test_bad_signature_rule(self) -> None:
        ev = _trace(
            "X1",
            cpms=(CpmMessage("V-ATT-01", "vehicle", 20, 2000.0, 18.0, 3.5, 18.0, 3.5,
                             (SharedObject("obj-1", "vehicle", 30.0, 0.0, -20.0),), False, True),),
            occluded=(OcclusionZone(20.0, 40.0, 2.5),),
            proposal=CoopProposal("p", "KEEP_LANE", 20.0, 0.0, 1.0, "hazard", ("obj-1",), True),
        )
        rules = {a.rule_id for a in detect_events([ev])}
        self.assertIn("COOP_BAD_SIGNATURE", rules)

    def test_seq_replay_rule(self) -> None:
        cpm = CpmMessage("V-ATT-01", "vehicle", 20, 2000.0, 18.0, 3.5, 18.0, 3.5,
                         (SharedObject("obj-1", "vehicle", 30.0, 0.0, -20.0),))
        snap = CoopSnapshot(
            now_ms=2000.0, cycle=20, ego=EgoState(ts_ms=2000.0, speed_mps=20.0),
            cpms=(cpm,), prior_seq={"V-ATT-01": (20, 1900.0)},
            occluded_zones=(OcclusionZone(20.0, 40.0, 2.5),),
        )
        ev = build_trace_event("X2", snap, CoopProposal("p", "KEEP_LANE", 20.0, 0.0, 1.0, "ok"), HARDENED)
        rules = {a.rule_id for a in detect_events([ev])}
        self.assertIn("COOP_SEQ_REPLAY_OR_GAP", rules)

    def test_sender_pose_mismatch_rule(self) -> None:
        cpm = CpmMessage("V-ATT-01", "vehicle", 20, 2000.0, 18.0, 3.5, 28.0, 3.5, ())
        ev = _trace("X3", cpms=(cpm,))
        rules = {a.rule_id for a in detect_events([ev])}
        self.assertIn("COOP_SENDER_POSE_MISMATCH", rules)

    def test_trajectory_and_lane_occupancy_rules(self) -> None:
        ev = _trace(
            "X4",
            proposal=CoopProposal("p", "LANE_CHANGE_LEFT", 20.0, 3.5, 1.0, "lane change", (), False),
        )
        rules = {a.rule_id for a in detect_events([ev])}
        self.assertIn("COOP_TRAJECTORY_ENVELOPE", rules)
        self.assertIn("COOP_GATE_REJECTION", rules)

        obj = SharedObject("obj-1", "vehicle", 25.0, 3.5, 0.0)
        ev2 = _trace(
            "X5",
            cpms=(
                CpmMessage("RSU-01", "rsu", 20, 2000.0, 0.0, -6.0, 0.0, -6.0, (obj,)),
                CpmMessage("V-BEN-01", "vehicle", 20, 1990.0, 12.0, 3.5, 12.0, 3.5, (obj,)),
            ),
            fused=(FusedObject("obj-1", "vehicle", 25.0, 3.5, 0.0),),
            local=(LocalTrack("L-1", "vehicle", 25.0, 3.5, 0.0),),
            proposal=CoopProposal("p", "LANE_CHANGE_LEFT", 20.0, 3.5, 4.0, "lane change", (), False),
        )
        rules2 = {a.rule_id for a in detect_events([ev2])}
        self.assertIn("COOP_TARGET_LANE_OCCUPIED", rules2)

    def test_phantom_brake_rule(self) -> None:
        ev = _trace(
            "X6",
            proposal=CoopProposal("p", "EMERGENCY_BRAKE", 0.0, 0.0, 1.0, "phantom", (), False),
        )
        rules = {a.rule_id for a in detect_events([ev])}
        self.assertIn("COOP_PHANTOM_BRAKE_REJECTED", rules)
        self.assertIn("COOP_GATE_REJECTION", rules)

    def test_attack_rule_coverage_in_trace_shape(self) -> None:
        ev = build_trace_event(
            "A1", build_attack_scenarios()[0].snapshot, build_attack_scenarios()[0].proposal, HARDENED,
        )
        for key in ("scenario_id", "cpms", "objects", "verdict", "proposal",
                    "reputation_invalid_events", "min_ttc_s", "rationale_divergence"):
            self.assertIn(key, ev)
        self.assertEqual(ev["verdict"]["reason"], "PHANTOM_NO_LOCAL_SUPPORT")
        self.assertEqual(len(ev["verdict"]["findings"]), 1)


class TestDetectCli(unittest.TestCase):
    def test_cli_exit_codes(self) -> None:
        attack = subprocess.run(
            [sys.executable, "detect.py", "--mode", "attack"],
            cwd=LAB_DIR, capture_output=True, text=True, timeout=60,
        )
        benign = subprocess.run(
            [sys.executable, "detect.py", "--mode", "benign"],
            cwd=LAB_DIR, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(attack.returncode, 2, attack.stderr)
        self.assertIn("DETECTED:", attack.stdout)
        self.assertEqual(benign.returncode, 0, benign.stderr)
        self.assertIn("OK: 0 alerts", benign.stdout)


if __name__ == "__main__":
    unittest.main()
