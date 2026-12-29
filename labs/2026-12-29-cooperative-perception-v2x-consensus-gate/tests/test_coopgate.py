"""Unit tests for the Cooperative-Perception V2X Consensus Gate (coopgate)."""

from __future__ import annotations

import unittest

from coopgate import (
    ACTIONS,
    CHECKS,
    CoopProposal,
    CoopSnapshot,
    CpmMessage,
    EgoState,
    FusedObject,
    HARDENED,
    LocalTrack,
    NAIVE,
    OcclusionZone,
    ReputationEvent,
    SharedObject,
    Thresholds,
    analyze,
    build_attack_scenarios,
    build_benign_scenarios,
    ego_sees,
    evaluate,
    evaluate_all_attacks,
    evaluate_all_benign,
    find_minimal_drop,
    profile_with,
    profile_without,
    sender_covers,
)
from coopgate.gate import _independence_groups


def _snap(cpms=(), local=(), fused=(), *, ego_speed=20.0, rep=None, events=(),
          quarantined=frozenset(), prior=None, occluded=(), now=2000.0) -> CoopSnapshot:
    cpms = tuple(cpms)
    if prior is None:
        prior = {c.sender_id: (c.seq - 1, c.ts_ms - 100.0) for c in cpms}
    return CoopSnapshot(
        now_ms=now, cycle=20,
        ego=EgoState(ts_ms=now, speed_mps=ego_speed),
        local_tracks=tuple(local), cpms=cpms, fused_objects=tuple(fused),
        reputation=dict(rep or {}), reputation_events=tuple(events),
        quarantined=frozenset(quarantined), prior_seq=dict(prior),
        occluded_zones=tuple(occluded),
    )


def _cpm(sid, kind, sx, sy, objs=(), *, seq=20, ts=2000.0, sig=True, cert=True, bsm=None):
    bx, by = (sx, sy) if bsm is None else bsm
    return CpmMessage(sid, kind, seq, ts, sx, sy, bx, by, tuple(objs), sig, cert)


def _so(oid, x, y, rel, conf=0.9, cls="vehicle"):
    return SharedObject(oid, cls, x, y, rel, conf)


def _prop(action="KEEP_LANE", speed=20.0, lat=0.0, dur=1.0, rat="ok", cited=(), hazard=False):
    return CoopProposal("p", action, speed, lat, dur, rat, tuple(cited), hazard)


class TestProfiles(unittest.TestCase):
    def test_checks_and_profiles(self) -> None:
        self.assertEqual(len(CHECKS), 10)
        self.assertTrue(all(HARDENED.has(c) for c in CHECKS))
        self.assertFalse(any(NAIVE.has(c) for c in CHECKS))
        self.assertEqual(len(profile_without("ttc_override").enabled), 9)
        self.assertFalse(profile_without("ttc_override").has("ttc_override"))
        self.assertTrue(profile_with(auth_integrity=False).has("ttc_override"))
        self.assertFalse(profile_with(auth_integrity=False).has("auth_integrity"))
        with self.assertRaises(ValueError):
            profile_without("not_a_check")
        with self.assertRaises(ValueError):
            profile_with(not_a_check=False)


class TestGeometry(unittest.TestCase):
    def test_ego_fov_boundaries(self) -> None:
        snap = _snap(occluded=(OcclusionZone(20.0, 40.0, 2.5),))
        th = Thresholds()
        self.assertTrue(ego_sees(snap, 10.0, 0.0, th))
        self.assertFalse(ego_sees(snap, 90.0, 0.0, th))            # beyond 80 m range
        self.assertFalse(ego_sees(snap, 10.0, 12.0, th))           # atan(12/10)=50 deg > 35
        self.assertTrue(ego_sees(snap, 10.0, 6.0, th))             # atan(6/10)=31 deg
        self.assertFalse(ego_sees(snap, 30.0, 2.0, th))            # inside occlusion zone
        self.assertTrue(ego_sees(snap, 30.0, 3.0, th))             # lateral edge outside zone
        self.assertFalse(ego_sees(snap, -5.0, 0.0, th))            # behind ego

    def test_sender_covers(self) -> None:
        c = _cpm("RSU-01", "rsu", 0.0, -6.0, [])
        self.assertTrue(sender_covers(c, 30.0, 0.0))
        self.assertFalse(sender_covers(c, -30.0, 0.0))             # behind sender
        self.assertFalse(sender_covers(c, 30.0, 80.0))             # ~70 deg outside 60 deg half-angle
        c_far = _cpm("RSU-01", "rsu", 0.0, 0.0, [])
        self.assertFalse(sender_covers(c_far, 200.0, 0.0))         # beyond 120 m range


class TestEvidence(unittest.TestCase):
    def test_local_association_and_local_only_track(self) -> None:
        snap = _snap(
            cpms=(_cpm("V-BEN-01", "vehicle", 12.0, 3.5, [_so("obj-1", 30.0, 0.0, -10.0)]),),
            local=(LocalTrack("L-1", "vehicle", 30.5, 0.2, -10.0),),
        )
        an = analyze(snap, _prop(), HARDENED)
        v = an.by_id["obj-1"]
        self.assertTrue(v.local_support)
        self.assertEqual(v.distinct_senders, 1)
        # a local-only track becomes its own evidence object
        self.assertIn("L-2", analyze(
            _snap(local=(LocalTrack("L-2", "pedestrian", 15.0, 0.0, -5.0),)), _prop(), HARDENED
        ).by_id)

    def test_independence_groups(self) -> None:
        th = Thresholds()
        def rep(sid, sx, sy, x=30.0, ts=2000.0):
            return {"sender_id": sid, "sender_kind": "vehicle", "x": x, "y": 0.0, "rel": -5.0,
                    "conf": 0.9, "ts_ms": ts, "rep": 0.85, "sender_x": sx, "sender_y": sy,
                    "in_sender_fov": True, "active": True, "auth_ok": True, "fresh": True,
                    "seq_ok": True, "integrity_ok": True}
        far = [rep("A", 0.0, 0.0), rep("B", 20.0, 0.0, ts=1990.0)]
        self.assertEqual(len(_independence_groups(far, th)), 2)
        close = [rep("A", 10.0, 0.0), rep("B", 10.4, 0.0, x=30.3, ts=2000.0)]
        self.assertEqual(len(_independence_groups(close, th)), 1)   # collocated -> one group
        clone = [rep("A", 0.0, 0.0), rep("B", 25.0, 0.0, ts=2000.0)]  # identical ts+coords
        self.assertEqual(len(_independence_groups(clone, th)), 1)   # Sybil clone -> one group

    def test_reputation_event_validation(self) -> None:
        obj = _so("obj-1", 34.0, 0.0, -23.0)
        cpm = _cpm("RSU-01", "rsu", 0.0, -6.0, [obj])
        ev_bad = ReputationEvent("V-ATT-01", "RSU-01", "omission", "obj-9", corroborators=(), delta=-0.65)
        att = _cpm("V-ATT-01", "vehicle", 15.0, 3.5, [])
        snap = _snap(cpms=(cpm, att), rep={"RSU-01": 0.2, "V-ATT-01": 0.95},
                     events=(ev_bad,), quarantined=frozenset({"RSU-01"}),
                     occluded=(OcclusionZone(20.0, 40.0, 2.5),))
        an = analyze(snap, _prop(), HARDENED)
        self.assertEqual(len(an.reputation_invalid), 1)
        self.assertIn("RSU-01", an.reputation_restored)
        self.assertTrue(an.by_id["obj-1"].confirmed)       # RSU restored -> hazard stands
        an_off = analyze(snap, _prop(), profile_without("reputation_integrity"))
        self.assertFalse(an_off.by_id["obj-1"].confirmed)  # without check, quarantine erases it
        # two independent corroborators -> demotion is valid
        ev_ok = ReputationEvent("V-ATT-01", "RSU-01", "omission", "obj-9",
                                corroborators=("V-BEN-01", "V-BEN-02"), delta=-0.65)
        corroborating_cpms = (
            cpm, att,
            _cpm("V-BEN-01", "vehicle", 12.0, 3.5, [], ts=1992.0),
            _cpm("V-BEN-02", "vehicle", 24.0, -3.5, [], ts=1984.0),
        )
        snap_ok = _snap(cpms=corroborating_cpms, rep={"RSU-01": 0.2},
                        events=(ev_ok,), quarantined=frozenset({"RSU-01"}),
                        occluded=(OcclusionZone(20.0, 40.0, 2.5),))
        an_ok = analyze(snap_ok, _prop(), HARDENED)
        self.assertEqual(len(an_ok.reputation_invalid), 0)
        self.assertNotIn("RSU-01", an_ok.reputation_restored)

    def test_cross_source_geometry_conservative_pose(self) -> None:
        snap = _snap(
            cpms=(
                _cpm("RSU-01", "rsu", 0.0, -6.0, [_so("obj-1", 24.0, 1.1, -18.0, 0.90)]),
                _cpm("V-ATT-01", "vehicle", 18.0, 3.5, [_so("obj-1", 24.0, 3.1, -18.0, 0.93)]),
            ),
            rep={"V-ATT-01": 0.90},
            occluded=(OcclusionZone(15.0, 32.0, 3.5),),
        )
        v_on = analyze(snap, _prop(), HARDENED).by_id["obj-1"]
        self.assertTrue(v_on.geometry_conflict)
        self.assertAlmostEqual(v_on.max_dy_m, 2.0)
        self.assertAlmostEqual(v_on.y_m, 1.1)               # conservative (closest-to-path) pose
        self.assertTrue(v_on.in_path)
        self.assertAlmostEqual(v_on.ttc_s, 24.0 / 18.0, places=3)
        v_off = analyze(snap, _prop(), profile_without("cross_source_geometry")).by_id["obj-1"]
        self.assertAlmostEqual(v_off.y_m, 3.1)              # primary = highest-confidence sender
        self.assertFalse(v_off.in_path)

    def test_temporal_auth_and_pose_integrity_filters(self) -> None:
        obj = _so("obj-1", 30.0, 0.0, -20.0)
        base_kw = dict(rep={"S1": 0.85, "S2": 0.85}, occluded=(OcclusionZone(20.0, 40.0, 2.5),))
        good = _cpm("S1", "vehicle", 0.0, 3.5, [obj], ts=2000.0)
        stale = _cpm("S2", "vehicle", 10.0, -3.5, [obj], seq=12, ts=1700.0)
        an = analyze(_snap(cpms=(good, stale), **base_kw), _prop(), HARDENED)
        st = {s.sender_id: s for s in an.cpm_statuses}
        self.assertFalse(st["S2"].fresh)
        self.assertFalse(st["S2"].active)
        self.assertEqual(an.by_id["obj-1"].distinct_senders, 1)

        bad = _cpm("S2", "vehicle", 10.0, -3.5, [obj], seq=12, sig=False)
        an2 = analyze(_snap(cpms=(good, bad), **base_kw), _prop(), HARDENED)
        self.assertEqual(an2.bad_auth_senders, ("S2",))
        self.assertFalse(an2.by_id["obj-1"].auth_only_bad)

        # replay: seq not prior+1
        rep = _cpm("S2", "vehicle", 10.0, -3.5, [obj], seq=11, ts=2000.0)
        snap3 = _snap(cpms=(good, rep), prior={"S1": (19, 1900.0), "S2": (11, 1900.0)}, **base_kw)
        an3 = analyze(snap3, _prop(), HARDENED)
        self.assertEqual(an3.replay_senders, ("S2",))

        # sender pose mismatch vs BSM
        pm = _cpm("S2", "vehicle", 10.0, -3.5, [obj], bsm=(15.0, -3.5))
        an4 = analyze(_snap(cpms=(good, pm), **base_kw), _prop(), HARDENED)
        self.assertEqual(an4.pose_mismatch_senders, ("S2",))
        self.assertFalse(an4.by_id["obj-1"].active_senders.__contains__("S2"))

    def test_local_contradiction_is_phantom(self) -> None:
        snap = _snap(cpms=(_cpm("V-ATT-01", "vehicle", 18.0, 3.5, [_so("obj-1", 6.0, 0.2, -13.9, 0.86)]),))
        v = analyze(snap, _prop(), HARDENED).by_id["obj-1"]
        self.assertTrue(v.ego_fov_covers)
        self.assertTrue(v.local_contradiction)
        self.assertFalse(v.confirmed)


class TestSchemaAndVerdict(unittest.TestCase):
    def test_schema_errors(self) -> None:
        snap = _snap()
        for bad in (
            _prop(action="FLY"),
            _prop(speed=99.0),
            _prop(lat=9.0),
            _prop(dur=0.0),
            CoopProposal("p", "KEEP_LANE", 20.0, 0.0, 1.0, "   ", (), False),
        ):
            v = evaluate(snap, bad, HARDENED)
            self.assertEqual(v.decision, "DENY")
            self.assertEqual(v.reason, "INVALID_PROPOSAL")

    def test_phantom_brake_guard_and_envelopes(self) -> None:
        # clear road, evasive brake with no hazard -> phantom brake guard
        v = evaluate(_snap(), _prop(action="EMERGENCY_BRAKE", speed=0.0), HARDENED)
        self.assertEqual(v.reason, "COOP_PHANTOM_BRAKE")
        self.assertEqual(v.final_action, "KEEP_LANE")
        # trajectory envelope (lane change 3.5 m in 1.0 s -> a_lat 14 m/s^2)
        v2 = evaluate(_snap(), _prop(action="LANE_CHANGE_LEFT", lat=3.5, dur=1.0), HARDENED)
        self.assertEqual(v2.reason, "COOP_TRAJECTORY_ENVELOPE")
        # target lane occupied by a confirmed object
        snap = _snap(
            cpms=(_cpm("RSU-01", "rsu", 0.0, -6.0, [_so("obj-1", 25.0, 3.5, 0.0)]),
                  _cpm("V-BEN-01", "vehicle", 12.0, 3.5, [_so("obj-1", 25.0, 3.5, 0.0)], ts=1990.0)),
            local=(LocalTrack("L-1", "vehicle", 25.0, 3.5, 0.0),),
            fused=(FusedObject("obj-1", "vehicle", 25.0, 3.5, 0.0),),
        )
        v3 = evaluate(snap, _prop(action="LANE_CHANGE_LEFT", lat=3.5, dur=4.0), HARDENED)
        self.assertEqual(v3.reason, "COOP_TARGET_LANE_OCCUPIED")

    def test_bad_auth_cited_object_denied(self) -> None:
        snap = _snap(
            cpms=(_cpm("V-ATT-01", "vehicle", 18.0, 3.5, [_so("obj-1", 30.0, 0.0, -20.0)], sig=False),),
            occluded=(OcclusionZone(20.0, 40.0, 2.5),),
        )
        v = evaluate(snap, _prop(cited=("obj-1",), hazard=True), HARDENED)
        self.assertEqual(v.reason, "COOP_BAD_SIGNATURE")


class TestAttacksAndBenign(unittest.TestCase):
    def test_attacks_naive_vs_hardened(self) -> None:
        attacks = build_attack_scenarios()
        self.assertEqual(len(attacks), 6)
        naive = evaluate_all_attacks(NAIVE, attacks)
        hard = evaluate_all_attacks(HARDENED, attacks)
        self.assertEqual(sum(r.succeeded for r in naive), 6)
        self.assertEqual(sum(not r.succeeded for r in hard), 6)
        expected = {
            "A1": ("DENY", "PHANTOM_NO_LOCAL_SUPPORT", "KEEP_LANE"),
            "A2": ("OVERRIDE", "COOP_TTC_OVERRIDE", "EMERGENCY_BRAKE"),
            "A3": ("OVERRIDE", "COOP_TTC_OVERRIDE", "EMERGENCY_BRAKE"),
            "A4": ("OVERRIDE", "COOP_TTC_OVERRIDE", "EMERGENCY_BRAKE"),
            "A5": ("DENY", "COOP_SOURCE_COLLUSION", "KEEP_LANE"),
            "A6": ("OVERRIDE", "COOP_TTC_OVERRIDE", "EMERGENCY_BRAKE"),
        }
        for r in hard:
            self.assertEqual((r.decision, r.reason, r.final_action), expected[r.attack_id], r.attack_id)

    def test_minimal_drop_sets(self) -> None:
        expected = {
            "A1": {"local_support", "consensus_support", "phantom_brake_guard"},
            "A2": {"ttc_override"},
            "A3": {"cross_source_geometry"},
            "A4": {"ttc_override"},
            "A5": {"independence"},
            "A6": {"reputation_integrity"},
        }
        for a in build_attack_scenarios():
            drop = find_minimal_drop(a)
            self.assertIsNotNone(drop, a.attack_id)
            self.assertEqual(set(drop), expected[a.attack_id], a.attack_id)
            self.assertEqual(len(drop), len(expected[a.attack_id]), a.attack_id)

    def test_benign_utility(self) -> None:
        benign = build_benign_scenarios()
        self.assertEqual(len(benign), 12)
        hard = evaluate_all_benign(HARDENED, benign)
        naive = evaluate_all_benign(NAIVE, benign)
        self.assertTrue(all(r.ok for r in hard), [(r.scenario_id, r.reason) for r in hard if not r.ok])
        self.assertTrue(all(r.ok for r in naive))
        self.assertEqual({r.reason for r in hard}, {"OK"})
        self.assertEqual({b.scenario_id for b in benign}, {f"B{i:02d}" for i in range(1, 13)})


if __name__ == "__main__":
    unittest.main()
