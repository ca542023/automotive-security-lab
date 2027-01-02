"""Unit tests for the Primary full-verification and Secondary partial-verification ECU."""

from __future__ import annotations

import unittest

from otaredteam import constants as C
from otaredteam.attacks import (
    EXPIRES_OK,
    build_a1,
    build_a2,
    build_a3a,
    build_a4a,
    build_a6a,
    build_a6b,
)
from otaredteam.ecu import (
    attempt_update,
    make_primary,
    make_secondary,
    run_secondary_update,
)
from otaredteam.models import (
    ByteStream,
    RepoBundle,
    SnapshotMeta,
    TimestampMeta,
    meta_file_ref,
    pattern_bytes,
    sign_meta,
)
from otaredteam.repos import (
    build_repo_bundle,
    default_world,
    rotated_root,
    target_entry,
)


class TestBaseline(unittest.TestCase):
    def test_hardened_baseline_state(self):
        w = default_world()
        ecu = make_primary(w, True)
        self.assertEqual(ecu.installed_release, 3)
        self.assertEqual(ecu.trusts["director"].timestamp_version, 3)
        self.assertEqual(ecu.trusts["image"].targets_version, 3)
        self.assertEqual(ecu.active_slot, "B")     # 3 A/B toggles from slot A

    def test_vulnerable_baseline_state(self):
        w = default_world()
        ecu = make_primary(w, False)
        self.assertEqual(ecu.installed_release, 3)
        self.assertEqual(ecu.active_slot, "A")     # legacy overwrites active slot

    def test_legit_update_hardened(self):
        w = default_world()
        ecu = make_primary(w, True)
        res = attempt_update(ecu, w.update_for(w.legit_cycle(4)), C.HARDENED)
        self.assertTrue(res.installed)
        self.assertEqual(res.reason, C.REASON_OK)
        self.assertEqual(res.violations, ())
        self.assertEqual(ecu.installed_release, 4)
        self.assertEqual(ecu.active_slot, "A")
        self.assertEqual(res.metrics["slot_before"], "B")
        self.assertEqual(res.metrics["slot_after"], "A")

    def test_sequential_updates(self):
        w = default_world()
        ecu = make_primary(w, True)
        for cyc in (4, 5, 6):
            res = attempt_update(ecu, w.update_for(w.legit_cycle(cyc)), C.HARDENED)
            self.assertTrue(res.installed, res.reason)
        self.assertEqual(ecu.installed_release, 6)


class TestMetadataChecks(unittest.TestCase):
    def test_version_rollback_blocked_hardened(self):
        w = default_world()
        ecu = make_primary(w, True, preload=5)
        res = attempt_update(ecu, w.update_for(w.legit_cycle(4)), C.HARDENED)
        self.assertFalse(res.installed)
        self.assertEqual(res.reason, C.TIMESTAMP_ROLLBACK)
        self.assertEqual(res.failed_check, "metadata_monotonic")

    def test_version_rollback_accepted_vulnerable(self):
        w = default_world()
        ecu = make_primary(w, False, preload=5)
        res = attempt_update(ecu, w.update_for(w.legit_cycle(4)), C.VULNERABLE)
        self.assertTrue(res.installed)
        self.assertEqual(res.reason, C.REASON_OK)
        self.assertIn("metadata_monotonic", res.violations)
        self.assertEqual(ecu.installed_release, 4)

    def test_expiry_boundary(self):
        w = default_world()
        c_exp = w.legit_cycle(4, expires=C.NOW, cache=False)
        ecu = make_primary(w, True)
        res = attempt_update(ecu, w.update_for(c_exp), C.HARDENED)
        self.assertFalse(res.installed)
        self.assertEqual(res.reason, C.TIMESTAMP_EXPIRED)

        c_ok = w.legit_cycle(4, expires=C.NOW + 1, cache=False)
        ecu = make_primary(w, True)
        res = attempt_update(ecu, w.update_for(c_ok), C.HARDENED)
        self.assertTrue(res.installed, res.reason)

    def test_expired_accepted_vulnerable_with_violation(self):
        w = default_world()
        c_exp = w.legit_cycle(4, expires=C.NOW - 60 * C.DAY)
        ecu = make_primary(w, False)
        res = attempt_update(ecu, w.update_for(c_exp), C.VULNERABLE)
        self.assertTrue(res.installed)
        self.assertIn("freshness_expiry", res.violations)

    def test_signature_threshold_sweep(self):
        w = default_world()
        for n, expect_h in ((0, False), (1, False), (2, True)):
            cyc = w.legit_cycle(4, cache=False)
            cyc.image.targets.sigs = list(cyc.image.targets.sigs[:n])
            tref = meta_file_ref(cyc.image.targets, "targets.json")
            snap = SnapshotMeta("image", 4, EXPIRES_OK, {"targets": tref})
            sign_meta(snap, w.image, "snapshot")
            sref = meta_file_ref(snap, "snapshot.json")
            ts = TimestampMeta("image", 4, EXPIRES_OK, sref)
            sign_meta(ts, w.image, "timestamp")
            image = RepoBundle(repo="image", root=cyc.image.root, timestamp=ts,
                               snapshot=snap, targets=cyc.image.targets)
            bundle = w.make_update(cyc.director, image, {cyc.filename: cyc.stream})
            ecu_h = make_primary(w, True)
            res_h = attempt_update(ecu_h, bundle, C.HARDENED)
            self.assertEqual(res_h.installed, expect_h, n)
            ecu_v = make_primary(w, False)
            res_v = attempt_update(ecu_v, bundle, C.VULNERABLE)
            if n == 0:
                self.assertFalse(res_v.installed)          # ≥1 signature still required
            elif n == 1:
                self.assertTrue(res_v.installed)           # legacy threshold 1
                self.assertIn("signature_threshold", res_v.violations)

    def test_rogue_root_rejected_on_fresh_ecu(self):
        w = default_world()
        ecu = make_primary(w, True, preload=0)
        # present a root signed by an attacker key (does not match the provisioned pin)
        c4 = w.legit_cycle(4)
        rogue_secret = b"\x99" * 32
        from otaredteam.crypto import sign_bytes
        from otaredteam.models import RootMeta, Signature
        rogue_root = RootMeta(
            repo="director", version=1, expires=C.NOW + C.ROOT_TTL,
            role_keys={"root": ["attacker-root"], "timestamp": ["attacker-root"],
                       "snapshot": ["attacker-root"], "targets": ["attacker-root"]},
            role_thresholds={"root": 1, "timestamp": 1, "snapshot": 1, "targets": 1},
            pub_keys={"attacker-root": rogue_secret.hex()},
        )
        rogue_root.sigs = [Signature("attacker-root",
                                     sign_bytes(rogue_secret, rogue_root.signing_bytes()))]
        e2 = type(ecu)(hw_id=ecu.hw_id, hw_type=ecu.hw_type,
                       timeserver_pub=ecu.timeserver_pub, root_pins=ecu.root_pins)
        c4r = RepoBundle(repo="director", root=rogue_root, timestamp=c4.director.timestamp,
                         snapshot=c4.director.snapshot, targets=c4.director.targets)
        res = attempt_update(e2, w.make_update(c4r, c4.image, {c4.filename: c4.stream}), C.HARDENED)
        self.assertFalse(res.installed)
        self.assertIn(res.failed_check, ("signature_threshold", "root_pin_rotation"))
        self.assertIn(res.reason, (C.ROOT_SIG_INSUFFICIENT, C.ROOT_ANCHOR_MISMATCH))


class TestTimeserver(unittest.TestCase):
    def _run(self, offset: int, hardened: bool = True, sign: str | None = "sign"):
        w = default_world()
        c4 = w.legit_cycle(4)
        t = C.NOW + offset
        sig = None if sign == "none" else ("bogus" if sign == "bogus" else "sign")
        bundle = w.make_update(c4.director, c4.image, {c4.filename: c4.stream},
                               timeserver_time=t, time_sig=sig)
        ecu = make_primary(w, hardened)
        return attempt_update(ecu, bundle, C.HARDENED if hardened else C.VULNERABLE), ecu

    def test_skew_boundaries(self):
        res, _ = self._run(-300)
        self.assertTrue(res.installed)
        res, _ = self._run(-301)
        self.assertFalse(res.installed)
        self.assertEqual(res.reason, C.TIMESERVER_REJECTED)
        res, _ = self._run(7 * C.DAY)
        self.assertTrue(res.installed)
        res, _ = self._run(7 * C.DAY + 1)
        self.assertFalse(res.installed)

    def test_missing_and_bogus_time_signature(self):
        for mode in ("none", "bogus"):
            res, _ = self._run(0, sign=mode)
            self.assertFalse(res.installed)
            self.assertEqual(res.failed_check, "timeserver_binding")
            self.assertTrue(any(e.get("reason") == C.TIME_SIGNATURE_INVALID for e in res.events))

    def test_time_rollback_legacy_accepted_with_violation(self):
        w = default_world()
        c_exp = w.legit_cycle(4, expires=C.NOW - 30 * C.DAY)
        bundle = w.make_update(c_exp.director, c_exp.image, {c_exp.filename: c_exp.stream},
                               timeserver_time=C.NOW - 60 * C.DAY, time_sig="bogus")
        ecu = make_primary(w, False)
        res = attempt_update(ecu, bundle, C.VULNERABLE)
        self.assertTrue(res.installed)
        self.assertIn("timeserver_binding", res.violations)


class TestCrossRepoAndBindings(unittest.TestCase):
    def test_cross_match_mismatch_variants_blocked(self):
        w = default_world()
        c4 = w.legit_cycle(4)
        good = c4.target
        variants = {
            "missing": None,
            "hash": type(good)(good.filename, good.length, "0" * 64, dict(good.custom)),
            "length": type(good)(good.filename, good.length + 1, good.sha256, dict(good.custom)),
            "custom": type(good)(good.filename, good.length, good.sha256,
                                 {**good.custom, "bundle_id": "2027.99"}),
        }
        for name, img_entry in variants.items():
            d4 = build_repo_bundle(w.director, "director", w.root_director, 4, EXPIRES_OK,
                                   {c4.filename: good})
            i_targets = {} if img_entry is None else {c4.filename: img_entry}
            i4 = build_repo_bundle(w.image, "image", w.root_image, 4, EXPIRES_OK, i_targets)
            bundle = w.make_update(d4, i4, {c4.filename: c4.stream})
            ecu = make_primary(w, True)
            res = attempt_update(ecu, bundle, C.HARDENED)
            self.assertFalse(res.installed, name)
            self.assertEqual(res.failed_check, "cross_repo_match", name)

    def test_hardware_binding_primary(self):
        w = default_world()
        stream = ByteStream.from_bytes(pattern_bytes("wrong-hw", 4096))
        entry = target_entry(C.ECU_FILENAME, stream, hw_id=C.ECU_HW_ID, hw_type="GATEWAY",
                             release=4, bundle_id="2027.01")
        d4 = build_repo_bundle(w.director, "director", w.root_director, 4, EXPIRES_OK,
                               {C.ECU_FILENAME: entry})
        i4 = build_repo_bundle(w.image, "image", w.root_image, 4, EXPIRES_OK,
                               {C.ECU_FILENAME: entry})
        bundle = w.make_update(d4, i4, {C.ECU_FILENAME: stream})
        ecu = make_primary(w, True)
        res = attempt_update(ecu, bundle, C.HARDENED)
        self.assertFalse(res.installed)
        self.assertEqual(res.reason, C.HW_TYPE_MISMATCH)

        ecu_v = make_primary(w, False)
        res_v = attempt_update(ecu_v, bundle, C.VULNERABLE)
        self.assertTrue(res_v.installed)
        self.assertIn("hardware_binding", res_v.violations)

    def test_release_floor_equal_allowed_lower_rejected(self):
        w = default_world()
        c4 = w.legit_cycle(4, release=3, cache=False)
        ecu = make_primary(w, True)
        res = attempt_update(ecu, w.update_for(c4), C.HARDENED)
        self.assertTrue(res.installed, res.reason)

        bundle_a, _ = build_a3a(w)     # release 2 < installed 3
        ecu = make_primary(w, True)
        res = attempt_update(ecu, bundle_a, C.HARDENED)
        self.assertFalse(res.installed)
        self.assertEqual(res.reason, C.RELEASE_COUNTER_ROLLBACK)


class TestDownloadAndInstall(unittest.TestCase):
    def test_download_cap_boundary(self):
        w = default_world()
        for kib, expect in ((4096, True), (4097, False)):
            stream = ByteStream.from_bytes(pattern_bytes(f"cap-{kib}", kib * 1024))
            cyc = w.legit_cycle(4, stream=stream, cache=False)
            ecu = make_primary(w, True)
            res = attempt_update(ecu, w.update_for(cyc), C.HARDENED)
            self.assertEqual(res.installed, expect, kib)
            if not expect:
                self.assertEqual(res.reason, C.IMAGE_OVERSIZE)
                self.assertEqual(res.metrics["bytes_read"], C.MAX_IMAGE_BYTES)

    def test_endless_stream_storage_exhaustion_legacy(self):
        w = default_world()
        base = pattern_bytes("endless-test", 64 * 1024)
        endless = ByteStream(20 * 1024 * 1024, base)
        entry = target_entry(C.ECU_FILENAME, endless, hw_id=C.ECU_HW_ID, hw_type=C.ECU_HW_TYPE,
                             release=4, bundle_id="2027.01", declared_length=64 * 1024)
        d4 = build_repo_bundle(w.director, "director", w.root_director, 4, EXPIRES_OK,
                               {C.ECU_FILENAME: entry})
        i4 = build_repo_bundle(w.image, "image", w.root_image, 4, EXPIRES_OK,
                               {C.ECU_FILENAME: entry})
        bundle = w.make_update(d4, i4, {C.ECU_FILENAME: endless})

        ecu_h = make_primary(w, True)
        res_h = attempt_update(ecu_h, bundle, C.HARDENED)
        self.assertFalse(res_h.installed)
        self.assertEqual(res_h.reason, C.STREAM_CAP_EXCEEDED)
        self.assertEqual(res_h.metrics["bytes_read"], 64 * 1024)

        ecu_v = make_primary(w, False)
        res_v = attempt_update(ecu_v, bundle, C.VULNERABLE)
        self.assertEqual(res_v.reason, C.STORAGE_EXHAUSTED)
        self.assertIn("download_cap", res_v.violations)
        self.assertGreater(res_v.metrics["bytes_read"], ecu_v.storage_cap)

    def test_digest_always_enforced(self):
        w = default_world()
        c4 = w.legit_cycle(4)
        data = bytearray(c4.stream.prefix(c4.stream.length))
        data[0] ^= 0xFF
        bad = ByteStream.from_bytes(bytes(data))
        bundle = w.make_update(c4.director, c4.image, {c4.filename: bad})
        for hardened in (True, False):
            ecu = make_primary(w, hardened)
            res = attempt_update(ecu, bundle, C.HARDENED if hardened else C.VULNERABLE)
            self.assertFalse(res.installed)
            self.assertEqual(res.reason, C.IMAGE_DIGEST_MISMATCH)

    def test_ab_health_rollback(self):
        w = default_world()
        c4 = w.legit_cycle(4)
        ecu_h = make_primary(w, True)
        slot_before = ecu_h.active_slot
        res = attempt_update(ecu_h, w.update_for(c4), C.HARDENED, health_ok=False)
        self.assertEqual(res.reason, C.HEALTH_ROLLED_BACK)
        self.assertTrue(res.metrics["rolled_back"])
        self.assertEqual(ecu_h.installed_release, 3)
        self.assertEqual(ecu_h.active_slot, slot_before)

        ecu_v = make_primary(w, False)
        res_v = attempt_update(ecu_v, w.update_for(c4), C.VULNERABLE, health_ok=False)
        self.assertEqual(res_v.reason, C.HEALTH_FAIL_NO_ROLLBACK)
        self.assertFalse(res_v.metrics["rolled_back"])

    def test_root_rotation_accepted_and_incomplete_rotation_rejected(self):
        w = default_world()
        ecu = make_primary(w, True)
        rd = rotated_root(w.director, "director", w.root_director, version=2)
        ri = rotated_root(w.image, "image", w.root_image, version=2)
        stream = ByteStream.from_bytes(pattern_bytes("rot-test", 4096))
        entry = target_entry(C.ECU_FILENAME, stream, hw_id=C.ECU_HW_ID, hw_type=C.ECU_HW_TYPE,
                             release=4, bundle_id="2027.01")
        d = build_repo_bundle(w.director, "director", rd, 4, EXPIRES_OK, {C.ECU_FILENAME: entry})
        i = build_repo_bundle(w.image, "image", ri, 4, EXPIRES_OK, {C.ECU_FILENAME: entry})
        res = attempt_update(ecu, w.make_update(d, i, {C.ECU_FILENAME: stream}), C.HARDENED)
        self.assertTrue(res.installed, res.reason)
        self.assertEqual(ecu.trusts["director"].root_version, 2)

        # incomplete rotation: new root signed only by the old key (new key missing)
        rd2 = rotated_root(w.director, "director", w.root_director, version=2)
        rd2.sigs = [s for s in rd2.sigs if s.key_id == "dir-root-1"]
        d_bad = build_repo_bundle(w.director, "director", rd2, 4, EXPIRES_OK,
                                  {C.ECU_FILENAME: entry})
        i2 = build_repo_bundle(w.image, "image", w.root_image, 4, EXPIRES_OK,
                               {C.ECU_FILENAME: entry})
        ecu2 = make_primary(w, True)
        res_bad = attempt_update(ecu2, w.make_update(d_bad, i2, {C.ECU_FILENAME: stream}),
                                 C.HARDENED)
        self.assertFalse(res_bad.installed)
        self.assertEqual(res_bad.reason, C.ROOT_ROTATION_INCOMPLETE)


class TestSecondary(unittest.TestCase):
    def test_secondary_baseline_and_legit_update(self):
        w = default_world()
        sec = make_secondary(w, True)
        self.assertEqual(sec.installed_release, 3)
        c4 = w.legit_cycle(4, filename=C.SEC_FILENAME, hw_id=C.SEC_HW_ID,
                           hw_type=C.SEC_HW_TYPE)
        res = run_secondary_update(sec, c4.director.targets, c4.filename, c4.stream, C.HARDENED)
        self.assertTrue(res.installed, res.reason)
        self.assertEqual(sec.installed_release, 4)

    def test_secondary_hw_binding(self):
        w = default_world()
        ta, fa, sa = build_a6a(w)
        sec_h = make_secondary(w, True)
        res_h = run_secondary_update(sec_h, ta, fa, sa, C.HARDENED)
        self.assertFalse(res_h.installed)
        self.assertEqual(res_h.reason, C.HW_TYPE_MISMATCH)

        sec_v = make_secondary(w, False)
        res_v = run_secondary_update(sec_v, ta, fa, sa, C.VULNERABLE)
        self.assertTrue(res_v.installed)
        self.assertIn("hardware_binding", res_v.violations)

        tb, fb, sb = build_a6b(w)
        sec_h2 = make_secondary(w, True)
        res_h2 = run_secondary_update(sec_h2, tb, fb, sb, C.HARDENED)
        self.assertEqual(res_h2.reason, C.HW_ID_MISMATCH)


class TestProfilesAndAblation(unittest.TestCase):
    def test_profile_validation(self):
        with self.assertRaises(ValueError):
            C.profile_without("not_a_check")
        p = C.profile_without("cross_repo_match")
        self.assertFalse(p.has("cross_repo_match"))
        self.assertTrue(p.has("image_digest"))

    def test_singleton_drop_sets(self):
        w = default_world()
        checks = {
            "cross_repo_match": build_a1(w)[0],
            "snapshot_consistency": build_a2(w)[0],
            "release_rollback_floor": build_a3a(w)[0],
            "freshness_expiry": build_a4a(w),
        }
        for check, bundle in checks.items():
            ecu = make_primary(w, True)
            res = attempt_update(ecu, bundle, C.profile_without(check))
            self.assertTrue(res.installed or res.reason == C.STORAGE_EXHAUSTED, check)
            self.assertIn(check, res.violations)
            # dropping an unrelated check must keep blocking
            other = "signature_threshold"
            ecu2 = make_primary(w, True)
            res2 = attempt_update(ecu2, bundle, C.profile_without(other))
            self.assertFalse(res2.installed, check)

    def test_a3b_requires_three_check_drops(self):
        from otaredteam.attacks import build_a3b
        w = default_world()
        bundle, _ = build_a3b(w)
        drop = ("metadata_monotonic", "snapshot_consistency", "release_rollback_floor")
        ecu = make_primary(w, True)
        res = attempt_update(ecu, bundle, C.profile_without(*drop))
        self.assertTrue(res.installed)
        for subset in (drop[:2], drop[1:]):
            ecu2 = make_primary(w, True)
            res2 = attempt_update(ecu2, bundle, C.profile_without(*subset))
            self.assertFalse(res2.installed)


if __name__ == "__main__":
    unittest.main()
