"""Unit tests for canonical metadata bytes, signatures, streams and key rotation."""

from __future__ import annotations

import copy
import hashlib
import unittest

from otaredteam import constants as C
from otaredteam.crypto import canonical, sha256_hex, sign_bytes, verify_sig
from otaredteam.models import (
    ByteStream,
    RootMeta,
    Signature,
    TargetFile,
    meta_file_bytes,
    meta_file_ref,
    pattern_bytes,
    patterned_stream,
    sign_time,
    time_signing_bytes,
    valid_sig_key_ids,
    verify_time,
)
from otaredteam.repos import default_world, make_root, rotated_root


class TestCanonicalAndSignatures(unittest.TestCase):
    def test_canonical_is_key_order_independent(self):
        self.assertEqual(canonical({"b": 1, "a": 2}), canonical({"a": 2, "b": 1}))
        self.assertEqual(canonical({"a": [1, 2]}), b'{"a":[1,2]}')

    def test_sign_and_verify_roundtrip(self):
        secret = b"k" * 32
        msg = b"payload"
        sig = sign_bytes(secret, msg)
        self.assertTrue(verify_sig(secret.hex(), msg, sig))
        self.assertFalse(verify_sig(secret.hex(), b"payload2", sig))
        self.assertFalse(verify_sig("not-hex", msg, sig))

    def test_time_tag_roundtrip(self):
        secret = C.derive_secret("ts")
        sig = sign_time(secret, C.NOW)
        self.assertTrue(verify_time(secret.hex(), C.NOW, sig))
        self.assertFalse(verify_time(secret.hex(), C.NOW + 1, sig))
        self.assertFalse(verify_time(secret.hex(), C.NOW, None))
        self.assertFalse(verify_time(secret.hex(), C.NOW, "00"))
        self.assertEqual(time_signing_bytes(C.NOW), canonical({"domain": C.DOM_TIME, "time": C.NOW}))


class TestMetadataFiles(unittest.TestCase):
    def test_meta_file_bytes_changes_on_tamper(self):
        w = default_world()
        c4 = w.legit_cycle(4)
        before = meta_file_bytes(c4.director.targets)
        c3 = w.legit_cycle(3)
        self.assertNotEqual(before, meta_file_bytes(c3.director.targets))

    def test_file_ref_matches_bytes(self):
        w = default_world()
        c4 = w.legit_cycle(4)
        tmeta = c4.director.targets
        ref = meta_file_ref(tmeta, "targets.json")
        data = meta_file_bytes(tmeta)
        self.assertEqual(ref.length, len(data))
        self.assertEqual(ref.sha256, sha256_hex(data))
        self.assertEqual(ref.version, tmeta.version)

    def test_threshold_two_image_targets(self):
        w = default_world()
        c4 = w.legit_cycle(4)
        tmeta = copy.deepcopy(c4.image.targets)
        root = w.root_image
        valid = valid_sig_key_ids(tmeta, root.role_keys["targets"], root.pub_keys)
        self.assertEqual(len(valid), 2)
        self.assertEqual(root.role_thresholds["targets"], 2)
        # drop one signature -> threshold not met
        tmeta.sigs = tmeta.sigs[:1]
        valid1 = valid_sig_key_ids(tmeta, root.role_keys["targets"], root.pub_keys)
        self.assertEqual(len(valid1), 1)

    def test_unknown_key_id_is_ignored(self):
        w = default_world()
        c4 = w.legit_cycle(4)
        ts = copy.deepcopy(c4.director.timestamp)
        ts.sigs.append(Signature("rogue-key-99", "0" * 64))
        valid = valid_sig_key_ids(ts, w.root_director.role_keys["timestamp"],
                                  w.root_director.pub_keys)
        self.assertEqual(valid, ["dir-timestamp-1"])

    def test_target_file_roundtrip(self):
        tf = TargetFile("ecu.img", 100, "a" * 64, {"hw_id": "BRAKE-01", "release_counter": 4})
        self.assertEqual(TargetFile.from_dict(tf.to_dict()), tf)


class TestRootRotation(unittest.TestCase):
    def test_rotated_root_dual_signed(self):
        w = default_world()
        old = w.root_director
        new = rotated_root(w.director, "director", old, version=2)
        self.assertEqual(new.version, 2)
        old_keys = old.role_keys["root"]
        new_keys = new.role_keys["root"]
        msg = new.signing_bytes()
        from otaredteam.crypto import verify_sig
        old_ok = [s for s in new.sigs if s.key_id in old_keys
                  and verify_sig(old.pub_keys[s.key_id], msg, s.sig)]
        new_ok = [s for s in new.sigs if s.key_id in new_keys
                  and verify_sig(new.pub_keys[s.key_id], msg, s.sig)]
        self.assertEqual(len(old_ok), 1)
        self.assertEqual(len(new_ok), 1)

    def test_rotation_missing_old_signature_detected(self):
        w = default_world()
        old = w.root_director
        new = rotated_root(w.director, "director", old, version=2)
        new.sigs = [s for s in new.sigs if s.key_id == "dir-root-2"]
        self.assertFalse(any(s.key_id in old.role_keys["root"] for s in new.sigs))

    def test_make_root_meta(self):
        w = default_world()
        root = make_root(w.director, "director")
        self.assertEqual(root.version, 1)
        self.assertIsInstance(root, RootMeta)
        valid = valid_sig_key_ids(root, root.role_keys["root"], root.pub_keys)
        self.assertEqual(len(valid), 1)


class TestByteStream(unittest.TestCase):
    def test_from_bytes_prefix_and_digest(self):
        data = b"hello-firmware" * 100
        s = ByteStream.from_bytes(data)
        self.assertEqual(s.length, len(data))
        self.assertEqual(s.prefix(10), data[:10])
        self.assertEqual(s.sha256_prefix(), hashlib.sha256(data).hexdigest())
        self.assertEqual(s.sha256_prefix(12), hashlib.sha256(data[:12]).hexdigest())

    def test_repeated_pattern_stream_matches_materialized_hash(self):
        pattern = pattern_bytes("unit", 1024)
        s = ByteStream(4096, pattern)
        materialized = (pattern * 4)
        self.assertEqual(s.prefix(4096), materialized)
        self.assertEqual(s.sha256_prefix(), hashlib.sha256(materialized).hexdigest())

    def test_prefix_clamps_to_length(self):
        s = ByteStream(100, b"ab")
        self.assertEqual(s.prefix(1000), b"ab" * 50)
        self.assertEqual(len(s.prefix(1000)), 100)

    def test_patterned_stream_deterministic(self):
        a = patterned_stream("seed-x", 512)
        b = patterned_stream("seed-x", 512)
        self.assertEqual(a.prefix(512), b.prefix(512))
        self.assertNotEqual(a.prefix(512), patterned_stream("seed-y", 512).prefix(512))

    def test_negative_length_rejected(self):
        with self.assertRaises(ValueError):
            ByteStream(-1, b"x")


if __name__ == "__main__":
    unittest.main()
