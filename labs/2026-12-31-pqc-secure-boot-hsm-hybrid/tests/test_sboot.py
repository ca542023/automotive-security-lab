"""Unit tests for the PQC Hybrid ECU Secure Boot & Hardware Root-of-Trust lab."""

from __future__ import annotations

import hashlib
import unittest

from sboot import constants as C
from sboot import hbs as H
from sboot.attacks import (
    HBS_SEED,
    _env,
    build_attack_scenarios,
    build_benign_scenarios,
    classical_slot,
    hybrid_slot,
    image_bytes,
    kp44,
    kp65,
    kp_rogue,
    otp_for,
    run_attack_suite,
    run_benign_suite,
    trust_for,
)
from sboot.bootloader import BootEnv, OtpState, SlotImage, TrustStore, boot, manifest_blob_size
from sboot.crypto import (
    classical_verify,
    ecdsa_sign_raw,
    ecdsa_verify_raw,
    generate_hybrid_keypair,
    hybrid_sign,
    hybrid_verify,
    mldsa_sign,
    mldsa_verify_raw,
    root_key_hash,
)
from sboot.manifest import BootManifest, build_manifest, manifest_blob_size as blob_of


class TestCrypto(unittest.TestCase):
    def test_fips_sizes_of_generated_keys(self):
        k44, k65 = kp44(), kp65()
        self.assertEqual(len(k44.ecdsa_pub_raw), C.ECDSA_P256_PUB_RAW)
        self.assertEqual(len(k44.mldsa_pub_raw), C.MLDSA_PUB_BYTES["ML-DSA-44"])
        self.assertEqual(len(k65.mldsa_pub_raw), C.MLDSA_PUB_BYTES["ML-DSA-65"])
        self.assertEqual(len(k44.root_hash), 32)

    def test_hybrid_sign_verify_and_sizes(self):
        k = kp44()
        msg = b"manifest-bytes"
        sig = hybrid_sign(k, msg)
        self.assertEqual(len(sig.ecdsa_raw), 64)
        self.assertEqual(len(sig.mldsa), C.MLDSA_SIG_BYTES["ML-DSA-44"])
        self.assertEqual(hybrid_verify(k.public_view(), msg, sig), (True, True))
        sig65 = hybrid_sign(kp65(), msg)
        self.assertEqual(len(sig65.mldsa), C.MLDSA_SIG_BYTES["ML-DSA-65"])
        self.assertEqual(hybrid_verify(kp65().public_view(), msg, sig65), (True, True))

    def test_tampered_message_breaks_both_legs(self):
        k = kp44()
        sig = hybrid_sign(k, b"msg-A")
        e_ok, m_ok = hybrid_verify(k.public_view(), b"msg-B", sig)
        self.assertFalse(e_ok)
        self.assertFalse(m_ok)

    def test_tampered_signature_legs_fail(self):
        k = kp44()
        sig = hybrid_sign(k, b"m")
        bad_e = bytes([sig.ecdsa_raw[0] ^ 1]) + sig.ecdsa_raw[1:]
        bad_m = bytes([sig.mldsa[0] ^ 1]) + sig.mldsa[1:]
        self.assertEqual(hybrid_verify(k.public_view(), b"m",
                                       type(sig)(bad_e, sig.mldsa)), (False, True))
        self.assertEqual(hybrid_verify(k.public_view(), b"m",
                                       type(sig)(sig.ecdsa_raw, bad_m)), (True, False))

    def test_domain_separation_between_legs(self):
        k = kp44()
        msg = b"same-bytes"
        # an ML-DSA signature over the ECDSA-tagged message must not verify
        wrong = mldsa_sign(k.mldsa_priv, C.DOMAIN_SIG_ECDSA + msg)
        self.assertFalse(mldsa_verify_raw(k.mldsa_pub_raw, "ML-DSA-44", msg, wrong))
        # ECDSA leg of one manifest must not verify another manifest
        sig = hybrid_sign(k, msg)
        self.assertFalse(ecdsa_verify_raw(k.ecdsa_pub_raw, b"other", sig.ecdsa_raw))

    def test_classical_only_verification(self):
        k = kp44()
        raw = ecdsa_sign_raw(k.ecdsa_priv, b"x")
        self.assertTrue(classical_verify(k.public_view(), b"x", raw))
        self.assertFalse(classical_verify(k.public_view(), b"y", raw))

    def test_root_hash_is_deterministic_and_binds_both_keys(self):
        k = kp44()
        self.assertEqual(k.root_hash, root_key_hash(k.ecdsa_pub_raw, k.mldsa_pub_raw))
        self.assertNotEqual(root_key_hash(k.ecdsa_pub_raw, kp65().mldsa_pub_raw), k.root_hash)
        self.assertNotEqual(kp_rogue().root_hash, k.root_hash)
        self.assertEqual(kp_rogue().key_id, k.key_id)

    def test_fresh_keypair_generation(self):
        k = generate_hybrid_keypair(key_id=0x00AA, level="ML-DSA-44")
        sig = hybrid_sign(k, b"z")
        self.assertTrue(all(hybrid_verify(k.public_view(), b"z", sig)))
        self.assertEqual(k.key_id, 0x00AA)


class TestManifest(unittest.TestCase):
    def test_header_size_is_60(self):
        self.assertEqual(C.MANIFEST_HEADER_SIZE, 60)
        m = build_manifest(b"img")
        self.assertEqual(len(m.header_bytes()), 60)

    def test_roundtrip_parse(self):
        m = build_manifest(b"hello", suite=C.SUITE_HYBRID_D65, key_id=7, slot=1, svn=13,
                           hw_rev=3, target_tag=b"ECU7", leaf_index=9, nonce=77)
        m2 = BootManifest.parse_header(m.header_bytes())
        self.assertEqual(m, m2)

    def test_build_manifest_binds_digest_and_size(self):
        img = b"firmware-bytes"
        m = build_manifest(img)
        self.assertEqual(m.image_size, len(img))
        self.assertEqual(m.image_sha256, hashlib.sha256(img).digest())
        self.assertTrue(m.fields_bound)

    def test_bound_view_is_full_header(self):
        m = build_manifest(b"x", bound=True)
        self.assertEqual(m.signing_view(), m.header_bytes())
        self.assertEqual(m.signing_view(True), m.header_bytes())

    def test_legacy_view_zeroes_binding_fields(self):
        m = build_manifest(b"x", bound=False, svn=5, hw_rev=4, target_tag=b"ECU9", slot=1)
        legacy = m.signing_view(False)
        self.assertEqual(legacy, m.signing_view())
        parsed = BootManifest.parse_header(legacy)
        self.assertEqual(parsed.target_tag, b"\x00\x00\x00\x00")
        self.assertEqual(parsed.hw_rev, 0)
        self.assertEqual(parsed.image_size, 0)
        self.assertEqual(parsed.slot, 0)
        self.assertEqual(parsed.svn, 5)          # svn stays signed
        self.assertEqual(parsed.image_sha256, m.image_sha256)

    def test_legacy_and_bound_views_differ(self):
        m = build_manifest(b"x", bound=True, svn=5, hw_rev=4)
        self.assertNotEqual(m.signing_view(True), m.signing_view(False))

    def test_parse_rejects_wrong_length(self):
        with self.assertRaises(ValueError):
            BootManifest.parse_header(b"short")

    def test_manifest_blob_size_helper(self):
        self.assertEqual(blob_of(build_manifest(b"x"), ecdsa_len=64, mldsa_len=2420), 2544)
        sl = hybrid_slot(kp44(), b"img", 0, suite=C.SUITE_HYBRID_D44, svn=12)
        self.assertEqual(manifest_blob_size(sl), 2544)


class TestProfiles(unittest.TestCase):
    def test_hardened_enables_every_check(self):
        self.assertEqual(C.HARDENED.enabled, frozenset(C.CHECKS))
        self.assertEqual(len(C.CHECKS), 12)
        self.assertFalse(C.VULNERABLE.enabled)

    def test_profile_without_and_with(self):
        p = C.profile_without("anti_rollback")
        self.assertFalse(p.has("anti_rollback"))
        self.assertTrue(p.has("suite_policy"))
        q = C.profile_with(anti_rollback=False, hbs_index_monotonic=False)
        self.assertFalse(q.has("anti_rollback"))
        self.assertFalse(q.has("hbs_index_monotonic"))
        self.assertTrue(q.has("otp_root_pin"))
        with self.assertRaises(ValueError):
            C.profile_without("no_such_check")

    def test_reason_and_rule_catalogues_are_unique(self):
        self.assertEqual(len(set(C.RULES)), 18)
        self.assertEqual(len(C.RULES), 18)


class TestBootloaderBenign(unittest.TestCase):
    def test_all_benign_scenarios_boot_within_budget(self):
        results = run_benign_suite()
        self.assertEqual(len(results), 8)
        for b, r, ok in results:
            with self.subTest(b=b.scenario_id):
                self.assertTrue(ok, f"{b.scenario_id}: {r.status}/{r.reason}")
                self.assertTrue(r.booted)
                self.assertTrue(r.within_budget)
                self.assertEqual(r.reason, C.REASON_OK)

    def test_b1_latency_breakdown(self):
        b = build_benign_scenarios()[0]
        r = boot(b.env, C.HARDENED)
        self.assertEqual(r.suite, C.SUITE_HYBRID_D44)
        self.assertEqual(r.verify_attempts, 1)
        # 0.30 hash + 2.0 ECDSA + 12.3 ML-DSA-44 + 0.05 parse
        self.assertAlmostEqual(r.elapsed_ms, 14.648, places=2)
        self.assertAlmostEqual(r.latency_parts["hash"], 0.298, places=2)
        self.assertAlmostEqual(r.latency_parts["ecdsa"], 2.0, places=2)
        self.assertAlmostEqual(r.latency_parts["mldsa"], 12.3, places=2)

    def test_trial_confirm_advances_floor(self):
        b = build_benign_scenarios()[2]        # B3
        r = boot(b.env, C.HARDENED)
        self.assertEqual(r.floor_after, 13)
        self.assertEqual(r.trial_attempts_after, 0)
        self.assertEqual(r.slot, 1)

    def test_trial_unconfirmed_fallback_allowed(self):
        b = build_benign_scenarios()[3]        # B4
        r = boot(b.env, C.HARDENED)
        self.assertTrue(r.booted)
        self.assertEqual(r.slot, 0)
        self.assertEqual(r.svn, 12)

    def test_trial_unconfirmed_first_attempt_is_safe_state(self):
        v12, v13 = image_bytes("v12"), image_bytes("v13")
        env = _env(otp_for(kp44(), min_svn=12), trust_for(kp44()),
                   {0: hybrid_slot(kp44(), v12, 0, suite=C.SUITE_HYBRID_D44, svn=12),
                    1: hybrid_slot(kp44(), v13, 1, suite=C.SUITE_HYBRID_D44, svn=13)},
                   active_slot=0, trial_slot=1, trial_attempts=0, confirm_health=False)
        r = boot(env, C.HARDENED)
        self.assertFalse(r.booted)
        self.assertEqual(r.status, C.STATUS_SAFE_STATE)
        self.assertEqual(r.reason, "TRIAL_UNCONFIRMED")
        self.assertEqual(r.trial_attempts_after, 1)

    def test_hbs_fresh_leaf_boots(self):
        b = build_benign_scenarios()[5]        # B6
        r = boot(b.env, C.HARDENED)
        self.assertTrue(r.booted)
        self.assertEqual(r.suite, C.SUITE_HBS_LMS)

    def test_boot_is_deterministic(self):
        b = build_benign_scenarios()[0]
        r1 = boot(b.env, C.HARDENED)
        r2 = boot(b.env, C.HARDENED)
        self.assertEqual(r1.elapsed_ms, r2.elapsed_ms)
        self.assertEqual(r1.reason, r2.reason)
        self.assertEqual(len(r1.events), len(r2.events))

    def test_events_carry_sequence_and_decision(self):
        b = build_benign_scenarios()[0]
        r = boot(b.env, C.HARDENED)
        types = [e["type"] for e in r.events]
        self.assertEqual(types[0], "ROM_POLICY")
        self.assertIn("MANIFEST_PARSE", types)
        self.assertIn("VERIFY", types)
        self.assertIn("ROLLBACK_CHECK", types)
        self.assertEqual(types[-1], "BOOT_DECISION")
        self.assertEqual([e["seq"] for e in r.events], list(range(1, len(r.events) + 1)))
        self.assertTrue(r.events[-1]["booted"])


class TestAttacks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenarios = build_attack_scenarios()
        cls.outcomes = run_attack_suite()
        cls.by_id = {o.probe_id: o for o in cls.outcomes}

    def test_six_attack_scenarios_eight_probes(self):
        self.assertEqual(len(self.scenarios), 6)
        self.assertEqual([s.attack_id for s in self.scenarios], ["A1", "A2", "A3", "A4", "A5", "A6"])
        self.assertEqual(sorted(self.by_id), ["A1", "A2", "A3a", "A3b", "A4a", "A4b", "A5", "A6"])

    def test_vulnerable_succeeds_on_every_probe(self):
        for o in self.outcomes:
            with self.subTest(probe=o.probe_id):
                self.assertTrue(o.vulnerable_succeeded, f"{o.probe_id}: {o.vulnerable.reason}")

    def test_hardened_blocks_every_probe(self):
        for o in self.outcomes:
            with self.subTest(probe=o.probe_id):
                self.assertTrue(o.hardened_blocked, f"{o.probe_id}: {o.hardened.reason}")
                self.assertFalse(o.hardened.booted)

    def test_hardened_reasons(self):
        expected = {
            "A1": C.REASON_SUITE_DOWNGRADE,
            "A2": C.REASON_ANTI_ROLLBACK,
            "A3a": C.REASON_TARGET_MISMATCH,
            "A3b": C.REASON_MANIFEST_LENGTH_MISMATCH,
            "A4a": C.REASON_CLASSICAL_SIG_INVALID,
            "A4b": C.REASON_MANIFEST_TOO_LARGE,
            "A5": C.REASON_HBS_INDEX_REUSED,
            "A6": C.REASON_FALLBACK_ROLLBACK,
        }
        for pid, reason in expected.items():
            with self.subTest(probe=pid):
                self.assertEqual(self.by_id[pid].hardened.reason, reason)

    def test_a1_classical_suite_accepted_by_legacy(self):
        v = self.by_id["A1"].vulnerable
        self.assertEqual(v.suite, C.SUITE_CLASSICAL)
        self.assertEqual(v.verify_attempts, 1)       # ECDSA leg only

    def test_a2_rollback_to_svn11(self):
        v = self.by_id["A2"].vulnerable
        self.assertEqual(v.svn, 11)
        self.assertEqual(v.booted_image_len, 64 * 1024)

    def test_a3a_field_swap_boots(self):
        self.assertTrue(self.by_id["A3a"].vulnerable.booted)

    def test_a3b_unsigned_tail_executed(self):
        v = self.by_id["A3b"].vulnerable
        self.assertTrue(v.booted_unsigned_tail)
        self.assertEqual(v.booted_image_len - v.declared_image_size, 512)

    def test_a4_budget_exceeded_only_on_legacy(self):
        for pid in ("A4a", "A4b"):
            v = self.by_id[pid].vulnerable
            h = self.by_id[pid].hardened
            with self.subTest(probe=pid):
                self.assertFalse(v.booted)
                self.assertEqual(v.reason, C.REASON_BOOT_BUDGET)
                self.assertGreater(v.elapsed_ms, 100.0)
                self.assertTrue(h.within_budget)
                self.assertLess(h.elapsed_ms, 5.0)

    def test_a4a_vulnerable_verifies_pqc_before_ecdsa(self):
        v = self.by_id["A4a"].vulnerable
        verifies = [e for e in v.events if e["type"] == "VERIFY"]
        self.assertEqual(verifies[0]["leg"], "ML-DSA-65")
        self.assertEqual(verifies[0]["order"], "first")
        self.assertEqual(v.verify_attempts, C.VULN_MAX_RETRIES)

    def test_a4a_hardened_fast_fail_skips_mldsa(self):
        h = self.by_id["A4a"].hardened
        verifies = [e for e in h.events if e["type"] == "VERIFY"]
        self.assertEqual(len(verifies), 1)
        self.assertEqual(verifies[0]["leg"], "ECDSA-P256")
        self.assertEqual(h.latency_parts["mldsa"], 0.0)

    def test_a5_forged_hbs_manifest_boots_on_legacy(self):
        v = self.by_id["A5"].vulnerable
        self.assertTrue(v.booted)
        self.assertEqual(v.suite, C.SUITE_HBS_LMS)
        self.assertEqual(len(v.booted_image), 64 * 1024)
        self.assertNotEqual(v.booted_image, image_bytes("v12"))

    def test_a6_fallback_boots_v11_on_legacy_and_recovers_on_hardened(self):
        v, h = self.by_id["A6"].vulnerable, self.by_id["A6"].hardened
        self.assertEqual(v.svn, 11)
        self.assertEqual(v.slot, 1)
        self.assertEqual(h.status, C.STATUS_RECOVERY)
        self.assertFalse(h.booted)

    # ---- each check is load-bearing (minimal-drop style) --------------------
    def test_drop_suite_and_dual_lets_a1_boot(self):
        probe = self.scenarios[0].probes[0]
        r = boot(probe.hardened_env, C.profile_without("suite_policy", "dual_signature"))
        self.assertTrue(r.booted)
        self.assertEqual(r.suite, C.SUITE_CLASSICAL)

    def test_drop_anti_rollback_lets_a2_boot(self):
        probe = self.scenarios[1].probes[0]
        r = boot(probe.hardened_env, C.profile_without("anti_rollback"))
        self.assertTrue(r.booted)
        self.assertEqual(r.svn, 11)

    def test_drop_manifest_binding_lets_a3a_boot(self):
        probe = self.scenarios[2].probes[0]
        r = boot(probe.hardened_env, C.profile_without("manifest_binding"))
        self.assertTrue(r.booted)

    def test_drop_image_length_bound_lets_a3b_boot(self):
        probe = self.scenarios[2].probes[1]
        r = boot(probe.hardened_env, C.profile_without("image_length_bound"))
        self.assertTrue(r.booted)
        self.assertTrue(r.booted_unsigned_tail)

    def test_drop_bounds_and_fast_fail_reproduces_a4a(self):
        probe = self.scenarios[3].probes[0]
        r = boot(probe.hardened_env,
                 C.profile_without("prevalidation_bounds", "classical_fast_fail"))
        self.assertEqual(r.reason, C.REASON_BOOT_BUDGET)
        self.assertGreater(r.elapsed_ms, 100.0)

    def test_drop_hbs_index_monotonic_lets_a5_boot(self):
        probe = self.scenarios[4].probes[0]
        r = boot(probe.hardened_env, C.profile_without("hbs_index_monotonic"))
        self.assertTrue(r.booted)
        self.assertEqual(r.suite, C.SUITE_HBS_LMS)

    def test_drop_fallback_floor_lets_a6_boot_v11(self):
        probe = self.scenarios[5].probes[0]
        r = boot(probe.hardened_env, C.profile_without("fallback_floor"))
        self.assertTrue(r.booted)
        self.assertEqual(r.svn, 11)

    def test_drop_otp_root_pin_accepts_rogue_key(self):
        img = image_bytes("v12")
        rogue = kp_rogue()
        otp = otp_for(kp44(), min_svn=12)               # pinned to the legit root
        trust = trust_for(rogue)                        # attacker key at the same key_id
        slot = hybrid_slot(rogue, img, 0, suite=C.SUITE_HYBRID_D44, svn=12)
        env = _env(otp, trust, {0: slot})
        r_hard = boot(env, C.HARDENED)
        self.assertEqual(r_hard.reason, C.REASON_ROOT_KEY_MISMATCH)
        r_drop = boot(env, C.profile_without("otp_root_pin"))
        self.assertTrue(r_drop.booted)

    def test_drop_slot_table_auth_accepts_tampered_pointer(self):
        img = image_bytes("v12")
        slot = hybrid_slot(kp44(), img, 0, suite=C.SUITE_HYBRID_D44, svn=12)
        slot.slot_table_mac_ok = False
        env = _env(otp_for(kp44(), min_svn=12), trust_for(kp44()), {0: slot})
        self.assertEqual(boot(env, C.HARDENED).reason, C.REASON_SLOT_TABLE_TAMPERED)
        self.assertTrue(boot(env, C.profile_without("slot_table_auth")).booted)

    def test_toctou_swap_detected_by_rehash(self):
        img = image_bytes("v12")
        evil = image_bytes("evil-swap")
        slot = hybrid_slot(kp44(), img, 0, suite=C.SUITE_HYBRID_D44, svn=12)
        slot.toctou_swap_image = evil
        env = _env(otp_for(kp44(), min_svn=12), trust_for(kp44()), {0: slot})
        r_h = boot(env, C.HARDENED)
        self.assertEqual(r_h.reason, C.REASON_TOCTOU)
        self.assertFalse(r_h.booted)
        r_v = boot(env, C.VULNERABLE)
        self.assertTrue(r_v.booted)
        self.assertEqual(r_v.booted_image, evil)

    def test_oversized_manifest_cap(self):
        img = image_bytes("v12")
        slot = hybrid_slot(kp44(), img, 0, suite=C.SUITE_HYBRID_D44, svn=12)
        slot.extra_manifest_bytes = 9000
        env = _env(otp_for(kp44(), min_svn=12), trust_for(kp44()), {0: slot})
        r = boot(env, C.HARDENED)
        self.assertEqual(r.reason, C.REASON_MANIFEST_TOO_LARGE)
        self.assertLess(r.elapsed_ms, 1.0)

    def test_sig_record_anomaly_rejected(self):
        img = image_bytes("v12")
        slot = hybrid_slot(kp44(), img, 0, suite=C.SUITE_HYBRID_D44, svn=12)
        slot.sig_records = 3
        env = _env(otp_for(kp44(), min_svn=12), trust_for(kp44()), {0: slot})
        self.assertEqual(boot(env, C.HARDENED).reason, C.REASON_MANIFEST_MALFORMED)

    def test_target_mismatch_wrong_hw_rev(self):
        img = image_bytes("v12")
        slot = hybrid_slot(kp44(), img, 0, suite=C.SUITE_HYBRID_D44, svn=12, hw_rev=2)
        env = _env(otp_for(kp44(), min_svn=12), trust_for(kp44()), {0: slot})
        self.assertEqual(boot(env, C.HARDENED).reason, C.REASON_TARGET_MISMATCH)

    def test_image_digest_mismatch_same_length_patch(self):
        img = bytearray(image_bytes("v12"))
        slot = hybrid_slot(kp44(), bytes(img), 0, suite=C.SUITE_HYBRID_D44, svn=12)
        img[0] ^= 0xFF
        slot.image = bytes(img)                          # same length, different bytes
        env = _env(otp_for(kp44(), min_svn=12), trust_for(kp44()), {0: slot})
        r = boot(env, C.HARDENED)
        self.assertEqual(r.reason, C.REASON_IMAGE_DIGEST_MISMATCH)

    def test_pqc_leg_missing_on_hybrid_manifest(self):
        img = image_bytes("v12")
        slot = hybrid_slot(kp44(), img, 0, suite=C.SUITE_HYBRID_D44, svn=12)
        slot.mldsa_sig = b""                              # attacker stripped the PQC leg
        env = _env(otp_for(kp44(), min_svn=12), trust_for(kp44()), {0: slot})
        r = boot(env, C.HARDENED)
        self.assertEqual(r.reason, C.REASON_PQC_SIG_MISSING)

    def test_ml_dsa_leg_corrupted_rejected(self):
        img = image_bytes("v12")
        slot = hybrid_slot(kp44(), img, 0, suite=C.SUITE_HYBRID_D44, svn=12)
        slot.mldsa_sig = bytes([slot.mldsa_sig[0] ^ 0xFF]) + slot.mldsa_sig[1:]
        env = _env(otp_for(kp44(), min_svn=12), trust_for(kp44()), {0: slot})
        self.assertEqual(boot(env, C.HARDENED).reason, C.REASON_PQC_SIG_INVALID)


class TestStatefulHbs(unittest.TestCase):
    def test_lms_signature_sizes_match_rfc8554(self):
        self.assertEqual(H.lms_signature_size(10, 8), 1452)
        self.assertEqual(H.lms_signature_size(5, 8), 1292)
        self.assertEqual(H.lms_signature_size(20, 8), 1772)
        self.assertEqual(H.lms_signature_size(10, 4), 2508)

    def test_xmss_signature_sizes_match_rfc8391(self):
        self.assertEqual(H.xmss_signature_size(10), 2500)
        self.assertEqual(H.xmss_signature_size(20), 2820)

    def test_lms_verify_hash_call_ordering(self):
        self.assertLess(H.lms_verify_hash_calls(10, 4), H.lms_verify_hash_calls(10, 8))
        self.assertGreater(H.xmss_verify_hash_calls(10), H.lms_verify_hash_calls(10, 8))

    def test_hbs_verify_ms_monotonic_in_throughput(self):
        calls = H.lms_verify_hash_calls(10, 8)
        self.assertGreater(H.hbs_verify_ms(calls, 12.0), H.hbs_verify_ms(calls, 220.0))

    def test_toy_hbs_sign_verify(self):
        msg = 0xA53C
        signer = H.ToyHbsSigner(HBS_SEED, next_index=7)
        sig = signer.sign(msg)
        pk = H.leaf_public_key(HBS_SEED, 7)
        self.assertTrue(H.toy_hbs_verify(pk, msg, sig))
        self.assertFalse(H.toy_hbs_verify(pk, msg ^ 1, sig))

    def test_monotonic_signer_refuses_index_reuse(self):
        signer = H.ToyHbsSigner(HBS_SEED, next_index=42, last_used=42, enforce_monotonic=True)
        with self.assertRaises(H.HbsIndexReuseError):
            signer.sign(0x1234)

    def test_reuse_leaks_branch_secrets_and_forges(self):
        m1, m2 = 0b1010_1100_0011_0101, 0b1010_0011_1100_0101
        s1 = H.ToyHbsSigner(HBS_SEED, next_index=3).sign(m1)
        s2 = H.ToyHbsSigner(HBS_SEED, next_index=3).sign(m2)
        forged, stats = H.forge_from_reuse(m1, s1, m2, s2, m1)
        self.assertTrue(stats["forgeable"])
        self.assertGreater(stats["differing_bits"], 0)
        pk = H.leaf_public_key(HBS_SEED, 3)
        self.assertTrue(H.toy_hbs_verify(pk, m1, forged))

    def test_forgery_impossible_when_target_disagrees_on_agreed_bit(self):
        m1, m2 = 0b1010_1100_0011_0101, 0b1010_0011_1100_0101
        s1 = H.ToyHbsSigner(HBS_SEED, next_index=3).sign(m1)
        s2 = H.ToyHbsSigner(HBS_SEED, next_index=3).sign(m2)
        # flip a bit where m1 and m2 agree (bit 15) -> not forgeable
        target = m1 ^ (1 << 15)
        forged, stats = H.forge_from_reuse(m1, s1, m2, s2, target)
        self.assertIsNone(forged)
        self.assertFalse(stats["forgeable"])

    def test_digest16_is_16_bits_and_deterministic(self):
        d = H.digest16(b"abc")
        self.assertEqual(d, H.digest16(b"abc"))
        self.assertTrue(0 <= d < 2 ** 16)

    def test_agreeing_mask(self):
        # 0b1010 vs 0b1001 agree on the top two of the four bits -> 0b1100 (MSB-aligned)
        self.assertEqual(H.agreeing_mask(0b1010, 0b1001) & 0b1111, 0b1100)


class TestEdgeCases(unittest.TestCase):
    def test_all_slot_missing_raises_keyerror_or_returns_safe(self):
        # an env whose active slot id is absent is a programming error in the model
        env = _env(otp_for(kp44(), min_svn=12), trust_for(kp44()), {})
        with self.assertRaises(KeyError):
            boot(env, C.HARDENED)

    def test_hardened_unknown_suite_rejected(self):
        img = image_bytes("v12")
        slot = hybrid_slot(kp44(), img, 0, suite=C.SUITE_HYBRID_D44, svn=12)
        m = BootManifest(**{**slot.manifest.__dict__, "suite": 0x7F})
        slot.manifest = m
        env = _env(otp_for(kp44(), min_svn=12), trust_for(kp44()), {0: slot})
        self.assertEqual(boot(env, C.HARDENED).reason, C.REASON_SUITE_DOWNGRADE)

    def test_benign_envs_use_expected_engines(self):
        b = build_benign_scenarios()
        self.assertEqual(b[6].env.engine.name, "SW_NOACCEL")
        self.assertEqual(b[0].env.engine.name, C.DEFAULT_ENGINE)


if __name__ == "__main__":
    unittest.main()
