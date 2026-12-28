"""Unit tests for the PQC Digital Key (CCC Digital Key 3.x/4.x · BLE/UWB hybrid) lab."""

from __future__ import annotations

import random
import unittest

from dkey import constants as C
from dkey.crypto import (
    auth_context,
    ble_mac,
    build_transcript,
    derive_sts_seed,
    generate_device_keys,
    generate_ephemeral_kex,
    hybrid_sign,
    hybrid_verify,
    sts_digest,
    transcript_hash,
)
from dkey.keys import VehicleKeyStore  # noqa: F401  (re-exported for test readability)
from dkey.protocol import (
    ACCEPT_SIZE,
    CONFIRM_SIZE,
    DECISION_DENY,
    DECISION_START,
    DECISION_TIMEOUT,
    DECISION_UNLOCK,
    HARDENED,
    VULNERABLE,
    SessionHooks,
    handshake_message_sizes,
    handshake_total_bytes,
    hello_size,
    phone_auth_size,
    phone_kex,
    phone_kex_size,
    run_session,
    suite_name,
    vehicle_kex,
    vehicle_kex_size,
)
from dkey.transport import (
    chunk_capacity,
    fragment_count,
    ll_packets_per_fragment,
    message_ll_packets,
    reassemble_bounded,
    simulate_stochastic_loss,
    simulate_transmission,
)


def _simple_env():
    """Owner + depth-1 friend + depth-2 grandchild, vehicle synced at epoch 41."""
    from dkey.attacks import build_env

    return build_env()


class TestPrimitiveSizes(unittest.TestCase):
    def test_fips_sizes(self) -> None:
        self.assertEqual(C.MLKEM_SIZES["ML-KEM-768"], {"ek": 1184, "dk": 2400, "ct": 1088, "ss": 32})
        self.assertEqual(C.MLDSA_SIZES["ML-DSA-44"], {"pk": 1312, "sk": 2560, "sig": 2420})
        self.assertEqual(C.STS_BITS, 4096)
        self.assertEqual(C.STS_BYTES, 512)
        self.assertAlmostEqual(C.NS_PER_METER, 3.3356, places=3)

    def test_real_artifact_lengths(self) -> None:
        eph = generate_ephemeral_kex()
        self.assertEqual(len(eph.ecdh_pub_bytes), C.ECDH_P256_PUB_BYTES)
        self.assertEqual(len(eph.mlkem_ek_bytes), C.MLKEM_SIZES["ML-KEM-768"]["ek"])
        keys = generate_device_keys("dev")
        sig_e, sig_m = hybrid_sign(keys.ecdsa_priv, keys.mldsa_priv, b"ctx")
        self.assertEqual(len(sig_e), C.ECDSA_P256_SIG_RAW)
        self.assertEqual(len(sig_m), C.MLDSA_SIZES["ML-DSA-44"]["sig"])

    def test_handshake_sizes(self) -> None:
        cl = handshake_message_sizes(C.SUITE_CLASSICAL)
        hy = handshake_message_sizes(C.SUITE_HYBRID)
        self.assertEqual(len(cl), 6)
        self.assertEqual(len(hy), 6)
        self.assertEqual(sum(cl), 515)
        self.assertEqual(sum(hy), 10057)
        self.assertEqual(handshake_total_bytes(C.SUITE_HYBRID), 10057)
        self.assertEqual(hello_size("DK-OWNER-0001"), 40)
        self.assertEqual(ACCEPT_SIZE, 29)
        self.assertEqual(CONFIRM_SIZE, 33)
        self.assertEqual(phone_kex_size(C.SUITE_HYBRID), 3755)
        self.assertEqual(vehicle_kex_size(C.SUITE_HYBRID), 3659)
        self.assertEqual(phone_auth_size(C.SUITE_HYBRID), 2541)
        # Hybrid - classical = ML-KEM ek + ct + three ML-DSA signatures (PHONE_KEX,
        # VEHICLE_KEX, PHONE_AUTH) + their 10 bytes of length prefixes.
        delta = sum(hy) - sum(cl)
        expected = 1184 + 1088 + 3 * 2420 + 10
        self.assertEqual(delta, expected)
        self.assertEqual(suite_name(C.SUITE_HYBRID), "HYBRID")


class TestTransport(unittest.TestCase):
    def test_chunk_capacity(self) -> None:
        self.assertEqual(chunk_capacity(23), 16)
        self.assertEqual(chunk_capacity(65), 58)
        self.assertEqual(chunk_capacity(185), 178)
        self.assertEqual(chunk_capacity(247), 240)
        self.assertEqual(chunk_capacity(517), 510)

    def test_fragment_counts(self) -> None:
        self.assertEqual(fragment_count(3755, 247), 16)
        self.assertEqual(fragment_count(3755, 23), 235)
        self.assertEqual(fragment_count(3755, 517), 8)
        self.assertEqual(fragment_count(0, 247), 0)

    def test_ll_packet_packing(self) -> None:
        self.assertEqual(ll_packets_per_fragment(240, 247), 1)
        self.assertEqual(ll_packets_per_fragment(510, 517), 3)
        self.assertEqual(message_ll_packets(2541, 247), 11)

    def test_hybrid_handshake_latency_at_typical_mtu(self) -> None:
        sizes = handshake_message_sizes(C.SUITE_HYBRID)
        tx = simulate_transmission(sizes, att_mtu=247, conn_interval_ms=15.0)
        self.assertEqual(tx.fragments, 46)
        self.assertEqual(tx.connection_events, 14)
        self.assertAlmostEqual(tx.latency_ms, 252.62, places=1)
        self.assertTrue(tx.within_deadline)

    def test_mtu23_at_30ms_times_out(self) -> None:
        sizes = handshake_message_sizes(C.SUITE_HYBRID)
        tx = simulate_transmission(sizes, att_mtu=23, conn_interval_ms=30.0)
        self.assertEqual(tx.fragments, 631)
        self.assertGreater(tx.latency_ms, C.UNLOCK_DEADLINE_MS)
        self.assertFalse(tx.within_deadline)
        tx_ok = simulate_transmission(sizes, att_mtu=23, conn_interval_ms=7.5)
        self.assertEqual(tx_ok.connection_events, 160)
        self.assertTrue(tx_ok.within_deadline)

    def test_classical_handshake_is_short(self) -> None:
        sizes = handshake_message_sizes(C.SUITE_CLASSICAL)
        tx = simulate_transmission(sizes, att_mtu=247, conn_interval_ms=15.0)
        self.assertEqual(tx.fragments, 6)
        self.assertAlmostEqual(tx.latency_ms, 92.37, places=1)

    def test_mtu517_uses_multiple_ll_packets(self) -> None:
        sizes = handshake_message_sizes(C.SUITE_HYBRID)
        tx = simulate_transmission(sizes, att_mtu=517, conn_interval_ms=15.0)
        self.assertEqual(tx.fragments, 24)
        self.assertEqual(tx.ll_packets, 62)
        self.assertGreater(tx.ll_packets, tx.fragments)

    def test_loss_increases_latency(self) -> None:
        sizes = handshake_message_sizes(C.SUITE_HYBRID)
        base = simulate_transmission(sizes, att_mtu=247, conn_interval_ms=15.0, loss_rate=0.0)
        lossy = simulate_transmission(sizes, att_mtu=247, conn_interval_ms=15.0, loss_rate=0.10)
        self.assertGreater(lossy.latency_ms, base.latency_ms)
        self.assertGreaterEqual(lossy.connection_events, base.connection_events)

    def test_stochastic_loss_matches_airtime(self) -> None:
        sizes = handshake_message_sizes(C.SUITE_HYBRID)
        det = simulate_transmission(sizes, att_mtu=247, conn_interval_ms=15.0, loss_rate=0.0)
        lat, ok = simulate_stochastic_loss(sizes, 247, 15.0, 0.0, random.Random(1))
        self.assertTrue(ok)
        self.assertAlmostEqual(lat, det.latency_ms, places=1)
        lat_loss, ok_loss = simulate_stochastic_loss(sizes, 247, 15.0, 0.5, random.Random(2), max_retransmissions=0)
        # With a 50% loss rate and zero retransmissions the handshake usually aborts.
        outcomes = [
            simulate_stochastic_loss(sizes, 247, 15.0, 0.5, random.Random(s), max_retransmissions=0)[1]
            for s in range(30)
        ]
        self.assertFalse(all(outcomes))
        self.assertTrue(ok_loss or not ok_loss)  # bool sanity

    def test_bounded_reassembler(self) -> None:
        good = [{"seq": i, "chunk_len": 240, "declared_total": 3755, "duplicate": False} for i in range(16)]
        blob, reason = reassemble_bounded(good, max_artifact_bytes=4096, max_fragments=256)
        self.assertIsNotNone(blob)
        self.assertEqual(reason, C.REASON_OK)
        # Oversized declared length is rejected at the first fragment.
        bad_len = [{"seq": 0, "chunk_len": 16, "declared_total": 65535, "duplicate": False}]
        blob, reason = reassemble_bounded(bad_len, max_artifact_bytes=4096, max_fragments=256)
        self.assertIsNone(blob)
        self.assertEqual(reason, C.REASON_ARTIFACT_OVERSIZE)
        # Duplicate chunk sequence is rejected.
        dup = good[:2] + [dict(good[1])]
        blob, reason = reassemble_bounded(dup, max_artifact_bytes=4096, max_fragments=256)
        self.assertEqual(reason, C.REASON_FRAGMENT_DUPLICATE)
        # Too many fragments is rejected.
        blob, reason = reassemble_bounded(good, max_artifact_bytes=4096, max_fragments=8)
        self.assertEqual(reason, C.REASON_FRAGMENT_FLOOD)


class TestCrypto(unittest.TestCase):
    def setUp(self) -> None:
        self.phone = generate_device_keys("phone")
        self.env = _simple_env()

    def _session(self, suite: int):
        eph = generate_ephemeral_kex()
        sid_p = b"P" * 8
        sid_v = b"V" * 8
        n_p = b"N" * 16
        n_v = b"V" * 16
        common = dict(
            suite=suite, vin="VIN123", key_id="DK-OWNER-1",
            phone_session_id=sid_p, vehicle_session_id=sid_v,
            phone_nonce=n_p, vehicle_nonce=n_v, sts_index_start=0,
        )
        v = vehicle_kex(eph.ecdh_pub_bytes, eph.mlkem_ek_bytes if suite == C.SUITE_HYBRID else b"", **common)
        p = phone_kex(eph, v.ecdh_pub_bytes, v.mlkem_ct, **common)
        return v, p

    def test_hybrid_kex_agreement(self) -> None:
        v, p = self._session(C.SUITE_HYBRID)
        self.assertEqual(p.transcript_hash, v.transcript_hash)
        self.assertEqual(p.keys.k_ble, v.keys.k_ble)
        self.assertEqual(p.keys.k_auth, v.keys.k_auth)
        self.assertEqual(p.keys.k_uwb, v.keys.k_uwb)
        self.assertEqual(len(v.mlkem_ct), C.MLKEM_SIZES["ML-KEM-768"]["ct"])
        self.assertNotEqual(p.keys.fingerprint(), v.keys.fingerprint() + "x")

    def test_classical_kex_has_no_pqc_leg(self) -> None:
        v, p = self._session(C.SUITE_CLASSICAL)
        self.assertEqual(v.mlkem_ct, b"")
        self.assertEqual(p.transcript_hash, v.transcript_hash)
        v_h, p_h = self._session(C.SUITE_HYBRID)
        self.assertNotEqual(v.keys.k_ble, v_h.keys.k_ble)

    def test_tampered_ct_breaks_agreement(self) -> None:
        eph = generate_ephemeral_kex()
        common = dict(
            suite=C.SUITE_HYBRID, vin="VIN123", key_id="DK-OWNER-1",
            phone_session_id=b"P" * 8, vehicle_session_id=b"V" * 8,
            phone_nonce=b"N" * 16, vehicle_nonce=b"V" * 16, sts_index_start=0,
        )
        v = vehicle_kex(eph.ecdh_pub_bytes, eph.mlkem_ek_bytes, **common)
        bad_ct = bytes([v.mlkem_ct[0] ^ 1]) + v.mlkem_ct[1:]
        p = phone_kex(eph, v.ecdh_pub_bytes, bad_ct, **common)
        # ML-KEM implicit rejection yields a pseudorandom key → session keys differ.
        self.assertNotEqual(p.keys.k_ble, v.keys.k_ble)

    def test_hybrid_signature_both_legs(self) -> None:
        msg = b"auth-context"
        sig_e, sig_m = hybrid_sign(self.phone.ecdsa_priv, self.phone.mldsa_priv, msg)
        ok, leg = hybrid_verify(self.phone.ecdsa_pub, self.phone.mldsa_pub, msg, sig_e, sig_m, require_pqc=True)
        self.assertTrue(ok)
        self.assertEqual(leg, "")
        # Missing ML-DSA leg rejected when PQC is required.
        ok, leg = hybrid_verify(self.phone.ecdsa_pub, self.phone.mldsa_pub, msg, sig_e, b"", require_pqc=True)
        self.assertFalse(ok)
        self.assertEqual(leg, C.REASON_LEG_CLASSICAL_ONLY)
        # Tampered message fails even with valid signatures for the original.
        ok, _ = hybrid_verify(self.phone.ecdsa_pub, self.phone.mldsa_pub, msg + b"x", sig_e, sig_m, require_pqc=True)
        self.assertFalse(ok)
        # Classical-only verifies without the PQC leg when not required.
        sig_e2, _ = hybrid_sign(self.phone.ecdsa_priv, None, msg)
        ok, _ = hybrid_verify(self.phone.ecdsa_pub, self.phone.mldsa_pub, msg, sig_e2, b"", require_pqc=False)
        self.assertTrue(ok)

    def test_auth_context_transcript_binding(self) -> None:
        th = transcript_hash(b"transcript-1")
        ctx_bound = auth_context(transcript_hash=th, challenge=b"c" * 16, sts_index_start=0)
        ctx_unbound = auth_context(transcript_hash=None, challenge=b"c" * 16, sts_index_start=0)
        self.assertNotEqual(ctx_bound, ctx_unbound)
        self.assertEqual(len(ctx_bound), len(ctx_unbound) + 32)

    def test_transcript_sensitivity(self) -> None:
        args = dict(
            version=1, suite=C.SUITE_HYBRID, vin="V", key_id="K",
            phone_session_id=b"P" * 8, vehicle_session_id=b"V" * 8,
            phone_nonce=b"N" * 16, vehicle_nonce=b"V" * 16,
            phone_ecdh_pub=b"e" * 65, phone_mlkem_ek=b"k" * 1184,
            vehicle_ecdh_pub=b"E" * 65, mlkem_ct=b"c" * 1088, sts_index_start=0,
        )
        h1 = transcript_hash(build_transcript(**args))
        args2 = dict(args, sts_index_start=1)
        h2 = transcript_hash(build_transcript(**args2))
        self.assertNotEqual(h1, h2)

    def test_sts_seed_and_digest(self) -> None:
        k = b"k" * 32
        s1 = derive_sts_seed(k_uwb=k, vin="V", session_id=b"A" * 8, sts_index_start=0, session_bound=True)
        s2 = derive_sts_seed(k_uwb=k, vin="V", session_id=b"B" * 8, sts_index_start=0, session_bound=True)
        self.assertNotEqual(s1, s2)
        static1 = derive_sts_seed(k_uwb=b"1" * 32, vin="V", session_id=b"A" * 8, sts_index_start=0,
                                  session_bound=False, long_term_key=k)
        static2 = derive_sts_seed(k_uwb=b"2" * 32, vin="V", session_id=b"B" * 8, sts_index_start=5,
                                  session_bound=False, long_term_key=k)
        self.assertEqual(static1, static2)  # static seed reused across sessions (attack A6)
        self.assertNotEqual(sts_digest(s1, 0), sts_digest(s1, 1))
        self.assertEqual(sts_digest(s1, 0), sts_digest(s1, 0))
        self.assertEqual(len(sts_digest(s1, 0)), 16)
        self.assertNotEqual(ble_mac(k, b"a"), ble_mac(k, b"b"))


class TestKeys(unittest.TestCase):
    def test_delegation_chain_and_revocation(self) -> None:
        env = _simple_env()
        self.assertEqual(env.owner_key.depth, 0)
        self.assertEqual(env.friend_key.depth, 1)
        self.assertEqual(env.grandchild_key.depth, 2)
        self.assertFalse(env.registry.is_effectively_revoked(env.grandchild_key.key_id, 41))
        env.registry.revoke(env.friend_key.key_id, epoch=42)
        self.assertTrue(env.registry.is_effectively_revoked(env.friend_key.key_id, 42))
        self.assertTrue(env.registry.is_effectively_revoked(env.grandchild_key.key_id, 42))
        self.assertFalse(env.registry.is_effectively_revoked(env.grandchild_key.key_id, 41))
        self.assertEqual(env.registry.revoked_epoch_of(env.grandchild_key.key_id, 42), 42)

    def test_vehicle_provision_is_stale_until_synced(self) -> None:
        env = _simple_env()
        env.registry.revoke(env.friend_key.key_id, epoch=42)
        self.assertFalse(env.vehicle.key_revoked_at(env.friend_key.key_id, 42))
        env.vehicle.sync_revocation(env.registry, epoch=42)
        self.assertTrue(env.vehicle.key_revoked_at(env.friend_key.key_id, 42))
        self.assertEqual(env.vehicle.revocation_epoch, 42)

    def test_share_cannot_escalate_permissions(self) -> None:
        env = _simple_env()
        other = generate_device_keys("phone-x")
        with self.assertRaises(ValueError):
            env.registry.share(env.friend_key.key_id, other, permissions=C.PERM_TRUNK, epoch=33)


class TestProtocol(unittest.TestCase):
    def _session(self, profile, **kwargs):
        env = kwargs.pop("env", None) or _simple_env()
        phone = kwargs.pop("phone", env.owner_keys)
        key = kwargs.pop("key", env.owner_key)
        kwargs.setdefault("vehicle", env.vehicle)
        kwargs.setdefault("action", "UNLOCK")
        kwargs.setdefault("distance_m", 0.9)
        kwargs.setdefault("epoch", 40)
        kwargs.setdefault("registry", env.registry)
        kwargs.setdefault("rng_seed", 42)
        return run_session(phone_keys=phone, key=key, profile=profile, **kwargs)

    def test_hardened_owner_unlock(self) -> None:
        res = self._session(HARDENED)
        self.assertEqual(res.decision, DECISION_UNLOCK)
        self.assertEqual(res.reason, C.REASON_OK)
        self.assertEqual(res.suite, "HYBRID")
        self.assertTrue(res.auth_ok)
        self.assertTrue(res.transcript_match)
        self.assertEqual(res.phone_key_fp, res.vehicle_key_fp)
        self.assertAlmostEqual(res.distance_m, 0.9, delta=0.2)
        self.assertEqual(res.metrics["latency_ms"], 252.62)
        self.assertEqual(res.metrics["att_mtu"], 247)

    def test_hardened_start_threshold(self) -> None:
        ok = self._session(HARDENED, action="START", distance_m=0.5)
        self.assertEqual(ok.decision, DECISION_START)
        far = self._session(HARDENED, action="START", distance_m=1.0)
        self.assertEqual(far.decision, DECISION_DENY)
        self.assertEqual(far.reason, C.REASON_UWB_DISTANCE)

    def test_sts_index_advances_across_sessions(self) -> None:
        env = _simple_env()
        r1 = self._session(HARDENED, env=env, rng_seed=1)
        r2 = self._session(HARDENED, env=env, rng_seed=2)
        s1 = [e for e in r1.events if e["type"] == "UWB_SUMMARY"][0]
        s2 = [e for e in r2.events if e["type"] == "UWB_SUMMARY"][0]
        self.assertEqual(s1["sts_index_start"], 0)
        self.assertEqual(s2["sts_index_start"], 20)
        self.assertEqual(s2["prev_sts_index"], 19)
        self.assertTrue(s2["sts_digest_match"])

    def test_delegation_depth_and_revocation(self) -> None:
        env = _simple_env()
        friend_res = self._session(HARDENED, env=env, phone=env.friend_keys, key=env.friend_key, rng_seed=3)
        self.assertEqual(friend_res.decision, DECISION_UNLOCK)
        env2 = _simple_env()
        grand_res = self._session(HARDENED, env=env2, phone=env2.grandchild_keys, key=env2.grandchild_key, rng_seed=4)
        self.assertEqual(grand_res.decision, DECISION_DENY)
        self.assertEqual(grand_res.reason, C.REASON_DELEGATION_DEPTH)

    def test_revoked_key_hardened_vs_vulnerable(self) -> None:
        from dkey.attacks import build_env

        env_v = build_env(revoke_friend_at=42)
        res_v = self._session(
            VULNERABLE, env=env_v, phone=env_v.grandchild_keys, key=env_v.grandchild_key,
            epoch=42, hooks=SessionHooks(revocation_lag_epochs=1), rng_seed=5,
        )
        self.assertEqual(res_v.decision, DECISION_UNLOCK)
        env_h = build_env(revoke_friend_at=42)
        res_h = self._session(
            HARDENED, env=env_h, phone=env_h.grandchild_keys, key=env_h.grandchild_key,
            epoch=42, hooks=SessionHooks(revocation_lag_epochs=1), rng_seed=5,
        )
        self.assertEqual(res_h.decision, DECISION_DENY)
        self.assertEqual(res_h.reason, C.REASON_KEY_REVOKED)

    def test_sync_revocation_rejects_even_without_lag(self) -> None:
        from dkey.attacks import build_env

        env = build_env(revoke_friend_at=42)
        res = self._session(
            VULNERABLE, env=env, phone=env.grandchild_keys, key=env.grandchild_key,
            epoch=42, hooks=SessionHooks(revocation_lag_epochs=0), rng_seed=5,
        )
        self.assertEqual(res.decision, DECISION_DENY)
        self.assertEqual(res.reason, C.REASON_KEY_REVOKED)

    def test_expired_and_permission(self) -> None:
        env = _simple_env()
        expired = self._session(HARDENED, env=env, epoch=2000, rng_seed=6)
        self.assertEqual(expired.reason, C.REASON_KEY_EXPIRED)

        env2 = _simple_env()
        unlock_only = env2.registry.share(
            env2.owner_key.key_id, generate_device_keys("phone-u"),
            permissions=C.PERM_UNLOCK, epoch=30, valid_epochs=100,
        )
        env2.vehicle.provision(unlock_only)
        res = self._session(HARDENED, env=env2, phone=env2.owner_keys, key=unlock_only, action="START", rng_seed=7)
        # Signature doesn't match the owner key either, but permission check comes first.
        self.assertEqual(res.reason, C.REASON_PERMISSION)

    def test_unknown_key_rejected(self) -> None:
        env = _simple_env()
        # Build a key that was never provisioned into the vehicle.
        ghost_keys = generate_device_keys("phone-ghost")
        ghost = env.registry.share(env.owner_key.key_id, ghost_keys, permissions=C.PERM_UNLOCK, epoch=30)
        # The ghost key was never provisioned into the vehicle store.
        res = self._session(HARDENED, env=env, phone=ghost_keys, key=ghost, rng_seed=9)
        self.assertEqual(res.reason, C.REASON_KEY_UNKNOWN)

    def test_suite_downgrade(self) -> None:
        env_v = _simple_env()
        res_v = self._session(VULNERABLE, env=env_v, hooks=SessionHooks(strip_hybrid=True), rng_seed=10)
        self.assertEqual(res_v.suite, "CLASSICAL")
        self.assertEqual(res_v.decision, DECISION_UNLOCK)
        self.assertEqual(res_v.metrics["payload_bytes"], 515)
        env_h = _simple_env()
        res_h = self._session(HARDENED, env=env_h, hooks=SessionHooks(strip_hybrid=True), rng_seed=10)
        self.assertEqual(res_h.decision, DECISION_DENY)
        self.assertEqual(res_h.reason, C.REASON_SUITE_DOWNGRADE)

    def test_mitm_transcript_binding(self) -> None:
        env_v = _simple_env()
        res_v = self._session(VULNERABLE, env=env_v, hooks=SessionHooks(mitm_swap_ephemeral=True), rng_seed=11)
        self.assertEqual(res_v.decision, DECISION_UNLOCK)
        self.assertTrue(res_v.auth_ok)
        self.assertFalse(res_v.transcript_match)
        self.assertFalse(res_v.metrics["keys_equal"])
        env_h = _simple_env()
        res_h = self._session(HARDENED, env=env_h, hooks=SessionHooks(mitm_swap_ephemeral=True), rng_seed=11)
        self.assertEqual(res_h.decision, DECISION_DENY)
        self.assertEqual(res_h.reason, C.REASON_TRANSCRIPT_BINDING)

    def test_mtu_upgrade_and_timeout(self) -> None:
        env_h = _simple_env()
        res_h = self._session(
            HARDENED, env=env_h, att_mtu=23, conn_interval_ms=30.0, rng_seed=12,
        )
        self.assertEqual(res_h.decision, DECISION_UNLOCK)
        self.assertTrue(res_h.metrics["mtu_upgraded"])
        self.assertEqual(res_h.metrics["att_mtu"], 247)
        env_v = _simple_env()
        res_v = self._session(
            VULNERABLE, env=env_v, att_mtu=23, conn_interval_ms=30.0, rng_seed=12,
            hooks=SessionHooks(inject_flood_fragments=300),
        )
        self.assertEqual(res_v.decision, DECISION_TIMEOUT)
        self.assertEqual(res_v.reason, C.REASON_HANDSHAKE_TIMEOUT)

    def test_uwb_distance_reduction(self) -> None:
        env_v = _simple_env()
        res_v = self._session(
            VULNERABLE, env=env_v, distance_m=12.0, rng_seed=13,
            hooks=SessionHooks(uwb_attacked_rounds=(3, 11, 17), uwb_fake_distance_m=0.6),
        )
        self.assertEqual(res_v.decision, DECISION_UNLOCK)
        self.assertLess(res_v.distance_m, 1.0)
        env_h = _simple_env()
        res_h = self._session(
            HARDENED, env=env_h, distance_m=12.0, rng_seed=13,
            hooks=SessionHooks(uwb_attacked_rounds=(3, 11, 17), uwb_fake_distance_m=0.6),
        )
        self.assertEqual(res_h.decision, DECISION_DENY)
        self.assertEqual(res_h.reason, C.REASON_UWB_SUBTEMPLATE)
        self.assertGreater(res_h.metrics["median_distance_m"], 10.0)

    def test_sts_replay(self) -> None:
        env_v = _simple_env()
        r1 = self._session(VULNERABLE, env=env_v, distance_m=1.0, rng_seed=14)
        self.assertIsNotNone(r1.recording)
        r2 = self._session(
            VULNERABLE, env=env_v, distance_m=30.0, rng_seed=15,
            hooks=SessionHooks(replay_sts=r1.recording), seq_start=len(r1.events),
        )
        self.assertEqual(r2.decision, DECISION_UNLOCK)
        env_h = _simple_env()
        h1 = self._session(HARDENED, env=env_h, distance_m=1.0, rng_seed=14)
        h2 = self._session(
            HARDENED, env=env_h, distance_m=30.0, rng_seed=15,
            hooks=SessionHooks(replay_sts=h1.recording), seq_start=len(h1.events),
        )
        self.assertEqual(h2.decision, DECISION_DENY)
        self.assertIn(h2.reason, (C.REASON_STS_INDEX_ROLLBACK, C.REASON_STS_DIGEST_MISMATCH))


if __name__ == "__main__":
    unittest.main()
