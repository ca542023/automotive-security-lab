"""Unit tests for the CAN-FD bus model, SecOC primitives and vulnerable/hardened ECU."""

from __future__ import annotations

import unittest

from cansecoc import constants as C
from cansecoc.bus import (
    entropy_error_position_detector,
    frame_time_us,
    max_frames_per_second,
    naive_consecutive_error_detector,
    simulate_secoc_queue,
)
from cansecoc.models import (
    FvmSync,
    SecOcConfig,
    SecOcFrame,
    SecOcSender,
    compute_fvm_mac,
    compute_mac,
    hardened_config,
    verify_mac,
    vulnerable_config,
)
from cansecoc.targets import SecOcEcu, reconstruct_delta


def _env(hardened: bool, **overrides):
    cfg = hardened_config() if hardened else vulnerable_config()
    for k, v in overrides.items():
        setattr(cfg, k, v)
    ecu = SecOcEcu(hardened=hardened, config=cfg)
    sender = SecOcSender(key=ecu.key, frame_id=C.SENDER_FRAME_ID,
                         trunc_fv_bits=cfg.trunc_fv_bits, mac_bits=cfg.mac_bits,
                         upper=0x1200, counter=0)
    ecu.sync_state_from_sender(sender)
    return ecu, sender


class TestCanFdTiming(unittest.TestCase):
    def test_frame_time_monotonic_by_payload(self):
        self.assertLess(frame_time_us(8), frame_time_us(16))
        self.assertLess(frame_time_us(16), frame_time_us(64))

    def test_frame_time_values(self):
        self.assertAlmostEqual(frame_time_us(16), 124.2, delta=0.5)
        self.assertAlmostEqual(frame_time_us(64), 327.8, delta=1.0)

    def test_frame_time_limits(self):
        self.assertAlmostEqual(frame_time_us(0), 48.0 + (1 + 17) / 2.0, delta=0.2)
        with self.assertRaises(ValueError):
            frame_time_us(65)
        with self.assertRaises(ValueError):
            frame_time_us(-1)

    def test_no_brs_falls_back_to_nominal_bitrate(self):
        self.assertGreater(frame_time_us(64, brs=False), frame_time_us(64, brs=True))

    def test_max_frames_per_second(self):
        self.assertAlmostEqual(max_frames_per_second(64), 1e6 / frame_time_us(64), places=3)
        self.assertGreater(max_frames_per_second(16), max_frames_per_second(64))


class TestSecOcPrimitives(unittest.TestCase):
    def test_mac_is_truncated_to_requested_width(self):
        for bits in (8, 16, 24, 32, 64):
            mac = compute_mac(C.SECOC_KEY, 0x100, b"abc", 5, 8, bits)
            self.assertGreaterEqual(mac, 0)
            self.assertLess(mac, 1 << bits)

    def test_mac_changes_with_payload_and_fv(self):
        a = compute_mac(C.SECOC_KEY, 0x100, b"abc", 5, 8, 16)
        b = compute_mac(C.SECOC_KEY, 0x100, b"abd", 5, 8, 16)
        c = compute_mac(C.SECOC_KEY, 0x100, b"abc", 6, 8, 16)
        self.assertNotEqual(a, b)
        self.assertNotEqual(a, c)

    def test_verify_mac_detects_tampering(self):
        sender = SecOcSender(trunc_fv_bits=16, mac_bits=64, upper=1, counter=3)
        frame = sender.next_frame(b"payload")
        self.assertTrue(verify_mac(C.SECOC_KEY, frame))
        tampered = SecOcFrame(frame_id=frame.frame_id, payload=b"payloaX", trunc_fv=frame.trunc_fv,
                              trunc_fv_bits=frame.trunc_fv_bits, mac=frame.mac,
                              mac_bits=frame.mac_bits)
        self.assertFalse(verify_mac(C.SECOC_KEY, tampered))
        self.assertFalse(verify_mac(C.SECOC_KEY, frame.with_mac(frame.mac ^ 1)))

    def test_verify_mac_rejects_zero_width(self):
        sender = SecOcSender(trunc_fv_bits=8, mac_bits=16)
        frame = sender.next_frame(b"x")
        bad = SecOcFrame(frame.frame_id, frame.payload, frame.trunc_fv, frame.trunc_fv_bits,
                         0, 0)
        self.assertFalse(verify_mac(C.SECOC_KEY, bad))

    def test_reconstruct_delta_sequential_and_wrap(self):
        self.assertEqual(reconstruct_delta(10, 11, 16), 1)
        self.assertEqual(reconstruct_delta(0xFFFF, 0, 16), 1)
        self.assertEqual(reconstruct_delta(0, 0xFFFF, 16), -1)
        self.assertEqual(reconstruct_delta(5, 5, 16), 0)
        # 8-bit: counter 100 → truncated 1 is −99 behind (nearest in-window reconstruction)
        self.assertEqual(reconstruct_delta(100, 1, 8), -99)
        self.assertEqual(reconstruct_delta(1, 250, 8), -7)

    def test_sender_wraps_upper_on_counter_overflow(self):
        sender = SecOcSender(trunc_fv_bits=16, mac_bits=64, upper=0x12, counter=0xFFFF)
        f1 = sender.next_frame(b"a")
        f2 = sender.next_frame(b"b")
        self.assertEqual(f1.full_fv, (0x12 << 16) | 0xFFFF)
        self.assertEqual(f2.full_fv, (0x13 << 16))
        self.assertEqual(f2.trunc_fv, 0)


class TestVulnerableEcu(unittest.TestCase):
    def test_legit_sequence_accepted(self):
        ecu, sender = _env(False)
        for _ in range(5):
            ev = ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 0.0)
            self.assertTrue(ev.detail["accepted"])
            self.assertEqual(ev.reason, C.REASON_OK)
        self.assertEqual(len(ecu.delivered), 5)
        self.assertTrue(all(d.authenticated for d in ecu.delivered))

    def test_duplicate_frame_rejected_by_window(self):
        ecu, sender = _env(False)
        f = sender.next_frame(C.SAFETY_PAYLOAD)
        self.assertTrue(ecu.receive(f, 0.0).detail["accepted"])
        ev = ecu.receive(f, 1.0)
        self.assertFalse(ev.detail["accepted"])
        self.assertEqual(ev.reason, C.REASON_FV_MISMATCH)

    def test_window_accepts_small_forward_skip(self):
        ecu, sender = _env(False)
        ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 0.0)
        sender.next_frame(C.SAFETY_PAYLOAD)      # lost frame (counter 1)
        f2 = sender.next_frame(C.SAFETY_PAYLOAD)  # counter 2 → delta 1
        ev = ecu.receive(f2, 0.0)
        self.assertTrue(ev.detail["accepted"])
        self.assertEqual(ev.detail["fv_delta"], 1)

    def test_truncation_wrap_replay_accepted(self):
        ecu, sender = _env(False)
        ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 0.0)
        f_cap = sender.next_frame(C.CAPTURE_PAYLOAD)
        ecu.receive(f_cap, 0.0)
        for _ in range(254):
            ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 0.0, record=False)
        ev = ecu.receive(f_cap, 50.0)
        self.assertTrue(ev.detail["accepted"])
        self.assertTrue(ev.detail["replay_suspected"])
        self.assertTrue(ev.detail["window_alias"])
        self.assertEqual(ev.detail["fv_stale_age_frames"], 254)
        self.assertEqual(ev.triggered_vuln, C.VULN_SECOC_TRUNC_FV_REPLAY)

    def test_forged_mac_bruteforce_accepts_and_attributes(self):
        ecu, _sender = _env(False)
        trunc = ecu.expected_full_fv & 0xFF
        base = SecOcFrame(C.SENDER_FRAME_ID, C.FORGED_PAYLOAD, trunc, 8, 0, 16,
                          pdu_class="safety", sender="ATTACKER")
        true_mac = compute_mac(ecu.key, C.SENDER_FRAME_ID, C.FORGED_PAYLOAD, trunc, 8, 16)
        for guess in range(true_mac + 1):
            ev = ecu.receive(base.with_mac(guess), 1.0, record=False)
        self.assertTrue(ev.detail["accepted"])
        self.assertEqual(ev.triggered_vuln, C.VULN_SECOC_MAC_TRUNC_BRUTEFORCE)
        self.assertEqual(ecu.verify_failures, 0)

    def test_mac_failure_has_no_backoff_in_vulnerable(self):
        ecu, _sender = _env(False)
        trunc = ecu.expected_full_fv & 0xFF
        base = SecOcFrame(C.SENDER_FRAME_ID, C.FORGED_PAYLOAD, trunc, 8, 0, 16,
                          pdu_class="safety", sender="ATTACKER")
        for i in range(20):
            ev = ecu.receive(base.with_mac(i), 1.0)
            self.assertEqual(ev.reason, C.REASON_MAC_INVALID)
        self.assertEqual(ecu.locked_until_ms, 0.0)
        self.assertEqual(ecu.verify_failures, 20)

    def test_fvm_sync_jump_causes_lockout(self):
        ecu, sender = _env(False)
        ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 0.0)
        sync = FvmSync(ecu.expected_full_fv + 128, seq=1, mac=0, mac_bits=64, sender="ATTACKER-FVM")
        sev = ecu.receive_fvm_sync(sync, 1.0)
        self.assertTrue(sev.detail["applied"])
        self.assertFalse(sev.detail["mac_valid"])
        self.assertTrue(sev.detail["jump"])
        rejected = 0
        for i in range(130):
            ev = ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 2.0 + i * 0.01)
            if ev.detail["accepted"]:
                break
            rejected += 1
            if rejected == 1:
                self.assertEqual(ev.triggered_vuln, C.VULN_SECOC_FVM_SYNC_DESYNC)
        self.assertEqual(rejected, 128)

    def test_fvm_sync_rollback_enables_old_frame_replay(self):
        ecu, sender = _env(False)
        f_cap = sender.next_frame(C.CAPTURE_PAYLOAD)
        ecu.receive(f_cap, 0.0)
        for i in range(100):
            ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 1.0 + i * 0.001, record=False)
        sync = FvmSync(f_cap.full_fv, seq=2, mac=0, mac_bits=64, sender="ATTACKER-FVM")
        sev = ecu.receive_fvm_sync(sync, 2.0)
        self.assertTrue(sev.detail["rollback"])
        rev = ecu.receive(f_cap, 3.0)
        self.assertTrue(rev.detail["accepted"])
        self.assertTrue(rev.detail["replay_suspected"])
        self.assertEqual(rev.triggered_vuln, C.VULN_SECOC_FVM_SYNC_DESYNC)

    def test_fail_open_mutation_delivers_unauthenticated(self):
        ecu, _sender = _env(False)
        mev = ecu.mutate_config("fail_open_on_fv_mismatch", True, now_ms=1.0)
        self.assertTrue(mev.detail["applied"])
        self.assertTrue(mev.detail["digest_changed"])
        trunc = (ecu.expected_full_fv - 8) & 0xFF
        forged = SecOcFrame(C.SENDER_FRAME_ID, C.FORGED_UNLOCK_PAYLOAD, trunc, 8, 0x1234, 16,
                            pdu_class="safety", sender="ATTACKER")
        ev = ecu.receive(forged, 2.0)
        self.assertTrue(ev.detail["delivered_unauthenticated"])
        self.assertEqual(ev.triggered_vuln, C.VULN_SECOC_FAILOPEN_CONFIG)
        self.assertFalse(ecu.delivered[-1].authenticated)

    def test_config_mutation_rejects_unknown_field(self):
        ecu, _ = _env(False)
        with self.assertRaises(ValueError):
            ecu.mutate_config("nonexistent_field", 1)


class TestHardenedEcu(unittest.TestCase):
    def test_legit_sequence_accepted(self):
        ecu, sender = _env(True)
        for _ in range(10):
            ev = ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 0.0)
            self.assertTrue(ev.detail["accepted"])
            self.assertEqual(ev.detail["fv_delta"], 1)

    def test_stale_replay_rejected(self):
        ecu, sender = _env(True)
        ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 0.0)
        f_cap = sender.next_frame(C.CAPTURE_PAYLOAD)
        ecu.receive(f_cap, 0.0)
        for _ in range(254):
            ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 0.0, record=False)
        ev = ecu.receive(f_cap, 50.0)
        self.assertFalse(ev.detail["accepted"])
        self.assertEqual(ev.reason, C.REASON_FV_STALE)
        self.assertLess(ev.detail["fv_delta"], 0)
        self.assertTrue(ev.detail["replay_suspected"])

    def test_ahead_skip_rejected(self):
        ecu, sender = _env(True)
        ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 0.0)
        sender.next_frame(C.SAFETY_PAYLOAD)      # lost
        ev = ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 0.0)
        self.assertFalse(ev.detail["accepted"])
        self.assertEqual(ev.reason, C.REASON_FV_AHEAD)

    def test_short_mac_rejected_and_locks_out(self):
        ecu, _ = _env(True)
        trunc = ecu.expected_full_fv & 0xFFFF
        base = SecOcFrame(C.SENDER_FRAME_ID, C.FORGED_PAYLOAD, trunc, 16, 0, 16,
                          pdu_class="safety", sender="ATTACKER")
        reasons = []
        for guess in range(4):
            ev = ecu.receive(base.with_mac(guess), 1.0)
            reasons.append(ev.reason)
        self.assertEqual(reasons, [C.REASON_MAC_TOO_SHORT] * 3 + [C.REASON_VERIFY_LOCKED])
        self.assertGreater(ecu.locked_until_ms, 1.0)
        # locked even for a genuine frame until the back-off expires
        sender = SecOcSender(trunc_fv_bits=16, mac_bits=64, upper=0x1200, counter=0)
        locked = ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 1.5)
        self.assertTrue(locked.detail["verify_locked"])

    def test_lockout_expires_after_backoff(self):
        ecu, sender = _env(True)
        trunc = ecu.expected_full_fv & 0xFFFF
        bad = SecOcFrame(C.SENDER_FRAME_ID, C.FORGED_PAYLOAD, trunc, 16, 0, 16, sender="ATTACKER")
        for guess in range(4):
            ecu.receive(bad.with_mac(guess), 1.0)
        self.assertTrue(ecu.locked_until_ms > 0)
        ev = ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), ecu.locked_until_ms + 1.0)
        self.assertTrue(ev.detail["accepted"])
        self.assertEqual(ecu.verify_failures, 0)

    def test_short_truncated_fv_rejected(self):
        ecu, _ = _env(True)
        trunc = ecu.expected_full_fv & 0xFF
        mac = compute_mac(ecu.key, C.SENDER_FRAME_ID, C.SAFETY_PAYLOAD, trunc, 8, 64)
        f = SecOcFrame(C.SENDER_FRAME_ID, C.SAFETY_PAYLOAD, trunc, 8, mac, 64, sender="ECU-SENDER")
        ev = ecu.receive(f, 0.0)
        self.assertEqual(ev.reason, C.REASON_FV_TRUNC_TOO_SHORT)
        self.assertTrue(ev.blocked)

    def test_hardened_fails_closed_even_if_config_flag_forced(self):
        ecu, sender = _env(True)
        ecu.config.fail_open_on_fv_mismatch = True    # simulated direct memory corruption
        trunc = (ecu.expected_full_fv - 8) & 0xFFFF
        forged = SecOcFrame(C.SENDER_FRAME_ID, C.FORGED_UNLOCK_PAYLOAD, trunc, 16, 0x1234, 64,
                            sender="ATTACKER")
        ev = ecu.receive(forged, 1.0)
        self.assertFalse(ev.detail["accepted"])
        self.assertFalse(ev.detail["delivered_unauthenticated"])
        self.assertEqual(len(ecu.delivered), 0)

    def test_config_mutation_rejected_by_attestation(self):
        ecu, _ = _env(True)
        digest = ecu.config.digest()
        ev = ecu.mutate_config("fail_open_on_fv_mismatch", True, now_ms=1.0)
        self.assertTrue(ev.blocked)
        self.assertEqual(ev.reason, C.REASON_CONFIG_TAMPER)
        self.assertFalse(ecu.config.fail_open_on_fv_mismatch)
        self.assertEqual(ecu.config.digest(), digest)

    def test_fvm_sync_unauthenticated_rejected(self):
        ecu, sender = _env(True)
        sync = FvmSync(ecu.expected_full_fv + 128, seq=1, mac=0xDEAD, mac_bits=64, sender="ATTACKER-FVM")
        ev = ecu.receive_fvm_sync(sync, 1.0)
        self.assertEqual(ev.reason, C.REASON_FVM_SYNC_UNAUTH)
        self.assertFalse(ev.detail["applied"])
        # legitimate traffic continues
        self.assertTrue(ecu.receive(sender.next_frame(C.SAFETY_PAYLOAD), 2.0).detail["accepted"])

    def test_fvm_sync_valid_mac_accepted_and_rollback_or_jump_rejected(self):
        ecu, sender = _env(True)
        full = ecu.expected_full_fv
        mac = compute_fvm_mac(ecu.fvm_key, full, 1, 64)
        ok = ecu.receive_fvm_sync(FvmSync(full, seq=1, mac=mac, mac_bits=64), 1.0)
        self.assertTrue(ok.detail["applied"])
        self.assertEqual(ok.reason, C.REASON_FVM_SYNC_ACCEPTED)
        # replay of same seq rejected
        rep = ecu.receive_fvm_sync(FvmSync(full, seq=1, mac=mac, mac_bits=64), 2.0)
        self.assertEqual(rep.reason, C.REASON_FVM_SYNC_ROLLBACK)
        # valid MAC but upper + 2 (step bound 1) rejected as jump
        jump_full = full + (2 << 16)
        mac_j = compute_fvm_mac(ecu.fvm_key, jump_full, 2, 64)
        jump = ecu.receive_fvm_sync(FvmSync(jump_full, seq=2, mac=mac_j, mac_bits=64), 3.0)
        self.assertEqual(jump.reason, C.REASON_FVM_SYNC_JUMP)
        # valid MAC rollback rejected
        rb_full = full - 65536
        mac_r = compute_fvm_mac(ecu.fvm_key, rb_full, 3, 64)
        rb = ecu.receive_fvm_sync(FvmSync(rb_full, seq=3, mac=mac_r, mac_bits=64), 4.0)
        self.assertEqual(rb.reason, C.REASON_FVM_SYNC_ROLLBACK)


class TestCanErrorHandling(unittest.TestCase):
    def test_tec_and_bus_off_progression(self):
        ecu, _ = _env(False)
        self.assertFalse(ecu.config.auto_retransmit)     # WeepingCAN single-shot
        for i in range(1, 17):
            ev = ecu.transmit(now_ms=float(i), error_bit_position=3)
            self.assertEqual(ev.detail["tec_after"], 8 * i)
            self.assertTrue(ev.detail["frame_dropped_single_shot"])
        self.assertEqual(ecu.bus_state, "ERROR_PASSIVE")
        self.assertEqual(ev.detail["state_transition"], "ERROR_PASSIVE")
        for i in range(17, 33):
            ev = ecu.transmit(now_ms=float(i), error_bit_position=3)
        self.assertEqual(ecu.bus_off_count, 1)
        self.assertTrue(ev.detail["bus_off"])
        self.assertEqual(ev.triggered_vuln, C.VULN_CAN_WEEPING_BUSOFF)
        self.assertEqual(ecu.tec, 0)      # bus-off recovery resets TEC

    def test_successful_transmit_decrements_tec(self):
        ecu, _ = _env(False)
        ecu.transmit(now_ms=1.0, error_bit_position=1)
        ecu.transmit(now_ms=2.0, error_bit_position=1)
        self.assertEqual(ecu.tec, 16)
        ev = ecu.transmit(now_ms=3.0, error_bit_position=None)
        self.assertEqual(ev.detail["tec_after"], 15)
        self.assertEqual(ev.reason, C.REASON_CAN_TX_OK)

    def test_hardened_early_guard_prevents_bus_off(self):
        ecu, _ = _env(True)
        for i in range(1, 13):
            ev = ecu.transmit(now_ms=float(i), error_bit_position=i % 17)
        self.assertEqual(ev.reason, C.REASON_CAN_EARLY_GUARD)
        self.assertTrue(ev.detail["early_guard"])
        self.assertEqual(ecu.tec, 96)
        self.assertTrue(ecu.protected_silent)
        blocked = ecu.transmit(now_ms=20.0, error_bit_position=2)
        self.assertEqual(blocked.reason, C.REASON_CAN_PROTECTED_SILENT)
        self.assertEqual(ecu.bus_off_count, 0)
        self.assertEqual(ecu.tec, 96)
        rec = ecu.clear_bus_off_recovery(now_ms=30.0)
        self.assertEqual(rec.detail["state_transition"], "RECOVERED")
        self.assertFalse(ecu.protected_silent)
        self.assertEqual(ecu.tec, 0)

    def test_auto_retransmit_flag_in_detail(self):
        ecu, _ = _env(False, auto_retransmit=True)
        ev = ecu.transmit(now_ms=1.0, error_bit_position=4)
        self.assertTrue(ev.detail["auto_retransmit"])
        self.assertEqual(ev.detail["retransmissions"], 1)
        self.assertFalse(ev.detail["frame_dropped_single_shot"])


class TestDetectors(unittest.TestCase):
    def test_naive_detector_needs_consecutive_same_position(self):
        self.assertEqual(naive_consecutive_error_detector([3, 3, 3, 3, 3]), 5)
        self.assertIsNone(naive_consecutive_error_detector([3, 3, 4, 3, 3, 4, 3, 3, 4, 3]))

    def test_entropy_detector_catches_random_positions(self):
        self.assertEqual(entropy_error_position_detector([1, 5, 9, 12]), 4)
        self.assertIsNone(entropy_error_position_detector([2, 2, 2, 2, 2, 2, 2, 2]))
        # only 3 distinct in window of 8 → no alert
        self.assertIsNone(entropy_error_position_detector([1, 2, 3, 1, 2, 3, 1, 2]))

    def test_queue_sim_bounds_and_invalid_load(self):
        with self.assertRaises(ValueError):
            simulate_secoc_queue(0.0)
        with self.assertRaises(ValueError):
            simulate_secoc_queue(1.0)
        out = simulate_secoc_queue(0.90, hardened=False, duration_ms=200.0)
        self.assertEqual(out.safety_frames, 20)
        self.assertLessEqual(out.deadline_misses, 20)


if __name__ == "__main__":
    unittest.main()
