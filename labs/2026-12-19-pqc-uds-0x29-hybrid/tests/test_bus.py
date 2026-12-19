import math
import unittest

from pqcuds import constants as C
from pqcuds.bus import (
    CAN_FD_2M,
    CLASSIC_CAN_500K,
    DOIP_100M,
    EcuBufferOverflow,
    EcuReassembler,
    Frame,
    IsotpPayloadTooLarge,
    IsotpSequenceError,
    IsotpTruncatedError,
    canfd_frame_bits,
    classic_frame_bits,
    doip_message,
    doip_unwrap,
    fd_dlc_bytes,
    frame_duration_ms,
    isotp_decode,
    isotp_encode,
    plan_transport,
)


class TestFrameTiming(unittest.TestCase):
    def test_fd_dlc_table(self):
        self.assertEqual(fd_dlc_bytes(1), 1)
        self.assertEqual(fd_dlc_bytes(8), 8)
        self.assertEqual(fd_dlc_bytes(9), 12)
        self.assertEqual(fd_dlc_bytes(58), 64)
        self.assertEqual(fd_dlc_bytes(64), 64)

    def test_fd_dlc_overflow(self):
        with self.assertRaises(ValueError):
            fd_dlc_bytes(65)

    def test_classic_frame_bits_8_bytes(self):
        self.assertEqual(classic_frame_bits(8), math.ceil((47 + 64) * 1.1))

    def test_classic_frame_time_8_bytes(self):
        t = frame_duration_ms(CLASSIC_CAN_500K, 8)
        self.assertAlmostEqual(t, classic_frame_bits(8) / 500_000 * 1000, places=9)
        self.assertGreater(t, 0.2)
        self.assertLess(t, 0.3)

    def test_canfd_faster_than_classic_for_64_bytes(self):
        fd = frame_duration_ms(CAN_FD_2M, 64)
        classic = frame_duration_ms(CLASSIC_CAN_500K, 8) * 8
        self.assertLess(fd, classic)

    def test_canfd_5m_faster_than_2m(self):
        self.assertLess(
            frame_duration_ms(C.CAN_FD_5M, 64),
            frame_duration_ms(CAN_FD_2M, 64),
        )

    def test_canfd_small_frame_time(self):
        t = frame_duration_ms(CAN_FD_2M, 8)
        self.assertGreater(t, 0.08)
        self.assertLess(t, 0.2)

    def test_doip_time_sub_ms(self):
        msg = doip_message(bytes(4200))
        self.assertLess(msg.duration_ms, 1.0)
        self.assertGreater(msg.duration_ms, 0.1)

    def test_canfd_bits_formula(self):
        bits_ms = canfd_frame_bits(64, 500_000, 2_000_000)
        expected = (29 / 500_000 + math.ceil((512 + 26) * 1.1) / 2_000_000) * 1000
        self.assertAlmostEqual(bits_ms, expected, places=9)


class TestIsotpClassic(unittest.TestCase):
    def test_single_frame_boundary_7(self):
        frames = isotp_encode(b"\x01" * 7, CLASSIC_CAN_500K)
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0].kind, "sf")
        self.assertEqual(isotp_decode(frames, CLASSIC_CAN_500K), b"\x01" * 7)

    def test_multi_frame_starts_at_8(self):
        frames = isotp_encode(b"\x02" * 8, CLASSIC_CAN_500K)
        self.assertEqual(frames[0].kind, "ff")
        self.assertEqual(frames[1].kind, "fc")
        self.assertEqual([f.kind for f in frames].count("cf"), 1)
        self.assertEqual(isotp_decode(frames, CLASSIC_CAN_500K), b"\x02" * 8)

    def test_roundtrip_442_bytes(self):
        payload = bytes(range(256)) + bytes(186)
        frames = isotp_encode(payload, CLASSIC_CAN_500K)
        self.assertEqual(isotp_decode(frames, CLASSIC_CAN_500K), payload)

    def test_roundtrip_4095_bytes(self):
        payload = bytes((i * 7) % 256 for i in range(4095))
        frames = isotp_encode(payload, CLASSIC_CAN_500K)
        self.assertEqual(isotp_decode(frames, CLASSIC_CAN_500K), payload)
        tx = [f for f in frames if f.kind != "fc"]
        self.assertEqual(len(tx), 1 + math.ceil((4095 - 6) / 7))

    def test_payload_too_large_4096(self):
        with self.assertRaises(IsotpPayloadTooLarge):
            isotp_encode(bytes(4096), CLASSIC_CAN_500K)

    def test_ml_dsa_44_signature_frame_count(self):
        plan = plan_transport(2420, CLASSIC_CAN_500K)
        self.assertTrue(plan.fits_transport)
        self.assertEqual(plan.frames_tx, 1 + math.ceil((2420 - 6) / 7))  # 346
        self.assertEqual(plan.frames_fc, 1)
        self.assertEqual(plan.frames_total, 347)

    def test_hybrid_cert_does_not_fit_classic(self):
        plan = plan_transport(C.pqc_cert_bytes("ML-DSA-44"), CLASSIC_CAN_500K)
        self.assertFalse(plan.fits_transport)
        self.assertEqual(plan.frames_total, 0)

    def test_sequence_error_detected(self):
        frames = isotp_encode(bytes(20), CLASSIC_CAN_500K)
        cfs = [f for f in frames if f.kind == "cf"]
        bad = Frame("cf", bytes([0x20 | 9]) + cfs[0].data[1:], 8, cfs[0].duration_ms)
        frames2 = [f if f.kind != "cf" or f is not cfs[0] else bad for f in frames]
        with self.assertRaises(IsotpSequenceError):
            isotp_decode(frames2, CLASSIC_CAN_500K)

    def test_truncated_detected(self):
        frames = isotp_encode(bytes(30), CLASSIC_CAN_500K)
        with self.assertRaises(IsotpTruncatedError):
            isotp_decode(frames[:-1], CLASSIC_CAN_500K)

    def test_last_frame_dlc_padded(self):
        frames = isotp_encode(b"\x00" * 8, CLASSIC_CAN_500K)
        self.assertTrue(all(f.dlc_bytes == 8 for f in frames))


class TestIsotpCanFd(unittest.TestCase):
    def test_single_frame_boundary_62(self):
        frames = isotp_encode(b"\x03" * 62, CAN_FD_2M)
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0].kind, "sf")
        self.assertEqual(isotp_decode(frames, CAN_FD_2M), b"\x03" * 62)

    def test_multi_frame_starts_at_63(self):
        frames = isotp_encode(b"\x04" * 63, CAN_FD_2M)
        self.assertEqual(frames[0].kind, "ff")
        self.assertEqual(isotp_decode(frames, CAN_FD_2M), b"\x04" * 63)

    def test_roundtrip_4169(self):
        payload = bytes((i * 13) % 256 for i in range(4169))
        frames = isotp_encode(payload, CAN_FD_2M)
        self.assertEqual(isotp_decode(frames, CAN_FD_2M), payload)

    def test_ml_dsa_44_signature_frames_canfd(self):
        plan = plan_transport(2420, CAN_FD_2M)
        self.assertEqual(plan.frames_tx, 1 + math.ceil((2420 - 58) / 63))  # 39
        self.assertEqual(plan.frames_total, 40)

    def test_hybrid_cert_44_frames_canfd(self):
        plan = plan_transport(C.pqc_cert_bytes("ML-DSA-44"), CAN_FD_2M)
        self.assertTrue(plan.fits_transport)
        self.assertEqual(plan.frames_tx, 1 + math.ceil((4169 - 58) / 63))
        self.assertEqual(plan.frames_total, plan.frames_tx + 1)

    def test_extended_length_over_4095(self):
        payload = bytes(5000)
        frames = isotp_encode(payload, CAN_FD_2M)
        self.assertEqual(frames[0].data[0], 0x10)
        self.assertEqual(frames[0].data[1], 0x00)
        self.assertEqual(int.from_bytes(frames[0].data[2:6], "big"), 5000)
        self.assertEqual(isotp_decode(frames, CAN_FD_2M), payload)

    def test_last_cf_uses_smaller_dlc(self):
        # 63 B payload after FF: 5 remaining bytes → 1 PCI + 5 = 6 B → DLC 6
        frames = isotp_encode(bytes(63), CAN_FD_2M)
        cfs = [f for f in frames if f.kind == "cf"]
        self.assertEqual(cfs[-1].dlc_bytes, 6)


class TestDoip(unittest.TestCase):
    def test_wrap_unwrap(self):
        payload = b"\x29\x01" + bytes(4200)
        f = doip_message(payload)
        self.assertEqual(doip_unwrap(f), payload)

    def test_segments_almost_3_for_4174(self):
        plan = plan_transport(4174, DOIP_100M)
        self.assertEqual(plan.frames_total, math.ceil((8 + 4174) / 1460))
        self.assertEqual(plan.frames_total, 3)

    def test_doip_wire_ms_small(self):
        plan = plan_transport(4174, DOIP_100M)
        self.assertLess(plan.wire_ms, 1.0)

    def test_bad_magic(self):
        f = Frame("doip", b"\x00\x00\x80\x01" + (0).to_bytes(4, "big"), 8, 0.0)
        with self.assertRaises(Exception):
            doip_unwrap(f)


class TestPlanAndReassembler(unittest.TestCase):
    def test_background_load_derates(self):
        p0 = plan_transport(2420, CAN_FD_2M, background_load=0.0)
        p3 = plan_transport(2420, CAN_FD_2M, background_load=0.3)
        self.assertAlmostEqual(p3.with_background_ms, p0.wire_ms / 0.7, places=6)

    def test_plan_matches_encoded_frames(self):
        payload = bytes(500)
        frames = isotp_encode(payload, CAN_FD_2M)
        plan = plan_transport(500, CAN_FD_2M)
        self.assertEqual(plan.frames_total, len(frames))
        self.assertAlmostEqual(plan.wire_ms, sum(f.duration_ms for f in frames), places=9)

    def test_reassembler_strict_overflow_raises(self):
        payload = bytes(4095)
        frames = isotp_encode(payload, CLASSIC_CAN_500K)
        r = EcuReassembler(CLASSIC_CAN_500K, buffer_bytes=2048, strict=True)
        with self.assertRaises(EcuBufferOverflow):
            r.accept(frames)
        self.assertEqual(r.last_overflow, (4095, 2048))

    def test_reassembler_lenient_truncates(self):
        payload = bytes(range(256)) * 16  # 4096 → valid classic? 4096 > limit; use 4095
        payload = payload[:4095]
        frames = isotp_encode(payload, CLASSIC_CAN_500K)
        r = EcuReassembler(CLASSIC_CAN_500K, buffer_bytes=2048, strict=False)
        out = r.accept(frames)
        self.assertEqual(len(out), 2048)
        self.assertEqual(out, payload[:2048])

    def test_reassembler_normal_single_frame(self):
        frames = isotp_encode(b"\x69\x01\x11", CAN_FD_2M)
        r = EcuReassembler(CAN_FD_2M, buffer_bytes=64, strict=True)
        self.assertEqual(r.accept(frames), b"\x69\x01\x11")


if __name__ == "__main__":
    unittest.main()
