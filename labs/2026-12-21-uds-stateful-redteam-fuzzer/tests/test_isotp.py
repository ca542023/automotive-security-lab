"""Unit tests for ISO-TP framing and length-desync modeling."""

import unittest

from udsredteam import (
    IsoTpFrame,
    encode_isotp_first_frame,
    encode_isotp_single_frame,
    parse_isotp_header,
)
from udsredteam.constants import ISOTP_FF, ISOTP_SF


class TestIsoTp(unittest.TestCase):
    def test_single_frame_roundtrip(self) -> None:
        raw = encode_isotp_single_frame(b"\x22\xf1\x90")
        pci, length, data = parse_isotp_header(raw)
        self.assertEqual(pci, ISOTP_SF)
        self.assertEqual(length, 3)
        self.assertEqual(data, b"\x22\xf1\x90")

    def test_single_frame_too_long_raises(self) -> None:
        with self.assertRaises(ValueError):
            encode_isotp_single_frame(b"12345678")

    def test_first_frame_roundtrip(self) -> None:
        raw = encode_isotp_first_frame(100, b"\x38\x01\x00\x05\x41\x42")
        pci, length, data = parse_isotp_header(raw)
        self.assertEqual(pci, ISOTP_FF)
        self.assertEqual(length, 100)
        self.assertEqual(len(data), 6)

    def test_first_frame_bounds(self) -> None:
        with self.assertRaises(ValueError):
            encode_isotp_first_frame(4096, b"\x00")
        with self.assertRaises(ValueError):
            encode_isotp_first_frame(10, b"1234567")

    def test_desync_property(self) -> None:
        ok = IsoTpFrame(declared_length=3, payload=b"\x22\xf1\x90")
        bad = IsoTpFrame(declared_length=7, payload=b"\x22\xf1\x90")
        self.assertFalse(ok.is_desynced)
        self.assertTrue(bad.is_desynced)

    def test_empty_raw_raises(self) -> None:
        with self.assertRaises(ValueError):
            parse_isotp_header(b"")


if __name__ == "__main__":
    unittest.main()
