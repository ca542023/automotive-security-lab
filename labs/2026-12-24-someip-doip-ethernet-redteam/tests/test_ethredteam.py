"""Unit tests for SOME/IP, SOME/IP-SD, and DoIP stateful red-teaming simulator."""

from __future__ import annotations

import unittest

from ethredteam.constants import (
    ALL_VULNS,
    DOIP_DIAG_MESSAGE,
    DOIP_MAX_PAYLOAD_BYTES,
    DOIP_NACK_MESSAGE_TOO_LARGE,
    DOIP_RA_MISSING_AUTH,
    DOIP_RA_SA_ALREADY_REGISTERED,
    DOIP_RA_SUCCESS,
    DOIP_ROUTING_ACT_REQ,
    SD_ENTRY_OFFER_SERVICE,
    SD_ENTRY_SUBSCRIBE_EVENTGROUP,
    SOMEIP_DEFAULT_MAX_RELIABLE_BYTES,
    SOMEIP_ECU_MEM_BUDGET_BYTES,
    SOMEIP_MIN_LENGTH_FIELD,
    VULN_DOIP_HEADER_MEM_EXHAUST,
    VULN_DOIP_SESSION_INTERRUPTION,
    VULN_DOIP_SOCKET_EXHAUSTION,
    VULN_SOMEIP_SD_SPOOF_HIJACK,
    VULN_SOMEIP_SD_SUBSCRIBE_FLOOD,
    VULN_SOMEIP_TCP_LENGTH_OOM,
)
from ethredteam.detector import detect_events
from ethredteam.fuzzer import run_random_fuzzer, run_stateful_fuzzer
from ethredteam.protocols import DoipMessage, SdEntry, SomeipHeader
from ethredteam.targets import DoipNode, SomeipEndpoint


class TestProtocols(unittest.TestCase):
    def test_someip_header_roundtrip(self) -> None:
        h = SomeipHeader(service_id=0x1234, method_id=0x0042, declared_length=16, client_id=0x0007, session_id=0x0099)
        encoded = h.encode()
        self.assertEqual(len(encoded), 16)
        self.assertEqual(SomeipHeader.decode(encoded), h)

    def test_someip_short_header_rejected(self) -> None:
        with self.assertRaises(ValueError):
            SomeipHeader.decode(b"\x00" * 10)

    def test_doip_header_roundtrip(self) -> None:
        m = DoipMessage(payload_type=DOIP_ROUTING_ACT_REQ, declared_length=7)
        enc = m.encode_header()
        self.assertEqual(len(enc), 8)
        ver, inv, ptype, length = DoipMessage.decode_header(enc)
        self.assertEqual((ver, inv, ptype, length), (0x02, 0xFD, DOIP_ROUTING_ACT_REQ, 7))


class TestSomeipControls(unittest.TestCase):
    def test_cve_2026_91141_oom_on_vulnerable(self) -> None:
        ep = SomeipEndpoint(hardened=False)
        hdr = SomeipHeader(0x1234, 0x0001, declared_length=SOMEIP_ECU_MEM_BUDGET_BYTES + 100 + SOMEIP_MIN_LENGTH_FIELD)
        ev = ep.receive_tcp_frame(hdr, actual_payload_bytes=0, peer_ip="10.0.9.10")
        self.assertEqual(ev.triggered_vuln, VULN_SOMEIP_TCP_LENGTH_OOM)
        self.assertTrue(ep.crashed)

    def test_cve_2026_91141_blocked_on_hardened(self) -> None:
        ep = SomeipEndpoint(hardened=True)
        hdr = SomeipHeader(0x1234, 0x0001, declared_length=SOMEIP_DEFAULT_MAX_RELIABLE_BYTES + 1 + SOMEIP_MIN_LENGTH_FIELD)
        ev = ep.receive_tcp_frame(hdr, actual_payload_bytes=0, peer_ip="10.0.9.10")
        self.assertTrue(ev.blocked)
        self.assertFalse(ep.crashed)
        self.assertEqual(ep.allocated_bytes, 0)

    def test_incremental_alloc_does_not_prealloc_on_hardened(self) -> None:
        ep = SomeipEndpoint(hardened=True)
        hdr = SomeipHeader(0x1234, 0x0001, declared_length=1024 + SOMEIP_MIN_LENGTH_FIELD)
        ev = ep.receive_tcp_frame(hdr, actual_payload_bytes=16, peer_ip="10.0.0.2")
        self.assertFalse(ev.blocked)
        self.assertEqual(ep.allocated_bytes, 16)

    def test_sd_spoof_hijack_and_defense(self) -> None:
        vuln = SomeipEndpoint(hardened=False)
        ev_v = vuln.receive_sd_entry(SdEntry(SD_ENTRY_OFFER_SERVICE, 0x1234, 0x0001, 10, "10.0.9.20", authenticated=False))
        self.assertEqual(ev_v.triggered_vuln, VULN_SOMEIP_SD_SPOOF_HIJACK)

        hard = SomeipEndpoint(hardened=True)
        ev_h = hard.receive_sd_entry(SdEntry(SD_ENTRY_OFFER_SERVICE, 0x1234, 0x0001, 10, "10.0.9.20", authenticated=False))
        self.assertTrue(ev_h.blocked)
        self.assertEqual(hard.service_registry[(0x1234, 0x0001)][0], "10.0.0.2")

    def test_sd_subscribe_flood_and_quota(self) -> None:
        vuln = SomeipEndpoint(hardened=False)
        hit = False
        for eg in range(1, 10):
            ev = vuln.receive_sd_entry(SdEntry(SD_ENTRY_SUBSCRIBE_EVENTGROUP, 0x1234, 0x0001, 10, "10.0.9.30", eventgroup_id=eg))
            if ev.triggered_vuln == VULN_SOMEIP_SD_SUBSCRIBE_FLOOD:
                hit = True
        self.assertTrue(hit)

        hard = SomeipEndpoint(hardened=True)
        blocked_count = 0
        for eg in range(1, 12):
            ev = hard.receive_sd_entry(SdEntry(SD_ENTRY_SUBSCRIBE_EVENTGROUP, 0x1234, 0x0001, 10, "10.0.9.30", eventgroup_id=eg))
            if ev.blocked:
                blocked_count += 1
        self.assertEqual(blocked_count, 3)


class TestDoipControls(unittest.TestCase):
    def test_doip_header_mem_exhaust_and_nack(self) -> None:
        msg = DoipMessage(DOIP_DIAG_MESSAGE, declared_length=DOIP_MAX_PAYLOAD_BYTES + 1, actual_payload=b"x")
        vuln = DoipNode(hardened=False)
        ev_v = vuln.receive(msg)
        self.assertEqual(ev_v.triggered_vuln, VULN_DOIP_HEADER_MEM_EXHAUST)
        self.assertTrue(vuln.crashed)

        hard = DoipNode(hardened=True)
        ev_h = hard.receive(msg)
        self.assertTrue(ev_h.blocked)
        self.assertEqual(ev_h.response_code, DOIP_NACK_MESSAGE_TOO_LARGE)
        self.assertFalse(hard.crashed)

    def test_doip_session_interruption_and_alive_check(self) -> None:
        msg = DoipMessage(DOIP_ROUTING_ACT_REQ, declared_length=7, source_ip="10.0.9.40", source_addr=0x0E00)
        vuln = DoipNode(hardened=False)
        ev_v = vuln.receive(msg)
        self.assertEqual(ev_v.triggered_vuln, VULN_DOIP_SESSION_INTERRUPTION)

        hard = DoipNode(hardened=True)
        ev_h = hard.receive(msg)
        self.assertTrue(ev_h.blocked)
        self.assertEqual(ev_h.response_code, DOIP_RA_SA_ALREADY_REGISTERED)
        self.assertIn("10.0.0.100", hard.active_sockets)

    def test_doip_socket_exhaustion_and_auth_gate(self) -> None:
        vuln = DoipNode(hardened=False)
        hit = False
        for i in range(1, 5):
            ev = vuln.receive(DoipMessage(DOIP_ROUTING_ACT_REQ, 7, source_ip=f"10.0.9.5{i}", source_addr=0x0E80 + i))
            if ev.triggered_vuln == VULN_DOIP_SOCKET_EXHAUSTION:
                hit = True
        self.assertTrue(hit)

        hard = DoipNode(hardened=True)
        ev_u = hard.receive(DoipMessage(DOIP_ROUTING_ACT_REQ, 7, source_ip="10.0.9.51", source_addr=0x0E81, authenticated=False))
        self.assertEqual(ev_u.response_code, DOIP_RA_MISSING_AUTH)
        ev_a = hard.receive(DoipMessage(DOIP_ROUTING_ACT_REQ, 7, source_ip="10.0.9.51", source_addr=0x0E81, authenticated=True))
        self.assertEqual(ev_a.response_code, DOIP_RA_SUCCESS)


class TestFuzzersAndDetector(unittest.TestCase):
    def test_stateful_beats_random(self) -> None:
        res_s = run_stateful_fuzzer(SomeipEndpoint(hardened=False), DoipNode(hardened=False))
        self.assertEqual(set(res_s.vulns_found.keys()), set(ALL_VULNS))
        self.assertLessEqual(res_s.probes_sent, 20)

        res_r = run_random_fuzzer(SomeipEndpoint(hardened=False), DoipNode(hardened=False), budget=600, seed=0)
        self.assertLess(len(res_r.vulns_found), len(ALL_VULNS))

    def test_hardened_blocks_all_stateful_probes(self) -> None:
        res_h = run_stateful_fuzzer(SomeipEndpoint(hardened=True), DoipNode(hardened=True))
        self.assertEqual(len(res_h.vulns_found), 0)

    def test_detector_flags_attack_trace_and_clean_on_empty(self) -> None:
        self.assertEqual(detect_events([]), [])
        res_s = run_stateful_fuzzer(SomeipEndpoint(hardened=False), DoipNode(hardened=False))
        alerts = detect_events(res_s.events)
        rule_ids = {a.rule_id for a in alerts}
        self.assertIn("SOMEIP_OVERSIZED_RELIABLE_HEADER", rule_ids)
        self.assertIn("SOMEIP_OOM_CRASH", rule_ids)
        self.assertIn("SOMEIP_SD_UNAUTH_OFFER_SPOOF", rule_ids)
        self.assertIn("DOIP_OVERSIZED_PAYLOAD_HEADER", rule_ids)
        self.assertIn("DOIP_SESSION_INTERRUPTION", rule_ids)
        self.assertIn("DOIP_SOCKET_EXHAUSTION", rule_ids)


if __name__ == "__main__":
    unittest.main()
