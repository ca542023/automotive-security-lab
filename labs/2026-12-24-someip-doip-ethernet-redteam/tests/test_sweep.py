"""Parameter-sweep tests for the Automotive Ethernet guardrail (added 2026-12-26)."""

from __future__ import annotations

import unittest

from ethredteam.sweep import (
    default_summary,
    sweep_doip_payload_cap,
    sweep_doip_socket_pool,
    sweep_mem_budget,
    sweep_reliable_cap,
    sweep_subscription_quota,
)


class TestDoipSocketPoolSweep(unittest.TestCase):
    def test_vulnerable_exhaustion_scales_with_pool_size(self) -> None:
        rows = {(r.max_sockets, r.reserved_admin): r for r in sweep_doip_socket_pool()}
        for ms in (2, 4, 8, 16):
            self.assertEqual(rows[(ms, 0)].vuln_probe_to_exhaust, ms - 1)

    def test_reserved_admin_slots_shrink_attacker_footprint(self) -> None:
        rows = {(r.max_sockets, r.reserved_admin): r for r in sweep_doip_socket_pool()}
        for ms in (4, 8, 16):
            base = rows[(ms, 0)].hardened_attacker_accepted
            self.assertEqual(rows[(ms, 1)].hardened_attacker_accepted, base - 1)
            self.assertEqual(rows[(ms, 2)].hardened_attacker_accepted, base - 2)
        # default guardrail: 4 sockets, 1 reserved -> attacker gets 2 of 3 usable slots
        d = rows[(4, 1)]
        self.assertEqual(d.hardened_attacker_accepted, 2)
        self.assertEqual(d.hardened_attacker_blocked, 18)
        self.assertEqual(d.hardened_active_sockets, 3)
        self.assertFalse(d.hardened_vuln_triggered)

    def test_small_pool_with_two_reserved_blocks_every_attacker(self) -> None:
        rows = {(r.max_sockets, r.reserved_admin): r for r in sweep_doip_socket_pool()}
        self.assertEqual(rows[(2, 2)].hardened_attacker_accepted, 0)
        self.assertEqual(rows[(2, 2)].hardened_attacker_blocked, 20)


class TestSubscriptionQuotaSweep(unittest.TestCase):
    def test_vulnerable_flood_point_tracks_per_peer_quota(self) -> None:
        rows = {(r.per_peer, r.total): r for r in sweep_subscription_quota()}
        self.assertEqual(rows[(2, 16)].vuln_flood_triggered_at, 3)   # quota+1
        self.assertEqual(rows[(4, 16)].vuln_flood_triggered_at, 5)
        self.assertEqual(rows[(8, 32)].vuln_flood_triggered_at, 9)

    def test_hardened_accepts_bounded_by_min_of_peer_and_total(self) -> None:
        rows = {(r.per_peer, r.total): r for r in sweep_subscription_quota()}
        self.assertEqual(rows[(2, 8)].hardened_accepted, 8)    # total cap
        self.assertEqual(rows[(4, 8)].hardened_accepted, 8)    # total cap
        self.assertEqual(rows[(4, 16)].hardened_accepted, 16)  # per-peer cap (4*4)
        self.assertEqual(rows[(8, 32)].hardened_accepted, 32)  # 4*8
        for r in rows.values():
            self.assertEqual(r.hardened_accepted + r.hardened_rejected, r.peers * r.eventgroups_per_peer)


class TestReliableCapAndMemBudgetSweep(unittest.TestCase):
    def test_reliable_cap_boundary(self) -> None:
        rows = sweep_reliable_cap(max_reliable=(10,), declared=(1, 4, 10, 100))
        by_decl = {r.declared_mib: r for r in rows}
        self.assertFalse(by_decl[10.0].hardened_blocked)   # at the cap: allowed
        self.assertTrue(by_decl[10.0].hardened_allocated_bytes == 16)  # incremental, never 10 MiB
        self.assertTrue(by_decl[100.0].hardened_blocked)
        self.assertFalse(by_decl[10.0].vuln_crashed)       # below 1.5 GiB budget
        self.assertEqual(by_decl[100.0].vuln_allocated_bytes, 100 * 1024 * 1024)

    def test_mem_budget_crossover_matrix(self) -> None:
        rows = sweep_mem_budget()
        self.assertEqual(len(rows), 16)
        for r in rows:
            self.assertEqual(r.vuln_crashed, r.declared_mib * 1024 * 1024 > r.mem_budget_mib * 1024 * 1024)
            self.assertTrue(r.hardened_blocked)  # hardened always blocks >10 MiB regardless of budget
        c = {(r.mem_budget_mib, r.declared_mib): r for r in rows}
        self.assertFalse(c[(1024.0, 512.0)].vuln_crashed)
        self.assertTrue(c[(1024.0, 2048.0)].vuln_crashed)

    def test_doip_payload_cap_boundary(self) -> None:
        rows = sweep_doip_payload_cap(caps=(5,), declared=(1, 5, 8))
        by_decl = {r.declared_mib: r for r in rows}
        self.assertFalse(by_decl[1.0].hardened_blocked)
        self.assertTrue(by_decl[5.0].hardened_blocked)  # 5 MiB + 1 byte over cap
        self.assertTrue(by_decl[8.0].hardened_blocked)
        self.assertFalse(by_decl[8.0].hardened_crashed)
        self.assertTrue(by_decl[5.0].vuln_crashed)

    def test_summary_shape(self) -> None:
        s = default_summary()
        self.assertEqual(s["doip_socket_rows"], 12)
        self.assertEqual(s["sub_quota_rows"], 9)
        self.assertEqual(s["reliable_cap_rows"], 16)
        self.assertEqual(s["mem_budget_rows"], 16)
        self.assertEqual(s["doip_payload_rows"], 9)


if __name__ == "__main__":
    unittest.main()
