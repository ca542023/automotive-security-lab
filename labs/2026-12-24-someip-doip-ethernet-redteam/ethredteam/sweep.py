"""Parameter sweeps for the Automotive Ethernet (SOME/IP + DoIP) red-team guardrails.

Added 2026-12-26 as the Track 3 refinement for the day: the original lab fixes one set of
guardrail parameters (4 DoIP TCP_Data sockets, 1 reserved admin slot, 8 subscriptions per
peer, 32 total, 10 MiB SOME/IP reliable cap, 5 MiB DoIP payload cap).  This module sweeps
those bounds to show where the guardrail boundary actually sits and whether it trades off
against legitimate diagnostics.
"""

from __future__ import annotations

from dataclasses import dataclass

from .constants import (
    DOIP_DIAG_MESSAGE,
    DOIP_MAX_TCP_DATA_SOCKETS,
    DOIP_RA_NO_FREE_SOCKET,
    DOIP_RA_SUCCESS,
    DOIP_ROUTING_ACT_REQ,
    DOIP_RESERVED_ADMIN_SLOTS,
    SD_ENTRY_SUBSCRIBE_EVENTGROUP,
    SOMEIP_DEFAULT_MAX_RELIABLE_BYTES,
    SOMEIP_ECU_MEM_BUDGET_BYTES,
    SOMEIP_MIN_LENGTH_FIELD,
    VULN_DOIP_HEADER_MEM_EXHAUST,
    VULN_DOIP_SOCKET_EXHAUSTION,
    VULN_SOMEIP_SD_SUBSCRIBE_FLOOD,
    VULN_SOMEIP_TCP_LENGTH_OOM,
)
from .protocols import DoipMessage, SdEntry, SomeipHeader
from .targets import DoipNode, SomeipEndpoint

MIB = 1024 * 1024


@dataclass(frozen=True)
class DoipSocketRow:
    max_sockets: int
    reserved_admin: int
    vuln_probe_to_exhaust: int | None
    hardened_attacker_accepted: int
    hardened_attacker_blocked: int
    hardened_active_sockets: int
    hardened_vuln_triggered: bool


def _vuln_doip_exhaustion_probe(max_sockets: int, max_probes: int = 64) -> int | None:
    node = DoipNode(hardened=False, max_sockets=max_sockets)
    for i in range(1, max_probes + 1):
        ev = node.receive(
            DoipMessage(
                payload_type=DOIP_ROUTING_ACT_REQ, declared_length=7,
                actual_payload=b"\x0e\x80\x00\x00\x00\x00\x00",
                source_ip=f"10.0.9.{i}", source_addr=0x0E80 + i, authenticated=True,
            )
        )
        if ev.triggered_vuln == VULN_DOIP_SOCKET_EXHAUSTION:
            return i
    return None


def sweep_doip_socket_pool(
    max_sockets=(2, 4, 8, 16),
    reserved_admin=(0, 1, 2),
    attacker_probes: int = 20,
) -> list[DoipSocketRow]:
    rows: list[DoipSocketRow] = []
    for ms in max_sockets:
        for rs in reserved_admin:
            if rs > ms:
                continue
            vuln_probe = _vuln_doip_exhaustion_probe(ms)
            node = DoipNode(hardened=True, max_sockets=ms, reserved_admin_slots=rs)
            accepted = 0
            blocked = 0
            triggered = False
            for i in range(1, attacker_probes + 1):
                ev = node.receive(
                    DoipMessage(
                        payload_type=DOIP_ROUTING_ACT_REQ, declared_length=7,
                        actual_payload=b"\x0e\x80\x00\x00\x00\x00\x00",
                        source_ip=f"10.0.9.{i}", source_addr=0x0E80 + i, authenticated=True,
                    )
                )
                if ev.response_code == DOIP_RA_SUCCESS:
                    accepted += 1
                if ev.response_code == DOIP_RA_NO_FREE_SOCKET:
                    blocked += 1
                if ev.triggered_vuln is not None:
                    triggered = True
            rows.append(
                DoipSocketRow(
                    max_sockets=ms, reserved_admin=rs,
                    vuln_probe_to_exhaust=vuln_probe,
                    hardened_attacker_accepted=accepted,
                    hardened_attacker_blocked=blocked,
                    hardened_active_sockets=len(node.active_sockets),
                    hardened_vuln_triggered=triggered,
                )
            )
    return rows


@dataclass(frozen=True)
class SubscriptionQuotaRow:
    per_peer: int
    total: int
    peers: int
    eventgroups_per_peer: int
    vuln_flood_triggered_at: int | None
    hardened_accepted: int
    hardened_rejected: int


def sweep_subscription_quota(
    per_peer=(2, 4, 8),
    total=(8, 16, 32),
    peers: int = 4,
    eventgroups_per_peer: int = 10,
) -> list[SubscriptionQuotaRow]:
    rows: list[SubscriptionQuotaRow] = []
    for pp in per_peer:
        for tot in total:
            vuln = SomeipEndpoint(hardened=False, max_subs_per_peer=pp, max_total_subs=tot)
            v_at: int | None = None
            idx = 0
            for p in range(peers):
                for eg in range(1, eventgroups_per_peer + 1):
                    idx += 1
                    ev = vuln.receive_sd_entry(
                        SdEntry(
                            SD_ENTRY_SUBSCRIBE_EVENTGROUP, 0x1234, 0x0001, 10,
                            f"10.0.9.{30 + p}", eventgroup_id=eg,
                        )
                    )
                    if ev.triggered_vuln == VULN_SOMEIP_SD_SUBSCRIBE_FLOOD and v_at is None:
                        v_at = idx
            hard = SomeipEndpoint(hardened=True, max_subs_per_peer=pp, max_total_subs=tot)
            accepted = 0
            rejected = 0
            for p in range(peers):
                for eg in range(1, eventgroups_per_peer + 1):
                    ev = hard.receive_sd_entry(
                        SdEntry(
                            SD_ENTRY_SUBSCRIBE_EVENTGROUP, 0x1234, 0x0001, 10,
                            f"10.0.9.{30 + p}", eventgroup_id=eg,
                        )
                    )
                    if ev.blocked:
                        rejected += 1
                    else:
                        accepted += 1
            rows.append(
                SubscriptionQuotaRow(
                    per_peer=pp, total=tot, peers=peers,
                    eventgroups_per_peer=eventgroups_per_peer,
                    vuln_flood_triggered_at=v_at,
                    hardened_accepted=accepted, hardened_rejected=rejected,
                )
            )
    return rows


@dataclass(frozen=True)
class ReliableCapRow:
    declared_mib: float
    max_reliable_mib: float
    hardened_blocked: bool
    hardened_allocated_bytes: int
    vuln_allocated_bytes: int
    vuln_crashed: bool


def sweep_reliable_cap(
    max_reliable=(1, 5, 10, 50),
    declared=(1, 4, 10, 100),
    actual_bytes: int = 16,
) -> list[ReliableCapRow]:
    rows: list[ReliableCapRow] = []
    for cap_mib in max_reliable:
        for dec_mib in declared:
            payload_declared = int(dec_mib * MIB)
            header = SomeipHeader(0x1234, 0x0001, declared_length=payload_declared + SOMEIP_MIN_LENGTH_FIELD)
            hard = SomeipEndpoint(hardened=True, max_reliable_bytes=int(cap_mib * MIB))
            ev_h = hard.receive_tcp_frame(header, actual_payload_bytes=actual_bytes, peer_ip="10.0.9.10")
            vuln = SomeipEndpoint(hardened=False)
            ev_v = vuln.receive_tcp_frame(header, actual_payload_bytes=actual_bytes, peer_ip="10.0.9.10")
            rows.append(
                ReliableCapRow(
                    declared_mib=float(dec_mib), max_reliable_mib=float(cap_mib),
                    hardened_blocked=ev_h.blocked,
                    hardened_allocated_bytes=hard.allocated_bytes,
                    vuln_allocated_bytes=vuln.allocated_bytes,
                    vuln_crashed=(ev_v.triggered_vuln == VULN_SOMEIP_TCP_LENGTH_OOM),
                )
            )
    return rows


@dataclass(frozen=True)
class MemBudgetRow:
    declared_mib: float
    mem_budget_mib: float
    vuln_crashed: bool
    hardened_blocked: bool


def sweep_mem_budget(
    budgets=(64, 256, 1024, 1536),
    declared=(16, 128, 512, 2048),
) -> list[MemBudgetRow]:
    rows: list[MemBudgetRow] = []
    for b in budgets:
        for d in declared:
            payload_declared = int(d * MIB)
            header = SomeipHeader(0x1234, 0x0001, declared_length=payload_declared + SOMEIP_MIN_LENGTH_FIELD)
            vuln = SomeipEndpoint(hardened=False, mem_budget_bytes=int(b * MIB))
            ev_v = vuln.receive_tcp_frame(header, actual_payload_bytes=0, peer_ip="10.0.9.10")
            hard = SomeipEndpoint(hardened=True)
            ev_h = hard.receive_tcp_frame(header, actual_payload_bytes=0, peer_ip="10.0.9.10")
            rows.append(
                MemBudgetRow(
                    declared_mib=float(d), mem_budget_mib=float(b),
                    vuln_crashed=(ev_v.triggered_vuln == VULN_SOMEIP_TCP_LENGTH_OOM),
                    hardened_blocked=ev_h.blocked,
                )
            )
    return rows


@dataclass(frozen=True)
class DoipPayloadCapRow:
    declared_mib: float
    cap_mib: float
    hardened_blocked: bool
    hardened_crashed: bool
    vuln_crashed: bool


def sweep_doip_payload_cap(caps=(1, 5, 10), declared=(1, 5, 8)) -> list[DoipPayloadCapRow]:
    rows: list[DoipPayloadCapRow] = []
    for cap in caps:
        for d in declared:
            decl = int(d * MIB) + (1 if d == 5 else 0)
            msg = DoipMessage(DOIP_DIAG_MESSAGE, declared_length=decl, actual_payload=b"\x00" * 16, source_ip="10.0.9.60")
            hard = DoipNode(hardened=True, max_payload_bytes=int(cap * MIB))
            ev_h = hard.receive(msg)
            vuln = DoipNode(hardened=False)
            ev_v = vuln.receive(msg)
            rows.append(
                DoipPayloadCapRow(
                    declared_mib=float(d), cap_mib=float(cap),
                    hardened_blocked=ev_h.blocked,
                    hardened_crashed=hard.crashed,
                    vuln_crashed=(ev_v.triggered_vuln == VULN_DOIP_HEADER_MEM_EXHAUST),
                )
            )
    return rows


def default_summary() -> dict:
    """Compact summary used by the paper section and tests."""
    return {
        "doip_socket_rows": len(sweep_doip_socket_pool()),
        "sub_quota_rows": len(sweep_subscription_quota()),
        "reliable_cap_rows": len(sweep_reliable_cap()),
        "mem_budget_rows": len(sweep_mem_budget()),
        "doip_payload_rows": len(sweep_doip_payload_cap()),
        "defaults": {
            "doip_max_sockets": DOIP_MAX_TCP_DATA_SOCKETS,
            "doip_reserved_admin": DOIP_RESERVED_ADMIN_SLOTS,
            "someip_max_reliable_bytes": SOMEIP_DEFAULT_MAX_RELIABLE_BYTES,
            "someip_mem_budget_bytes": SOMEIP_ECU_MEM_BUDGET_BYTES,
        },
    }
