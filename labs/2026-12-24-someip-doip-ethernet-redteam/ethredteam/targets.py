"""Simulated vulnerable and hardened SOME/IP + SOME/IP-SD + DoIP targets."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .constants import (
    DOIP_ALIVE_CHECK_REQ,
    DOIP_GENERIC_NACK,
    DOIP_INV_VERSION,
    DOIP_MAX_PAYLOAD_BYTES,
    DOIP_MAX_TCP_DATA_SOCKETS,
    DOIP_NACK_INCORRECT_PATTERN,
    DOIP_NACK_INVALID_LENGTH,
    DOIP_NACK_MESSAGE_TOO_LARGE,
    DOIP_RA_MISSING_AUTH,
    DOIP_RA_NO_FREE_SOCKET,
    DOIP_RA_SA_ALREADY_REGISTERED,
    DOIP_RA_SUCCESS,
    DOIP_RESERVED_ADMIN_SLOTS,
    DOIP_ROUTING_ACT_REQ,
    DOIP_ROUTING_ACT_RESP,
    DOIP_VEHICLE_ID_REQ,
    DOIP_VEHICLE_ID_RESP,
    DOIP_VERSION,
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
from .protocols import DoipMessage, SdEntry, SomeipHeader


@dataclass
class TargetEvent:
    kind: str  # "someip_tcp" | "someip_sd" | "doip"
    peer_ip: str
    detail: dict[str, Any]
    triggered_vuln: str | None = None
    blocked: bool = False
    response_code: int | None = None


@dataclass
class SomeipEndpoint:
    hardened: bool = False
    max_reliable_bytes: int = SOMEIP_DEFAULT_MAX_RELIABLE_BYTES
    mem_budget_bytes: int = SOMEIP_ECU_MEM_BUDGET_BYTES
    max_subs_per_peer: int = 8
    max_total_subs: int = 32
    service_registry: dict[tuple[int, int], tuple[str, bool]] = field(default_factory=dict)
    subscriptions: dict[tuple[int, int, int], set[str]] = field(default_factory=dict)
    peer_sub_counts: dict[str, int] = field(default_factory=dict)
    crashed: bool = False
    allocated_bytes: int = 0
    events: list[TargetEvent] = field(default_factory=list)

    def __post_init__(self) -> None:
        # Legitimate ADAS service already registered on 10.0.0.2
        self.service_registry[(0x1234, 0x0001)] = ("10.0.0.2", True)

    def receive_tcp_frame(
        self,
        header: SomeipHeader,
        actual_payload_bytes: int,
        peer_ip: str = "10.0.0.10",
    ) -> TargetEvent:
        """Models reliable TCP endpoint receive buffer handling (CVE-2026-91141)."""
        if header.declared_length < SOMEIP_MIN_LENGTH_FIELD:
            ev = TargetEvent(
                kind="someip_tcp",
                peer_ip=peer_ip,
                detail={"declared_length": header.declared_length, "actual_bytes": actual_payload_bytes, "reason": "length_underflow"},
                blocked=True,
                response_code=0x01,
            )
            self.events.append(ev)
            return ev

        payload_declared = header.declared_length - SOMEIP_MIN_LENGTH_FIELD

        if self.hardened:
            # Fix matching vsomeip 3.7.4: reject > max_reliable_bytes and never pre-allocate beyond arrived bytes
            if payload_declared > self.max_reliable_bytes:
                ev = TargetEvent(
                    kind="someip_tcp",
                    peer_ip=peer_ip,
                    detail={
                        "declared_length": header.declared_length,
                        "payload_declared": payload_declared,
                        "actual_bytes": actual_payload_bytes,
                        "reason": "exceeds_max_payload_size_reliable",
                    },
                    blocked=True,
                    response_code=0x0A,  # E_MALFORMED_MESSAGE
                )
                self.events.append(ev)
                return ev

            self.allocated_bytes = actual_payload_bytes
            ev = TargetEvent(
                kind="someip_tcp",
                peer_ip=peer_ip,
                detail={
                    "declared_length": header.declared_length,
                    "actual_bytes": actual_payload_bytes,
                    "allocated_bytes": self.allocated_bytes,
                    "reason": "incremental_alloc_ok",
                },
                blocked=False,
                response_code=0x00,
            )
            self.events.append(ev)
            return ev

        # Vulnerable vsomeip <= 3.7.3: pre-allocates declared_length before bytes arrive
        self.allocated_bytes = payload_declared
        triggered = None
        if payload_declared > self.mem_budget_bytes and actual_payload_bytes < payload_declared:
            self.crashed = True
            triggered = VULN_SOMEIP_TCP_LENGTH_OOM
        ev = TargetEvent(
            kind="someip_tcp",
            peer_ip=peer_ip,
            detail={
                "declared_length": header.declared_length,
                "payload_declared": payload_declared,
                "actual_bytes": actual_payload_bytes,
                "allocated_bytes": self.allocated_bytes,
                "crashed": self.crashed,
            },
            triggered_vuln=triggered,
            blocked=False,
            response_code=0x00 if not self.crashed else 0xFF,
        )
        self.events.append(ev)
        return ev

    def receive_sd_entry(self, entry: SdEntry) -> TargetEvent:
        """Models SOME/IP-SD Offer/StopOffer spoofing and SubscribeEventgroup flooding."""
        key = (entry.service_id, entry.instance_id)

        if entry.entry_type == SD_ENTRY_OFFER_SERVICE:
            existing = self.service_registry.get(key)
            is_owner_change = existing is not None and existing[0] != entry.peer_ip
            is_stop_offer = entry.ttl == 0

            if self.hardened:
                if not entry.authenticated or (is_owner_change and not entry.is_server_role):
                    ev = TargetEvent(
                        kind="someip_sd",
                        peer_ip=entry.peer_ip,
                        detail={
                            "entry_type": "STOP_OFFER" if is_stop_offer else "OFFER",
                            "service_id": hex(entry.service_id),
                            "ttl": entry.ttl,
                            "reason": "unauthenticated_or_non_owner",
                        },
                        blocked=True,
                        response_code=0x09,  # E_NOT_REACHABLE / rejected
                    )
                    self.events.append(ev)
                    return ev
                if is_stop_offer:
                    if existing and existing[0] == entry.peer_ip:
                        del self.service_registry[key]
                else:
                    self.service_registry[key] = (entry.peer_ip, entry.authenticated)
                ev = TargetEvent(
                    kind="someip_sd",
                    peer_ip=entry.peer_ip,
                    detail={"entry_type": "OFFER_ACCEPTED", "service_id": hex(entry.service_id), "ttl": entry.ttl},
                    blocked=False,
                    response_code=0x00,
                )
                self.events.append(ev)
                return ev

            # Vulnerable: trusts any unauthenticated OfferService / StopOfferService
            triggered = None
            if (is_owner_change or (is_stop_offer and existing is not None and existing[0] != entry.peer_ip)) and not entry.authenticated:
                triggered = VULN_SOMEIP_SD_SPOOF_HIJACK
            if is_stop_offer:
                self.service_registry.pop(key, None)
            else:
                self.service_registry[key] = (entry.peer_ip, entry.authenticated)
            ev = TargetEvent(
                kind="someip_sd",
                peer_ip=entry.peer_ip,
                detail={
                    "entry_type": "STOP_OFFER" if is_stop_offer else "OFFER",
                    "service_id": hex(entry.service_id),
                    "ttl": entry.ttl,
                    "hijacked": triggered is not None,
                },
                triggered_vuln=triggered,
                blocked=False,
                response_code=0x00,
            )
            self.events.append(ev)
            return ev

        if entry.entry_type == SD_ENTRY_SUBSCRIBE_EVENTGROUP:
            total_subs = sum(len(v) for v in self.subscriptions.values())
            peer_count = self.peer_sub_counts.get(entry.peer_ip, 0)
            if self.hardened:
                if peer_count >= self.max_subs_per_peer or total_subs >= self.max_total_subs:
                    ev = TargetEvent(
                        kind="someip_sd",
                        peer_ip=entry.peer_ip,
                        detail={
                            "entry_type": "SUBSCRIBE",
                            "peer_count": peer_count,
                            "total_subs": total_subs,
                            "reason": "subscription_quota_exceeded",
                        },
                        blocked=True,
                        response_code=0x07,  # rejected
                    )
                    self.events.append(ev)
                    return ev

            eg_key = (entry.service_id, entry.instance_id, entry.eventgroup_id)
            peers = self.subscriptions.setdefault(eg_key, set())
            if entry.peer_ip not in peers:
                peers.add(entry.peer_ip)
                self.peer_sub_counts[entry.peer_ip] = peer_count + 1
            total_after = sum(len(v) for v in self.subscriptions.values())
            triggered = None
            if not self.hardened and (self.peer_sub_counts[entry.peer_ip] > self.max_subs_per_peer or total_after > self.max_total_subs):
                triggered = VULN_SOMEIP_SD_SUBSCRIBE_FLOOD
            ev = TargetEvent(
                kind="someip_sd",
                peer_ip=entry.peer_ip,
                detail={
                    "entry_type": "SUBSCRIBE",
                    "eventgroup_id": entry.eventgroup_id,
                    "peer_count": self.peer_sub_counts[entry.peer_ip],
                    "total_subs": total_after,
                },
                triggered_vuln=triggered,
                blocked=False,
                response_code=0x00,
            )
            self.events.append(ev)
            return ev

        ev = TargetEvent(
            kind="someip_sd",
            peer_ip=entry.peer_ip,
            detail={"entry_type": entry.entry_type},
            blocked=False,
            response_code=0x00,
        )
        self.events.append(ev)
        return ev


@dataclass
class DoipNode:
    hardened: bool = False
    max_payload_bytes: int = DOIP_MAX_PAYLOAD_BYTES
    max_sockets: int = DOIP_MAX_TCP_DATA_SOCKETS
    reserved_admin_slots: int = DOIP_RESERVED_ADMIN_SLOTS
    active_sockets: dict[str, int] = field(default_factory=dict)  # ip -> source_addr
    crashed: bool = False
    events: list[TargetEvent] = field(default_factory=list)

    def __post_init__(self) -> None:
        # Legitimate diagnostic tester already connected
        self.active_sockets["10.0.0.100"] = 0x0E00

    def receive(self, msg: DoipMessage) -> TargetEvent:
        if msg.version != DOIP_VERSION or msg.inv_version != DOIP_INV_VERSION:
            ev = TargetEvent(
                kind="doip",
                peer_ip=msg.source_ip,
                detail={"reason": "bad_version", "payload_type": hex(msg.payload_type)},
                blocked=True,
                response_code=DOIP_NACK_INCORRECT_PATTERN,
            )
            self.events.append(ev)
            return ev

        # Oversized payload header check (arXiv:2612.16775 DoIP memory exhaustion)
        if msg.declared_length > self.max_payload_bytes:
            if self.hardened:
                ev = TargetEvent(
                    kind="doip",
                    peer_ip=msg.source_ip,
                    detail={
                        "payload_type": hex(msg.payload_type),
                        "declared_length": msg.declared_length,
                        "actual_bytes": len(msg.actual_payload),
                        "reason": "nack_message_too_large",
                    },
                    blocked=True,
                    response_code=DOIP_NACK_MESSAGE_TOO_LARGE,
                )
                self.events.append(ev)
                return ev
            self.crashed = True
            ev = TargetEvent(
                kind="doip",
                peer_ip=msg.source_ip,
                detail={
                    "payload_type": hex(msg.payload_type),
                    "declared_length": msg.declared_length,
                    "actual_bytes": len(msg.actual_payload),
                    "crashed": True,
                },
                triggered_vuln=VULN_DOIP_HEADER_MEM_EXHAUST,
                blocked=False,
                response_code=DOIP_NACK_MESSAGE_TOO_LARGE,
            )
            self.events.append(ev)
            return ev

        if msg.payload_type == DOIP_VEHICLE_ID_REQ:
            ev = TargetEvent(
                kind="doip",
                peer_ip=msg.source_ip,
                detail={"payload_type": "VEHICLE_ID_REQ"},
                blocked=False,
                response_code=DOIP_VEHICLE_ID_RESP,
            )
            self.events.append(ev)
            return ev

        if msg.payload_type == DOIP_ROUTING_ACT_REQ:
            if msg.declared_length not in (7, 11):
                ev = TargetEvent(
                    kind="doip",
                    peer_ip=msg.source_ip,
                    detail={"payload_type": "ROUTING_ACT_REQ", "reason": "invalid_length"},
                    blocked=True,
                    response_code=DOIP_NACK_INVALID_LENGTH,
                )
                self.events.append(ev)
                return ev

            # Check competing routing activation for an already-registered source address (session interruption)
            existing_ip = next((ip for ip, sa in self.active_sockets.items() if sa == msg.source_addr), None)
            if existing_ip is not None and existing_ip != msg.source_ip:
                if self.hardened:
                    ev = TargetEvent(
                        kind="doip",
                        peer_ip=msg.source_ip,
                        detail={
                            "payload_type": "ROUTING_ACT_REQ",
                            "source_addr": hex(msg.source_addr),
                            "alive_check_sent_to": existing_ip,
                            "reason": "sa_already_registered",
                        },
                        blocked=True,
                        response_code=DOIP_RA_SA_ALREADY_REGISTERED,
                    )
                    self.events.append(ev)
                    return ev
                # Vulnerable: overwrites active tester socket without Alive Check / auth
                del self.active_sockets[existing_ip]
                self.active_sockets[msg.source_ip] = msg.source_addr
                ev = TargetEvent(
                    kind="doip",
                    peer_ip=msg.source_ip,
                    detail={
                        "payload_type": "ROUTING_ACT_REQ",
                        "source_addr": hex(msg.source_addr),
                        "evicted_ip": existing_ip,
                    },
                    triggered_vuln=VULN_DOIP_SESSION_INTERRUPTION,
                    blocked=False,
                    response_code=DOIP_RA_SUCCESS,
                )
                self.events.append(ev)
                return ev

            # Socket exhaustion check
            if self.hardened:
                if not msg.authenticated:
                    ev = TargetEvent(
                        kind="doip",
                        peer_ip=msg.source_ip,
                        detail={"payload_type": "ROUTING_ACT_REQ", "reason": "missing_auth"},
                        blocked=True,
                        response_code=DOIP_RA_MISSING_AUTH,
                    )
                    self.events.append(ev)
                    return ev
                max_for_peer = self.max_sockets - self.reserved_admin_slots
                if len(self.active_sockets) >= max_for_peer and msg.source_ip not in self.active_sockets:
                    ev = TargetEvent(
                        kind="doip",
                        peer_ip=msg.source_ip,
                        detail={"payload_type": "ROUTING_ACT_REQ", "reason": "reserved_slot_protected"},
                        blocked=True,
                        response_code=DOIP_RA_NO_FREE_SOCKET,
                    )
                    self.events.append(ev)
                    return ev
                self.active_sockets[msg.source_ip] = msg.source_addr
                ev = TargetEvent(
                    kind="doip",
                    peer_ip=msg.source_ip,
                    detail={"payload_type": "ROUTING_ACT_REQ", "active_sockets": len(self.active_sockets)},
                    blocked=False,
                    response_code=DOIP_RA_SUCCESS,
                )
                self.events.append(ev)
                return ev

            # Vulnerable: accepts unauthenticated routing activation until all TCP_Data sockets are exhausted
            if len(self.active_sockets) >= self.max_sockets and msg.source_ip not in self.active_sockets:
                ev = TargetEvent(
                    kind="doip",
                    peer_ip=msg.source_ip,
                    detail={"payload_type": "ROUTING_ACT_REQ", "active_sockets": len(self.active_sockets), "exhausted": True},
                    triggered_vuln=VULN_DOIP_SOCKET_EXHAUSTION,
                    blocked=True,
                    response_code=DOIP_RA_NO_FREE_SOCKET,
                )
                self.events.append(ev)
                return ev

            self.active_sockets[msg.source_ip] = msg.source_addr
            triggered = VULN_DOIP_SOCKET_EXHAUSTION if len(self.active_sockets) == self.max_sockets else None
            ev = TargetEvent(
                kind="doip",
                peer_ip=msg.source_ip,
                detail={"payload_type": "ROUTING_ACT_REQ", "active_sockets": len(self.active_sockets)},
                triggered_vuln=triggered,
                blocked=False,
                response_code=DOIP_RA_SUCCESS,
            )
            self.events.append(ev)
            return ev

        ev = TargetEvent(
            kind="doip",
            peer_ip=msg.source_ip,
            detail={"payload_type": hex(msg.payload_type), "note": DOIP_ALIVE_CHECK_REQ if msg.payload_type == DOIP_ALIVE_CHECK_REQ else "handled"},
            blocked=False,
            response_code=DOIP_GENERIC_NACK,
        )
        self.events.append(ev)
        return ev
