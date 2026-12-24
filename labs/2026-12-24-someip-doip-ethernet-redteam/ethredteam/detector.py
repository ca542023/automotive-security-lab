"""10-rule Automotive Ethernet (SOME/IP, SOME/IP-SD, DoIP) IDS detector."""

from __future__ import annotations

from dataclasses import dataclass

from .constants import (
    DOIP_MAX_PAYLOAD_BYTES,
    DOIP_RA_MISSING_AUTH,
    DOIP_RA_NO_FREE_SOCKET,
    DOIP_RA_SA_ALREADY_REGISTERED,
    SOMEIP_DEFAULT_MAX_RELIABLE_BYTES,
)
from .targets import TargetEvent


@dataclass(frozen=True)
class IdsAlert:
    rule_id: str
    severity: str
    peer_ip: str
    summary: str


def detect_events(events: list[TargetEvent]) -> list[IdsAlert]:
    alerts: list[IdsAlert] = []
    sub_counts: dict[str, int] = {}
    ra_peers: set[str] = set()

    for ev in events:
        d = ev.detail
        if ev.kind == "someip_tcp":
            decl = int(d.get("payload_declared", d.get("declared_length", 0)))
            actual = int(d.get("actual_bytes", 0))
            if d.get("reason") == "length_underflow":
                alerts.append(IdsAlert("SOMEIP_LENGTH_UNDERFLOW", "HIGH", ev.peer_ip, f"declared={decl}"))
            elif decl > SOMEIP_DEFAULT_MAX_RELIABLE_BYTES:
                alerts.append(IdsAlert("SOMEIP_OVERSIZED_RELIABLE_HEADER", "CRITICAL", ev.peer_ip, f"declared={decl} actual={actual}"))
            if d.get("crashed"):
                alerts.append(IdsAlert("SOMEIP_OOM_CRASH", "CRITICAL", ev.peer_ip, f"allocated={d.get('allocated_bytes')}"))

        elif ev.kind == "someip_sd":
            etype = d.get("entry_type")
            if d.get("hijacked") or (ev.blocked and d.get("reason") == "unauthenticated_or_non_owner"):
                alerts.append(IdsAlert("SOMEIP_SD_UNAUTH_OFFER_SPOOF", "HIGH", ev.peer_ip, f"{etype} sid={d.get('service_id')}"))
            if etype == "SUBSCRIBE":
                sub_counts[ev.peer_ip] = sub_counts.get(ev.peer_ip, 0) + 1
                if sub_counts[ev.peer_ip] == 9 or d.get("reason") == "subscription_quota_exceeded":
                    alerts.append(IdsAlert("SOMEIP_SD_SUBSCRIBE_FLOOD", "MEDIUM", ev.peer_ip, f"count={sub_counts[ev.peer_ip]}"))

        elif ev.kind == "doip":
            if int(d.get("declared_length", 0)) > DOIP_MAX_PAYLOAD_BYTES:
                alerts.append(IdsAlert("DOIP_OVERSIZED_PAYLOAD_HEADER", "CRITICAL", ev.peer_ip, f"declared={d.get('declared_length')}"))
            if d.get("crashed"):
                alerts.append(IdsAlert("DOIP_MEM_EXHAUST_CRASH", "CRITICAL", ev.peer_ip, "DoIP handler crashed"))
            if ev.response_code == DOIP_RA_SA_ALREADY_REGISTERED or "evicted_ip" in d:
                alerts.append(IdsAlert("DOIP_SESSION_INTERRUPTION", "HIGH", ev.peer_ip, f"SA={d.get('source_addr')}"))
            if ev.response_code == DOIP_RA_MISSING_AUTH:
                alerts.append(IdsAlert("DOIP_UNAUTH_ROUTING_ACT", "MEDIUM", ev.peer_ip, "Missing authentication"))
            if ev.response_code == DOIP_RA_NO_FREE_SOCKET:
                alerts.append(IdsAlert("DOIP_SOCKET_EXHAUSTION", "HIGH", ev.peer_ip, "TCP_Data pool exhausted"))
            if d.get("payload_type") == "ROUTING_ACT_REQ":
                ra_peers.add(ev.peer_ip)
                if len(ra_peers) == 4:
                    alerts.append(IdsAlert("DOIP_MULTI_PEER_RA_SWEEP", "MEDIUM", ev.peer_ip, f"distinct_peers={len(ra_peers)}"))

    return alerts
