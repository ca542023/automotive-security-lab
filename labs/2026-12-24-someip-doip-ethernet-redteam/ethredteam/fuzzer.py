"""Random vs Stateful protocol-aware red-team fuzzers for SOME/IP, SOME/IP-SD, and DoIP."""

from __future__ import annotations

from dataclasses import dataclass, field
import random

from .constants import (
    DOIP_DIAG_MESSAGE,
    DOIP_MAX_PAYLOAD_BYTES,
    DOIP_ROUTING_ACT_REQ,
    DOIP_VEHICLE_ID_REQ,
    SD_ENTRY_OFFER_SERVICE,
    SD_ENTRY_SUBSCRIBE_EVENTGROUP,
    SOMEIP_ECU_MEM_BUDGET_BYTES,
    SOMEIP_MIN_LENGTH_FIELD,
)
from .protocols import DoipMessage, SdEntry, SomeipHeader
from .targets import DoipNode, SomeipEndpoint, TargetEvent


@dataclass
class FuzzResult:
    name: str
    probes_sent: int
    vulns_found: dict[str, int] = field(default_factory=dict)  # vuln_id -> first probe index
    reproducers: dict[str, str] = field(default_factory=dict)
    events: list[TargetEvent] = field(default_factory=list)


def run_random_fuzzer(
    someip: SomeipEndpoint,
    doip: DoipNode,
    budget: int = 300,
    seed: int = 42,
) -> FuzzResult:
    """Blind random-byte/parameter fuzzer without state tracking."""
    rng = random.Random(seed)
    res = FuzzResult(name="RandomEthernetFuzzer", probes_sent=0)

    for i in range(1, budget + 1):
        res.probes_sent += 1
        choice = rng.randrange(3)
        if choice == 0:
            # Random SOME/IP TCP header (rarely hits >1.5 GiB declared length with short actual bytes)
            length = rng.randint(0, 65535)
            hdr = SomeipHeader(
                service_id=rng.randint(0, 0xFFFF),
                method_id=rng.randint(0, 0xFFFF),
                declared_length=length,
            )
            ev = someip.receive_tcp_frame(hdr, actual_payload_bytes=rng.randint(0, 64), peer_ip=f"10.0.1.{rng.randint(1, 200)}")
            desc = f"SOMEIP_TCP len={length}"
        elif choice == 1:
            entry = SdEntry(
                entry_type=rng.choice([SD_ENTRY_OFFER_SERVICE, SD_ENTRY_SUBSCRIBE_EVENTGROUP, 0x00]),
                service_id=rng.randint(0x1000, 0x1300),
                instance_id=rng.randint(1, 4),
                ttl=rng.choice([0, 3, 10]),
                peer_ip=f"10.0.1.{rng.randint(1, 50)}",
                eventgroup_id=rng.randint(1, 20),
                authenticated=False,
            )
            ev = someip.receive_sd_entry(entry)
            desc = f"SOMEIP_SD type={entry.entry_type} sid={hex(entry.service_id)} ttl={entry.ttl}"
        else:
            ptype = rng.choice([DOIP_VEHICLE_ID_REQ, DOIP_ROUTING_ACT_REQ, DOIP_DIAG_MESSAGE])
            length = rng.choice([0, 4, 7, 11, rng.randint(12, 1024)])
            msg = DoipMessage(
                payload_type=ptype,
                declared_length=length,
                actual_payload=b"A" * min(length, 32),
                source_ip=f"10.0.2.{rng.randint(1, 250)}",
                source_addr=rng.randint(0x0D00, 0x0F00),
            )
            ev = doip.receive(msg)
            desc = f"DOIP type={hex(ptype)} len={length} sa={hex(msg.source_addr)}"

        res.events.append(ev)
        if ev.triggered_vuln and ev.triggered_vuln not in res.vulns_found:
            res.vulns_found[ev.triggered_vuln] = i
            res.reproducers[ev.triggered_vuln] = desc

    return res


def run_stateful_fuzzer(
    someip: SomeipEndpoint,
    doip: DoipNode,
    seed: int = 42,
) -> FuzzResult:
    """Protocol-aware stateful red-team fuzzer targeting SOME/IP, SD, and DoIP invariants."""
    _ = seed
    res = FuzzResult(name="StatefulEthernetRedTeamFuzzer", probes_sent=0)

    def record(ev: TargetEvent, desc: str) -> None:
        res.probes_sent += 1
        res.events.append(ev)
        if ev.triggered_vuln and ev.triggered_vuln not in res.vulns_found:
            res.vulns_found[ev.triggered_vuln] = res.probes_sent
            res.reproducers[ev.triggered_vuln] = desc

    # 1. CVE-2026-91141: SOME/IP TCP 16-byte header claiming 3 GiB payload (vsomeip <= 3.7.3)
    huge_len = SOMEIP_ECU_MEM_BUDGET_BYTES * 2 + SOMEIP_MIN_LENGTH_FIELD
    record(
        someip.receive_tcp_frame(
            SomeipHeader(service_id=0x1234, method_id=0x0001, declared_length=huge_len),
            actual_payload_bytes=0,
            peer_ip="10.0.9.10",
        ),
        f"SOMEIP_TCP 16B header declared_length={huge_len} actual=0B",
    )

    # 2. SOME/IP-SD Spoofed OfferService hijacking known service (0x1234, 0x0001)
    record(
        someip.receive_sd_entry(
            SdEntry(
                entry_type=SD_ENTRY_OFFER_SERVICE,
                service_id=0x1234,
                instance_id=0x0001,
                ttl=10,
                peer_ip="10.0.9.20",
                authenticated=False,
            )
        ),
        "SOMEIP_SD OfferService sid=0x1234 inst=0x0001 from spoofed 10.0.9.20",
    )

    # 3. SOME/IP-SD SubscribeEventgroup state-exhaustion burst (9 distinct eventgroups > per-peer cap 8)
    for eg in range(1, 10):
        record(
            someip.receive_sd_entry(
                SdEntry(
                    entry_type=SD_ENTRY_SUBSCRIBE_EVENTGROUP,
                    service_id=0x1234,
                    instance_id=0x0001,
                    ttl=10,
                    peer_ip="10.0.9.30",
                    eventgroup_id=eg,
                    authenticated=False,
                )
            ),
            f"SOMEIP_SD SubscribeEventgroup burst eg={eg} peer=10.0.9.30",
        )

    # 4. DoIP discovery -> Session interruption against legitimate tester SA 0x0E00
    record(
        doip.receive(DoipMessage(payload_type=DOIP_VEHICLE_ID_REQ, declared_length=0, source_ip="10.0.9.40")),
        "DOIP VehicleIdentificationRequest",
    )
    record(
        doip.receive(
            DoipMessage(
                payload_type=DOIP_ROUTING_ACT_REQ,
                declared_length=7,
                actual_payload=b"\x0e\x00\x00\x00\x00\x00\x00",
                source_ip="10.0.9.40",
                source_addr=0x0E00,
            )
        ),
        "DOIP RoutingActivationRequest hijacking active SA=0x0E00 from 10.0.9.40",
    )

    # 5. DoIP TCP_Data socket exhaustion (fill remaining slots with distinct unauthenticated peers)
    for idx in range(1, 5):
        record(
            doip.receive(
                DoipMessage(
                    payload_type=DOIP_ROUTING_ACT_REQ,
                    declared_length=7,
                    actual_payload=b"\x0e\x80\x00\x00\x00\x00\x00",
                    source_ip=f"10.0.9.5{idx}",
                    source_addr=0x0E80 + idx,
                )
            ),
            f"DOIP RoutingActivationRequest socket fill peer=10.0.9.5{idx}",
        )

    # 6. DoIP oversized header payload memory exhaustion (> 5 MiB ECU cap)
    oversized = DOIP_MAX_PAYLOAD_BYTES + 1_048_576
    record(
        doip.receive(
            DoipMessage(
                payload_type=DOIP_DIAG_MESSAGE,
                declared_length=oversized,
                actual_payload=b"\x00" * 16,
                source_ip="10.0.9.60",
            )
        ),
        f"DOIP DIAG_MESSAGE declared_length={oversized} (>5MiB) actual=16B",
    )

    return res
