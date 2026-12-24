# Automotive Ethernet (SOME/IP · SOME/IP-SD · DoIP) Stateful Red Teaming Lab

> **Track 3 — Automated Red Teaming** · Date: `2026-12-24`  
> Offline, stdlib-only simulator modeling **6 real-world vulnerabilities** drawn from `CVE-2026-91141` (`CERT/CC VU#128947`, COVESA `vsomeip <= 3.7.3`) and the Dec 2026 TRATON AB DoIP HiL fuzzing study (`arXiv:2612.16775`), plus SOME/IP-SD state-transition attacks (Iehira & Inoue, COMPSAC 2024 / ASTESJ 2026).

## Background & Vulnerabilities Modeled

| ID | Protocol | Source | Flaw | Hardened Control |
|---|---|---|---|---|
| `VULN_SOMEIP_TCP_LENGTH_OOM` | SOME/IP (TCP) | `CVE-2026-91141` / `VU#128947` | 16 B header declares up to ~4 GiB payload → pre-allocates before bytes arrive (OOM crash on 1.5 GiB cap) | `max_payload_size_reliable` (10 MiB cap, `vsomeip 3.7.4`) + incremental allocation |
| `VULN_SOMEIP_SD_SPOOF_HIJACK` | SOME/IP-SD | Iehira & Inoue (2024/2026) | Unauthenticated `OfferService` / `StopOfferService` (TTL=0) hijacks or kills service provisioning | Authenticated SD registry + peer/role owner binding |
| `VULN_SOMEIP_SD_SUBSCRIBE_FLOOD` | SOME/IP-SD | SD state exhaustion | Flooding distinct `SubscribeEventgroup` entries exhausts table | Per-peer & global subscription quota |
| `VULN_DOIP_SESSION_INTERRUPTION` | DoIP (ISO 13400-2) | `arXiv:2612.16775` | Competing `RoutingActivationRequest` overwrites active tester SA | Alive Check enforcement + `0x03` SA already registered |
| `VULN_DOIP_SOCKET_EXHAUSTION` | DoIP (ISO 13400-2) | `arXiv:2612.16775` | Unauthenticated peers consume all `TCP_Data` slots | Auth gate (`0x04`) + reserved admin slot |
| `VULN_DOIP_HEADER_MEM_EXHAUST` | DoIP (ISO 13400-2) | `arXiv:2612.16775` | Oversized 8 B header (`>5 MiB`) exhausts handler memory | Pre-alloc rejection with Generic NACK `0x02` |

## ISO/SAE 21434 & UNECE R155 Mini-TARA

- **Assets:** In-vehicle ADAS/gateway SOME/IP services, diagnostic DoIP `TCP_Data` sessions, ECU RAM.
- **Impact:** **Severe** (loss of diagnostic availability, ADAS service hijack/blackout, ECU reboot required).
- **Attack Feasibility:** **High** on flat internal Ethernet / compromised peer (unauthenticated, 16-byte single-packet DoS in `CVE-2026-91141`).
- **R155 Mapping:** Annex 5 Threats 10 (manipulation of vehicle communication), 13 (DoS against vehicle services), 16 (unprotected diagnostic ports).

## How to Run

```bash
python3 run_lab.py
python3 detect.py attack     # exits 2 with alerts
python3 detect.py benign     # exits 0
python3 -m unittest discover -s tests -v
```

## Responsible Use

Purely offline, in-process protocol simulation for defensive research, testing, and IDS verification. Does not target any real vehicle or external system.
