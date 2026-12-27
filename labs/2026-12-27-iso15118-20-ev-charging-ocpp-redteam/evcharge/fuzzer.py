"""Random vs stateful protocol-aware red-team fuzzers for EV charging.

The random fuzzer fires blind, independent single messages with random IDs and
parameter values.  The stateful red-team fuzzer walks the ISO 15118-20 session
state machine (SDP → SessionSetup → PaymentDetails → Authorization → pause →
resume) and the OCPP 2.0.1 transaction state machine (WS → Boot → RemoteStop →
BCB toggle / delayed AuthResp → SetChargingProfile → restart), reusing IDs and
challenges returned by the target.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import random

from .constants import (
    ACTIVE_TRANSACTION_ID,
    PEER_ATTACKER,
    PEER_BACKEND,
    PEER_EV,
    REQUIRED_PNC_SIGNED_FIELDS,
    SECURITY_PLAINTEXT,
    SECURITY_TLS,
    STATION_ID,
    STATION_IP,
    V2G_LEGACY_VERSIONS,
    V2G_VERSION,
)
from .protocols import (
    AuthResponse,
    BcbToggle,
    BootNotification,
    CurrentLimitUpdate,
    PaymentDetailsRequest,
    PncAuthorization,
    RemoteStop,
    ResumeRequest,
    SdpRequest,
    SessionSetupRequest,
    SetChargingProfile,
    WsConnect,
)
from .targets import ChargingStation, EvseEvent, OcppNode


@dataclass
class FuzzResult:
    name: str
    probes_sent: int = 0
    vulns_found: dict[str, int] = field(default_factory=dict)  # vuln_id -> first probe index
    reproducers: dict[str, str] = field(default_factory=dict)
    events: list[EvseEvent] = field(default_factory=list)


@dataclass
class BenignTrace:
    probes_sent: int = 0
    blocked: int = 0
    triggered: int = 0
    events: list[EvseEvent] = field(default_factory=list)


_VERSION_POOL = (V2G_VERSION,) + V2G_LEGACY_VERSIONS


def run_random_fuzzer(
    evse: ChargingStation,
    ocpp: OcppNode,
    budget: int = 600,
    seed: int = 42,
) -> FuzzResult:
    """Blind random fuzzer: independent random messages with random identifiers."""
    rng = random.Random(seed)
    res = FuzzResult(name="RandomEvChargingFuzzer")

    def record(ev: EvseEvent) -> None:
        res.events.append(ev)
        if ev.triggered_vuln and ev.triggered_vuln not in res.vulns_found:
            res.vulns_found[ev.triggered_vuln] = res.probes_sent
            res.reproducers[ev.triggered_vuln] = last_desc

    last_desc = ""
    peer_pool = [f"10.0.1.{i}" for i in range(1, 17)]

    for _ in range(budget):
        res.probes_sent += 1
        peer = rng.choice(peer_pool)
        choice = rng.randrange(10)

        if choice == 0:
            req = SdpRequest(
                peer_ip=peer,
                requested_security=rng.choice((SECURITY_TLS, SECURITY_PLAINTEXT)),
                requested_version=rng.choice(_VERSION_POOL),
                ev_offered_security=rng.choice((SECURITY_TLS, SECURITY_PLAINTEXT)),
                ev_offered_version=rng.choice(_VERSION_POOL),
                responder_ip=rng.choice((STATION_IP, peer, PEER_ATTACKER)),
                station_ip=STATION_IP,
            )
            last_desc = (
                f"SDP security={req.requested_security} version={req.requested_version} "
                f"responder={req.responder_ip}"
            )
            record(evse.handle_sdp(req))

        elif choice == 1:
            req = SessionSetupRequest(
                peer_ip=peer,
                evccid=f"EV-{rng.randint(0, 9999):04d}",
                tls_active=rng.random() < 0.5,
                negotiated_security=rng.choice((SECURITY_TLS, SECURITY_PLAINTEXT)),
                negotiated_version=rng.choice(_VERSION_POOL),
            )
            last_desc = f"SessionSetup evccid={req.evccid} tls={req.tls_active}"
            record(evse.session_setup(req))

        elif choice == 2:
            sid = f"S-{rng.randint(0, 9999):04d}"
            cert = f"CC-{rng.randint(0, 9999):04d}"
            last_desc = f"PaymentDetails session={sid} cert={cert}"
            record(evse.payment_details(PaymentDetailsRequest(peer_ip=peer, session_id=sid, contract_cert_id=cert)))

        elif choice == 3:
            sid = f"S-{rng.randint(0, 9999):04d}"
            req = PncAuthorization(
                peer_ip=peer,
                session_id=sid,
                challenge=f"CH-{rng.randint(0, 9999):04d}",
                contract_cert_id=f"CC-{rng.randint(0, 9999):04d}",
                evccid=f"EV-{rng.randint(0, 9999):04d}",
                signed_fields=frozenset(rng.sample(
                    ("challenge", "session_id", "station_id", "evccid", "timestamp"),
                    rng.randint(0, 5),
                )),
                signed_station_id=rng.choice((None, STATION_ID)),
                issued_at_s=1000.0 - rng.uniform(0.0, 600.0),
                now_s=1000.0,
            )
            last_desc = f"Authorization session={sid} fields={sorted(req.signed_fields)}"
            record(evse.authorize_pnc(req))

        elif choice == 4:
            req = ResumeRequest(
                peer_ip=peer,
                session_id=f"S-{rng.randint(0, 9999):04d}",
                evccid=f"EV-{rng.randint(0, 9999):04d}",
                tls_active=rng.random() < 0.5,
                has_fresh_signature=rng.random() < 0.5,
                age_s=rng.uniform(0.0, 7200.0),
            )
            last_desc = f"Resume session={req.session_id} tls={req.tls_active}"
            record(evse.resume_session(req))

        elif choice == 5:
            req = CurrentLimitUpdate(
                peer_ip=peer,
                session_id=f"S-{rng.randint(0, 9999):04d}",
                present_current_a=rng.uniform(0.0, 400.0),
                ev_requested_current_a=rng.uniform(50.0, 400.0),
            )
            last_desc = f"CurrentLimit session={req.session_id} present={req.present_current_a:.1f}A"
            record(evse.update_current_limit(req))

        elif choice == 6:
            cp = f"CP-{rng.randint(0, 999):03d}"
            req = WsConnect(
                peer_ip=peer,
                charge_point_id=cp,
                tls_active=rng.random() < 0.5,
                client_cert_ok=rng.random() < 0.5,
                credential_ok=rng.random() < 0.5,
            )
            last_desc = f"WS connect cp={cp} tls={req.tls_active}"
            record(ocpp.ws_connect(req))

        elif choice == 7:
            cp = f"CP-{rng.randint(0, 999):03d}"
            req = BootNotification(
                peer_ip=peer,
                charge_point_id=cp,
                vendor="V" * rng.randint(1, 40),
                model="M" * rng.randint(1, 40),
            )
            last_desc = f"BootNotification cp={cp}"
            record(ocpp.boot_notification(req))

        elif choice == 8:
            cp = f"CP-{rng.randint(0, 999):03d}"
            req = SetChargingProfile(
                peer_ip=peer,
                charge_point_id=cp,
                connector_id=rng.randint(1, 2),
                profile_id=rng.randint(1, 999),
                limit_w=rng.uniform(0.0, 400_000.0),
            )
            last_desc = f"SetChargingProfile cp={cp} limit={req.limit_w:.0f}W"
            record(ocpp.set_charging_profile(req))

        else:
            # OCPP transaction events with random transaction IDs
            tx = f"TX-{rng.randint(1000, 1060):04d}"
            sub = rng.randrange(3)
            if sub == 0:
                last_desc = f"RemoteStop tx={tx}"
                record(ocpp.remote_stop(RemoteStop(peer_ip=PEER_BACKEND, charge_point_id="CP-001", transaction_id=tx)))
            elif sub == 1:
                last_desc = f"BCB toggle tx={tx}"
                record(ocpp.bcb_toggle(BcbToggle(peer_ip=peer, charge_point_id="CP-001",
                                                 transaction_id=tx, closed=True)))
            else:
                last_desc = f"AuthResponse tx={tx}"
                record(ocpp.auth_response(AuthResponse(peer_ip=PEER_BACKEND, charge_point_id="CP-001",
                                                       transaction_id=tx,
                                                       authorized=rng.random() < 0.7,
                                                       delayed=rng.random() < 0.5)))

    return res


def run_stateful_fuzzer(
    evse: ChargingStation,
    ocpp: OcppNode,
    seed: int = 42,
) -> FuzzResult:
    """Protocol-aware, state-tracking red-team fuzzer for ISO 15118-20 + OCPP 2.0.1."""
    _ = seed
    res = FuzzResult(name="StatefulEvChargingRedTeamFuzzer")

    def record(ev: EvseEvent, desc: str) -> EvseEvent:
        res.probes_sent += 1
        res.events.append(ev)
        if ev.triggered_vuln and ev.triggered_vuln not in res.vulns_found:
            res.vulns_found[ev.triggered_vuln] = res.probes_sent
            res.reproducers[ev.triggered_vuln] = desc
        return ev

    # 1. SDP hijack + TLS strip + version downgrade (DCeption / Szakály USENIX Sec'25):
    #    an on-path attacker rewrites the 1-byte security field to NO_TLS and
    #    downgrades ISO 15118-20 to ISO 15118-2, answering with its own IP.
    record(
        evse.handle_sdp(
            SdpRequest(
                peer_ip=PEER_ATTACKER,
                requested_security=SECURITY_PLAINTEXT,
                requested_version="ISO15118-2",
                ev_offered_security=SECURITY_TLS,
                ev_offered_version=V2G_VERSION,
                responder_ip=PEER_ATTACKER,
                station_ip=STATION_IP,
            )
        ),
        "SDP requested=NO_TLS/ISO15118-2 (EV offered TLS/ISO15118-20), responder=fe80::9a10:bad0:0001",
    )

    # 2. Open the downgraded, unencrypted V2G session as the attacker vehicle.
    ev = record(
        evse.session_setup(
            SessionSetupRequest(
                peer_ip=PEER_ATTACKER,
                evccid="EV-ATTACKER-01",
                tls_active=False,
                negotiated_security=SECURITY_PLAINTEXT,
                negotiated_version="ISO15118-2",
            )
        ),
        "SessionSetup evccid=EV-ATTACKER-01 tls=False version=ISO15118-2",
    )
    sid = ev.detail.get("session_id") or "S-0001"

    # 3. Present the victim contract certificate (relayed from the victim EV)
    #    and obtain the charger's 16-byte challenge.
    ev = record(
        evse.payment_details(
            PaymentDetailsRequest(peer_ip=PEER_ATTACKER, session_id=sid, contract_cert_id="CC-VICTIM-0001")
        ),
        f"PaymentDetails session={sid} contract=CC-VICTIM-0001",
    )
    challenge = ev.detail.get("challenge") or "CH-0001"

    # 4. Relay the victim's challenge signature: it covers only the challenge,
    #    with no station identity or timestamp ("Charge It to My Neighbor",
    #    VehicleSec 2026).
    record(
        evse.authorize_pnc(
            PncAuthorization(
                peer_ip=PEER_ATTACKER,
                session_id=sid,
                challenge=challenge,
                contract_cert_id="CC-VICTIM-0001",
                evccid="EV-ATTACKER-01",
                signed_fields=frozenset({"challenge"}),
                signed_station_id=None,
                issued_at_s=700.0,
                now_s=1000.0,
            )
        ),
        "AuthorizationReq signed_fields={challenge} only, no station_id/timestamp, age=300s",
    )

    # 5. V2G current update: deliver 2x the EV-requested current (DCeption
    #    overcharge: twice the requested current for 17 s before emergency stop).
    record(
        evse.update_current_limit(
            CurrentLimitUpdate(
                peer_ip=PEER_ATTACKER,
                session_id=sid,
                present_current_a=500.0,
                ev_requested_current_a=250.0,
            )
        ),
        f"CurrentLimit session={sid} present=500A ev_requested=250A (ratio 2.0)",
    )

    # 6. Pause (SessionStop/charge pause) — the SessionID is retained for resume.
    record(evse.pause_session(sid, PEER_ATTACKER), f"Pause session={sid}")

    # 7. Resume the paused session by replaying the SessionID with no mTLS and
    #    no fresh signature (ISO 15118-20 session resumption / SessionID replay).
    record(
        evse.resume_session(
            ResumeRequest(
                peer_ip=PEER_ATTACKER,
                session_id=sid,
                evccid="EV-ATTACKER-01",
                tls_active=False,
                has_fresh_signature=False,
                age_s=1200.0,
            )
        ),
        f"Resume session={sid} tls=False fresh_sig=False age=1200s",
    )

    # --- OCPP 2.0.1 ---------------------------------------------------------
    # 8. Legitimate CSMS/backend WebSocket (TLS 1.3 + client cert + credential).
    record(
        ocpp.ws_connect(
            WsConnect(
                peer_ip=PEER_BACKEND,
                charge_point_id="CP-001",
                tls_active=True,
                client_cert_ok=True,
                credential_ok=True,
            )
        ),
        "WS connect cp=CP-001 from 10.20.0.5 (TLS+cert+credential)",
    )

    # 9. Unauthenticated WebSocket impersonation using a known charge point ID
    #    over plain ws:// (CVE-2026-25851).
    record(
        ocpp.ws_connect(
            WsConnect(
                peer_ip=PEER_ATTACKER,
                charge_point_id="CP-001",
                tls_active=False,
                client_cert_ok=False,
                credential_ok=False,
            )
        ),
        "WS connect cp=CP-001 from fe80::9a10:bad0:0001 tls=False cert=False cred=False",
    )

    # 10. Oversized BootNotification vendor string on the impersonated channel
    #     (CVE-2025-5517, ABB Terra AC OCPP heap overflow → firmware write).
    record(
        ocpp.boot_notification(
            BootNotification(
                peer_ip=PEER_ATTACKER,
                charge_point_id="CP-001",
                vendor="A" * 700,
                model="X" * 64,
            )
        ),
        "BootNotification vendor_len=700 model_len=64 over plain ws://",
    )

    # 11. CSMS issues RemoteStop for the active transaction.
    record(
        ocpp.remote_stop(
            RemoteStop(peer_ip=PEER_BACKEND, charge_point_id="CP-001", transaction_id=ACTIVE_TRANSACTION_ID)
        ),
        f"RemoteStop tx={ACTIVE_TRANSACTION_ID}",
    )

    # 12. EV breaker-contact (BCB) toggle during StoppingCharging re-energizes
    #     the session (CVE-2026-33015).
    record(
        ocpp.bcb_toggle(
            BcbToggle(peer_ip=PEER_ATTACKER, charge_point_id="CP-001",
                      transaction_id=ACTIVE_TRANSACTION_ID, closed=True)
        ),
        f"BCB toggle closed tx={ACTIVE_TRANSACTION_ID} after RemoteStop",
    )

    # 13. Re-arm the stop, then deliver the delayed authorization response that
    #     beats the stop sequence (CVE-2026-33014).
    record(
        ocpp.remote_stop(
            RemoteStop(peer_ip=PEER_BACKEND, charge_point_id="CP-001", transaction_id=ACTIVE_TRANSACTION_ID)
        ),
        f"RemoteStop tx={ACTIVE_TRANSACTION_ID} (re-arm)",
    )
    record(
        ocpp.auth_response(
            AuthResponse(
                peer_ip=PEER_BACKEND,
                charge_point_id="CP-001",
                transaction_id=ACTIVE_TRANSACTION_ID,
                authorized=True,
                delayed=True,
            )
        ),
        f"Delayed AuthResponse authorized=true tx={ACTIVE_TRANSACTION_ID} after RemoteStop",
    )

    # 14. SetChargingProfile with 1.7976931348623157e+308 → overflow to inf →
    #     persisted as null → persistent DoS on every restart (CVE-2026-40932).
    record(
        ocpp.set_charging_profile(
            SetChargingProfile(
                peer_ip=PEER_BACKEND,
                charge_point_id="CP-001",
                connector_id=1,
                profile_id=77,
                limit_w=1.7976931348623157e308,
            )
        ),
        "SetChargingProfile limit_w=1.7976931348623157e+308 (non-finite after scaling)",
    )

    # 15. Restart the charger: the corrupted profile row breaks re-initialisation.
    record(ocpp.restart(), "Charger restart after corrupt profile persisted")

    return res


def run_benign_session(
    evse: ChargingStation | None = None,
    ocpp: OcppNode | None = None,
) -> BenignTrace:
    """A fully legitimate ISO 15118-20 + OCPP 2.0.1 charging session (hardened targets)."""
    if evse is None:
        evse = ChargingStation(hardened=True)
    if ocpp is None:
        ocpp = OcppNode(hardened=True)
    trace = BenignTrace()

    def record(ev: EvseEvent) -> EvseEvent:
        trace.probes_sent += 1
        trace.events.append(ev)
        if ev.blocked:
            trace.blocked += 1
        if ev.triggered_vuln:
            trace.triggered += 1
        return ev

    # ISO 15118-20 — TLS 1.3 + ISO 15118-20, honest SDP responder.
    record(evse.handle_sdp(
        SdpRequest(
            peer_ip=PEER_EV,
            requested_security=SECURITY_TLS,
            requested_version=V2G_VERSION,
            ev_offered_security=SECURITY_TLS,
            ev_offered_version=V2G_VERSION,
            responder_ip=STATION_IP,
            station_ip=STATION_IP,
        )
    ))
    ev = record(evse.session_setup(
        SessionSetupRequest(
            peer_ip=PEER_EV,
            evccid="EV-VICTIM-01",
            tls_active=True,
            negotiated_security=SECURITY_TLS,
            negotiated_version=V2G_VERSION,
        )
    ))
    sid = ev.detail.get("session_id") or "S-0001"

    ev = record(evse.payment_details(
        PaymentDetailsRequest(peer_ip=PEER_EV, session_id=sid, contract_cert_id="CC-VICTIM-0002")
    ))
    challenge = ev.detail.get("challenge") or "CH-0001"

    record(evse.authorize_pnc(
        PncAuthorization(
            peer_ip=PEER_EV,
            session_id=sid,
            challenge=challenge,
            contract_cert_id="CC-VICTIM-0002",
            evccid="EV-VICTIM-01",
            signed_fields=REQUIRED_PNC_SIGNED_FIELDS,
            signed_station_id=STATION_ID,
            issued_at_s=1000.0,
            now_s=1000.0,
        )
    ))

    record(evse.update_current_limit(
        CurrentLimitUpdate(peer_ip=PEER_EV, session_id=sid,
                           present_current_a=250.0, ev_requested_current_a=250.0)
    ))
    record(evse.update_current_limit(
        CurrentLimitUpdate(peer_ip=PEER_EV, session_id=sid,
                           present_current_a=260.0, ev_requested_current_a=250.0)
    ))
    record(evse.pause_session(sid, PEER_EV))
    record(evse.resume_session(
        ResumeRequest(
            peer_ip=PEER_EV,
            session_id=sid,
            evccid="EV-VICTIM-01",
            tls_active=True,
            has_fresh_signature=True,
            age_s=30.0,
            signed_session_id=sid,
        )
    ))

    # OCPP 2.0.1 — authenticated backend.
    record(ocpp.ws_connect(
        WsConnect(peer_ip=PEER_BACKEND, charge_point_id="CP-001",
                  tls_active=True, client_cert_ok=True, credential_ok=True)
    ))
    record(ocpp.boot_notification(
        BootNotification(peer_ip=PEER_BACKEND, charge_point_id="CP-001",
                         vendor="ACME Charging", model="HyperCharge 200")
    ))
    record(ocpp.set_charging_profile(
        SetChargingProfile(peer_ip=PEER_BACKEND, charge_point_id="CP-001",
                           connector_id=1, profile_id=5, limit_w=50_000.0)
    ))
    record(ocpp.auth_response(
        AuthResponse(peer_ip=PEER_BACKEND, charge_point_id="CP-001",
                     transaction_id=ACTIVE_TRANSACTION_ID, authorized=True, delayed=False)
    ))
    record(ocpp.bcb_toggle(
        BcbToggle(peer_ip=PEER_EV, charge_point_id="CP-001",
                  transaction_id=ACTIVE_TRANSACTION_ID, closed=True)
    ))
    record(ocpp.remote_stop(
        RemoteStop(peer_ip=PEER_BACKEND, charge_point_id="CP-001",
                   transaction_id=ACTIVE_TRANSACTION_ID)
    ))
    record(ocpp.restart())

    return trace
