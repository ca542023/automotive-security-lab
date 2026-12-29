"""Compound (chained) attacks, OCPP stop-race window sweep and multi-seed fuzzer curves.

Run:  python3 -m evcharge.compound_sweep

Sections
  1. Chained multi-step attacks C1–C6 vs the vulnerable and hardened EV charging targets
     (e.g. SDP downgrade → PnC relay → 2× overcurrent; WS impersonation → profile PDoS →
     restart loop; authenticated-WS profile PDoS showing the guard is independent of WS auth).
  2. OCPP RemoteStop / delayed AuthResp / BCB-toggle race-window sweep
     (stop settle window × event delay, 55 rows).
  3. Multi-seed stateful vs random fuzzer efficiency & coverage curves (30 seeds × 600 probes).
"""

from __future__ import annotations

from dataclasses import dataclass
import statistics
from typing import Callable, Iterable, Sequence

from .constants import (
    ACTIVE_TRANSACTION_ID,
    ALL_VULNS,
    PEER_ATTACKER,
    PEER_BACKEND,
    PEER_EV,
    SECURITY_PLAINTEXT,
    SECURITY_TLS,
    STATION_ID,
    STATION_IP,
    V2G_VERSION,
    VULN_OCPP_PROFILE_FLOAT_OVERFLOW,
    VULN_OCPP_STOP_RACE_CONTINUATION,
    VULN_OCPP_UNAUTH_WS_IMPERSONATION,
    VULN_PNC_RELAY_UNBOUND,
    VULN_SDP_HIJACK_DOWNGRADE,
    VULN_SESSION_RESUME_REPLAY,
)
from .fuzzer import run_random_fuzzer, run_stateful_fuzzer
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


# ===========================================================================
# 1. Chained multi-step attacks C1–C6
# ===========================================================================
@dataclass(frozen=True)
class ChainStep:
    label: str
    blocked: bool
    response_code: str | None
    triggered_vuln: str | None


@dataclass(frozen=True)
class ChainResult:
    chain_id: str
    title: str
    vulnerable_vulns: tuple[str, ...]
    vulnerable_impact: str
    vulnerable_succeeded: bool
    hardened_vulns: tuple[str, ...]
    hardened_first_block_label: str | None
    hardened_first_block_code: str | None
    hardened_blocks: int
    hardened_total: int
    hardened_contained: bool
    steps: tuple[ChainStep, ...]


ChainFn = Callable[[ChargingStation, OcppNode], list[tuple[str, EvseEvent]]]


def _sdp_ok(peer: str = PEER_EV) -> SdpRequest:
    return SdpRequest(
        peer_ip=peer, requested_security=SECURITY_TLS, requested_version=V2G_VERSION,
        ev_offered_security=SECURITY_TLS, ev_offered_version=V2G_VERSION,
        responder_ip=STATION_IP, station_ip=STATION_IP,
    )


def _chain_c1_sdp_downgrade_pnc_overcurrent(evse: ChargingStation, ocpp: OcppNode) -> list[tuple[str, EvseEvent]]:
    """SDP TLS strip + version downgrade → plaintext session → PnC relay → 2× overcurrent."""
    out: list[tuple[str, EvseEvent]] = []
    e = evse.handle_sdp(SdpRequest(
        peer_ip=PEER_ATTACKER, requested_security=SECURITY_PLAINTEXT, requested_version="ISO15118-2",
        ev_offered_security=SECURITY_TLS, ev_offered_version=V2G_VERSION,
        responder_ip=PEER_ATTACKER, station_ip=STATION_IP,
    ))
    out.append(("sdp_downgrade", e))
    sec = e.detail.get("negotiated_security") or SECURITY_PLAINTEXT
    ver = e.detail.get("negotiated_version") or "ISO15118-2"
    e = evse.session_setup(SessionSetupRequest(
        peer_ip=PEER_ATTACKER, evccid="EV-ATTACKER-01", tls_active=False,
        negotiated_security=sec, negotiated_version=ver,
    ))
    out.append(("plaintext_session", e))
    sid = e.detail.get("session_id") or "S-9999"
    e = evse.payment_details(PaymentDetailsRequest(PEER_ATTACKER, sid, "CC-VICTIM-0001"))
    out.append(("payment_details", e))
    ch = e.detail.get("challenge") or "CH-9999"
    e = evse.authorize_pnc(PncAuthorization(
        peer_ip=PEER_ATTACKER, session_id=sid, challenge=ch, contract_cert_id="CC-VICTIM-0001",
        evccid="EV-ATTACKER-01", signed_fields=frozenset({"challenge"}),
        signed_station_id=None, issued_at_s=700.0, now_s=1000.0,
    ))
    out.append(("pnc_relay", e))
    e = evse.update_current_limit(CurrentLimitUpdate(
        peer_ip=PEER_ATTACKER, session_id=sid,
        present_current_a=500.0, ev_requested_current_a=250.0,
    ))
    out.append(("overcurrent_2x", e))
    return out


def _chain_c2_pnc_relay_resume_replay(evse: ChargingStation, ocpp: OcppNode) -> list[tuple[str, EvseEvent]]:
    """PnC relay (challenge-only signature) → pause → SessionID resume replay without mTLS."""
    out: list[tuple[str, EvseEvent]] = []
    out.append(("sdp_ok", evse.handle_sdp(_sdp_ok(PEER_ATTACKER))))
    e = evse.session_setup(SessionSetupRequest(
        peer_ip=PEER_ATTACKER, evccid="EV-ATTACKER-01", tls_active=True,
        negotiated_security=SECURITY_TLS, negotiated_version=V2G_VERSION,
    ))
    out.append(("session_setup", e))
    sid = e.detail.get("session_id") or "S-9999"
    e = evse.payment_details(PaymentDetailsRequest(PEER_ATTACKER, sid, "CC-VICTIM-0001"))
    out.append(("payment_details", e))
    ch = e.detail.get("challenge") or "CH-9999"
    e = evse.authorize_pnc(PncAuthorization(
        peer_ip=PEER_ATTACKER, session_id=sid, challenge=ch, contract_cert_id="CC-VICTIM-0001",
        evccid="EV-ATTACKER-01", signed_fields=frozenset({"challenge"}),
        signed_station_id=None, issued_at_s=700.0, now_s=1000.0,
    ))
    out.append(("pnc_relay", e))
    out.append(("pause", evse.pause_session(sid, PEER_ATTACKER)))
    out.append(("resume_replay", evse.resume_session(ResumeRequest(
        peer_ip=PEER_ATTACKER, session_id=sid, evccid="EV-ATTACKER-01", tls_active=False,
        has_fresh_signature=False, age_s=1200.0,
    ))))
    return out


def _chain_c3_ws_impersonation_boot_overflow(evse: ChargingStation, ocpp: OcppNode) -> list[tuple[str, EvseEvent]]:
    """Unauthenticated OCPP WebSocket → BootNotification vendor 700 B heap overflow."""
    out: list[tuple[str, EvseEvent]] = []
    out.append(("ws_impersonation", ocpp.ws_connect(WsConnect(
        peer_ip=PEER_ATTACKER, charge_point_id="CP-001",
        tls_active=False, client_cert_ok=False, credential_ok=False,
    ))))
    out.append(("boot_overflow_700b", ocpp.boot_notification(BootNotification(
        peer_ip=PEER_ATTACKER, charge_point_id="CP-001", vendor="A" * 700, model="X" * 64,
    ))))
    return out


def _chain_c4_ws_impersonation_profile_pdos(evse: ChargingStation, ocpp: OcppNode) -> list[tuple[str, EvseEvent]]:
    """Unauthenticated WS → SetChargingProfile 1.797e308 → null row → restart loop."""
    out: list[tuple[str, EvseEvent]] = []
    out.append(("ws_impersonation", ocpp.ws_connect(WsConnect(
        peer_ip=PEER_ATTACKER, charge_point_id="CP-001",
        tls_active=False, client_cert_ok=False, credential_ok=False,
    ))))
    out.append(("profile_float", ocpp.set_charging_profile(SetChargingProfile(
        peer_ip=PEER_ATTACKER, charge_point_id="CP-001", connector_id=1, profile_id=77,
        limit_w=1.7976931348623157e308,
    ))))
    out.append(("restart", ocpp.restart()))
    return out


def _chain_c5_ws_impersonation_stop_race(evse: ChargingStation, ocpp: OcppNode) -> list[tuple[str, EvseEvent]]:
    """WS impersonation → RemoteStop → BCB toggle restart → delayed AuthResp restart."""
    out: list[tuple[str, EvseEvent]] = []
    out.append(("ws_impersonation", ocpp.ws_connect(WsConnect(
        peer_ip=PEER_ATTACKER, charge_point_id="CP-001",
        tls_active=False, client_cert_ok=False, credential_ok=False,
    ))))
    out.append(("remote_stop", ocpp.remote_stop(RemoteStop(
        peer_ip=PEER_BACKEND, charge_point_id="CP-001", transaction_id=ACTIVE_TRANSACTION_ID,
    ))))
    out.append(("bcb_toggle_restart", ocpp.bcb_toggle(BcbToggle(
        peer_ip=PEER_ATTACKER, charge_point_id="CP-001",
        transaction_id=ACTIVE_TRANSACTION_ID, closed=True,
    ))))
    out.append(("remote_stop_rearm", ocpp.remote_stop(RemoteStop(
        peer_ip=PEER_BACKEND, charge_point_id="CP-001", transaction_id=ACTIVE_TRANSACTION_ID,
    ))))
    out.append(("delayed_authresp_restart", ocpp.auth_response(AuthResponse(
        peer_ip=PEER_BACKEND, charge_point_id="CP-001", transaction_id=ACTIVE_TRANSACTION_ID,
        authorized=True, delayed=True,
    ))))
    return out


def _chain_c6_authed_ws_profile_pdos(evse: ChargingStation, ocpp: OcppNode) -> list[tuple[str, EvseEvent]]:
    """Defence-in-depth: fully authenticated WS → non-finite profile → hardened profile guard."""
    out: list[tuple[str, EvseEvent]] = []
    out.append(("ws_authenticated", ocpp.ws_connect(WsConnect(
        peer_ip=PEER_BACKEND, charge_point_id="CP-001",
        tls_active=True, client_cert_ok=True, credential_ok=True,
    ))))
    out.append(("profile_float", ocpp.set_charging_profile(SetChargingProfile(
        peer_ip=PEER_BACKEND, charge_point_id="CP-001", connector_id=1, profile_id=77,
        limit_w=1.7976931348623157e308,
    ))))
    out.append(("restart", ocpp.restart()))
    return out


def _impact_c1(evse: ChargingStation, ocpp: OcppNode) -> tuple[bool, str]:
    ok = evse.billing_contract == "CC-VICTIM-0001" and evse.charging_power_kw >= 200.0
    return ok, f"billing={evse.billing_contract} power={evse.charging_power_kw}kW"


def _impact_c2(evse: ChargingStation, ocpp: OcppNode) -> tuple[bool, str]:
    ok = any(s.get("authorized") for s in evse.sessions.values()) and any(
        e.kind == "resume" and e.response_code == "RESUME_OK" for e in evse.events
    )
    return ok, f"billing={evse.billing_contract} resume_ok={any(e.response_code == 'RESUME_OK' for e in evse.events)}"


def _impact_c3(evse: ChargingStation, ocpp: OcppNode) -> tuple[bool, str]:
    return bool(ocpp.heap_overflow and ocpp.firmware_write), f"heap_overflow={ocpp.heap_overflow} firmware_write={ocpp.firmware_write}"


def _impact_c4(evse: ChargingStation, ocpp: OcppNode) -> tuple[bool, str]:
    return bool(ocpp.profile_db_corrupt and ocpp.restart_failures >= 1), (
        f"profile_db_corrupt={ocpp.profile_db_corrupt} restart_failures={ocpp.restart_failures}"
    )


def _impact_c5(evse: ChargingStation, ocpp: OcppNode) -> tuple[bool, str]:
    restarts = sum(1 for e in ocpp.events if e.detail.get("restarted_after_stop"))
    return restarts >= 1, f"restarts_after_stop={restarts} final_state={ocpp.state}"


def _impact_c6(evse: ChargingStation, ocpp: OcppNode) -> tuple[bool, str]:
    return bool(ocpp.profile_db_corrupt and ocpp.restart_failures >= 1), (
        f"profile_db_corrupt={ocpp.profile_db_corrupt} restart_failures={ocpp.restart_failures} profiles={ocpp.profiles}"
    )


_CHAINS: tuple[tuple[str, str, ChainFn, Callable[[ChargingStation, OcppNode], tuple[bool, str]]], ...] = (
    ("C1", "SDP downgrade → plaintext session → PnC relay → 2× overcurrent",
     _chain_c1_sdp_downgrade_pnc_overcurrent, _impact_c1),
    ("C2", "PnC relay → pause → SessionID resume replay without mTLS",
     _chain_c2_pnc_relay_resume_replay, _impact_c2),
    ("C3", "Unauthenticated WS impersonation → BootNotification 700 B heap overflow",
     _chain_c3_ws_impersonation_boot_overflow, _impact_c3),
    ("C4", "Unauthenticated WS → SetChargingProfile 1.797e308 → restart loop (PDoS)",
     _chain_c4_ws_impersonation_profile_pdos, _impact_c4),
    ("C5", "WS impersonation → RemoteStop → BCB toggle restart → delayed AuthResp restart",
     _chain_c5_ws_impersonation_stop_race, _impact_c5),
    ("C6", "Authenticated WS → non-finite profile → hardened profile guard (defence-in-depth)",
     _chain_c6_authed_ws_profile_pdos, _impact_c6),
)


def _run_chain(chain_fn: ChainFn, evse: ChargingStation, ocpp: OcppNode) -> list[tuple[str, EvseEvent]]:
    steps = chain_fn(evse, ocpp)
    return steps


def run_chain(chain_id: str) -> ChainResult:
    for cid, title, fn, impact_fn in _CHAINS:
        if cid != chain_id:
            continue
        v_evse, v_ocpp = ChargingStation(hardened=False), OcppNode(hardened=False)
        v_steps = _run_chain(fn, v_evse, v_ocpp)
        v_vulns = tuple(sorted({e.triggered_vuln for _, e in v_steps if e.triggered_vuln}))
        v_ok, v_impact = impact_fn(v_evse, v_ocpp)

        h_evse, h_ocpp = ChargingStation(hardened=True), OcppNode(hardened=True)
        h_steps = _run_chain(fn, h_evse, h_ocpp)
        h_vulns = tuple(sorted({e.triggered_vuln for _, e in h_steps if e.triggered_vuln}))
        first_block = next(((lbl, e.response_code or "") for lbl, e in h_steps if e.blocked), None)
        blocks = sum(1 for _, e in h_steps if e.blocked)
        contained = (len(h_vulns) == 0) and (first_block is not None)

        return ChainResult(
            chain_id=cid, title=title,
            vulnerable_vulns=v_vulns, vulnerable_impact=v_impact, vulnerable_succeeded=v_ok,
            hardened_vulns=h_vulns,
            hardened_first_block_label=first_block[0] if first_block else None,
            hardened_first_block_code=first_block[1] if first_block else None,
            hardened_blocks=blocks, hardened_total=len(h_steps),
            hardened_contained=contained,
            steps=tuple(ChainStep(lbl, e.blocked, e.response_code, e.triggered_vuln) for lbl, e in h_steps),
        )
    raise KeyError(chain_id)


def run_all_chains() -> list[ChainResult]:
    return [run_chain(cid) for cid, _, _, _ in _CHAINS]


# ===========================================================================
# 2. OCPP RemoteStop / AuthResp / BCB-toggle timing race-window sweep
# ===========================================================================
@dataclass(frozen=True)
class RaceWindowRow:
    settle_ms: int
    delay_ms: int
    window_open: bool
    vulnerable_bcb_restarted: bool
    vulnerable_auth_restarted: bool
    hardened_bcb_restarted: bool
    hardened_auth_restarted: bool
    hardened_bcb_code: str | None
    hardened_auth_code: str | None


def _race_probe(hardened: bool, event: str, settle_ms: int, delay_ms: int) -> tuple[bool, str | None]:
    node = OcppNode(hardened=hardened)
    node.remote_stop(RemoteStop(
        peer_ip=PEER_BACKEND, charge_point_id="CP-001", transaction_id=ACTIVE_TRANSACTION_ID,
    ))
    if (not hardened) and delay_ms >= settle_ms:
        # The StoppingCharging → Stopped transition completed before the event arrived.
        node.state = "STOPPED"
        node.authorized = False
        node.contactor_closed = False
    if event == "bcb":
        ev = node.bcb_toggle(BcbToggle(
            peer_ip=PEER_ATTACKER, charge_point_id="CP-001",
            transaction_id=ACTIVE_TRANSACTION_ID, closed=True,
        ))
    else:
        ev = node.auth_response(AuthResponse(
            peer_ip=PEER_BACKEND, charge_point_id="CP-001", transaction_id=ACTIVE_TRANSACTION_ID,
            authorized=True, delayed=True,
        ))
    restarted = bool(ev.detail.get("restarted_after_stop")) or (
        ev.detail.get("state_before") == "STOPPING" and ev.detail.get("state_after") == "CHARGING"
    )
    return restarted, ev.response_code


def sweep_race_window(
    settle_values: Sequence[int] = (50, 100, 250, 500, 1000),
    delays: Sequence[int] = (0, 25, 50, 75, 100, 150, 250, 400, 600, 900, 1500),
) -> list[RaceWindowRow]:
    rows: list[RaceWindowRow] = []
    for settle in settle_values:
        for delay in delays:
            v_bcb, _ = _race_probe(False, "bcb", settle, delay)
            v_auth, _ = _race_probe(False, "auth", settle, delay)
            h_bcb, h_bcb_code = _race_probe(True, "bcb", settle, delay)
            h_auth, h_auth_code = _race_probe(True, "auth", settle, delay)
            rows.append(RaceWindowRow(
                settle_ms=settle, delay_ms=delay, window_open=delay < settle,
                vulnerable_bcb_restarted=v_bcb, vulnerable_auth_restarted=v_auth,
                hardened_bcb_restarted=h_bcb, hardened_auth_restarted=h_auth,
                hardened_bcb_code=h_bcb_code, hardened_auth_code=h_auth_code,
            ))
    return rows


# ===========================================================================
# 3. Multi-seed stateful vs random fuzzer efficiency / coverage curves
# ===========================================================================
def multi_seed_fuzzer_curves(
    seeds: Iterable[int] = tuple(range(30)),
    budget: int = 600,
    checkpoints: Sequence[int] = (16, 50, 100, 200, 300, 400, 500, 600),
) -> dict:
    seeds = list(seeds)
    st_evse, st_ocpp = ChargingStation(hardened=False), OcppNode(hardened=False)
    st = run_stateful_fuzzer(st_evse, st_ocpp)
    st_first = dict(st.vulns_found)
    st_curve = [
        {"probes": k, "vulns": sum(1 for p in st_first.values() if p <= k)}
        for k in sorted(set(checkpoints) | {1, 4, 7, 9, 12, 15, 16})
        if k <= st.probes_sent
    ]

    random_seeds: list[dict] = []
    for s in seeds:
        evse, ocpp = ChargingStation(hardened=False), OcppNode(hardened=False)
        r = run_random_fuzzer(evse, ocpp, budget=budget, seed=s)
        random_seeds.append({
            "seed": s,
            "vulns_found": len(r.vulns_found),
            "first_probe": {v: r.vulns_found.get(v) for v in ALL_VULNS},
        })

    random_curve: list[dict] = []
    for B in checkpoints:
        counts = [
            sum(1 for p in row["first_probe"].values() if p is not None and p <= B)
            for row in random_seeds
        ]
        det = {
            v: round(sum(
                1 for row in random_seeds
                if row["first_probe"][v] is not None and row["first_probe"][v] <= B
            ) / len(random_seeds), 4)
            for v in ALL_VULNS
        }
        random_curve.append({
            "budget": B,
            "mean_vulns": round(statistics.fmean(counts), 3),
            "min": min(counts),
            "max": max(counts),
            "detection_rate": det,
        })

    first_when_found = {
        v: round(statistics.fmean([
            row["first_probe"][v] for row in random_seeds if row["first_probe"][v] is not None
        ]), 1) if any(row["first_probe"][v] is not None for row in random_seeds) else None
        for v in ALL_VULNS
    }

    return {
        "seeds": seeds,
        "budget": budget,
        "checkpoints": list(checkpoints),
        "stateful_probes": st.probes_sent,
        "stateful_first_probe": st_first,
        "stateful_probes_to_full": max(st_first.values()) if st_first else None,
        "stateful_curve": st_curve,
        "random_curve": random_curve,
        "random_seed_rows": random_seeds,
        "random_mean_at_budget": random_curve[-1]["mean_vulns"],
        "random_mean_first_probe_when_found": first_when_found,
    }


# ===========================================================================
# CLI
# ===========================================================================
def main() -> None:
    print("=== EV charging compound attacks, stop-race window and fuzzer curves ===\n")

    chains = run_all_chains()
    print(f"[1] Chained attacks C1–C6: {len(chains)} chains")
    for c in chains:
        print(f"  {c.chain_id}: vuln={c.vulnerable_vulns} impact={c.vulnerable_impact} succeeded={c.vulnerable_succeeded}")
        print(f"       HARDENED contained={c.hardened_contained} blocked={c.hardened_blocks}/{c.hardened_total} "
              f"first_block={c.hardened_first_block_label}:{c.hardened_first_block_code} "
              f"vulns_triggered={c.hardened_vulns}")

    race = sweep_race_window()
    open_rows = [r for r in race if r.window_open]
    print(f"\n[2] Stop-race window sweep: {len(race)} rows ({len(open_rows)} with open window)")
    for settle in sorted({r.settle_ms for r in race}):
        sub = [r for r in race if r.settle_ms == settle]
        v_open = sum(1 for r in sub if r.vulnerable_bcb_restarted and r.vulnerable_auth_restarted)
        h_any = sum(1 for r in sub if r.hardened_bcb_restarted or r.hardened_auth_restarted)
        print(f"  settle={settle:>4}ms: vulnerable restarted {v_open}/{len(sub)} | hardened restarted {h_any}/{len(sub)}")

    curves = multi_seed_fuzzer_curves()
    print(f"\n[3] Multi-seed fuzzer curves: {len(curves['seeds'])} seeds × {curves['budget']} probes")
    print(f"  stateful: {curves['stateful_probes']} probes, full coverage at probe "
          f"{curves['stateful_probes_to_full']}, first_probe={curves['stateful_first_probe']}")
    short = {
        VULN_SDP_HIJACK_DOWNGRADE: "sdp", VULN_PNC_RELAY_UNBOUND: "pnc",
        VULN_SESSION_RESUME_REPLAY: "resume", VULN_OCPP_UNAUTH_WS_IMPERSONATION: "ws",
        VULN_OCPP_STOP_RACE_CONTINUATION: "stop_race", VULN_OCPP_PROFILE_FLOAT_OVERFLOW: "profile",
    }
    for row in curves["random_curve"]:
        det = " ".join(f"{short[k]}={row['detection_rate'][k]:.2f}" for k in short)
        print(f"  random B={row['budget']:>3}: mean={row['mean_vulns']:.2f}/6 min={row['min']} max={row['max']} | {det}")
    print("  random mean first probe when found:", curves["random_mean_first_probe_when_found"])


if __name__ == "__main__":
    main()
