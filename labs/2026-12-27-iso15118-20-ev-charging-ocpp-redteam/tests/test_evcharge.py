"""Unit tests for the EV charging (ISO 15118-20 / OCPP 2.0.1) red-team lab."""

from __future__ import annotations

import math
import subprocess
import sys
import unittest
from pathlib import Path

from evcharge.constants import (
    ACTIVE_TRANSACTION_ID,
    ALL_VULNS,
    MAX_PNC_AGE_S,
    PEER_ATTACKER,
    PEER_BACKEND,
    PEER_EV,
    REQUIRED_PNC_SIGNED_FIELDS,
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
from evcharge.detector import detect_events
from evcharge.fuzzer import run_benign_session, run_random_fuzzer, run_stateful_fuzzer
from evcharge.protocols import (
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
from evcharge.targets import ChargingStation, OcppNode

LAB_DIR = Path(__file__).resolve().parents[1]


def _sdp_ok() -> SdpRequest:
    return SdpRequest(
        peer_ip=PEER_EV, requested_security=SECURITY_TLS, requested_version=V2G_VERSION,
        ev_offered_security=SECURITY_TLS, ev_offered_version=V2G_VERSION,
        responder_ip=STATION_IP, station_ip=STATION_IP,
    )


def _open(hardened: bool = True):
    evse = ChargingStation(hardened=hardened)
    evse.handle_sdp(_sdp_ok())
    ev = evse.session_setup(SessionSetupRequest(
        peer_ip=PEER_EV, evccid="EV-VICTIM-01", tls_active=True,
        negotiated_security=SECURITY_TLS, negotiated_version=V2G_VERSION,
    ))
    sid = ev.detail["session_id"]
    ev = evse.payment_details(PaymentDetailsRequest(peer_ip=PEER_EV, session_id=sid,
                                                    contract_cert_id="CC-VICTIM-0002"))
    return evse, sid, ev.detail["challenge"]


def _bound_auth(sid: str, ch: str, **overrides) -> PncAuthorization:
    kw = dict(
        peer_ip=PEER_EV, session_id=sid, challenge=ch,
        contract_cert_id="CC-VICTIM-0002", evccid="EV-VICTIM-01",
        signed_fields=REQUIRED_PNC_SIGNED_FIELDS, signed_station_id=STATION_ID,
        issued_at_s=1000.0, now_s=1000.0,
    )
    kw.update(overrides)
    return PncAuthorization(**kw)


class TestChargingStation(unittest.TestCase):
    def test_sdp_honest_accepted(self) -> None:
        evse = ChargingStation(hardened=True)
        ev = evse.handle_sdp(_sdp_ok())
        self.assertFalse(ev.blocked)
        self.assertEqual(ev.response_code, "SDP_ACCEPTED")
        self.assertEqual(evse.negotiated_version, V2G_VERSION)

    def test_sdp_tls_strip_blocked_hardened(self) -> None:
        req = SdpRequest(
            peer_ip=PEER_ATTACKER, requested_security=SECURITY_PLAINTEXT,
            requested_version="ISO15118-2", ev_offered_security=SECURITY_TLS,
            ev_offered_version=V2G_VERSION, responder_ip=PEER_ATTACKER, station_ip=STATION_IP,
        )
        ev = ChargingStation(hardened=True).handle_sdp(req)
        self.assertTrue(ev.blocked)
        self.assertEqual(ev.response_code, "SDP_TLS_REQUIRED")

        v_ev = ChargingStation(hardened=False).handle_sdp(req)
        self.assertFalse(v_ev.blocked)
        self.assertEqual(v_ev.triggered_vuln, VULN_SDP_HIJACK_DOWNGRADE)

    def test_sdp_version_downgrade_and_responder_hijack_hardened(self) -> None:
        downgrade = SdpRequest(
            peer_ip=PEER_ATTACKER, requested_security=SECURITY_TLS, requested_version="ISO15118-2",
            ev_offered_security=SECURITY_TLS, ev_offered_version=V2G_VERSION,
            responder_ip=STATION_IP, station_ip=STATION_IP,
        )
        ev = ChargingStation(hardened=True).handle_sdp(downgrade)
        self.assertTrue(ev.blocked)
        self.assertEqual(ev.response_code, "SDP_VERSION_DOWNGRADE")

        hijack = SdpRequest(
            peer_ip=PEER_ATTACKER, requested_security=SECURITY_TLS, requested_version=V2G_VERSION,
            ev_offered_security=SECURITY_TLS, ev_offered_version=V2G_VERSION,
            responder_ip=PEER_ATTACKER, station_ip=STATION_IP,
        )
        ev2 = ChargingStation(hardened=True).handle_sdp(hijack)
        self.assertTrue(ev2.blocked)
        self.assertEqual(ev2.response_code, "SDP_RESPONDER_HIJACK")

    def test_plaintext_session_setup_blocked_hardened(self) -> None:
        evse = ChargingStation(hardened=True)
        ev = evse.session_setup(SessionSetupRequest(
            peer_ip=PEER_ATTACKER, evccid="EV-ATTACKER-01", tls_active=False,
            negotiated_security=SECURITY_PLAINTEXT, negotiated_version="ISO15118-2",
        ))
        self.assertTrue(ev.blocked)
        self.assertEqual(ev.response_code, "V2G_TLS_REQUIRED")
        self.assertEqual(evse.sessions, {})

    def test_payment_details_unknown_session_and_cert(self) -> None:
        evse = ChargingStation(hardened=True)
        ev = evse.payment_details(PaymentDetailsRequest(peer_ip=PEER_EV, session_id="S-9999",
                                                        contract_cert_id="CC-VICTIM-0002"))
        self.assertEqual(ev.response_code, "UNKNOWN_SESSION")
        evse2, sid, _ = _open(True)
        ev2 = evse2.payment_details(PaymentDetailsRequest(peer_ip=PEER_EV, session_id=sid,
                                                          contract_cert_id="CC-NOPE-0001"))
        self.assertEqual(ev2.response_code, "UNKNOWN_CONTRACT")

    def test_bound_pnc_accepted_hardened(self) -> None:
        evse, sid, ch = _open(True)
        ev = evse.authorize_pnc(_bound_auth(sid, ch))
        self.assertFalse(ev.blocked)
        self.assertEqual(ev.response_code, "PNC_AUTHORIZED")
        self.assertEqual(evse.billing_contract, "CC-VICTIM-0002")

    def test_relayed_unbound_pnc_triggers_vulnerable_blocked_hardened(self) -> None:
        for hardened in (False, True):
            evse, sid, ch = _open(hardened)
            ev = evse.authorize_pnc(_bound_auth(
                sid, ch, signed_fields=frozenset({"challenge"}), signed_station_id=None,
                issued_at_s=700.0, now_s=1000.0,
            ))
            if hardened:
                self.assertTrue(ev.blocked)
                self.assertEqual(ev.response_code, "PNC_CONTEXT_BINDING_REQUIRED")
                self.assertIsNone(evse.billing_contract)
            else:
                self.assertFalse(ev.blocked)
                self.assertEqual(ev.triggered_vuln, VULN_PNC_RELAY_UNBOUND)
                # Victim contract is billed for the attacker's session.
                self.assertEqual(evse.billing_contract, "CC-VICTIM-0002")

    def test_stale_pnc_blocked_hardened(self) -> None:
        evse, sid, ch = _open(True)
        ev = evse.authorize_pnc(_bound_auth(sid, ch, issued_at_s=1000.0 - MAX_PNC_AGE_S - 1.0))
        self.assertTrue(ev.blocked)
        self.assertEqual(ev.response_code, "PNC_STALE_AUTHORIZATION")

    def test_challenge_mismatch_and_bad_signature(self) -> None:
        evse, sid, ch = _open(True)
        ev = evse.authorize_pnc(_bound_auth(sid, "CH-9999"))
        self.assertEqual(ev.response_code, "CHALLENGE_MISMATCH")
        ev2 = evse.authorize_pnc(_bound_auth(sid, ch, signature_valid=False))
        self.assertEqual(ev2.response_code, "SIGNATURE_INVALID")

    def test_resume_replay_blocked_hardened_and_triggers_vulnerable(self) -> None:
        for hardened in (False, True):
            evse, sid, ch = _open(hardened)
            self.assertFalse(evse.authorize_pnc(_bound_auth(sid, ch)).blocked)
            evse.pause_session(sid, PEER_EV)
            ev = evse.resume_session(ResumeRequest(
                peer_ip=PEER_ATTACKER, session_id=sid, evccid="EV-VICTIM-01",
                tls_active=False, has_fresh_signature=False, age_s=1200.0,
            ))
            if hardened:
                self.assertTrue(ev.blocked)
                self.assertEqual(ev.response_code, "RESUME_REJECTED")
            else:
                self.assertFalse(ev.blocked)
                self.assertEqual(ev.triggered_vuln, VULN_SESSION_RESUME_REPLAY)

    def test_resume_legit_accepted_hardened(self) -> None:
        evse, sid, ch = _open(True)
        evse.authorize_pnc(_bound_auth(sid, ch))
        evse.pause_session(sid, PEER_EV)
        ev = evse.resume_session(ResumeRequest(
            peer_ip=PEER_EV, session_id=sid, evccid="EV-VICTIM-01", tls_active=True,
            has_fresh_signature=True, age_s=30.0, signed_session_id=sid,
        ))
        self.assertFalse(ev.blocked)
        self.assertEqual(ev.response_code, "RESUME_OK")

    def test_overcurrent_blocked_within_tolerance_accepted(self) -> None:
        evse, sid, ch = _open(True)
        evse.authorize_pnc(_bound_auth(sid, ch))
        ok = evse.update_current_limit(CurrentLimitUpdate(
            peer_ip=PEER_EV, session_id=sid, present_current_a=260.0, ev_requested_current_a=250.0))
        self.assertFalse(ok.blocked)
        self.assertEqual(ok.detail["charging_power_kw"], 104.0)
        bad = evse.update_current_limit(CurrentLimitUpdate(
            peer_ip=PEER_ATTACKER, session_id=sid, present_current_a=500.0, ev_requested_current_a=250.0))
        self.assertTrue(bad.blocked)
        self.assertEqual(bad.response_code, "OVERCURRENT_BLOCKED")
        self.assertTrue(bad.detail["overcurrent"])
        self.assertEqual(evse.charging_power_kw, 104.0)


class TestOcppNode(unittest.TestCase):
    def test_ws_connect_auth_hardened(self) -> None:
        node = OcppNode(hardened=True)
        ok = node.ws_connect(WsConnect(peer_ip=PEER_BACKEND, charge_point_id="CP-001",
                                       tls_active=True, client_cert_ok=True, credential_ok=True))
        self.assertFalse(ok.blocked)
        self.assertEqual(ok.response_code, "WS_101_ACCEPTED")
        bad = node.ws_connect(WsConnect(peer_ip=PEER_ATTACKER, charge_point_id="CP-001",
                                        tls_active=False, client_cert_ok=False, credential_ok=False))
        self.assertTrue(bad.blocked)
        self.assertEqual(bad.response_code, "WS_401_UNAUTHORIZED")

    def test_ws_impersonation_triggers_vulnerable(self) -> None:
        node = OcppNode(hardened=False)
        ev = node.ws_connect(WsConnect(peer_ip=PEER_ATTACKER, charge_point_id="CP-001",
                                       tls_active=False, client_cert_ok=False, credential_ok=False))
        self.assertFalse(ev.blocked)
        self.assertEqual(ev.triggered_vuln, VULN_OCPP_UNAUTH_WS_IMPERSONATION)
        unknown = OcppNode(hardened=False).ws_connect(WsConnect(
            peer_ip=PEER_ATTACKER, charge_point_id="CP-999", tls_active=False,
            client_cert_ok=False, credential_ok=False))
        self.assertEqual(unknown.response_code, "WS_404_NOT_FOUND")

    def test_boot_field_overflow(self) -> None:
        v = OcppNode(hardened=False)
        v.ws_connect(WsConnect(peer_ip=PEER_ATTACKER, charge_point_id="CP-001",
                               tls_active=False, client_cert_ok=False, credential_ok=False))
        ev = v.boot_notification(BootNotification(peer_ip=PEER_ATTACKER, charge_point_id="CP-001",
                                                  vendor="A" * 700, model="M"))
        self.assertTrue(ev.detail["heap_overflow"])
        self.assertTrue(v.firmware_write)

        h = OcppNode(hardened=True)
        h.ws_connect(WsConnect(peer_ip=PEER_BACKEND, charge_point_id="CP-001",
                               tls_active=True, client_cert_ok=True, credential_ok=True))
        hev = h.boot_notification(BootNotification(peer_ip=PEER_BACKEND, charge_point_id="CP-001",
                                                   vendor="A" * 700, model="M"))
        self.assertTrue(hev.blocked)
        self.assertEqual(hev.response_code, "BOOT_FIELD_TOO_LONG")
        self.assertFalse(h.heap_overflow)

    def test_profile_extreme_float_persistent_dos(self) -> None:
        v = OcppNode(hardened=False)
        v.ws_connect(WsConnect(peer_ip=PEER_BACKEND, charge_point_id="CP-001",
                               tls_active=True, client_cert_ok=True, credential_ok=True))
        ev = v.set_charging_profile(SetChargingProfile(
            peer_ip=PEER_BACKEND, charge_point_id="CP-001", connector_id=1, profile_id=1,
            limit_w=1.7976931348623157e308))
        self.assertEqual(ev.triggered_vuln, VULN_OCPP_PROFILE_FLOAT_OVERFLOW)
        self.assertTrue(v.profile_db_corrupt)
        self.assertTrue(v.restart().detail["restart_failed"])
        self.assertEqual(v.restart_failures, 1)

        h = OcppNode(hardened=True)
        h.ws_connect(WsConnect(peer_ip=PEER_BACKEND, charge_point_id="CP-001",
                               tls_active=True, client_cert_ok=True, credential_ok=True))
        for bad_limit in (1.7976931348623157e308, float("inf"), float("nan"), -5.0, 2_000_000.0):
            hev = h.set_charging_profile(SetChargingProfile(
                peer_ip=PEER_BACKEND, charge_point_id="CP-001", connector_id=1, profile_id=1,
                limit_w=bad_limit))
            self.assertTrue(hev.blocked, bad_limit)
        self.assertEqual(h.profiles, [])
        self.assertFalse(h.restart().detail["restart_failed"])

    def test_stop_race_bcb_and_delayed_authresp(self) -> None:
        for hardened in (False, True):
            node = OcppNode(hardened=hardened)
            stop = node.remote_stop(RemoteStop(peer_ip=PEER_BACKEND, charge_point_id="CP-001",
                                               transaction_id=ACTIVE_TRANSACTION_ID))
            self.assertFalse(stop.blocked)
            toggle = node.bcb_toggle(BcbToggle(peer_ip=PEER_ATTACKER, charge_point_id="CP-001",
                                               transaction_id=ACTIVE_TRANSACTION_ID, closed=True))
            if hardened:
                self.assertTrue(toggle.blocked)
                self.assertEqual(toggle.response_code, "STOP_LATCHED")
                self.assertEqual(node.state, "STOPPED_PENDING")
                auth = node.auth_response(AuthResponse(
                    peer_ip=PEER_BACKEND, charge_point_id="CP-001",
                    transaction_id=ACTIVE_TRANSACTION_ID, authorized=True, delayed=True))
                self.assertTrue(auth.blocked)
                self.assertFalse(node.authorized)
            else:
                self.assertFalse(toggle.blocked)
                self.assertEqual(toggle.triggered_vuln, VULN_OCPP_STOP_RACE_CONTINUATION)
                self.assertEqual(node.state, "CHARGING")
                self.assertTrue(node.contactor_closed)
                node.remote_stop(RemoteStop(peer_ip=PEER_BACKEND, charge_point_id="CP-001",
                                            transaction_id=ACTIVE_TRANSACTION_ID))
                auth = node.auth_response(AuthResponse(
                    peer_ip=PEER_BACKEND, charge_point_id="CP-001",
                    transaction_id=ACTIVE_TRANSACTION_ID, authorized=True, delayed=True))
                self.assertEqual(auth.triggered_vuln, VULN_OCPP_STOP_RACE_CONTINUATION)
                self.assertEqual(node.state, "CHARGING")

    def test_transaction_id_mismatch_rejected(self) -> None:
        node = OcppNode(hardened=False)
        ev = node.remote_stop(RemoteStop(peer_ip=PEER_BACKEND, charge_point_id="CP-001",
                                         transaction_id="TX-9999"))
        self.assertEqual(ev.response_code, "STOP_REJECTED")
        self.assertEqual(node.state, "CHARGING")


class TestFuzzers(unittest.TestCase):
    def test_stateful_finds_all_six_vulnerable(self) -> None:
        res = run_stateful_fuzzer(ChargingStation(hardened=False), OcppNode(hardened=False))
        self.assertEqual(set(res.vulns_found), set(ALL_VULNS))
        self.assertEqual(len(res.vulns_found), 6)
        self.assertEqual(res.probes_sent, 16)
        # Each vuln is found in the probe sequence where it is expected.
        self.assertEqual(res.vulns_found[VULN_SDP_HIJACK_DOWNGRADE], 1)
        self.assertEqual(res.vulns_found[VULN_PNC_RELAY_UNBOUND], 4)
        self.assertEqual(res.vulns_found[VULN_SESSION_RESUME_REPLAY], 7)
        self.assertEqual(res.vulns_found[VULN_OCPP_UNAUTH_WS_IMPERSONATION], 9)
        self.assertEqual(res.vulns_found[VULN_OCPP_STOP_RACE_CONTINUATION], 12)
        self.assertEqual(res.vulns_found[VULN_OCPP_PROFILE_FLOAT_OVERFLOW], 15)

    def test_stateful_blocked_on_hardened(self) -> None:
        evse, ocpp = ChargingStation(hardened=True), OcppNode(hardened=True)
        res = run_stateful_fuzzer(evse, ocpp)
        self.assertEqual(res.vulns_found, {})
        self.assertEqual(len(res.events), 16)
        self.assertGreaterEqual(sum(1 for e in res.events if e.blocked), 10)
        self.assertIsNone(evse.billing_contract)
        self.assertFalse(ocpp.heap_overflow)
        self.assertFalse(ocpp.profile_db_corrupt)
        self.assertTrue(ocpp.stopped_latched)
        self.assertEqual(ocpp.profiles, [])

    def test_random_fuzzer_is_weak_but_deterministic(self) -> None:
        hits = []
        for seed in range(10):
            res = run_random_fuzzer(ChargingStation(hardened=False), OcppNode(hardened=False), budget=600, seed=seed)
            hits.append(len(res.vulns_found))
        self.assertEqual(len(hits), 10)
        self.assertLess(sum(hits) / len(hits), 3.0, hits)
        # Determinism
        a = run_random_fuzzer(ChargingStation(hardened=False), OcppNode(hardened=False), budget=600, seed=7)
        b = run_random_fuzzer(ChargingStation(hardened=False), OcppNode(hardened=False), budget=600, seed=7)
        self.assertEqual(a.vulns_found, b.vulns_found)
        self.assertEqual(a.probes_sent, 600)

    def test_benign_session_clean(self) -> None:
        trace = run_benign_session()
        self.assertGreaterEqual(trace.probes_sent, 15)
        self.assertEqual(trace.blocked, 0)
        self.assertEqual(trace.triggered, 0)
        self.assertEqual(detect_events(trace.events), [])


class TestDetector(unittest.TestCase):
    def test_vulnerable_trace_alerts(self) -> None:
        res = run_stateful_fuzzer(ChargingStation(hardened=False), OcppNode(hardened=False))
        alerts = detect_events(res.events)
        rules = {a.rule_id for a in alerts}
        expected = {
            "EV_SDP_TLS_STRIP",
            "EV_SDP_VERSION_DOWNGRADE",
            "EV_SDP_RESPONDER_HIJACK",
            "EV_V2G_PLAINTEXT_SESSION",
            "EV_PNC_UNBOUND_SIGNATURE",
            "EV_PNC_STALE_TIMESTAMP",
            "EV_SESSION_RESUME_WITHOUT_MTLS",
            "EV_SESSION_RESUME_STALE_OR_MISMATCH",
            "EV_V2G_OVERCURRENT",
            "EV_OCPP_UNAUTH_WS_IMPERSONATION",
            "EV_OCPP_BOOT_FIELD_OVERFLOW",
            "EV_OCPP_STOP_RACE_RESTART",
            "EV_OCPP_PROFILE_FLOAT_OVERFLOW",
            "EV_OCPP_PERSISTENT_DOS",
        }
        self.assertEqual(rules, expected)
        self.assertGreaterEqual(len(alerts), 15)

    def test_hardened_trace_alerts_attempts(self) -> None:
        res = run_stateful_fuzzer(ChargingStation(hardened=True), OcppNode(hardened=True))
        alerts = detect_events(res.events)
        rules = {a.rule_id for a in alerts}
        self.assertIn("EV_OCPP_STOP_LATCH_REJECTED", rules)
        self.assertNotIn("EV_OCPP_STOP_RACE_RESTART", rules)
        self.assertIn("EV_OCPP_UNAUTH_WS_IMPERSONATION", rules)
        self.assertIn("EV_PNC_UNBOUND_SIGNATURE", rules)
        # Hardened blocks everything, yet the attempt signatures still fire.
        self.assertGreaterEqual(len(alerts), 10)

    def test_cli_exit_codes(self) -> None:
        for mode, expected in (("attack", 2), ("hardened", 2), ("benign", 0)):
            r = subprocess.run(
                [sys.executable, str(LAB_DIR / "detect.py"), mode],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r.returncode, expected, f"{mode}: {r.stdout}{r.stderr}")
            if mode == "benign":
                self.assertIn("alerts=0", r.stdout)


if __name__ == "__main__":
    unittest.main()
