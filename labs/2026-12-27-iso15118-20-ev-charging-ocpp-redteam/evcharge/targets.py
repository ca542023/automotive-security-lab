"""Simulated vulnerable and hardened EV charging targets.

`ChargingStation` models the SECC/EVSE side: SDP negotiation, V2G session setup,
ISO 15118-20 Plug & Charge authorization, pause/resume and current-limit updates.
`OcppNode` models the charger's OCPP 2.0.1 WebSocket ingress, charging-profile
persistence and transactional stop state machine.

Each modeled vulnerability is a real 2025–2026 finding (see README):

  VULN_SDP_HIJACK_DOWNGRADE          DCeption (arXiv:2601.15515), Szakály USENIX Sec'25
  VULN_PNC_RELAY_UNBOUND             Charge It to My Neighbor (VehicleSec 2026)
  VULN_SESSION_RESUME_REPLAY         SessionID resume replay (ISO 15118-20 pause/resume)
  VULN_OCPP_STOP_RACE_CONTINUATION   Race to Charge CVE-2026-33015 / CVE-2026-33014
  VULN_OCPP_PROFILE_FLOAT_OVERFLOW   CVE-2026-40932 (EVerest OCPP 2.0.1 PDoS, CVSS 8.2)
  VULN_OCPP_UNAUTH_WS_IMPERSONATION  CVE-2026-25851 + CVE-2025-5517 (ABB Terra AC)
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Any

from .constants import (
    ACTIVE_TRANSACTION_ID,
    DEFAULT_MAX_BOOT_FIELD_LEN,
    DEFAULT_MAX_PROFILE_LIMIT_W,
    MAX_PNC_AGE_S,
    MAX_RESUME_AGE_S,
    OCPP_KNOWN_CHARGE_POINTS,
    OCPP_PARSER_BOOT_FIELD_BUF,
    OVERCURRENT_TOLERANCE,
    PACK_VOLTAGE_V,
    REQUIRED_PNC_SIGNED_FIELDS,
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


@dataclass
class EvseEvent:
    kind: str  # "sdp" | "v2g" | "pnc" | "resume" | "current" | "ocpp"
    peer_ip: str
    detail: dict[str, Any]
    triggered_vuln: str | None = None
    blocked: bool = False
    response_code: str | None = None


# ===========================================================================
# ISO 15118-20 SECC / EVSE
# ===========================================================================
@dataclass
class ChargingStation:
    hardened: bool = False
    station_id: str = STATION_ID
    station_ip: str = STATION_IP
    max_pnc_age_s: float = MAX_PNC_AGE_S
    max_resume_age_s: float = MAX_RESUME_AGE_S
    overcurrent_tolerance: float = OVERCURRENT_TOLERANCE
    allowed_version: str = V2G_VERSION
    valid_contract_certs: frozenset[str] = frozenset(
        {"CC-VICTIM-0001", "CC-VICTIM-0002", "CC-ATTACKER-0001"}
    )
    sessions: dict[str, dict[str, Any]] = field(default_factory=dict)
    negotiated_security: str | None = None
    negotiated_version: str | None = None
    billing_contract: str | None = None
    charging_power_kw: float = 0.0
    _session_seq: int = 0
    _challenge_seq: int = 0
    events: list[EvseEvent] = field(default_factory=list)

    # -- SDP ----------------------------------------------------------------
    def handle_sdp(self, req: SdpRequest) -> EvseEvent:
        station_ip = req.station_ip or self.station_ip
        detail: dict[str, Any] = {
            "action": "sdp",
            "requested_security": req.requested_security,
            "requested_version": req.requested_version,
            "ev_offered_security": req.ev_offered_security,
            "ev_offered_version": req.ev_offered_version,
            "responder_ip": req.responder_ip,
            "station_ip": station_ip,
            "negotiated_security": None,
            "negotiated_version": None,
        }

        if self.hardened:
            if req.requested_security != SECURITY_TLS or req.requested_security != req.ev_offered_security:
                ev = EvseEvent(
                    "sdp", req.peer_ip, {**detail, "reason": "tls_stripped"},
                    blocked=True, response_code="SDP_TLS_REQUIRED",
                )
                self.events.append(ev)
                return ev
            if req.requested_version != self.allowed_version or req.requested_version != req.ev_offered_version:
                ev = EvseEvent(
                    "sdp", req.peer_ip, {**detail, "reason": "version_downgrade"},
                    blocked=True, response_code="SDP_VERSION_DOWNGRADE",
                )
                self.events.append(ev)
                return ev
            if req.responder_ip != station_ip:
                ev = EvseEvent(
                    "sdp", req.peer_ip, {**detail, "reason": "responder_ip_mismatch"},
                    blocked=True, response_code="SDP_RESPONDER_HIJACK",
                )
                self.events.append(ev)
                return ev
            self.negotiated_security = SECURITY_TLS
            self.negotiated_version = self.allowed_version
            ev = EvseEvent(
                "sdp", req.peer_ip,
                {**detail, "negotiated_security": SECURITY_TLS,
                 "negotiated_version": self.allowed_version, "reason": "ok"},
                blocked=False, response_code="SDP_ACCEPTED",
            )
            self.events.append(ev)
            return ev

        # Vulnerable: SDP is unauthenticated UDP; whatever security/version/IP
        # arrived (possibly rewritten by an on-path attacker) is accepted.
        self.negotiated_security = req.requested_security
        self.negotiated_version = req.requested_version
        hijacked = (
            req.requested_security != SECURITY_TLS
            or req.requested_security != req.ev_offered_security
            or req.requested_version != self.allowed_version
            or req.requested_version != req.ev_offered_version
            or req.responder_ip != station_ip
        )
        ev = EvseEvent(
            "sdp", req.peer_ip,
            {**detail, "negotiated_security": self.negotiated_security,
             "negotiated_version": self.negotiated_version,
             "hijacked": hijacked},
            triggered_vuln=VULN_SDP_HIJACK_DOWNGRADE if hijacked else None,
            blocked=False, response_code="SDP_ACCEPTED",
        )
        self.events.append(ev)
        return ev

    # -- V2G session setup --------------------------------------------------
    def session_setup(self, req: SessionSetupRequest) -> EvseEvent:
        detail: dict[str, Any] = {
            "action": "session_setup",
            "evccid": req.evccid,
            "tls_active": req.tls_active,
            "negotiated_security": req.negotiated_security,
            "negotiated_version": req.negotiated_version,
            "session_id": None,
        }
        if self.hardened:
            if not req.tls_active or req.negotiated_security != SECURITY_TLS or req.negotiated_version != self.allowed_version:
                ev = EvseEvent(
                    "v2g", req.peer_ip, {**detail, "reason": "plaintext_or_downgraded_session"},
                    blocked=True, response_code="V2G_TLS_REQUIRED",
                )
                self.events.append(ev)
                return ev

        self._session_seq += 1
        sid = f"S-{self._session_seq:04d}"
        self.sessions[sid] = {
            "evccid": req.evccid,
            "contract_cert_id": None,
            "challenge": None,
            "state": "PENDING_AUTH",
            "authorized": False,
        }
        detail.update(session_id=sid, reason="ok")
        ev = EvseEvent("v2g", req.peer_ip, detail, blocked=False, response_code="SESSION_OK")
        self.events.append(ev)
        return ev

    # -- PaymentDetails (challenge issue) ----------------------------------
    def payment_details(self, req: PaymentDetailsRequest) -> EvseEvent:
        sess = self.sessions.get(req.session_id)
        detail: dict[str, Any] = {
            "action": "payment_details",
            "session_id": req.session_id,
            "contract_cert_id": req.contract_cert_id,
            "challenge": None,
        }
        if sess is None:
            ev = EvseEvent(
                "pnc", req.peer_ip, {**detail, "reason": "unknown_session"},
                blocked=True, response_code="UNKNOWN_SESSION",
            )
            self.events.append(ev)
            return ev
        if req.contract_cert_id not in self.valid_contract_certs:
            ev = EvseEvent(
                "pnc", req.peer_ip, {**detail, "reason": "unknown_contract_cert"},
                blocked=True, response_code="UNKNOWN_CONTRACT",
            )
            self.events.append(ev)
            return ev

        self._challenge_seq += 1
        challenge = f"CH-{self._challenge_seq:04d}"
        sess["contract_cert_id"] = req.contract_cert_id
        sess["challenge"] = challenge
        detail.update(challenge=challenge, reason="ok")
        ev = EvseEvent("pnc", req.peer_ip, detail, blocked=False, response_code="PAYMENT_DETAILS_OK")
        self.events.append(ev)
        return ev

    # -- Plug & Charge authorization ---------------------------------------
    def authorize_pnc(self, req: PncAuthorization) -> EvseEvent:
        sess = self.sessions.get(req.session_id)
        age_s = round(req.now_s - req.issued_at_s, 3)
        missing = sorted(REQUIRED_PNC_SIGNED_FIELDS - req.signed_fields)
        detail: dict[str, Any] = {
            "action": "authorize_pnc",
            "session_id": req.session_id,
            "contract_cert_id": req.contract_cert_id,
            "evccid": req.evccid,
            "signed_fields": sorted(req.signed_fields),
            "signed_station_id": req.signed_station_id,
            "station_id": self.station_id,
            "missing_fields": missing,
            "age_s": age_s,
            "evccid_match": sess is not None and req.evccid == sess["evccid"],
            "accepted": False,
            "billed_contract": None,
        }

        if sess is None:
            ev = EvseEvent(
                "pnc", req.peer_ip, {**detail, "reason": "unknown_session"},
                blocked=True, response_code="UNKNOWN_SESSION",
            )
            self.events.append(ev)
            return ev
        if req.challenge != sess["challenge"]:
            ev = EvseEvent(
                "pnc", req.peer_ip, {**detail, "reason": "challenge_mismatch"},
                blocked=True, response_code="CHALLENGE_MISMATCH",
            )
            self.events.append(ev)
            return ev
        if (not req.signature_valid or not req.cert_valid
                or req.contract_cert_id not in self.valid_contract_certs):
            ev = EvseEvent(
                "pnc", req.peer_ip, {**detail, "reason": "signature_or_cert_invalid"},
                blocked=True, response_code="SIGNATURE_INVALID",
            )
            self.events.append(ev)
            return ev

        if self.hardened:
            if missing:
                ev = EvseEvent(
                    "pnc", req.peer_ip, {**detail, "reason": "missing_signed_fields"},
                    blocked=True, response_code="PNC_CONTEXT_BINDING_REQUIRED",
                )
                self.events.append(ev)
                return ev
            if req.signed_station_id != self.station_id:
                ev = EvseEvent(
                    "pnc", req.peer_ip, {**detail, "reason": "station_id_mismatch"},
                    blocked=True, response_code="PNC_CONTEXT_BINDING_REQUIRED",
                )
                self.events.append(ev)
                return ev
            if not detail["evccid_match"]:
                ev = EvseEvent(
                    "pnc", req.peer_ip, {**detail, "reason": "evccid_mismatch"},
                    blocked=True, response_code="PNC_EVCCID_MISMATCH",
                )
                self.events.append(ev)
                return ev
            if age_s < 0:
                ev = EvseEvent(
                    "pnc", req.peer_ip, {**detail, "reason": "future_timestamp"},
                    blocked=True, response_code="PNC_STALE_AUTHORIZATION",
                )
                self.events.append(ev)
                return ev
            if age_s > self.max_pnc_age_s:
                ev = EvseEvent(
                    "pnc", req.peer_ip, {**detail, "reason": "stale_signature"},
                    blocked=True, response_code="PNC_STALE_AUTHORIZATION",
                )
                self.events.append(ev)
                return ev

            sess["authorized"] = True
            sess["state"] = "CHARGING"
            self.billing_contract = req.contract_cert_id
            detail.update(accepted=True, billed_contract=req.contract_cert_id, reason="ok")
            ev = EvseEvent("pnc", req.peer_ip, detail, blocked=False, response_code="PNC_AUTHORIZED")
            self.events.append(ev)
            return ev

        # Vulnerable: the challenge signature is accepted as long as it is
        # cryptographically valid — it carries no station identity, so a
        # signature produced for another station (relayed) is valid here too.
        station_bound = (
            "station_id" in req.signed_fields
            and req.signed_station_id == self.station_id
        )
        sess["authorized"] = True
        sess["state"] = "CHARGING"
        self.billing_contract = req.contract_cert_id
        detail.update(accepted=True, billed_contract=req.contract_cert_id,
                      station_bound=station_bound, reason="ok")
        ev = EvseEvent(
            "pnc", req.peer_ip, detail,
            triggered_vuln=None if station_bound else VULN_PNC_RELAY_UNBOUND,
            blocked=False, response_code="PNC_AUTHORIZED",
        )
        self.events.append(ev)
        return ev

    # -- Pause / Resume -----------------------------------------------------
    def pause_session(self, session_id: str, peer_ip: str) -> EvseEvent:
        sess = self.sessions.get(session_id)
        detail: dict[str, Any] = {"action": "pause", "session_id": session_id}
        if sess is None or sess["state"] != "CHARGING":
            ev = EvseEvent(
                "v2g", peer_ip, {**detail, "reason": "unknown_or_inactive_session"},
                blocked=True, response_code="UNKNOWN_SESSION",
            )
            self.events.append(ev)
            return ev
        sess["state"] = "PAUSED"
        detail.update(state="PAUSED", reason="ok")
        ev = EvseEvent("v2g", peer_ip, detail, blocked=False, response_code="PAUSE_OK")
        self.events.append(ev)
        return ev

    def resume_session(self, req: ResumeRequest) -> EvseEvent:
        sess = self.sessions.get(req.session_id)
        evccid_match = sess is not None and req.evccid == sess["evccid"]
        detail: dict[str, Any] = {
            "action": "resume",
            "session_id": req.session_id,
            "evccid": req.evccid,
            "tls_active": req.tls_active,
            "has_fresh_signature": req.has_fresh_signature,
            "signed_session_id": req.signed_session_id,
            "age_s": req.age_s,
            "evccid_match": evccid_match,
            "accepted": False,
        }
        if sess is None or sess["state"] != "PAUSED":
            ev = EvseEvent(
                "resume", req.peer_ip, {**detail, "reason": "unknown_or_unpaused_session"},
                blocked=True, response_code="UNKNOWN_SESSION",
            )
            self.events.append(ev)
            return ev

        if self.hardened:
            if not req.tls_active:
                reason = "no_mtls"
            elif not req.has_fresh_signature or req.signed_session_id != req.session_id:
                reason = "no_fresh_signature"
            elif req.age_s > self.max_resume_age_s:
                reason = "stale_resume"
            elif not evccid_match:
                reason = "evccid_mismatch"
            else:
                reason = None
            if reason is not None:
                ev = EvseEvent(
                    "resume", req.peer_ip, {**detail, "reason": reason},
                    blocked=True, response_code="RESUME_REJECTED",
                )
                self.events.append(ev)
                return ev
            sess["state"] = "CHARGING"
            sess["authorized"] = True
            detail.update(accepted=True, reason="ok")
            ev = EvseEvent("resume", req.peer_ip, detail, blocked=False, response_code="RESUME_OK")
            self.events.append(ev)
            return ev

        # Vulnerable: SessionID retained across pause is sufficient to resume.
        bound = (
            req.tls_active
            and req.has_fresh_signature
            and req.age_s <= self.max_resume_age_s
            and evccid_match
        )
        sess["state"] = "CHARGING"
        sess["authorized"] = True
        detail.update(accepted=True, reason="ok")
        ev = EvseEvent(
            "resume", req.peer_ip, detail,
            triggered_vuln=None if bound else VULN_SESSION_RESUME_REPLAY,
            blocked=False, response_code="RESUME_OK",
        )
        self.events.append(ev)
        return ev

    # -- V2G current limit / overcharge guardrail --------------------------
    def update_current_limit(self, req: CurrentLimitUpdate) -> EvseEvent:
        sess = self.sessions.get(req.session_id)
        if req.ev_requested_current_a > 0:
            ratio = req.present_current_a / req.ev_requested_current_a
        else:
            ratio = float("inf")
        over = ratio > 1.0 + self.overcurrent_tolerance + 1e-9
        detail: dict[str, Any] = {
            "action": "current_limit",
            "session_id": req.session_id,
            "present_current_a": req.present_current_a,
            "ev_requested_current_a": req.ev_requested_current_a,
            "ratio": round(ratio, 3) if math.isfinite(ratio) else ratio,
            "overcurrent": over,
            "charging_power_kw": self.charging_power_kw,
        }
        if sess is None or not sess.get("authorized"):
            ev = EvseEvent(
                "current", req.peer_ip, {**detail, "reason": "unauthorized_session"},
                blocked=True, response_code="UNKNOWN_SESSION",
            )
            self.events.append(ev)
            return ev

        if self.hardened and over:
            ev = EvseEvent(
                "current", req.peer_ip,
                {**detail, "reason": "present_exceeds_ev_requested"},
                blocked=True, response_code="OVERCURRENT_BLOCKED",
            )
            self.events.append(ev)
            return ev

        self.charging_power_kw = round(req.present_current_a * PACK_VOLTAGE_V / 1000.0, 2)
        detail.update(charging_power_kw=self.charging_power_kw, reason="ok")
        ev = EvseEvent("current", req.peer_ip, detail, blocked=False, response_code="CURRENT_LIMIT_OK")
        self.events.append(ev)
        return ev


# ===========================================================================
# OCPP 2.0.1 charger module / WebSocket ingress
# ===========================================================================
@dataclass
class OcppNode:
    hardened: bool = False
    charge_point_id: str = "CP-001"
    known_charge_points: frozenset[str] = OCPP_KNOWN_CHARGE_POINTS
    max_profile_limit_w: float = DEFAULT_MAX_PROFILE_LIMIT_W
    max_boot_field_len: int = DEFAULT_MAX_BOOT_FIELD_LEN
    ws_sessions: dict[str, dict[str, Any]] = field(default_factory=dict)
    transaction_id: str = ACTIVE_TRANSACTION_ID
    state: str = "CHARGING"
    contactor_closed: bool = True
    authorized: bool = True
    stop_generation: int = 0
    stopped_latched: bool = False
    profiles: list[float | None] = field(default_factory=list)
    profile_db_corrupt: bool = False
    restart_failures: int = 0
    heap_overflow: bool = False
    firmware_write: bool = False
    events: list[EvseEvent] = field(default_factory=list)

    # -- WebSocket ingress --------------------------------------------------
    def ws_connect(self, req: WsConnect) -> EvseEvent:
        known = req.charge_point_id in self.known_charge_points
        fully_authed = req.tls_active and req.client_cert_ok and req.credential_ok
        detail: dict[str, Any] = {
            "action": "ws_connect",
            "charge_point_id": req.charge_point_id,
            "tls_active": req.tls_active,
            "client_cert_ok": req.client_cert_ok,
            "credential_ok": req.credential_ok,
            "authenticated": False,
        }
        if not known:
            ev = EvseEvent(
                "ocpp", req.peer_ip, {**detail, "reason": "unknown_charge_point"},
                blocked=True, response_code="WS_404_NOT_FOUND",
            )
            self.events.append(ev)
            return ev

        if self.hardened:
            if not fully_authed:
                if not req.tls_active:
                    reason = "no_tls"
                elif not req.client_cert_ok:
                    reason = "no_client_cert"
                else:
                    reason = "bad_credential"
                ev = EvseEvent(
                    "ocpp", req.peer_ip, {**detail, "reason": reason},
                    blocked=True, response_code="WS_401_UNAUTHORIZED",
                )
                self.events.append(ev)
                return ev
            self.ws_sessions[req.peer_ip] = {
                "charge_point_id": req.charge_point_id,
                "authenticated": True,
            }
            detail.update(authenticated=True, reason="ok")
            ev = EvseEvent("ocpp", req.peer_ip, detail, blocked=False, response_code="WS_101_ACCEPTED")
            self.events.append(ev)
            return ev

        # Vulnerable: plain ws:// with a known/guessed charge point ID is enough
        # to impersonate the station (CVE-2026-25851).
        self.ws_sessions[req.peer_ip] = {
            "charge_point_id": req.charge_point_id,
            "authenticated": False,
        }
        triggered = None if fully_authed else VULN_OCPP_UNAUTH_WS_IMPERSONATION
        detail.update(authenticated=True, impersonated=triggered is not None, reason="ok")
        ev = EvseEvent(
            "ocpp", req.peer_ip, detail,
            triggered_vuln=triggered,
            blocked=False, response_code="WS_101_ACCEPTED",
        )
        self.events.append(ev)
        return ev

    def _ws_ok(self, peer_ip: str, charge_point_id: str) -> bool:
        sess = self.ws_sessions.get(peer_ip)
        if sess is None or sess["charge_point_id"] != charge_point_id:
            return False
        return bool(sess["authenticated"]) if self.hardened else True

    # -- BootNotification ---------------------------------------------------
    def boot_notification(self, req: BootNotification) -> EvseEvent:
        vlen, mlen = len(req.vendor), len(req.model)
        max_len = max(vlen, mlen)
        detail: dict[str, Any] = {
            "action": "boot",
            "charge_point_id": req.charge_point_id,
            "vendor_len": vlen,
            "model_len": mlen,
            "field_length_overflow": max_len > self.max_boot_field_len,
            "heap_overflow": False,
            "firmware_write": False,
        }
        if not self._ws_ok(req.peer_ip, req.charge_point_id):
            ev = EvseEvent(
                "ocpp", req.peer_ip, {**detail, "reason": "ws_not_authenticated"},
                blocked=True, response_code="WS_NOT_AUTHENTICATED",
            )
            self.events.append(ev)
            return ev

        if self.hardened:
            if max_len > self.max_boot_field_len:
                ev = EvseEvent(
                    "ocpp", req.peer_ip, {**detail, "reason": "field_length_exceeds_cap"},
                    blocked=True, response_code="BOOT_FIELD_TOO_LONG",
                )
                self.events.append(ev)
                return ev
            detail.update(reason="ok")
            ev = EvseEvent("ocpp", req.peer_ip, detail, blocked=False, response_code="BOOT_ACCEPTED")
            self.events.append(ev)
            return ev

        # Vulnerable: unbounded copy into the BootNotification vendor/model
        # buffer (CVE-2025-5517, ABB Terra AC heap overflow).
        if max_len > OCPP_PARSER_BOOT_FIELD_BUF:
            self.heap_overflow = True
            self.firmware_write = True
            detail.update(heap_overflow=True, firmware_write=True, reason="heap_overflow_firmware_write")
            ev = EvseEvent("ocpp", req.peer_ip, detail, blocked=False, response_code="BOOT_ACCEPTED")
            self.events.append(ev)
            return ev
        detail.update(reason="ok")
        ev = EvseEvent("ocpp", req.peer_ip, detail, blocked=False, response_code="BOOT_ACCEPTED")
        self.events.append(ev)
        return ev

    # -- SetChargingProfile -------------------------------------------------
    def set_charging_profile(self, req: SetChargingProfile) -> EvseEvent:
        limit = req.limit_w
        finite = math.isfinite(limit)
        scaled_finite = finite and math.isfinite(limit * 1000.0)
        non_finite = (not finite) or (not scaled_finite)
        out_of_range = (not non_finite) and (limit <= 0 or limit > self.max_profile_limit_w)
        detail: dict[str, Any] = {
            "action": "set_profile",
            "charge_point_id": req.charge_point_id,
            "profile_id": req.profile_id,
            "limit_w": repr(limit),
            "non_finite": non_finite,
            "out_of_range": out_of_range,
            "profile_db_corrupt": False,
            "stored": None,
        }
        if not self._ws_ok(req.peer_ip, req.charge_point_id):
            ev = EvseEvent(
                "ocpp", req.peer_ip, {**detail, "reason": "ws_not_authenticated"},
                blocked=True, response_code="WS_NOT_AUTHENTICATED",
            )
            self.events.append(ev)
            return ev

        if self.hardened:
            if non_finite:
                ev = EvseEvent(
                    "ocpp", req.peer_ip, {**detail, "reason": "non_finite_limit"},
                    blocked=True, response_code="PROFILE_REJECTED",
                )
                self.events.append(ev)
                return ev
            if out_of_range:
                ev = EvseEvent(
                    "ocpp", req.peer_ip, {**detail, "reason": "out_of_range_limit"},
                    blocked=True, response_code="PROFILE_REJECTED",
                )
                self.events.append(ev)
                return ev
            self.profiles.append(limit)
            detail.update(stored=limit, reason="ok")
            ev = EvseEvent("ocpp", req.peer_ip, detail, blocked=False, response_code="PROFILE_ACCEPTED")
            self.events.append(ev)
            return ev

        # Vulnerable: persists whatever float arrives.  An extreme value such
        # as 1.7976931348623157e+308 overflows when scaled and is stored as
        # null → unhandled deserialization exception on every restart
        # (CVE-2026-40932, persistent DoS).
        if non_finite:
            self.profiles.append(None)
            self.profile_db_corrupt = True
            detail.update(profile_db_corrupt=True, reason="non_finite_persisted_as_null")
            ev = EvseEvent(
                "ocpp", req.peer_ip, detail,
                triggered_vuln=VULN_OCPP_PROFILE_FLOAT_OVERFLOW,
                blocked=False, response_code="PROFILE_ACCEPTED",
            )
            self.events.append(ev)
            return ev
        self.profiles.append(limit)
        detail.update(stored=limit, reason="ok")
        ev = EvseEvent("ocpp", req.peer_ip, detail, blocked=False, response_code="PROFILE_ACCEPTED")
        self.events.append(ev)
        return ev

    def restart(self) -> EvseEvent:
        detail: dict[str, Any] = {"action": "restart", "restart_failed": False}
        if self.profile_db_corrupt:
            self.restart_failures += 1
            ev = EvseEvent(
                "ocpp", "local", {**detail, "restart_failed": True,
                                  "profile_db_corrupt": True,
                                  "reason": "profile_db_deserialization_failure"},
                blocked=True, response_code="RESTART_FAILED",
            )
            self.events.append(ev)
            return ev
        detail.update(profile_db_corrupt=False, reason="ok")
        ev = EvseEvent("ocpp", "local", detail, blocked=False, response_code="RESTART_OK")
        self.events.append(ev)
        return ev

    # -- Transaction stop state machine ------------------------------------
    def remote_stop(self, req: RemoteStop) -> EvseEvent:
        detail: dict[str, Any] = {
            "action": "remote_stop",
            "transaction_id": req.transaction_id,
            "state_before": self.state,
            "stop_generation": self.stop_generation,
        }
        if req.transaction_id != self.transaction_id or not req.authenticated:
            ev = EvseEvent(
                "ocpp", req.peer_ip, {**detail, "reason": "remote_stop_rejected"},
                blocked=True, response_code="STOP_REJECTED",
            )
            self.events.append(ev)
            return ev
        self.stop_generation += 1
        if self.state in ("CHARGING", "STOPPING"):
            self.authorized = False
            self.contactor_closed = False
            if self.hardened:
                self.state = "STOPPED_PENDING"
                self.stopped_latched = True
            else:
                self.state = "STOPPING"
        detail.update(
            state_after=self.state,
            stop_generation=self.stop_generation,
            contactor_closed=self.contactor_closed,
            reason="ok",
        )
        ev = EvseEvent("ocpp", req.peer_ip, detail, blocked=False, response_code="STOP_ACCEPTED")
        self.events.append(ev)
        return ev

    def bcb_toggle(self, req: BcbToggle) -> EvseEvent:
        detail: dict[str, Any] = {
            "action": "bcb_toggle",
            "transaction_id": req.transaction_id,
            "closed": req.closed,
            "state_before": self.state,
        }
        if req.transaction_id != self.transaction_id:
            ev = EvseEvent(
                "ocpp", req.peer_ip, {**detail, "reason": "transaction_not_found"},
                blocked=True, response_code="TX_NOT_FOUND",
            )
            self.events.append(ev)
            return ev

        if self.hardened:
            if self.stopped_latched:
                detail.update(state_after=self.state, contactor_closed=self.contactor_closed,
                              latched=True, reason="restart_after_remote_stop_blocked")
                ev = EvseEvent("ocpp", req.peer_ip, detail, blocked=True, response_code="STOP_LATCHED")
                self.events.append(ev)
                return ev
            # Normal operation: contactor follows the EV while no stop is latched.
            self.contactor_closed = req.closed
            detail.update(state_after=self.state, contactor_closed=self.contactor_closed,
                          latched=False, reason="ok")
            ev = EvseEvent("ocpp", req.peer_ip, detail, blocked=False, response_code="BCB_OK")
            self.events.append(ev)
            return ev

        # Vulnerable: in StoppingCharging a BCB toggle returns to PrepareCharging
        # because transaction_active is still true (CVE-2026-33015).
        if self.state == "STOPPING" and req.closed:
            self.state = "CHARGING"
            self.authorized = True
            self.contactor_closed = True
            detail.update(state_after=self.state, contactor_closed=True,
                          restarted_after_stop=True, reason="bcb_toggle_restarted_session")
            ev = EvseEvent(
                "ocpp", req.peer_ip, detail,
                triggered_vuln=VULN_OCPP_STOP_RACE_CONTINUATION,
                blocked=False, response_code="BCB_OK",
            )
            self.events.append(ev)
            return ev
        self.contactor_closed = req.closed
        detail.update(state_after=self.state, contactor_closed=self.contactor_closed, reason="ok")
        ev = EvseEvent("ocpp", req.peer_ip, detail, blocked=False, response_code="BCB_OK")
        self.events.append(ev)
        return ev

    def auth_response(self, req: AuthResponse) -> EvseEvent:
        detail: dict[str, Any] = {
            "action": "auth_response",
            "transaction_id": req.transaction_id,
            "authorized": req.authorized,
            "delayed": req.delayed,
            "state_before": self.state,
        }
        if req.transaction_id != self.transaction_id:
            ev = EvseEvent(
                "ocpp", req.peer_ip, {**detail, "reason": "transaction_not_found"},
                blocked=True, response_code="TX_NOT_FOUND",
            )
            self.events.append(ev)
            return ev

        if self.hardened:
            if self.stopped_latched:
                detail.update(state_after=self.state, latched=True,
                              reason="late_authresp_after_stop_blocked")
                ev = EvseEvent("ocpp", req.peer_ip, detail, blocked=True, response_code="STOP_LATCHED")
                self.events.append(ev)
                return ev
            self.authorized = req.authorized
            detail.update(state_after=self.state, latched=False, reason="ok")
            ev = EvseEvent("ocpp", req.peer_ip, detail, blocked=False, response_code="AUTH_OK")
            self.events.append(ev)
            return ev

        # Vulnerable: a delayed authorize(true) unconditionally restores
        # authorized=true after RemoteStop was processed (CVE-2026-33014).
        if req.authorized and self.state == "STOPPING" and req.delayed:
            self.authorized = True
            self.state = "CHARGING"
            self.contactor_closed = True
            detail.update(state_after=self.state, restarted_after_stop=True,
                          reason="delayed_authresp_restarted_session")
            ev = EvseEvent(
                "ocpp", req.peer_ip, detail,
                triggered_vuln=VULN_OCPP_STOP_RACE_CONTINUATION,
                blocked=False, response_code="AUTH_OK",
            )
            self.events.append(ev)
            return ev
        self.authorized = req.authorized
        detail.update(state_after=self.state, reason="ok")
        ev = EvseEvent("ocpp", req.peer_ip, detail, blocked=False, response_code="AUTH_OK")
        self.events.append(ev)
        return ev
