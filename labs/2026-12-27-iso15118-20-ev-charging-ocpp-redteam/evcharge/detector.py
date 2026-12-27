"""15-rule IDS for EV charging telemetry (ISO 15118-20 V2G/PnC + OCPP 2.0.1).

The detector works on the EvseEvent stream emitted by the simulated SECC and
OCPP node.  It is signature-based over the observed message fields, so it
raises the same alerts whether the target accepted the attack (vulnerable) or
rejected it (hardened) — a blocked attempt is still an attempt.
"""

from __future__ import annotations

from dataclasses import dataclass

from .constants import MAX_PNC_AGE_S, MAX_RESUME_AGE_S
from .targets import EvseEvent


@dataclass(frozen=True)
class IdsAlert:
    rule_id: str
    severity: str
    peer_ip: str
    summary: str


def detect_events(events: list[EvseEvent]) -> list[IdsAlert]:
    alerts: list[IdsAlert] = []

    for ev in events:
        d = ev.detail
        kind = ev.kind

        if kind == "sdp":
            req_sec = d.get("requested_security")
            off_sec = d.get("ev_offered_security")
            req_ver = d.get("requested_version")
            off_ver = d.get("ev_offered_version")
            if (req_sec != "TLS" or d.get("reason") == "tls_stripped"
                    or (off_sec == "TLS" and req_sec != "TLS")):
                alerts.append(IdsAlert(
                    "EV_SDP_TLS_STRIP", "CRITICAL", ev.peer_ip,
                    f"requested_security={req_sec} ev_offered={off_sec}",
                ))
            if (req_ver != off_ver or d.get("reason") == "version_downgrade"
                    or (off_ver == "ISO15118-20" and req_ver != "ISO15118-20")):
                alerts.append(IdsAlert(
                    "EV_SDP_VERSION_DOWNGRADE", "HIGH", ev.peer_ip,
                    f"requested_version={req_ver} ev_offered={off_ver}",
                ))
            if d.get("responder_ip") != d.get("station_ip") or d.get("reason") == "responder_ip_mismatch":
                alerts.append(IdsAlert(
                    "EV_SDP_RESPONDER_HIJACK", "CRITICAL", ev.peer_ip,
                    f"responder_ip={d.get('responder_ip')} station_ip={d.get('station_ip')}",
                ))

        elif kind == "v2g":
            if d.get("action") == "session_setup" and (
                not d.get("tls_active")
                or d.get("negotiated_security") != "TLS"
                or d.get("reason") == "plaintext_or_downgraded_session"
            ):
                alerts.append(IdsAlert(
                    "EV_V2G_PLAINTEXT_SESSION", "HIGH", ev.peer_ip,
                    f"tls_active={d.get('tls_active')} security={d.get('negotiated_security')} "
                    f"version={d.get('negotiated_version')}",
                ))

        elif kind == "pnc":
            if d.get("action") != "authorize_pnc":
                continue
            missing = d.get("missing_fields") or []
            if missing or d.get("signed_station_id") != d.get("station_id"):
                alerts.append(IdsAlert(
                    "EV_PNC_UNBOUND_SIGNATURE", "HIGH", ev.peer_ip,
                    f"missing_fields={missing} signed_station_id={d.get('signed_station_id')}",
                ))
            age_s = float(d.get("age_s", 0.0))
            if age_s > MAX_PNC_AGE_S or age_s < 0:
                alerts.append(IdsAlert(
                    "EV_PNC_STALE_TIMESTAMP", "HIGH", ev.peer_ip,
                    f"age_s={age_s} outside [0, {MAX_PNC_AGE_S}]",
                ))

        elif kind == "resume":
            if (not d.get("tls_active") or not d.get("has_fresh_signature")
                    or d.get("reason") in ("no_mtls", "no_fresh_signature")):
                alerts.append(IdsAlert(
                    "EV_SESSION_RESUME_WITHOUT_MTLS", "HIGH", ev.peer_ip,
                    f"session={d.get('session_id')} tls_active={d.get('tls_active')} "
                    f"fresh_sig={d.get('has_fresh_signature')}",
                ))
            age_s = float(d.get("age_s", 0.0))
            if (age_s > MAX_RESUME_AGE_S or d.get("evccid_match") is False
                    or d.get("reason") in ("stale_resume", "evccid_mismatch")):
                alerts.append(IdsAlert(
                    "EV_SESSION_RESUME_STALE_OR_MISMATCH", "MEDIUM", ev.peer_ip,
                    f"session={d.get('session_id')} age_s={age_s} evccid_match={d.get('evccid_match')}",
                ))

        elif kind == "current":
            if d.get("overcurrent"):
                alerts.append(IdsAlert(
                    "EV_V2G_OVERCURRENT", "CRITICAL", ev.peer_ip,
                    f"present={d.get('present_current_a')}A ev_requested={d.get('ev_requested_current_a')}A "
                    f"ratio={d.get('ratio')}",
                ))

        elif kind == "ocpp":
            action = d.get("action")
            if action == "ws_connect":
                if d.get("impersonated") or d.get("reason") in ("no_tls", "no_client_cert", "bad_credential"):
                    alerts.append(IdsAlert(
                        "EV_OCPP_UNAUTH_WS_IMPERSONATION", "CRITICAL", ev.peer_ip,
                        f"cp={d.get('charge_point_id')} tls={d.get('tls_active')} "
                        f"cert={d.get('client_cert_ok')} cred={d.get('credential_ok')}",
                    ))
            elif action == "boot":
                if (d.get("heap_overflow") or d.get("field_length_overflow")
                        or d.get("reason") == "field_length_exceeds_cap"):
                    alerts.append(IdsAlert(
                        "EV_OCPP_BOOT_FIELD_OVERFLOW", "HIGH", ev.peer_ip,
                        f"vendor_len={d.get('vendor_len')} model_len={d.get('model_len')}",
                    ))
            elif action in ("bcb_toggle", "auth_response"):
                restarted = bool(d.get("restarted_after_stop")) or (
                    d.get("state_before") in ("STOPPING", "STOPPED_PENDING")
                    and d.get("state_after") == "CHARGING"
                )
                if restarted:
                    alerts.append(IdsAlert(
                        "EV_OCPP_STOP_RACE_RESTART", "CRITICAL", ev.peer_ip,
                        f"{action} tx={d.get('transaction_id')} "
                        f"{d.get('state_before')}->{d.get('state_after')}",
                    ))
                if d.get("reason") in ("restart_after_remote_stop_blocked", "late_authresp_after_stop_blocked"):
                    alerts.append(IdsAlert(
                        "EV_OCPP_STOP_LATCH_REJECTED", "HIGH", ev.peer_ip,
                        f"{action} tx={d.get('transaction_id')} rejected after RemoteStop",
                    ))
            elif action == "set_profile":
                if (d.get("non_finite") or d.get("out_of_range")
                        or d.get("reason") in ("non_finite_limit", "out_of_range_limit")):
                    alerts.append(IdsAlert(
                        "EV_OCPP_PROFILE_FLOAT_OVERFLOW", "HIGH", ev.peer_ip,
                        f"limit_w={d.get('limit_w')} non_finite={d.get('non_finite')} "
                        f"out_of_range={d.get('out_of_range')}",
                    ))
                if d.get("profile_db_corrupt"):
                    alerts.append(IdsAlert(
                        "EV_OCPP_PERSISTENT_DOS", "CRITICAL", ev.peer_ip,
                        "non-finite charging profile persisted as null (profile_db_corrupt)",
                    ))
            elif action == "restart":
                if d.get("restart_failed") or d.get("profile_db_corrupt"):
                    alerts.append(IdsAlert(
                        "EV_OCPP_PERSISTENT_DOS", "CRITICAL", ev.peer_ip,
                        "charger restart fails: profile row cannot be deserialized",
                    ))

    return alerts
