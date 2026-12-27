"""Message models for ISO 15118-20 (SDP / V2G / Plug & Charge) and OCPP 2.0.1.

All messages are in-process dataclasses — no sockets, no EXI binary codec, no
TLS stack.  They capture only the fields the red-team guardrails inspect.
"""

from __future__ import annotations

from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# ISO 15118-20 — SECC Discovery Protocol, Session, Plug & Charge, Resume
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SdpRequest:
    """SDP request as received by the SECC (UDP 15118, unprotected)."""

    peer_ip: str
    requested_security: str            # "TLS" | "NO_TLS"  (1-byte security field)
    requested_version: str             # "ISO15118-20" | "ISO15118-2" | "DIN70121"
    ev_offered_security: str           # what the EVCC says it sent in the SDP request
    ev_offered_version: str
    responder_ip: str                  # IP the EVCC was told to connect to (SDP response)
    station_ip: str = ""               # the SECC's own link-local address


@dataclass(frozen=True)
class SessionSetupRequest:
    peer_ip: str
    evccid: str
    tls_active: bool
    negotiated_security: str
    negotiated_version: str


@dataclass(frozen=True)
class PaymentDetailsRequest:
    peer_ip: str
    session_id: str
    contract_cert_id: str


@dataclass(frozen=True)
class PncAuthorization:
    """AuthorizationReq — signed Plug & Charge proof (challenge signature)."""

    peer_ip: str
    session_id: str
    challenge: str
    contract_cert_id: str
    evccid: str
    signed_fields: frozenset[str]
    signed_station_id: str | None
    issued_at_s: float
    now_s: float
    signature_valid: bool = True
    cert_valid: bool = True


@dataclass(frozen=True)
class ResumeRequest:
    """Paused-session resume carrying the previously issued SessionID."""

    peer_ip: str
    session_id: str
    evccid: str
    tls_active: bool
    has_fresh_signature: bool
    age_s: float
    signed_session_id: str | None = None


@dataclass(frozen=True)
class CurrentLimitUpdate:
    """V2G present-current / EV requested-current update (overcharge surface)."""

    peer_ip: str
    session_id: str
    present_current_a: float
    ev_requested_current_a: float


# ---------------------------------------------------------------------------
# OCPP 2.0.1 — WebSocket ingress, BootNotification, profile, transaction
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class WsConnect:
    peer_ip: str
    charge_point_id: str
    tls_active: bool
    client_cert_ok: bool
    credential_ok: bool


@dataclass(frozen=True)
class BootNotification:
    peer_ip: str
    charge_point_id: str
    vendor: str
    model: str


@dataclass(frozen=True)
class SetChargingProfile:
    peer_ip: str
    charge_point_id: str
    connector_id: int
    profile_id: int
    limit_w: float


@dataclass(frozen=True)
class RemoteStop:
    peer_ip: str
    charge_point_id: str
    transaction_id: str
    authenticated: bool = True


@dataclass(frozen=True)
class BcbToggle:
    """EV breaker-contact (BCB) toggle event arriving during a session."""

    peer_ip: str
    charge_point_id: str
    transaction_id: str
    closed: bool = True


@dataclass(frozen=True)
class AuthResponse:
    """Asynchronous authorization response (may arrive delayed/out of order)."""

    peer_ip: str
    charge_point_id: str
    transaction_id: str
    authorized: bool
    delayed: bool = False


@dataclass
class RequestContext:
    """Optional carrier for future extension fields."""

    meta: dict[str, str] = field(default_factory=dict)
