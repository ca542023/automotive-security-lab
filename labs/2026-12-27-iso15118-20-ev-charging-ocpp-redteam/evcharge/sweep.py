"""Guardrail parameter sweeps and guard-evaluation latency for the EV charging lab.

Run:  python3 -m evcharge.sweep
"""

from __future__ import annotations

from dataclasses import dataclass
import itertools
import math
import statistics
import time
from typing import Iterable, Sequence

from .constants import (
    ACTIVE_TRANSACTION_ID,
    MAX_PNC_AGE_S,
    MAX_RESUME_AGE_S,
    PEER_BACKEND,
    PEER_EV,
    REQUIRED_PNC_SIGNED_FIELDS,
    SECURITY_PLAINTEXT,
    SECURITY_TLS,
    STATION_ID,
    STATION_IP,
    V2G_VERSION,
)
from .protocols import (
    PncAuthorization,
    PaymentDetailsRequest,
    ResumeRequest,
    SdpRequest,
    SessionSetupRequest,
    SetChargingProfile,
    WsConnect,
    BootNotification,
)
from .targets import ChargingStation, OcppNode

ALL_FIELDS = ("challenge", "evccid", "session_id", "station_id", "timestamp")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _open_session(evse: ChargingStation, contract: str = "CC-VICTIM-0002") -> tuple[str, str]:
    evse.handle_sdp(SdpRequest(
        peer_ip=PEER_EV, requested_security=SECURITY_TLS, requested_version=V2G_VERSION,
        ev_offered_security=SECURITY_TLS, ev_offered_version=V2G_VERSION,
        responder_ip=STATION_IP, station_ip=STATION_IP,
    ))
    ev = evse.session_setup(SessionSetupRequest(
        peer_ip=PEER_EV, evccid="EV-VICTIM-01", tls_active=True,
        negotiated_security=SECURITY_TLS, negotiated_version=V2G_VERSION,
    ))
    sid = ev.detail["session_id"]
    ev = evse.payment_details(PaymentDetailsRequest(peer_ip=PEER_EV, session_id=sid, contract_cert_id=contract))
    return sid, ev.detail["challenge"]


def _bound_auth(sid: str, challenge: str, now_s: float = 1000.0, age_s: float = 0.0) -> PncAuthorization:
    return PncAuthorization(
        peer_ip=PEER_EV, session_id=sid, challenge=challenge,
        contract_cert_id="CC-VICTIM-0002", evccid="EV-VICTIM-01",
        signed_fields=REQUIRED_PNC_SIGNED_FIELDS, signed_station_id=STATION_ID,
        issued_at_s=now_s - age_s, now_s=now_s,
    )


def _authed_ocpp(hardened: bool, **kwargs) -> OcppNode:
    node = OcppNode(hardened=hardened, **kwargs)
    node.ws_connect(WsConnect(peer_ip=PEER_BACKEND, charge_point_id="CP-001",
                              tls_active=True, client_cert_ok=True, credential_ok=True))
    return node


# ---------------------------------------------------------------------------
# 1. PnC signature freshness window
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class PncFreshnessRow:
    max_age_s: float
    age_s: float
    hardened_accepted: bool
    hardened_reason: str
    vulnerable_accepted: bool


def sweep_pnc_freshness(
    windows: Sequence[float] = (5.0, 30.0, 60.0, 300.0),
    ages: Sequence[float] = (0.0, 10.0, 45.0, 120.0, 600.0),
) -> list[PncFreshnessRow]:
    rows: list[PncFreshnessRow] = []
    for window in windows:
        for age in ages:
            evse = ChargingStation(hardened=True, max_pnc_age_s=window)
            sid, ch = _open_session(evse)
            ev = evse.authorize_pnc(_bound_auth(sid, ch, age_s=age))
            v = ChargingStation(hardened=False)
            vsid, vch = _open_session(v)
            vev = v.authorize_pnc(_bound_auth(vsid, vch, age_s=age))
            rows.append(PncFreshnessRow(
                max_age_s=window, age_s=age,
                hardened_accepted=not ev.blocked,
                hardened_reason=str(ev.detail.get("reason", "")),
                vulnerable_accepted=not vev.blocked,
            ))
    return rows


# ---------------------------------------------------------------------------
# 2. PnC signed-field subset (minimum context-binding set)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class PncFieldSetRow:
    signed_fields: tuple[str, ...]
    missing_fields: tuple[str, ...]
    hardened_accepted: bool
    hardened_reason: str
    vulnerable_accepted: bool


def sweep_pnc_required_fields(fields: Sequence[str] = ALL_FIELDS) -> list[PncFieldSetRow]:
    rows: list[PncFieldSetRow] = []
    fields = tuple(fields)
    for r in range(len(fields) + 1):
        for combo in itertools.combinations(fields, r):
            subset = frozenset(combo)
            evse = ChargingStation(hardened=True)
            sid, ch = _open_session(evse)
            req = PncAuthorization(
                peer_ip=PEER_EV, session_id=sid, challenge=ch,
                contract_cert_id="CC-VICTIM-0002", evccid="EV-VICTIM-01",
                signed_fields=subset,
                signed_station_id=STATION_ID if "station_id" in subset else None,
                issued_at_s=1000.0, now_s=1000.0,
            )
            ev = evse.authorize_pnc(req)
            v = ChargingStation(hardened=False)
            vsid, vch = _open_session(v)
            vev = v.authorize_pnc(PncAuthorization(
                peer_ip=PEER_EV, session_id=vsid, challenge=vch,
                contract_cert_id="CC-VICTIM-0002", evccid="EV-VICTIM-01",
                signed_fields=subset,
                signed_station_id=STATION_ID if "station_id" in subset else None,
                issued_at_s=1000.0, now_s=1000.0,
            ))
            rows.append(PncFieldSetRow(
                signed_fields=tuple(sorted(subset)),
                missing_fields=tuple(sorted(REQUIRED_PNC_SIGNED_FIELDS - subset)),
                hardened_accepted=not ev.blocked,
                hardened_reason=str(ev.detail.get("reason", "")),
                vulnerable_accepted=not vev.blocked,
            ))
    return rows


# ---------------------------------------------------------------------------
# 3. OCPP SetChargingProfile limit cap × extreme float values
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ProfileLimitRow:
    max_limit_w: float
    limit_label: str
    hardened_accepted: bool
    hardened_reason: str
    vulnerable_corrupt: bool


PROFILE_LIMITS: tuple[tuple[str, float], ...] = (
    ("7.4kW", 7_400.0),
    ("50kW", 50_000.0),
    ("350kW", 350_000.0),
    ("1MW", 1_000_000.0),
    ("10MW", 10_000_000.0),
    ("1.797e308", 1.7976931348623157e308),
    ("inf", float("inf")),
)


def sweep_profile_limit_cap(
    caps: Sequence[float] = (50_000.0, 350_000.0, 1_000_000.0, 10_000_000.0),
    limits: Sequence[tuple[str, float]] = PROFILE_LIMITS,
) -> list[ProfileLimitRow]:
    rows: list[ProfileLimitRow] = []
    for cap in caps:
        for label, limit in limits:
            node = _authed_ocpp(True, max_profile_limit_w=cap)
            ev = node.set_charging_profile(SetChargingProfile(
                peer_ip=PEER_BACKEND, charge_point_id="CP-001", connector_id=1, profile_id=1, limit_w=limit,
            ))
            vnode = _authed_ocpp(False)
            vev = vnode.set_charging_profile(SetChargingProfile(
                peer_ip=PEER_BACKEND, charge_point_id="CP-001", connector_id=1, profile_id=1, limit_w=limit,
            ))
            rows.append(ProfileLimitRow(
                max_limit_w=cap, limit_label=label,
                hardened_accepted=not ev.blocked,
                hardened_reason=str(ev.detail.get("reason", "")),
                vulnerable_corrupt=bool(vev.detail.get("profile_db_corrupt", False)),
            ))
    return rows


# ---------------------------------------------------------------------------
# 4. OCPP BootNotification field-length cap
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class BootFieldRow:
    max_boot_field_len: int
    vendor_len: int
    hardened_accepted: bool
    hardened_reason: str
    vulnerable_overflow: bool


def sweep_boot_field_cap(
    caps: Sequence[int] = (64, 256, 512, 1024),
    lengths: Sequence[int] = (16, 64, 256, 512, 1024, 4096),
) -> list[BootFieldRow]:
    rows: list[BootFieldRow] = []
    for cap in caps:
        for length in lengths:
            node = _authed_ocpp(True, max_boot_field_len=cap)
            ev = node.boot_notification(BootNotification(
                peer_ip=PEER_BACKEND, charge_point_id="CP-001", vendor="A" * length, model="M",
            ))
            vnode = _authed_ocpp(False)
            vev = vnode.boot_notification(BootNotification(
                peer_ip=PEER_BACKEND, charge_point_id="CP-001", vendor="A" * length, model="M",
            ))
            rows.append(BootFieldRow(
                max_boot_field_len=cap, vendor_len=length,
                hardened_accepted=not ev.blocked,
                hardened_reason=str(ev.detail.get("reason", "")),
                vulnerable_overflow=bool(vev.detail.get("heap_overflow", False)),
            ))
    return rows


# ---------------------------------------------------------------------------
# 5. Paused-session resume window (and replay without mTLS)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ResumeWindowRow:
    max_resume_age_s: float
    age_s: float
    hardened_accepted: bool
    hardened_reason: str
    vulnerable_accepted: bool
    replay_no_mtls_hardened_accepted: bool
    replay_no_mtls_vulnerable_accepted: bool


def _paused_station(hardened: bool, max_resume_age_s: float = MAX_RESUME_AGE_S) -> tuple[ChargingStation, str]:
    evse = ChargingStation(hardened=hardened, max_resume_age_s=max_resume_age_s)
    sid, ch = _open_session(evse)
    evse.authorize_pnc(_bound_auth(sid, ch))
    evse.pause_session(sid, PEER_EV)
    return evse, sid


def sweep_resume_window(
    windows: Sequence[float] = (60.0, 300.0, 600.0, 3600.0),
    ages: Sequence[float] = (0.0, 120.0, 600.0, 1800.0, 7200.0),
) -> list[ResumeWindowRow]:
    rows: list[ResumeWindowRow] = []
    for window in windows:
        for age in ages:
            evse, sid = _paused_station(True, window)
            ev = evse.resume_session(ResumeRequest(
                peer_ip=PEER_EV, session_id=sid, evccid="EV-VICTIM-01", tls_active=True,
                has_fresh_signature=True, age_s=age, signed_session_id=sid,
            ))
            v, vsid = _paused_station(False, window)
            vev = v.resume_session(ResumeRequest(
                peer_ip=PEER_EV, session_id=vsid, evccid="EV-VICTIM-01", tls_active=True,
                has_fresh_signature=True, age_s=age, signed_session_id=vsid,
            ))
            # Replay probe: previous SessionID, no mTLS, no fresh signature.
            hr, hsid = _paused_station(True, window)
            hev = hr.resume_session(ResumeRequest(
                peer_ip=PEER_EV, session_id=hsid, evccid="EV-VICTIM-01", tls_active=False,
                has_fresh_signature=False, age_s=age,
            ))
            vr, vsid2 = _paused_station(False, window)
            vrev = vr.resume_session(ResumeRequest(
                peer_ip=PEER_EV, session_id=vsid2, evccid="EV-VICTIM-01", tls_active=False,
                has_fresh_signature=False, age_s=age,
            ))
            rows.append(ResumeWindowRow(
                max_resume_age_s=window, age_s=age,
                hardened_accepted=not ev.blocked,
                hardened_reason=str(ev.detail.get("reason", "")),
                vulnerable_accepted=not vev.blocked,
                replay_no_mtls_hardened_accepted=not hev.blocked,
                replay_no_mtls_vulnerable_accepted=not vrev.blocked,
            ))
    return rows


# ---------------------------------------------------------------------------
# 6. V2G overcurrent tolerance
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class OvercurrentRow:
    tolerance: float
    ratio: float
    hardened_accepted: bool
    hardened_reason: str
    vulnerable_accepted: bool


def _charging_station(hardened: bool, tolerance: float) -> tuple[ChargingStation, str]:
    evse = ChargingStation(hardened=hardened, overcurrent_tolerance=tolerance)
    sid, ch = _open_session(evse)
    evse.authorize_pnc(_bound_auth(sid, ch))
    return evse, sid


def sweep_overcurrent_tolerance(
    tolerances: Sequence[float] = (0.0, 0.05, 0.10, 0.25),
    ratios: Sequence[float] = (1.0, 1.05, 1.10, 1.5, 2.0),
) -> list[OvercurrentRow]:
    from .protocols import CurrentLimitUpdate

    rows: list[OvercurrentRow] = []
    for tol in tolerances:
        for ratio in ratios:
            evse, sid = _charging_station(True, tol)
            ev = evse.update_current_limit(CurrentLimitUpdate(
                peer_ip=PEER_EV, session_id=sid,
                present_current_a=250.0 * ratio, ev_requested_current_a=250.0,
            ))
            v, vsid = _charging_station(False, tol)
            vev = v.update_current_limit(CurrentLimitUpdate(
                peer_ip=PEER_EV, session_id=vsid,
                present_current_a=250.0 * ratio, ev_requested_current_a=250.0,
            ))
            rows.append(OvercurrentRow(
                tolerance=tol, ratio=ratio,
                hardened_accepted=not ev.blocked,
                hardened_reason=str(ev.detail.get("reason", "")),
                vulnerable_accepted=not vev.blocked,
            ))
    return rows


# ---------------------------------------------------------------------------
# 7. Guard-evaluation latency (pure-Python reference implementation)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class GuardLatencyRow:
    guard: str
    iterations: int
    repeat: int
    mean_us: float
    p50_us: float
    p95_us: float
    p99_us: float


def _pct(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(math.ceil(q * len(sorted_vals))) - 1)
    return sorted_vals[max(0, idx)]


def benchmark_guard_latency(n: int = 2000, repeats: int = 3) -> list[GuardLatencyRow]:
    rows: list[GuardLatencyRow] = []

    for rep in range(1, repeats + 1):
        evse = ChargingStation(hardened=True)
        sid, ch = _open_session(evse)
        req = _bound_auth(sid, ch)
        samples: list[float] = []
        for _ in range(n):
            t0 = time.perf_counter_ns()
            evse.authorize_pnc(req)
            samples.append((time.perf_counter_ns() - t0) / 1000.0)
        samples.sort()
        rows.append(GuardLatencyRow(
            "pnc_context_binding", n, rep,
            mean_us=round(statistics.fmean(samples), 2),
            p50_us=round(_pct(samples, 0.50), 2),
            p95_us=round(_pct(samples, 0.95), 2),
            p99_us=round(_pct(samples, 0.99), 2),
        ))

    for rep in range(1, repeats + 1):
        node = _authed_ocpp(True)
        req = SetChargingProfile(
            peer_ip=PEER_BACKEND, charge_point_id="CP-001", connector_id=1, profile_id=1, limit_w=50_000.0,
        )
        samples = []
        for _ in range(n):
            t0 = time.perf_counter_ns()
            node.set_charging_profile(req)
            samples.append((time.perf_counter_ns() - t0) / 1000.0)
        samples.sort()
        rows.append(GuardLatencyRow(
            "ocpp_profile_limit_guard", n, rep,
            mean_us=round(statistics.fmean(samples), 2),
            p50_us=round(_pct(samples, 0.50), 2),
            p95_us=round(_pct(samples, 0.95), 2),
            p99_us=round(_pct(samples, 0.99), 2),
        ))

    return rows


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main() -> None:
    print("=== EV charging guardrail parameter sweeps ===\n")

    fresh = sweep_pnc_freshness()
    print(f"[1] PnC freshness window (windows x age): {len(fresh)} rows")
    for w in sorted({r.max_age_s for r in fresh}):
        acc = [r.age_s for r in fresh if r.max_age_s == w and r.hardened_accepted]
        print(f"  window={w:>5.0f}s hardened accepted ages={acc} | vulnerable accepted "
              f"{sum(r.vulnerable_accepted for r in fresh if r.max_age_s == w)}/{sum(1 for r in fresh if r.max_age_s == w)}")

    fields = sweep_pnc_required_fields()
    print(f"\n[2] PnC signed-field subsets: {len(fields)} rows | hardened accepted "
          f"{sum(r.hardened_accepted for r in fields)}/{len(fields)} | vulnerable accepted "
          f"{sum(r.vulnerable_accepted for r in fields)}/{len(fields)}")
    for r in fields:
        if r.hardened_accepted:
            print(f"  accepted subset={r.signed_fields}")

    prof = sweep_profile_limit_cap()
    print(f"\n[3] SetChargingProfile cap x limit: {len(prof)} rows")
    for cap in sorted({r.max_limit_w for r in prof}):
        acc = [r.limit_label for r in prof if r.max_limit_w == cap and r.hardened_accepted]
        print(f"  cap={cap:>12.0f}W hardened accepted={acc} | vulnerable corrupt="
              f"{[r.limit_label for r in prof if r.max_limit_w == cap and r.vulnerable_corrupt]}")

    boot = sweep_boot_field_cap()
    print(f"\n[4] BootNotification field cap x length: {len(boot)} rows")
    for cap in sorted({r.max_boot_field_len for r in boot}):
        acc = [r.vendor_len for r in boot if r.max_boot_field_len == cap and r.hardened_accepted]
        print(f"  cap={cap:>5} hardened accepted lengths={acc} | vulnerable overflow lengths="
              f"{[r.vendor_len for r in boot if r.max_boot_field_len == cap and r.vulnerable_overflow]}")

    resume = sweep_resume_window()
    print(f"\n[5] Resume window x age: {len(resume)} rows")
    for w in sorted({r.max_resume_age_s for r in resume}):
        acc = [r.age_s for r in resume if r.max_resume_age_s == w and r.hardened_accepted]
        no_replay = all(not r.replay_no_mtls_hardened_accepted for r in resume if r.max_resume_age_s == w)
        v_replay = all(r.replay_no_mtls_vulnerable_accepted for r in resume if r.max_resume_age_s == w)
        print(f"  window={w:>5.0f}s hardened accepted ages={acc} | replay-no-mTLS hardened accepted=any:{not no_replay} "
              f"vulnerable accepted={v_replay}")

    over = sweep_overcurrent_tolerance()
    print(f"\n[6] Overcurrent tolerance x ratio: {len(over)} rows")
    for tol in sorted({r.tolerance for r in over}):
        acc = [r.ratio for r in over if r.tolerance == tol and r.hardened_accepted]
        print(f"  tol={tol:.2f} hardened accepted ratios={acc}")

    lat = benchmark_guard_latency()
    print("\n[7] Guard-evaluation latency (pure Python, n=2,000 x 3 repeats)")
    for r in lat:
        print(f"  {r.guard:<26} rep{r.repeat} mean={r.mean_us:6.2f} us p50={r.p50_us:6.2f} "
              f"p95={r.p95_us:6.2f} p99={r.p99_us:6.2f}")


if __name__ == "__main__":
    main()
