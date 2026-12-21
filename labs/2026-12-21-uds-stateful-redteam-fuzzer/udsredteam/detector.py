"""10-rule UDS Red-Team & Fuzzing Intrusion Detection System (IDS)."""

from __future__ import annotations

from dataclasses import dataclass

from .constants import (
    NRC_EXCEEDED_NUMBER_OF_ATTEMPTS,
    NRC_INCORRECT_LENGTH_OR_FORMAT,
    NRC_INVALID_KEY,
    NRC_REQUIRED_TIME_DELAY_NOT_EXPIRED,
    NRC_SECURITY_ACCESS_DENIED,
    PRIVILEGED_SIDS,
    SAFETY_CRITICAL_SIDS_IN_DRIVE,
    SID_DIAGNOSTIC_SESSION_CONTROL,
    SID_READ_DATA_BY_ID,
    SID_REQUEST_FILE_TRANSFER,
    SID_SECURITY_ACCESS,
    SID_WRITE_DATA_BY_ID,
)
from .fuzzer import TraceEvent


@dataclass(frozen=True)
class IdsAlert:
    rule_id: str
    severity: str
    tick: int
    detail: str


class UdsRedTeamDetector:
    """Detects automated UDS fuzzing, CVE probes, and state-hijacking sequences."""

    def analyze(self, trace: list[TraceEvent]) -> list[IdsAlert]:
        alerts: list[IdsAlert] = []
        recent_sids: list[int] = []
        nrc13_count = 0
        nrc_auth_count = 0
        stack_probe_count = 0
        last_lockout_tick: int | None = None
        saw_default_after_lock = False

        for ev in trace:
            p = ev.payload
            if not p:
                continue
            sid = p[0]
            recent_sids.append(sid)

            # 1. CVE-2026-54413: single-byte 0x27 probe
            if sid == SID_SECURITY_ACCESS and len(p) == 1:
                alerts.append(
                    IdsAlert(
                        "REDTEAM_0X27_SINGLE_BYTE_PROBE",
                        "CRITICAL",
                        ev.tick,
                        "1-byte 0x27 SecurityAccess probe (CVE-2026-54413 underflow pattern)",
                    )
                )

            # 2. GHSA-ph4f-7v39-8hgm: 0x38 file_path_len wrap probe
            if sid == SID_REQUEST_FILE_TRANSFER and len(p) >= 4:
                fpath_len = (p[2] << 8) | p[3]
                if fpath_len >= 0xFFF0 or (4 + fpath_len) > len(p):
                    alerts.append(
                        IdsAlert(
                            "REDTEAM_0X38_LEN_WRAP_PROBE",
                            "HIGH",
                            ev.tick,
                            f"0x38 RequestFileTransfer length wrap/mismatch (file_path_len={fpath_len})",
                        )
                    )

            # 3. CVE-2026-37530: stack boundary probe (>6 bytes on 0x22/0x2E)
            if sid in (SID_READ_DATA_BY_ID, SID_WRITE_DATA_BY_ID) and len(p) > 6:
                stack_probe_count += 1
                alerts.append(
                    IdsAlert(
                        "REDTEAM_STACK_BOUNDARY_PROBE",
                        "HIGH",
                        ev.tick,
                        f"Oversized DID payload len={len(p)} on SID {sid:#04x} (CVE-2026-37530 pattern)",
                    )
                )

            # 4. Unauthenticated privileged service execution / attempt
            if (
                sid in PRIVILEGED_SIDS
                and sid != SID_REQUEST_FILE_TRANSFER
                and ev.response is not None
                and not ev.response.unlocked_after
                and not ev.response.is_negative
            ):
                alerts.append(
                    IdsAlert(
                        "REDTEAM_UNAUTH_PRIVILEGED_SVC",
                        "HIGH",
                        ev.tick,
                        f"Privileged SID {sid:#04x} succeeded without 0x27 SecurityAccess",
                    )
                )

            # 5. Session-transition lockout bypass sequence
            if ev.response is not None and ev.response.nrc in (
                NRC_EXCEEDED_NUMBER_OF_ATTEMPTS,
                NRC_REQUIRED_TIME_DELAY_NOT_EXPIRED,
            ):
                last_lockout_tick = ev.tick
                saw_default_after_lock = False
            elif last_lockout_tick is not None and sid == SID_DIAGNOSTIC_SESSION_CONTROL and len(p) >= 2:
                if p[1] == 0x01:
                    saw_default_after_lock = True
                elif p[1] == 0x03 and saw_default_after_lock:
                    alerts.append(
                        IdsAlert(
                            "REDTEAM_SESSION_LOCK_BYPASS_SEQ",
                            "MEDIUM",
                            ev.tick,
                            "0x10 0x01 -> 0x10 0x03 session reset immediately after 0x27 lockout",
                        )
                    )
                    last_lockout_tick = None
                    saw_default_after_lock = False

            # 6. ISO-TP header/payload length desync
            if ev.isotp_declared_len is not None and ev.isotp_declared_len != len(p):
                alerts.append(
                    IdsAlert(
                        "REDTEAM_ISOTP_LEN_DESYNC",
                        "HIGH",
                        ev.tick,
                        f"ISO-TP declared={ev.isotp_declared_len} != actual={len(p)}",
                    )
                )

            # 10. Safety-critical SID attempted while driving
            if ev.speed_kmh > 0.0 and sid in SAFETY_CRITICAL_SIDS_IN_DRIVE:
                alerts.append(
                    IdsAlert(
                        "REDTEAM_SAFETY_CRITICAL_IN_DRIVE",
                        "CRITICAL",
                        ev.tick,
                        f"Safety-critical SID {sid:#04x} attempted at {ev.speed_kmh} km/h",
                    )
                )

            if ev.response is not None and ev.response.nrc == NRC_INCORRECT_LENGTH_OR_FORMAT:
                nrc13_count += 1
            if ev.response is not None and ev.response.nrc in (
                NRC_SECURITY_ACCESS_DENIED,
                NRC_INVALID_KEY,
            ):
                nrc_auth_count += 1

        # 7. SID enumeration burst
        if len(set(recent_sids)) >= 6:
            alerts.append(
                IdsAlert(
                    "REDTEAM_SID_ENUMERATION_BURST",
                    "MEDIUM",
                    trace[-1].tick if trace else 0,
                    f"Enumerated {len(set(recent_sids))} distinct UDS SIDs in one session",
                )
            )

        # 8. NRC 0x13 format flood
        if nrc13_count >= 3:
            alerts.append(
                IdsAlert(
                    "REDTEAM_NRC13_FORMAT_FLOOD",
                    "MEDIUM",
                    trace[-1].tick if trace else 0,
                    f"Repeated NRC 0x13 format errors ({nrc13_count}x)",
                )
            )

        # 9. NRC 0x33/0x35 auth probe burst
        if nrc_auth_count >= 3:
            alerts.append(
                IdsAlert(
                    "REDTEAM_NRC33_35_AUTH_PROBE",
                    "MEDIUM",
                    trace[-1].tick if trace else 0,
                    f"Repeated SecurityAccess failures ({nrc_auth_count}x)",
                )
            )

        return alerts
