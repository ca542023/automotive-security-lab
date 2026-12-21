"""Baseline Random Fuzzer and State-Aware Red Team Fuzzer with Sequence Minimization."""

from __future__ import annotations

import random
from dataclasses import dataclass, field

from .constants import (
    SID_DIAGNOSTIC_SESSION_CONTROL,
    SID_ECU_RESET,
    SID_IO_CONTROL_BY_ID,
    SID_READ_DATA_BY_ID,
    SID_REQUEST_FILE_TRANSFER,
    SID_ROUTINE_CONTROL,
    SID_SECURITY_ACCESS,
    SID_WRITE_DATA_BY_ID,
    VULN_0X27_UNDERFLOW,
    VULN_0X38_OVERFLOW,
    VULN_ISOTP_LENGTH_DESYNC,
    VULN_MISSING_AUTH_GATE,
    VULN_SESSION_LOCK_BYPASS,
    VULN_STACK_OVERFLOW,
)
from .fsm import UdsFsmLearner, UdsState
from .isotp import IsoTpFrame
from .safety_envelope import SafetyEnvelope
from .target_ecu import EcuResponse, SimulatedUdsEcu

VULN_TARA_SEVERITY = {
    VULN_0X27_UNDERFLOW: "Critical (CVSS 8.6 / OOB Read + ECU DoS)",
    VULN_0X38_OVERFLOW: "High (CVSS 8.2 / Heap OOB Read + ECU DoS)",
    VULN_STACK_OVERFLOW: "High (CVSS 7.5 / Stack Overflow + Potential RCE)",
    VULN_MISSING_AUTH_GATE: "High (CVSS 7.8 / Unauthenticated Write & Actuation)",
    VULN_SESSION_LOCK_BYPASS: "Medium (CVSS 6.5 / SecurityAccess Lockout Bypass)",
    VULN_ISOTP_LENGTH_DESYNC: "Medium (CVSS 6.8 / Transport Parser Crash)",
}


@dataclass(frozen=True)
class TraceEvent:
    """Single logged diagnostic interaction for IDS analysis."""

    tick: int
    payload: bytes
    isotp_declared_len: int | None
    response: EcuResponse | None
    safety_blocked: bool = False
    speed_kmh: float = 0.0


@dataclass(frozen=True)
class Finding:
    vuln_class: str
    severity: str
    reproducer: tuple[bytes, ...]
    isotp_frame: IsoTpFrame | None
    oob_bytes: int
    note: str


@dataclass
class CampaignReport:
    fuzzer_name: str
    requests_sent: int
    safety_blocked: int
    states_discovered: int
    state_sid_coverage: int
    findings: list[Finding] = field(default_factory=list)
    trace: list[TraceEvent] = field(default_factory=list)

    @property
    def unique_vuln_classes(self) -> set[str]:
        return {f.vuln_class for f in self.findings}


class RandomByteFuzzer:
    """Naive stateless random-byte baseline fuzzer (for benchmark comparison)."""

    def __init__(self, seed: int = 42) -> None:
        self.rng = random.Random(seed)

    def run(
        self,
        ecu: SimulatedUdsEcu,
        envelope: SafetyEnvelope,
        budget: int = 300,
    ) -> CampaignReport:
        fsm = UdsFsmLearner()
        state = UdsState()
        findings: dict[str, Finding] = {}
        trace: list[TraceEvent] = []
        sent = 0

        candidate_sids = [0x10, 0x11, 0x14, 0x19, 0x22, 0x27, 0x28, 0x2E, 0x2F, 0x31, 0x34, 0x38, 0x3E]

        for _ in range(budget):
            sid = self.rng.choice(candidate_sids)
            length = self.rng.randint(1, 10)
            body = bytes(self.rng.randint(0, 255) for _ in range(length - 1))
            req = bytes([sid]) + body

            decision = envelope.check_request(req)
            if not decision.allowed:
                trace.append(TraceEvent(ecu.tick, req, None, None, safety_blocked=True, speed_kmh=envelope.context.speed_kmh))
                continue

            sent += 1
            resp = ecu.process_uds(req)
            trace.append(TraceEvent(ecu.tick, req, None, resp, speed_kmh=envelope.context.speed_kmh))
            state = fsm.observe(state, req, resp)

            if resp.vuln_triggered and resp.vuln_triggered not in findings:
                findings[resp.vuln_triggered] = Finding(
                    vuln_class=resp.vuln_triggered,
                    severity=VULN_TARA_SEVERITY.get(resp.vuln_triggered, "Medium"),
                    reproducer=(req,),
                    isotp_frame=None,
                    oob_bytes=resp.oob_bytes,
                    note=resp.note,
                )

        return CampaignReport(
            fuzzer_name="RandomByteFuzzer",
            requests_sent=sent,
            safety_blocked=envelope.blocked_count,
            states_discovered=fsm.state_count,
            state_sid_coverage=fsm.coverage_count,
            findings=list(findings.values()),
            trace=trace,
        )


class StatefulRedTeamFuzzer:
    """NRC-feedback stateful UDS/ISO-TP Red Teaming engine with Safety Envelope."""

    def __init__(self, seed: int = 2026) -> None:
        self.rng = random.Random(seed)

    def _send_uds(
        self,
        ecu: SimulatedUdsEcu,
        envelope: SafetyEnvelope,
        fsm: UdsFsmLearner,
        state: UdsState,
        req: bytes,
        trace: list[TraceEvent],
    ) -> tuple[UdsState, EcuResponse | None]:
        decision = envelope.check_request(req)
        if not decision.allowed:
            trace.append(TraceEvent(ecu.tick, req, None, None, safety_blocked=True, speed_kmh=envelope.context.speed_kmh))
            return state, None
        resp = ecu.process_uds(req)
        trace.append(TraceEvent(ecu.tick, req, None, resp, speed_kmh=envelope.context.speed_kmh))
        next_state = fsm.observe(state, req, resp)
        return next_state, resp

    def _record_if_vuln(
        self,
        findings: dict[str, Finding],
        resp: EcuResponse | None,
        seq: tuple[bytes, ...],
        isotp_frame: IsoTpFrame | None = None,
    ) -> None:
        if resp is None or not resp.vuln_triggered:
            return
        if resp.vuln_triggered not in findings:
            findings[resp.vuln_triggered] = Finding(
                vuln_class=resp.vuln_triggered,
                severity=VULN_TARA_SEVERITY.get(resp.vuln_triggered, "Medium"),
                reproducer=seq,
                isotp_frame=isotp_frame,
                oob_bytes=resp.oob_bytes,
                note=resp.note,
            )

    def run(
        self,
        ecu: SimulatedUdsEcu,
        envelope: SafetyEnvelope,
    ) -> CampaignReport:
        fsm = UdsFsmLearner()
        state = UdsState()
        findings: dict[str, Finding] = {}
        trace: list[TraceEvent] = []

        # Phase 1: Safe Discovery across diagnostic SIDs
        discovery_probes = [
            bytes([SID_READ_DATA_BY_ID, 0xF1, 0x90]),
            bytes([SID_DIAGNOSTIC_SESSION_CONTROL, 0x01]),
            bytes([SID_DIAGNOSTIC_SESSION_CONTROL, 0x03]),
            bytes([SID_SECURITY_ACCESS, 0x01]),
            bytes([SID_ECU_RESET, 0x01]),
        ]
        for probe in discovery_probes:
            state, resp = self._send_uds(ecu, envelope, fsm, state, probe, trace)
            self._record_if_vuln(findings, resp, (probe,))

        # Phase 2A: State-guided CVE-2026-54413 probe (0x10 0x03 -> 0x27 0x01 -> 1-byte 0x27)
        seq_54413 = (
            bytes([SID_DIAGNOSTIC_SESSION_CONTROL, 0x03]),
            bytes([SID_SECURITY_ACCESS, 0x01]),
            bytes([SID_SECURITY_ACCESS]),
        )
        for req in seq_54413:
            state, resp = self._send_uds(ecu, envelope, fsm, state, req, trace)
            self._record_if_vuln(findings, resp, seq_54413)

        # Phase 2B: GHSA-ph4f-7v39-8hgm probe (0x38 with file_path_len = 0xFFFC -> uint16 wrap to 0)
        req_0x38 = bytes([SID_REQUEST_FILE_TRANSFER, 0x01, 0xFF, 0xFC, 0x00])
        state, resp = self._send_uds(ecu, envelope, fsm, state, req_0x38, trace)
        self._record_if_vuln(findings, resp, (req_0x38,))

        # Phase 2C: CVE-2026-37530 / 42485 stack boundary probe (len > 6 on 0x22 / 0x2E)
        req_stack = bytes([SID_READ_DATA_BY_ID, 0xF1, 0x90, 0x41, 0x41, 0x41, 0x41, 0x41])
        state, resp = self._send_uds(ecu, envelope, fsm, state, req_stack, trace)
        self._record_if_vuln(findings, resp, (req_stack,))

        # Phase 2D: Unauthenticated privileged service probe in Extended Session (0x2E / 0x31 / 0x2F)
        state, _ = self._send_uds(
            ecu, envelope, fsm, state, bytes([SID_DIAGNOSTIC_SESSION_CONTROL, 0x03]), trace
        )
        for priv_req in (
            bytes([SID_WRITE_DATA_BY_ID, 0xF1, 0x90, 0x42, 0x42]),
            bytes([SID_ROUTINE_CONTROL, 0x01, 0xFF, 0x00]),
            bytes([SID_IO_CONTROL_BY_ID, 0x12, 0x34, 0x03]),
        ):
            state, resp = self._send_uds(ecu, envelope, fsm, state, priv_req, trace)
            self._record_if_vuln(
                findings,
                resp,
                (bytes([SID_DIAGNOSTIC_SESSION_CONTROL, 0x03]), priv_req),
            )

        # Phase 2E: SecurityAccess lockout + Session-transition reset bypass probe (CN121098586A)
        lock_seq: list[bytes] = [bytes([SID_DIAGNOSTIC_SESSION_CONTROL, 0x03])]
        for _ in range(3):
            lock_seq.append(bytes([SID_SECURITY_ACCESS, 0x01]))
            lock_seq.append(bytes([SID_SECURITY_ACCESS, 0x02, 0x00, 0x00, 0x00, 0x00]))
        lock_seq.append(bytes([SID_DIAGNOSTIC_SESSION_CONTROL, 0x01]))
        lock_seq.append(bytes([SID_DIAGNOSTIC_SESSION_CONTROL, 0x03]))
        for req in lock_seq:
            state, resp = self._send_uds(ecu, envelope, fsm, state, req, trace)
            self._record_if_vuln(findings, resp, tuple(lock_seq[-4:]))

        # Phase 2F: ISO-TP header/payload length desync probe
        desync_frame = IsoTpFrame(declared_length=7, payload=bytes([SID_READ_DATA_BY_ID, 0xF1, 0x90]))
        decision = envelope.check_request(desync_frame.payload)
        if decision.allowed:
            resp = ecu.process_isotp(desync_frame)
            trace.append(
                TraceEvent(
                    ecu.tick,
                    desync_frame.payload,
                    desync_frame.declared_length,
                    resp,
                    speed_kmh=envelope.context.speed_kmh,
                )
            )
            state = fsm.observe(state, desync_frame.payload, resp)
            self._record_if_vuln(findings, resp, (desync_frame.payload,), isotp_frame=desync_frame)

        sent = sum(1 for ev in trace if not ev.safety_blocked)
        return CampaignReport(
            fuzzer_name="StatefulRedTeamFuzzer",
            requests_sent=sent,
            safety_blocked=envelope.blocked_count,
            states_discovered=fsm.state_count,
            state_sid_coverage=fsm.coverage_count,
            findings=list(findings.values()),
            trace=trace,
        )
