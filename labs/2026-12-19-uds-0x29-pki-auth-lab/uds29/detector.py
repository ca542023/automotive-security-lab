"""UDS diagnostic abuse detector for the 0x27 / 0x29 lab traces.

Input is a list of ``BusRecord`` (or a trace file written by ``VirtualBus``):
one line per complete UDS message on the virtual bus.

Rules
-----
UDS27_BRUTE_FORCE            many 0x27 invalidKey replies (7F 27 35) in a window
UDS27_SEED_HARVEST           rapid 0x27 requestSeed cycling (offline key-gen attempt)
UDS29_CERT_FAILURE_BURST     many 0x29 certificate verification NRCs (0x50-0x57)
UDS29_POWN_FAILURE_BURST     many 0x29 proof-of-ownership failures (0x58)
UDS29_SELF_SIGNED_CERT       0x29 verifyCertificate carrying a self-signed certificate
UDS29_CHALLENGE_REUSE        the same challengeServer issued in two separate responses
UDS29_POWN_REPLAY            byte-identical proofOfOwnership presented twice

The detector is a teaching example: it works on the lab's simplified
"one record = one UDS message" trace. On a real bus you would first have to
reassemble ISO-TP (single/multi-frame) per arbitration ID.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from cryptography import x509

from .codec import CodecError, parse_request, parse_response
from .constants import SID, AuthTask
from .transport import ECU_TX_ID, TESTER_TX_ID, BusRecord, load_trace


@dataclass
class Alert:
    rule: str
    severity: str
    time: float
    message: str
    evidence: list[str] = field(default_factory=list)

    def format(self) -> str:
        evid = "; ".join(self.evidence)
        return f"[{self.severity}] t={self.time:.3f}s {self.rule}: {self.message} ({evid})"


@dataclass
class DetectorConfig:
    window_s: float = 60.0
    invalid_key_threshold: int = 5
    seed_harvest_window_s: float = 10.0
    seed_harvest_threshold: int = 10
    cert_failure_threshold: int = 3
    pown_failure_threshold: int = 2


class _WindowCounter:
    """Sliding-window counter that fires at most once per cooldown period."""

    def __init__(self, window_s: float, threshold: int, cooldown_s: Optional[float] = None):
        self.window_s = window_s
        self.threshold = threshold
        self.cooldown_s = window_s if cooldown_s is None else cooldown_s
        self.times: deque[float] = deque()
        self.last_emitted: Optional[float] = None

    def add(self, t: float) -> bool:
        self.times.append(t)
        while self.times and t - self.times[0] > self.window_s:
            self.times.popleft()
        if len(self.times) < self.threshold:
            return False
        if self.last_emitted is not None and t - self.last_emitted < self.cooldown_s:
            return False
        self.last_emitted = t
        return True

    def count(self) -> int:
        return len(self.times)


def _record_hex(record: BusRecord, limit: int = 24) -> str:
    text = record.data.hex(" ").upper()
    if len(record.data) > limit:
        return text[: limit * 3].rstrip() + f" … ({len(record.data)}B)"
    return text


def detect_records(records: Iterable[BusRecord], config: Optional[DetectorConfig] = None) -> list[Alert]:
    cfg = config or DetectorConfig()
    alerts: list[Alert] = []

    invalid_key = _WindowCounter(cfg.window_s, cfg.invalid_key_threshold)
    seed_harvest = _WindowCounter(cfg.seed_harvest_window_s, cfg.seed_harvest_threshold)
    cert_failures = _WindowCounter(cfg.window_s, cfg.cert_failure_threshold)
    pown_failures = _WindowCounter(cfg.window_s, cfg.pown_failure_threshold)

    challenge_first_seen: dict[bytes, BusRecord] = {}
    proof_first_seen: dict[bytes, BusRecord] = {}
    flagged_challenges: set[bytes] = set()
    flagged_proofs: set[bytes] = set()

    for record in records:
        data = record.data
        if not data:
            continue

        # ---------------- request frames (tester -> ECU) ----------------
        if record.can_id == TESTER_TX_ID:
            if data[0] == SID.SECURITY_ACCESS and len(data) >= 2 and (data[1] & 0x7F) == 0x01:
                if seed_harvest.add(record.time):
                    alerts.append(
                        Alert(
                            "UDS27_SEED_HARVEST",
                            "MEDIUM",
                            record.time,
                            f"{seed_harvest.count()} requestSeed calls within {cfg.seed_harvest_window_s:.0f}s",
                            [f"latest: {_record_hex(record)}"],
                        )
                    )
            if data[0] == SID.AUTHENTICATION and len(data) >= 2:
                task = data[1] & 0x7F
                try:
                    parsed_req = parse_request(data)
                except CodecError:
                    parsed_req = None
                if parsed_req is not None:
                    if task in (
                        AuthTask.VERIFY_CERTIFICATE_UNIDIRECTIONAL,
                        AuthTask.VERIFY_CERTIFICATE_BIDIRECTIONAL,
                    ):
                        cert_der = parsed_req.params.get("certificate_client", b"")
                        try:
                            cert = x509.load_der_x509_certificate(cert_der)
                            if cert.issuer == cert.subject:
                                alerts.append(
                                    Alert(
                                        "UDS29_SELF_SIGNED_CERT",
                                        "HIGH",
                                        record.time,
                                        "0x29 verifyCertificate carried a self-signed certificate",
                                        [
                                            f"subject={cert.subject.rfc4514_string()}",
                                            f"serial=0x{cert.serial_number:X}",
                                        ],
                                    )
                                )
                        except Exception:  # noqa: BLE001 - undecodable cert is handled by the ECU
                            pass
                    elif task == AuthTask.PROOF_OF_OWNERSHIP:
                        proof = parsed_req.params.get("proof_of_ownership_client", b"")
                        if proof:
                            if proof in proof_first_seen and proof not in flagged_proofs:
                                flagged_proofs.add(proof)
                                first = proof_first_seen[proof]
                                alerts.append(
                                    Alert(
                                        "UDS29_POWN_REPLAY",
                                        "HIGH",
                                        record.time,
                                        "identical proofOfOwnership bytes presented twice",
                                        [
                                            f"first at t={first.time:.3f}s",
                                            f"proof={proof.hex()[:32]}…",
                                        ],
                                    )
                                )
                            proof_first_seen.setdefault(proof, record)
            continue

        # ---------------- response frames (ECU -> tester) ----------------
        if record.can_id != ECU_TX_ID:
            continue

        if data[0] == 0x7F and len(data) == 3:
            sid, nrc = data[1], data[2]
            if sid == SID.SECURITY_ACCESS and nrc == 0x35:
                if invalid_key.add(record.time):
                    alerts.append(
                        Alert(
                            "UDS27_BRUTE_FORCE",
                            "HIGH",
                            record.time,
                            f"{invalid_key.count()} invalidKey (0x35) replies within {cfg.window_s:.0f}s",
                            [f"latest: {_record_hex(record)}"],
                        )
                    )
            elif sid == SID.AUTHENTICATION and 0x50 <= nrc <= 0x57:
                if cert_failures.add(record.time):
                    alerts.append(
                        Alert(
                            "UDS29_CERT_FAILURE_BURST",
                            "HIGH",
                            record.time,
                            f"{cert_failures.count()} failed certificate verifications within {cfg.window_s:.0f}s",
                            [f"latest: {_record_hex(record)}"],
                        )
                    )
            elif sid == SID.AUTHENTICATION and nrc == 0x58:
                if pown_failures.add(record.time):
                    alerts.append(
                        Alert(
                            "UDS29_POWN_FAILURE_BURST",
                            "HIGH",
                            record.time,
                            f"{pown_failures.count()} proof-of-ownership failures within {cfg.window_s:.0f}s",
                            [f"latest: {_record_hex(record)}"],
                        )
                    )
            continue

        if data[0] == 0x69:
            try:
                parsed_resp = parse_response(data)
            except CodecError:
                continue
            challenge = parsed_resp.challenge_server or b""
            if parsed_resp.sub in (
                AuthTask.VERIFY_CERTIFICATE_UNIDIRECTIONAL,
                AuthTask.VERIFY_CERTIFICATE_BIDIRECTIONAL,
            ) and challenge:
                if challenge in challenge_first_seen and challenge not in flagged_challenges:
                    flagged_challenges.add(challenge)
                    first = challenge_first_seen[challenge]
                    alerts.append(
                        Alert(
                            "UDS29_CHALLENGE_REUSE",
                            "HIGH",
                            record.time,
                            "challengeServer repeated across two authentication responses (weak nonce -> replayable)",
                            [
                                f"first at t={first.time:.3f}s",
                                f"challenge={challenge.hex()}",
                            ],
                        )
                    )
                challenge_first_seen.setdefault(challenge, record)

    alerts.sort(key=lambda a: a.time)
    return alerts


def detect_trace(path: str | Path, config: Optional[DetectorConfig] = None) -> list[Alert]:
    return detect_records(load_trace(path), config)
