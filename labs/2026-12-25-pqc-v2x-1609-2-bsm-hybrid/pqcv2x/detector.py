"""7-rule IDS for Post-Quantum Hybrid V2X (IEEE 1609.2 / NR-V2X) telemetry."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Mapping


@dataclass(frozen=True)
class Alert:
    rule_id: str
    severity: str
    seq: int
    sender_id: str
    reason: str


class V2xPqcDetector:
    """Stateless + lightweight-checks detector over decoded BSM security events."""

    MAX_CERT_REQ_HZ = 4
    MAX_PIR_MS = 500.0
    MAX_PAYLOAD_BYTES = 2200

    def inspect(self, events: Iterable[Mapping[str, object]]) -> List[Alert]:
        alerts: List[Alert] = []
        for ev in events:
            seq = int(ev.get("seq", -1))
            sender = str(ev.get("sender_id", "unknown"))
            ev_type = str(ev.get("type", "ROUTINE"))
            pqc_present = bool(ev.get("pqc_sig_present", False))
            epoch = int(ev.get("epoch", 0))
            cert_epoch = int(ev.get("cert_epoch", epoch))
            revoked = bool(ev.get("revoked", False))
            pir_ms = float(ev.get("pir_ms", 0.0))
            cert_rate = int(ev.get("cert_req_rate_hz", 0))
            payload_b = int(ev.get("payload_bytes", 0))
            rotated = bool(ev.get("pseudonym_rotated", False))
            prev_tag = ev.get("prev_epoch_tag")

            # Rule 1: Critical/infrastructure message missing PQC signature (downgrade)
            if ev_type in ("SAFETY_EVENT", "INFRASTRUCTURE") and not pqc_present:
                alerts.append(
                    Alert(
                        "V2X_PQC_CRITICAL_DOWNGRADE",
                        "HIGH",
                        seq,
                        sender,
                        f"{ev_type} frame lacks required post-quantum signature.",
                    )
                )

            # Rule 2: Certificate-request flooding stripping digest cache
            if cert_rate > self.MAX_CERT_REQ_HZ:
                alerts.append(
                    Alert(
                        "V2X_CERT_REQ_FLOOD",
                        "HIGH",
                        seq,
                        sender,
                        f"cert_req_rate_hz={cert_rate} exceeds {self.MAX_CERT_REQ_HZ} Hz cap.",
                    )
                )

            # Rule 3: Stale epoch digest usage
            if cert_epoch != epoch:
                alerts.append(
                    Alert(
                        "V2X_STALE_EPOCH_DIGEST",
                        "HIGH",
                        seq,
                        sender,
                        f"cert_epoch={cert_epoch} != active epoch={epoch}.",
                    )
                )

            # Rule 4: Revoked certificate replay
            if revoked:
                alerts.append(
                    Alert(
                        "V2X_REVOKED_CERT_REPLAY",
                        "CRITICAL",
                        seq,
                        sender,
                        "Frame references a revoked certificate digest.",
                    )
                )

            # Rule 5: Static epoch tag reused across pseudonym rotation (linkability)
            if rotated and prev_tag is not None and int(prev_tag) == epoch:
                alerts.append(
                    Alert(
                        "V2X_PSEUDONYM_LINKABILITY",
                        "MEDIUM",
                        seq,
                        sender,
                        "Pseudonym rotated without advancing epoch binding tag.",
                    )
                )

            # Rule 6: Oversized BSM payload threatening sidelink TB congestion
            if payload_b > self.MAX_PAYLOAD_BYTES:
                alerts.append(
                    Alert(
                        "V2X_OVERSIZED_PQC_PAYLOAD",
                        "MEDIUM",
                        seq,
                        sender,
                        f"payload_bytes={payload_b} exceeds {self.MAX_PAYLOAD_BYTES} B budget.",
                    )
                )

            # Rule 7: Safety awareness gap (PIR degradation)
            if pir_ms > self.MAX_PIR_MS:
                alerts.append(
                    Alert(
                        "V2X_PIR_SAFETY_DEGRADATION",
                        "HIGH",
                        seq,
                        sender,
                        f"pir_ms={pir_ms:.1f} exceeds {self.MAX_PIR_MS:.1f} ms safety limit.",
                    )
                )

        return alerts
