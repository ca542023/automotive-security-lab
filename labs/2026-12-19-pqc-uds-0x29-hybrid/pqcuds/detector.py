"""Rule-based IDS for post-quantum UDS 0x29 diagnostic traffic.

Input is the structured event trace emitted by :mod:`pqcuds.protocol` (ECU / tester /
transport / MITM) or synthesized by the attack PoCs.  Each alert names the rule, a
severity, the simulated timestamp and the evidence dictionary.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

from . import constants as C


@dataclass(frozen=True)
class DetectorConfig:
    window_s: float = 10.0
    flood_full_verify_threshold: int = 5
    failure_burst_threshold: int = 3


@dataclass
class Alert:
    rule: str
    severity: str
    t: float
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "t": self.t,
            "detail": self.detail,
            "evidence": self.evidence,
        }


class PqcIdsDetector:
    RULES = (
        "PQC_DOWNGRADE_ATTEMPT",
        "PQC_NEGOTIATION_STRIPPED",
        "UDS29_CLASSICAL_AUTH",
        "ISOTP_OVERFLOW_ATTEMPT",
        "ISOTP_LENGTH_MISMATCH",
        "UDS29_TRUNCATED_PQC_FIELD",
        "UDS29_PQC_VERIFY_FLOOD",
        "UDS29_PQC_FAILURE_BURST",
        "UDS29_CERT_CACHE_HASH_MISMATCH",
        "UDS29_STALE_CACHE_USE",
    )

    def __init__(self, config: DetectorConfig | None = None):
        self.config = config or DetectorConfig()

    # -- public API ---------------------------------------------------------

    def analyze(self, events: Iterable[Any]) -> list[Alert]:
        evs = self._normalize(events)
        alerts: list[Alert] = []
        alerts.extend(self._check_downgrade(evs))
        alerts.extend(self._check_negotiation_stripped(evs))
        alerts.extend(self._check_classical_auth(evs))
        alerts.extend(self._check_isotp(evs))
        alerts.extend(self._check_truncated_fallback(evs))
        alerts.extend(self._check_flood(evs))
        alerts.extend(self._check_cache(evs))
        alerts.sort(key=lambda a: (a.t, a.rule))
        return alerts

    @staticmethod
    def _normalize(events: Iterable[Any]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for e in events:
            if isinstance(e, dict):
                out.append(e)
            elif hasattr(e, "to_dict"):
                out.append(e.to_dict())
            elif hasattr(e, "data") and hasattr(e, "event"):
                d = {"t": getattr(e, "t", 0.0), "src": getattr(e, "src", ""), "event": e.event}
                d.update(e.data)
                out.append(d)
        out.sort(key=lambda x: x.get("t", 0.0))
        return out

    # -- rules --------------------------------------------------------------

    def _check_downgrade(self, evs: list[dict]) -> list[Alert]:
        alerts: list[Alert] = []
        hybrid_advertised = False
        flagged: set[str | None] = set()
        for e in evs:
            if e["event"] == "uds29.config":
                hybrid_advertised = bool(e.get("advertises_hybrid"))
            elif e["event"] == "uds29.classical_under_hybrid_policy" and hybrid_advertised:
                cid = e.get("cert_id")
                if cid not in flagged:
                    flagged.add(cid)
                    alerts.append(Alert(
                        "PQC_DOWNGRADE_ATTEMPT",
                        "high",
                        e.get("t", 0.0),
                        "classical-only certificate presented after hybrid algorithms were advertised",
                        {"role": e.get("role"), "cert_id": cid, "reason": e.get("reason")},
                    ))
            elif e["event"] == "uds29.verify_cert" and hybrid_advertised and not e.get("hybrid", True):
                cid = e.get("cert_id")
                if cid not in flagged:
                    flagged.add(cid)
                    alerts.append(Alert(
                        "PQC_DOWNGRADE_ATTEMPT",
                        "high",
                        e.get("t", 0.0),
                        "classical certificate accepted/received while ECU advertised hybrid mode",
                        {"role": e.get("role"), "cert_id": cid, "dsa": e.get("dsa")},
                    ))
        return alerts

    def _check_negotiation_stripped(self, evs: list[dict]) -> list[Alert]:
        alerts: list[Alert] = []
        for e in evs:
            if e["event"] == "mitm.config_rewritten":
                alerts.append(Alert(
                    "PQC_NEGOTIATION_STRIPPED",
                    "high",
                    e.get("t", 0.0),
                    "PQC algorithm entries removed from 0x29 0x08 authenticationConfiguration response",
                    {
                        "original_algs": e.get("original_algs"),
                        "rewritten_algs": e.get("rewritten_algs"),
                    },
                ))
        return alerts

    def _check_classical_auth(self, evs: list[dict]) -> list[Alert]:
        alerts: list[Alert] = []
        for e in evs:
            if e["event"] == "uds29.authenticated" and e.get("algo") == C.PQC_ALG_CLASSICAL:
                alerts.append(Alert(
                    "UDS29_CLASSICAL_AUTH",
                    "medium",
                    e.get("t", 0.0),
                    "diagnostic session completed with classical-only (quantum-vulnerable) authentication",
                    {"role": e.get("role"), "algo": e.get("algo")},
                ))
        return alerts

    def _check_isotp(self, evs: list[dict]) -> list[Alert]:
        alerts: list[Alert] = []
        for e in evs:
            ev = e["event"]
            if ev in ("transport.rx_overflow", "transport.isotp_overflow_blocked"):
                alerts.append(Alert(
                    "ISOTP_OVERFLOW_ATTEMPT",
                    "high",
                    e.get("t", 0.0),
                    "ISO-TP message declared length exceeds ECU receive buffer",
                    {
                        "declared": e.get("declared"),
                        "buffer": e.get("buffer"),
                        "blocked": e.get("blocked"),
                        "transport": e.get("transport"),
                    },
                ))
            elif ev == "uds29.tlv_length_mismatch":
                alerts.append(Alert(
                    "ISOTP_LENGTH_MISMATCH",
                    "high",
                    e.get("t", 0.0),
                    "UDS TLV length does not match bytes received (truncated or padded ISO-TP payload)",
                    {
                        "declared_field_len": e.get("declared_field_len"),
                        "available_field_len": e.get("available_field_len"),
                        "request_len": e.get("request_len"),
                    },
                ))
            elif ev == "transport.isotp.truncated":
                alerts.append(Alert(
                    "ISOTP_LENGTH_MISMATCH",
                    "high",
                    e.get("t", 0.0),
                    "ISO-TP payload truncated by transport payload limit",
                    {
                        "original_bytes": e.get("original_bytes"),
                        "sent_bytes": e.get("sent_bytes"),
                        "iso_tp_limit": e.get("iso_tp_limit"),
                    },
                ))
        return alerts

    def _check_truncated_fallback(self, evs: list[dict]) -> list[Alert]:
        alerts: list[Alert] = []
        for e in evs:
            if e["event"] == "uds29.truncated_pqc_fallback":
                alerts.append(Alert(
                    "UDS29_TRUNCATED_PQC_FIELD",
                    "high",
                    e.get("t", 0.0),
                    "ECU fell back to classical validation after a truncated hybrid PQC certificate",
                    {"role": e.get("role"), "der_len": e.get("der_len"),
                     "original_reason": e.get("original_reason")},
                ))
        return alerts

    def _check_flood(self, evs: list[dict]) -> list[Alert]:
        alerts: list[Alert] = []
        failures = [e for e in evs if e["event"] == "uds29.poo_failure"]
        window = self.config.window_s
        full = [e for e in failures if e.get("verify_cost") == "full"]

        def sliding(seq: list[dict], threshold: int, rule: str, severity: str, detail: str) -> list[Alert]:
            out: list[Alert] = []
            last_alert_t = -1e9
            for i, e in enumerate(seq):
                t = e.get("t", 0.0)
                in_window = [x for x in seq[: i + 1] if t - x.get("t", 0.0) <= window]
                if len(in_window) >= threshold and t - last_alert_t > window:
                    out.append(Alert(rule, severity, t, detail, {
                        "count_in_window": len(in_window),
                        "window_s": window,
                        "threshold": threshold,
                        "algos": sorted({str(x.get("algo")) for x in in_window}),
                        "container_len": e.get("container_len"),
                    }))
                    last_alert_t = t
            return out

        alerts.extend(sliding(full, self.config.flood_full_verify_threshold,
                              "UDS29_PQC_VERIFY_FLOOD", "high",
                              "repeated full PQC signature verifications triggered by failing proof-of-ownership"))
        alerts.extend(sliding(failures, self.config.failure_burst_threshold,
                              "UDS29_PQC_FAILURE_BURST", "medium",
                              "burst of failed proof-of-ownership attempts"))
        return alerts

    def _check_cache(self, evs: list[dict]) -> list[Alert]:
        alerts: list[Alert] = []
        seen_hash: set[str | None] = set()
        seen_stale: set[str | None] = set()
        for e in evs:
            if e["event"] == "uds29.cache_hash_mismatch":
                cid = e.get("cert_id")
                if cid not in seen_hash:
                    seen_hash.add(cid)
                    alerts.append(Alert(
                        "UDS29_CERT_CACHE_HASH_MISMATCH",
                        "high",
                        e.get("t", 0.0),
                        "certificate cache id matched but full certificate hash differs (id-collision / poisoning)",
                        {"cert_id": cid,
                         "presented_hash_prefix": e.get("presented_hash_prefix"),
                         "cached_hash_prefix": e.get("cached_hash_prefix")},
                    ))
            elif e["event"] == "uds29.cache_stale_epoch":
                cid = e.get("cert_id")
                if cid not in seen_stale:
                    seen_stale.add(cid)
                    alerts.append(Alert(
                        "UDS29_STALE_CACHE_USE",
                        "high",
                        e.get("t", 0.0),
                        "cached certificate entry used after the revocation epoch advanced",
                        {"cert_id": cid, "entry_epoch": e.get("entry_epoch"),
                         "current_epoch": e.get("current_epoch")},
                    ))
            elif e["event"] == "uds29.cache_ref":
                ee, ce = e.get("entry_epoch"), e.get("current_epoch")
                cid = e.get("cert_id")
                if e.get("ok") and ee is not None and ce is not None and ee != ce and cid not in seen_stale:
                    seen_stale.add(cid)
                    alerts.append(Alert(
                        "UDS29_STALE_CACHE_USE",
                        "high",
                        e.get("t", 0.0),
                        "cache reference accepted although the cached entry predates the current revocation epoch",
                        {"cert_id": cid, "entry_epoch": ee, "current_epoch": ce},
                    ))
        return alerts


def detect(events: Iterable[Any], config: DetectorConfig | None = None) -> list[Alert]:
    return PqcIdsDetector(config).analyze(events)
