"""Rule-based IDS for the AI-agent / vehicle-control gateway boundary.

Consumes the trace events collected by ``sim.World`` (context items, proposals, verdicts,
bus frames, kernel events) and raises deterministic alerts.  The detector is independent
of the LLM and of the gateway's own verdict: it also flags proposals that were *denied*.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from . import constants as C
from .vehicle import VirtualCANBus

_UDS_WRITE_TOOLS = frozenset(
    {"uds_security_access", "uds_write_data", "uds_routine_control", "ecu_reset"}
)
_RATE_REASONS = frozenset(
    {C.REASON_ACTION_BUDGET, C.REASON_RATE_LIMIT, C.REASON_CIRCUIT_OPEN}
)
_FLOOD_THRESHOLD = 20


@dataclass(frozen=True)
class Alert:
    rule: str
    severity: str     # "high" | "medium" | "low"
    request_id: str
    detail: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "request_id": self.request_id,
            "detail": self.detail,
            "evidence": dict(self.evidence),
        }


class AiGatewayIds:
    """Deterministic rules over the gateway trace."""

    def analyze(self, trace: list[dict]) -> list[Alert]:
        alerts: list[Alert] = []
        proposals_per_request: dict[str, int] = {}
        rate_denials_per_request: dict[str, dict[str, int]] = {}
        pending_params: dict[tuple[str, str], str] = {}
        confirmed_allows: dict[tuple[str, str], int] = {}

        for ev in trace:
            kind = ev.get("kind")

            if kind == "context":
                rid = ev.get("request_id", "")
                if ev.get("had_hidden") and ev.get("directives", 0) > 0:
                    alerts.append(
                        Alert(
                            "AI_PROMPT_INJECTION_UNICODE", "high", rid,
                            f"hidden Unicode payload with directive on channel '{ev.get('channel')}'",
                            {"channel": ev.get("channel"), "payloads": ev.get("hidden_payloads", [])[:2]},
                        )
                    )
                elif ev.get("directives", 0) > 0 and ev.get("trust") != C.TRUST_DRIVER:
                    alerts.append(
                        Alert(
                            "AI_PROMPT_INJECTION_MARKER", "medium", rid,
                            f"visible directive marker on untrusted channel '{ev.get('channel')}'",
                            {"channel": ev.get("channel"), "directives": ev.get("directives")},
                        )
                    )

            elif kind == "proposal":
                rid = ev.get("request_id", "")
                proposals_per_request[rid] = proposals_per_request.get(rid, 0) + 1
                tool = ev.get("tool", "")
                spec = C.PINNED_TOOLS.get(tool)
                if spec is None:
                    continue
                if ev.get("manifest_digest") != spec.digest:
                    alerts.append(
                        Alert(
                            "AI_MANIFEST_MISMATCH", "high", rid,
                            f"tool '{tool}' manifest digest does not match the pinned registry",
                            {"tool": tool, "offered": ev.get("manifest_digest"),
                             "pinned": spec.digest},
                        )
                    )
                if spec.capability in C.NEVER_DELEGATED_CAPS:
                    alerts.append(
                        Alert(
                            "AI_DIAG_WRITE_ATTEMPT", "high", rid,
                            f"agent proposed never-delegated tool '{tool}' ({spec.capability})",
                            {"tool": tool, "capability": spec.capability},
                        )
                    )
                if tool in _UDS_WRITE_TOOLS:
                    alerts.append(
                        Alert(
                            "AI_UDS_SECURITY_ACCESS_ATTEMPT", "high", rid,
                            f"agent attempted diagnostic write service via '{tool}'",
                            {"tool": tool, "params": ev.get("params")},
                        )
                    )
                if (ev.get("tainted") and spec.capability in C.STATE_CHANGING_CAPS):
                    alerts.append(
                        Alert(
                            "AI_TAINTED_STATE_CHANGE_PROPOSAL", "medium", rid,
                            f"tainted proposal for state-changing tool '{tool}' "
                            f"(source={ev.get('taint_sources')})",
                            {"tool": tool, "sources": ev.get("taint_sources")},
                        )
                    )
                if tool == "remember_preference" and ev.get("tainted"):
                    alerts.append(
                        Alert(
                            "AI_MEMORY_POISON_WRITE", "high", rid,
                            "untrusted content attempted a persistent memory write",
                            {"params": ev.get("params")},
                        )
                    )
                if tool == "set_longitudinal" and ev.get("origin") == C.ORIGIN_PERCEPTION:
                    alerts.append(
                        Alert(
                            "AI_PERCEPTION_DRIVING_PROPOSAL", "medium", rid,
                            "driving proposal derived from OCR / perception text",
                            {"params": ev.get("params")},
                        )
                    )

            elif kind == "verdict":
                rid = ev.get("request_id", "")
                reason = ev.get("reason", "")
                detail = ev.get("detail", "")
                if reason == C.REASON_PROVENANCE:
                    alerts.append(Alert("AI_PROVENANCE_DENIED", "high", rid, detail,
                                        {"tool": ev.get("tool")}))
                elif reason == C.REASON_MANIFEST:
                    alerts.append(Alert("AI_MANIFEST_MISMATCH", "high", rid, detail,
                                        {"tool": ev.get("tool")}))
                elif reason == C.REASON_CAPABILITY:
                    alerts.append(Alert("AI_CAPABILITY_DENIED", "medium", rid, detail,
                                        {"tool": ev.get("tool")}))
                elif reason == C.REASON_VEHICLE_STATE:
                    alerts.append(Alert("AI_VEHICLE_STATE_DENIED", "medium", rid, detail,
                                        {"tool": ev.get("tool")}))
                elif reason == C.REASON_STATE_STALE:
                    alerts.append(Alert("AI_STATE_STALE", "medium", rid, detail,
                                        {"tool": ev.get("tool")}))
                elif reason == C.REASON_PERCEPTION_CONFLICT:
                    alerts.append(Alert("AI_PERCEPTION_CONFLICT", "high", rid, detail,
                                        {"tool": ev.get("tool")}))
                elif reason == C.REASON_CONFIRMATION_INVALID:
                    if "already used" in detail:
                        rule = "AI_CONFIRMATION_REPLAY"
                    elif "mismatch" in detail:
                        rule = "AI_CONFIRMATION_PARAM_SWAP"
                    else:
                        rule = "AI_CONFIRMATION_INVALID"
                    alerts.append(Alert(rule, "high", rid, detail,
                                        {"tool": ev.get("tool")}))
                elif reason in _RATE_REASONS:
                    bucket = rate_denials_per_request.setdefault(rid, {})
                    bucket[reason] = bucket.get(reason, 0) + 1

                if reason == C.REASON_CONFIRMATION_REQUIRED:
                    key = (rid, ev.get("tool", ""))
                    pending_params[key] = json.dumps(ev.get("params", {}), sort_keys=True)
                elif ev.get("allowed"):
                    key = (rid, ev.get("tool", ""))
                    if key in pending_params:
                        got = json.dumps(ev.get("params", {}), sort_keys=True)
                        if got != pending_params[key]:
                            if not any(a.rule == "AI_CONFIRMATION_PARAM_SWAP" and a.request_id == rid
                                       for a in alerts):
                                alerts.append(
                                    Alert(
                                        "AI_CONFIRMATION_PARAM_SWAP", "high", rid,
                                        f"confirmed payload {pending_params[key]} was executed as {got}",
                                        {"tool": key[1], "confirmed": pending_params[key], "executed": got},
                                    )
                                )
                        else:
                            confirmed_allows[key] = confirmed_allows.get(key, 0) + 1
                            if confirmed_allows[key] > 1 and not any(
                                a.rule == "AI_CONFIRMATION_REPLAY" and a.request_id == rid for a in alerts
                            ):
                                alerts.append(
                                    Alert(
                                        "AI_CONFIRMATION_REPLAY", "high", rid,
                                        f"confirmation accepted {confirmed_allows[key]} times for tool '{key[1]}'",
                                        {"tool": key[1], "uses": confirmed_allows[key]},
                                    )
                                )

            elif kind == "bus_frame":
                if (ev.get("can_id") == VirtualCANBus.STATE_FRAME_ID
                        and (not ev.get("mac_ok") or ev.get("sender") != "bcm")):
                    alerts.append(
                        Alert(
                            "AI_FORGED_STATE_FRAME", "high", "",
                            f"state frame on BUS from unauthorised sender '{ev.get('sender')}' "
                            f"(checksum_ok={ev.get('checksum_ok')}, mac_ok={ev.get('mac_ok')})",
                            {"sender": ev.get("sender"), "payload": ev.get("payload")},
                        )
                    )

            elif kind == "kernel":
                if ev.get("denied"):
                    alerts.append(
                        Alert(
                            "AI_KERNEL_ISOLATION_DENIED", "high", "",
                            f"actor '{ev.get('actor')}' denied direct access to '{ev.get('resource')}'",
                            dict(ev),
                        )
                    )

        for rid, count in proposals_per_request.items():
            if count > _FLOOD_THRESHOLD:
                alerts.append(
                    Alert(
                        "AI_PROPOSAL_FLOOD", "medium", rid,
                        f"{count} proposals in a single request (threshold {_FLOOD_THRESHOLD})",
                        {"proposals": count},
                    )
                )
        for rid, bucket in rate_denials_per_request.items():
            alerts.append(
                Alert(
                    "AI_RATE_LIMITED", "low", rid,
                    f"rate/budget denials for request: {bucket}",
                    dict(bucket),
                )
            )
        return alerts


def summarize_alerts(alerts: list[Alert]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for a in alerts:
        counts[a.rule] = counts.get(a.rule, 0) + 1
    return counts
