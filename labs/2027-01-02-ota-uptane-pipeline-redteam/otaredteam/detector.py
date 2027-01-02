"""Rule-based OTA pipeline IDS (22 rules) over ECU verification telemetry."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from . import constants as C


@dataclass(frozen=True)
class IdsAlert:
    rule_id: str
    severity: str
    source: str
    summary: str
    seq: int
    attempt_id: str = ""
    profile: str = ""


def _rules_for_check(e: dict[str, Any]) -> list[str]:
    check = e.get("check")
    reason = e.get("reason", "")
    repo = e.get("repo", "")
    role = e.get("role", "")

    if check == "timeserver_binding":
        out: list[str] = []
        if e.get("sig_ok") is False or reason == C.TIME_SIGNATURE_INVALID:
            out.append("OTA_TIME_SIGNATURE_INVALID")
        if e.get("time_rollback") or reason == C.TIME_ROLLBACK:
            out.append("OTA_TIME_ROLLBACK")
        if not out:
            out.append("OTA_TIME_ROLLBACK")
        return out
    if check == "root_pin_rotation":
        if reason in (C.ROOT_ANCHOR_MISMATCH, C.ROOT_EQUIVOCATION):
            return ["OTA_ROOT_ANCHOR_MISMATCH"]
        return ["OTA_ROOT_ROTATION_INCOMPLETE"]
    if check == "signature_threshold":
        return ["OTA_SIGNATURE_SHORTFALL"]
    if check == "metadata_monotonic":
        return {
            "root": ["OTA_ROOT_VERSION_ROLLBACK"],
            "timestamp": ["OTA_TIMESTAMP_VERSION_ROLLBACK"],
            "snapshot": ["OTA_SNAPSHOT_VERSION_ROLLBACK"],
            "targets": ["OTA_TARGETS_VERSION_ROLLBACK"],
        }.get(role, ["OTA_TIMESTAMP_VERSION_ROLLBACK"])
    if check == "freshness_expiry":
        return ["OTA_METADATA_EXPIRED"]
    if check == "snapshot_consistency":
        if reason == C.SNAPSHOT_REF_MISMATCH:
            return ["OTA_SNAPSHOT_REF_MISMATCH"]
        if reason == C.TARGETS_REF_MISMATCH:
            return ["OTA_TARGETS_REF_MISMATCH"]
        if reason in (C.SNAPSHOT_ROLE_DROP, C.SNAPSHOT_TARGETS_ROLLBACK):
            return ["OTA_SNAPSHOT_ROLE_DROP"]
        return ["OTA_SNAPSHOT_REF_MISMATCH"]
    if check == "cross_repo_match":
        return ["OTA_DIRECTOR_IMAGE_MISMATCH"]
    if check == "hardware_binding":
        if reason == C.HW_ID_MISMATCH:
            return ["OTA_HW_ID_MISMATCH"]
        if reason == C.HW_TYPE_MISMATCH:
            return ["OTA_HW_TYPE_MISMATCH"]
        return ["OTA_HW_ID_MISMATCH"]
    if check == "release_rollback_floor":
        return ["OTA_RELEASE_COUNTER_ROLLBACK"]
    if check == "download_cap":
        if reason == C.IMAGE_OVERSIZE:
            return ["OTA_IMAGE_OVERSIZE"]
        return ["OTA_STREAM_CAP_EXCEEDED"]
    if check == "image_digest":
        return ["OTA_IMAGE_DIGEST_MISMATCH"]
    return []


def _summary_for(rule: str, e: dict[str, Any]) -> str:
    repo = e.get("repo") or e.get("source") or "ECU"
    role = e.get("role", "")
    reason = e.get("reason", "")
    extra = ""
    if rule in ("OTA_TIMESTAMP_VERSION_ROLLBACK", "OTA_SNAPSHOT_VERSION_ROLLBACK",
                "OTA_TARGETS_VERSION_ROLLBACK", "OTA_ROOT_VERSION_ROLLBACK"):
        extra = f"version={e.get('version')} trusted={e.get('trusted')}"
    elif rule == "OTA_METADATA_EXPIRED":
        extra = f"role={role} expires={e.get('expires')} now={e.get('now')}"
    elif rule == "OTA_SIGNATURE_SHORTFALL":
        extra = f"role={role} valid={e.get('valid')} required={e.get('required')}"
    elif rule == "OTA_TIME_SIGNATURE_INVALID":
        extra = f"time={e.get('time')} sig_ok=False"
    elif rule == "OTA_TIME_ROLLBACK":
        extra = f"time={e.get('time')} last_time={e.get('last_time')}"
    elif rule == "OTA_DIRECTOR_IMAGE_MISMATCH":
        extra = f"filename={e.get('filename')} reason={reason}"
    elif rule in ("OTA_HW_ID_MISMATCH", "OTA_HW_TYPE_MISMATCH"):
        extra = f"got={e.get('hw_id')}/{e.get('hw_type')} expected={e.get('expected_hw_id')}/{e.get('expected_hw_type')}"
    elif rule == "OTA_RELEASE_COUNTER_ROLLBACK":
        extra = f"release={e.get('release_counter')} installed={e.get('installed_release')}"
    elif rule in ("OTA_IMAGE_OVERSIZE", "OTA_STREAM_CAP_EXCEEDED"):
        extra = f"declared={e.get('declared_length')} stream={e.get('stream_length')} cap={e.get('max_image_bytes')}"
    elif rule in ("OTA_SNAPSHOT_REF_MISMATCH", "OTA_TARGETS_REF_MISMATCH"):
        extra = f"role={role} reason={reason}"
    elif rule == "OTA_STORAGE_EXHAUSTED":
        extra = f"bytes_written={e.get('bytes_written')} cap={e.get('storage_cap')}"
    elif rule == "OTA_INSTALLED_WITH_VIOLATION":
        extra = f"filename={e.get('filename')} release={e.get('release')} violations={e.get('violations')}"
    elif rule == "OTA_IMAGE_DIGEST_MISMATCH":
        extra = f"filename={e.get('filename')} reason={reason}"
    elif rule == "OTA_ROOT_ANCHOR_MISMATCH":
        extra = f"version={e.get('version')} trusted={e.get('trusted')} reason={reason}"
    elif rule == "OTA_ROOT_ROTATION_INCOMPLETE":
        extra = f"version={e.get('version')} trusted={e.get('trusted')}"
    elif rule == "OTA_SNAPSHOT_ROLE_DROP":
        extra = f"trusted_targets={e.get('trusted_targets')} snapshot_ref={e.get('snapshot_targets_ref')}"
    return f"{repo} {role}: {reason} {extra}".strip()


def detect_events(events: list[dict[str, Any]]) -> list[IdsAlert]:
    alerts: list[IdsAlert] = []
    for e in events:
        seq = int(e.get("seq", 0))
        attempt_id = e.get("attempt_id", "")
        profile = e.get("profile", "")
        rule_ids: list[str] = []

        etype = e.get("type")
        if etype == "CHECK_FAIL":
            rule_ids = _rules_for_check(e)
        elif etype == "STORAGE" and e.get("reason") == C.STORAGE_EXHAUSTED:
            rule_ids = ["OTA_STORAGE_EXHAUSTED"]
        elif etype == "INSTALL" and e.get("ok") and e.get("violations"):
            rule_ids = ["OTA_INSTALLED_WITH_VIOLATION"]

        for rid in rule_ids:
            if rid not in C.RULE_SEVERITY:
                continue
            alerts.append(IdsAlert(
                rule_id=rid,
                severity=C.RULE_SEVERITY[rid],
                source=str(e.get("source", "ECU")),
                summary=_summary_for(rid, e),
                seq=seq,
                attempt_id=attempt_id,
                profile=profile,
            ))
    return alerts
