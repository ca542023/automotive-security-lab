"""8-rule IDS detector for PQC OTA & SecOC anomaly telemetry."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Alert:
    rule: str
    severity: str
    detail: str


def detect_alerts(events: list[dict]) -> list[Alert]:
    alerts: list[Alert] = []
    rate_limit_hits = 0
    fast_fails = 0
    for ev in events:
        reason = ev.get("reason", "")
        event_kind = ev.get("event", "")
        if reason == "DOWNGRADE_MISSING_MLDSA":
            alerts.append(Alert("OTA_PQC_DOWNGRADE_ATTEMPT", "HIGH", "ML-DSA signature missing"))
        elif ev.get("accepted") and not ev.get("has_mldsa", True):
            alerts.append(Alert("OTA_CLASSICAL_ONLY_ACCEPTED", "CRITICAL", "Accepted without PQC sig"))
        elif reason == "ROLLBACK_DETECTED":
            alerts.append(Alert("OTA_ROLLBACK_ATTEMPT", "HIGH", f"version={ev.get('version')}"))
        elif reason == "INVALID_MLDSA_OR_COMPOSITE_MISMATCH":
            alerts.append(Alert("OTA_COMPOSITE_SIG_MISMATCH", "HIGH", "ML-DSA or composite binding failed"))
        elif reason == "FIRMWARE_HASH_MISMATCH":
            alerts.append(Alert("OTA_FIRMWARE_TAMPERED", "CRITICAL", "SHA-256 mismatch"))
        elif reason == "INVALID_ECDSA_FAST_FAIL":
            fast_fails += 1
        elif reason == "RATE_LIMITED":
            rate_limit_hits += 1
        elif event_kind == "freshness_replay":
            alerts.append(Alert("SECOC_FRESHNESS_REPLAY", "HIGH", f"fv={ev.get('fv')}"))
        elif event_kind == "epoch_mismatch":
            alerts.append(Alert("SECOC_EPOCH_MISMATCH", "MEDIUM", f"epoch={ev.get('frame_epoch')}"))

    if fast_fails >= 5:
        alerts.append(Alert("OTA_ECDSA_FASTFAIL_BURST", "MEDIUM", f"{fast_fails} fast-fails"))
    if rate_limit_hits >= 1:
        alerts.append(Alert("OTA_VERIFY_RATE_LIMITED", "HIGH", f"{rate_limit_hits} requests throttled"))
    return alerts
