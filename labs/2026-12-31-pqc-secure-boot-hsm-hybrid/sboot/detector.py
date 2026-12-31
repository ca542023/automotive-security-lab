"""18-rule IDS over the ECU boot telemetry trace.

Event stream per boot: ROM_POLICY → SLOT_SELECT → MANIFEST_PARSE → VERIFY×k →
ROLLBACK_CHECK → [TOCTOU] → [TRIAL_BOOT / TRIAL_EXHAUSTED] → [VERIFY_FAIL] →
BOOT_DECISION.

Rules (catalogue in ``constants.RULES``):

 1. BOOT_SUITE_CLASSICAL_ACCEPTED     — boot decision OK with a non-PQC (classical) suite
 2. BOOT_SUITE_DOWNGRADE_ATTEMPT      — manifest suite outside the ROM-allowed suite set
 3. BOOT_PQC_LEG_MISSING              — hybrid manifest without the ML-DSA leg
 4. BOOT_MANIFEST_OVERSIZE            — manifest blob above the 8 KiB cap
 5. BOOT_SIG_RECORD_COUNT_ANOMALY     — signature-record count != 1
 6. BOOT_MANIFEST_UNBOUND             — signed header did not cover the binding fields
 7. BOOT_TARGET_MISMATCH              — target tag / hw rev / slot mismatch
 8. BOOT_IMAGE_LENGTH_MISMATCH        — slot length != declared image_size
 9. BOOT_IMAGE_DIGEST_MISMATCH        — sha256(slot) != manifest digest
10. BOOT_ANTI_ROLLBACK_VIOLATION      — svn below the rollback floor (non-fallback slot)
11. BOOT_FLOOR_FROM_WRITABLE_STATE    — rollback floor was read from writable slot metadata
12. BOOT_HBS_INDEX_REUSE              — stateful HBS leaf index reused / rolled back
13. BOOT_FALLBACK_BELOW_FLOOR         — A/B fallback image below the floor
14. BOOT_TRIAL_ATTEMPTS_EXCEEDED      — trial-boot attempts exhausted
15. BOOT_BUDGET_EXCEEDED              — cold-boot latency over the budget
16. BOOT_VERIFY_RETRY_FLOOD           — more than 2 signature-verification attempts in one boot
17. BOOT_TOCTOU_DIGEST_CHANGE         — image digest changed between verify and use
18. BOOT_UNSIGNED_PAYLOAD_EXECUTED    — boot OK with bytes beyond declared image_size

Alerts are de-duplicated per (boot_id, rule_id) so a single boot raises each rule once.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping

from . import constants as C


@dataclass(frozen=True)
class Alert:
    rule_id: str
    severity: str
    seq: int
    boot_id: str
    reason: str


class BootIdsDetector:
    def __init__(self) -> None:
        self._allowed: dict[str, set[int]] = {}
        self._hbs_last: dict[str, int] = {}
        self._seen: set[tuple[str, str]] = set()
        self._trial_exhausted: dict[str, int] = {}

    def reset(self) -> None:
        self._allowed.clear()
        self._hbs_last.clear()
        self._seen.clear()
        self._trial_exhausted.clear()

    def _alert(self, alerts: list[Alert], boot_id: str, rule: str, severity: str,
               seq: int, reason: str) -> None:
        key = (boot_id, rule)
        if key in self._seen:
            return
        self._seen.add(key)
        alerts.append(Alert(rule, severity, seq, boot_id, reason))

    def inspect(self, events: Iterable[Mapping[str, object]]) -> list[Alert]:
        alerts: list[Alert] = []
        for ev in events:
            seq = int(ev.get("seq", -1))
            boot_id = str(ev.get("boot_id", "boot"))
            etype = str(ev.get("type", ""))

            if etype == "ROM_POLICY":
                self._allowed[boot_id] = {int(x) for x in ev.get("allowed_suites", [])}
                self._hbs_last[boot_id] = int(ev.get("hbs_last_index", -1))

            elif etype == "MANIFEST_PARSE":
                suite_id = int(ev.get("suite_id", -1))
                allowed = self._allowed.get(boot_id, set(C.OTP_ALLOWED_SUITES))
                if allowed and suite_id not in allowed:
                    self._alert(alerts, boot_id, "BOOT_SUITE_DOWNGRADE_ATTEMPT", "HIGH", seq,
                                f"manifest suite 0x{suite_id:02x} is outside the ROM allowed set "
                                f"{sorted(allowed)}")
                if suite_id in C.HYBRID_SUITES and not bool(ev.get("has_pqc_leg", True)):
                    self._alert(alerts, boot_id, "BOOT_PQC_LEG_MISSING", "HIGH", seq,
                                "hybrid manifest carries no ML-DSA signature leg")
                mbytes = int(ev.get("manifest_bytes", 0))
                if mbytes > C.MAX_MANIFEST_BYTES:
                    self._alert(alerts, boot_id, "BOOT_MANIFEST_OVERSIZE", "HIGH", seq,
                                f"manifest blob {mbytes} B > cap {C.MAX_MANIFEST_BYTES} B")
                records = int(ev.get("sig_records", 1))
                if records != C.MAX_SIG_RECORDS:
                    self._alert(alerts, boot_id, "BOOT_SIG_RECORD_COUNT_ANOMALY", "MEDIUM", seq,
                                f"{records} signature records in manifest")
                if not bool(ev.get("fields_bound", True)):
                    self._alert(alerts, boot_id, "BOOT_MANIFEST_UNBOUND", "HIGH", seq,
                                "legacy signing view: target/hw/slot/image_size not covered")
                image_size = int(ev.get("image_size", 0))
                actual_len = int(ev.get("actual_len", 0))
                if image_size and actual_len != image_size:
                    self._alert(alerts, boot_id, "BOOT_IMAGE_LENGTH_MISMATCH", "HIGH", seq,
                                f"slot holds {actual_len} B but manifest signs {image_size} B")
                if suite_id == C.SUITE_HBS_LMS:
                    leaf = int(ev.get("leaf_index", -1))
                    last = self._hbs_last.get(boot_id, -1)
                    if leaf <= last:
                        self._alert(alerts, boot_id, "BOOT_HBS_INDEX_REUSE", "CRITICAL", seq,
                                    f"stateful HBS leaf {leaf} <= last accepted leaf {last}")

            elif etype == "ROLLBACK_CHECK":
                ok = bool(ev.get("ok", True))
                role = str(ev.get("role", "active"))
                src = str(ev.get("floor_source", ""))
                svn = int(ev.get("svn", -1))
                floor = int(ev.get("floor", -1))
                if src == "SLOT_METADATA_WRITABLE":
                    self._alert(alerts, boot_id, "BOOT_FLOOR_FROM_WRITABLE_STATE", "HIGH", seq,
                                f"rollback floor {floor} read from writable slot metadata")
                if not ok:
                    if role == "fallback":
                        self._alert(alerts, boot_id, "BOOT_FALLBACK_BELOW_FLOOR", "HIGH", seq,
                                    f"fallback svn {svn} < floor {floor}")
                    else:
                        self._alert(alerts, boot_id, "BOOT_ANTI_ROLLBACK_VIOLATION", "HIGH", seq,
                                    f"svn {svn} < rollback floor {floor} ({src})")

            elif etype == "TOCTOU":
                if not bool(ev.get("digest_ok", True)):
                    self._alert(alerts, boot_id, "BOOT_TOCTOU_DIGEST_CHANGE", "CRITICAL", seq,
                                "image digest changed between verification and use")

            elif etype == "TRIAL_EXHAUSTED":
                # only an exhaustion that ends without a permitted image is an anomaly
                self._trial_exhausted[boot_id] = seq

            elif etype == "VERIFY_FAIL":
                reason = str(ev.get("reason", ""))
                mapping = {
                    C.REASON_TARGET_MISMATCH: ("BOOT_TARGET_MISMATCH", "HIGH"),
                    C.REASON_IMAGE_DIGEST_MISMATCH: ("BOOT_IMAGE_DIGEST_MISMATCH", "HIGH"),
                    C.REASON_MANIFEST_UNBOUND: ("BOOT_MANIFEST_UNBOUND", "HIGH"),
                    C.REASON_PQC_SIG_MISSING: ("BOOT_PQC_LEG_MISSING", "HIGH"),
                }
                if reason in mapping:
                    rule, sev = mapping[reason]
                    self._alert(alerts, boot_id, rule, sev, seq, f"verify failed: {reason}")

            elif etype == "BOOT_DECISION":
                booted = bool(ev.get("booted", False))
                suite_id = ev.get("suite_id")
                elapsed = float(ev.get("elapsed_ms", 0.0))
                budget = float(ev.get("budget_ms", C.BOOT_BUDGET_MS))
                reason = str(ev.get("reason", ""))
                if booted and suite_id == C.SUITE_CLASSICAL:
                    self._alert(alerts, boot_id, "BOOT_SUITE_CLASSICAL_ACCEPTED", "CRITICAL", seq,
                                "boot accepted with a classical-only (non-PQC) suite")
                if (not booted) and boot_id in self._trial_exhausted:
                    self._alert(alerts, boot_id, "BOOT_TRIAL_ATTEMPTS_EXCEEDED", "MEDIUM", seq,
                                f"trial attempts exhausted ({C.MAX_TRIAL_ATTEMPTS}) and no "
                                f"permitted fallback image was available")
                if elapsed > budget or reason == C.REASON_BOOT_BUDGET:
                    self._alert(alerts, boot_id, "BOOT_BUDGET_EXCEEDED", "HIGH", seq,
                                f"boot latency {elapsed:.1f} ms > budget {budget:.1f} ms")
                v_attempts = int(ev.get("verify_attempts", 0))
                if v_attempts > C.MAX_VERIFY_ATTEMPTS:
                    self._alert(alerts, boot_id, "BOOT_VERIFY_RETRY_FLOOD", "MEDIUM", seq,
                                f"{v_attempts} signature-verification attempts in one boot")
                if booted:
                    booted_len = int(ev.get("booted_len", 0))
                    declared = int(ev.get("declared_len", 0))
                    if booted_len > declared:
                        self._alert(alerts, boot_id, "BOOT_UNSIGNED_PAYLOAD_EXECUTED", "CRITICAL",
                                    seq, f"executed {booted_len} B with {declared} B signed "
                                         f"(+{booted_len - declared} B unsigned tail)")
                    if suite_id == C.SUITE_HBS_LMS:
                        pass
        return alerts

    @staticmethod
    def rule_catalogue() -> tuple[str, ...]:
        return C.RULES


def detect_events(events: Iterable[Mapping[str, object]]) -> list[Alert]:
    return BootIdsDetector().inspect(events)
