"""16-rule IDS for the PQC Digital Key (BLE + UWB) session telemetry trace.

The detector consumes the event stream produced by ``dkey.protocol.run_session``:
SUITE → BLE_TRANSPORT → KEY_CHECK → AUTH → UWB_ROUND×20 → UWB_SUMMARY → DECISION.

Rules (see ``dkey.constants.RULES``):

1.  DKEY_SUITE_DOWNGRADE              — phone offered HYBRID but CLASSICAL was negotiated
2.  DKEY_CLASSICAL_SUITE_ACCEPTED     — session granted with classical-only crypto
3.  DKEY_BLE_ARTIFACT_OVERSIZE        — GATT reassembly declared length > 4,096 B
4.  DKEY_BLE_FRAGMENT_DUPLICATE       — duplicate / repeated GATT fragment sequence
5.  DKEY_BLE_FRAGMENT_FLOOD           — fragment count above 256 per connection
6.  DKEY_BLE_HANDSHAKE_TIMEOUT        — handshake missed the 3 s passive-entry deadline
7.  DKEY_KEY_REVOKED_USE              — revoked key presented in a session
8.  DKEY_REVOCATION_EPOCH_STALE       — vehicle revocation view older than the revocation
9.  DKEY_DELEGATION_DEPTH_EXCEEDED    — re-shared key deeper than the delegation policy
10. DKEY_AUTH_TRANSCRIPT_UNBOUND      — auth accepted without transcript (channel) binding
11. DKEY_TRANSCRIPT_HASH_MISMATCH     — phone/vehicle transcript hashes differ (MITM)
12. DKEY_UWB_TOF_ADVANCE              — a round's ToA was advanced (distance reduction)
13. DKEY_UWB_STS_SUBTEMPLATE_MISMATCH — STS sub-template correlation collapsed (UWB-SV)
14. DKEY_UWB_TOF_SYNC_DIVERGENCE      — ToA_STS vs ToA_SYNC divergence above 4 ns
15. DKEY_UWB_DISTANCE_SPREAD          — cross-round distance spread above 0.6 m
16. DKEY_STS_INDEX_REPLAY_OR_DIGEST_MISMATCH — STS index rolled back/repeated or STS digest mismatch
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
    session_id: str
    key_id: str
    reason: str


class DigitalKeyIdsDetector:
    """Stateful (per key) detector over the session telemetry event stream."""

    def __init__(self) -> None:
        self._last_sts_start: dict[str, int] = {}

    def reset(self) -> None:
        self._last_sts_start.clear()

    def inspect(self, events: Iterable[Mapping[str, object]]) -> list[Alert]:
        alerts: list[Alert] = []
        for ev in events:
            seq = int(ev.get("seq", -1))
            etype = str(ev.get("type", ""))
            sid = str(ev.get("session_id", "unknown"))
            kid = str(ev.get("key_id", "unknown"))

            if etype == "SUITE":
                offered = int(ev.get("suite_offered", 0))
                negotiated = str(ev.get("suite_negotiated", ""))
                on_air = int(ev.get("suite_offered_on_air", offered))
                if (offered & C.SUITE_HYBRID) and negotiated == "CLASSICAL":
                    alerts.append(Alert(
                        "DKEY_SUITE_DOWNGRADE", "HIGH", seq, sid, kid,
                        f"phone offered HYBRID (mask={offered}) but negotiated CLASSICAL "
                        f"(on-air mask={on_air}).",
                    ))

            elif etype == "BLE_TRANSPORT":
                declared = int(ev.get("declared_total", 0))
                dups = int(ev.get("duplicate_fragments", 0))
                frags = int(ev.get("fragment_count", 0))
                timeout = bool(ev.get("timeout", False))
                if declared > C.MAX_ARTIFACT_BYTES:
                    alerts.append(Alert(
                        "DKEY_BLE_ARTIFACT_OVERSIZE", "HIGH", seq, sid, kid,
                        f"declared GATT reassembly length {declared} B exceeds "
                        f"{C.MAX_ARTIFACT_BYTES} B cap.",
                    ))
                if dups > 0:
                    alerts.append(Alert(
                        "DKEY_BLE_FRAGMENT_DUPLICATE", "MEDIUM", seq, sid, kid,
                        f"{dups} duplicate GATT fragment(s) observed.",
                    ))
                if frags > C.MAX_FRAGMENTS_PER_CONNECTION:
                    alerts.append(Alert(
                        "DKEY_BLE_FRAGMENT_FLOOD", "HIGH", seq, sid, kid,
                        f"fragment_count={frags} exceeds {C.MAX_FRAGMENTS_PER_CONNECTION} budget.",
                    ))
                if timeout:
                    alerts.append(Alert(
                        "DKEY_BLE_HANDSHAKE_TIMEOUT", "HIGH", seq, sid, kid,
                        f"handshake exceeded the {C.UNLOCK_DEADLINE_MS:.0f} ms unlock deadline.",
                    ))

            elif etype == "KEY_CHECK":
                revoked = bool(ev.get("revoked", False))
                k_rev_epoch = ev.get("key_revoked_epoch")
                v_rev_epoch = int(ev.get("vehicle_revocation_epoch", 0))
                depth = int(ev.get("delegation_depth", 0))
                if revoked:
                    alerts.append(Alert(
                        "DKEY_KEY_REVOKED_USE", "CRITICAL", seq, sid, kid,
                        f"revoked key presented (revoked_epoch={k_rev_epoch}).",
                    ))
                    if k_rev_epoch is not None and v_rev_epoch < int(k_rev_epoch):
                        alerts.append(Alert(
                            "DKEY_REVOCATION_EPOCH_STALE", "HIGH", seq, sid, kid,
                            f"vehicle revocation view epoch {v_rev_epoch} < revoked epoch "
                            f"{k_rev_epoch} (propagation lag).",
                        ))
                if depth > C.MAX_DELEGATION_DEPTH_HARDENED:
                    alerts.append(Alert(
                        "DKEY_DELEGATION_DEPTH_EXCEEDED", "HIGH", seq, sid, kid,
                        f"delegation depth {depth} exceeds policy max "
                        f"{C.MAX_DELEGATION_DEPTH_HARDENED}.",
                    ))

            elif etype == "AUTH":
                bound = bool(ev.get("transcript_bound", False))
                match = bool(ev.get("transcript_match", False))
                auth_ok = bool(ev.get("auth_ok", False))
                if auth_ok and not bound:
                    alerts.append(Alert(
                        "DKEY_AUTH_TRANSCRIPT_UNBOUND", "HIGH", seq, sid, kid,
                        "authentication accepted without transcript (channel) binding.",
                    ))
                if not match:
                    alerts.append(Alert(
                        "DKEY_TRANSCRIPT_HASH_MISMATCH", "HIGH", seq, sid, kid,
                        "phone and vehicle transcript hashes differ (key-exchange MITM).",
                    ))

            elif etype == "UWB_ROUND":
                advance = float(ev.get("advance_ns", 0.0))
                corr = float(ev.get("subtemplate_corr", 1.0))
                sync_div = float(ev.get("sync_divergence_ns", 0.0))
                ridx = ev.get("round_index")
                if advance > C.UWB_ATTACK_ADVANCE_TOLERANCE_NS:
                    alerts.append(Alert(
                        "DKEY_UWB_TOF_ADVANCE", "CRITICAL", seq, sid, kid,
                        f"round {ridx}: ToA advanced by {advance:.1f} ns "
                        f"(≈{advance / C.NS_PER_METER:.1f} m distance reduction).",
                    ))
                if corr < C.UWB_MIN_STS_SUBTEMPLATE_CORR:
                    alerts.append(Alert(
                        "DKEY_UWB_STS_SUBTEMPLATE_MISMATCH", "CRITICAL", seq, sid, kid,
                        f"round {ridx}: STS sub-template correlation {corr:.2f} < "
                        f"{C.UWB_MIN_STS_SUBTEMPLATE_CORR:.2f} (distance-reduction artefact).",
                    ))
                if sync_div > C.UWB_MAX_TOF_SYNC_DIVERGENCE_NS:
                    alerts.append(Alert(
                        "DKEY_UWB_TOF_SYNC_DIVERGENCE", "HIGH", seq, sid, kid,
                        f"round {ridx}: |ToA_STS − ToA_SYNC| = {sync_div:.1f} ns > "
                        f"{C.UWB_MAX_TOF_SYNC_DIVERGENCE_NS:.1f} ns.",
                    ))

            elif etype == "UWB_SUMMARY":
                spread = float(ev.get("round_spread_m", 0.0))
                digest_ok = bool(ev.get("sts_digest_match", True))
                sts_start = int(ev.get("sts_index_start", 0))
                if spread > C.UWB_MAX_ROUND_SPREAD_M:
                    alerts.append(Alert(
                        "DKEY_UWB_DISTANCE_SPREAD", "HIGH", seq, sid, kid,
                        f"cross-round distance spread {spread:.2f} m > "
                        f"{C.UWB_MAX_ROUND_SPREAD_M:.2f} m.",
                    ))
                prev_start = self._last_sts_start.get(kid)
                repeated = prev_start is not None and sts_start <= prev_start
                if (not digest_ok) or repeated:
                    detail = []
                    if not digest_ok:
                        detail.append("STS digest mismatch against session-derived seed")
                    if repeated:
                        detail.append(f"STS index start {sts_start} <= previous {prev_start}")
                    alerts.append(Alert(
                        "DKEY_STS_INDEX_REPLAY_OR_DIGEST_MISMATCH", "CRITICAL", seq, sid, kid,
                        "; ".join(detail) + ".",
                    ))
                self._last_sts_start[kid] = max(sts_start, prev_start or -1)

            elif etype == "DECISION":
                suite = str(ev.get("suite", ""))
                granted = bool(ev.get("granted", False))
                if granted and suite == "CLASSICAL":
                    alerts.append(Alert(
                        "DKEY_CLASSICAL_SUITE_ACCEPTED", "HIGH", seq, sid, kid,
                        "unlock/start granted after a classical-only (non-PQC) session.",
                    ))

        return alerts

    @staticmethod
    def rule_catalogue() -> tuple[str, ...]:
        return C.RULES
