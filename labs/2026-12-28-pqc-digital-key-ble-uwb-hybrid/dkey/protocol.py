"""Digital Key 3.x/4.x style BLE+UWB session protocol and vulnerable/hardened vehicle profiles.

Session flow (one passive-entry / passive-start attempt):

1. **BLE connect + suite negotiation** — phone offers ``CLASSICAL | HYBRID``; the vehicle
   selects a suite (hardened: HYBRID is mandatory; vulnerable: prefers CLASSICAL).
2. **BLE transport** — the handshake messages are fragmented over GATT notifications at the
   negotiated ATT MTU; latency is modelled with the connection interval and packet loss.
3. **Key authorization** — key record exists / VIN / revocation (epoch) / validity window /
   delegation depth / permission for the requested action.
4. **Hybrid key exchange** — phone ephemeral ECDH P-256 + ML-KEM-768 encapsulation key ↔
   vehicle ECDH public key + ML-KEM-768 ciphertext → HKDF-SHA256 session keys
   (k_ble, k_auth, k_uwb).
5. **Hybrid authentication** — phone signs the authentication context with ECDSA P-256 +
   ML-DSA-44.  Hardened: context includes the transcript hash (channel binding).  Vulnerable:
   it only covers the challenge (attack A5).
6. **UWB secure ranging** — the vehicle derives the URSK → STS seed from k_uwb bound to the
   session; 20 ranging rounds are measured.  Hardened applies STS digest verification,
   STS-index anti-rollback, sub-template consistency (UWB-SV), ToA_STS vs ToA_SYNC
   divergence, cross-round spread and a median-distance decision.  Vulnerable takes the
   minimum distance over rounds with a static STS seed and no anti-spoof checks.
7. **Decision** — UNLOCK / START / DENY / TIMEOUT with a reason code.
"""

from __future__ import annotations

import hashlib
import random
import statistics
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec, mlkem

from . import constants as C
from .crypto import (
    DeviceKeys,
    EphemeralKex,
    SessionKeys,
    auth_context,
    ble_mac,
    build_transcript,
    constant_time_equal,
    derive_challenge,
    derive_session_keys,
    derive_sts_seed,
    ecdh_shared,
    generate_ephemeral_kex,
    hybrid_sign,
    hybrid_verify,
    public_bytes_ec,
    sts_digest,
    transcript_hash,
)
from .keys import DigitalKey, KeyRegistry, VehicleKeyStore
from .transport import simulate_transmission

DECISION_UNLOCK = "UNLOCK"
DECISION_START = "START"
DECISION_DENY = "DENY"
DECISION_TIMEOUT = "TIMEOUT"


# ---------------------------------------------------------------------------
# Vehicle security profiles
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VehicleProfile:
    name: str
    require_hybrid_suite: bool
    enforce_transcript_binding: bool
    enforce_artifact_bounds: bool
    enforce_sync_revocation: bool
    enforce_delegation_depth: bool
    enforce_session_bound_sts: bool
    enforce_sts_monotonic: bool
    enforce_uwb_anti_spoof: bool
    require_median_distance: bool
    request_mtu_upgrade: bool
    min_att_mtu_for_hybrid: int
    unlock_max_distance_m: float
    start_max_distance_m: float
    max_artifact_bytes: int
    max_fragments_per_connection: int
    max_delegation_depth: int
    sts_subtemplate_min_corr: float
    tof_sync_divergence_max_ns: float
    round_spread_max_m: float
    max_anomalous_rounds: int
    unlock_deadline_ms: float


VULNERABLE = VehicleProfile(
    name="VULNERABLE",
    require_hybrid_suite=False,
    enforce_transcript_binding=False,
    enforce_artifact_bounds=False,
    enforce_sync_revocation=False,
    enforce_delegation_depth=False,
    enforce_session_bound_sts=False,
    enforce_sts_monotonic=False,
    enforce_uwb_anti_spoof=False,
    require_median_distance=False,
    request_mtu_upgrade=False,
    min_att_mtu_for_hybrid=C.ATT_MTU_MIN,
    unlock_max_distance_m=C.UNLOCK_MAX_DISTANCE_M,
    start_max_distance_m=C.START_MAX_DISTANCE_M,
    max_artifact_bytes=65535,
    max_fragments_per_connection=1_000_000,
    max_delegation_depth=C.MAX_DELEGATION_DEPTH_VULNERABLE,
    sts_subtemplate_min_corr=0.0,
    tof_sync_divergence_max_ns=1e9,
    round_spread_max_m=1e9,
    max_anomalous_rounds=999,
    unlock_deadline_ms=C.UNLOCK_DEADLINE_MS,
)

HARDENED = VehicleProfile(
    name="HARDENED",
    require_hybrid_suite=True,
    enforce_transcript_binding=True,
    enforce_artifact_bounds=True,
    enforce_sync_revocation=True,
    enforce_delegation_depth=True,
    enforce_session_bound_sts=True,
    enforce_sts_monotonic=True,
    enforce_uwb_anti_spoof=True,
    require_median_distance=True,
    request_mtu_upgrade=True,
    min_att_mtu_for_hybrid=C.MIN_ATT_MTU_FOR_HYBRID,
    unlock_max_distance_m=C.UNLOCK_MAX_DISTANCE_M,
    start_max_distance_m=C.START_MAX_DISTANCE_M,
    max_artifact_bytes=C.MAX_ARTIFACT_BYTES,
    max_fragments_per_connection=C.MAX_FRAGMENTS_PER_CONNECTION,
    max_delegation_depth=C.MAX_DELEGATION_DEPTH_HARDENED,
    sts_subtemplate_min_corr=C.UWB_MIN_STS_SUBTEMPLATE_CORR,
    tof_sync_divergence_max_ns=C.UWB_MAX_TOF_SYNC_DIVERGENCE_NS,
    round_spread_max_m=C.UWB_MAX_ROUND_SPREAD_M,
    max_anomalous_rounds=C.UWB_MAX_ANOMALOUS_ROUNDS,
    unlock_deadline_ms=C.UNLOCK_DEADLINE_MS,
)


# ---------------------------------------------------------------------------
# Message encodings (lab structural model; byte sizes follow FIPS 203/204)
# ---------------------------------------------------------------------------


def _u16(n: int) -> bytes:
    return n.to_bytes(2, "big")


def hello_size(key_id: str) -> int:
    """version(1) | suites(1) | key_id len(1)+key_id | nonce(16) | session_id(8)"""
    return 1 + 1 + 1 + len(key_id.encode()) + C.NONCE_BYTES + C.SESSION_ID_BYTES


ACCEPT_SIZE = 1 + C.SESSION_ID_BYTES + C.NONCE_BYTES + C.STS_INDEX_BYTES  # 29 B


def phone_kex_size(suite: int, key_ref_len: int = C.CERT_REF_BYTES) -> int:
    size = 1 + 1  # version, suite
    size += 2 + C.ECDH_P256_PUB_BYTES
    if suite == C.SUITE_HYBRID:
        size += 2 + C.MLKEM_SIZES["ML-KEM-768"]["ek"]
    size += 2 + C.ECDSA_P256_SIG_RAW
    if suite == C.SUITE_HYBRID:
        size += 2 + C.MLDSA_SIZES["ML-DSA-44"]["sig"]
    size += key_ref_len
    return size


def vehicle_kex_size(suite: int, key_ref_len: int = C.CERT_REF_BYTES) -> int:
    size = 1 + 1
    size += 2 + C.ECDH_P256_PUB_BYTES
    if suite == C.SUITE_HYBRID:
        size += 2 + C.MLKEM_SIZES["ML-KEM-768"]["ct"]
    size += 2 + C.ECDSA_P256_SIG_RAW
    if suite == C.SUITE_HYBRID:
        size += 2 + C.MLDSA_SIZES["ML-DSA-44"]["sig"]
    size += key_ref_len
    return size


def phone_auth_size(suite: int) -> int:
    """version(1) | transcript_hash(32) | challenge(16) | sts_anchor(4) | sigs"""
    size = 1 + C.SHA256_BYTES + C.CHALLENGE_BYTES + C.STS_INDEX_BYTES
    size += 2 + C.ECDSA_P256_SIG_RAW
    if suite == C.SUITE_HYBRID:
        size += 2 + C.MLDSA_SIZES["ML-DSA-44"]["sig"]
    return size


CONFIRM_SIZE = 1 + C.SHA256_BYTES  # 33 B


def suite_name(suite: int) -> str:
    return C.SUITE_NAMES.get(suite, "UNKNOWN")


def handshake_message_sizes(suite: int, key_id: str = "DK-OWNER-0001") -> list[int]:
    """Sizes of the six BLE handshake messages in order."""
    return [
        hello_size(key_id),
        ACCEPT_SIZE,
        phone_kex_size(suite),
        vehicle_kex_size(suite),
        phone_auth_size(suite),
        CONFIRM_SIZE,
    ]


def handshake_total_bytes(suite: int, key_id: str = "DK-OWNER-0001") -> int:
    return sum(handshake_message_sizes(suite, key_id))


# ---------------------------------------------------------------------------
# KEX helpers
# ---------------------------------------------------------------------------


@dataclass
class VehicleKexResult:
    ecdh_pub_bytes: bytes
    mlkem_ct: bytes
    transcript_hash: bytes
    keys: SessionKeys


@dataclass
class PhoneKexResult:
    transcript_hash: bytes
    keys: SessionKeys


def _kex_transcript(
    *,
    suite: int,
    vin: str,
    key_id: str,
    phone_session_id: bytes,
    vehicle_session_id: bytes,
    phone_nonce: bytes,
    vehicle_nonce: bytes,
    phone_ecdh_pub: bytes,
    phone_mlkem_ek: bytes,
    vehicle_ecdh_pub: bytes,
    mlkem_ct: bytes,
    sts_index_start: int,
) -> bytes:
    return transcript_hash(
        build_transcript(
            version=1,
            suite=suite,
            vin=vin,
            key_id=key_id,
            phone_session_id=phone_session_id,
            vehicle_session_id=vehicle_session_id,
            phone_nonce=phone_nonce,
            vehicle_nonce=vehicle_nonce,
            phone_ecdh_pub=phone_ecdh_pub,
            phone_mlkem_ek=phone_mlkem_ek,
            vehicle_ecdh_pub=vehicle_ecdh_pub,
            mlkem_ct=mlkem_ct,
            sts_index_start=sts_index_start,
        )
    )


def vehicle_kex(
    phone_ecdh_pub: bytes,
    phone_mlkem_ek: bytes,
    *,
    suite: int,
    vin: str,
    key_id: str,
    phone_session_id: bytes,
    vehicle_session_id: bytes,
    phone_nonce: bytes,
    vehicle_nonce: bytes,
    sts_index_start: int,
) -> VehicleKexResult:
    veh_priv = ec.generate_private_key(ec.SECP256R1())
    veh_pub = public_bytes_ec(veh_priv.public_key())
    classic_ss = ecdh_shared(veh_priv, phone_ecdh_pub)
    if suite == C.SUITE_HYBRID:
        pk = mlkem.MLKEM768PublicKey.from_public_bytes(phone_mlkem_ek)
        pq_ss, ct = pk.encapsulate()
    else:
        pq_ss, ct = None, b""
    th = _kex_transcript(
        suite=suite, vin=vin, key_id=key_id,
        phone_session_id=phone_session_id, vehicle_session_id=vehicle_session_id,
        phone_nonce=phone_nonce, vehicle_nonce=vehicle_nonce,
        phone_ecdh_pub=phone_ecdh_pub, phone_mlkem_ek=phone_mlkem_ek,
        vehicle_ecdh_pub=veh_pub, mlkem_ct=ct, sts_index_start=sts_index_start,
    )
    keys = derive_session_keys(
        classic_ss=classic_ss, pq_ss=pq_ss, transcript_hash=th, vin=vin, key_id=key_id
    )
    return VehicleKexResult(ecdh_pub_bytes=veh_pub, mlkem_ct=ct, transcript_hash=th, keys=keys)


def phone_kex(
    eph: EphemeralKex,
    vehicle_ecdh_pub: bytes,
    mlkem_ct: bytes,
    *,
    suite: int,
    vin: str,
    key_id: str,
    phone_session_id: bytes,
    vehicle_session_id: bytes,
    phone_nonce: bytes,
    vehicle_nonce: bytes,
    sts_index_start: int,
) -> PhoneKexResult:
    classic_ss = ecdh_shared(eph.ecdh_priv, vehicle_ecdh_pub)
    if suite == C.SUITE_HYBRID:
        pq_ss = eph.mlkem_priv.decapsulate(mlkem_ct)
    else:
        pq_ss = None
    th = _kex_transcript(
        suite=suite, vin=vin, key_id=key_id,
        phone_session_id=phone_session_id, vehicle_session_id=vehicle_session_id,
        phone_nonce=phone_nonce, vehicle_nonce=vehicle_nonce,
        phone_ecdh_pub=eph.ecdh_pub_bytes, phone_mlkem_ek=eph.mlkem_ek_bytes if suite == C.SUITE_HYBRID else b"",
        vehicle_ecdh_pub=vehicle_ecdh_pub, mlkem_ct=mlkem_ct, sts_index_start=sts_index_start,
    )
    keys = derive_session_keys(
        classic_ss=classic_ss, pq_ss=pq_ss, transcript_hash=th, vin=vin, key_id=key_id
    )
    return PhoneKexResult(transcript_hash=th, keys=keys)


# ---------------------------------------------------------------------------
# UWB ranging rounds
# ---------------------------------------------------------------------------


@dataclass
class UwbRound:
    index: int
    sts_index: int
    digest: bytes
    measured_distance_m: float
    subtemplate_corr: float
    sync_divergence_ns: float
    advance_ns: float

    def to_event(self, seq: int, session_id: str, key_id: str) -> dict[str, Any]:
        return {
            "seq": seq,
            "type": "UWB_ROUND",
            "session_id": session_id,
            "key_id": key_id,
            "round_index": self.index,
            "sts_index": self.sts_index,
            "measured_distance_m": round(self.measured_distance_m, 3),
            "subtemplate_corr": round(self.subtemplate_corr, 3),
            "sync_divergence_ns": round(self.sync_divergence_ns, 2),
            "advance_ns": round(self.advance_ns, 2),
        }


@dataclass
class StsRecording:
    """Air-captured UWB frames from one earlier ranging session (for replay, attack A6)."""

    session_id: str
    sts_index_start: int
    rounds: list[UwbRound]

    def clone_rounds(self) -> list[UwbRound]:
        return [UwbRound(**vars(r)) for r in self.rounds]


def generate_uwb_rounds(
    *,
    sts_seed: bytes,
    sts_index_start: int,
    distance_m: float,
    rng: random.Random,
    attacked_rounds: tuple[int, ...] = (),
    fake_distance_m: float = 0.6,
    rounds: int = C.UWB_ROUNDS_PER_MEASUREMENT,
) -> list[UwbRound]:
    """Synthesize ``rounds`` ranging rounds with benign noise and optional attack rounds.

    On attacked rounds the attacker advances the measured time-of-arrival (selective
    overshadowing / early-detect late-commit, Ghost Peak), which also shows up as lower
    STS sub-template cross-correlation (UWB-SV) and a ToA_STS vs ToA_SYNC divergence.
    """
    true_tof_ns = distance_m * C.NS_PER_METER
    out: list[UwbRound] = []
    for i in range(rounds):
        noise_ns = rng.uniform(-C.UWB_BENIGN_NOISE_NS, C.UWB_BENIGN_NOISE_NS)
        corr = C.UWB_BENIGN_SUBTEMPLATE_CORR + rng.uniform(-0.01, 0.01)
        sync_div = C.UWB_BENIGN_SYNC_DIVERGENCE_NS + rng.uniform(-0.05, 0.05)
        advance_ns = 0.0
        if i in attacked_rounds:
            fake_tof_ns = fake_distance_m * C.NS_PER_METER
            advance_ns = max(0.0, true_tof_ns - fake_tof_ns)
            measured_tof_ns = fake_tof_ns + noise_ns
            corr = C.UWB_ATTACK_SUBTEMPLATE_CORR + rng.uniform(-0.03, 0.03)
            sync_div = advance_ns * rng.uniform(0.85, 1.0)
        else:
            measured_tof_ns = true_tof_ns + noise_ns
        measured_distance_m = measured_tof_ns / C.NS_PER_METER
        out.append(
            UwbRound(
                index=i,
                sts_index=sts_index_start + i,
                digest=sts_digest(sts_seed, sts_index_start + i),
                measured_distance_m=measured_distance_m,
                subtemplate_corr=corr,
                sync_divergence_ns=sync_div,
                advance_ns=advance_ns,
            )
        )
    return out


# ---------------------------------------------------------------------------
# Session hooks & result
# ---------------------------------------------------------------------------


@dataclass
class SessionHooks:
    strip_hybrid: bool = False
    force_mtu: int | None = None
    inject_flood_fragments: int = 0
    flood_declared_total: int = 65535
    mitm_swap_ephemeral: bool = False
    revocation_lag_epochs: int = 0
    replay_sts: StsRecording | None = None
    uwb_attacked_rounds: tuple[int, ...] = ()
    uwb_fake_distance_m: float = 0.6
    sts_index_start_override: int | None = None


@dataclass
class SessionResult:
    decision: str
    reason: str
    suite: str
    events: list[dict[str, Any]]
    metrics: dict[str, Any]
    granted: bool
    auth_ok: bool
    transcript_match: bool
    phone_key_fp: str
    vehicle_key_fp: str
    distance_m: float | None
    recording: StsRecording | None = None
    alerts: list[str] = field(default_factory=list)


def _action_threshold(profile: VehicleProfile, action: str) -> float:
    return profile.start_max_distance_m if action == "START" else profile.unlock_max_distance_m


def _required_permission(action: str) -> int:
    return C.PERM_START if action == "START" else C.PERM_UNLOCK


def run_session(
    *,
    phone_keys: DeviceKeys,
    key: DigitalKey,
    vehicle: VehicleKeyStore,
    profile: VehicleProfile,
    action: str = "UNLOCK",
    distance_m: float = 1.0,
    att_mtu: int | None = None,
    conn_interval_ms: float = C.DEFAULT_CONN_INTERVAL_MS,
    epoch: int = 0,
    hooks: SessionHooks | None = None,
    rng_seed: int = 0,
    seq_start: int = 0,
    registry: KeyRegistry | None = None,
) -> SessionResult:
    """Run one complete digital-key session and return decision + telemetry events.

    ``registry`` (when supplied) is the authoritative backend view used by the hardened
    synchronous revocation check; the vehicle's provisioned key snapshot is the possibly
    stale local view.
    """
    hooks = hooks or SessionHooks()
    rng = random.Random(rng_seed)
    events: list[dict[str, Any]] = []
    seq = seq_start

    def emit(ev: dict[str, Any]) -> None:
        nonlocal seq
        ev["seq"] = seq
        events.append(ev)
        seq += 1

    key_id = key.key_id
    session_id_bytes = hashlib.sha256(
        b"SESSION|" + key_id.encode() + rng.randbytes(8)
    ).digest()[: C.SESSION_ID_BYTES]
    session_id = session_id_bytes.hex()
    phone_session_id = session_id_bytes
    vehicle_session_id = hashlib.sha256(b"V|" + phone_session_id + rng.randbytes(4)).digest()[: C.SESSION_ID_BYTES]
    phone_nonce = rng.randbytes(C.NONCE_BYTES)
    vehicle_nonce = rng.randbytes(C.NONCE_BYTES)

    result = SessionResult(
        decision=DECISION_DENY,
        reason=C.REASON_OK,
        suite="",
        events=events,
        metrics={"conn_interval_ms": conn_interval_ms, "epoch": epoch, "action": action},
        granted=False,
        auth_ok=False,
        transcript_match=False,
        phone_key_fp="",
        vehicle_key_fp="",
        distance_m=None,
    )

    def finish(decision: str, reason: str) -> SessionResult:
        result.decision = decision
        result.reason = reason
        result.granted = decision in (DECISION_UNLOCK, DECISION_START)
        emit({
            "type": "DECISION",
            "session_id": session_id,
            "key_id": key_id,
            "action": action,
            "decision": decision,
            "reason": reason,
            "granted": result.granted,
            "suite": result.suite,
            "distance_m": result.distance_m,
        })
        return result

    # ------------------------------------------------------------------
    # 1. Suite negotiation
    # ------------------------------------------------------------------
    phone_suites = C.SUITE_BOTH
    offered = C.SUITE_CLASSICAL if hooks.strip_hybrid else C.SUITE_BOTH
    negotiated: int | None
    if offered & C.SUITE_HYBRID:
        negotiated = C.SUITE_HYBRID
    elif offered & C.SUITE_CLASSICAL:
        # Vulnerable accepts a classical-only offer; hardened requires hybrid.
        negotiated = None if profile.require_hybrid_suite else C.SUITE_CLASSICAL
    else:
        negotiated = None

    emit({
        "type": "SUITE",
        "session_id": session_id,
        "key_id": key_id,
        "suite_offered": phone_suites,       # what the phone actually sent (air-trace)
        "suite_offered_on_air": offered,     # what reached the vehicle after MITM
        "suite_negotiated": suite_name(negotiated) if negotiated else "",
    })
    if negotiated is None:
        result.suite = ""
        return finish(DECISION_DENY, C.REASON_SUITE_DOWNGRADE)
    result.suite = suite_name(negotiated)
    suite = negotiated

    # ------------------------------------------------------------------
    # 2. BLE transport (MTU negotiation, fragmentation, flood)
    # ------------------------------------------------------------------
    effective_mtu = hooks.force_mtu if hooks.force_mtu is not None else (att_mtu or C.DEFAULT_MTU)
    mtu_upgraded = False
    if (
        profile.request_mtu_upgrade
        and suite == C.SUITE_HYBRID
        and effective_mtu < profile.min_att_mtu_for_hybrid
    ):
        effective_mtu = C.DEFAULT_MTU
        mtu_upgraded = True

    msg_sizes = handshake_message_sizes(suite, key_id)
    tx = simulate_transmission(
        msg_sizes,
        att_mtu=effective_mtu,
        conn_interval_ms=conn_interval_ms,
        deadline_ms=profile.unlock_deadline_ms,
    )

    flood_count = int(hooks.inject_flood_fragments)
    flood_rejected = False
    timed_out = not tx.within_deadline
    frag_count = tx.fragments
    dup_fragments = 0
    declared_total = max(msg_sizes)

    if flood_count > 0:
        declared_total = int(hooks.flood_declared_total)
        frag_count = max(tx.fragments, flood_count)
        dup_fragments = max(0, flood_count - 1)
        if profile.enforce_artifact_bounds:
            # Hardened reassembler rejects the malformed fragments in the first event and
            # the legitimate phone reconnects on a clean connection.
            flood_rejected = True
            timed_out = not tx.within_deadline
        else:
            # Vulnerable reassembler waits for the declared 65,535 bytes until timeout.
            timed_out = True
            result.metrics["flood_bytes_declared"] = declared_total

    if timed_out:
        latency_ms = profile.unlock_deadline_ms
    else:
        latency_ms = tx.latency_ms

    emit({
        "type": "BLE_TRANSPORT",
        "session_id": session_id,
        "key_id": key_id,
        "att_mtu": effective_mtu,
        "mtu_upgraded": mtu_upgraded,
        "payload_bytes": tx.payload_bytes,
        "fragments": tx.fragments,
        "ll_packets": tx.ll_packets,
        "connection_events": tx.connection_events,
        "latency_ms": round(latency_ms, 2),
        "fragment_count": frag_count,
        "duplicate_fragments": dup_fragments,
        "declared_total": declared_total,
        "flood_rejected": flood_rejected,
        "timeout": timed_out,
    })
    result.metrics.update({
        "att_mtu": effective_mtu,
        "mtu_upgraded": mtu_upgraded,
        "payload_bytes": tx.payload_bytes,
        "fragments": frag_count,
        "latency_ms": round(latency_ms, 2),
        "timeout": timed_out,
    })

    if timed_out:
        return finish(DECISION_TIMEOUT, C.REASON_HANDSHAKE_TIMEOUT)

    # ------------------------------------------------------------------
    # 3. Key authorization (revocation / validity / delegation / permission)
    # ------------------------------------------------------------------
    store_key = vehicle.get(key_id)
    if store_key is None:
        emit({
            "type": "KEY_CHECK", "session_id": session_id, "key_id": key_id,
            "present": False, "revoked": False, "revoked_visible": False,
            "key_revoked_epoch": None, "vehicle_revocation_epoch": vehicle.revocation_epoch,
            "delegation_depth": 0, "permission_ok": True, "auth_proceeded": False,
            "ok": False, "reason": C.REASON_KEY_UNKNOWN,
        })
        return finish(DECISION_DENY, C.REASON_KEY_UNKNOWN)
    if store_key.vin != vehicle.vin:
        return finish(DECISION_DENY, C.REASON_KEY_VIN_MISMATCH)

    veh_view_epoch = epoch - max(0, int(hooks.revocation_lag_epochs))
    if registry is not None:
        key_revoked_epoch = registry.revoked_epoch_of(key_id, epoch)
        actually_revoked = key_revoked_epoch is not None
        # Stale vehicle view: revocations that were known at the epoch the vehicle last
        # synchronised (epoch - lag).  A lag >= 1 hides a revocation issued at ``epoch``.
        revoked_visible = registry.revoked_epoch_of(key_id, veh_view_epoch) is not None
    else:
        key_revoked_epoch = store_key.revoked_epoch if store_key.revoked else None
        actually_revoked = vehicle.key_revoked_at(key_id, epoch)
        revoked_visible = vehicle.key_revoked_at(key_id, veh_view_epoch)

    if profile.enforce_sync_revocation:
        revoked_decision = actually_revoked
    else:
        revoked_decision = revoked_visible

    permission_ok = store_key.has_permission(_required_permission(action))
    depth_ok = (not profile.enforce_delegation_depth) or (store_key.depth <= profile.max_delegation_depth)

    key_check_ok = True
    key_check_reason = C.REASON_OK
    if revoked_decision:
        key_check_ok, key_check_reason = False, C.REASON_KEY_REVOKED
    elif store_key.is_expired(epoch):
        key_check_ok, key_check_reason = False, C.REASON_KEY_EXPIRED
    elif store_key.is_not_yet_valid(epoch):
        key_check_ok, key_check_reason = False, C.REASON_KEY_NOT_YET_VALID
    elif not depth_ok:
        key_check_ok, key_check_reason = False, C.REASON_DELEGATION_DEPTH
    elif not permission_ok:
        key_check_ok, key_check_reason = False, C.REASON_PERMISSION

    emit({
        "type": "KEY_CHECK",
        "session_id": session_id,
        "key_id": key_id,
        "present": True,
        "role": store_key.role,
        "revoked": actually_revoked,
        "revoked_visible": revoked_visible,
        "key_revoked_epoch": key_revoked_epoch,
        "vehicle_revocation_epoch": veh_view_epoch,
        "delegation_depth": store_key.depth,
        "permission_ok": permission_ok,
        "auth_proceeded": key_check_ok,
        "ok": key_check_ok,
        "reason": key_check_reason,
    })
    if not key_check_ok:
        return finish(DECISION_DENY, key_check_reason)

    # ------------------------------------------------------------------
    # 4. Hybrid key exchange
    # ------------------------------------------------------------------
    sts_index_start: int
    if hooks.sts_index_start_override is not None:
        sts_index_start = hooks.sts_index_start_override
    elif profile.enforce_session_bound_sts:
        sts_index_start = max(vehicle.last_sts_index + 1, 0)
    else:
        sts_index_start = 0

    phone_eph = generate_ephemeral_kex()
    challenge = derive_challenge(vehicle_nonce, vehicle_session_id, phone_session_id)

    if hooks.mitm_swap_ephemeral:
        # MITM runs two separate KEXes: phone <-> attacker, attacker <-> vehicle.
        att_eph = generate_ephemeral_kex()
        # Vehicle side: phone sends attacker's ecdh pub + attacker's ML-KEM ek.
        veh_kex = vehicle_kex(
            att_eph.ecdh_pub_bytes,
            att_eph.mlkem_ek_bytes if suite == C.SUITE_HYBRID else b"",
            suite=suite, vin=vehicle.vin, key_id=key_id,
            phone_session_id=phone_session_id, vehicle_session_id=vehicle_session_id,
            phone_nonce=phone_nonce, vehicle_nonce=vehicle_nonce,
            sts_index_start=sts_index_start,
        )
        # Phone side: attacker encapsulates to the phone's ephemeral ML-KEM key.
        if suite == C.SUITE_HYBRID:
            phone_pk = mlkem.MLKEM768PublicKey.from_public_bytes(phone_eph.mlkem_ek_bytes)
            _att_pq_ss, att_ct = phone_pk.encapsulate()
        else:
            att_ct = b""
        att_ecdh_priv = att_eph.ecdh_priv
        att_classic_ss = ecdh_shared(att_ecdh_priv, phone_eph.ecdh_pub_bytes)
        att_th = _kex_transcript(
            suite=suite, vin=vehicle.vin, key_id=key_id,
            phone_session_id=phone_session_id, vehicle_session_id=vehicle_session_id,
            phone_nonce=phone_nonce, vehicle_nonce=vehicle_nonce,
            phone_ecdh_pub=phone_eph.ecdh_pub_bytes,
            phone_mlkem_ek=phone_eph.mlkem_ek_bytes if suite == C.SUITE_HYBRID else b"",
            vehicle_ecdh_pub=att_eph.ecdh_pub_bytes, mlkem_ct=att_ct,
            sts_index_start=sts_index_start,
        )
        phone_kex_res = PhoneKexResult(
            transcript_hash=att_th,
            keys=derive_session_keys(
                classic_ss=att_classic_ss,
                pq_ss=_att_pq_ss if suite == C.SUITE_HYBRID else None,
                transcript_hash=att_th, vin=vehicle.vin, key_id=key_id,
            ),
        )
    else:
        veh_kex = vehicle_kex(
            phone_eph.ecdh_pub_bytes,
            phone_eph.mlkem_ek_bytes if suite == C.SUITE_HYBRID else b"",
            suite=suite, vin=vehicle.vin, key_id=key_id,
            phone_session_id=phone_session_id, vehicle_session_id=vehicle_session_id,
            phone_nonce=phone_nonce, vehicle_nonce=vehicle_nonce,
            sts_index_start=sts_index_start,
        )
        phone_kex_res = phone_kex(
            phone_eph, veh_kex.ecdh_pub_bytes, veh_kex.mlkem_ct,
            suite=suite, vin=vehicle.vin, key_id=key_id,
            phone_session_id=phone_session_id, vehicle_session_id=vehicle_session_id,
            phone_nonce=phone_nonce, vehicle_nonce=vehicle_nonce,
            sts_index_start=sts_index_start,
        )

    result.phone_key_fp = phone_kex_res.keys.fingerprint()
    result.vehicle_key_fp = veh_kex.keys.fingerprint()
    result.transcript_match = phone_kex_res.transcript_hash == veh_kex.transcript_hash
    result.metrics["transcript_match"] = result.transcript_match
    result.metrics["keys_equal"] = result.phone_key_fp == result.vehicle_key_fp

    # ------------------------------------------------------------------
    # 5. Hybrid authentication (challenge + optional transcript binding)
    # ------------------------------------------------------------------
    bound_th = veh_kex.transcript_hash if profile.enforce_transcript_binding else None
    phone_ctx = auth_context(
        transcript_hash=phone_kex_res.transcript_hash if profile.enforce_transcript_binding else None,
        challenge=challenge,
        sts_index_start=sts_index_start,
    )
    sig_ecdsa, sig_mldsa = hybrid_sign(
        phone_keys.ecdsa_priv,
        phone_keys.mldsa_priv if suite == C.SUITE_HYBRID else None,
        phone_ctx,
    )
    ver_ctx = auth_context(
        transcript_hash=bound_th,
        challenge=challenge,
        sts_index_start=sts_index_start,
    )
    require_pqc = suite == C.SUITE_HYBRID or profile.require_hybrid_suite
    sig_ok, failing_leg = hybrid_verify(
        store_key.ecdsa_pub,
        store_key.mldsa_pub,
        ver_ctx,
        sig_ecdsa,
        sig_mldsa,
        require_pqc=require_pqc,
    )

    auth_reason = C.REASON_OK
    auth_ok = sig_ok
    if profile.enforce_transcript_binding and not result.transcript_match:
        auth_ok = False
        auth_reason = C.REASON_TRANSCRIPT_BINDING
    elif not sig_ok:
        auth_reason = C.REASON_SIGNATURE if failing_leg in ("ECDSA", "ML-DSA") else failing_leg

    result.auth_ok = auth_ok
    emit({
        "type": "AUTH",
        "session_id": session_id,
        "key_id": key_id,
        "suite": result.suite,
        "transcript_bound": profile.enforce_transcript_binding,
        "transcript_match": result.transcript_match,
        "signature_ok": sig_ok,
        "failing_leg": failing_leg,
        "auth_ok": auth_ok,
        "reason": auth_reason,
    })
    if not auth_ok:
        return finish(DECISION_DENY, auth_reason)

    # ------------------------------------------------------------------
    # 6. UWB secure ranging
    # ------------------------------------------------------------------
    # Under a successful MITM the attacker holds the vehicle-side keys and ranges with
    # its own radio; otherwise phone and vehicle derive the same session keys.
    ranging_keys_vehicle = veh_kex.keys
    ranging_keys_phone = phone_kex_res.keys

    veh_sts_seed = derive_sts_seed(
        k_uwb=ranging_keys_vehicle.k_uwb,
        vin=vehicle.vin,
        session_id=session_id_bytes,
        sts_index_start=sts_index_start,
        session_bound=profile.enforce_session_bound_sts,
        long_term_key=vehicle.long_term_uwb_key,
    )
    phone_sts_seed = derive_sts_seed(
        k_uwb=ranging_keys_phone.k_uwb,
        vin=vehicle.vin,
        session_id=session_id_bytes,
        sts_index_start=sts_index_start,
        session_bound=profile.enforce_session_bound_sts,
        long_term_key=vehicle.long_term_uwb_key,
    )

    prev_sts_index = vehicle.last_sts_index
    replaying = hooks.replay_sts is not None

    if replaying:
        rec = hooks.replay_sts
        assert rec is not None
        rounds = rec.clone_rounds()
        frames_sts_start = rec.sts_index_start
    else:
        rounds = generate_uwb_rounds(
            sts_seed=phone_sts_seed,
            sts_index_start=sts_index_start,
            distance_m=distance_m,
            rng=rng,
            attacked_rounds=tuple(hooks.uwb_attacked_rounds),
            fake_distance_m=hooks.uwb_fake_distance_m,
        )
        frames_sts_start = sts_index_start

    # Verify every received STS digest against the vehicle's own derived sequence.
    digest_matches = [
        constant_time_equal(r.digest, sts_digest(veh_sts_seed, r.sts_index)) for r in rounds
    ]
    all_digests_match = all(digest_matches)

    for r in rounds:
        events.append(r.to_event(seq, session_id, key_id))
        seq += 1

    distances = [r.measured_distance_m for r in rounds]
    min_dist = min(distances)
    median_dist = statistics.median(distances)
    spread = max(distances) - min(distances)
    anomalous = [
        r for r in rounds
        if r.subtemplate_corr < profile.sts_subtemplate_min_corr
        or r.sync_divergence_ns > profile.tof_sync_divergence_max_ns
        or r.advance_ns > C.UWB_ATTACK_ADVANCE_TOLERANCE_NS
    ]
    mean_corr = statistics.fmean(r.subtemplate_corr for r in rounds)
    max_sync_div = max(r.sync_divergence_ns for r in rounds)

    summary = {
        "type": "UWB_SUMMARY",
        "session_id": session_id,
        "key_id": key_id,
        "sts_index_start": frames_sts_start,
        "prev_sts_index": prev_sts_index,
        "sts_digest_match": all_digests_match,
        "rounds": len(rounds),
        "min_distance_m": round(min_dist, 3),
        "median_distance_m": round(median_dist, 3),
        "round_spread_m": round(spread, 3),
        "anomalous_rounds": len(anomalous),
        "mean_subtemplate_corr": round(mean_corr, 3),
        "max_sync_divergence_ns": round(max_sync_div, 2),
        "distance_threshold_m": _action_threshold(profile, action),
    }
    emit(summary)

    decision_distance = median_dist if profile.require_median_distance else min_dist
    result.distance_m = round(decision_distance, 3)
    result.metrics["decision_distance_m"] = result.distance_m
    result.metrics["min_distance_m"] = round(min_dist, 3)
    result.metrics["median_distance_m"] = round(median_dist, 3)
    result.metrics["round_spread_m"] = round(spread, 3)
    result.metrics["anomalous_rounds"] = len(anomalous)
    result.metrics["mean_subtemplate_corr"] = round(mean_corr, 3)
    result.metrics["max_sync_divergence_ns"] = round(max_sync_div, 2)
    result.metrics["sts_digest_match"] = all_digests_match
    result.metrics["sts_index_start"] = frames_sts_start

    # --- Hardened UWB gates (fail-closed, fixed order) ---
    if profile.enforce_sts_monotonic and prev_sts_index >= 0 and frames_sts_start <= prev_sts_index:
        return finish(DECISION_DENY, C.REASON_STS_INDEX_ROLLBACK)
    if profile.enforce_session_bound_sts and not all_digests_match:
        return finish(DECISION_DENY, C.REASON_STS_DIGEST_MISMATCH)
    if profile.enforce_uwb_anti_spoof:
        if any(r.subtemplate_corr < profile.sts_subtemplate_min_corr for r in rounds):
            return finish(DECISION_DENY, C.REASON_UWB_SUBTEMPLATE)
        if any(r.sync_divergence_ns > profile.tof_sync_divergence_max_ns for r in rounds):
            return finish(DECISION_DENY, C.REASON_UWB_SYNC_DIV)
        if spread > profile.round_spread_max_m:
            return finish(DECISION_DENY, C.REASON_UWB_SPREAD)
        if len(anomalous) > profile.max_anomalous_rounds:
            return finish(DECISION_DENY, C.REASON_UWB_SUBTEMPLATE)

    threshold = _action_threshold(profile, action)
    # Record the highest STS index consumed whenever ranging frames were processed.
    if profile.enforce_sts_monotonic:
        vehicle.last_sts_index = max(vehicle.last_sts_index, max(r.sts_index for r in rounds))

    if decision_distance > threshold or decision_distance < 0.0:
        return finish(DECISION_DENY, C.REASON_UWB_DISTANCE)

    # Bind the UWB start/confirm MAC to the session (k_ble) for completeness.
    _mac = ble_mac(veh_kex.keys.k_ble, session_id_bytes + sts_index_start.to_bytes(4, "big"))

    if not replaying:
        result.recording = StsRecording(
            session_id=session_id, sts_index_start=sts_index_start, rounds=rounds
        )
    result.metrics["ble_confirm_mac"] = _mac.hex()[:16]
    return finish(action, C.REASON_OK)
