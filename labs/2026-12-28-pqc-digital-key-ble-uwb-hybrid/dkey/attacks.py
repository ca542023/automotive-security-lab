"""Six attack PoCs against the Digital Key (BLE+UWB) protocol, run on VULNERABLE vs HARDENED.

A1 — Classical-only downgrade (suite stripping) — harvest-now-decrypt-later exposure.
A2 — UWB distance reduction (selective overshadowing / Ghost Peak / ED-LC).
A3 — BLE ATT-MTU downgrade + GATT fragment flood / retransmission DoS.
A4 — Revoked, re-shared (depth-2) friend key replayed during the revocation lag window.
A5 — PQC key-exchange / authentication non-binding MITM (unknown key-share).
A6 — Cross-session UWB STS replay (static STS seed + index reset).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import constants as C
from .crypto import DeviceKeys, generate_device_keys
from .keys import DigitalKey, KeyRegistry, VehicleKeyStore
from .protocol import (
    DECISION_TIMEOUT,
    HARDENED,
    VULNERABLE,
    SessionHooks,
    SessionResult,
    VehicleProfile,
    run_session,
)

VIN = "KMHXX00LAB000001"


# ---------------------------------------------------------------------------
# Lab environment (owner, friend, re-shared grandchild key)
# ---------------------------------------------------------------------------


@dataclass
class LabEnv:
    registry: KeyRegistry
    vehicle: VehicleKeyStore
    owner_keys: DeviceKeys
    friend_keys: DeviceKeys
    grandchild_keys: DeviceKeys
    owner_key: DigitalKey
    friend_key: DigitalKey
    grandchild_key: DigitalKey
    epoch: int


def build_env(*, revoke_friend_at: int | None = None) -> LabEnv:
    """Fresh vehicle + smartphone key material for one attack run.

    * Owner key: depth 0, epoch 10, valid 1,000 epochs.
    * Friend key: shared by owner at epoch 30 (depth 1, UNLOCK|START).
    * Grandchild key: re-shared by the friend at epoch 35 (depth 2, UNLOCK).
    * Vehicle provisions all three at epoch 41 (revocation view = 41).
    * When ``revoke_friend_at`` is set (e.g. 42), the backend revokes the friend key at
      that epoch; the vehicle is NOT synced again, so its local view still shows epoch 41.
    """
    registry = KeyRegistry(VIN, epoch=40)
    owner_keys = generate_device_keys("phone-owner-01")
    friend_keys = generate_device_keys("phone-friend-07")
    grandchild_keys = generate_device_keys("phone-guest-31")

    owner_key = registry.issue_owner(owner_keys, epoch=10, valid_epochs=1000)
    friend_key = registry.share(
        owner_key.key_id, friend_keys,
        permissions=C.PERM_UNLOCK | C.PERM_START, epoch=30, valid_epochs=100,
    )
    grandchild_key = registry.share(
        friend_key.key_id, grandchild_keys,
        permissions=C.PERM_UNLOCK, epoch=35, valid_epochs=100,
    )
    registry.epoch = 41
    vehicle = VehicleKeyStore(VIN)
    for k in (owner_key, friend_key, grandchild_key):
        vehicle.provision(k)
    vehicle.sync_revocation(registry)  # vehicle revocation epoch = 41

    if revoke_friend_at is not None:
        registry.revoke(friend_key.key_id, epoch=revoke_friend_at)
        registry.epoch = revoke_friend_at

    return LabEnv(
        registry=registry, vehicle=vehicle,
        owner_keys=owner_keys, friend_keys=friend_keys, grandchild_keys=grandchild_keys,
        owner_key=owner_key, friend_key=friend_key, grandchild_key=grandchild_key,
        epoch=registry.epoch,
    )


# ---------------------------------------------------------------------------
# Attack implementations (each returns a small outcome record per profile)
# ---------------------------------------------------------------------------


@dataclass
class AttackRun:
    succeeded: bool
    reason: str
    events: list[dict]
    metrics: dict


def attack_a1_downgrade(profile: VehicleProfile) -> AttackRun:
    env = build_env()
    hooks = SessionHooks(strip_hybrid=True)
    res = run_session(
        phone_keys=env.owner_keys, key=env.owner_key, vehicle=env.vehicle,
        profile=profile, action="UNLOCK", distance_m=0.9, epoch=40,
        hooks=hooks, rng_seed=101, registry=env.registry,
    )
    succeeded = res.granted and res.suite == "CLASSICAL"
    return AttackRun(succeeded, res.reason, res.events, {
        "suite": res.suite, "decision": res.decision,
        "payload_bytes": res.metrics.get("payload_bytes"),
        "latency_ms": res.metrics.get("latency_ms"),
        "fragments": res.metrics.get("fragments"),
    })


def attack_a2_uwb_distance_reduction(profile: VehicleProfile) -> AttackRun:
    env = build_env()
    # Ghost Peak-style selective overshadowing succeeds on a handful of rounds only.
    hooks = SessionHooks(uwb_attacked_rounds=(3, 11, 17), uwb_fake_distance_m=0.6)
    res = run_session(
        phone_keys=env.owner_keys, key=env.owner_key, vehicle=env.vehicle,
        profile=profile, action="UNLOCK", distance_m=12.0, epoch=40,
        hooks=hooks, rng_seed=202, registry=env.registry,
    )
    succeeded = res.granted
    return AttackRun(succeeded, res.reason, res.events, {
        "true_distance_m": 12.0,
        "decision_distance_m": res.distance_m,
        "min_distance_m": res.metrics.get("min_distance_m"),
        "median_distance_m": res.metrics.get("median_distance_m"),
        "round_spread_m": res.metrics.get("round_spread_m"),
        "anomalous_rounds": res.metrics.get("anomalous_rounds"),
        "decision": res.decision,
    })


def attack_a3_ble_fragmentation_dos(profile: VehicleProfile) -> AttackRun:
    env = build_env()
    hooks = SessionHooks(
        force_mtu=C.ATT_MTU_MIN,
        inject_flood_fragments=300,
        flood_declared_total=65535,
    )
    res = run_session(
        phone_keys=env.owner_keys, key=env.owner_key, vehicle=env.vehicle,
        profile=profile, action="UNLOCK", distance_m=0.9, epoch=40,
        hooks=hooks, conn_interval_ms=30.0, rng_seed=303, registry=env.registry,
    )
    succeeded = res.decision == DECISION_TIMEOUT
    return AttackRun(succeeded, res.reason, res.events, {
        "decision": res.decision,
        "latency_ms": res.metrics.get("latency_ms"),
        "att_mtu": res.metrics.get("att_mtu"),
        "mtu_upgraded": res.metrics.get("mtu_upgraded"),
        "fragments": res.metrics.get("fragments"),
        "timeout": res.metrics.get("timeout"),
    })


def attack_a4_revoked_shared_key(profile: VehicleProfile) -> AttackRun:
    env = build_env(revoke_friend_at=42)
    # The attacker presents the re-shared grandchild key (depth 2, revoked with parent at 42);
    # the vehicle's revocation view lags one epoch behind the backend.
    hooks = SessionHooks(revocation_lag_epochs=1)
    res = run_session(
        phone_keys=env.grandchild_keys, key=env.grandchild_key, vehicle=env.vehicle,
        profile=profile, action="UNLOCK", distance_m=0.9, epoch=42,
        hooks=hooks, rng_seed=404, registry=env.registry,
    )
    succeeded = res.granted
    return AttackRun(succeeded, res.reason, res.events, {
        "decision": res.decision,
        "key_id": env.grandchild_key.key_id,
        "delegation_depth": env.grandchild_key.depth,
        "revoked_epoch": 42,
        "vehicle_revocation_epoch": 41,
    })


def attack_a5_unbound_mitm(profile: VehicleProfile) -> AttackRun:
    env = build_env()
    hooks = SessionHooks(mitm_swap_ephemeral=True)
    res = run_session(
        phone_keys=env.owner_keys, key=env.owner_key, vehicle=env.vehicle,
        profile=profile, action="UNLOCK", distance_m=0.6, epoch=40,
        hooks=hooks, rng_seed=505, registry=env.registry,
    )
    keys_equal = bool(res.metrics.get("keys_equal", True))
    succeeded = res.granted and not keys_equal
    return AttackRun(succeeded, res.reason, res.events, {
        "decision": res.decision,
        "transcript_match": res.transcript_match,
        "keys_equal": keys_equal,
        "phone_key_fp": res.phone_key_fp,
        "vehicle_key_fp": res.vehicle_key_fp,
        "auth_ok": res.auth_ok,
    })


def attack_a6_sts_replay(profile: VehicleProfile) -> AttackRun:
    env = build_env()
    # Session 1 — legitimate owner at 1.0 m: capture the UWB frames (including STS digests).
    res1 = run_session(
        phone_keys=env.owner_keys, key=env.owner_key, vehicle=env.vehicle,
        profile=profile, action="UNLOCK", distance_m=1.0, epoch=40,
        rng_seed=606, registry=env.registry,
    )
    assert res1.recording is not None
    recording = res1.recording
    # Session 2 — the phone is 30 m away, BLE is relayed, UWB frames are replayed from session 1.
    hooks2 = SessionHooks(replay_sts=recording)
    res2 = run_session(
        phone_keys=env.owner_keys, key=env.owner_key, vehicle=env.vehicle,
        profile=profile, action="UNLOCK", distance_m=30.0, epoch=40,
        hooks=hooks2, rng_seed=607, seq_start=len(res1.events), registry=env.registry,
    )
    events = res1.events + res2.events
    succeeded = res2.granted
    return AttackRun(succeeded, res2.reason, events, {
        "session1_decision": res1.decision,
        "session2_decision": res2.decision,
        "true_distance_m": 30.0,
        "decision_distance_m": res2.distance_m,
        "recording_sts_index_start": recording.sts_index_start,
        "sts_digest_match": _last_summary(res2.events).get("sts_digest_match"),
    })


def _last_summary(events: list[dict]) -> dict:
    for ev in reversed(events):
        if ev.get("type") == "UWB_SUMMARY":
            return ev
    return {}


# ---------------------------------------------------------------------------
# Suite runner
# ---------------------------------------------------------------------------

ATTACK_CATALOGUE: tuple[tuple[str, str, str, object], ...] = (
    (
        "A1", "Classical-only downgrade (suite stripping)",
        "CCC PQC profile downgrade analysis (Lei Lv, 2026, doi:10.5281/zenodo.24575455); "
        "HNDL/HNFL threat (NIST IR 8547)",
        attack_a1_downgrade,
    ),
    (
        "A2", "UWB distance reduction (selective overshadowing / ED-LC)",
        "Leu et al., Ghost Peak, USENIX Security 2022; Anliker et al., USENIX Security 2023; "
        "Joo et al., CCS 2023 (UWB-SV)",
        attack_a2_uwb_distance_reduction,
    ),
    (
        "A3", "BLE ATT-MTU downgrade + GATT fragment flood / retransmission DoS",
        "Liu et al., IoTDI 2024 (BLE PQKE ATT-MTU 23 vs 404: 8.37 s vs 0.49 s); "
        "Sakk et al., Future Internet 2026 (ML-KEM fragmentation at 247 B MTU)",
        attack_a3_ble_fragmentation_dos,
    ),
    (
        "A4", "Revoked re-shared (depth-2) friend key in the revocation lag window",
        "Joo, Seo & Choi, ACM Computing Surveys 2026 (key sharing & backend vulnerabilities); "
        "CCC Digital Key 4.0 multi-level delegation",
        attack_a4_revoked_shared_key,
    ),
    (
        "A5", "PQC key-exchange / authentication non-binding MITM (unknown key-share)",
        "Xie et al., NDSS 2023 (CVE-2022-37709 Tesla Phone Key MITM); "
        "NCC Group 2022 BLE link-layer relay",
        attack_a5_unbound_mitm,
    ),
    (
        "A6", "Cross-session UWB STS replay (static STS seed + index reset)",
        "FiRa UWB Secure Ranging whitepaper (2022) — static vs dynamic STS; "
        "Stocker et al. 2020 (STS seed management, replay); IEEE 802.15.4z",
        attack_a6_sts_replay,
    ),
)


@dataclass
class AttackOutcome:
    attack_id: str
    name: str
    reference: str
    vulnerable_succeeded: bool
    hardened_succeeded: bool
    vulnerable_reason: str
    hardened_reason: str
    vulnerable_events: list[dict] = field(repr=False, default_factory=list)
    hardened_events: list[dict] = field(repr=False, default_factory=list)
    vulnerable_metrics: dict = field(default_factory=dict)
    hardened_metrics: dict = field(default_factory=dict)

    @property
    def hardened_blocked(self) -> bool:
        return not self.hardened_succeeded


def _run_one(profile: VehicleProfile, fn) -> AttackRun:
    return fn(profile)


def run_attack_suite() -> list[AttackOutcome]:
    outcomes: list[AttackOutcome] = []
    for aid, name, ref, fn in ATTACK_CATALOGUE:
        v = _run_one(VULNERABLE, fn)
        h = _run_one(HARDENED, fn)
        outcomes.append(AttackOutcome(
            attack_id=aid, name=name, reference=ref,
            vulnerable_succeeded=v.succeeded, hardened_succeeded=h.succeeded,
            vulnerable_reason=v.reason, hardened_reason=h.reason,
            vulnerable_events=v.events, hardened_events=h.events,
            vulnerable_metrics=v.metrics, hardened_metrics=h.metrics,
        ))
    return outcomes


# ---------------------------------------------------------------------------
# Telemetry traces for the IDS (attack / hardened / benign)
# ---------------------------------------------------------------------------


def _renumber(events: list[dict]) -> list[dict]:
    out = []
    for i, ev in enumerate(events):
        e = dict(ev)
        e["seq"] = i
        out.append(e)
    return out


def build_attack_trace() -> list[dict]:
    """Telemetry of all six attacks against the VULNERABLE vehicle."""
    events: list[dict] = []
    for o in run_attack_suite():
        events.extend(o.vulnerable_events)
    return _renumber(events)


def build_hardened_trace() -> list[dict]:
    """Telemetry of all six attacks against the HARDENED vehicle."""
    events: list[dict] = []
    for o in run_attack_suite():
        events.extend(o.hardened_events)
    return _renumber(events)


def build_benign_trace() -> list[dict]:
    """Normal session traffic on the HARDENED vehicle — must produce zero IDS alerts."""
    env = build_env()
    specs = [
        # (phone_keys, key, action, distance_m, mtu, conn_interval_ms, loss, rng_seed)
        (env.owner_keys, env.owner_key, "UNLOCK", 0.9, 247, 15.0, 0.0, 11),
        (env.owner_keys, env.owner_key, "START", 0.5, 247, 15.0, 0.0, 12),
        (env.friend_keys, env.friend_key, "UNLOCK", 1.2, 247, 15.0, 0.0, 13),
        (env.owner_keys, env.owner_key, "UNLOCK", 1.4, 185, 30.0, 0.0, 14),
        (env.owner_keys, env.owner_key, "UNLOCK", 0.8, 247, 7.5, 0.01, 15),
        (env.owner_keys, env.owner_key, "UNLOCK", 1.1, 517, 15.0, 0.0, 16),
        (env.owner_keys, env.owner_key, "UNLOCK", 0.6, 247, 15.0, 0.0, 17),
        (env.friend_keys, env.friend_key, "START", 0.7, 247, 15.0, 0.02, 18),
    ]
    events: list[dict] = []
    for phone_keys, key, action, dist, mtu, ci, loss, seed in specs:
        # Loss is exercised in the sweeps; benign trace sessions stay deterministic.
        res = run_session(
            phone_keys=phone_keys, key=key, vehicle=env.vehicle, profile=HARDENED,
            action=action, distance_m=dist, att_mtu=mtu, conn_interval_ms=ci,
            epoch=40, rng_seed=seed, seq_start=len(events), registry=env.registry,
        )
        events.extend(res.events)
    return _renumber(events)


def benign_session_summaries() -> list[dict]:
    """Lightweight pass/fail summary of benign sessions (reuses build_benign_trace events)."""
    trace = build_benign_trace()
    out: list[dict] = []
    decision = None
    for ev in trace:
        if ev.get("type") == "BLE_TRANSPORT":
            decision = {"latency_ms": ev.get("latency_ms"), "att_mtu": ev.get("att_mtu")}
        if ev.get("type") == "DECISION" and decision is not None:
            decision.update({
                "decision": ev.get("decision"), "reason": ev.get("reason"),
                "suite": ev.get("suite"), "granted": ev.get("granted"),
            })
            out.append(decision)
            decision = None
    return out
