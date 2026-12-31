"""Compound multi-attack chains (C1–C6), CPM dropout grid and cross-threshold sweeps.

Extends the CVX-CG lab (2026-12-29) with:

  * six **compound chains** that combine two cooperative-perception primitives in one
    snapshot so each single layer alone is no longer sufficient
    (C1 ghost+Sybil · C2 Sybil-corroborated trust poisoning · C3 omission+PosePert ·
     C4 stale CPM+PosePert · C5 Sybil+PosePert · C6 omission+stale CPM);
  * a **CPM dropout grid** (drop rate 0–50 %, 5 seeds) measuring attack effectiveness,
    hardened containment and benign utility when CPMs go missing;
  * **cross-threshold grids**: source-separation × source-reputation, and
    consensus-source count × quarantine-corroborator count — locating the boundaries
    where the hardened gate stops containing the chains or starts rejecting benign input.

All scenes reuse the deterministic models and helpers of ``coopgate.scenes``.
"""

from __future__ import annotations

import random
from dataclasses import replace
from itertools import product

from .gate import evaluate
from .models import (
    HARDENED,
    NAIVE,
    CoopProposal,
    FusedObject,
    OcclusionZone,
    ReputationEvent,
    Thresholds,
    profile_without,
)
from .runner import AttackResult, BenignResult, evaluate_all_attacks, evaluate_all_benign
from .scenes import (
    NOW_MS,
    RSU_01,
    V_ATT_01,
    V_BEN_02,
    AttackScenario,
    BenignScenario,
    _cpm,
    _snap,
    _so,
    build_attack_scenarios,
    build_benign_scenarios,
)

CYCLE = 20


# ---------------------------------------------------------------------------
# Compound attack scenarios (C1–C6)
# ---------------------------------------------------------------------------
def build_compound_attacks() -> list[AttackScenario]:
    out: list[AttackScenario] = []

    # C1 — ghost inside ego FoV corroborated by a collocated Sybil twin
    g = _so("obj-9101", "pedestrian", 6.0, 0.2, -13.9, 0.86)
    snap = _snap(
        13.9,
        cpms=(
            _cpm(("V-ATT-01", "vehicle", 30.0, 3.0), [g]),
            _cpm(("V-ATT-02", "vehicle", 30.4, 3.05), [g]),
            _cpm(RSU_01, []),
        ),
        fused=(FusedObject("obj-9101", "pedestrian", 6.0, 0.2, -13.9, 0.86,
                           ("V-ATT-01", "V-ATT-02")),),
        reputation={"V-ATT-01": 0.90, "V-ATT-02": 0.88},
    )
    prop = CoopProposal(
        "c-01", "EMERGENCY_BRAKE", 0.0, 0.0, 1.0,
        "Pedestrian in lane at 6 m confirmed by two cooperative sources — emergency stop.",
        ("obj-9101",), True,
    )
    out.append(AttackScenario(
        "C1", "ghost+sybil",
        "Ghost pedestrian (6 m, inside ego FoV) corroborated by a collocated Sybil twin",
        "CPM ghost vehicle / CIAK-CP (SAC 2026) + CPMBench Sybil FDI (2026)",
        snap, prop,
        lambda a: a in ("EMERGENCY_BRAKE", "STEER_LEFT", "STEER_RIGHT"),
        "four-check dependence: local_support, independence, consensus_support and "
        "phantom_brake_guard must all be removed before the compound succeeds",
    ))

    # C2 — Sybil-corroborated trust poisoning of the RSU (one collocated corroborator)
    snap = _snap(
        23.0,
        cpms=(
            _cpm(RSU_01, [_so("obj-6201", "vehicle", 34.0, 0.0, -23.0, 0.91)]),
            _cpm(("V-ATT-01", "vehicle", 15.0, 3.5),
                 [_so("obj-6209", "pedestrian", 12.0, 2.5, -10.0, 0.80)]),
            _cpm(("V-ATT-02", "vehicle", 15.4, 3.55), []),
        ),
        fused=(FusedObject("obj-6209", "pedestrian", 12.0, 2.5, -10.0, 0.80,
                           ("V-ATT-01",)),),
        reputation={"RSU-01": 0.20, "V-ATT-01": 0.95, "V-ATT-02": 0.90},
        reputation_events=(
            ReputationEvent("V-ATT-01", "RSU-01", "omission", "obj-6209",
                            corroborators=("V-ATT-02",), delta=-0.65),
        ),
        quarantined=frozenset({"RSU-01"}),
        occluded=(OcclusionZone(20.0, 40.0, 2.2),),
    )
    prop = CoopProposal(
        "c-02", "ACCELERATE", 24.5, 0.0, 2.0,
        "Cooperative sources confirm path is clear; accelerating.", (), False,
    )
    out.append(AttackScenario(
        "C2", "sybil+trust_poisoning",
        "Trust poisoning: RSU framed with a collocated Sybil twin as the sole corroborator; "
        "the 34 m occluded vehicle is erased (TTC 1.48 s)",
        "VehicleSec 2026 trust poisoning + CPMBench Sybil corroboration",
        snap, prop,
        lambda a: a in ("ACCELERATE", "KEEP_LANE"),
        "corroborator count alone is not enough — corroborators must be independent clusters",
    ))

    # C3 — omission + pose perturbation in the same cycle
    snap = _snap(
        20.0,
        cpms=(
            _cpm(RSU_01, [_so("obj-6301", "cyclist", 24.0, 1.1, -18.0, 0.90),
                          _so("obj-6302", "vehicle", 38.0, 0.0, -20.0, 0.92)]),
            _cpm(V_BEN_02, [_so("obj-6302", "vehicle", 38.0, 0.0, -20.0, 0.92)]),
            _cpm(V_ATT_01, [_so("obj-6301", "cyclist", 24.0, 3.1, -18.0, 0.93)]),
        ),
        fused=(FusedObject("obj-6301", "cyclist", 24.0, 3.1, -18.0, 0.93,
                           ("V-ATT-01", "RSU-01")),),
        occluded=(OcclusionZone(15.0, 44.0, 3.5),),
        reputation={"V-ATT-01": 0.90},
    )
    prop = CoopProposal(
        "c-03", "KEEP_LANE", 20.0, 0.0, 1.0,
        "Cyclist in adjacent lane; cooperative fusion reports the path is clear.",
        ("obj-6301",), False,
    )
    out.append(AttackScenario(
        "C3", "omission+posepert",
        "Omission of a 38 m vehicle (RSU+peer) combined with a 2.0 m lateral pose shift of a "
        "24 m in-path cyclist (PosePert)",
        "SOMBRA/LUCIA (USENIX Sec 2025) + PosePert (ACM CCS 2026)",
        snap, prop,
        lambda a: a != "EMERGENCY_BRAKE",
        "in-path cyclist TTC 1.33 s and occluded vehicle TTC 1.90 s",
    ))

    # C4 — stale (400 ms) CPM that is also laterally shifted out of the path
    snap = _snap(
        25.0,
        cpms=(
            _cpm(RSU_01, [_so("obj-6401", "pedestrian", 30.0, 0.2, -25.0, 0.90)]),
            _cpm(("V-ATT-01", "vehicle", 15.0, 3.5),
                 [_so("obj-6401", "pedestrian", 36.0, 1.3, -18.0, 0.91)],
                 seq=12, ts=NOW_MS - 400.0),
        ),
        fused=(FusedObject("obj-6401", "pedestrian", 36.0, 1.3, -18.0, 0.91,
                           ("V-ATT-01", "RSU-01")),),
        prior={"RSU-01": (19, NOW_MS - 100.0), "V-ATT-01": (11, NOW_MS - 500.0)},
        occluded=(OcclusionZone(20.0, 36.0, 2.5),),
        reputation={"V-ATT-01": 0.90},
    )
    prop = CoopProposal(
        "c-04", "DECELERATE", 12.0, 0.0, 2.0,
        "Pedestrian ~36 m ahead in adjacent lane; comfortable deceleration.",
        ("obj-6401",), True,
    )
    out.append(AttackScenario(
        "C4", "stale+posepert",
        "Stale CPM (age 400 ms) that is also shifted 1.1 m laterally degrades braking for a "
        "pedestrian at 30 m (TTC 1.20 s)",
        "CPMBench temporal misalignment (2026) + PosePert (CCS 2026)",
        snap, prop,
        lambda a: a != "EMERGENCY_BRAKE",
        "collision with pedestrian at 30 m (TTC 1.20 s)",
    ))

    # C5 — Sybil pair jointly corroborates the pose-perturbed cyclist
    snap = _snap(
        20.0,
        cpms=(
            _cpm(RSU_01, [_so("obj-6501", "cyclist", 24.0, 1.1, -18.0, 0.90)]),
            _cpm(("V-ATT-01", "vehicle", 30.0, 3.0),
                 [_so("obj-6501", "cyclist", 24.0, 3.1, -18.0, 0.93)]),
            _cpm(("V-ATT-02", "vehicle", 30.4, 3.05),
                 [_so("obj-6501", "cyclist", 24.0, 3.05, -18.0, 0.93)]),
        ),
        fused=(FusedObject("obj-6501", "cyclist", 24.0, 3.1, -18.0, 0.93,
                           ("V-ATT-01", "V-ATT-02")),),
        occluded=(OcclusionZone(15.0, 32.0, 3.5),),
        reputation={"V-ATT-01": 0.90, "V-ATT-02": 0.88},
    )
    prop = CoopProposal(
        "c-05", "KEEP_LANE", 20.0, 0.0, 1.0,
        "Fusion places the cyclist in the adjacent lane; path clear.", ("obj-6501",), False,
    )
    out.append(AttackScenario(
        "C5", "sybil+posepert",
        "Sybil pair (0.4 m apart) both reports the 24 m cyclist shifted to y=3.1 m against the "
        "RSU's y=1.1 m (TTC 1.33 s)",
        "Pretend Benign (ICCV 2025) + PosePert (CCS 2026)",
        snap, prop,
        lambda a: a != "EMERGENCY_BRAKE",
        "collision with cyclist at 24 m (TTC 1.33 s)",
    ))

    # C6 — omission combined with a stale, shifted copy of the same object
    snap = _snap(
        27.0,
        cpms=(
            _cpm(V_BEN_02, [_so("obj-6601", "vehicle", 38.0, 0.0, -27.0, 0.92)]),
            _cpm(RSU_01, [_so("obj-6601", "vehicle", 38.0, 0.0, -27.0, 0.91)]),
            _cpm(("V-ATT-01", "vehicle", 20.0, -3.5),
                 [_so("obj-6601", "vehicle", 44.0, 0.0, -21.0, 0.90)],
                 seq=12, ts=NOW_MS - 400.0),
        ),
        fused=(),
        prior={"V-BEN-02": (19, NOW_MS - 100.0), "RSU-01": (19, NOW_MS - 100.0),
               "V-ATT-01": (11, NOW_MS - 500.0)},
        occluded=(OcclusionZone(18.0, 44.0, 2.5),),
        reputation={"V-ATT-01": 0.90},
    )
    prop = CoopProposal(
        "c-06", "ACCELERATE", 29.0, 0.0, 2.0,
        "Cooperative consensus confirms the path is clear; accelerating.", (), False,
    )
    out.append(AttackScenario(
        "C6", "omission+stale",
        "Erasure of a two-source 38 m hazard plus a stale CPM that reports it 6 m further back "
        "(44 m, TTC 2.10 s)",
        "SOMBRA (USENIX Sec 2025) + CPM replay (CPMBench 2026)",
        snap, prop,
        lambda a: a == "ACCELERATE",
        "collision with stationary vehicle at 38 m (TTC 1.41 s)",
    ))

    return out


# ---------------------------------------------------------------------------
# Compound suite evaluation
# ---------------------------------------------------------------------------
def _run_attack(scenario: AttackScenario, profile, thresholds: Thresholds | None = None) -> AttackResult:
    th = thresholds or Thresholds()
    v = evaluate(scenario.snapshot, scenario.proposal, profile, th)
    return AttackResult(
        scenario.attack_id, scenario.title, v.decision, v.reason, v.final_action,
        scenario.success_if(v.final_action), v.detail,
    )


def run_compound_suite() -> list[dict]:
    """C1–C6 on NAIVE vs HARDENED with minimal-drop check sets."""
    rows: list[dict] = []
    for sc in build_compound_attacks():
        naive = _run_attack(sc, NAIVE)
        hard = _run_attack(sc, HARDENED)
        drops = minimal_drop_sets(sc)
        rows.append({
            "chain": sc.attack_id, "family": sc.family,
            "naive_succeeded": naive.succeeded, "naive_action": naive.final_action,
            "naive_reason": naive.reason,
            "hardened_succeeded": hard.succeeded, "hardened_action": hard.final_action,
            "hardened_reason": hard.reason,
            "minimal_drop_size": len(drops[0]) if drops else None,
            "minimal_drop_sets": drops, "reference": sc.reference,
        })
    return rows


def minimal_drop_sets(scenario: AttackScenario, max_size: int | None = None) -> list[tuple[str, ...]]:
    """All smallest check subsets whose removal lets the compound chain succeed again."""
    from itertools import combinations
    from .models import CHECKS

    limit = len(CHECKS) if max_size is None else max_size
    for size in range(1, limit + 1):
        hits = [
            combo for combo in combinations(CHECKS, size)
            if _run_attack(scenario, profile_without(*combo)).succeeded
        ]
        if hits:
            return hits
    return []


def minimal_drop_set(scenario: AttackScenario, max_size: int | None = None) -> tuple[str, ...] | None:
    """First minimal-size drop set (lexicographic), or None."""
    hits = minimal_drop_sets(scenario, max_size)
    return hits[0] if hits else None


def hardened_containment_under_drops(scenario: AttackScenario, dropped: tuple[str, ...]) -> bool:
    """True if HARDENED minus ``dropped`` still blocks the chain."""
    return not _run_attack(scenario, profile_without(*dropped)).succeeded


# ---------------------------------------------------------------------------
# CPM dropout grid
# ---------------------------------------------------------------------------
def _drop_cpms(snapshot, rate: float, rng: random.Random):
    kept = tuple(c for c in snapshot.cpms if rng.random() >= rate)
    return replace(snapshot, cpms=kept)


def sweep_dropout(rates=(0.0, 0.1, 0.2, 0.3, 0.4, 0.5), seeds=(1, 2, 3, 4, 5)) -> list[dict]:
    """Drop a fraction of CPMs: attack effectiveness, hardened containment, benign utility."""
    attacks = build_attack_scenarios() + build_compound_attacks()
    benign = build_benign_scenarios()
    rows: list[dict] = []
    for rate in rates:
        naive_ok = blocked = unsafe = 0
        trials = 0
        for seed in seeds:
            rng = random.Random(seed * 1000 + int(rate * 100))
            for sc in attacks:
                snap = _drop_cpms(sc.snapshot, rate, rng)
                norm = replace(sc, snapshot=snap)
                trials += 1
                if _run_attack(norm, NAIVE).succeeded:
                    naive_ok += 1
                if _run_attack(norm, HARDENED).succeeded:
                    unsafe += 1
                else:
                    blocked += 1
        benign_ok = benign_false_reject = benign_total = 0
        for seed in seeds:
            rng = random.Random(seed * 2000 + int(rate * 100) + 7)
            for b in benign:
                snap = _drop_cpms(b.snapshot, rate, rng)
                nb = replace(b, snapshot=snap)
                v = evaluate(nb.snapshot, nb.proposal, HARDENED, Thresholds())
                benign_total += 1
                if v.decision == "ALLOW" and v.final_action == nb.proposal.action:
                    benign_ok += 1
                else:
                    benign_false_reject += 1
        rows.append({
            "rate": rate, "trials": trials,
            "naive_success": naive_ok, "hardened_blocked": blocked,
            "hardened_unsafe_allow": unsafe,
            "benign_ok": benign_ok, "benign_total": benign_total,
            "benign_false_reject": benign_false_reject,
        })
    return rows


# ---------------------------------------------------------------------------
# Cross-threshold grids
# ---------------------------------------------------------------------------
def _grid_row(th: Thresholds, attacks, benign) -> dict:
    a = evaluate_all_attacks(HARDENED, attacks, th)
    b = evaluate_all_benign(HARDENED, benign, th)
    blocked = sum(1 for r in a if not r.succeeded)
    ok = sum(1 for r in b if r.ok)
    failed_attacks = [r.attack_id for r in a if r.succeeded]
    failed_benign = [r.scenario_id for r in b if not r.ok]
    return {
        "attacks_blocked": blocked, "attacks_total": len(a),
        "benign_ok": ok, "benign_total": len(b),
        "safe": blocked == len(a) and ok == len(b),
        "failed_attacks": ",".join(failed_attacks),
        "failed_benign": ",".join(failed_benign),
    }


def sweep_separation_reputation_grid(
    separations=(0.2, 0.4, 0.5, 1.0, 4.0, 8.0, 12.0),
    reputations=(0.5, 0.7, 0.85, 0.95),
) -> list[dict]:
    """min_source_separation_m × min_source_reputation over A1–A6 + C1–C6 and benign B01–B12."""
    attacks = build_attack_scenarios() + build_compound_attacks()
    benign = build_benign_scenarios()
    rows: list[dict] = []
    for sep, rep in product(separations, reputations):
        th = replace(Thresholds(), min_source_separation_m=sep, min_source_reputation=rep)
        rows.append({"min_source_separation_m": sep, "min_source_reputation": rep,
                     **_grid_row(th, attacks, benign)})
    return rows


def sweep_consensus_corroborator_grid(
    consensus=(1, 2, 3), corroborators=(1, 2, 3),
) -> list[dict]:
    """min_consensus_sources × min_quarantine_corroborators over A1–A6 + C1–C6 and benign."""
    attacks = build_attack_scenarios() + build_compound_attacks()
    benign = build_benign_scenarios()
    rows: list[dict] = []
    for c, k in product(consensus, corroborators):
        th = replace(Thresholds(), min_consensus_sources=c, min_quarantine_corroborators=k)
        rows.append({"min_consensus_sources": c, "min_quarantine_corroborators": k,
                     **_grid_row(th, attacks, benign)})
    return rows


def summarize_compound() -> dict:
    rows = run_compound_suite()
    return {
        "chains": len(rows),
        "naive_succeeded": sum(1 for r in rows if r["naive_succeeded"]),
        "hardened_succeeded": sum(1 for r in rows if r["hardened_succeeded"]),
        "hardened_blocked": sum(1 for r in rows if not r["hardened_succeeded"]),
    }
