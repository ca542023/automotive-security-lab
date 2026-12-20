"""Transport + ECU compute timing simulator for hybrid UDS 0x29 authentication."""

from __future__ import annotations

import math
from dataclasses import dataclass, field

from . import constants as C
from .bus import BusProfile, TransportPlan, plan_transport


@dataclass
class ExchangeTiming:
    scenario: str
    transport: str
    cert_alg: str
    proof_alg: str
    cert_path: str
    verify_cert_request_bytes: int
    proof_request_bytes: int
    frames_verify_cert: int
    frames_proof: int
    frames_total: int
    wire_ms: float
    contention_ms: float
    ecu_cert_verify_ms: float
    ecu_proof_verify_ms: float
    end_to_end_ms: float
    feasible: bool
    stage_plans: dict[str, TransportPlan] = field(default_factory=dict)

    @property
    def note(self) -> str:
        if not self.feasible:
            return "does not fit transport (ISO-TP payload limit)"
        return ""


def _cert_field_len(alg: str, cert_path: str) -> tuple[int, str | None]:
    """Return (cert_field_bytes, dsa) for an algorithm label."""
    if cert_path == "cache_ref":
        dsa = None if alg == "classical" else alg
        return C.CACHE_REF_BYTES, dsa
    if alg == "classical":
        return C.classical_cert_bytes(), None
    if alg in C.MLDSA_SIZES:
        return C.pqc_cert_bytes(alg), alg
    raise ValueError(f"unknown certificate algorithm: {alg}")


def _proof_container_len(alg: str) -> int:
    if alg == "classical":
        return C.hybrid_sig_bytes(None, with_classical=True)
    if alg in C.MLDSA_SIZES:
        return C.hybrid_sig_bytes(alg, with_classical=True)
    raise ValueError(f"unknown proof algorithm: {alg}")


def simulate_uds29_exchange(
    transport_key: str | None = None,
    cert_alg: str = "ML-DSA-44",
    proof_alg: str | None = None,
    cert_path: str = "full_cert",
    ecu: C.EcuProfile = C.AURIX_300MHZ,
    background_load: float | None = None,
    bidirectional: bool = False,
    challenge_response_bytes: int = 5 + 32,
    proof_response_bytes: int = 3,
    profile: BusProfile | None = None,
) -> ExchangeTiming:
    """End-to-end timing for one APCE authentication over a given transport.

    Pass ``transport_key`` for one of ``constants.BUS_PROFILES`` or a custom
    ``profile`` (used by the 2026-12-20 bitrate / load / error-rate sweeps).
    """
    if profile is None:
        if transport_key not in C.BUS_PROFILES:
            raise KeyError(f"unknown transport: {transport_key}")
        profile = C.BUS_PROFILES[transport_key]
    if proof_alg is None:
        proof_alg = "classical" if cert_alg == "classical" else cert_alg

    cert_field_len, dsa = _cert_field_len(cert_alg, cert_path)
    sig_len = _proof_container_len(proof_alg)

    req_cert = C.uds_verify_cert_request_bytes(cert_field_len, bidirectional)
    req_proof = C.uds_proof_request_bytes(sig_len)

    plan_cert = plan_transport(req_cert, profile, background_load)
    plan_chal = plan_transport(challenge_response_bytes, profile, background_load)
    plan_proof = plan_transport(req_proof, profile, background_load)
    plan_resp = plan_transport(proof_response_bytes, profile, background_load)

    feasible = plan_cert.fits_transport and plan_proof.fits_transport
    if cert_path == "cache_ref":
        ecu_cert = ecu.sha256_verify_ms
    else:
        ecu_cert = ecu.verify_ms(dsa, with_classical=True) + ecu.sha256_verify_ms
    ecu_proof = ecu.verify_ms(None if proof_alg == "classical" else proof_alg, with_classical=True)

    wire_ms = sum(p.wire_ms for p in (plan_cert, plan_chal, plan_proof, plan_resp))
    contention_ms = sum(p.with_background_ms for p in (plan_cert, plan_chal, plan_proof, plan_resp))
    end_to_end = contention_ms + ecu_cert + ecu_proof

    frames_total = plan_cert.frames_total + plan_chal.frames_total + plan_proof.frames_total + plan_resp.frames_total

    return ExchangeTiming(
        scenario=f"{cert_alg} cert ({cert_path}) + {proof_alg} proof",
        transport=profile.name,
        cert_alg=cert_alg,
        proof_alg=proof_alg,
        cert_path=cert_path,
        verify_cert_request_bytes=req_cert,
        proof_request_bytes=req_proof,
        frames_verify_cert=plan_cert.frames_total,
        frames_proof=plan_proof.frames_total,
        frames_total=frames_total,
        wire_ms=wire_ms,
        contention_ms=contention_ms,
        ecu_cert_verify_ms=ecu_cert,
        ecu_proof_verify_ms=ecu_proof,
        end_to_end_ms=end_to_end if feasible else float("inf"),
        feasible=feasible,
        stage_plans={
            "verify_cert_req": plan_cert,
            "challenge_resp": plan_chal,
            "proof_req": plan_proof,
            "proof_resp": plan_resp,
        },
    )


def artifact_frame_table() -> list[dict]:
    """Frame counts for individual PQC artifacts across all transports."""
    artifacts = [
        ("ECDSA P-256 certificate (classical)", C.classical_cert_bytes()),
        ("ML-DSA-44 public key", C.MLDSA_SIZES["ML-DSA-44"]["pk"]),
        ("ML-DSA-44 signature", C.MLDSA_SIZES["ML-DSA-44"]["sig"]),
        ("ML-DSA-65 public key", C.MLDSA_SIZES["ML-DSA-65"]["pk"]),
        ("ML-DSA-65 signature", C.MLDSA_SIZES["ML-DSA-65"]["sig"]),
        ("Hybrid cert ECDSA+ML-DSA-44", C.pqc_cert_bytes("ML-DSA-44")),
        ("Hybrid cert ECDSA+ML-DSA-65", C.pqc_cert_bytes("ML-DSA-65")),
        ("ML-KEM-512 ciphertext", C.MLKEM_SIZES["ML-KEM-512"]["ct"]),
        ("ML-KEM-512 public key", C.MLKEM_SIZES["ML-KEM-512"]["ek"]),
        ("ML-KEM-768 ciphertext", C.MLKEM_SIZES["ML-KEM-768"]["ct"]),
        ("ML-KEM-768 public key", C.MLKEM_SIZES["ML-KEM-768"]["ek"]),
        ("Hybrid PoO signature (ECDSA+ML-DSA-44)", C.hybrid_sig_bytes("ML-DSA-44")),
        ("Hybrid PoO signature (ECDSA+ML-DSA-65)", C.hybrid_sig_bytes("ML-DSA-65")),
    ]
    rows: list[dict] = []
    for name, size in artifacts:
        row = {"artifact": name, "bytes": size}
        for key in ("classic", "canfd2m", "canfd5m", "doip"):
            profile = C.BUS_PROFILES[key]
            plan = plan_transport(size, profile)
            row[f"{key}_frames"] = plan.frames_total if plan.fits_transport else None
            row[f"{key}_wire_ms"] = round(plan.wire_ms, 2) if plan.fits_transport else None
        rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# Verification queue / DoS model
# ---------------------------------------------------------------------------


@dataclass
class FloodResult:
    transport: str
    rate_limit: bool
    offered_requests: int
    serviced_requests: int
    attacker_service_ms: float
    legit_arrival_s: float
    legit_wait_ms: float
    legit_complete_ms: float
    p2_deadline_ms: float
    legit_within_deadline: bool
    queue_backlog_ms_at_legit: float


class CryptoQueue:
    """Single-server FIFO queue for ECU PQC verification (ms)."""

    def __init__(self) -> None:
        self.free_at_ms: float = 0.0
        self.serviced = 0

    def submit(self, arrival_ms: float, service_ms: float) -> tuple[float, float]:
        start = max(arrival_ms, self.free_at_ms)
        finish = start + service_ms
        self.free_at_ms = finish
        self.serviced += 1
        return start, finish

    @property
    def backlog_ms(self) -> float:
        return self.free_at_ms


def _attacker_cycle_ms(transport_key: str, ecu: C.EcuProfile, proof_alg: str = "ML-DSA-44") -> float:
    """Wire time of one attacker cycle: cache-ref 29 01 + challenge + 29 03 + response."""
    profile = C.BUS_PROFILES[transport_key]
    sig_len = C.hybrid_sig_bytes(proof_alg)
    t1 = plan_transport(C.uds_cache_ref_request_bytes(), profile).wire_ms
    t2 = plan_transport(5 + 32, profile).wire_ms
    t3 = plan_transport(C.uds_proof_request_bytes(sig_len), profile).wire_ms
    t4 = plan_transport(3, profile).wire_ms
    return t1 + t2 + t3 + t4


def simulate_verify_flood(
    transport_key: str = "doip",
    ecu: C.EcuProfile = C.AURIX_300MHZ,
    rate_limit: bool = False,
    duration_s: float = 10.0,
    legit_arrival_s: float = 2.0,
    proof_alg: str = "ML-DSA-44",
    window_s: float = 10.0,
    max_attempts: int = 5,
    p2_deadline_ms: float = 5000.0,
    background_load: float = 0.0,
) -> FloodResult:
    """Simulate an invalid-PQC-signature flood and a legitimate tester arriving at 2 s.

    The attacker holds a valid low-privilege certificate and signs each challenge with a
    *valid classical ECDSA leg* but a garbage ML-DSA leg, forcing the ECU to perform the
    expensive PQC verification (classical-first gate does not help here).
    """
    profile = C.BUS_PROFILES[transport_key]
    load = max(background_load, profile.default_background_load)
    sig_len = C.hybrid_sig_bytes(proof_alg)
    t1 = plan_transport(C.uds_cache_ref_request_bytes(), profile, load).with_background_ms
    t2 = plan_transport(5 + 32, profile, load).with_background_ms
    t3 = plan_transport(C.uds_proof_request_bytes(sig_len), profile, load).with_background_ms
    t4 = plan_transport(3, profile, load).with_background_ms
    cycle = t1 + t2 + t3 + t4
    service = ecu.verify_ms(proof_alg, with_classical=True)

    queue = CryptoQueue()
    offered = 0
    serviced = 0
    attacker_service_total = 0.0
    legit_wait = 0.0
    legit_complete = 0.0
    backlog_at_legit = 0.0
    # rate limiter state (per attacker certificate)
    window_start = 0.0
    window_count = 0

    t_ms = 0.0
    deadline_ms = duration_s * 1000.0
    legit_ms = legit_arrival_s * 1000.0
    legit_done = False
    while t_ms <= deadline_ms:
        offered += 1
        allowed = True
        if rate_limit:
            if t_ms - window_start >= window_s * 1000.0:
                window_start = t_ms
                window_count = 0
            if window_count >= max_attempts:
                allowed = False
            else:
                window_count += 1
        if allowed:
            start, finish = queue.submit(t_ms, service)
            serviced += 1
            attacker_service_total += finish - start
        # legitimate tester arrives at legit_ms: it is submitted once at that time
        if not legit_done and t_ms >= legit_ms:
            backlog_at_legit = queue.free_at_ms - t_ms
            start_l, finish_l = queue.submit(t_ms, service)
            legit_wait = start_l - t_ms
            legit_complete = finish_l
            legit_done = True
        t_ms += cycle
        if legit_done and t_ms > legit_complete and rate_limit:
            break

    return FloodResult(
        transport=profile.name,
        rate_limit=rate_limit,
        offered_requests=offered,
        serviced_requests=serviced,
        attacker_service_ms=attacker_service_total,
        legit_arrival_s=legit_arrival_s,
        legit_wait_ms=legit_wait,
        legit_complete_ms=legit_complete,
        p2_deadline_ms=p2_deadline_ms,
        legit_within_deadline=legit_complete <= p2_deadline_ms,
        queue_backlog_ms_at_legit=max(0.0, backlog_at_legit),
    )
