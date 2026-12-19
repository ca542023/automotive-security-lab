#!/usr/bin/env python3
"""End-to-end demo for the Post-Quantum Hybrid UDS 0x29 lab.

    python3 run_lab.py                    # all sections
    python3 run_lab.py --scenario sizes   # PQC artifact sizes vs bus frames
    python3 run_lab.py --scenario bench   # UDS 0x29 hybrid auth timing matrix
    python3 run_lab.py --scenario happy   # real hybrid cert / PoO / KEM exchange
    python3 run_lab.py --scenario attacks # 6 PoCs: vulnerable vs hardened ECU
    python3 run_lab.py --scenario detect  # UDS PQC IDS alerts

Everything is offline and in-process. No vehicle, ECU or adapter is touched.
"""

from __future__ import annotations

import argparse
import time

from pqcuds import constants as C
from pqcuds.attacks import run_all_attacks
from pqcuds.crypto import (
    HybridKemServer,
    LabPQC,
    benchmark_host_crypto,
    hybrid_kem_client_init,
    hybrid_kem_server_finish,
)
from pqcuds.detector import PqcIdsDetector
from pqcuds.pki import CertificateCache
from pqcuds.protocol import HARDENED, PqcUds29Ecu, Trace, authenticate_tester
from pqcuds.sim import artifact_frame_table, simulate_uds29_exchange


def hr(title: str) -> None:
    print()
    print("=" * 84)
    print(title)
    print("=" * 84)


def print_sizes() -> None:
    hr("1. PQC artifact sizes vs transport (FIPS 203/204 sizes; lab certificate model)")
    header = f"{'artifact':42s} {'bytes':>6s} | {'Classic CAN':>12s} {'CAN-FD 2M':>12s} {'CAN-FD 5M':>12s} {'DoIP':>8s}"
    print(header)
    print("-" * len(header))
    for r in artifact_frame_table():
        def cell(prefix: str, width: int = 12) -> str:
            if r[f"{prefix}_frames"] is None:
                return f"{'OVER':>{width}s}"
            return f"{str(r[f'{prefix}_frames']) + 'f ' + str(r[f'{prefix}_wire_ms']) + 'ms':>{width}s}"
        print(f"{r['artifact']:42s} {r['bytes']:6d} | {cell('classic')} {cell('canfd2m')} {cell('canfd5m')} {str(r['doip_frames']) + 'f':>8s}")

    print("\nNotes:")
    print("  * Frames include the ISO-TP flow-control frame (FC) where applicable.")
    print("  * Hybrid ECDSA+ML-DSA-44 certificate = 4,169 B (model) > 4,095 B Classic CAN ISO-TP limit.")
    print("  * ML-DSA-44 signature = 2,420 B → 347 classic CAN frames (346 data + FC) / 40 CAN-FD frames (39 + FC).")
    print("  * ML-KEM-512 is size-modelled from FIPS 203 (cryptography 50 exposes ML-KEM-768/1024 only).")


def print_bench() -> None:
    hr("2. UDS 0x29 hybrid authentication timing (ECU: AURIX-class 300 MHz model, 30% bus load)")
    print(f"{'transport':9s} {'cert / path':22s} {'cert req':>9s} {'proof req':>9s} {'frames':>7s} "
          f"{'wire':>8s} {'+load':>8s} {'ECU':>7s} {'e2e':>9s}")
    print("-" * 100)
    for t in ("classic", "canfd2m", "canfd5m", "doip"):
        for alg, path in (
            ("classical", "full_cert"),
            ("ML-DSA-44", "full_cert"),
            ("ML-DSA-65", "full_cert"),
            ("ML-DSA-44", "cache_ref"),
        ):
            e = simulate_uds29_exchange(t, alg, cert_path=path)
            label = f"{alg} / {path}"
            req_cert = str(e.verify_cert_request_bytes) + "B"
            req_proof = str(e.proof_request_bytes) + "B"
            if not e.feasible:
                print(f"{t:9s} {label:22s} {req_cert:>9s} {req_proof:>9s} {'-':>7s} "
                      f"{'INFEASIBLE (ISO-TP 4095 B limit)':>44s}")
                continue
            ecu_ms = e.ecu_cert_verify_ms + e.ecu_proof_verify_ms
            print(f"{t:9s} {label:22s} {req_cert:>9s} {req_proof:>9s} {e.frames_total:7d} "
                  f"{e.wire_ms:7.2f}ms {e.contention_ms:7.2f}ms {ecu_ms:6.1f}ms {e.end_to_end_ms:8.2f}ms")

    print("\nDerived:")
    full = simulate_uds29_exchange("canfd2m", "ML-DSA-44")
    cached = simulate_uds29_exchange("canfd2m", "ML-DSA-44", cert_path="cache_ref")
    classic = simulate_uds29_exchange("canfd2m", "classical")
    print(f"  * CAN-FD 2M hybrid ML-DSA-44 full cert: {full.end_to_end_ms:.1f} ms vs cached ref: "
          f"{cached.end_to_end_ms:.1f} ms ({(1 - cached.end_to_end_ms / full.end_to_end_ms) * 100:.0f}% saved) "
          f"vs classical: {classic.end_to_end_ms:.1f} ms")
    print(f"  * Cache reference replaces a {C.pqc_cert_bytes('ML-DSA-44')} B hybrid certificate with "
          f"{C.CACHE_REF_BYTES} B ({full.frames_verify_cert} → {cached.frames_verify_cert} frames).")


def print_happy() -> None:
    hr("3. Real hybrid cryptography: certificate, proof-of-ownership, KEM (cryptography / OpenSSL)")
    lab = LabPQC()
    for dsa in ("ML-DSA-44", "ML-DSA-65"):
        ident = lab.issue_identity(f"Happy Tester {dsa}", role="OEM_ENGINEER", dsa=dsa)
        ecu = PqcUds29Ecu(lab, HARDENED)
        trace = Trace()
        t0 = time.perf_counter()
        res = authenticate_tester(ecu, ident, trace)
        dt = (time.perf_counter() - t0) * 1000
        print(f"  [{dsa}] authenticated={res['authenticated']} role={res['role']} "
              f"cert_req={res['request_cert_bytes']}B proof_req={res['request_proof_bytes']}B "
              f"host_total={dt:.2f}ms")
        print(f"      real DER cert={len(ident.cert.der)}B, ML-DSA sig={len(ident.cert.pqc_sig)}B, "
              f"hybrid cert container={len(ident.cert.to_bytes())}B")

    ident = lab.issue_identity("Cached Tester", role="DEALER_TECH", dsa="ML-DSA-44")
    cache = CertificateCache(revocation_epoch=1)
    cache.provision(ident.cert)
    ecu = PqcUds29Ecu(lab, HARDENED, cache=cache)
    trace = Trace()
    t0 = time.perf_counter()
    res = authenticate_tester(ecu, ident, trace, use_cache_ref=True)
    print(f"  [cache_ref] authenticated={res['authenticated']} role={res['role']} "
          f"cert_req={res['request_cert_bytes']}B proof_req={res['request_proof_bytes']}B "
          f"host_total={(time.perf_counter() - t0) * 1000:.2f}ms")

    server = HybridKemServer.generate()
    msg = hybrid_kem_client_init(server.public_material())
    key = hybrid_kem_server_finish(server, msg)
    print(f"  [hybrid KEM] ECDH P-256 + ML-KEM-768 + HKDF-SHA256: session keys match={key == msg.session_key} "
          f"({len(key)} B), client message={len(msg.to_bytes())} B")

    print("\n  Host CPU micro-benchmark (ms, this machine):")
    bench = benchmark_host_crypto()
    for k, v in bench.items():
        print(f"    {k:24s} {v:7.3f}")


def print_attacks() -> list:
    hr("4. Attack PoCs — vulnerable ECU profile vs hardened ECU")
    lab = LabPQC()
    results = run_all_attacks(lab)
    for i, r in enumerate(results, 1):
        print(f"\n[{i}] {r.title}  ({r.attack})")
        print(f"    {r.description}")
        v, h = r.vulnerable, r.hardened
        if r.attack == "pqc-verify-flood":
            print(f"    vulnerable (no rate limit): legit waits {v['legit_wait_ms']} ms → "
                  f"within P2 ({v['p2_deadline_ms']:.0f} ms)={v['legit_within_deadline']} "
                  f"(attacker serviced {v['attacker_serviced_requests']})")
            print(f"    hardened   (rate limit)   : legit waits {h['legit_wait_ms']} ms → "
                  f"within P2={h['legit_within_deadline']} "
                  f"(attacker serviced {h['attacker_serviced_requests']})")
        else:
            print(f"    vulnerable: attack_succeeded={r.succeeded_vulnerable} "
                  f"role={v.get('role')} nrc={v.get('nrc')} algo={v.get('session_algo')}")
            print(f"    hardened  : attack_succeeded={h.get('attack_succeeded')} "
                  f"stage={h.get('stage')} nrc={h.get('nrc')} "
                  f"({_nrc_name(h.get('nrc'))})")
        print(f"    note: {r.notes}")
    return results


def _nrc_name(nrc: int | None) -> str:
    names = {
        C.NRC_INCORRECT_MESSAGE_LENGTH: "incorrectMessageLengthOrInvalidFormat",
        C.NRC_CERT_INVALID_CHAIN_OF_TRUST: "invalidChainOfTrust",
        C.NRC_CERT_INVALID_CONTENT: "invalidContent",
        C.NRC_CERT_INVALID_CERTIFICATE: "invalidCertificate",
        C.NRC_OWNERSHIP_VERIFICATION_FAILED: "ownershipVerificationFailed",
        C.NRC_EXCEED_NUMBER_OF_ATTEMPTS: "exceedNumberOfAttempts",
    }
    return names.get(nrc, "ok" if nrc is None else f"0x{nrc:02X}")


def print_detect(results: list) -> None:
    hr("5. UDS PQC IDS — alerts on vulnerable vs hardened traces")
    det = PqcIdsDetector()
    for r in results:
        va = det.analyze(r.vulnerable_trace)
        ha = det.analyze(r.hardened_trace)
        print(f"\n  [{r.attack}]")
        print(f"    vulnerable trace alerts ({len(va)}): " + ", ".join(f"{a.rule}@{a.t:.2f}s" for a in va))
        print(f"    hardened   trace alerts ({len(ha)}): " + ", ".join(f"{a.rule}@{a.t:.2f}s" for a in ha))
        for a in va[:3]:
            print(f"      - {a.rule} [{a.severity}] {a.detail}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", choices=["all", "sizes", "bench", "happy", "attacks", "detect"], default="all")
    args = ap.parse_args()
    scenarios = ["sizes", "bench", "happy", "attacks", "detect"] if args.scenario == "all" else [args.scenario]
    results = None
    for s in scenarios:
        if s == "sizes":
            print_sizes()
        elif s == "bench":
            print_bench()
        elif s == "happy":
            print_happy()
        elif s == "attacks":
            results = print_attacks()
        elif s == "detect":
            if results is None:
                results = run_all_attacks(LabPQC())
            print_detect(results)


if __name__ == "__main__":
    main()
