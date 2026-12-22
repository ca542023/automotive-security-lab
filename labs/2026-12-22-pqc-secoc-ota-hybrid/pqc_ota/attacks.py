"""Five reproducible PQC OTA & SecOC attack PoCs (vulnerable vs hardened)."""

from __future__ import annotations

import copy
import dataclasses

from .package import OemSigningKeys, sign_ota_package
from .secoc_kdc import establish_hybrid_secoc_pair
from .verifier import EcuOtaVerifier, VerifierPolicy


def _make_verifiers(keys: OemSigningKeys) -> tuple[EcuOtaVerifier, EcuOtaVerifier]:
    vuln = EcuOtaVerifier(
        ecu_id="TCU-01",
        ec_pub=keys.ec_pub,
        pq_pub=keys.pq_pub,
        current_version=10,
        current_epoch=1,
        policy=VerifierPolicy(
            require_mldsa=False,
            require_composite_binding=False,
            enforce_anti_rollback=False,
            ecdsa_precheck_fast_fail=False,
            max_requests_per_window=0,
        ),
    )
    hard = EcuOtaVerifier(
        ecu_id="TCU-01",
        ec_pub=keys.ec_pub,
        pq_pub=keys.pq_pub,
        current_version=10,
        current_epoch=1,
        policy=VerifierPolicy(
            require_mldsa=True,
            require_composite_binding=True,
            enforce_anti_rollback=True,
            ecdsa_precheck_fast_fail=True,
            max_requests_per_window=8,
            window_s=1.0,
        ),
    )
    return vuln, hard


def run_all_attacks() -> list[dict]:
    keys = OemSigningKeys.generate()
    results: list[dict] = []

    # A1: Classical-only downgrade (strip ML-DSA signature)
    vuln, hard = _make_verifiers(keys)
    pkg = sign_ota_package(keys, "TCU-01", 11, 1, b"firmware-v11-valid")
    stripped = dataclasses.replace(pkg, mldsa_sig=None)
    rv, rh = vuln.verify(stripped, now=1.0), hard.verify(stripped, now=1.0)
    results.append(
        {
            "id": "A1_DOWNGRADE_CLASSIC_ONLY",
            "vuln_accepted": rv.accepted,
            "vuln_reason": rv.reason,
            "hard_accepted": rh.accepted,
            "hard_reason": rh.reason,
            "events": hard.events,
        }
    )

    # A2: Anti-rollback violation (validly signed older firmware)
    vuln, hard = _make_verifiers(keys)
    old_pkg = sign_ota_package(keys, "TCU-01", 9, 1, b"firmware-v9-vuln", bind_composite=False)
    rv, rh = vuln.verify(old_pkg, now=2.0), hard.verify(old_pkg, now=2.0)
    results.append(
        {
            "id": "A2_ROLLBACK_VERSION",
            "vuln_accepted": rv.accepted,
            "vuln_reason": rv.reason,
            "hard_accepted": rh.accepted,
            "hard_reason": rh.reason,
            "events": hard.events,
        }
    )

    # A3: Cross-package signature swap (composite binding test)
    vuln, hard = _make_verifiers(keys)
    pkg_unbound_a = sign_ota_package(keys, "TCU-01", 12, 1, b"fw-A", bind_composite=False)
    pkg_unbound_b = sign_ota_package(keys, "TCU-01", 12, 1, b"fw-A", bind_composite=False)
    # Swap ECDSA sig from another valid signer run while keeping ML-DSA sig from A
    alt_keys = OemSigningKeys.generate()
    # Same OEM keys, tampered composite pairing: re-sign manifest with composite=False,
    # hard verifier expects composite binding so even intact unbound ML-DSA fails.
    swapped = copy.deepcopy(pkg_unbound_a)
    swapped.ecdsa_sig = pkg_unbound_b.ecdsa_sig  # distinct randomized ECDSA nonce!
    assert swapped.ecdsa_sig != pkg_unbound_a.ecdsa_sig
    rv, rh = vuln.verify(swapped, now=3.0), hard.verify(swapped, now=3.0)
    results.append(
        {
            "id": "A3_COMPOSITE_SIG_SWAP",
            "vuln_accepted": rv.accepted,
            "vuln_reason": rv.reason,
            "hard_accepted": rh.accepted,
            "hard_reason": rh.reason,
            "events": hard.events,
        }
    )
    del alt_keys

    # A4: SecOC freshness / epoch replay after hybrid key rotation
    kdc_e1, ecu_e1, _ = establish_hybrid_secoc_pair("TCU-01", epoch=1)
    f1 = kdc_e1.send(0x120, b"\x01\x02\x03\x04", freshness=5)
    ok_init, _ = ecu_e1.receive(f1, enforce_freshness=True)
    assert ok_init
    # Replay same frame on vulnerable (no freshness check) vs hardened
    rv_ok, rv_reason = ecu_e1.receive(f1, enforce_freshness=False)
    rh_ok, rh_reason = ecu_e1.receive(f1, enforce_freshness=True)
    results.append(
        {
            "id": "A4_SECOC_FRESHNESS_REPLAY",
            "vuln_accepted": rv_ok,
            "vuln_reason": rv_reason,
            "hard_accepted": rh_ok,
            "hard_reason": rh_reason,
            "events": [{"event": e["event"], "reason": rh_reason} for e in ecu_e1.events],
        }
    )

    # A5: HSM PQC verify DoS flood (20 forged manifests)
    vuln, hard = _make_verifiers(keys)
    bad_pkg = sign_ota_package(keys, "TCU-01", 15, 2, b"firmware-v15")
    bad_pkg = dataclasses.replace(bad_pkg, ecdsa_sig=b"\x30\x06\x02\x01\x01\x02\x01\x01")
    for i in range(20):
        vuln.verify(bad_pkg, now=10.0 + i * 0.01)
        hard.verify(bad_pkg, now=10.0 + i * 0.01)
    results.append(
        {
            "id": "A5_HSM_PQC_VERIFY_FLOOD",
            "vuln_mldsa_calls": vuln.mldsa_invocations,
            "hard_mldsa_calls": hard.mldsa_invocations,
            "vuln_accepted": False,
            "hard_accepted": False,
            "hard_reason": hard.events[-1]["reason"],
            "events": hard.events,
        }
    )

    return results
