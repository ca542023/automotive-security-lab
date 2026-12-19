#!/usr/bin/env python3
"""End-to-end demo for the UDS 0x29 APCE lab.

    python3 run_lab.py                 # everything
    python3 run_lab.py --scenario happy
    python3 run_lab.py --scenario attacks --verbose
    python3 run_lab.py --scenario detect

Everything runs offline in-process over uds29.transport.VirtualBus.
"""

from __future__ import annotations

import argparse
import tempfile
import time
from dataclasses import fields
from pathlib import Path

from uds29 import codec
from uds29.attacks import (
    ATTACK_CASES,
    AttackResult,
    attack_expired_certificate_reuse,
    attack_forged_proof_of_ownership,
    run_attack_case,
    run_hardened_counterpart,
)
from uds29.detector import DetectorConfig, detect_records
from uds29.ecu import VulnerabilityProfile
from uds29.lab_pki import LabPKI, build_lab_pki, make_ecu
from uds29.legacy_0x27 import LegacySeedKeyECU
from uds29.tester import APCEAuthenticationTester
from uds29.transport import Clock, VirtualBus, load_trace, save_trace


def _hr(title: str) -> None:
    print()
    print("=" * 78)
    print(title)
    print("=" * 78)


def _hex(resp: bytes | None, limit: int = 20) -> str:
    if resp is None:
        return "no response"
    if len(resp) > limit:
        return resp[:limit].hex(" ").upper() + f" … ({len(resp)}B)"
    return resp.hex(" ").upper()


def _profile_label(profile: VulnerabilityProfile) -> str:
    flags = [f.name for f in fields(profile) if getattr(profile, f.name)]
    return ", ".join(flags) if flags else "hardened (no flaws)"


# ---------------------------------------------------------------------------
# 1. Certificate overview
# ---------------------------------------------------------------------------


def scenario_certs(pki: LabPKI) -> None:
    _hr("1. Lab PKI — tester certificates pinned under 'AutoSecLab Diagnostic CA 1'")
    now = pki.now
    revoked = {r.serial_number for r in pki.diag_crl}
    rows = [
        ("OEM Engineering Tester 01  (valid)", pki.oem_tester),
        ("Dealer Diagnostic Tool 07   (valid)", pki.dealer_tester),
        ("Supplier Test Bench 42      (valid)", pki.supplier_tester),
        ("Archived Engineering Laptop (EXPIRED)", pki.expired_tester),
        ("Field Service Laptop 09     (REVOKED)", pki.revoked_tester),
    ]
    print(f"{'certificate':<42} {'role':<14} {'notAfter':<12} status")
    print("-" * 78)
    for label, bundle in rows:
        cert = bundle.certificate
        if cert.not_valid_after_utc < now:
            status = "expired"
        elif cert.serial_number in revoked:
            status = "revoked (CRL)"
        else:
            status = "valid"
        print(
            f"{label:<42} {(bundle.role.value if bundle.role else '-'):<14} "
            f"{cert.not_valid_after_utc.date().isoformat():<12} {status}"
        )
    print(f"\nECU identity certificate: {pki.ecu_identity.certificate.subject.rfc4514_string()} "
          f"(EKU uds29EcuAuth, used only for bidirectional APCE)")


# ---------------------------------------------------------------------------
# 2. Happy path + access control
# ---------------------------------------------------------------------------


def scenario_happy(pki: LabPKI) -> VirtualBus:
    _hr("2. Happy path — UDS 0x29 APCE unidirectional / bidirectional + access control")
    clock = Clock()
    ecu = make_ecu(pki, now=clock)
    bus = VirtualBus(ecu, clock)

    def req(label: str, payload: bytes) -> bytes | None:
        resp = bus.request(payload)
        print(f"  {label:<52} -> {_hex(resp)}")
        return resp

    print("-- unauthenticated tester: only read access ----")
    req("0x22 ReadDataByIdentifier 0xF190 (VIN)", codec.read_did(0xF190))
    req("0x2E WriteDataByIdentifier 0xC000", codec.write_did(0xC000, b"x"))
    req("0x34 RequestDownload", codec.request_download())

    print("\n-- unidirectional APCE: Dealer Diagnostic Tool 07 (DEALER_TECH) ----")
    dealer = APCEAuthenticationTester(bus, pki.dealer_tester, trust_store_for_ecu=pki.fresh_trust_store())
    outcome = dealer.authenticate(bidirectional=False)
    for label, detail in outcome.steps:
        print(f"    {label:<62} {detail}")
    print(f"    => {outcome.describe()}  | ECU.role = {ecu.role.value}")

    req("0x2E WriteDataByIdentifier 0xC000 (needs SUPPLIER_TEST+)", codec.write_did(0xC000, b"dealer"))
    req("0x10 0x02 programmingSession (DEALER_TECH ok, resets auth)", codec.session_control(0x02))
    print(f"    after session change: ECU.role = {ecu.role.value}")
    req("0x29 0x00 deAuthenticate (not authenticated now)", codec.deauthenticate())

    print("\n-- back to default session, then bidirectional APCE: OEM Tester ----")
    req("0x10 0x01 defaultSession", codec.session_control(0x01))
    oem = APCEAuthenticationTester(bus, pki.oem_tester, trust_store_for_ecu=pki.fresh_trust_store())
    outcome = oem.authenticate(bidirectional=True)
    for label, detail in outcome.steps:
        print(f"    {label:<62} {detail}")
    print(f"    => {outcome.describe()}  | ECU.role = {ecu.role.value}")
    print("       (bidirectional: the tester also verified the ECU's certificate and PoO signature)")

    req("0x2E WriteDataByIdentifier 0xC000 (SUPPLIER_TEST+ now ok)", codec.write_did(0xC000, b"OEM-CALIBRATION-V2"))
    req("0x34 RequestDownload (OEM_ENGINEER ok)", codec.request_download())
    req("0x29 0x00 deAuthenticate", codec.deauthenticate())
    print(f"    after deAuthenticate: ECU.role = {ecu.role.value}")
    return bus


# ---------------------------------------------------------------------------
# 3. Attack suite: vulnerable profile vs hardened ECU
# ---------------------------------------------------------------------------


def scenario_attacks(pki: LabPKI, *, verbose: bool = False) -> list[tuple[str, AttackResult, AttackResult]]:
    _hr("3. Attack PoCs — intentionally vulnerable ECU profile vs hardened ECU")
    base = time.time()
    results = []
    header = f"{'attack':<18} {'vulnerable profile':<32} {'vulnerable ECU':<26} {'hardened ECU'}"
    print(header)
    print("-" * len(header))
    for idx, case in enumerate(ATTACK_CASES):
        attack_id = case.attack_id
        clock = Clock(base + idx * 1.0)
        v_result, _v_bus = run_attack_case(pki, attack_id, case.vulnerable_profile, clock)
        h_result = run_hardened_counterpart(pki, attack_id, clock)
        results.append((attack_id, v_result, h_result))

        v_text = "SUCCEEDS" if v_result.succeeded else "blocked"
        h_text = "blocked" if not h_result.succeeded else "SUCCEEDS?!"
        if h_result.nrc is not None:
            h_text = f"blocked NRC 0x{h_result.nrc:02X}"
        profile_text = "legacy 0x27 ECU" if attack_id == "legacy-0x27" else _profile_label(case.vulnerable_profile)
        print(f"{attack_id:<18} {profile_text:<32} {v_text:<26} {h_text}")
        if verbose:
            print(f"    [{case.name}]")
            print(f"    vulnerable: {v_result.summary}")
            for step in v_result.steps:
                print(f"        · {step}")
            print(f"    hardened:   {h_result.summary}")
            for step in h_result.steps:
                print(f"        · {step}")
    ok = sum(1 for _, v, h in results if v.succeeded and not h.succeeded)
    print(f"\n{ok}/{len(results)} attacks succeed against the vulnerable profile and are blocked by the hardened ECU.")
    return results


# ---------------------------------------------------------------------------
# 4. Detection over the generated traces
# ---------------------------------------------------------------------------


def scenario_detect(pki: LabPKI) -> list:
    _hr("4. Detection — rule-based UDS IDS over the generated bus traces")
    base = time.time()
    records = []

    # (a) each vulnerable-profile attack, in its own time window
    for idx, case in enumerate(ATTACK_CASES):
        clock = Clock(base + idx * 300.0)
        _result, bus = run_attack_case(pki, case.attack_id, case.vulnerable_profile, clock)
        records.extend(bus.records)

    # (b) noisy retries against the hardened ECU
    clock = Clock(base + 300.0 * len(ATTACK_CASES) + 100.0)
    ecu = make_ecu(pki, now=clock, max_attempts=10)
    bus = VirtualBus(ecu, clock)
    for _ in range(3):
        attack_expired_certificate_reuse(bus, pki.expired_tester)
    for _ in range(2):
        attack_forged_proof_of_ownership(bus, pki.oem_tester.public_only())
    records.extend(bus.records)

    # (c) 0x27 brute force + seed harvesting against the legacy ECU
    clock = Clock(base + 300.0 * len(ATTACK_CASES) + 400.0)
    legacy = LegacySeedKeyECU(now=clock, max_attempts=1000)
    lbus = VirtualBus(legacy, clock)
    for _ in range(10):
        lbus.request(codec.security_access_request_seed(0x01))
        lbus.request(codec.security_access_send_key(0x01, b"\xDE\xAD\xBE\xEF"))
    records.extend(lbus.records)

    records.sort(key=lambda r: (r.time, r.can_id))

    with tempfile.TemporaryDirectory() as tmp:
        trace_path = save_trace(records, Path(tmp) / "demo_trace.log")
        reloaded = load_trace(trace_path)
        alerts = detect_records(reloaded, DetectorConfig())

    print(f"trace: {len(records)} UDS messages -> {len(alerts)} alert(s)\n")
    for alert in alerts:
        print("  " + alert.format())
    return alerts


# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="UDS 0x29 APCE lab demo (offline simulation)")
    parser.add_argument("--scenario", choices=["all", "certs", "happy", "attacks", "detect"], default="all")
    parser.add_argument("--verbose", "-v", action="store_true", help="print every attack step")
    args = parser.parse_args(argv)

    pki = build_lab_pki()
    print("uds29 lab — ISO 14229-1 Service 0x29 Authentication (APCE) · offline simulator")
    print(f"lab PKI generated at {pki.now.isoformat(timespec='seconds')}")

    if args.scenario in ("all", "certs"):
        scenario_certs(pki)
    if args.scenario in ("all", "happy"):
        scenario_happy(pki)
    if args.scenario in ("all", "attacks"):
        scenario_attacks(pki, verbose=args.verbose)
    if args.scenario in ("all", "detect"):
        scenario_detect(pki)

    print("\nDone. Run the unit tests with:  python3 -m unittest discover -s tests -v")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
