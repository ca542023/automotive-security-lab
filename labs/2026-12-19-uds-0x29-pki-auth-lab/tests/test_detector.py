"""Detector tests: rule thresholds, attack traces, trace-file round trip, CLI."""

import io
import json
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import detect as detect_cli
from uds29.attacks import ATTACK_CASES, run_attack_case
from uds29.detector import Alert, DetectorConfig, detect_records, detect_trace
from uds29.ecu import VulnerabilityProfile
from uds29.lab_pki import build_lab_pki, make_ecu
from uds29.tester import APCEAuthenticationTester
from uds29.transport import ECU_TX_ID, TESTER_TX_ID, BusRecord, Clock, VirtualBus, save_trace

PKI = None


def setUpModule():
    global PKI
    PKI = build_lab_pki()


def rec(t: float, can_id: int, data: str | bytes) -> BusRecord:
    if isinstance(data, str):
        data = bytes.fromhex(data.replace(" ", ""))
    return BusRecord(t, can_id, bytes(data))


def rules(alerts: list[Alert]) -> list[str]:
    return [a.rule for a in alerts]


def _alert_keys(alerts: list[Alert]):
    # trace files store timestamps at millisecond precision, so compare content only
    return [(a.rule, a.severity, a.message, tuple(a.evidence)) for a in alerts]


class TestSyntheticRules(unittest.TestCase):
    def test_clean_trace_has_no_alerts(self):
        self.assertEqual(detect_records([]), [])

    def test_uds27_brute_force_fires_once(self):
        records = []
        for i in range(5):
            t = 100.0 + i * 2.0
            records += [
                rec(t, TESTER_TX_ID, "27 01"),
                rec(t, ECU_TX_ID, "67 01 11 22 33 44"),
                rec(t, TESTER_TX_ID, "27 02 00 00 00 00"),
                rec(t, ECU_TX_ID, "7F 27 35"),
            ]
        alerts = detect_records(records)
        self.assertEqual(rules(alerts), ["UDS27_BRUTE_FORCE"])
        self.assertEqual(alerts[0].severity, "HIGH")
        self.assertIn("7F 27 35", alerts[0].evidence[0])

    def test_uds27_below_threshold_no_alert(self):
        records = []
        for i in range(4):
            records += [rec(100.0 + i, TESTER_TX_ID, "27 02 00000000"), rec(100.0 + i, ECU_TX_ID, "7F 27 35")]
        self.assertEqual(detect_records(records), [])

    def test_uds27_seed_harvest(self):
        records = []
        for i in range(10):
            records += [
                rec(200.0 + i * 0.5, TESTER_TX_ID, "27 01"),
                rec(200.0 + i * 0.5, ECU_TX_ID, "67 01 AABBCCDD"),
            ]
        alerts = detect_records(records)
        self.assertEqual(rules(alerts), ["UDS27_SEED_HARVEST"])
        self.assertEqual(alerts[0].severity, "MEDIUM")

    def test_uds29_cert_failure_burst(self):
        records = [
            rec(300.0, ECU_TX_ID, "7F 29 52"),
            rec(301.0, ECU_TX_ID, "7F 29 50"),
            rec(302.0, ECU_TX_ID, "7F 29 51"),
        ]
        alerts = detect_records(records)
        self.assertEqual(rules(alerts), ["UDS29_CERT_FAILURE_BURST"])
        self.assertEqual(alerts[0].severity, "HIGH")

    def test_uds29_cert_failure_below_threshold(self):
        records = [rec(300.0, ECU_TX_ID, "7F 29 52"), rec(301.0, ECU_TX_ID, "7F 29 50")]
        self.assertEqual(detect_records(records), [])

    def test_uds29_pown_failure_burst(self):
        records = [rec(400.0, ECU_TX_ID, "7F 29 58"), rec(401.0, ECU_TX_ID, "7F 29 58")]
        alerts = detect_records(records)
        self.assertEqual(rules(alerts), ["UDS29_POWN_FAILURE_BURST"])

    def test_failures_outside_window_do_not_burst(self):
        records = [rec(t, ECU_TX_ID, "7F 29 58") for t in (10.0, 100.0, 200.0)]
        self.assertEqual(detect_records(records, DetectorConfig(pown_failure_threshold=2, window_s=60.0)), [])

    def test_nrc_from_other_service_ignored(self):
        records = [rec(1.0, ECU_TX_ID, "7F 22 31") for _ in range(10)]
        self.assertEqual(detect_records(records), [])


class TestAttackTraces(unittest.TestCase):
    def _trace_for(self, attack_id: str, profile: VulnerabilityProfile):
        clock = Clock()
        _result, bus = run_attack_case(PKI, attack_id, profile, clock)
        return bus.records

    def test_self_signed_attack_trace_raises_self_signed_alert(self):
        records = self._trace_for("self-signed", VulnerabilityProfile(skip_chain_of_trust=True))
        alerts = detect_records(records)
        self.assertEqual(rules(alerts), ["UDS29_SELF_SIGNED_CERT"])
        self.assertIn("0xE001", " ".join(alerts[0].evidence))

    def test_static_challenge_replay_trace_raises_reuse_and_replay_alerts(self):
        records = self._trace_for("nonce-replay", VulnerabilityProfile(static_challenge=True))
        alerts = detect_records(records)
        self.assertEqual(sorted(rules(alerts)), ["UDS29_CHALLENGE_REUSE", "UDS29_POWN_REPLAY"])

    def test_hardened_replay_does_not_flag_challenge_reuse(self):
        # On the hardened ECU the challenge is fresh, so only the replayed proof is flagged.
        records = self._trace_for("nonce-replay", VulnerabilityProfile.hardened())
        found = sorted(rules(detect_records(records)))
        self.assertIn("UDS29_POWN_REPLAY", found)
        self.assertNotIn("UDS29_CHALLENGE_REUSE", found)

    def test_legitimate_bidirectional_session_has_no_alerts(self):
        clock = Clock()
        ecu = make_ecu(PKI, now=clock)
        bus = VirtualBus(ecu, clock)
        tester = APCEAuthenticationTester(bus, PKI.oem_tester, trust_store_for_ecu=PKI.fresh_trust_store())
        self.assertTrue(tester.authenticate(bidirectional=True).authenticated)
        self.assertEqual(detect_records(bus.records), [])

    def test_attack_suite_trace_windows_are_independent(self):
        base = time.time()
        records = []
        for idx, case in enumerate(ATTACK_CASES):
            clock = Clock(base + idx * 300.0)
            _result, bus = run_attack_case(PKI, case.attack_id, case.vulnerable_profile, clock)
            records.extend(bus.records)
        found = set(rules(detect_records(records)))
        # self-signed cert and the replay pair are the trace-visible attacks
        self.assertIn("UDS29_SELF_SIGNED_CERT", found)
        self.assertIn("UDS29_CHALLENGE_REUSE", found)
        self.assertIn("UDS29_POWN_REPLAY", found)
        self.assertNotIn("UDS27_BRUTE_FORCE", found)


class TestTraceIoAndCli(unittest.TestCase):
    def _self_signed_trace(self) -> list[BusRecord]:
        clock = Clock()
        _result, bus = run_attack_case(PKI, "self-signed", VulnerabilityProfile(skip_chain_of_trust=True), clock)
        return bus.records

    def test_trace_save_load_roundtrip(self):
        records = self._self_signed_trace()
        with tempfile.TemporaryDirectory() as tmp:
            path = save_trace(records, Path(tmp) / "trace.log")
            loaded = list(records_from_path(path))
            self.assertEqual([r.data for r in loaded], [r.data for r in records])
            self.assertEqual(_alert_keys(detect_trace(path)), _alert_keys(detect_records(records)))
            self.assertEqual(rules(detect_trace(path)), ["UDS29_SELF_SIGNED_CERT"])

    def test_cli_json_output(self):
        records = self._self_signed_trace()
        with tempfile.TemporaryDirectory() as tmp:
            path = save_trace(records, Path(tmp) / "trace.log")
            out = io.StringIO()
            with redirect_stdout(out):
                rc = detect_cli.main([str(path), "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload[0]["rule"], "UDS29_SELF_SIGNED_CERT")
            self.assertEqual(payload[0]["severity"], "HIGH")

    def test_cli_fail_on_high(self):
        records = self._self_signed_trace()
        with tempfile.TemporaryDirectory() as tmp:
            path = save_trace(records, Path(tmp) / "trace.log")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(detect_cli.main([str(path), "--fail-on-high"]), 1)
            clean = Path(tmp) / "clean.log"
            save_trace([], clean)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(detect_cli.main([str(clean), "--fail-on-high"]), 0)


def records_from_path(path):
    from uds29.transport import load_trace

    return load_trace(path)


if __name__ == "__main__":
    unittest.main()
