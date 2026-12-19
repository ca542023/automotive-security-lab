import unittest

from pqcuds import constants as C
from pqcuds.crypto import LabPQC
from pqcuds.detector import DetectorConfig, PqcIdsDetector, detect
from pqcuds.protocol import HARDENED, PqcUds29Ecu, Trace, authenticate_tester


def ev(t, event, src="ecu", **data):
    d = {"t": t, "src": src, "event": event}
    d.update(data)
    return d


class TestDetectorRules(unittest.TestCase):
    def setUp(self):
        self.det = PqcIdsDetector()

    def test_rules_registry_has_10(self):
        self.assertEqual(len(PqcIdsDetector.RULES), 10)

    def test_empty_trace_no_alerts(self):
        self.assertEqual(self.det.analyze([]), [])

    def test_clean_happy_path_no_alerts(self):
        lab = LabPQC()
        ident = lab.issue_identity("Clean", role="OEM_ENGINEER", dsa="ML-DSA-44")
        ecu = PqcUds29Ecu(lab, HARDENED)
        trace = Trace()
        res = authenticate_tester(ecu, ident, trace)
        self.assertTrue(res["authenticated"])
        alerts = self.det.analyze(trace)
        self.assertEqual(alerts, [])

    def test_downgrade_attempt_from_classical_event(self):
        events = [
            ev(0.0, "uds29.config", advertises_hybrid=True, algs=[0x44, 0x65]),
            ev(1.0, "uds29.classical_under_hybrid_policy", cert_id="aabbccdd", role="OEM_ENGINEER",
               reason="classical-only certificate while hybrid is required"),
        ]
        alerts = self.det.analyze(events)
        self.assertEqual([a.rule for a in alerts], ["PQC_DOWNGRADE_ATTEMPT"])
        self.assertEqual(alerts[0].severity, "high")

    def test_downgrade_attempt_from_verify_cert_event(self):
        events = [
            ev(0.0, "uds29.config", advertises_hybrid=True),
            ev(0.5, "uds29.verify_cert", hybrid=False, cert_id="aabbccdd", role="DEALER_TECH", dsa=None),
        ]
        alerts = self.det.analyze(events)
        self.assertEqual([a.rule for a in alerts], ["PQC_DOWNGRADE_ATTEMPT"])

    def test_downgrade_not_flagged_without_hybrid_advert(self):
        events = [
            ev(0.0, "uds29.config", advertises_hybrid=False),
            ev(0.5, "uds29.verify_cert", hybrid=False, cert_id="aabbccdd", role="DEALER_TECH", dsa=None),
        ]
        self.assertEqual(self.det.analyze(events), [])

    def test_downgrade_dedupes_same_cert(self):
        events = [
            ev(0.0, "uds29.config", advertises_hybrid=True),
            ev(0.5, "uds29.classical_under_hybrid_policy", cert_id="aa", role="OEM_ENGINEER"),
            ev(0.5, "uds29.verify_cert", hybrid=False, cert_id="aa", role="OEM_ENGINEER", dsa=None),
        ]
        alerts = self.det.analyze(events)
        self.assertEqual([a.rule for a in alerts], ["PQC_DOWNGRADE_ATTEMPT"])

    def test_negotiation_stripped(self):
        events = [
            ev(0.0, "mitm.config_rewritten", src="mitm",
               original_algs=[0x44, 0x65], rewritten_algs=[0x00]),
        ]
        alerts = self.det.analyze(events)
        self.assertEqual([a.rule for a in alerts], ["PQC_NEGOTIATION_STRIPPED"])

    def test_classical_auth_alert(self):
        events = [ev(1.0, "uds29.authenticated", role="OEM_ENGINEER", algo=C.PQC_ALG_CLASSICAL)]
        alerts = self.det.analyze(events)
        self.assertEqual([a.rule for a in alerts], ["UDS29_CLASSICAL_AUTH"])

    def test_hybrid_auth_no_classical_alert(self):
        events = [ev(1.0, "uds29.authenticated", role="OEM_ENGINEER", algo="ML-DSA-44")]
        self.assertEqual(self.det.analyze(events), [])

    def test_isotp_overflow_alert(self):
        events = [ev(0.2, "transport.rx_overflow", src="transport", declared=4208, buffer=2048,
                     blocked=True, transport="CAN-FD 2M")]
        alerts = self.det.analyze(events)
        self.assertEqual([a.rule for a in alerts], ["ISOTP_OVERFLOW_ATTEMPT"])
        self.assertTrue(alerts[0].evidence["blocked"])

    def test_tlv_length_mismatch_alert(self):
        events = [ev(0.2, "uds29.tlv_length_mismatch", declared_field_len=4206,
                     available_field_len=4090, request_len=4095)]
        alerts = self.det.analyze(events)
        self.assertEqual([a.rule for a in alerts], ["ISOTP_LENGTH_MISMATCH"])

    def test_isotp_truncated_alert(self):
        events = [ev(0.2, "transport.isotp.truncated", src="transport",
                     original_bytes=4212, sent_bytes=4095, iso_tp_limit=4095)]
        alerts = self.det.analyze(events)
        self.assertEqual([a.rule for a in alerts], ["ISOTP_LENGTH_MISMATCH"])

    def test_truncated_pqc_fallback_alert(self):
        events = [ev(0.5, "uds29.truncated_pqc_fallback", role="OEM_ENGINEER", der_len=457,
                     original_reason="pqc sig length mismatch")]
        alerts = self.det.analyze(events)
        self.assertEqual([a.rule for a in alerts], ["UDS29_TRUNCATED_PQC_FIELD"])

    def test_flood_threshold(self):
        events = [ev(0.1 * i, "uds29.poo_failure", verify_cost="full", algo="ML-DSA-44")
                  for i in range(5)]
        rules = [a.rule for a in self.det.analyze(events)]
        self.assertIn("UDS29_PQC_VERIFY_FLOOD", rules)
        self.assertIn("UDS29_PQC_FAILURE_BURST", rules)

    def test_flood_below_threshold(self):
        events = [ev(0.1 * i, "uds29.poo_failure", verify_cost="full", algo="ML-DSA-44")
                  for i in range(4)]
        rules = [a.rule for a in self.det.analyze(events)]
        self.assertNotIn("UDS29_PQC_VERIFY_FLOOD", rules)
        self.assertIn("UDS29_PQC_FAILURE_BURST", rules)

    def test_classical_only_gate_failures_do_not_trigger_full_flood(self):
        # failures where verify_cost == classical_only are cheap and not counted as PQC flood
        events = [ev(0.1 * i, "uds29.poo_failure", verify_cost="classical_only", algo="ML-DSA-44")
                  for i in range(8)]
        rules = [a.rule for a in self.det.analyze(events)]
        self.assertNotIn("UDS29_PQC_VERIFY_FLOOD", rules)
        self.assertIn("UDS29_PQC_FAILURE_BURST", rules)

    def test_flood_outside_window_does_not_fire(self):
        events = [ev(20.0 * i, "uds29.poo_failure", verify_cost="full", algo="ML-DSA-44")
                  for i in range(5)]
        rules = [a.rule for a in self.det.analyze(events)]
        self.assertNotIn("UDS29_PQC_VERIFY_FLOOD", rules)

    def test_cache_hash_mismatch_alert(self):
        events = [ev(0.3, "uds29.cache_hash_mismatch", cert_id="deadbeef",
                     presented_hash_prefix="0011223344556677", cached_hash_prefix="8899aabbccddeeff")]
        alerts = self.det.analyze(events)
        self.assertEqual([a.rule for a in alerts], ["UDS29_CERT_CACHE_HASH_MISMATCH"])

    def test_cache_hash_mismatch_dedupe(self):
        events = [
            ev(0.3, "uds29.cache_hash_mismatch", cert_id="deadbeef"),
            ev(0.4, "uds29.cache_hash_mismatch", cert_id="deadbeef"),
        ]
        self.assertEqual(len(self.det.analyze(events)), 1)

    def test_stale_cache_event(self):
        events = [ev(0.3, "uds29.cache_stale_epoch", cert_id="deadbeef", entry_epoch=1, current_epoch=2)]
        alerts = self.det.analyze(events)
        self.assertEqual([a.rule for a in alerts], ["UDS29_STALE_CACHE_USE"])

    def test_stale_cache_from_accepted_cache_ref(self):
        events = [ev(0.3, "uds29.cache_ref", cert_id="deadbeef", ok=True, reason="ok",
                     entry_epoch=1, current_epoch=2)]
        alerts = self.det.analyze(events)
        self.assertEqual([a.rule for a in alerts], ["UDS29_STALE_CACHE_USE"])

    def test_fresh_cache_ref_no_alert(self):
        events = [ev(0.3, "uds29.cache_ref", cert_id="deadbeef", ok=True, reason="ok",
                     entry_epoch=2, current_epoch=2)]
        self.assertEqual(self.det.analyze(events), [])

    def test_detector_config_thresholds(self):
        det = PqcIdsDetector(DetectorConfig(flood_full_verify_threshold=2, failure_burst_threshold=2,
                                            window_s=1.0))
        events = [ev(0.1, "uds29.poo_failure", verify_cost="full", algo="ML-DSA-44"),
                  ev(0.2, "uds29.poo_failure", verify_cost="full", algo="ML-DSA-44")]
        rules = [a.rule for a in det.analyze(events)]
        self.assertIn("UDS29_PQC_VERIFY_FLOOD", rules)

    def test_detect_function_and_to_dict(self):
        alerts = detect([ev(0.3, "uds29.cache_stale_epoch", cert_id="x", entry_epoch=1, current_epoch=2)])
        self.assertEqual(len(alerts), 1)
        d = alerts[0].to_dict()
        self.assertEqual(d["rule"], "UDS29_STALE_CACHE_USE")
        self.assertIn("evidence", d)

    def test_accepts_trace_object(self):
        lab = LabPQC()
        ident = lab.issue_identity("Legacy", role="OEM_ENGINEER", dsa=None)
        ecu = PqcUds29Ecu(lab, HARDENED)
        trace = Trace()
        ecu.bind_trace(trace)
        ecu.handle_configuration()
        authenticate_tester(ecu, ident, trace)
        alerts = self.det.analyze(trace)
        rules = {a.rule for a in alerts}
        self.assertIn("PQC_DOWNGRADE_ATTEMPT", rules)

    def test_alerts_sorted_by_time(self):
        events = [
            ev(5.0, "uds29.cache_stale_epoch", cert_id="x", entry_epoch=1, current_epoch=2),
            ev(1.0, "mitm.config_rewritten", src="mitm", original_algs=[0x44], rewritten_algs=[0]),
        ]
        alerts = self.det.analyze(events)
        self.assertEqual([a.t for a in alerts], [1.0, 5.0])


if __name__ == "__main__":
    unittest.main()
