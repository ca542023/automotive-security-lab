"""Unit tests for Track 2 Lab: Post-Quantum Hybrid V2X (IEEE 1609.2 / NR-V2X)."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

from pqcv2x.detector import V2xPqcDetector
from pqcv2x.models import SCHEMES, average_bsm_bytes, compute_frame_size
from pqcv2x.simulator import build_attack_trace, estimate_metrics, run_attack_suite, simulate_density_sweep

LAB_DIR = Path(__file__).resolve().parents[1]


class TestPqcV2xModels(unittest.TestCase):
    def test_classical_baseline_size(self) -> None:
        f = compute_frame_size("ECDSA-P256", "DIGEST_8", "ROUTINE")
        self.assertEqual(f.total_bytes, 120 + 45 + 32 + 64 + 8 + 4)
        self.assertFalse(f.quantum_safe_frame)

    def test_adaptive_escalates_on_critical_frames(self) -> None:
        routine = compute_frame_size("HYBRID-ADAPTIVE-FNDSA", "DIGEST_8", "ROUTINE")
        crit = compute_frame_size("HYBRID-ADAPTIVE-FNDSA", "DIGEST_8", "SAFETY_EVENT")
        infra = compute_frame_size("HYBRID-ADAPTIVE-FNDSA", "DIGEST_8", "INFRASTRUCTURE")
        self.assertLess(routine.total_bytes, 300)
        self.assertFalse(routine.quantum_safe_frame)
        self.assertTrue(crit.quantum_safe_frame)
        self.assertTrue(infra.quantum_safe_frame)
        self.assertGreater(crit.total_bytes, routine.total_bytes)

    def test_mldsa_exceeds_fndsa_and_adaptive(self) -> None:
        mldsa = average_bsm_bytes("HYBRID-FULL-MLDSA44")
        fndsa = average_bsm_bytes("FN-DSA-512")
        adaptive = average_bsm_bytes("HYBRID-ADAPTIVE-FNDSA")
        self.assertGreater(mldsa, fndsa)
        self.assertGreater(fndsa, adaptive)

    def test_unknown_scheme_raises(self) -> None:
        with self.assertRaises(KeyError):
            compute_frame_size("NO-SUCH-SCHEME")

    def test_all_schemes_defined(self) -> None:
        self.assertEqual(len(SCHEMES), 5)


class TestPqcV2xSimulator(unittest.TestCase):
    def test_prr_degrades_with_density(self) -> None:
        s9 = estimate_metrics("ECDSA-P256", 9)
        s75 = estimate_metrics("ECDSA-P256", 75)
        self.assertGreater(s9.prr, s75.prr)
        self.assertLess(s9.pir_ms, s75.pir_ms)

    def test_adaptive_beats_full_mldsa_at_high_density(self) -> None:
        mldsa = estimate_metrics("HYBRID-FULL-MLDSA44", 75)
        adaptive = estimate_metrics("HYBRID-ADAPTIVE-FNDSA", 75)
        self.assertGreater(adaptive.prr, mldsa.prr * 2.0)
        self.assertLess(adaptive.pir_ms, mldsa.pir_ms * 0.5)
        self.assertEqual(adaptive.critical_pqc_coverage, 1.0)

    def test_classical_has_zero_critical_pqc_coverage(self) -> None:
        ecdsa = estimate_metrics("ECDSA-P256", 51)
        self.assertEqual(ecdsa.critical_pqc_coverage, 0.0)

    def test_density_sweep_count(self) -> None:
        results = simulate_density_sweep()
        self.assertEqual(len(results), 5 * 4)

    def test_attack_suite_all_blocked(self) -> None:
        outcomes = run_attack_suite()
        self.assertEqual(len(outcomes), 5)
        self.assertTrue(all(o.vulnerable_succeeded and o.hardened_blocked for o in outcomes))


class TestPqcV2xDetector(unittest.TestCase):
    def test_benign_trace_zero_alerts(self) -> None:
        trace = [e for e in build_attack_trace() if "attack_id" not in e]
        alerts = V2xPqcDetector().inspect(trace)
        self.assertEqual(len(alerts), 0)

    def test_attack_trace_fires_all_7_rules(self) -> None:
        alerts = V2xPqcDetector().inspect(build_attack_trace())
        rules = {a.rule_id for a in alerts}
        self.assertEqual(
            rules,
            {
                "V2X_PQC_CRITICAL_DOWNGRADE",
                "V2X_CERT_REQ_FLOOD",
                "V2X_STALE_EPOCH_DIGEST",
                "V2X_REVOKED_CERT_REPLAY",
                "V2X_PSEUDONYM_LINKABILITY",
                "V2X_OVERSIZED_PQC_PAYLOAD",
                "V2X_PIR_SAFETY_DEGRADATION",
            },
        )

    def test_cli_exit_codes(self) -> None:
        r_attack = subprocess.run(
            [sys.executable, str(LAB_DIR / "detect.py"), "--mode", "attack"],
            capture_output=True,
            text=True,
            check=False,
        )
        r_benign = subprocess.run(
            [sys.executable, str(LAB_DIR / "detect.py"), "--mode", "benign"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_attack.returncode, 2)
        self.assertEqual(r_benign.returncode, 0)


if __name__ == "__main__":
    unittest.main()
