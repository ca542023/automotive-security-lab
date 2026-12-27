"""Unit tests for the PQC hybrid V2X parameter sweeps (pqcv2x/sweep.py)."""

from __future__ import annotations

import unittest

from pqcv2x.simulator import ChannelConfig, estimate_metrics
from pqcv2x.sweep import (
    sweep_cert_rotation,
    sweep_criticality_ratio,
    sweep_density_bandwidth,
    sweep_packet_error_rate,
    sweep_verify_budget,
)


class TestDensityBandwidthSweep(unittest.TestCase):
    def test_row_count(self) -> None:
        rows = sweep_density_bandwidth()
        self.assertEqual(len(rows), 4 * 4 * 3)  # schemes x densities x subchannel counts
        self.assertEqual({r.bandwidth_mhz for r in rows}, {20, 40, 80})

    def test_wider_channel_improves_prr(self) -> None:
        rows = sweep_density_bandwidth()
        for scheme in ("HYBRID-ADAPTIVE-FNDSA", "FN-DSA-512", "ECDSA-P256"):
            r10 = next(r for r in rows if r.scheme == scheme and r.density == 75 and r.subchannels == 10)
            r20 = next(r for r in rows if r.scheme == scheme and r.density == 75 and r.subchannels == 20)
            r40 = next(r for r in rows if r.scheme == scheme and r.density == 75 and r.subchannels == 40)
            self.assertLessEqual(r10.prr, r20.prr)
            self.assertLess(r20.prr, r40.prr)
            self.assertGreater(r10.pir_ms, r40.pir_ms)
        # At 20 MHz even the adaptive scheme collapses (PRR 9.04%), 40 MHz restores 25.16%.
        a10 = next(r for r in rows if r.scheme == "HYBRID-ADAPTIVE-FNDSA" and r.density == 75 and r.subchannels == 10)
        self.assertEqual(a10.prr, 0.0904)
        # Full ML-DSA is floor-clamped (0.05) at every bandwidth.
        for sub in (10, 20, 40):
            m = next(r for r in rows if r.scheme == "HYBRID-FULL-MLDSA44" and r.density == 75 and r.subchannels == sub)
            self.assertEqual(m.prr, 0.05)
        # 80 MHz (40 subchannels) lifts adaptive N=75 PRR from 25.16% to 41.97%.
        a40 = next(r for r in rows if r.scheme == "HYBRID-ADAPTIVE-FNDSA" and r.density == 75 and r.subchannels == 40)
        self.assertEqual(a40.prr, 0.4197)
        self.assertEqual(a40.pir_ms, 245.65)


class TestPacketErrorRateSweep(unittest.TestCase):
    def test_row_count_and_per_zero_matches_baseline(self) -> None:
        rows = sweep_packet_error_rate()
        self.assertEqual(len(rows), 4 * 4)
        base = estimate_metrics("HYBRID-ADAPTIVE-FNDSA", 75, ChannelConfig())
        row = next(r for r in rows if r.per == 0.0 and r.density == 75)
        self.assertEqual(row.prr, base.prr)
        self.assertEqual(row.pir_ms, base.pir_ms)
        self.assertEqual(row.prr_ratio_vs_clean, 1.0)

    def test_prr_decreases_monotonically_with_per(self) -> None:
        rows = sweep_packet_error_rate()
        for n in (9, 27, 51, 75):
            vals = [r.prr for r in rows if r.density == n]
            self.assertEqual(vals, sorted(vals, reverse=True))
            self.assertEqual(len(set(vals)), 4)
        r10 = next(r for r in rows if r.per == 0.10 and r.density == 75)
        self.assertAlmostEqual(r10.prr_ratio_vs_clean, 0.90, places=3)  # PRR scales by (1 - per)

    def test_invalid_per_rejected(self) -> None:
        with self.assertRaises(ValueError):
            estimate_metrics("HYBRID-ADAPTIVE-FNDSA", 9, ChannelConfig(per=1.0))
        with self.assertRaises(ValueError):
            estimate_metrics("HYBRID-ADAPTIVE-FNDSA", 9, ChannelConfig(per=-0.01))


class TestVerifyBudgetSweep(unittest.TestCase):
    def test_row_count(self) -> None:
        rows = sweep_verify_budget()
        self.assertEqual(len(rows), 4 * 4 * 2)  # budgets x densities x schemes

    def test_critical_first_crossover(self) -> None:
        rows = sweep_verify_budget()
        # N=75, critical ratio 0.08 -> 60 critical verifications/s demanded.
        r50 = next(r for r in rows if r.scheme == "HYBRID-ADAPTIVE-FNDSA" and r.density == 75 and r.budget_hz == 50)
        self.assertEqual(r50.critical_pqc_coverage, 0.8333)
        self.assertEqual(r50.routine_accept_frac, 0.0)
        self.assertEqual(r50.dropped_hz, 700.0)
        r100 = next(r for r in rows if r.scheme == "HYBRID-ADAPTIVE-FNDSA" and r.density == 75 and r.budget_hz == 100)
        self.assertEqual(r100.critical_pqc_coverage, 1.0)
        self.assertEqual(r100.routine_accept_frac, 0.058)
        r200 = next(r for r in rows if r.scheme == "HYBRID-ADAPTIVE-FNDSA" and r.density == 75 and r.budget_hz == 200)
        self.assertEqual(r200.routine_accept_frac, 0.2029)
        r500 = next(r for r in rows if r.scheme == "HYBRID-ADAPTIVE-FNDSA" and r.density == 75 and r.budget_hz == 500)
        self.assertEqual(r500.routine_accept_frac, 0.6377)

    def test_coverage_monotonic_in_budget_and_cpu_utilization_differs(self) -> None:
        rows = sweep_verify_budget()
        for scheme in ("HYBRID-ADAPTIVE-FNDSA", "HYBRID-FULL-MLDSA44"):
            for n in (9, 27, 51, 75):
                series = [r.critical_pqc_coverage for r in rows if r.scheme == scheme and r.density == n]
                self.assertEqual(series, sorted(series))
                rout = [r.routine_accept_frac for r in rows if r.scheme == scheme and r.density == n]
                self.assertEqual(rout, sorted(rout))
        # CPU utilization at N=75: adaptive 86.3% of one core vs full ML-DSA 142.5%.
        u_ad = next(r.cpu_utilization for r in rows if r.scheme == "HYBRID-ADAPTIVE-FNDSA" and r.density == 75)
        u_ml = next(r.cpu_utilization for r in rows if r.scheme == "HYBRID-FULL-MLDSA44" and r.density == 75)
        self.assertEqual(u_ad, 0.8625)
        self.assertEqual(u_ml, 1.425)


class TestCriticalityRatioSweep(unittest.TestCase):
    def test_row_count(self) -> None:
        rows = sweep_criticality_ratio()
        self.assertEqual(len(rows), 5 * 2 * 2)

    def test_adaptive_size_grows_with_critical_share(self) -> None:
        rows = sweep_criticality_ratio()
        ad = [r for r in rows if r.scheme == "HYBRID-ADAPTIVE-FNDSA" and r.density == 75]
        avgs = [r.avg_bsm_bytes for r in ad]
        self.assertEqual(avgs, sorted(avgs))
        self.assertEqual(avgs[0], 602.3)
        self.assertEqual(avgs[-1], 698.5)
        self.assertTrue(all(r.critical_pqc_coverage == 1.0 for r in ad))
        # PRR falls as more critical frames escalate to full hybrid signatures.
        self.assertEqual(ad[0].prr, 0.2602)
        self.assertEqual(ad[-1].prr, 0.2222)

    def test_pure_fndsa_avg_shrinks_because_critical_frames_use_digest(self) -> None:
        rows = sweep_criticality_ratio()
        fn = [r for r in rows if r.scheme == "FN-DSA-512" and r.density == 75]
        self.assertEqual(fn[0].avg_bsm_bytes, 1179.8)
        self.assertEqual(fn[-1].avg_bsm_bytes, 1092.7)
        self.assertEqual(fn[0].prr, 0.05)  # floor-clamped at N=75


class TestCertRotationSweep(unittest.TestCase):
    def test_row_count_and_tradeoff(self) -> None:
        rows = sweep_cert_rotation()
        self.assertEqual(len(rows), 4 * 2)
        r75 = [r for r in rows if r.density == 75]
        # Longer rotation -> fewer implicit-cert frames -> higher PRR, but slower revocation.
        self.assertEqual([r.period_frames for r in r75], [5, 10, 20, 50])
        self.assertEqual(r75[0].avg_bsm_bytes, 622.9)
        self.assertEqual(r75[-1].avg_bsm_bytes, 355.9)
        self.assertLess(r75[0].prr, r75[1].prr)
        self.assertLess(r75[1].prr, r75[-1].prr)
        self.assertEqual([r.revocation_latency_s for r in r75], [0.5, 1.0, 2.0, 5.0])
        self.assertEqual([r.cert_interval_ms for r in r75], [500.0, 1000.0, 2000.0, 5000.0])


if __name__ == "__main__":
    unittest.main()
