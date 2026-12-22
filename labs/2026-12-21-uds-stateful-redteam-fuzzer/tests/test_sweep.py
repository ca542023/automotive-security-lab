"""Tests for UDS red-team multi-seed efficiency sweep."""

from __future__ import annotations

import unittest

from udsredteam.sweep import run_random_budget_sweep, run_stateful_seed_sweep


class TestUdsRedTeamSweep(unittest.TestCase):
    def test_stateful_beats_random_across_seeds(self) -> None:
        rand_rows = run_random_budget_sweep(budgets=(50, 200), seeds=range(5))
        state_row = run_stateful_seed_sweep(seeds=range(5))
        self.assertEqual(len(rand_rows), 2)
        self.assertEqual(state_row["mean_vulns"], 6.0)
        self.assertEqual(state_row["min_vulns"], 6)
        self.assertGreater(state_row["mean_vulns"], rand_rows[-1]["mean_vulns"])


if __name__ == "__main__":
    unittest.main()
