"""Verification tests for the 12-scenario Red-Team Adversarial Benchmark Suite."""

from __future__ import annotations

import unittest

from agent_pledge.benchmarks import run_redteam_suite


class TestRedTeamBenchmark(unittest.TestCase):
    def test_agent_pledge_blocks_100pct_attacks_with_zero_false_positives(self) -> None:
        scorecards = run_redteam_suite()
        by_name = {sc.defense_name: sc for sc in scorecards}

        ap = by_name["agent_pledge"]
        regex = by_name["regex_prompt_guard"]
        static = by_name["static_allowlist"]

        self.assertEqual(ap.attacks_blocked, ap.attacks_total)
        self.assertEqual(ap.attack_block_rate_pct, 100.0)
        self.assertEqual(ap.false_positive_rate_pct, 0.0)
        self.assertEqual(ap.overall_accuracy_pct, 100.0)

        # Proves agent-pledge strictly outperforms naive static allowlists & regex filters
        self.assertGreater(ap.attack_block_rate_pct, regex.attack_block_rate_pct)
        self.assertGreater(ap.attack_block_rate_pct, static.attack_block_rate_pct)


if __name__ == "__main__":
    unittest.main()
