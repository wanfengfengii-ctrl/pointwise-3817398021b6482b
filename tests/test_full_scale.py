"""Full mandated scale (2 x 2,097,152 records) via the real TCP stack.

This runs the same scenario as ``demo.py`` but without tracemalloc tracing,
so the regression suite stays fast while still covering the exact record
counts, cycling data, both disconnect modes and all accounting invariants.
The 2 MiB tracemalloc budget is enforced by the ``demo`` manifest entry.
"""

import unittest

import demo


class FullScaleScenarioTest(unittest.TestCase):
    def test_mandated_scenario_business_invariants(self):
        report = demo.execute_scenario(verbose=False)
        self.assertTrue(
            report["ok"],
            "scenario checks failed: %s"
            % [c for c in report["checks"] if not c["ok"]])
        self.assertEqual(
            [r["result"] for r in report["rolls"]],
            ["accepted", "rejected", "accepted"])
        self.assertEqual(report["dial_calls_total"], 5)
        stats = report["desk_stats"]
        self.assertEqual(stats["faults"], 2)
        self.assertEqual(stats["gates_new"], 256)   # 128 + 128
        self.assertEqual(stats["gates_duplicate"], 1)
        self.assertEqual(stats["commits"], 2)        # rolls 1 and 3
        self.assertEqual(stats["cancels"], 1)       # bad-CRC roll 2
        self.assertEqual(stats["refused"], 0)
        # Final official tally is the big good cycling roll; its total of
        # contributed times is 4,194,303 (cycles 1..3 over 2,097,152).
        self.assertEqual(report["final_latest"][0], 3)
        self.assertEqual(report["final_latest"][1], 4_194_303)


if __name__ == "__main__":
    unittest.main()
