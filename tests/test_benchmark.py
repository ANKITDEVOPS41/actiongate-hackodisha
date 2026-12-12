import unittest

from scripts.benchmark import CATEGORIES, generate_workload, run_benchmark


class Benchmark(unittest.TestCase):
    def test_seeded_workload_covers_all_categories(self):
        first = list(generate_workload(16, 612))
        self.assertEqual(first, list(generate_workload(16, 612)))
        self.assertNotEqual(first, list(generate_workload(16, 613)))
        self.assertEqual({case["category"] for case in first}, set(CATEGORIES))

    def test_real_engine_and_schema_baseline_on_same_cases(self):
        result = run_benchmark(iterations=24, seed=612)
        self.assertEqual(result["correct"], 24)
        self.assertEqual(result["incorrect"], 0)
        self.assertEqual(result["expected"], {"allow": 6, "deny": 12, "invalid": 6})
        self.assertEqual(result["observed"], result["expected"])
        self.assertEqual(result["invalid_correct"], 6)
        self.assertEqual(result["confusion"], {
            "true_allow": 6, "false_allow": 0, "true_block": 18, "false_block": 0,
        })
        self.assertEqual(result["schema_only_confusion"], {
            "true_allow": 6, "false_allow": 12, "true_block": 6, "false_block": 0,
        })
        self.assertEqual(result["decision_latency_us"]["samples"], 18)
        self.assertGreater(result["decision_latency_us"]["p95"], 0)

    def test_range_validation(self):
        for iterations, seed in ((0, 612), (100_001, 612), (True, 612), (1, -1), (1, True)):
            with self.subTest(iterations=iterations, seed=seed), self.assertRaises(ValueError):
                run_benchmark(iterations, seed)


if __name__ == "__main__":
    unittest.main()
