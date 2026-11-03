import unittest

from services.ai_engine.behavior import analyze_behavior


class BehaviorAnalysisTests(unittest.TestCase):

    def make_features(self, **overrides):
        item = {
            "source_ip": "10.0.0.5",
            "window_start": "2026-10-30T18:35:00+00:00",
            "request_count": 10,
            "login_attempts": 0,
            "sensitive_probes": 0,
            "unique_paths": 2,
            "unique_methods": 1,
            "requests_per_minute": 2.0,
        }
        item.update(overrides)
        return item

    def test_combined_attack_pattern(self):
        result = analyze_behavior([
            self.make_features(login_attempts=6, sensitive_probes=4)
        ])
        self.assertEqual(
            result[0]["behavior_label"], "COMBINED_ATTACK_PATTERN"
        )

    def test_brute_force_pattern(self):
        result = analyze_behavior([
            self.make_features(login_attempts=6)
        ])
        self.assertEqual(
            result[0]["behavior_label"], "BRUTE_FORCE_LIKE_PATTERN"
        )

    def test_reconnaissance_pattern(self):
        result = analyze_behavior([
            self.make_features(sensitive_probes=4)
        ])
        self.assertEqual(
            result[0]["behavior_label"], "RECONNAISSANCE_LIKE_PATTERN"
        )

    def test_low_activity(self):
        result = analyze_behavior([self.make_features()])
        self.assertEqual(
            result[0]["behavior_label"], "LOW_OR_NORMAL_ACTIVITY"
        )

    def test_empty_input(self):
        self.assertEqual(analyze_behavior([]), [])


if __name__ == "__main__":
    unittest.main()
