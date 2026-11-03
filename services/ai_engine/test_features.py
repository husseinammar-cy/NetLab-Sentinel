import unittest

from services.ai_engine.features import extract_features


class FeatureExtractionTests(unittest.TestCase):

    def make_event(self, event_type, timestamp, path="/"):
        return {
            "timestamp": timestamp,
            "source_ip": "10.0.0.5",
            "event_type": event_type,
            "path": path,
            "method": "GET",
        }

    def test_login_attempts(self):
        events = [
            self.make_event(
                "login_attempt", 1790000000 + i
            )
            for i in range(3)
        ]

        result = extract_features(events)

        self.assertEqual(result[0]["login_attempts"], 3)

    def test_sensitive_probes(self):
        events = [
            self.make_event(
                "sensitive_path_probe", 1790000000 + i
            )
            for i in range(4)
        ]

        result = extract_features(events)

        self.assertEqual(result[0]["sensitive_probes"], 4)

    def test_unique_paths(self):
        events = [
            self.make_event("http_request", 1790000000, "/"),
            self.make_event("http_request", 1790000001, "/admin"),
            self.make_event("http_request", 1790000002, "/"),
        ]

        result = extract_features(events)

        self.assertEqual(result[0]["unique_paths"], 2)

    def test_separate_sources(self):
        events = [
            self.make_event("login_attempt", 1790000000),
            self.make_event("login_attempt", 1790000001),
        ]

        events[1]["source_ip"] = "10.0.0.6"

        result = extract_features(events)

        self.assertEqual(len(result), 2)

    def test_empty_input(self):
        self.assertEqual(extract_features([]), [])


if __name__ == "__main__":
    unittest.main()
