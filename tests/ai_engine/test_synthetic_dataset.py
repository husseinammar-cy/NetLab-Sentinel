"""Tests for the NetLab Sentinel synthetic dataset generator (phase B, v0.2.0).

Run from the project root:

    python3 -m unittest discover -s tests/ai_engine -p 'test_synthetic*.py' -v

Verified honeypot / features.py behaviour these tests encode:

* every HTTP request produces one ``http_request`` event;
* ``POST /login`` additionally produces a ``login_attempt`` event;
* ``GET /admin`` additionally produces a ``sensitive_path_probe`` event;
* features.py counts records per event type, and computes unique_paths /
  unique_methods over all event records of the window.

The tests use fixed seeds, but they only assert properties with wide margins
(never exact generated values), so they stay valid across numpy versions.
Set NETLAB_TEST_SEED to re-run the module-wide dataset on another seed.
"""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[2]
AI_ENGINE_DIR = PROJECT_ROOT / "services" / "ai_engine"
if str(AI_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(AI_ENGINE_DIR))

from synthetic import (  # noqa: E402
    COLUMNS,
    EVENT_SEMANTICS,
    FEATURE_COLUMNS,
    GENERATOR_VERSION,
    LABELS,
    SYNTHETIC_NOTICE,
    features_from_requests,
    generate_dataset,
    generate_dataset_with_requests,
    summarize_dataset,
    validate_dataset,
)
from synthetic import __main__ as synthetic_cli  # noqa: E402
from synthetic import profiles  # noqa: E402

COUNT_COLUMNS = ["request_count", "login_attempts", "sensitive_probes", "unique_paths", "unique_methods"]


# ---------------------------------------------------------------------------
# Independent reference implementation of the verified behaviour. It works on
# method NAMES and path STRINGS and does not use the generator's id-based rules.
# ---------------------------------------------------------------------------
def honeypot_events(method, path):
    """Event records the honeypot writes for ONE HTTP request."""
    events = [{"event_type": "http_request", "method": method, "path": path}]
    if method == "POST" and path == "/login":
        events.append({"event_type": "login_attempt", "method": method, "path": path})
    if method == "GET" and path == "/admin":
        events.append({"event_type": "sensitive_path_probe", "method": method, "path": path})
    return events


def reference_features(events):
    """features.py semantics: per-type counts; distinct paths/methods over ALL events."""
    def count(event_type):
        return sum(1 for e in events if e["event_type"] == event_type)

    request_count = count("http_request")
    return {
        "request_count": request_count,
        "login_attempts": count("login_attempt"),
        "sensitive_probes": count("sensitive_path_probe"),
        "unique_paths": len({e["path"] for e in events}),
        "unique_methods": len({e["method"] for e in events}),
        "requests_per_minute": request_count / 5,
    }


def window_events(methods, paths):
    events = []
    for m, p in zip(methods, paths):
        events.extend(honeypot_events(profiles.METHODS[int(m)], profiles.path_name(int(p))))
    return events


def req(method, path_id):
    """(method index, path id) request for hand-written cases."""
    return profiles.METHODS.index(method), path_id


def arrays(requests):
    return (np.array([m for m, _ in requests], dtype=np.int64),
            np.array([p for _, p in requests], dtype=np.int64))


class GeneratorTestBase(unittest.TestCase):
    """Generate the shared dataset once for the whole module."""

    @classmethod
    def setUpClass(cls):
        cls.df = generate_dataset(n_samples=10000, seed=int(os.environ.get("NETLAB_TEST_SEED", "42")))


# ---------------------------------------------------------------------------
class TestStructure(GeneratorTestBase):
    def test_columns_and_order(self):
        self.assertEqual(list(self.df.columns), list(COLUMNS))
        self.assertEqual(list(FEATURE_COLUMNS), ["request_count", "login_attempts", "sensitive_probes",
                                                 "unique_paths", "unique_methods", "requests_per_minute"])

    def test_labels_are_exactly_the_four_classes(self):
        self.assertEqual(set(self.df["label"]), set(LABELS))
        self.assertEqual(set(LABELS), {"NORMAL", "BRUTE_FORCE", "RECONNAISSANCE", "COMBINED_ATTACK"})

    def test_no_missing_values(self):
        self.assertFalse(self.df.isna().any().any())

    def test_count_features_are_non_negative_integers(self):
        for col in COUNT_COLUMNS:
            with self.subTest(col=col):
                self.assertTrue(pd.api.types.is_integer_dtype(self.df[col]))
                self.assertGreaterEqual(int(self.df[col].min()), 0)

    def test_scenario_ids_are_opaque(self):
        for label in LABELS:
            self.assertFalse(self.df["scenario_id"].str.contains(label).any())

    def test_validate_dataset_reports_no_problems(self):
        self.assertEqual(validate_dataset(self.df), [])

    def test_window_semantics_unchanged(self):
        self.assertEqual(profiles.WINDOW_SECONDS, 300)
        self.assertEqual(profiles.WINDOW_MINUTES, 5.0)
        self.assertTrue(np.allclose(self.df["requests_per_minute"], self.df["request_count"] / 5))


# ---------------------------------------------------------------------------
class TestHoneypotRules(unittest.TestCase):
    """The annotation rules themselves (truth tables)."""

    def test_login_attempt_rule(self):
        self.assertTrue(profiles.is_login_attempt("POST", profiles.LOGIN_PATH_ID))
        for method in profiles.METHODS:
            if method != "POST":
                self.assertFalse(profiles.is_login_attempt(method, profiles.LOGIN_PATH_ID), method)
        for path_id in (profiles.ADMIN_PATH_ID, 2, 40):
            self.assertFalse(profiles.is_login_attempt("POST", path_id), path_id)

    def test_sensitive_probe_rule(self):
        self.assertTrue(profiles.is_sensitive_probe("GET", profiles.ADMIN_PATH_ID))
        for method in profiles.METHODS:
            if method != "GET":
                self.assertFalse(profiles.is_sensitive_probe(method, profiles.ADMIN_PATH_ID), method)
        for path_id in (profiles.LOGIN_PATH_ID, 2, 40):
            self.assertFalse(profiles.is_sensitive_probe("GET", path_id), path_id)

    def test_no_request_carries_both_annotations(self):
        for method in profiles.METHODS:
            for path_id in range(profiles.TOTAL_PATHS):
                both = profiles.is_login_attempt(method, path_id) and profiles.is_sensitive_probe(method, path_id)
                self.assertFalse(both, (method, path_id))

    def test_id_rules_agree_with_the_name_based_reference(self):
        for method in profiles.METHODS:
            for path_id in (0, 1, 2, 31, 32, 431):
                events = honeypot_events(method, profiles.path_name(path_id))
                types = [e["event_type"] for e in events]
                self.assertEqual(types.count("login_attempt") == 1, profiles.is_login_attempt(method, path_id))
                self.assertEqual(types.count("sensitive_path_probe") == 1,
                                 profiles.is_sensitive_probe(method, path_id))
                self.assertEqual(types.count("http_request"), 1)

    def test_path_names(self):
        self.assertEqual(profiles.path_name(profiles.LOGIN_PATH_ID), "/login")
        self.assertEqual(profiles.path_name(profiles.ADMIN_PATH_ID), "/admin")
        names = {profiles.path_name(i) for i in range(profiles.TOTAL_PATHS)}
        self.assertEqual(len(names), profiles.TOTAL_PATHS)  # ids map to distinct paths


# ---------------------------------------------------------------------------
class TestFeaturesFromRequests(unittest.TestCase):
    """Hand-checked windows: the feature semantics on explicit request lists."""

    def features(self, *requests):
        return features_from_requests(*arrays(requests))

    def test_mixed_window(self):
        requests = [req("POST", 0)] * 3 + [req("GET", 1)] * 2 + [req("GET", 5)]
        f = self.features(*requests)
        self.assertEqual(f["request_count"], 6)          # annotated requests are requests
        self.assertEqual(f["login_attempts"], 3)
        self.assertEqual(f["sensitive_probes"], 2)
        self.assertEqual(f["unique_paths"], 3)           # /login, /admin, one page
        self.assertEqual(f["unique_methods"], 2)         # POST, GET
        self.assertAlmostEqual(f["requests_per_minute"], 1.2)

    def test_login_only_window_has_one_path_and_one_method(self):
        f = self.features(*[req("POST", 0)] * 4)
        self.assertEqual((f["request_count"], f["login_attempts"], f["sensitive_probes"]), (4, 4, 0))
        self.assertEqual((f["unique_paths"], f["unique_methods"]), (1, 1))

    def test_admin_only_window_has_one_path_and_one_method(self):
        f = self.features(*[req("GET", 1)] * 3)
        self.assertEqual((f["request_count"], f["login_attempts"], f["sensitive_probes"]), (3, 0, 3))
        self.assertEqual((f["unique_paths"], f["unique_methods"]), (1, 1))

    def test_non_post_login_request_is_not_a_login_attempt(self):
        f = self.features(req("GET", 0), req("GET", 0), req("POST", 0))
        self.assertEqual((f["request_count"], f["login_attempts"]), (3, 1))
        self.assertEqual((f["unique_paths"], f["unique_methods"]), (1, 2))

    def test_non_get_admin_request_is_not_a_probe(self):
        f = self.features(req("POST", 1), req("HEAD", 1))
        self.assertEqual((f["request_count"], f["login_attempts"], f["sensitive_probes"]), (2, 0, 0))
        self.assertEqual((f["unique_paths"], f["unique_methods"]), (1, 2))

    def test_post_to_an_ordinary_path_is_not_a_login_attempt(self):
        f = self.features(req("POST", 7), req("GET", 8))
        self.assertEqual((f["login_attempts"], f["sensitive_probes"]), (0, 0))
        self.assertEqual((f["unique_paths"], f["unique_methods"]), (2, 2))

    def test_duplicate_annotations_do_not_add_paths_or_methods(self):
        # 10 login attempts hit the same path with the same method: still 1 and 1.
        f = self.features(*[req("POST", 0)] * 10)
        self.assertEqual((f["unique_paths"], f["unique_methods"]), (1, 1))
        # ... and combined with 5 admin probes the totals are 2 paths, 2 methods, not 4 or 30.
        g = self.features(*([req("POST", 0)] * 10 + [req("GET", 1)] * 5))
        self.assertEqual((g["unique_paths"], g["unique_methods"]), (2, 2))


# ---------------------------------------------------------------------------
class TestEventRelationships(GeneratorTestBase):
    """Aggregate invariants that follow from the honeypot's event model."""

    def test_every_window_has_at_least_one_request(self):
        self.assertTrue((self.df["request_count"] >= 1).all())

    def test_annotations_never_exceed_requests(self):
        used = self.df["login_attempts"] + self.df["sensitive_probes"]
        self.assertTrue((self.df["request_count"] >= used).all())

    def test_login_attempts_and_probes_are_part_of_request_count(self):
        """request_count is not 'plain requests only': logins and probes are requests too."""
        plain = self.df["request_count"] - self.df["login_attempts"] - self.df["sensitive_probes"]
        self.assertTrue((plain >= 0).all())
        # Brute-force windows are made of POST /login requests, so request_count follows them.
        brute = self.df[self.df["label"] == "BRUTE_FORCE"]
        self.assertGreater((brute["request_count"] >= brute["login_attempts"]).mean(), 0.999)
        self.assertGreater(brute["request_count"].mean(), brute["login_attempts"].mean())

    def test_no_annotation_without_a_request(self):
        no_request = self.df["request_count"] == 0
        self.assertFalse((no_request & ((self.df["login_attempts"] > 0) | (self.df["sensitive_probes"] > 0))).any())

    def test_distinct_counts_stay_within_the_bounds_the_requests_allow(self):
        rc, la, sp = (self.df[c] for c in ("request_count", "login_attempts", "sensitive_probes"))
        present = (la > 0).astype(int) + (sp > 0).astype(int)   # /login and /admin are single paths
        plain = rc - la - sp
        lower = np.maximum(present, 1)
        upper_paths = np.minimum(present + plain, profiles.TOTAL_PATHS)
        upper_methods = np.minimum(present + plain, len(profiles.METHODS))
        self.assertTrue(((self.df["unique_paths"] >= lower) & (self.df["unique_paths"] <= upper_paths)).all())
        self.assertTrue(((self.df["unique_methods"] >= lower) & (self.df["unique_methods"] <= upper_methods)).all())
        self.assertTrue((self.df["unique_paths"] <= rc).all())
        self.assertTrue((self.df["unique_methods"] <= rc).all())

    def test_windows_made_only_of_annotated_requests_have_exact_distinct_counts(self):
        plain = self.df["request_count"] - self.df["login_attempts"] - self.df["sensitive_probes"]
        only_annotated = self.df[plain == 0]
        login_only = only_annotated[only_annotated["sensitive_probes"] == 0]
        probe_only = only_annotated[only_annotated["login_attempts"] == 0]
        both = only_annotated[(only_annotated["login_attempts"] > 0) & (only_annotated["sensitive_probes"] > 0)]
        for name, subset, expected in (("login only", login_only, 1), ("admin only", probe_only, 1), ("both", both, 2)):
            with self.subTest(case=name):
                self.assertGreaterEqual(len(subset), 1, "case never generated")
                self.assertTrue((subset["unique_paths"] == expected).all())
                self.assertTrue((subset["unique_methods"] == expected).all())

    def test_validator_catches_each_kind_of_violation(self):
        base = self.df.head(60).copy()
        i = base.index[0]

        def zero_requests(d):
            d.loc[i, ["request_count", "login_attempts", "sensitive_probes"]] = 0

        def annotations_exceed_requests(d):
            d.loc[i, "request_count"] = 5
            d.loc[i, "login_attempts"] = 4
            d.loc[i, "sensitive_probes"] = 3
            d.loc[i, "requests_per_minute"] = 1.0

        def too_few_paths_for_present_annotations(d):
            d.loc[i, ["request_count", "login_attempts", "sensitive_probes"]] = [10, 3, 3]
            d.loc[i, "requests_per_minute"] = 2.0
            d.loc[i, ["unique_paths", "unique_methods"]] = [1, 1]   # needs /login and /admin

        def extra_paths_without_plain_requests(d):
            d.loc[i, ["request_count", "login_attempts", "sensitive_probes"]] = [4, 4, 0]
            d.loc[i, "requests_per_minute"] = 0.8
            d.loc[i, ["unique_paths", "unique_methods"]] = [2, 1]   # login-only window can only have 1 path

        def too_many_paths(d):
            d.loc[i, "unique_paths"] = 10 ** 6

        def wrong_rpm(d):
            d.loc[i, "requests_per_minute"] = 999.0

        def negative(d):
            d.loc[i, "login_attempts"] = -1

        def bad_label(d):
            d.loc[i, "label"] = "SOMETHING_ELSE"

        def missing(d):
            d.loc[i, "unique_paths"] = np.nan

        cases = [
            ("zero requests", zero_requests),
            ("annotations exceed requests", annotations_exceed_requests),
            ("too few paths for present annotations", too_few_paths_for_present_annotations),
            ("extra path without plain requests", extra_paths_without_plain_requests),
            ("too many paths", too_many_paths),
            ("wrong rpm", wrong_rpm),
            ("negative", negative),
            ("bad label", bad_label),
            ("missing value", missing),
        ]
        for name, mutate in cases:
            with self.subTest(violation=name):
                broken = base.copy()
                mutate(broken)
                self.assertTrue(validate_dataset(broken), f"validator missed: {name}")

        self.assertEqual(validate_dataset(base.drop(columns=["unique_paths"])),
                         ["missing columns: ['unique_paths']"])

    def test_validator_catches_mixed_labels_in_one_scenario(self):
        sizes = self.df.groupby("scenario_id").size()
        sid = sizes[sizes >= 2].index[0]
        broken = self.df[self.df["scenario_id"] == sid].copy()
        original = broken["label"].iloc[0]
        broken.iloc[0, broken.columns.get_loc("label")] = next(l for l in LABELS if l != original)
        self.assertTrue(any("more than one label" in p for p in validate_dataset(broken)))


# ---------------------------------------------------------------------------
class TestRecordLevelSemantics(unittest.TestCase):
    """Re-derive every feature from the underlying request records, independently."""

    @classmethod
    def setUpClass(cls):
        cls.df, cls.requests = generate_dataset_with_requests(n_samples=1200, seed=11)

    def test_requests_are_aligned_with_rows(self):
        self.assertEqual(len(self.requests), len(self.df))
        for methods, paths in self.requests:
            self.assertEqual(len(methods), len(paths))
            self.assertGreaterEqual(len(paths), 1)
            self.assertTrue(((methods >= 0) & (methods < len(profiles.METHODS))).all())
            self.assertTrue(((paths >= 0) & (paths < profiles.TOTAL_PATHS)).all())

    def test_features_match_the_independent_reference_for_every_row(self):
        for (_, row), (methods, paths) in zip(self.df.iterrows(), self.requests):
            expected = reference_features(window_events(methods, paths))
            for name in FEATURE_COLUMNS:
                self.assertAlmostEqual(float(row[name]), float(expected[name]), places=9,
                                       msg=f"{name} differs in {row['scenario_id']}#{row['window_index']}")

    def test_every_annotation_has_its_own_http_request(self):
        for methods, paths in self.requests:
            events = window_events(methods, paths)
            requests = [e for e in events if e["event_type"] == "http_request"]
            logins = [e for e in events if e["event_type"] == "login_attempt"]
            probes = [e for e in events if e["event_type"] == "sensitive_path_probe"]
            self.assertEqual(len(requests), len(paths))
            self.assertLessEqual(len(logins) + len(probes), len(requests))
            # Each annotation record repeats a request that exists in the window.
            request_keys = [(e["method"], e["path"]) for e in requests]
            for e in logins:
                self.assertEqual((e["method"], e["path"]), ("POST", "/login"))
                self.assertIn(("POST", "/login"), request_keys)
            for e in probes:
                self.assertEqual((e["method"], e["path"]), ("GET", "/admin"))
                self.assertIn(("GET", "/admin"), request_keys)
            self.assertEqual(len(logins), request_keys.count(("POST", "/login")))
            self.assertEqual(len(probes), request_keys.count(("GET", "/admin")))

    def test_annotation_records_add_no_paths_or_methods(self):
        for methods, paths in self.requests:
            events = window_events(methods, paths)
            requests_only = [e for e in events if e["event_type"] == "http_request"]
            self.assertEqual({e["path"] for e in events}, {e["path"] for e in requests_only})
            self.assertEqual({e["method"] for e in events}, {e["method"] for e in requests_only})

    def test_no_request_is_counted_as_both_login_and_probe(self):
        for methods, paths in self.requests:
            login = (methods == profiles.POST_IDX) & (paths == profiles.LOGIN_PATH_ID)
            probe = (methods == profiles.GET_IDX) & (paths == profiles.ADMIN_PATH_ID)
            self.assertFalse((login & probe).any())

    def test_login_attempts_equal_post_login_requests(self):
        for (_, row), (methods, paths) in zip(self.df.iterrows(), self.requests):
            post_login = int(((methods == profiles.POST_IDX) & (paths == profiles.LOGIN_PATH_ID)).sum())
            get_admin = int(((methods == profiles.GET_IDX) & (paths == profiles.ADMIN_PATH_ID)).sum())
            self.assertEqual(row["login_attempts"], post_login)
            self.assertEqual(row["sensitive_probes"], get_admin)

    def test_plain_requests_never_look_like_annotated_ones_by_accident(self):
        """Windows of classes without logins must not contain POST /login at all."""
        for (_, row), (methods, paths) in zip(self.df.iterrows(), self.requests):
            if row["login_attempts"] == 0:
                self.assertFalse(((methods == profiles.POST_IDX) & (paths == profiles.LOGIN_PATH_ID)).any())
            if row["sensitive_probes"] == 0:
                self.assertFalse(((methods == profiles.GET_IDX) & (paths == profiles.ADMIN_PATH_ID)).any())

    def test_requests_variant_returns_identical_rows(self):
        plain = generate_dataset(n_samples=1200, seed=11)
        pd.testing.assert_frame_equal(plain, self.df)

    def test_request_records_are_reproducible(self):
        df2, requests2 = generate_dataset_with_requests(n_samples=1200, seed=11)
        pd.testing.assert_frame_equal(self.df, df2)
        for (m1, p1), (m2, p2) in zip(self.requests, requests2):
            self.assertTrue(np.array_equal(m1, m2) and np.array_equal(p1, p2))

    def test_csv_columns_never_contain_request_records(self):
        self.assertEqual(list(self.df.columns), list(COLUMNS))


# ---------------------------------------------------------------------------
class TestClassDistribution(unittest.TestCase):
    def test_default_distribution_is_exact(self):
        df = generate_dataset(n_samples=5000, seed=1)
        self.assertEqual(len(df), 5000)
        counts = df["label"].value_counts()
        self.assertEqual(counts["NORMAL"], 2000)
        for label in ("BRUTE_FORCE", "RECONNAISSANCE", "COMBINED_ATTACK"):
            self.assertEqual(counts[label], 1000)

    def test_custom_distribution(self):
        dist = {"NORMAL": 0.7, "BRUTE_FORCE": 0.1, "RECONNAISSANCE": 0.1, "COMBINED_ATTACK": 0.1}
        df = generate_dataset(n_samples=3000, seed=2, class_distribution=dist)
        self.assertEqual(len(df), 3000)
        self.assertEqual(df["label"].value_counts()["NORMAL"], 2100)

    def test_odd_sample_count_still_exact(self):
        for n in (1, 7, 101, 999):
            with self.subTest(n=n):
                self.assertEqual(len(generate_dataset(n_samples=n, seed=3)), n)

    def test_balanced_distribution(self):
        dist = {label: 1 for label in LABELS}
        df = generate_dataset(n_samples=4000, seed=4, class_distribution=dist)
        self.assertTrue((df["label"].value_counts() == 1000).all())

    def test_zero_share_class_is_omitted(self):
        dist = {"NORMAL": 1, "BRUTE_FORCE": 1, "RECONNAISSANCE": 1, "COMBINED_ATTACK": 0}
        df = generate_dataset(n_samples=900, seed=5, class_distribution=dist)
        self.assertNotIn("COMBINED_ATTACK", set(df["label"]))
        self.assertEqual(validate_dataset(df), [])

    def test_invalid_arguments_are_rejected(self):
        good = {label: 1 for label in LABELS}
        bad_inputs = [
            dict(n_samples=0),
            dict(n_samples=-5),
            dict(n_samples=10.5),
            dict(n_samples=100, class_distribution={"NORMAL": 1}),
            dict(n_samples=100, class_distribution={**good, "EXTRA": 1}),
            dict(n_samples=100, class_distribution={**good, "NORMAL": -1}),
            dict(n_samples=100, class_distribution={label: 0 for label in LABELS}),
            dict(n_samples=100, class_distribution={**good, "NORMAL": float("nan")}),
        ]
        for kwargs in bad_inputs:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    generate_dataset(**kwargs)

    def test_summary_matches_dataframe(self):
        df = generate_dataset(n_samples=2000, seed=6)
        summary = summarize_dataset(df)
        self.assertEqual(sum(summary["rows_per_class"].values()), 2000)
        self.assertAlmostEqual(sum(summary["row_fraction_per_class"].values()), 1.0, places=2)


class TestReproducibility(unittest.TestCase):
    def test_same_seed_same_data(self):
        a = generate_dataset(n_samples=2000, seed=123)
        b = generate_dataset(n_samples=2000, seed=123)
        pd.testing.assert_frame_equal(a, b)

    def test_different_seed_different_data(self):
        a = generate_dataset(n_samples=2000, seed=123)
        b = generate_dataset(n_samples=2000, seed=124)
        self.assertFalse(a[list(FEATURE_COLUMNS)].equals(b[list(FEATURE_COLUMNS)]))

    def test_csv_round_trip_is_lossless(self):
        df = generate_dataset(n_samples=500, seed=9)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.csv"
            df.to_csv(path, index=False)
            back = pd.read_csv(path)
        pd.testing.assert_frame_equal(back, df, check_dtype=False)


class TestScenarios(GeneratorTestBase):
    def test_each_scenario_has_one_label_and_one_archetype(self):
        grouped = self.df.groupby("scenario_id")
        self.assertTrue((grouped["label"].nunique() == 1).all())
        self.assertTrue((grouped["archetype"].nunique() == 1).all())

    def test_window_index_unique_within_scenario(self):
        self.assertFalse(self.df.duplicated(subset=["scenario_id", "window_index"]).any())

    def test_scenarios_have_multiple_windows_on_average(self):
        sizes = self.df.groupby("scenario_id").size()
        self.assertGreater(sizes.mean(), 1.5)
        self.assertGreater(sizes.max(), 4)
        self.assertGreater(sizes.nunique(), 3)

    def test_enough_scenarios_per_class_for_a_group_split(self):
        per_class = self.df.groupby("label")["scenario_id"].nunique()
        self.assertTrue((per_class >= 100).all(), per_class.to_dict())

    def test_correlated_windows_exist_inside_scenarios(self):
        """Windows of one actor are more alike than windows of different actors.

        This is the reason the later split must be done by scenario_id.
        """
        multi = self.df.groupby("scenario_id").filter(lambda g: len(g) >= 3)
        multi = multi[multi["label"] == "BRUTE_FORCE"]
        within = multi.groupby("scenario_id")["login_attempts"].var().mean()
        overall = multi["login_attempts"].var()
        self.assertLess(within, overall)


class TestClassBehaviourAndOverlap(GeneratorTestBase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.by_label = {label: g for label, g in cls.df.groupby("label")}

    def mean(self, label, col):
        return float(self.by_label[label][col].mean())

    def test_brute_force_has_elevated_login_attempts(self):
        for other in ("NORMAL", "RECONNAISSANCE"):
            self.assertGreater(self.mean("BRUTE_FORCE", "login_attempts"),
                               10 * self.mean(other, "login_attempts"))

    def test_reconnaissance_has_elevated_probes_and_path_diversity(self):
        for other in ("NORMAL", "BRUTE_FORCE"):
            self.assertGreater(self.mean("RECONNAISSANCE", "sensitive_probes"),
                               10 * self.mean(other, "sensitive_probes"))
        self.assertGreater(self.mean("RECONNAISSANCE", "unique_paths"),
                           self.mean("BRUTE_FORCE", "unique_paths"))

    def test_combined_shows_both_behaviours(self):
        self.assertGreater(self.mean("COMBINED_ATTACK", "login_attempts"),
                           10 * self.mean("RECONNAISSANCE", "login_attempts"))
        self.assertGreater(self.mean("COMBINED_ATTACK", "sensitive_probes"),
                           10 * self.mean("BRUTE_FORCE", "sensitive_probes"))

    def test_classes_overlap_around_fixed_thresholds(self):
        """Fixed thresholds like those in behavior.py must misclassify some rows."""
        brute, recon = self.by_label["BRUTE_FORCE"], self.by_label["RECONNAISSANCE"]
        normal, combined = self.by_label["NORMAL"], self.by_label["COMBINED_ATTACK"]
        self.assertGreater((brute["login_attempts"] < 5).mean(), 0.05)
        self.assertGreater((recon["sensitive_probes"] < 3).mean(), 0.05)
        self.assertGreater((combined["login_attempts"] < 5).mean(), 0.05)
        self.assertGreater((combined["sensitive_probes"] < 3).mean(), 0.05)
        self.assertGreaterEqual(int((normal["login_attempts"] >= 5).sum()), 1)
        self.assertGreaterEqual(int((normal["sensitive_probes"] >= 3).sum()), 1)
        self.assertGreater((normal["unique_paths"] >= 5).mean(), 0.05)

    def test_no_feature_ranges_are_class_disjoint(self):
        for col in FEATURE_COLUMNS:
            for a in LABELS:
                for b in LABELS:
                    if a == b:
                        continue
                    with self.subTest(feature=col, a=a, b=b):
                        self.assertFalse(
                            self.by_label[a][col].max() < self.by_label[b][col].min(),
                            f"{col}: every {a} value is below every {b} value",
                        )

    def test_no_single_feature_nearly_determines_the_label(self):
        """Diagnostic only: a depth-3 tree on one feature must stay far from perfect."""
        from sklearn.tree import DecisionTreeClassifier

        y = self.df["label"]
        for col in FEATURE_COLUMNS:
            tree = DecisionTreeClassifier(max_depth=3, random_state=0).fit(self.df[[col]], y)
            accuracy = tree.score(self.df[[col]], y)
            with self.subTest(feature=col):
                self.assertLess(accuracy, 0.80, f"{col} alone reaches {accuracy:.3f}")

    def test_no_duplicate_records(self):
        """A record (scenario_id, window_index) is never generated twice."""
        self.assertEqual(int(self.df.duplicated().sum()), 0)
        self.assertEqual(int(self.df.duplicated(subset=["scenario_id", "window_index"]).sum()), 0)

    def test_no_single_feature_vector_dominates(self):
        """Count features are small integers, so many different windows share the same
        feature vector (measured: roughly 50-65% of rows have a twin, and about a
        third of rows have a vector that occurs under more than one label). That is
        inherent to the features, not a defect, and phase C must handle it
        explicitly. What must not happen is one vector carrying a large share.
        """
        biggest = self.df.groupby(list(FEATURE_COLUMNS)).size().max() / len(self.df)
        self.assertLess(biggest, 0.10, f"one feature vector carries {biggest:.2%} of all rows")
        distinct = len(self.df.drop_duplicates(subset=list(FEATURE_COLUMNS)))
        self.assertGreater(distinct, 0.25 * len(self.df))


# ---------------------------------------------------------------------------
class TestProfiles(unittest.TestCase):
    def test_all_classes_have_profiles(self):
        self.assertEqual(set(profiles.CLASS_PROFILES), set(LABELS))

    def test_archetype_weights_sum_to_one(self):
        for label, profile in profiles.CLASS_PROFILES.items():
            with self.subTest(label=label):
                self.assertAlmostEqual(sum(a.weight for a in profile.archetypes), 1.0, places=9)

    def test_archetype_names_are_unique(self):
        names = [a.name for p in profiles.CLASS_PROFILES.values() for a in p.archetypes]
        self.assertEqual(len(names), len(set(names)))

    def test_request_models_are_well_formed(self):
        for profile in profiles.CLASS_PROFILES.values():
            for arch in profile.archetypes:
                with self.subTest(archetype=arch.name):
                    for spec in (arch.other_requests.count, arch.login_attempts, arch.sensitive_probes):
                        self.assertGreaterEqual(spec.mean, 0)
                        self.assertGreater(spec.dispersion, 0)
                    model = arch.other_requests
                    self.assertAlmostEqual(sum(t.share for t in model.paths), 1.0, places=9)
                    for target in model.paths:
                        self.assertIn(target.pool, profiles.POOL_SIZES)
                        self.assertGreaterEqual(target.breadth_median, 1)
                        self.assertGreaterEqual(target.skew, 0)
                    # POST requests to /login are login attempts, never "plain" requests.
                    self.assertIn(model.methods.primary, profiles.METHODS)
                    self.assertNotEqual(model.methods.primary, "POST")
                    for method, inclusion, weight in model.methods.extras:
                        self.assertIn(method, profiles.METHODS)
                        self.assertTrue(0 <= inclusion <= 1)
                        self.assertGreater(weight, 0)

    def test_path_universe_layout(self):
        self.assertEqual(profiles.POOL_SIZES["login_page"], 1)
        self.assertEqual(profiles.POOL_OFFSETS["login_page"], profiles.LOGIN_PATH_ID)
        self.assertNotEqual(profiles.LOGIN_PATH_ID, profiles.ADMIN_PATH_ID)
        # pools are disjoint, never contain /admin, and fit inside the universe
        ranges = []
        for pool, size in profiles.POOL_SIZES.items():
            start = profiles.POOL_OFFSETS[pool]
            ranges.append(set(range(start, start + size)))
        self.assertNotIn(profiles.ADMIN_PATH_ID, set().union(*ranges))
        self.assertEqual(sum(len(r) for r in ranges), len(set().union(*ranges)))
        self.assertEqual(max(set().union(*ranges)) + 1, profiles.TOTAL_PATHS)

    def test_default_distribution_sums_to_one(self):
        self.assertAlmostEqual(sum(profiles.DEFAULT_CLASS_DISTRIBUTION.values()), 1.0, places=9)
        self.assertEqual(set(profiles.DEFAULT_CLASS_DISTRIBUTION), set(LABELS))

    def test_profiles_summary_is_json_serialisable(self):
        text = json.dumps(profiles.profiles_summary())
        self.assertIn("forgetful_user", text)
        self.assertIn("post_login", text)

    def test_event_semantics_are_documented(self):
        text = json.dumps(EVENT_SEMANTICS)
        for needle in ("POST /login", "GET /admin", "annotation", "request_count >= login_attempts + sensitive_probes"):
            self.assertIn(needle, text)

    def test_synthetic_notice_is_explicit(self):
        self.assertIn("SYNTHETIC", SYNTHETIC_NOTICE)
        self.assertIn("NOT real attack traffic", SYNTHETIC_NOTICE)

    def test_window_length_matches_feature_extractor_when_importable(self):
        """Cross-check WINDOW_SECONDS with services/ai_engine/features.py (read-only import)."""
        try:
            import features  # type: ignore  # noqa: WPS433
        except Exception as exc:  # the extractor is optional for this test
            self.skipTest(f"features.py not importable here: {exc}")
        value = getattr(features, "WINDOW_SECONDS", None)
        if value is None:
            self.skipTest("features.py has no WINDOW_SECONDS")
        self.assertEqual(profiles.WINDOW_SECONDS, value)


class TestCommandLine(unittest.TestCase):
    def run_cli(self, out_dir, *extra):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return synthetic_cli.main(["--n-samples", "300", "--seed", "7", "--output-dir", str(out_dir),
                                       "--preview", "0", *extra])

    def test_writes_csv_and_metadata_marked_synthetic(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.run_cli(tmp, "--name", "demo"), 0)
            csv_path, meta_path = Path(tmp) / "demo.csv", Path(tmp) / "demo.meta.json"
            self.assertTrue(csv_path.exists() and meta_path.exists())
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            self.assertIs(meta["synthetic"], True)
            self.assertIn("NOT real attack traffic", meta["notice"])
            self.assertEqual(meta["generator_version"], GENERATOR_VERSION)
            self.assertEqual(meta["seed"], 7)
            self.assertEqual(meta["n_samples"], 300)
            self.assertEqual(meta["window_seconds"], 300)
            self.assertEqual(meta["feature_columns"], list(FEATURE_COLUMNS))
            self.assertIn("login_attempt", meta["event_semantics"])
            self.assertIn("sensitive_path_probe", meta["event_semantics"])
            df = pd.read_csv(csv_path)
            self.assertEqual(list(df.columns), list(COLUMNS))
            self.assertEqual(validate_dataset(df), [])

    def test_never_overwrites_existing_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            existing = Path(tmp) / "demo.csv"
            existing.write_text("precious data\n", encoding="utf-8")
            self.assertNotEqual(self.run_cli(tmp, "--name", "demo"), 0)
            self.assertEqual(existing.read_text(encoding="utf-8"), "precious data\n")
            self.assertFalse((Path(tmp) / "demo.meta.json").exists())

    def test_second_run_with_same_name_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.run_cli(tmp, "--name", "demo"), 0)
            before = (Path(tmp) / "demo.csv").read_bytes()
            self.assertNotEqual(self.run_cli(tmp, "--name", "demo"), 0)
            self.assertEqual((Path(tmp) / "demo.csv").read_bytes(), before)

    def test_default_name_does_not_collide_with_the_v1_sample(self):
        """v0.1.0 wrote sample_phase_b.csv; its semantics are obsolete and it must stay untouched."""
        self.assertEqual(synthetic_cli._parse_args([]).name, "sample_phase_b_v2")

    def test_default_output_dir_is_inside_the_project(self):
        self.assertEqual(synthetic_cli.DEFAULT_OUTPUT_DIR, PROJECT_ROOT / "data" / "synthetic")


if __name__ == "__main__":
    unittest.main()
