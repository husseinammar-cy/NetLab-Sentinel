"""Synthetic dataset generator for NetLab Sentinel (phase B, v0.2.0: generation only).

Every window is simulated at the level of HTTP requests, following the real
honeypot event relationship:

* each request yields one ``http_request`` event;
* ``POST /login`` additionally yields a ``login_attempt`` event;
* ``GET /admin`` additionally yields a ``sensitive_path_probe`` event.

The six features are then computed FROM those request records with the same
semantics as ``services/ai_engine/features.py`` (see ``features_from_requests``).
See ``profiles.py`` for the behavioural assumptions and the full event model.

The output is SYNTHETIC. It is not real attack traffic.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, List, Mapping, Optional, Tuple

import numpy as np
import pandas as pd

from .profiles import (
    ADMIN_PATH_ID,
    CLASS_PROFILES,
    COLUMNS,
    DEFAULT_CLASS_DISTRIBUTION,
    FEATURE_COLUMNS,
    GET_IDX,
    LABELS,
    LOGIN_PATH_ID,
    MAX_UNIQUE_METHODS,
    METHODS,
    POOL_OFFSETS,
    POOL_SIZES,
    POST_IDX,
    TOTAL_PATHS,
    WINDOW_MINUTES,
    Archetype,
)

_MAX_SCENARIO_ATTEMPTS = 200
_EDGE_FACTOR_RANGE = (0.15, 1.0)   # activity share in the first/last window
_WINDOW_COUNT_DISPERSION = 1.5     # NegBin size for scenario length

# Requests of one window: (method indices, path ids), two equally long arrays.
Requests = Tuple[np.ndarray, np.ndarray]


# ---------------------------------------------------------------------------
# Feature semantics (mirrors features.py on the honeypot's event records)
# ---------------------------------------------------------------------------
def features_from_requests(methods: np.ndarray, paths: np.ndarray) -> Dict[str, float]:
    """Compute the six features of one window from its HTTP request records.

    Event records implied by the requests:

    * one ``http_request`` per request            -> request_count
    * one ``login_attempt`` per ``POST /login``   -> login_attempts
    * one ``sensitive_path_probe`` per ``GET /admin`` -> sensitive_probes

    ``unique_paths`` / ``unique_methods`` are distinct values over ALL event
    records. A ``login_attempt`` / ``sensitive_path_probe`` record describes
    the same request as its ``http_request`` record, so it contributes no new
    path or method; counting the request records is therefore equivalent and
    avoids artificial extra values from duplicate annotations.
    """
    login_mask = (methods == POST_IDX) & (paths == LOGIN_PATH_ID)
    probe_mask = (methods == GET_IDX) & (paths == ADMIN_PATH_ID)
    request_count = int(len(paths))
    return {
        "request_count": request_count,
        "login_attempts": int(login_mask.sum()),
        "sensitive_probes": int(probe_mask.sum()),
        "unique_paths": int(len(np.unique(paths))),
        "unique_methods": int(len(np.unique(methods))),
        "requests_per_minute": request_count / WINDOW_MINUTES,
    }


# ---------------------------------------------------------------------------
# Sampling helpers
# ---------------------------------------------------------------------------
def _sample_count(rng: np.random.Generator, mean: float, dispersion: float) -> int:
    """Poisson (dispersion = inf) or Negative-Binomial (Gamma-Poisson) draw."""
    if mean <= 0:
        return 0
    if math.isinf(dispersion):
        lam = mean
    else:
        lam = rng.gamma(shape=dispersion, scale=mean / dispersion)
    return int(rng.poisson(lam))


@dataclass
class _Group:
    """A pool of paths the actor targets with its non-annotated requests."""

    path_ids: np.ndarray
    path_probs: np.ndarray
    method_idx: np.ndarray
    method_probs: np.ndarray


@dataclass
class _Actor:
    scale: float
    shares: np.ndarray        # share of non-annotated requests per group
    groups: List[_Group]


def _build_actor(rng: np.random.Generator, arch: Archetype) -> _Actor:
    sigma = arch.actor_sigma
    scale = float(rng.lognormal(-0.5 * sigma * sigma, sigma))  # mean 1
    model = arch.other_requests

    rep_idx = [METHODS.index(model.methods.primary)]
    rep_w = [1.0]
    for name, inclusion, weight in model.methods.extras:
        if rng.random() < inclusion:
            rep_idx.append(METHODS.index(name))
            rep_w.append(weight)

    shares: List[float] = []
    groups: List[_Group] = []
    for target in model.paths:
        size = POOL_SIZES[target.pool]
        breadth = rng.lognormal(math.log(target.breadth_median), target.breadth_sigma)
        k = int(min(size, max(1, round(breadth))))
        ids = POOL_OFFSETS[target.pool] + rng.choice(size, size=k, replace=False)
        weights = np.arange(1, k + 1, dtype=float) ** (-target.skew)

        pairs = list(zip(rep_idx, rep_w))
        if target.pool == "login_page":
            # POST /login is a login attempt, so plain requests to /login never use POST.
            pairs = [(i, w) for i, w in pairs if i != POST_IDX]
            if not pairs:
                raise ValueError(f"archetype '{arch.name}': no non-POST method left for /login")
        method_w = np.asarray([w for _, w in pairs], dtype=float)

        groups.append(
            _Group(
                path_ids=np.asarray(ids),
                path_probs=weights / weights.sum(),
                method_idx=np.asarray([i for i, _ in pairs]),
                method_probs=method_w / method_w.sum(),
            )
        )
        shares.append(target.share)

    share_arr = np.asarray(shares, dtype=float)
    return _Actor(scale, share_arr / share_arr.sum(), groups)


def _simulate_requests(
    rng: np.random.Generator, actor: _Actor, n_other: int, n_login: int, n_probe: int
) -> Requests:
    """Materialise one window as (method, path) request records."""
    method_parts: List[np.ndarray] = []
    path_parts: List[np.ndarray] = []

    if n_other > 0:
        per_group = rng.multinomial(n_other, actor.shares)
        for count, group in zip(per_group, actor.groups):
            if count == 0:
                continue
            count = int(count)
            paths = np.repeat(group.path_ids, rng.multinomial(count, group.path_probs))
            methods = np.repeat(group.method_idx, rng.multinomial(count, group.method_probs))
            rng.shuffle(methods)  # pair methods with paths at random
            method_parts.append(methods)
            path_parts.append(paths)

    if n_login > 0:  # POST /login (carries a login_attempt annotation)
        method_parts.append(np.full(n_login, POST_IDX, dtype=np.int64))
        path_parts.append(np.full(n_login, LOGIN_PATH_ID, dtype=np.int64))
    if n_probe > 0:  # GET /admin (carries a sensitive_path_probe annotation)
        method_parts.append(np.full(n_probe, GET_IDX, dtype=np.int64))
        path_parts.append(np.full(n_probe, ADMIN_PATH_ID, dtype=np.int64))

    return np.concatenate(method_parts), np.concatenate(path_parts)


# ---------------------------------------------------------------------------
# Scenario generation
# ---------------------------------------------------------------------------
def _generate_scenario(
    rng: np.random.Generator, arch: Archetype, keep_requests: bool = False
) -> List[Dict[str, object]]:
    n_windows = 1 + min(
        arch.max_windows - 1,
        _sample_count(rng, arch.extra_windows_mean, _WINDOW_COUNT_DISPERSION),
    )

    for _ in range(_MAX_SCENARIO_ATTEMPTS):
        actor = _build_actor(rng, arch)

        # The first/last window are only partly covered by the activity.
        edge = np.ones(n_windows)
        if n_windows == 1:
            edge[0] = rng.uniform(*_EDGE_FACTOR_RANGE)
        else:
            edge[0], edge[-1] = rng.uniform(*_EDGE_FACTOR_RANGE, size=2)

        rows: List[Dict[str, object]] = []
        for w in range(n_windows):
            factor = actor.scale * edge[w]
            login_mult = probe_mult = 1.0
            if arch.mix is not None:
                share = rng.beta(*arch.mix)
                login_mult, probe_mult = 2.0 * share, 2.0 * (1.0 - share)

            other, login, probe = arch.other_requests.count, arch.login_attempts, arch.sensitive_probes
            n_other = _sample_count(rng, other.mean * factor, other.dispersion)
            n_login = _sample_count(rng, login.mean * factor * login_mult, login.dispersion)
            n_probe = _sample_count(rng, probe.mean * factor * probe_mult, probe.dispersion)

            if n_other + n_login + n_probe == 0:
                continue  # a window without any request cannot exist (zero truncation)

            methods, paths = _simulate_requests(rng, actor, n_other, n_login, n_probe)
            feats = features_from_requests(methods, paths)
            if feats["login_attempts"] != n_login or feats["sensitive_probes"] != n_probe:
                raise RuntimeError(
                    f"archetype '{arch.name}': plain requests produced an annotated request; "
                    "profile is inconsistent with the honeypot rules"
                )

            row: Dict[str, object] = {"window_index": w, "archetype": arch.name, **feats}
            if keep_requests:
                row["_requests"] = (methods, paths)
            rows.append(row)
        if rows:
            return rows

    raise RuntimeError(
        f"archetype '{arch.name}' produced no non-empty window after "
        f"{_MAX_SCENARIO_ATTEMPTS} attempts; its profile means are too low"
    )


# ---------------------------------------------------------------------------
# Class targets
# ---------------------------------------------------------------------------
def _row_targets(n_samples: int, distribution: Optional[Mapping[str, float]]) -> Dict[str, int]:
    """Rows per class, exactly summing to n_samples (largest-remainder rounding)."""
    if isinstance(n_samples, bool) or not isinstance(n_samples, (int, np.integer)) or n_samples <= 0:
        raise ValueError("n_samples must be a positive integer")
    dist = dict(DEFAULT_CLASS_DISTRIBUTION if distribution is None else distribution)
    if set(dist) != set(LABELS):
        raise ValueError(f"class_distribution must have exactly the keys {list(LABELS)}")
    values = np.array([dist[label] for label in LABELS], dtype=float)
    if not np.all(np.isfinite(values)) or np.any(values < 0) or values.sum() <= 0:
        raise ValueError("class_distribution values must be finite, non-negative and not all zero")

    exact = int(n_samples) * values / values.sum()
    base = np.floor(exact).astype(int)
    remainder = int(n_samples) - int(base.sum())
    order = sorted(range(len(LABELS)), key=lambda i: (-(exact[i] - base[i]), i))
    for i in order[:remainder]:
        base[i] += 1
    return {label: int(count) for label, count in zip(LABELS, base)}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def _build(
    n_samples: int,
    seed: int,
    class_distribution: Optional[Mapping[str, float]],
    keep_requests: bool,
) -> Tuple[pd.DataFrame, List[Requests]]:
    targets = _row_targets(n_samples, class_distribution)
    rng = np.random.default_rng(seed)

    scenarios: List[Tuple[str, List[Dict[str, object]]]] = []
    for label in LABELS:
        profile = CLASS_PROFILES[label]
        weights = np.array([a.weight for a in profile.archetypes], dtype=float)
        weights /= weights.sum()
        remaining = targets[label]
        while remaining > 0:
            arch = profile.archetypes[int(rng.choice(len(weights), p=weights))]
            rows = _generate_scenario(rng, arch, keep_requests)[:remaining]
            remaining -= len(rows)
            scenarios.append((label, rows))

    # Opaque ids assigned after shuffling, so the id carries no class information.
    order = rng.permutation(len(scenarios))
    records: List[Dict[str, object]] = []
    requests: List[Requests] = []
    for new_id, idx in enumerate(order, start=1):
        label, rows = scenarios[int(idx)]
        sid = f"S{new_id:06d}"
        for row in rows:
            row = dict(row)
            req = row.pop("_requests", None)
            records.append({"scenario_id": sid, **row, "label": label})
            if keep_requests:
                requests.append(req)  # type: ignore[arg-type]

    df = pd.DataFrame.from_records(records, columns=list(COLUMNS))
    int_cols = ["window_index", "request_count", "login_attempts",
                "sensitive_probes", "unique_paths", "unique_methods"]
    df[int_cols] = df[int_cols].astype("int64")
    df["requests_per_minute"] = df["requests_per_minute"].astype("float64")
    return df, requests


def generate_dataset(
    n_samples: int = 6000,
    seed: int = 42,
    class_distribution: Optional[Mapping[str, float]] = None,
) -> pd.DataFrame:
    """Generate a synthetic dataset.

    Parameters
    ----------
    n_samples:
        Exact number of rows (5-minute windows) to produce.
    seed:
        Seed of the random generator; same arguments give the same data
        (for the same numpy version).
    class_distribution:
        Mapping label -> proportion of rows. Must contain all four labels.
        Defaults to ``DEFAULT_CLASS_DISTRIBUTION``.

    Returns
    -------
    DataFrame with columns ``COLUMNS``. ``scenario_id`` identifies the actor;
    all windows of one scenario share a label and must stay in the same
    train/validation/test partition.
    """
    df, _ = _build(n_samples, seed, class_distribution, keep_requests=False)
    return df


def generate_dataset_with_requests(
    n_samples: int = 1000,
    seed: int = 42,
    class_distribution: Optional[Mapping[str, float]] = None,
) -> Tuple[pd.DataFrame, List[Requests]]:
    """Same data as ``generate_dataset`` plus the underlying request records.

    ``requests[i]`` belongs to row ``i`` of the DataFrame and is a pair of
    equally long arrays (method indices into ``METHODS``, path ids). Intended
    for verification (tests re-derive the features from these records); the
    CSV output never contains them.
    """
    return _build(n_samples, seed, class_distribution, keep_requests=True)


def validate_dataset(df: pd.DataFrame) -> List[str]:
    """Return a list of human-readable violations (empty list = valid)."""
    problems: List[str] = []

    missing = [c for c in COLUMNS if c not in df.columns]
    if missing:
        return [f"missing columns: {missing}"]
    if df.empty:
        return ["dataset is empty"]
    if df[list(COLUMNS)].isna().any().any():
        problems.append("dataset contains missing values")

    count_cols = ["request_count", "login_attempts", "sensitive_probes",
                  "unique_paths", "unique_methods"]
    for col in count_cols + ["window_index"]:
        values = df[col]
        if not np.array_equal(values, values.round()):
            problems.append(f"{col} contains non-integer values")
        if (values < 0).any():
            problems.append(f"{col} contains negative values")

    bad_labels = sorted(set(df["label"]) - set(LABELS))
    if bad_labels:
        problems.append(f"unknown labels: {bad_labels}")

    if not np.allclose(df["requests_per_minute"], df["request_count"] / WINDOW_MINUTES):
        problems.append("requests_per_minute != request_count / window minutes")

    rc, la, sp = df["request_count"], df["login_attempts"], df["sensitive_probes"]
    other = rc - la - sp  # requests without annotation

    if (rc < 1).any():
        problems.append("window without any HTTP request")
    if (other < 0).any():
        problems.append("login_attempts + sensitive_probes exceeds request_count "
                        "(an annotation without its own request, or one request counted twice)")

    # /login and /admin are single paths; POST and GET are their only annotated methods.
    present = (la > 0).astype(int) + (sp > 0).astype(int)
    spare = other.clip(lower=0)
    min_distinct = np.maximum(present, 1)
    for col, cap in (("unique_paths", TOTAL_PATHS), ("unique_methods", MAX_UNIQUE_METHODS)):
        upper = np.minimum(present + spare, cap)
        if ((df[col] < min_distinct) | (df[col] > upper)).any():
            problems.append(f"{col} outside the range allowed by the request counts")

    if df.duplicated(subset=["scenario_id", "window_index"]).any():
        problems.append("duplicate (scenario_id, window_index)")
    if (df.groupby("scenario_id")["label"].nunique() > 1).any():
        problems.append("a scenario carries more than one label")

    arch_to_label = {a.name: label for label, p in CLASS_PROFILES.items() for a in p.archetypes}
    unknown_arch = sorted(set(df["archetype"]) - set(arch_to_label))
    if unknown_arch:
        problems.append(f"unknown archetypes: {unknown_arch}")
    elif (df["archetype"].map(arch_to_label) != df["label"]).any():
        problems.append("archetype does not belong to the row's label")

    return problems


def summarize_dataset(df: pd.DataFrame) -> Dict[str, object]:
    """Row/scenario counts per class, for reports."""
    rows = df["label"].value_counts().reindex(list(LABELS), fill_value=0)
    scenarios = df.groupby("label")["scenario_id"].nunique().reindex(list(LABELS), fill_value=0)
    return {
        "rows_per_class": {k: int(v) for k, v in rows.items()},
        "scenarios_per_class": {k: int(v) for k, v in scenarios.items()},
        "row_fraction_per_class": {k: round(float(v) / len(df), 4) for k, v in rows.items()},
    }


__all__ = [
    "generate_dataset",
    "generate_dataset_with_requests",
    "features_from_requests",
    "validate_dataset",
    "summarize_dataset",
    "FEATURE_COLUMNS",
    "LABELS",
]
