"""Behavioural profiles for the NetLab Sentinel synthetic dataset generator (v0.2.0).

IMPORTANT - READ THIS FIRST
---------------------------
Everything in this file is a *modelling assumption* written by the project
author. None of the numbers below were measured from real attack traffic. The
data produced from these profiles is SYNTHETIC and must never be presented as
real attack traffic or as evidence of detection capability on real attacks
(see docs/ml/DATASET.md).

Event model (verified against the live Honeypot and features.py)
----------------------------------------------------------------
* Every HTTP request produces one ``http_request`` event.
* ``POST /login`` ADDITIONALLY produces one ``login_attempt`` event.
* ``GET /admin``  ADDITIONALLY produces one ``sensitive_path_probe`` event.

``login_attempt`` and ``sensitive_path_probe`` are therefore *annotations of an
HTTP request*, never independent requests. Consequences used throughout the
generator and its tests:

* ``request_count``  = number of HTTP requests (it already contains the login
  and admin requests).
* ``login_attempts`` = number of ``POST /login`` requests.
* ``sensitive_probes`` = number of ``GET /admin`` requests.
* ``POST /login`` and ``GET /admin`` differ in method and path, so one request
  can never carry both annotations:
  ``request_count >= login_attempts + sensitive_probes``.
* ``unique_paths`` / ``unique_methods`` are the distinct paths / methods over
  all event records of the window. An annotation record describes the same
  request as its ``http_request`` record, so it can never add a new path or
  method; the values are computed from the underlying request records.
* A window exists only if it has at least one request.

Window = one source IP in one 5-minute window (``WINDOW_SECONDS = 300``),
exactly like ``services/ai_engine/features.py``; ``requests_per_minute`` is
``request_count / 5``.

How a window is produced (mechanism, not arbitrary noise)
---------------------------------------------------------
A *scenario* is one actor (one source IP) observed over several consecutive
windows, drawn from one *archetype* of one class (e.g. NORMAL /
forgetful_user, BRUTE_FORCE / low_and_slow).

* Per window the generator draws three counts: ``POST /login`` requests,
  ``GET /admin`` requests, and *other* requests (no annotation). The three are
  Negative-Binomial (a Gamma-Poisson mixture) or Poisson, with a mean scaled by
  (a) a Log-normal per-actor intensity and (b) a partial-window factor for the
  first/last window of a scenario.
* The requests are then materialised as (method, path) pairs. ``/login`` and
  ``/admin`` are single fixed paths; other requests are spread over the actor's
  own set of site pages and non-existent paths (404s), plus non-POST requests
  to ``/login`` (e.g. loading the login page). The features are computed FROM
  those request records, so ``unique_paths`` and ``unique_methods`` saturate
  naturally and every constraint holds by construction.
* A window without any request cannot exist, so such windows are dropped (zero
  truncation).

Classes overlap only through behaviour that really overlaps: forgetful users
mistyping passwords, benign crawlers touching many paths, curious visitors
requesting /admin, low-and-slow attackers, and combined attackers who shift
effort between guessing and probing from window to window.

Modelling choices NOT verified against the honeypot (flagged for review)
------------------------------------------------------------------------
* /login and /admin are the only annotated paths (as stated: POST /login and
  GET /admin); no other "sensitive" path is modelled.
* Non-POST requests to /login (e.g. GET /login) are plain ``http_request``
  records; requests to /admin with a method other than GET are not generated.
* Annotation records carry the same path/method as their request (or none), so
  they add nothing to unique_paths / unique_methods.
* The intensities below were carried over unchanged from v0.1.0. What changed
  is their meaning: the former "http_request" mean is now the mean of
  *non-annotated* requests, so request_count is now larger than in v0.1.0.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

GENERATOR_VERSION = "0.2.0"

SYNTHETIC_NOTICE = (
    "SYNTHETIC DATA. Generated from hand-designed behavioural profiles; it is "
    "NOT real attack traffic and does not fully represent real attacks. "
    "Performance on this data is not evidence of real-world detection "
    "capability."
)

# Mirrors services/ai_engine/features.py (WINDOW_SECONDS = 300). It is not
# imported on purpose so the generator stays independent of that module; a
# unit test cross-checks the two values when features.py is importable.
WINDOW_SECONDS = 300
WINDOW_MINUTES = WINDOW_SECONDS / 60.0

NORMAL = "NORMAL"
BRUTE_FORCE = "BRUTE_FORCE"
RECONNAISSANCE = "RECONNAISSANCE"
COMBINED_ATTACK = "COMBINED_ATTACK"
LABELS: Tuple[str, ...] = (NORMAL, BRUTE_FORCE, RECONNAISSANCE, COMBINED_ATTACK)

# Default class mix (share of records). Configurable per call.
DEFAULT_CLASS_DISTRIBUTION: Dict[str, float] = {
    NORMAL: 0.40,
    BRUTE_FORCE: 0.20,
    RECONNAISSANCE: 0.20,
    COMBINED_ATTACK: 0.20,
}

FEATURE_COLUMNS: Tuple[str, ...] = (
    "request_count",
    "login_attempts",
    "sensitive_probes",
    "unique_paths",
    "unique_methods",
    "requests_per_minute",
)
# Bookkeeping columns. They are NOT features and must never be used for training.
METADATA_COLUMNS: Tuple[str, ...] = ("scenario_id", "window_index", "archetype")
LABEL_COLUMN = "label"
COLUMNS: Tuple[str, ...] = METADATA_COLUMNS + FEATURE_COLUMNS + (LABEL_COLUMN,)

# ---------------------------------------------------------------------------
# Methods, paths and the annotation rules of the honeypot
# ---------------------------------------------------------------------------
METHODS: Tuple[str, ...] = ("GET", "POST", "HEAD", "OPTIONS", "PUT", "DELETE", "PATCH")
MAX_UNIQUE_METHODS = len(METHODS)
GET_IDX = METHODS.index("GET")
POST_IDX = METHODS.index("POST")

# Abstract path universe: integer ids. The names are illustrative only.
LOGIN_PATH_ID = 0   # "/login"
ADMIN_PATH_ID = 1   # "/admin"
POOL_ORDER: Tuple[str, ...] = ("login_page", "pages", "unknown")
POOL_SIZES: Dict[str, int] = {
    "login_page": 1,   # /login itself (non-POST requests only; POST is a login attempt)
    "pages": 30,       # ordinary site pages and assets
    "unknown": 400,    # non-existent paths (404s, directory brute-forcing)
}
POOL_OFFSETS: Dict[str, int] = {"login_page": LOGIN_PATH_ID, "pages": 2, "unknown": 32}
TOTAL_PATHS = 2 + POOL_SIZES["pages"] + POOL_SIZES["unknown"]


def path_name(path_id: int) -> str:
    """Illustrative URL path for a path id."""
    if path_id == LOGIN_PATH_ID:
        return "/login"
    if path_id == ADMIN_PATH_ID:
        return "/admin"
    if path_id < POOL_OFFSETS["unknown"]:
        return f"/page/{path_id - POOL_OFFSETS['pages']}"
    return f"/x/{path_id - POOL_OFFSETS['unknown']}"


def is_login_attempt(method: str, path_id: int) -> bool:
    """Honeypot rule: POST /login additionally generates a login_attempt event."""
    return method == "POST" and path_id == LOGIN_PATH_ID


def is_sensitive_probe(method: str, path_id: int) -> bool:
    """Honeypot rule: GET /admin additionally generates a sensitive_path_probe event."""
    return method == "GET" and path_id == ADMIN_PATH_ID


EVENT_SEMANTICS: Dict[str, object] = {
    "http_request": "one record per HTTP request",
    "login_attempt": "one extra record for every POST /login request (annotation of that request)",
    "sensitive_path_probe": "one extra record for every GET /admin request (annotation of that request)",
    "request_count": "number of http_request records = number of HTTP requests (includes login and admin requests)",
    "login_attempts": "number of login_attempt records = number of POST /login requests",
    "sensitive_probes": "number of sensitive_path_probe records = number of GET /admin requests",
    "requests_per_minute": "request_count / 5",
    "unique_paths_unique_methods": "distinct paths / methods over all event records; annotation records describe the "
                                   "same request, so they add no new values; computed from the request records",
    "invariants": [
        "request_count >= 1 for every window",
        "request_count >= login_attempts + sensitive_probes (no request is both; no annotation without a request)",
        "unique_paths and unique_methods are at least the number of distinct annotated paths/methods present",
        "without other requests, unique_paths and unique_methods equal the number of annotation kinds present",
    ],
    "unverified_modelling_choices": [
        "/login and /admin are the only annotated paths",
        "non-POST requests to /login are plain http_request records; non-GET requests to /admin are not generated",
        "annotation records carry the same path/method as their request, or none",
    ],
}


# ---------------------------------------------------------------------------
# Dataclasses describing a profile
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CountSpec:
    """Mean events per window for a fully active window of a typical actor.

    ``dispersion`` is the Negative-Binomial size r (variance = mean + mean^2/r,
    smaller r = burstier). ``math.inf`` means plain Poisson.
    """

    mean: float
    dispersion: float = math.inf


@dataclass(frozen=True)
class PathTarget:
    """Which pool the actor's non-annotated requests hit and how broadly."""

    pool: str
    share: float            # fraction of the actor's other requests hitting the pool
    breadth_median: float   # median number of distinct paths the actor targets
    breadth_sigma: float    # Log-normal sigma of that number across actors
    skew: float             # Zipf exponent over targeted paths (0 = uniform)


@dataclass(frozen=True)
class MethodProfile:
    """HTTP-method repertoire of an actor for its non-annotated requests.

    ``extras`` is a tuple of (method, inclusion_probability, relative_weight).
    The primary method is always in the repertoire with weight 1.0. The
    primary must not be POST (POST requests to /login are login attempts).
    """

    primary: str
    extras: Tuple[Tuple[str, float, float], ...] = ()


@dataclass(frozen=True)
class RequestModel:
    """Requests that carry NO annotation (everything except POST /login, GET /admin)."""

    count: CountSpec
    paths: Tuple[PathTarget, ...]
    methods: MethodProfile


@dataclass(frozen=True)
class Archetype:
    name: str
    weight: float                    # share of this class's scenarios
    extra_windows_mean: float        # scenario length = 1 + NegBin(mean, r=1.5)
    max_windows: int
    actor_sigma: float               # Log-normal sigma of per-actor intensity
    other_requests: RequestModel     # non-annotated requests per window
    login_attempts: CountSpec        # POST /login requests per window
    sensitive_probes: CountSpec      # GET /admin requests per window
    # Only for combined attacks: per-window Beta(a, b) share that moves effort
    # between guessing passwords and probing /admin.
    mix: Optional[Tuple[float, float]] = None


@dataclass(frozen=True)
class ClassProfile:
    label: str
    description: str
    archetypes: Tuple[Archetype, ...]


# ---------------------------------------------------------------------------
# Small builders to keep the tables below readable
# ---------------------------------------------------------------------------
def _p(pool: str, share: float, median: float, sigma: float = 0.5, skew: float = 1.0) -> PathTarget:
    return PathTarget(pool, share, median, sigma, skew)


def _m(primary: str, *extras: Tuple[str, float, float]) -> MethodProfile:
    return MethodProfile(primary, tuple(extras))


def _req(mean: float, dispersion: float, paths: Tuple[PathTarget, ...], methods: MethodProfile) -> RequestModel:
    return RequestModel(CountSpec(mean, dispersion), paths, methods)


INF = math.inf

# Method repertoires of non-annotated requests (primary is never POST)
M_HUMAN = _m("GET", ("POST", 0.35, 0.10), ("HEAD", 0.03, 0.02), ("OPTIONS", 0.02, 0.02))
M_BOT = _m("GET", ("HEAD", 0.60, 0.30), ("POST", 0.05, 0.05))
M_SCANNER = _m(
    "GET",
    ("HEAD", 0.50, 0.30), ("OPTIONS", 0.40, 0.20), ("POST", 0.50, 0.20),
    ("PUT", 0.15, 0.05), ("DELETE", 0.15, 0.05), ("PATCH", 0.05, 0.03),
)

# Non-POST requests to /login (loading or checking the login page): single path.
_LOGIN_PAGE = "login_page"


# ---------------------------------------------------------------------------
# NORMAL
# ---------------------------------------------------------------------------
_NORMAL = ClassProfile(
    NORMAL,
    "Legitimate visitors plus benign automation. Mostly quiet, but includes "
    "forgetful users (several mistyped passwords), health checks and crawlers "
    "(high volume or path diversity) and curious visitors (a few GET /admin).",
    (
        Archetype(
            "casual_browser", 0.45, 1.0, 6, 0.6,
            _req(9, 2.0, (_p("pages", 0.93, 5), _p(_LOGIN_PAGE, 0.03, 1, 0.0, 0.0), _p("unknown", 0.04, 1, 0.0, 0.0)), M_HUMAN),
            CountSpec(0.12), CountSpec(0.02),
        ),
        Archetype(
            "heavy_session", 0.15, 1.5, 6, 0.6,
            _req(38, 2.0, (_p("pages", 0.95, 12), _p("unknown", 0.05, 2, 0.4, 0.5)), M_HUMAN),
            CountSpec(0.20), CountSpec(0.03),
        ),
        Archetype(
            "forgetful_user", 0.10, 0.6, 3, 0.5,
            _req(6, 3.0, (_p("pages", 0.80, 3), _p(_LOGIN_PAGE, 0.20, 1, 0.0, 0.0)), M_HUMAN),
            CountSpec(2.5, 3.0), CountSpec(0.02),
        ),
        Archetype(
            "health_check", 0.12, 5.0, 12, 0.3,
            _req(40, 6.0, (_p("pages", 1.0, 1.5, 0.3, 0.0),), M_BOT),
            CountSpec(0.01), CountSpec(0.01),
        ),
        Archetype(
            "benign_crawler", 0.10, 2.0, 8, 0.6,
            _req(45, 1.5, (_p("pages", 0.60, 20, 0.3, 0.3), _p("unknown", 0.40, 15, 0.5, 0.3)), M_BOT),
            CountSpec(0.01), CountSpec(0.40),
        ),
        Archetype(
            "curious_visitor", 0.08, 0.5, 3, 0.6,
            _req(8, 2.0, (_p("pages", 0.85, 4), _p("unknown", 0.15, 2, 0.4, 0.5)), M_HUMAN),
            CountSpec(0.30), CountSpec(1.4, 2.0),
        ),
    ),
)

# ---------------------------------------------------------------------------
# BRUTE_FORCE
# ---------------------------------------------------------------------------
_BRUTE_FORCE = ClassProfile(
    BRUTE_FORCE,
    "Repeated password guessing against POST /login: elevated login_attempts "
    "(and therefore request_count) with little probing. Ranges from loud "
    "dictionary attacks to low-and-slow attempts close to forgetful-user levels.",
    (
        Archetype(
            "dictionary_bruteforce", 0.35, 3.0, 10, 0.7,
            _req(3, 2.0, (_p("pages", 0.60, 2), _p(_LOGIN_PAGE, 0.40, 1, 0.0, 0.0)), M_BOT),
            CountSpec(45, 1.5), CountSpec(0.15),
        ),
        Archetype(
            "low_and_slow", 0.25, 5.0, 12, 0.6,
            _req(4, 2.0, (_p("pages", 0.70, 2), _p(_LOGIN_PAGE, 0.30, 1, 0.0, 0.0)), M_BOT),
            CountSpec(6, 3.0), CountSpec(0.10),
        ),
        Archetype(
            "credential_stuffing", 0.20, 2.0, 8, 0.6,
            _req(14, 2.0, (_p("pages", 0.70, 4), _p(_LOGIN_PAGE, 0.30, 1, 0.0, 0.0)), M_BOT),
            CountSpec(22, 2.0), CountSpec(0.10),
        ),
        Archetype(
            "botnet_burst", 0.20, 0.4, 3, 0.9,
            _req(2, 2.0, (_p("pages", 0.50, 1, 0.0, 0.0), _p(_LOGIN_PAGE, 0.50, 1, 0.0, 0.0)), M_BOT),
            CountSpec(12, 2.0), CountSpec(0.05),
        ),
    ),
)

# ---------------------------------------------------------------------------
# RECONNAISSANCE
# ---------------------------------------------------------------------------
_RECONNAISSANCE = ClassProfile(
    RECONNAISSANCE,
    "Path discovery and admin probing: many distinct (mostly non-existent) "
    "paths and repeated GET /admin, little or no password guessing. Ranges "
    "from broad scanners to slow or targeted probing that can look like a "
    "curious visitor.",
    (
        Archetype(
            "directory_scanner", 0.35, 2.5, 8, 0.7,
            _req(14, 2.0, (_p("unknown", 0.75, 25, 0.5, 0.3), _p("pages", 0.25, 4)), M_BOT),
            CountSpec(0.05), CountSpec(16, 1.8),
        ),
        Archetype(
            "vulnerability_scanner", 0.25, 1.5, 6, 0.7,
            _req(35, 1.5, (_p("unknown", 0.70, 40, 0.5, 0.3), _p("pages", 0.30, 6)), M_SCANNER),
            CountSpec(0.30), CountSpec(30, 1.5),
        ),
        Archetype(
            "slow_recon", 0.25, 5.0, 12, 0.6,
            _req(6, 2.0, (_p("pages", 0.50, 4), _p("unknown", 0.50, 6, 0.5, 0.5)), M_BOT),
            CountSpec(0.03), CountSpec(3, 2.5),
        ),
        Archetype(
            "targeted_probe", 0.15, 1.0, 4, 0.6,
            _req(3, 2.0, (_p("pages", 0.80, 2), _p("unknown", 0.20, 1, 0.0, 0.0)), M_BOT),
            CountSpec(0.05), CountSpec(6, 2.0),
        ),
    ),
)

# ---------------------------------------------------------------------------
# COMBINED_ATTACK
# ---------------------------------------------------------------------------
_COMBINED = ClassProfile(
    COMBINED_ATTACK,
    "One actor both probing paths/GET /admin and guessing passwords on "
    "POST /login in the same windows. Per window the effort shifts between "
    "the two activities (Beta(2, 2) split), so some windows lean towards "
    "BRUTE_FORCE or RECONNAISSANCE while still belonging to a combined campaign.",
    (
        Archetype(
            "concurrent_toolkit", 0.30, 2.5, 8, 0.7,
            _req(22, 2.0, (_p("unknown", 0.50, 12, 0.5, 0.3), _p("pages", 0.30, 4), _p(_LOGIN_PAGE, 0.20, 1, 0.0, 0.0)), M_SCANNER),
            CountSpec(22, 2.0), CountSpec(14, 2.0), mix=(2.0, 2.0),
        ),
        Archetype(
            "discovery_then_guessing", 0.25, 3.0, 10, 0.7,
            _req(12, 2.0, (_p("unknown", 0.40, 8, 0.5, 0.4), _p("pages", 0.40, 3), _p(_LOGIN_PAGE, 0.20, 1, 0.0, 0.0)), M_BOT),
            CountSpec(12, 2.0), CountSpec(8, 2.0), mix=(2.0, 2.0),
        ),
        Archetype(
            "low_intensity_combined", 0.30, 4.0, 10, 0.6,
            _req(6, 2.0, (_p("pages", 0.50, 3), _p("unknown", 0.40, 4, 0.5, 0.5), _p(_LOGIN_PAGE, 0.10, 1, 0.0, 0.0)), M_BOT),
            CountSpec(5, 3.0), CountSpec(3.5, 2.5), mix=(2.0, 2.0),
        ),
        Archetype(
            "automated_framework", 0.15, 1.5, 6, 0.8,
            _req(45, 1.5, (_p("unknown", 0.55, 30, 0.5, 0.3), _p("pages", 0.25, 5), _p(_LOGIN_PAGE, 0.20, 1, 0.0, 0.0)), M_SCANNER),
            CountSpec(40, 1.5), CountSpec(25, 1.5), mix=(2.0, 2.0),
        ),
    ),
)

CLASS_PROFILES: Dict[str, ClassProfile] = {
    NORMAL: _NORMAL,
    BRUTE_FORCE: _BRUTE_FORCE,
    RECONNAISSANCE: _RECONNAISSANCE,
    COMBINED_ATTACK: _COMBINED,
}


def profiles_summary() -> Dict[str, object]:
    """JSON-serialisable description of every profile (used for dataset metadata)."""
    summary: Dict[str, object] = {}
    for label, profile in CLASS_PROFILES.items():
        archetypes = []
        for arch in profile.archetypes:
            archetypes.append(
                {
                    "name": arch.name,
                    "weight": arch.weight,
                    "extra_windows_mean": arch.extra_windows_mean,
                    "max_windows": arch.max_windows,
                    "actor_sigma": arch.actor_sigma,
                    "mean_requests_per_window": {
                        "other_non_annotated": arch.other_requests.count.mean,
                        "post_login": arch.login_attempts.mean,
                        "get_admin": arch.sensitive_probes.mean,
                    },
                    "dispersion_r": {
                        "other_non_annotated": _finite(arch.other_requests.count.dispersion),
                        "post_login": _finite(arch.login_attempts.dispersion),
                        "get_admin": _finite(arch.sensitive_probes.dispersion),
                    },
                    "login_probe_mix_beta": list(arch.mix) if arch.mix else None,
                }
            )
        summary[label] = {"description": profile.description, "archetypes": archetypes}
    return summary


def _finite(value: float) -> Optional[float]:
    """None stands for infinity (Poisson) so the summary stays valid JSON."""
    return None if math.isinf(value) else value
