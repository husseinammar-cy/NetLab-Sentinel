"""Command line entry point.

Run from the project root (no files are overwritten):

    PYTHONPATH=services/ai_engine python3 -m synthetic --n-samples 1200 --seed 42
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

import numpy as np
import pandas as pd

from .generator import generate_dataset, summarize_dataset, validate_dataset
from .profiles import (
    DEFAULT_CLASS_DISTRIBUTION,
    EVENT_SEMANTICS,
    FEATURE_COLUMNS,
    GENERATOR_VERSION,
    SYNTHETIC_NOTICE,
    WINDOW_SECONDS,
    profiles_summary,
)

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "data" / "synthetic"


def _parse_args(argv: Optional[List[str]]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python3 -m synthetic",
        description="Generate a SYNTHETIC NetLab Sentinel dataset (not real attack traffic).",
    )
    parser.add_argument("--n-samples", type=int, default=1200, help="number of rows (5-minute windows)")
    parser.add_argument("--seed", type=int, default=42, help="random seed")
    parser.add_argument(
        "--class-distribution", type=str, default=None,
        help='JSON, e.g. \'{"NORMAL":0.4,"BRUTE_FORCE":0.2,"RECONNAISSANCE":0.2,"COMBINED_ATTACK":0.2}\'',
    )
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--name", type=str, default="sample_phase_b_v2", help="file stem; never overwrites")
    parser.add_argument("--preview", type=int, default=12, help="rows to print")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = _parse_args(argv)
    distribution = json.loads(args.class_distribution) if args.class_distribution else None

    df = generate_dataset(args.n_samples, args.seed, distribution)
    problems = validate_dataset(df)
    if problems:
        print("Generated data failed validation:", *problems, sep="\n  - ", file=sys.stderr)
        return 2

    summary = summarize_dataset(df)
    meta = {
        "synthetic": True,
        "notice": SYNTHETIC_NOTICE,
        "generator_version": GENERATOR_VERSION,
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "seed": args.seed,
        "n_samples": int(len(df)),
        "window_seconds": WINDOW_SECONDS,
        "feature_columns": list(FEATURE_COLUMNS),
        "event_semantics": EVENT_SEMANTICS,
        "class_distribution_requested": distribution or DEFAULT_CLASS_DISTRIBUTION,
        **summary,
        "environment": {
            "python": platform.python_version(),
            "numpy": np.__version__,
            "pandas": pd.__version__,
        },
        "profiles": profiles_summary(),
    }

    out_dir: Path = args.output_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = out_dir / f"{args.name}.csv"
    meta_path = out_dir / f"{args.name}.meta.json"
    try:
        # Mode "x" fails if the file exists: existing data is never replaced.
        with open(csv_path, "x", newline="", encoding="utf-8") as fh:
            df.to_csv(fh, index=False)
        with open(meta_path, "x", encoding="utf-8") as fh:
            json.dump(meta, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
    except FileExistsError as exc:
        print(f"Refusing to overwrite existing file: {exc.filename}. Use another --name.", file=sys.stderr)
        return 1

    print(SYNTHETIC_NOTICE)
    print(f"\nWrote {csv_path}\nWrote {meta_path}\n")
    print("Rows per class:      ", summary["rows_per_class"])
    print("Scenarios per class: ", summary["scenarios_per_class"])
    print("\nSample rows:")
    with pd.option_context("display.width", 200, "display.max_columns", 20):
        print(df.head(args.preview).to_string(index=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
