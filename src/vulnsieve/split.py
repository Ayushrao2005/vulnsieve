"""Time-based dev/test split for the Job 1 evaluation.

The cutoff is a PARAMETER. We do not freeze the split in Phase 0. The final
cutoff will be chosen (and the split frozen) at the start of Phase 3, before
any LLM call, once we know which models we use and their training cutoffs.

Pools (Job-1-eligible advisories only: reviewed, not withdrawn, all packages have symbols):
    test pool  = published ON or AFTER the cutoff  -> what the model cannot have memorised
    dev  pool  = published BEFORE the cutoff       -> for prompt tuning (may be memorised!)

Usage (writes files only when you ask it to):
    python -m vulnsieve.split --cutoff 2026-01-01 --out-dir splits
    python -m vulnsieve.split --cutoff 2025-07-01 --dev-source after
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from vulnsieve import DATA_PROCESSED, SPLITS_DIR
from vulnsieve.parse import read_jsonl

DEFAULT_DEV_SIZE = 60
MIN_TEST_SIZE = 150
DEFAULT_SEED = 42
DEFAULT_DEV_WINDOW_DAYS = 365
CANDIDATE_CUTOFFS = ["2024-07-01", "2025-01-01", "2025-07-01", "2026-01-01", "2026-04-01"]


def published_date(rec: dict[str, Any]) -> date:
    return datetime.fromisoformat(rec["published"]).astimezone(timezone.utc).date()


def _eligible(records: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted((r for r in records if r["job1_eligible"]), key=lambda r: r["id"])


def pools(records: Iterable[dict[str, Any]], cutoff: date) -> tuple[list[dict], list[dict]]:
    """Return (before_cutoff, on_or_after_cutoff) eligible records."""
    elig = _eligible(records)
    before = [r for r in elig if published_date(r) < cutoff]
    after = [r for r in elig if published_date(r) >= cutoff]
    return before, after


def candidate_table(
    records: list[dict[str, Any]],
    cutoffs: Iterable[str] = CANDIDATE_CUTOFFS,
    dev_window_days: int = DEFAULT_DEV_WINDOW_DAYS,
    dev_size: int = DEFAULT_DEV_SIZE,
    min_test: int = MIN_TEST_SIZE,
) -> list[dict[str, Any]]:
    rows = []
    for c in cutoffs:
        cutoff = date.fromisoformat(c)
        before, after = pools(records, cutoff)
        window_start = cutoff - timedelta(days=dev_window_days)
        recent = [r for r in before if published_date(r) >= window_start]
        rows.append(
            {
                "cutoff": c,
                "test_pool_after_cutoff": len(after),
                "dev_pool_before_cutoff": len(before),
                f"dev_pool_last_{dev_window_days}d": len(recent),
                f"after_pool_ge_{min_test + dev_size}": len(after) >= min_test + dev_size,
            }
        )
    return rows


def make_split(
    records: list[dict[str, Any]],
    cutoff: date,
    dev_size: int = DEFAULT_DEV_SIZE,
    seed: int = DEFAULT_SEED,
    dev_source: str = "before",
    dev_window_days: int = DEFAULT_DEV_WINDOW_DAYS,
) -> dict[str, Any]:
    """Build a split. dev_source="before": dev sampled from the window before the
    cutoff; "after": dev sampled from the after-cutoff pool, the rest is test."""
    rng = random.Random(seed)
    before, after = pools(records, cutoff)
    if dev_source == "before":
        start = cutoff - timedelta(days=dev_window_days)
        window = [r["id"] for r in before if published_date(r) >= start]
        if len(window) < dev_size:  # not enough recent ones: widen to the whole pre-cutoff pool
            window = [r["id"] for r in before]
        dev = sorted(rng.sample(window, min(dev_size, len(window))))
        test = sorted(r["id"] for r in after)
    elif dev_source == "after":
        after_ids = [r["id"] for r in after]
        dev = sorted(rng.sample(after_ids, min(dev_size, len(after_ids))))
        dev_set = set(dev)
        test = sorted(i for i in after_ids if i not in dev_set)
    else:
        raise ValueError(f"dev_source must be 'before' or 'after', got {dev_source!r}")

    assert not set(dev) & set(test), "dev and test overlap"
    return {
        "dev_ids": dev,
        "test_ids": test,
        "meta": {
            "cutoff": cutoff.isoformat(),
            "dev_source": dev_source,
            "dev_size_requested": dev_size,
            "dev_window_days": dev_window_days,
            "seed": seed,
            "n_dev": len(dev),
            "n_test": len(test),
            "test_below_minimum": len(test) < MIN_TEST_SIZE,
        },
    }


def write_split(split: dict[str, Any], out_dir: Path, snapshot: dict[str, Any] | None = None) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "dev_ids.txt").write_text("\n".join(split["dev_ids"]) + "\n", encoding="utf-8")
    (out_dir / "test_ids.txt").write_text("\n".join(split["test_ids"]) + "\n", encoding="utf-8")
    meta = dict(split["meta"], snapshot=snapshot)
    (out_dir / "split_meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--cutoff", required=True, type=date.fromisoformat, help="YYYY-MM-DD")
    p.add_argument("--dev-size", type=int, default=DEFAULT_DEV_SIZE)
    p.add_argument("--seed", type=int, default=DEFAULT_SEED)
    p.add_argument("--dev-source", choices=["before", "after"], default="before")
    p.add_argument("--dev-window-days", type=int, default=DEFAULT_DEV_WINDOW_DAYS)
    p.add_argument("--advisories", type=Path, default=DATA_PROCESSED / "advisories.jsonl")
    p.add_argument("--out-dir", type=Path, default=SPLITS_DIR)
    args = p.parse_args(argv)

    records = read_jsonl(args.advisories)
    split = make_split(records, args.cutoff, args.dev_size, args.seed, args.dev_source, args.dev_window_days)
    manifest_path = args.advisories.parent.parent / "raw" / "manifest.json"
    snapshot = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else None
    write_split(split, args.out_dir, snapshot)
    print(json.dumps(split["meta"], indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
