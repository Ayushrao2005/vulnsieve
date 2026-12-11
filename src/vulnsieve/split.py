"""Time-based dev/test split for the Job 1 evaluation.

The cutoff is a PARAMETER. We do not freeze the split in Phase 0. The final
cutoff will be chosen (and the split frozen) at the start of Phase 3, before
any LLM call, once we know which models we use and their training cutoffs.

Pools (Job-1-eligible advisories only: reviewed, not withdrawn, all packages have symbols):
    test pool  = published ON or AFTER the cutoff  -> what the model cannot have memorised
    dev  pool  = published BEFORE the cutoff       -> for prompt tuning (may be memorised!)

Alias-date rule (optional, used for the Phase 3 freeze): with --alias-dates, an advisory's date is
the EARLIEST of its Go `published` date and the GitHub publish date of each GHSA alias
(fetched by `python -m vulnsieve.alias_dates`). A vulnerability public as a GHSA before the cutoff
may be in a model's training data, so it must not be in the test pool.

Usage:
    python -m vulnsieve.split --cutoff 2026-07-01 --dev-source after --alias-dates splits/job1_ghsa_dates.json --dry-run
    python -m vulnsieve.split --cutoff 2026-07-01 --dev-source after --alias-dates splits/job1_ghsa_dates.json

Writing refuses to overwrite an existing split (dev_ids.txt / test_ids.txt / split_meta.json):
the split is frozen once.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from vulnsieve import DATA_PROCESSED, SPLITS_DIR
from vulnsieve.alias_dates import load_ghsa_dates
from vulnsieve.parse import read_jsonl

SPLIT_FILES = ("dev_ids.txt", "test_ids.txt", "split_meta.json")

DEFAULT_DEV_SIZE = 60
MIN_TEST_SIZE = 150
DEFAULT_SEED = 42
DEFAULT_DEV_WINDOW_DAYS = 365
CANDIDATE_CUTOFFS = ["2024-07-01", "2025-01-01", "2025-07-01", "2026-01-01", "2026-04-01"]


def published_date(rec: dict[str, Any]) -> date:
    return datetime.fromisoformat(rec["published"]).astimezone(timezone.utc).date()


def effective_date(rec: dict[str, Any], alias_dates: Mapping[str, date] | None = None) -> date:
    """Go published date, or an earlier GHSA alias date if one is known."""
    d = published_date(rec)
    if alias_dates:
        for g in rec.get("ghsas") or []:
            if g in alias_dates and alias_dates[g] < d:
                d = alias_dates[g]
    return d


def _eligible(records: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted((r for r in records if r["job1_eligible"]), key=lambda r: r["id"])


def pools(
    records: Iterable[dict[str, Any]], cutoff: date, alias_dates: Mapping[str, date] | None = None
) -> tuple[list[dict], list[dict]]:
    """Return (before_cutoff, on_or_after_cutoff) eligible records, by effective date."""
    elig = _eligible(records)
    before = [r for r in elig if effective_date(r, alias_dates) < cutoff]
    after = [r for r in elig if effective_date(r, alias_dates) >= cutoff]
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
    alias_dates: Mapping[str, date] | None = None,
) -> dict[str, Any]:
    """Build a split. dev_source="before": dev sampled from the window before the
    cutoff; "after": dev sampled from the after-cutoff pool, the rest is test."""
    rng = random.Random(seed)
    before, after = pools(records, cutoff, alias_dates)
    if dev_source == "before":
        start = cutoff - timedelta(days=dev_window_days)
        window = [r["id"] for r in before if effective_date(r, alias_dates) >= start]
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
    _, after_go_only = pools(records, cutoff)
    moved = sorted({r["id"] for r in after_go_only} - {r["id"] for r in after})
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
            "alias_rule": "earliest of Go published and GHSA published" if alias_dates else None,
            "n_moved_before_cutoff_by_alias_rule": len(moved),
            "moved_before_cutoff_by_alias_rule": moved,
        },
    }


class SplitExistsError(RuntimeError):
    pass


def write_split(split: dict[str, Any], out_dir: Path, snapshot: dict[str, Any] | None = None) -> None:
    existing = [f for f in SPLIT_FILES if (out_dir / f).exists()]
    if existing:
        raise SplitExistsError(f"refusing to overwrite a frozen split in {out_dir}: {existing}")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "dev_ids.txt").write_text("\n".join(split["dev_ids"]) + "\n", encoding="utf-8", newline="\n")
    (out_dir / "test_ids.txt").write_text("\n".join(split["test_ids"]) + "\n", encoding="utf-8", newline="\n")
    meta = dict(split["meta"], snapshot=snapshot)
    (out_dir / "split_meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--cutoff", required=True, type=date.fromisoformat, help="YYYY-MM-DD")
    p.add_argument("--dev-size", type=int, default=DEFAULT_DEV_SIZE)
    p.add_argument("--seed", type=int, default=DEFAULT_SEED)
    p.add_argument("--dev-source", choices=["before", "after"], default="before")
    p.add_argument("--dev-window-days", type=int, default=DEFAULT_DEV_WINDOW_DAYS)
    p.add_argument("--advisories", type=Path, default=DATA_PROCESSED / "advisories.jsonl")
    p.add_argument("--out-dir", type=Path, default=SPLITS_DIR)
    p.add_argument("--alias-dates", type=Path, default=None, help="JSON from vulnsieve.alias_dates")
    p.add_argument("--dry-run", action="store_true", help="print the split summary, write nothing")
    args = p.parse_args(argv)

    records = read_jsonl(args.advisories)
    alias_dates = load_ghsa_dates(args.alias_dates) if args.alias_dates else None
    split = make_split(records, args.cutoff, args.dev_size, args.seed, args.dev_source, args.dev_window_days,
                       alias_dates)
    if args.alias_dates:
        split["meta"]["alias_dates_file"] = args.alias_dates.name
        split["meta"]["alias_dates_sha256"] = hashlib.sha256(args.alias_dates.read_bytes()).hexdigest()
    manifest_path = args.advisories.parent.parent / "raw" / "manifest.json"
    snapshot = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else None
    if split["meta"]["test_below_minimum"]:
        print(f"WARNING: only {split['meta']['n_test']} test advisories (< {MIN_TEST_SIZE})", file=sys.stderr)
    if not args.dry_run:
        if split["meta"]["test_below_minimum"]:
            print("refusing to freeze a split below the test minimum", file=sys.stderr)
            return 2
        write_split(split, args.out_dir, snapshot)
    print(json.dumps(split["meta"], indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
