"""Data-quality + Job 1 difficulty report. Every number here is computed, never typed.

Usage:
    python -m vulnsieve.report

Reads  data/processed/advisories.jsonl, data/raw/manifest.json
Writes reports/data_quality.json   all numbers (machine-readable)
       reports/difficulty.json     difficulty stats + per-advisory labels
       reports/REPORT.md           human-readable version of the two JSON files
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from vulnsieve import DATA_PROCESSED, DATA_RAW, REPORTS_DIR
from vulnsieve.difficulty import analyse
from vulnsieve.parse import read_jsonl
from vulnsieve.split import (
    CANDIDATE_CUTOFFS,
    DEFAULT_DEV_SIZE,
    DEFAULT_DEV_WINDOW_DAYS,
    MIN_TEST_SIZE,
    candidate_table,
    published_date,
)

SYMBOL_BUCKETS = [(1, 1), (2, 2), (3, 3), (4, 5), (6, 10), (11, 20), (21, 50), (51, None)]
N_EXAMPLES = 5


def describe(values: list[int]) -> dict[str, Any]:
    if not values:
        return {"n": 0}
    return {
        "n": len(values),
        "min": min(values),
        "median": statistics.median(values),
        "mean": round(statistics.fmean(values), 2),
        "max": max(values),
    }


def bucketize(values: list[int]) -> dict[str, int]:
    out = {}
    for lo, hi in SYMBOL_BUCKETS:
        label = f"{lo}+" if hi is None else (str(lo) if lo == hi else f"{lo}-{hi}")
        out[label] = sum(1 for v in values if v >= lo and (hi is None or v <= hi))
    return out


def crosstab(records: list[dict], row: str, col: str) -> dict[str, dict[str, int]]:
    t: dict[str, Counter] = {}
    for r in records:
        t.setdefault(str(r[row]), Counter())[str(r[col])] += 1
    return {k: dict(sorted(v.items())) for k, v in sorted(t.items())}


def quality(records: list[dict]) -> dict[str, Any]:
    eligible = [r for r in records if r["job1_eligible"]]
    with_syms = [r for r in records if r["n_symbols"] > 0]

    by_year: dict[int, Counter] = {}
    for r in records:
        y = published_date(r).year
        c = by_year.setdefault(y, Counter())
        c["total"] += 1
        c["job1_eligible"] += r["job1_eligible"]
        c["reviewed"] += r["is_reviewed"]
        c["withdrawn"] += r["is_withdrawn"]

    mismatch = [r for r in records if r["id_year"] is not None and r["id_year"] != published_date(r).year]
    mismatch_pairs = Counter(f"{r['id_year']}->{published_date(r).year}" for r in mismatch)

    reasons = Counter(x for r in records for x in r["job1_exclusion_reasons"])

    return {
        "total_advisories": len(records),
        "withdrawn": sum(r["is_withdrawn"] for r in records),
        "review_status": dict(Counter(str(r["review_status"]) for r in records)),
        "symbol_status": dict(Counter(r["symbol_status"] for r in records)),
        "module_kind": dict(Counter(r["module_kind"] for r in records)),
        "review_status_x_symbol_status": crosstab(records, "review_status", "symbol_status"),
        "module_kind_x_symbol_status": crosstab(records, "module_kind", "symbol_status"),
        "with_at_least_one_symbol": len(with_syms),
        "with_platform_restriction": sum(r["has_platform_restriction"] for r in records),
        "with_cve_alias": sum(bool(r["cves"]) for r in records),
        "with_ghsa_alias": sum(bool(r["ghsas"]) for r in records),
        "job1_eligible": len(eligible),
        "job1_exclusion_reasons_nonexclusive": dict(reasons),
        "job1_eligible_module_kind": dict(Counter(r["module_kind"] for r in eligible)),
        "published_by_year": {str(y): dict(c) for y, c in sorted(by_year.items())},
        "symbols_per_advisory_with_symbols": describe([r["n_symbols"] for r in with_syms]),
        "symbols_per_advisory_job1_eligible": describe([r["n_symbols"] for r in eligible]),
        "symbols_histogram_job1_eligible": bucketize([r["n_symbols"] for r in eligible]),
        "packages_per_advisory_all": describe([r["n_packages"] for r in records]),
        "modules_per_advisory_all": describe([r["n_modules"] for r in records]),
        "backfill_check": {
            "id_year_ne_published_year": len(mismatch),
            "published_after_id_year": sum(published_date(r).year > r["id_year"] for r in mismatch),
            "published_before_id_year": sum(published_date(r).year < r["id_year"] for r in mismatch),
            "pairs_id_year_to_published_year": dict(sorted(mismatch_pairs.items())),
            "examples": [
                {"id": r["id"], "published": r["published"], "review_status": r["review_status"]}
                for r in sorted(mismatch, key=lambda r: r["id"])[:: max(1, len(mismatch) // N_EXAMPLES)][:N_EXAMPLES]
            ],
        },
        "candidate_cutoffs": candidate_table(records, CANDIDATE_CUTOFFS),
    }


# ---------------------------------------------------------------- markdown

def _pct(n: int, d: int) -> str:
    return f"{n} ({100 * n / d:.1f}%)" if d else str(n)


def _table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return "\n".join(lines)


def _difficulty_md(d: dict[str, Any], title: str) -> str:
    n = d["n_advisories"]
    cs, ci = d["case_sensitive"], d["case_insensitive"]
    nsym = sum(cs["symbols"].values())
    out = [f"### {title} (n = {n} advisories, {nsym} unique symbols)", ""]
    out.append(_table(
        ["Advisory level", "Case-sensitive (main)", "Case-insensitive"],
        [[lv, _pct(cs["advisories"].get(lv, 0), n), _pct(ci["advisories"].get(lv, 0), n)]
         for lv in ("easy", "mixed", "hard")]
        + [["(at least one symbol exact)", _pct(cs["advisories_with_at_least_one_exact"], n),
            _pct(ci["advisories_with_at_least_one_exact"], n)]],
    ))
    out.append("")
    out.append(_table(
        ["Symbol label", "Case-sensitive (main)", "Case-insensitive"],
        [[lb, _pct(cs["symbols"].get(lb, 0), nsym), _pct(ci["symbols"].get(lb, 0), nsym)]
         for lb in ("exact", "partial", "absent")],
    ))
    out.append("")
    kinds = cs["advisories_by_module_kind"]
    out.append(_table(
        ["Module kind (case-sensitive)", "n", "easy", "mixed", "hard"],
        [[k, sum(v.values()), *(_pct(v.get(lv, 0), sum(v.values())) for lv in ("easy", "mixed", "hard"))]
         for k, v in kinds.items()],
    ))
    return "\n".join(out)


def to_markdown(q: dict[str, Any], diff_main: dict, diff_all: dict, manifest: dict | None) -> str:
    T = q["total_advisories"]
    md = ["# Phase 0 report: Go vulnerability database", ""]
    md.append("_Generated by `python -m vulnsieve.report`. Do not edit by hand._")
    md.append("")
    if manifest:
        md += [
            "## Snapshot", "",
            f"- Source: {manifest['url']}",
            f"- DB modified: `{manifest['db_modified']}`",
            f"- Downloaded: `{manifest['downloaded_at']}`",
            f"- sha256: `{manifest['sha256']}`", "",
        ]
    md += ["## Overview", "", _table(["Metric", "Count"], [
        ["Total advisories", T],
        ["Withdrawn", _pct(q["withdrawn"], T)],
        *[[f"Review status: {k}", _pct(v, T)] for k, v in sorted(q["review_status"].items())],
        ["With >= 1 symbol", _pct(q["with_at_least_one_symbol"], T)],
        *[[f"Symbol status: {k}", _pct(v, T)] for k, v in sorted(q["symbol_status"].items())],
        *[[f"Module kind: {k}", _pct(v, T)] for k, v in sorted(q["module_kind"].items())],
        ["With goos/goarch restriction", _pct(q["with_platform_restriction"], T)],
        ["With a CVE alias", _pct(q["with_cve_alias"], T)],
        ["With a GHSA alias", _pct(q["with_ghsa_alias"], T)],
        ["**Job 1 eligible** (reviewed, not withdrawn, all packages have symbols)", _pct(q["job1_eligible"], T)],
    ]), ""]
    md += [
        "Symbol status: `symbols` = every listed package has a symbol list; `partial` = some packages "
        "have symbols, others do not; `whole_package` = packages listed, none has symbols (the whole "
        "package is affected); `no_packages` = no package info at all.", "",
        "### Review status x symbol status", "",
    ]
    statuses = sorted({s for v in q["review_status_x_symbol_status"].values() for s in v})
    md.append(_table(["Review status", *statuses],
                     [[k, *(v.get(s, 0) for s in statuses)] for k, v in q["review_status_x_symbol_status"].items()]))
    md += ["", "### Module kind x symbol status", ""]
    md.append(_table(["Module kind", *statuses],
                     [[k, *(v.get(s, 0) for s in statuses)] for k, v in q["module_kind_x_symbol_status"].items()]))
    md += ["", "### Why advisories are excluded from Job 1 scoring (one advisory can have several reasons)", ""]
    md.append(_table(["Reason", "Advisories"], sorted(q["job1_exclusion_reasons_nonexclusive"].items())))
    md += ["", "Excluded advisories stay in `data/processed/advisories.jsonl` with flags. "
           "Whole-package entries will be used in Job 2.", ""]

    md += ["## Published by year", ""]
    md.append(_table(["Year", "Total", "Reviewed", "Withdrawn", "Job 1 eligible"],
                     [[y, c.get("total", 0), c.get("reviewed", 0), c.get("withdrawn", 0), c.get("job1_eligible", 0)]
                      for y, c in q["published_by_year"].items()]))

    md += ["", "## Symbols per advisory", ""]
    rows = []
    for label, key in (("All with >= 1 symbol", "symbols_per_advisory_with_symbols"),
                       ("Job 1 eligible", "symbols_per_advisory_job1_eligible")):
        s = q[key]
        rows.append([label, s["n"], s.get("min"), s.get("median"), s.get("mean"), s.get("max")])
    md.append(_table(["Group", "n", "min", "median", "mean", "max"], rows))
    md += ["", "Unique (package, symbol) pairs. Histogram for Job 1 eligible advisories:", ""]
    md.append(_table(["Symbols", "Advisories"], list(q["symbols_histogram_job1_eligible"].items())))
    p, m = q["packages_per_advisory_all"], q["modules_per_advisory_all"]
    md += ["", f"Packages per advisory (all): median {p['median']}, max {p['max']}. "
           f"Modules per advisory (all): median {m['median']}, max {m['max']}.", ""]

    b = q["backfill_check"]
    md += ["## Back-fill check: GO ID year vs published year", "",
           f"- Advisories where published year != GO ID year: **{_pct(b['id_year_ne_published_year'], T)}**",
           f"  - published in a later year than the ID: {b['published_after_id_year']}",
           f"  - published in an earlier year than the ID: {b['published_before_id_year']}", ""]
    md.append(_table(["ID year -> published year", "Advisories"], list(b["pairs_id_year_to_published_year"].items())))
    md += ["", "Examples:", ""]
    md.append(_table(["ID", "published", "review status"],
                     [[e["id"], e["published"], e["review_status"]] for e in b["examples"]]))

    md += ["", "## Candidate cutoffs (split NOT frozen in Phase 0)", "",
           f"Counts are Job 1 eligible advisories. Dev size {DEFAULT_DEV_SIZE}; minimum test size "
           f"{MIN_TEST_SIZE}; taking dev from after the cutoff needs >= {MIN_TEST_SIZE + DEFAULT_DEV_SIZE}.", ""]
    cc = q["candidate_cutoffs"]
    md.append(_table(list(cc[0].keys()), [list(r.values()) for r in cc]))

    md += ["", "## Job 1 difficulty: are the symbols named in summary + details?", "",
           "exact = full symbol as a whole word (any receiver form: `T.M`, `(*T).M`, `(T).M`); "
           "partial = only the method or type name; absent = not mentioned. "
           "Advisory: easy = all exact, hard = none exact or partial, mixed = in between.", "",
           _difficulty_md(diff_main, "Job 1 eligible advisories"), "",
           _difficulty_md(diff_all, "All non-withdrawn advisories with >= 1 symbol (context)"), ""]
    return "\n".join(md)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--advisories", type=Path, default=DATA_PROCESSED / "advisories.jsonl")
    ap.add_argument("--manifest", type=Path, default=DATA_RAW / "manifest.json")
    ap.add_argument("--out-dir", type=Path, default=REPORTS_DIR)
    args = ap.parse_args(argv)

    records = read_jsonl(args.advisories)
    manifest = json.loads(args.manifest.read_text(encoding="utf-8")) if args.manifest.exists() else None
    q = quality(records)
    q["snapshot"] = manifest
    diff_main = analyse(r for r in records if r["job1_eligible"])
    diff_all = analyse(r for r in records if r["n_symbols"] > 0 and not r["is_withdrawn"])

    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "data_quality.json").write_text(json.dumps(q, indent=2) + "\n", encoding="utf-8")
    diff_out = {
        "snapshot": manifest,
        "job1_eligible": diff_main,
        "all_with_symbols_not_withdrawn": {k: v for k, v in diff_all.items() if k != "per_advisory"},
    }
    (args.out_dir / "difficulty.json").write_text(json.dumps(diff_out, indent=2) + "\n", encoding="utf-8")
    (args.out_dir / "REPORT.md").write_text(to_markdown(q, diff_main, diff_all, manifest), encoding="utf-8", newline="\n")
    print(f"Wrote reports to {args.out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
