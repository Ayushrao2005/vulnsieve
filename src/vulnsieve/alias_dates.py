"""Fetch the GitHub (GHSA) publish date of advisory aliases, for the Job 1 alias-date rule.

Why: a vulnerability can be public as a GHSA (and so in an LLM's training data) before its Go
database entry is published. The Job 1 split therefore uses
    effective date = earliest of (Go `published`, every GHSA alias's `published_at`).

Only advisories whose Go date is on/after the cutoff can change side (an earlier alias can only
move an advisory to BEFORE the cutoff), so only their GHSAs are fetched.

The result is saved to splits/job1_ghsa_dates.json (committed), so the split can be rebuilt
later without network. Re-running only fetches IDs that are not in the file yet.

    python -m vulnsieve.alias_dates --cutoff 2026-07-01

Uses the GitHub CLI (`gh api advisories/<GHSA-ID>`, the global advisory database). No LLM.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Callable

from vulnsieve import DATA_PROCESSED, SPLITS_DIR
from vulnsieve.parse import read_jsonl

GHSA_DATES_FILE = "job1_ghsa_dates.json"
GHSA_RE = re.compile(r"^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$")  # GitHub's ID alphabet

Fetch = Callable[[str], dict[str, Any]]


def gh_fetch(ghsa: str) -> dict[str, Any]:
    """Return {"published_at": ..., "withdrawn_at": ...} or {"error": "..."} for one GHSA."""
    if not GHSA_RE.match(ghsa):  # never pass an unexpected string to a subprocess
        return {"error": "bad_id"}
    p = subprocess.run(["gh", "api", f"advisories/{ghsa}"], capture_output=True, text=True, encoding="utf-8", timeout=60)
    if p.returncode != 0:
        return {"error": "not_found" if "404" in (p.stderr + p.stdout) else f"gh_exit_{p.returncode}"}
    body = json.loads(p.stdout)
    return {"published_at": body.get("published_at"), "withdrawn_at": body.get("withdrawn_at")}


def ghsas_to_fetch(records: list[dict[str, Any]], cutoff: date) -> list[str]:
    from vulnsieve.split import published_date  # local import: split imports this module

    ids = set()
    for r in records:
        if r["job1_eligible"] and published_date(r) >= cutoff:
            ids.update(r.get("ghsas") or [])
    return sorted(ids)


def fetch_all(ids: list[str], existing: dict[str, Any], fetch: Fetch = gh_fetch) -> dict[str, Any]:
    out = dict(existing)
    for i, g in enumerate(ids, 1):
        if g in out and "error" not in out[g]:
            continue
        out[g] = fetch(g)
        if i % 25 == 0:
            print(f"  {i}/{len(ids)}", file=sys.stderr)
    return out


def load_ghsa_dates(path: Path) -> dict[str, date]:
    """GHSA id -> publish date (UTC). IDs that failed to fetch are left out."""
    data = json.loads(path.read_text(encoding="utf-8"))
    out = {}
    for g, v in data["ghsas"].items():
        if v.get("published_at"):
            out[g] = datetime.fromisoformat(v["published_at"].replace("Z", "+00:00")).astimezone(timezone.utc).date()
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--cutoff", required=True, type=date.fromisoformat)
    p.add_argument("--advisories", type=Path, default=DATA_PROCESSED / "advisories.jsonl")
    p.add_argument("--out", type=Path, default=SPLITS_DIR / GHSA_DATES_FILE)
    args = p.parse_args(argv)

    meta_path = args.out.parent / "split_meta.json"
    if meta_path.exists() and json.loads(meta_path.read_text(encoding="utf-8")).get("alias_dates_file") == args.out.name:
        print(f"refusing to rewrite {args.out}: the frozen Job 1 split depends on it", file=sys.stderr)
        return 2
    ids = ghsas_to_fetch(read_jsonl(args.advisories), args.cutoff)
    existing = json.loads(args.out.read_text(encoding="utf-8"))["ghsas"] if args.out.exists() else {}
    ghsas = fetch_all(ids, existing)
    doc = {
        "source": "GitHub global advisory database via `gh api advisories/<id>`",
        "fetched_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scope": f"GHSA aliases of Job 1 eligible advisories with Go published >= {args.cutoff.isoformat()}",
        "n_ids": len(ghsas),
        "n_errors": sum(1 for v in ghsas.values() if "error" in v),
        "ghsas": dict(sorted(ghsas.items())),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8", newline="\n")  # LF: same bytes as a git checkout (eol=lf)
    print(json.dumps({k: v for k, v in doc.items() if k != "ghsas"}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
