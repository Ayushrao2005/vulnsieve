"""Group split for Job 2: whole repos go to dev OR test, never both.

Why by repo: pairs from the same repo share code, call paths and often modules. If one repo
had pairs on both sides, tuning on dev would leak knowledge of test answers.

The report shows the proposal. `--freeze` writes it into splits/ (done once, before any
baseline or model is run) and refuses to overwrite an existing freeze.

Usage:
    python -m vulnsieve.job2.split --freeze
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_N_DEV = 10
SEED = 42


def propose_split(repos: list[str], n_dev: int = DEFAULT_N_DEV, seed: int = SEED) -> dict[str, list[str]]:
    order = sorted(set(repos), key=str.lower)
    if n_dev >= len(order):
        raise ValueError(f"n_dev={n_dev} leaves no test repos (have {len(order)})")
    random.Random(seed).shuffle(order)
    return {"dev": sorted(order[:n_dev], key=str.lower), "test": sorted(order[n_dev:], key=str.lower)}


def split_label_counts(split: dict[str, list[str]], pairs: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    side = {r: s for s, rs in split.items() for r in rs}
    out: dict[str, Counter] = {s: Counter() for s in split}
    for p in pairs:
        if p["scoreable"] and p["repo"] in side:
            out[side[p["repo"]]][p["label"]] += 1
    return {s: dict(c) for s, c in out.items()}


DEV_FILE = "job2_dev_repos.txt"
TEST_FILE = "job2_test_repos.txt"
META_FILE = "job2_split_meta.json"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_repo_list(path: Path) -> list[str]:
    return [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.startswith("#")]


def label_counts_by_side(split: dict[str, list[str]], pairs: list[dict[str, Any]]) -> dict[str, Any]:
    """Scoreable label counts per side, plus the (b) imported-only view, plus all-pairs totals."""
    lab = ("required_only", "imported_only", "called")
    sc = split_label_counts(split, pairs)
    side_of = {r: s for s, rs in split.items() for r in rs}
    out = {}
    for s in split:
        c = {k: sc.get(s, {}).get(k, 0) for k in lab}
        out[s] = {
            "repos": len(split[s]),
            "scoreable": c,
            "scoreable_total": sum(c.values()),
            "imported_only_vs_called_total": c["imported_only"] + c["called"],
            "all_pairs_total": sum(1 for p in pairs if side_of.get(p["repo"]) == s),
        }
    return out


def freeze(dataset_dir: Path, splits_dir: Path, n_dev: int = DEFAULT_N_DEV, seed: int = SEED) -> dict[str, Any]:
    if any((splits_dir / f).exists() for f in (DEV_FILE, TEST_FILE, META_FILE)):
        raise FileExistsError(f"Job 2 split already frozen in {splits_dir}; refusing to overwrite")
    pairs_path, repos_path = dataset_dir / "pairs.jsonl", dataset_dir / "repos.jsonl"
    pairs = [json.loads(ln) for ln in pairs_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    repos = [json.loads(ln) for ln in repos_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    summary = json.loads((dataset_dir / "run_summary.json").read_text(encoding="utf-8"))
    ok = [r["full_name"] for r in repos if r["status"] == "ok"]
    split = propose_split(ok, n_dev, seed)
    meta = {
        "frozen_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "note": "Frozen before any baseline or model was run on Job 2.",
        "method": "group split by repo: sort names case-insensitively, random.Random(seed).shuffle, first n_dev = dev",
        "seed": seed,
        "n_dev_repos": len(split["dev"]),
        "n_test_repos": len(split["test"]),
        "label_counts": label_counts_by_side(split, pairs),
        "scoreable_rule": "label_basis == 'symbols' and not withdrawn",
        "dataset": {
            "pairs_jsonl_sha256": sha256_file(pairs_path),
            "repos_jsonl_sha256": sha256_file(repos_path),
            "n_pairs": len(pairs),
        },
        "db_snapshot": {"db_modified": summary["db_modified"], "db_sha256": summary["db_sha256"]},
        "govulncheck_version": summary["govulncheck_version"],
        "go_version": summary["go_version"],
    }
    splits_dir.mkdir(parents=True, exist_ok=True)
    header = "# Job 2 {} repos, frozen {} (seed {}). One repo per line.\n"
    (splits_dir / DEV_FILE).write_text(header.format("dev", meta["frozen_at"], seed) + "\n".join(split["dev"]) + "\n",
                                       encoding="utf-8", newline="\n")
    (splits_dir / TEST_FILE).write_text(header.format("test", meta["frozen_at"], seed) + "\n".join(split["test"]) + "\n",
                                        encoding="utf-8", newline="\n")
    (splits_dir / META_FILE).write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return meta


def main(argv: list[str] | None = None) -> int:
    from vulnsieve import SPLITS_DIR
    from vulnsieve.job2 import DATASET_DIR

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--freeze", action="store_true", help="write the split into splits/ (once)")
    args = ap.parse_args(argv)
    if not args.freeze:
        ap.print_help()
        return 1
    meta = freeze(DATASET_DIR, SPLITS_DIR)
    print(json.dumps({k: meta[k] for k in ("frozen_at", "n_dev_repos", "n_test_repos", "label_counts")}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
