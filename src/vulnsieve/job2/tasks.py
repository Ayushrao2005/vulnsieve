"""Build datasets/job2/tasks.jsonl: the Job 2 questions WITHOUT the answers.

Every method (baselines now, the agent later) reads only this file plus the code. It never reads
pairs.jsonl or the govulncheck scans, which hold the labels and call traces (that would be leakage).

One line per scoreable pair. It contains the "oracle" symbol list: the vulnerable packages and symbols
of the advisory for this module, from the Phase 0 database snapshot (= Job 1 ground truth, the same
list govulncheck used). So Job 2 scores here assume Job 1 was solved perfectly.

Usage:
    python -m vulnsieve.job2.tasks
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

from vulnsieve import DATA_PROCESSED
from vulnsieve.job2 import DATASET_DIR

TASKS_PATH = DATASET_DIR / "tasks.jsonl"
# Only these fields may appear in a task. Anything else (label, traces, called_symbols, ...) is an answer.
TASK_FIELDS = ("repo", "repo_url", "tag", "commit_sha", "advisory_id", "module", "module_version",
               "fixed_version", "goos", "goarch", "vulnerable")
ANSWER_FIELDS = ("label", "traces", "called_symbols", "n_called_symbols", "traces_omitted")


def build_tasks(pairs: list[dict[str, Any]], symbols: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_adv_mod: dict[tuple[str, str], dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for s in symbols:
        by_adv_mod[(s["id"], s["module"])][s["package"]].add(s["symbol_normalized"])
    tasks = []
    for p in pairs:
        if not p["scoreable"]:
            continue
        pk = by_adv_mod.get((p["advisory_id"], p["module"]))
        if not pk:
            raise ValueError(f"scoreable pair without symbols: {p['advisory_id']} {p['module']}")
        t = {f: p[f] for f in TASK_FIELDS if f != "vulnerable"}
        t["vulnerable"] = [{"package": pkg, "symbols": sorted(syms)} for pkg, syms in sorted(pk.items())]
        tasks.append(t)
    tasks.sort(key=lambda t: (t["repo"].lower(), t["advisory_id"], t["module"]))
    return tasks


def read_tasks(path: Path = TASKS_PATH, repos: set[str] | None = None) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as f:
        tasks = [json.loads(line) for line in f if line.strip()]
    return [t for t in tasks if repos is None or t["repo"] in repos]


def main() -> int:
    pairs = [json.loads(l) for l in (DATASET_DIR / "pairs.jsonl").open(encoding="utf-8")]
    symbols = [json.loads(l) for l in (DATA_PROCESSED / "symbols.jsonl").open(encoding="utf-8")]
    tasks = build_tasks(pairs, symbols)
    with TASKS_PATH.open("w", encoding="utf-8", newline="\n") as f:
        for t in tasks:
            f.write(json.dumps(t, sort_keys=True) + "\n")
    print(f"wrote {len(tasks)} tasks -> {TASKS_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
