"""Which pairs the agent handles, and how they are grouped into sessions. No labels are read here.

Pipeline: B1 (vulnerable package imported? Phase 2 code, `predict_b1`) decides every pair first.
B1 = not_called is final (Phase 2: 0 missed `called` on TEST). Only B1 = called pairs (view (b): the
package is imported) go to the LLM. Those are grouped by (repo, commit, module), at most
MAX_ADVISORIES_PER_SESSION advisories per session, so exploration of shared packages is reused.

Reads only datasets/job2/tasks.jsonl (no answer fields) and the cached `go list` output.
"""

from __future__ import annotations

import json
from typing import Any

from vulnsieve.job2 import DATASET_DIR
from vulnsieve.job2.baselines import RepoBuild, predict_b1, split_repos

TASKS_FILE = DATASET_DIR / "tasks.jsonl"
MAX_ADVISORIES_PER_SESSION = 4


def read_tasks(split: str) -> list[dict[str, Any]]:
    repos = set(split_repos(split))
    rows = [json.loads(ln) for ln in TASKS_FILE.read_text(encoding="utf-8").splitlines() if ln.strip()]
    return sorted((t for t in rows if t["repo"] in repos),
                  key=lambda t: (t["repo"], t["module"], t["advisory_id"]))


def b1_split(tasks: list[dict[str, Any]], builds: dict[tuple[str, str], RepoBuild] | None = None
             ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """-> (pairs B1 marks not_called: final, pairs B1 marks called: for the agent)."""
    builds = {} if builds is None else builds
    final, agent = [], []
    for t in tasks:
        key = (t["repo"], t["commit_sha"])
        if key not in builds:
            builds[key] = RepoBuild(*key)
        pred, _ = predict_b1(t, builds[key])
        (agent if pred == "called" else final).append(t)
    return final, agent


def group_sessions(tasks: list[dict[str, Any]], max_adv: int = MAX_ADVISORIES_PER_SESSION) -> list[dict[str, Any]]:
    by: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for t in tasks:
        by.setdefault((t["repo"], t["commit_sha"], t["module"]), []).append(t)
    groups = []
    for (repo, sha, module), ts in sorted(by.items()):
        ts = sorted(ts, key=lambda t: t["advisory_id"])
        for k in range(0, len(ts), max_adv):
            chunk = ts[k:k + max_adv]
            groups.append({"group_id": f"{repo}@{sha[:12]}:{module}#{k // max_adv}", "repo": repo,
                           "commit_sha": sha, "module": module, "tasks": chunk})
    return groups


def view_b_groups(split: str) -> list[dict[str, Any]]:
    _, agent = b1_split(read_tasks(split))
    return group_sessions(agent)
