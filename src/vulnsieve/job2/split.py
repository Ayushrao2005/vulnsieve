"""Group split for Job 2: whole repos go to dev OR test, never both.

Why by repo: pairs from the same repo share code, call paths and often modules. If one repo
had pairs on both sides, tuning on dev would leak knowledge of test answers.

This only PROPOSES a split (written into the report). It is frozen into splits/ only after
the label distribution has been reviewed.
"""

from __future__ import annotations

import random
from collections import Counter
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
