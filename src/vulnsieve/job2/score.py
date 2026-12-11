"""Job 2 scorer: one predictions file in, metrics out. Every method (baselines now, the agent later) uses it.

Predictions format (JSONL, one line per pair):
    {"repo": ..., "commit_sha": ..., "advisory_id": ..., "module": ...,
     "prediction": "called" | "not_called", "evidence": optional}

Rules (decided before any results, see README "Phase 2"):
- Truth: govulncheck label `called` = positive; `required_only` and `imported_only` = negative.
- Universe: every SCOREABLE pair of the repos in the chosen split.
- A pair with NO prediction is an error, never skipped: truth `called` -> missed (FN),
  truth not-called -> false alarm (FP). Coverage is reported separately.
- Bad files are rejected: duplicate keys, unknown or out-of-split keys, wrong commit, bad value.
- Views: (a) all scoreable pairs; (b) only pairs labelled imported_only or called.
- Slices: overall; golang.org/x/net + golang.org/x/crypto excluded; per module.
- Uncertainty: bootstrap that resamples REPOS (pairs in one repo are not independent).

Usage:
    python -m vulnsieve.job2.score results/job2/predictions/dev/B1.jsonl --split dev
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Iterable

from vulnsieve import SPLITS_DIR
from vulnsieve.job2 import DATASET_DIR
from vulnsieve.job2.split import DEV_FILE, TEST_FILE, read_repo_list

KEY_FIELDS = ("repo", "commit_sha", "advisory_id", "module")
PREDICTIONS = ("called", "not_called")
BIG_MODULES = ("golang.org/x/net", "golang.org/x/crypto")
VIEWS = ("a", "b")
VIEW_NAMES = {"a": "(a) all scoreable pairs", "b": "(b) imported_only vs called"}
N_BOOT = 2000
SEED = 42

Key = tuple[str, str, str, str]


def key_of(rec: dict[str, Any]) -> Key:
    return tuple(rec[f] for f in KEY_FIELDS)  # type: ignore[return-value]


# --------------------------------------------------------------------------- loading

def split_repos(split: str, splits_dir: Path = SPLITS_DIR) -> list[str]:
    if split not in ("dev", "test"):
        raise ValueError(f"split must be dev or test, not {split!r}")
    return read_repo_list(splits_dir / (DEV_FILE if split == "dev" else TEST_FILE))


def load_gold(split: str, pairs_path: Path = DATASET_DIR / "pairs.jsonl",
              splits_dir: Path = SPLITS_DIR) -> list[dict[str, Any]]:
    """Scoreable pairs of the split's repos: [{key fields, label, repo_kind}]."""
    repos = set(split_repos(split, splits_dir))
    out = []
    with pairs_path.open(encoding="utf-8") as f:
        for line in f:
            p = json.loads(line)
            if p["scoreable"] and p["repo"] in repos:
                out.append({**{k: p[k] for k in KEY_FIELDS}, "label": p["label"]})
    return out


def read_predictions(path: Path) -> list[dict[str, Any]]:
    out = []
    with path.open(encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            if line.strip():
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError as e:
                    raise ValueError(f"{path}:{i}: not valid JSON ({e})") from e
    return out


def validate(preds: list[dict[str, Any]], gold: list[dict[str, Any]]) -> dict[Key, str]:
    """Check every prediction; return {key: prediction}. Raises ValueError on any problem."""
    gold_keys = {key_of(g) for g in gold}
    commit_of = {(g["repo"], g["advisory_id"], g["module"]): g["commit_sha"] for g in gold}
    out: dict[Key, str] = {}
    for i, p in enumerate(preds, 1):
        missing = [f for f in (*KEY_FIELDS, "prediction") if f not in p]
        if missing:
            raise ValueError(f"prediction #{i}: missing field(s) {missing}")
        if p["prediction"] not in PREDICTIONS:
            raise ValueError(f"prediction #{i}: prediction must be one of {PREDICTIONS}, got {p['prediction']!r}")
        k = key_of(p)
        if k in out:
            raise ValueError(f"prediction #{i}: duplicate key {k}")
        if k not in gold_keys:
            sha = commit_of.get((p["repo"], p["advisory_id"], p["module"]))
            if sha is not None:
                raise ValueError(f"prediction #{i}: commit {p['commit_sha']} != scanned commit {sha} for {k[0]}")
            raise ValueError(f"prediction #{i}: {k} is not a scoreable pair of this split")
        out[k] = p["prediction"]
    return out


def join(gold: list[dict[str, Any]], pred: dict[Key, str]) -> list[dict[str, Any]]:
    """One row per gold pair: truth + prediction (None = no prediction)."""
    return [{"repo": g["repo"], "module": g["module"], "label": g["label"], "key": key_of(g),
             "truth": g["label"] == "called", "pred": pred.get(key_of(g))} for g in gold]


# --------------------------------------------------------------------------- metrics

def counts(rows: Iterable[dict[str, Any]]) -> Counter:
    """Confusion counts. A missing prediction is counted as the WRONG answer (and as `missing`)."""
    c: Counter = Counter()
    for r in rows:
        c["n"] += 1
        if r["pred"] is None:
            c["missing"] += 1
            c["fn" if r["truth"] else "fp"] += 1
        elif r["truth"]:
            c["tp" if r["pred"] == "called" else "fn"] += 1
        else:
            c["fp" if r["pred"] == "called" else "tn"] += 1
    return c


def _div(a: float, b: float) -> float | None:
    return a / b if b else None


def fbeta(p: float | None, r: float | None, beta: float) -> float | None:
    """F-beta. beta=2 weighs recall more: missing a real vulnerability costs more than a false alarm."""
    if p is None or r is None:
        return None
    if p == 0 and r == 0:
        return 0.0
    b2 = beta * beta
    return (1 + b2) * p * r / (b2 * p + r)


def metrics(c: Counter) -> dict[str, Any]:
    tp, fp, fn, tn, n = (c.get(k, 0) for k in ("tp", "fp", "fn", "tn", "n"))
    p, r = _div(tp, tp + fp), _div(tp, tp + fn)
    return {
        "n": n, "tp": tp, "fp": fp, "fn": fn, "tn": tn, "missing": c.get("missing", 0),
        "coverage": _div(n - c.get("missing", 0), n),
        "precision": p, "recall": r, "f1": fbeta(p, r, 1), "f2": fbeta(p, r, 2),
        "called_total": tp + fn,
        "missed_called": fn,  # the dangerous error
        "missed_called_share": _div(fn, tp + fn),
        "alerts_kept": tp + fp,
        "alerts_removed_share": _div(tn + fn, n),  # vs "alert everything" (B0), which keeps all n
    }


def view_rows(rows: list[dict[str, Any]], view: str) -> list[dict[str, Any]]:
    if view == "a":
        return rows
    if view == "b":
        return [r for r in rows if r["label"] in ("imported_only", "called")]
    raise ValueError(f"unknown view {view!r}")


def slice_rows(rows: list[dict[str, Any]], name: str) -> list[dict[str, Any]]:
    if name == "overall":
        return rows
    if name == "excl_xnet_xcrypto":
        return [r for r in rows if r["module"] not in BIG_MODULES]
    if name.startswith("module:"):
        return [r for r in rows if r["module"] == name[len("module:"):]]
    raise ValueError(f"unknown slice {name!r}")


# --------------------------------------------------------------------------- bootstrap

CI_METRICS = ("precision", "recall", "f1", "f2", "alerts_removed_share", "missed_called_share")


def _percentile(sorted_vals: list[float], q: float) -> float:
    """Linear interpolation between closest ranks (q in [0, 1])."""
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    pos = q * (len(sorted_vals) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(sorted_vals) - 1)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (pos - lo)


def _per_repo_counts(rows: list[dict[str, Any]]) -> dict[str, Counter]:
    by: dict[str, list] = {}
    for r in rows:
        by.setdefault(r["repo"], []).append(r)
    return {repo: counts(rs) for repo, rs in sorted(by.items())}


def _resample(per_repo_list: list[dict[str, Counter]], n_boot: int, seed: int) -> Iterable[list[Counter]]:
    """Yield, n_boot times, one Counter per method, summed over repos drawn WITH replacement.
    All methods see the same drawn repos (paired). Only repos with >= 1 pair are drawn."""
    repos = sorted(set().union(*[set(p) for p in per_repo_list]))
    rng = random.Random(seed)
    for _ in range(n_boot):
        drawn = [rng.choice(repos) for _ in repos]
        out = []
        for per_repo in per_repo_list:
            c: Counter = Counter()
            for repo in drawn:
                c.update(per_repo.get(repo, Counter()))
            out.append(c)
        yield out


def _ci(values: list[float | None]) -> dict[str, Any]:
    vals = sorted(v for v in values if v is not None)
    if not vals:
        return {"lo": None, "hi": None, "n_undefined": len(values)}
    return {"lo": _percentile(vals, 0.025), "hi": _percentile(vals, 0.975), "n_undefined": len(values) - len(vals)}


def bootstrap(rows: list[dict[str, Any]], n_boot: int = N_BOOT, seed: int = SEED) -> dict[str, Any]:
    """95% percentile intervals for CI_METRICS, resampling repos."""
    per_repo = _per_repo_counts(rows)
    if not per_repo:
        return {m: {"lo": None, "hi": None, "n_undefined": n_boot} for m in CI_METRICS} | {"n_repos": 0}
    samples: dict[str, list] = {m: [] for m in CI_METRICS}
    for (c,) in _resample([per_repo], n_boot, seed):
        met = metrics(c)
        for m in CI_METRICS:
            samples[m].append(met[m])
    return {m: _ci(v) for m, v in samples.items()} | {"n_repos": len(per_repo), "n_boot": n_boot, "seed": seed}


PAIRED_METRICS = ("f2", "f1", "recall", "precision", "missed_called", "alerts_removed_share")


def paired_bootstrap(rows_a: list[dict[str, Any]], rows_b: list[dict[str, Any]],
                     n_boot: int = N_BOOT, seed: int = SEED) -> dict[str, Any]:
    """Difference A - B on the SAME resampled repos. Both row lists must cover the same pairs."""
    if sorted(r["key"] for r in rows_a) != sorted(r["key"] for r in rows_b):
        raise ValueError("paired comparison needs the same pairs for both methods")
    pa, pb = _per_repo_counts(rows_a), _per_repo_counts(rows_b)
    point_a, point_b = metrics(counts(rows_a)), metrics(counts(rows_b))
    diffs: dict[str, list] = {m: [] for m in PAIRED_METRICS}
    for ca, cb in _resample([pa, pb], n_boot, seed):
        ma, mb = metrics(ca), metrics(cb)
        for m in PAIRED_METRICS:
            diffs[m].append(None if ma[m] is None or mb[m] is None else ma[m] - mb[m])
    out: dict[str, Any] = {"n_repos": len(pa), "n_boot": n_boot, "seed": seed}
    for m in PAIRED_METRICS:
        point = None if point_a[m] is None or point_b[m] is None else point_a[m] - point_b[m]
        defined = [d for d in diffs[m] if d is not None]
        out[m] = {"diff": point, **_ci(diffs[m]),
                  "share_a_better": (sum(1 for d in defined if (d < 0 if m == "missed_called" else d > 0))
                                     / len(defined)) if defined else None}
    return out


# --------------------------------------------------------------------------- one call does it all

def score(rows: list[dict[str, Any]], with_ci: bool = True, n_boot: int = N_BOOT,
          seed: int = SEED) -> dict[str, Any]:
    """Metrics for both views x (overall, excl x/net+x/crypto, each module)."""
    out: dict[str, Any] = {"coverage": metrics(counts(rows))["coverage"], "views": {}}
    for v in VIEWS:
        vr = view_rows(rows, v)
        res: dict[str, Any] = {}
        for sl in ("overall", "excl_xnet_xcrypto"):
            sr = slice_rows(vr, sl)
            res[sl] = metrics(counts(sr)) | {"n_repos": len({r["repo"] for r in sr})}
            if with_ci:
                res[sl]["ci"] = bootstrap(sr, n_boot, seed)
        mods = {}
        for m in sorted({r["module"] for r in vr}):
            sr = slice_rows(vr, f"module:{m}")
            mods[m] = metrics(counts(sr)) | {"n_repos": len({r["repo"] for r in sr})}
        res["per_module"] = mods
        out["views"][v] = res
    return out


def score_file(pred_path: Path, split: str, with_ci: bool = True,
               pairs_path: Path = DATASET_DIR / "pairs.jsonl", splits_dir: Path = SPLITS_DIR) -> dict[str, Any]:
    gold = load_gold(split, pairs_path, splits_dir)
    pred = validate(read_predictions(pred_path), gold)
    return score(join(gold, pred), with_ci=with_ci)


def fmt(x: float | None, pct: bool = False) -> str:
    if x is None:
        return "n/a"
    return f"{100 * x:.1f}%" if pct else f"{x:.3f}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("predictions", type=Path)
    ap.add_argument("--split", required=True, choices=["dev", "test"])
    ap.add_argument("--json", action="store_true", help="print the full result as JSON")
    args = ap.parse_args(argv)
    try:
        res = score_file(args.predictions, args.split)
    except ValueError as e:
        print(f"invalid predictions: {e}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, indent=1))
        return 0
    print(f"coverage {fmt(res['coverage'], True)}")
    for v in VIEWS:
        for sl in ("overall", "excl_xnet_xcrypto"):
            m = res["views"][v][sl]
            ci = m["ci"]["f2"]
            print(f"{VIEW_NAMES[v]:<28} {sl:<18} n={m['n']:<4} P={fmt(m['precision'])} R={fmt(m['recall'])} "
                  f"F1={fmt(m['f1'])} F2={fmt(m['f2'])} [{fmt(ci['lo'])}, {fmt(ci['hi'])}] "
                  f"missed={m['missed_called']}/{m['called_total']} removed={fmt(m['alerts_removed_share'], True)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
