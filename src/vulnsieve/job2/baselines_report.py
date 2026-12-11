"""Phase 2 report: scores of the non-LLM baselines. Every number is computed here, never typed.

Reads results/job2/predictions/{dev,test}/*.jsonl, results/job2/b2_choice.json, results/job2/test_runs.jsonl
and the labels in datasets/job2/pairs.jsonl. The TEST table only uses runs listed in the test-run log, and
each file's sha256 must match the log.

Usage:
    python -m vulnsieve.job2.baselines_report     # -> reports/JOB2_BASELINES.md, reports/job2_baselines.json
"""

from __future__ import annotations

import hashlib
import json
import random
import re
import sys
from collections import Counter
from typing import Any

from vulnsieve import PROJECT_ROOT, REPORTS_DIR
from vulnsieve.job2 import DATASET_DIR
from vulnsieve.job2.tasks import read_tasks
from vulnsieve.job2.baselines import B2_CHOICE, B2_RULE, B2_VARIANTS, METHODS, PRED_DIR, read_test_log
from vulnsieve.job2.score import (
    BIG_MODULES,
    N_BOOT,
    SEED,
    VIEW_NAMES,
    VIEWS,
    counts,
    fmt,
    join,
    load_gold,
    metrics,
    paired_bootstrap,
    read_predictions,
    score,
    slice_rows,
    validate,
    view_rows,
)

N_ERR_SAMPLE = 10  # per error type (false alarm / miss)
ERR_SEED = 42


def load_rows(split: str, method: str, gold: list[dict[str, Any]]) -> list[dict[str, Any]]:
    path = PRED_DIR / split / f"{method}.jsonl"
    preds = read_predictions(path)
    rows = join(gold, validate(preds, gold))
    ev = {(p["repo"], p["commit_sha"], p["advisory_id"], p["module"]): p.get("evidence") for p in preds}
    for r in rows:
        r["evidence"] = ev.get(r["key"])
    return rows


# --------------------------------------------------------------------------- tables

def _ci(m: dict[str, Any], k: str) -> str:
    ci = m.get("ci", {}).get(k)
    if not ci or ci["lo"] is None:
        return ""
    return f" [{fmt(ci['lo'])}, {fmt(ci['hi'])}]"


def main_table(results: dict[str, dict[str, Any]], view: str, sl: str) -> list[str]:
    out = ["| Method | n | TP | FP | FN | TN | Precision | Recall | F1 | F2 [95% CI] | Missed called | Alerts removed |",
           "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for meth, res in results.items():
        m = res["views"][view][sl]
        out.append(f"| {meth} | {m['n']} | {m['tp']} | {m['fp']} | {m['fn']} | {m['tn']} | {fmt(m['precision'])} | "
                   f"{fmt(m['recall'])} | {fmt(m['f1'])} | {fmt(m['f2'])}{_ci(m, 'f2')} | "
                   f"{m['missed_called']} / {m['called_total']} | {fmt(m['alerts_removed_share'], True)} |")
    return out


def module_table(results: dict[str, dict[str, Any]], view: str) -> list[str]:
    meths = list(results)
    first = results[meths[0]]["views"][view]["per_module"]
    mods = sorted(first, key=lambda m: (-first[m]["n"], m))
    out = ["| Module | Pairs | Repos | Called | " + " | ".join(f"{m} F2 (missed)" for m in meths) + " |",
           "|---|---|---|---|" + "---|" * len(meths)]
    for mod in mods:
        base = first[mod]
        cells = []
        for meth in meths:
            x = results[meth]["views"][view]["per_module"][mod]
            cells.append(f"{fmt(x['f2'])} ({x['missed_called']})")
        out.append(f"| {mod} | {base['n']} | {base['n_repos']} | {base['called_total']} | " + " | ".join(cells) + " |")
    return out


def paired_table(pairs: list[tuple[str, str, dict[str, Any]]]) -> list[str]:
    out = ["| A vs B | View | F2 diff [95% CI] | Recall diff [95% CI] | Missed-called diff [95% CI] | "
           "Alerts-removed diff [95% CI] | Resamples where A has higher F2 |",
           "|---|---|---|---|---|---|---|"]
    for name, view, p in pairs:
        def d(k, pct=False):
            x = p[k]
            if x["diff"] is None:
                return "n/a"
            if k == "missed_called":
                return f"{x['diff']:+d} [{x['lo']:+.0f}, {x['hi']:+.0f}]"
            f = (lambda v: f"{100 * v:+.1f}%") if pct else (lambda v: f"{v:+.3f}")
            return f"{f(x['diff'])} [{f(x['lo'])}, {f(x['hi'])}]"
        share = p["f2"]["share_a_better"]
        out.append(f"| {name} | {view} | {d('f2')} | {d('recall')} | {d('missed_called')} | "
                   f"{d('alerts_removed_share', True)} | {fmt(share, True)} |")
    return out


# --------------------------------------------------------------------------- error analysis (DEV only)

_EV = re.compile(r"^(?P<path>\S+):(?P<line>\d+) (?P<sym>\S+?):? (?P<text>.*)$")


def matched_symbol(evidence: str, task: dict[str, Any] | None) -> str | None:
    """The vulnerable symbol named in B2 evidence ("path:line pkg.Sym: text"), looked up in the task's list."""
    m = _EV.match(evidence or "")
    if not m or not task:
        return None
    full = m.group("sym").rstrip(":")
    for v in task["vulnerable"]:
        if full.startswith(v["package"] + ".") and full[len(v["package"]) + 1:] in v["symbols"]:
            return full[len(v["package"]) + 1:]
    return None


def fp_tags(evidence: str, b3_pred: str | None, task: dict[str, Any] | None = None) -> list[str]:
    tags = []
    m = _EV.match(evidence or "")
    sym = matched_symbol(evidence, task)
    if sym:
        tags.append("method-name match (receiver type unknown)" if "." in sym else "function-call match")
    if m:
        tags.append("in dependency code" if m.group("path").startswith("modcache/") else "in the repo's own code")
    tags.append("B3 finds a typed call somewhere in the build (a call exists; govulncheck: not reachable)"
                if b3_pred == "called" else "B3 finds no typed call (the text matched something else)")
    return tags


def fn_tags(b3_pred: str | None) -> list[str]:
    return ["no text match", "B3 finds a typed call" if b3_pred == "called"
            else "B3 also misses it (no direct typed call: interface / function value / indirect)"]


def short_trace(trace: list[dict[str, Any]], n: int = 4) -> str:
    parts = []
    for f in trace[:n]:
        recv = f.get("receiver")
        name = f"{f.get('package', '').rsplit('/', 1)[-1]}." + (f"({recv})." if recv else "") + f["function"]
        parts.append(name)
    return " ← ".join(parts) + (" ← …" if len(trace) > n else "")


def error_sample(rows: list[dict[str, Any]], b3_rows: list[dict[str, Any]] | None,
                 pairs_by_key: dict[tuple, dict[str, Any]]) -> dict[str, Any]:
    b3 = {r["key"]: r["pred"] for r in b3_rows} if b3_rows else {}
    tasks = {(t["repo"], t["commit_sha"], t["advisory_id"], t["module"]): t for t in read_tasks()}
    fps = sorted((r for r in rows if not r["truth"] and r["pred"] == "called"), key=lambda r: r["key"])
    fns = sorted((r for r in rows if r["truth"] and r["pred"] != "called"), key=lambda r: r["key"])
    rng = random.Random(ERR_SEED)
    s_fp = sorted(rng.sample(fps, min(N_ERR_SAMPLE, len(fps))), key=lambda r: r["key"])
    s_fn = sorted(rng.sample(fns, min(N_ERR_SAMPLE, len(fns))), key=lambda r: r["key"])
    all_fp_tags = Counter(t for r in fps for t in fp_tags(r["evidence"], b3.get(r["key"]), tasks.get(r["key"])))
    all_fn_tags = Counter(t for r in fns for t in fn_tags(b3.get(r["key"])))

    def item(r, kind):
        p = pairs_by_key[r["key"]]
        tr = p["traces"][0] if p.get("traces") else []
        return {"repo": r["repo"], "advisory_id": r["key"][2], "module": r["module"], "label": r["label"],
                "evidence": r["evidence"], "b3": b3.get(r["key"]),
                "tags": (fp_tags(r["evidence"], b3.get(r["key"]), tasks.get(r["key"])) if kind == "fp"
                         else fn_tags(b3.get(r["key"]))),
                "govulncheck_trace": short_trace(tr) if tr else None}
    return {"n_fp": len(fps), "n_fn": len(fns), "fp_tag_counts": dict(all_fp_tags), "fn_tag_counts": dict(all_fn_tags),
            "fp_sample": [item(r, "fp") for r in s_fp], "fn_sample": [item(r, "fn") for r in s_fn]}


# --------------------------------------------------------------------------- main

def sha256_file(path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def label_counts(gold: list[dict[str, Any]]) -> dict[str, int]:
    c = Counter(g["label"] for g in gold)
    return {k: c.get(k, 0) for k in ("required_only", "imported_only", "called")}


def build() -> dict[str, Any]:
    pairs = [json.loads(l) for l in (DATASET_DIR / "pairs.jsonl").open(encoding="utf-8")]
    pairs_by_key = {(p["repo"], p["commit_sha"], p["advisory_id"], p["module"]): p for p in pairs}
    out: dict[str, Any] = {"n_boot": N_BOOT, "seed": SEED, "b2_rule": B2_RULE, "methods": METHODS}

    # DEV: every method that has a predictions file
    gold_dev = load_gold("dev")
    dev_methods = [m for m in METHODS if (PRED_DIR / "dev" / f"{m}.jsonl").exists()]
    dev_rows = {m: load_rows("dev", m, gold_dev) for m in dev_methods}
    out["dev"] = {"labels": label_counts(gold_dev), "repos": len({g["repo"] for g in gold_dev}),
                  "results": {m: score(r) for m, r in dev_rows.items()}}
    choice = json.loads(B2_CHOICE.read_text(encoding="utf-8")) if B2_CHOICE.exists() else None
    out["b2_choice"] = choice
    info = PRED_DIR / "dev" / "run_info.json"
    out["dev"]["run_info"] = json.loads(info.read_text(encoding="utf-8")) if info.exists() else None
    if choice:
        out["dev"]["error_analysis"] = error_sample(dev_rows[choice["chosen"]], dev_rows.get("B3"), pairs_by_key)

    # TEST: only runs in the log, file hash must match
    log = read_test_log()
    out["test_log"] = log
    gold_test = load_gold("test")
    test_rows: dict[str, list] = {}
    for entry in log:  # the last logged run of a method is the one reported (re-runs carry a reason)
        path = PROJECT_ROOT / entry["predictions"]
        if sha256_file(path) != entry["predictions_sha256"]:
            raise RuntimeError(f"{path} does not match its test-run log entry (sha256); refusing to report it")
        test_rows[entry["method"]] = load_rows("test", entry["method"], gold_test)
    order = [m for m in METHODS if m in test_rows]
    out["test"] = {"labels": label_counts(gold_test), "repos": len({g["repo"] for g in gold_test}),
                   "results": {m: score(test_rows[m]) for m in order}}
    info = PRED_DIR / "test" / "run_info.json"
    out["test"]["run_info"] = json.loads(info.read_text(encoding="utf-8")) if info.exists() else None
    comps = []
    b2 = next((m for m in order if m in B2_VARIANTS), None)
    for a, b in (("B3", "B1"), (b2, "B1"), ("B3", b2)):
        if a in test_rows and b in test_rows:
            for v in VIEWS:
                comps.append((f"{a} vs {b}", v, paired_bootstrap(view_rows(test_rows[a], v), view_rows(test_rows[b], v))))
    out["test"]["paired"] = [{"name": n, "view": v, **p} for n, v, p in comps]
    return out


def _cost_lines(info: dict[str, Any] | None) -> list[str]:
    if not info:
        return ["(no run info)"]
    rs = info["repos"].values()
    def stat(k):
        v = [r[k] for r in rs if r.get(k) is not None]
        return (f"n={len(v)}, median {sorted(v)[len(v) // 2]:.1f}, max {max(v):.1f}, sum {sum(v):.1f}") if v else "n/a"
    errs = sum(r.get("b3_n_load_errors", 0) for r in rs)
    return [f"- `go list -deps` seconds per repo (first, uncached run): {stat('golist_seconds')}",
            f"- B3 seconds per repo: {stat('b3_seconds')}",
            f"- B3 peak RAM per repo (MB): {stat('b3_peak_rss_mb')}",
            f"- B3 package load errors (all repos): {errs}"]


def render(r: dict[str, Any]) -> str:
    L: list[str] = []
    a = L.append
    a("# Phase 2 report: Job 2 scorer + non-LLM baselines\n")
    a("_Generated by `python -m vulnsieve.job2.baselines_report`. Do not edit by hand._\n")
    a("## Task\n")
    a("- One question per **scoreable pair** (repo @ commit, advisory, module): is a vulnerable symbol reachable? "
      "Answer `called` / `not_called`. Truth = govulncheck: `called` vs (`required_only` + `imported_only`).")
    a("- Pairs exist because govulncheck found the module in the repo's dependency graph: they are exactly the alerts "
      "a dependency scanner would raise.")
    a("- **Oracle setting:** every method is given the advisory's vulnerable packages and symbols (Job 1 ground truth, "
      "`datasets/job2/tasks.jsonl`). Job 1 errors are not included here; they are measured separately later.")
    a(f"- Bootstrap: {r['n_boot']} resamples of **repos** (not pairs), seed {r['seed']}, 95% percentile interval.")
    a("- A pair without a prediction counts as an error. Every method below covers 100% of pairs.\n")
    a("| Method | What it does |\n|---|---|")
    for m, d in r["methods"].items():
        a(f"| {m} | {d} |")
    a("")
    a("**Label-noise caveat:** the truth is govulncheck's static analysis. Its `called` label can be a false positive "
      "(spot-check: 1 likely, 1 unclear out of 5 `called` pairs). So some 'false alarms' below may be right, and "
      "precision against govulncheck is a pessimistic estimate.\n")

    for split in ("dev", "test"):
        s = r[split]
        if not s["results"]:
            a(f"## {split.upper()}: no runs yet\n")
            continue
        lab = s["labels"]
        title = "DEV (all methods; used to choose the B2 variant)" if split == "dev" else \
            "TEST (final; only runs in the test-run log)"
        a(f"## {title}\n")
        a(f"{s['repos']} repos with scoreable pairs. Labels: required_only {lab['required_only']}, "
          f"imported_only {lab['imported_only']}, called {lab['called']}.\n")
        for v in VIEWS:
            for sl, sl_name in (("overall", "all modules"), ("excl_xnet_xcrypto", "golang.org/x/net and x/crypto excluded")):
                a(f"### {VIEW_NAMES[v]}, {sl_name}\n")
                L.extend(main_table(s["results"], v, sl))
                a("")
        if split == "dev" and r["b2_choice"]:
            c = r["b2_choice"]
            a(f"### B2 variant choice (DEV only)\n\nRule (fixed before results): {c['rule']}. **Chosen: {c['chosen']}** "
              f"(at {c['chosen_at']}, commit `{c['git_commit'][:12]}`).\n")
            a("| Variant | F2 (b) | F1 (b) | Precision (b) | Recall (b) | Missed called (b) |\n|---|---|---|---|---|---|")
            for vname, m in c["dev_view_b_overall"].items():
                a(f"| {vname} | {fmt(m['f2'])} | {fmt(m['f1'])} | {fmt(m['precision'])} | {fmt(m['recall'])} | "
                  f"{m['missed_called']} / {m['called_total']} |")
            a("")
        if split == "test":
            a("### Paired comparisons (TEST, same resampled repos for both methods)\n")
            L.extend(paired_table([(p["name"], p["view"], p) for p in s["paired"]]))
            a("")
        a(f"### Per module ({split.upper()})\n")
        a("Small modules (few pairs or repos) are noisy: read the counts first.\n")
        for v in VIEWS:
            a(f"**{VIEW_NAMES[v]}**\n")
            L.extend(module_table(s["results"], v))
            a("")
        a(f"### Cost ({split.upper()})\n")
        L.extend(_cost_lines(s["run_info"]))
        a("")

    ea = r["dev"].get("error_analysis")
    if ea:
        ch = r["b2_choice"]["chosen"]
        a(f"## Error analysis of {ch} (DEV only, seeded sample, seed {ERR_SEED})\n")
        a(f"All {ch} mistakes on DEV: **{ea['n_fp']} false alarms**, **{ea['n_fn']} misses**. Automatic tags over all of them:\n")
        a("| Tag (false alarms) | Count |\n|---|---|")
        for t, n in sorted(ea["fp_tag_counts"].items(), key=lambda x: -x[1]):
            a(f"| {t} | {n} |")
        a("\n| Tag (misses) | Count |\n|---|---|")
        for t, n in sorted(ea["fn_tag_counts"].items(), key=lambda x: -x[1]):
            a(f"| {t} | {n} |")
        a(f"\n**False alarms (sample of {len(ea['fp_sample'])})**\n")
        a("| Repo | Advisory | Module | Truth | B2 evidence | B3 | Tags |\n|---|---|---|---|---|---|---|")
        for e in ea["fp_sample"]:
            a(f"| {e['repo']} | {e['advisory_id']} | {e['module']} | {e['label']} | `{(e['evidence'] or '')[:140]}` | "
              f"{e['b3']} | {'; '.join(e['tags'])} |")
        a(f"\n**Misses (sample of {len(ea['fn_sample'])})**\n")
        a("| Repo | Advisory | Module | B3 | govulncheck trace (vulnerable ← caller ← …) | Tags |\n|---|---|---|---|---|---|")
        for e in ea["fn_sample"]:
            a(f"| {e['repo']} | {e['advisory_id']} | {e['module']} | {e['b3']} | `{e['govulncheck_trace']}` | "
              f"{'; '.join(e['tags'])} |")
        a("\nHand-written explanations of these mistakes: [`job2_b2_errors.md`](job2_b2_errors.md).\n")

    a("## Test-run log\n")
    if r["test_log"]:
        a("| UTC | Method | Git commit | Predictions sha256 | n | Re-run reason |\n|---|---|---|---|---|---|")
        for e in r["test_log"]:
            a(f"| {e['utc']} | {e['method']} | `{e['git_commit'][:12]}` | `{e['predictions_sha256'][:12]}` | "
              f"{e['n_predictions']} | {e['rerun_reason'] or ''} |")
    else:
        a("No TEST runs yet.")
    a("")
    return "\n".join(L)


def main() -> int:
    r = build()
    REPORTS_DIR.mkdir(exist_ok=True)
    (REPORTS_DIR / "job2_baselines.json").write_text(json.dumps(r, indent=1, sort_keys=True, default=str) + "\n",
                                                     encoding="utf-8")
    (REPORTS_DIR / "JOB2_BASELINES.md").write_text(render(r), encoding="utf-8")
    print(f"wrote {REPORTS_DIR / 'JOB2_BASELINES.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
