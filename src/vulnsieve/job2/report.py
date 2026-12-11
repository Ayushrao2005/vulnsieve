"""Job 2 dataset report. Every number is computed from datasets/job2/*, never typed.

Usage:
    python -m vulnsieve.job2.report

Writes reports/job2.json (all numbers) and reports/JOB2_REPORT.md (readable version).
"""

from __future__ import annotations

import json
import statistics
import sys
from collections import Counter, defaultdict
from typing import Any

from vulnsieve import REPORTS_DIR, SPLITS_DIR
from vulnsieve.job2 import DATASET_DIR
from vulnsieve.job2.labels import LABELS
from vulnsieve.job2.split import (
    DEFAULT_N_DEV,
    DEV_FILE,
    META_FILE,
    SEED,
    TEST_FILE,
    propose_split,
    read_repo_list,
    split_label_counts,
)
from vulnsieve.parse import read_jsonl

ADVISORY_SHARE_FLAG = 0.10
MODULE_SHARE_FLAG = 0.25
TOP_N = 10


def pct(a: int, b: int) -> str:
    return f"{100 * a / b:.1f}%" if b else "n/a"


def label_counts(pairs: list[dict]) -> dict[str, int]:
    c = Counter(p["label"] for p in pairs)
    return {lab: c.get(lab, 0) for lab in LABELS}


def describe(vals: list[float]) -> dict[str, Any]:
    vals = [v for v in vals if v is not None]
    if not vals:
        return {"n": 0}
    return {"n": len(vals), "min": min(vals), "median": round(statistics.median(vals), 1),
            "max": max(vals), "sum": round(sum(vals), 1)}


def top_share(pairs: list[dict], key: str, n: int = TOP_N) -> list[dict[str, Any]]:
    c = Counter(p[key] for p in pairs)
    total = len(pairs)
    return [{key: k, "pairs": v, "share": round(v / total, 4) if total else 0,
             "repos": len({p["repo"] for p in pairs if p[key] == k})} for k, v in c.most_common(n)]


def compute(repos: list[dict], pairs: list[dict], summary: dict) -> dict[str, Any]:
    ok = [r for r in repos if r["status"] == "ok"]
    attempted = [r for r in repos if r["status"] in ("ok", "failed")]
    failed = [r for r in repos if r["status"] == "failed"]
    score = [p for p in pairs if p["scoreable"]]
    imported = [p for p in score if p["label"] in ("imported_only", "called")]

    basis_x_label: dict[str, dict[str, int]] = {}
    for b in sorted({p["label_basis"] for p in pairs}):
        basis_x_label[b] = label_counts([p for p in pairs if p["label_basis"] == b])

    per_repo = []
    for r in ok:
        rp = [p for p in score if p["repo"] == r["full_name"]]
        per_repo.append({"repo": r["full_name"], "tag": r["tag"], "repo_kind": r["repo_kind"],
                         "go_directive": r["go_directive"], **label_counts(rp), "scoreable_pairs": len(rp),
                         "all_pairs": sum((r.get("label_counts_all") or {}).values())})

    kinds = {}
    for k in ("app", "library"):
        kp = [p for p in score if p["repo_kind"] == k]
        kinds[k] = {"repos": sum(r["repo_kind"] == k for r in ok), **label_counts(kp), "pairs": len(kp)}

    adv_pub_year = Counter()
    adv_seen = {}
    for p in score:
        adv_seen[p["advisory_id"]] = p
    for a in adv_seen.values():
        adv_pub_year[(a["advisory_published"] or "")[:4]] += 1
    pairs_per_adv = Counter(p["advisory_id"] for p in score)

    top_adv = top_share(score, "advisory_id")
    top_mod = top_share(score, "module")
    flags = [f"advisory {t['advisory_id']} is {t['share']:.1%} of scoreable pairs (> {ADVISORY_SHARE_FLAG:.0%})"
             for t in top_adv if t["share"] > ADVISORY_SHARE_FLAG]
    flags += [f"module {t['module']} is {t['share']:.1%} of scoreable pairs (> {MODULE_SHARE_FLAG:.0%})"
              for t in top_mod if t["share"] > MODULE_SHARE_FLAG]

    frozen_meta = None
    meta_path = SPLITS_DIR / META_FILE
    if meta_path.exists():  # once frozen, the report shows the frozen files, not a fresh proposal
        frozen_meta = json.loads(meta_path.read_text(encoding="utf-8"))
        split = {"dev": read_repo_list(SPLITS_DIR / DEV_FILE), "test": read_repo_list(SPLITS_DIR / TEST_FILE)}
    else:
        split = propose_split([r["full_name"] for r in ok], DEFAULT_N_DEV, SEED) if len(ok) > DEFAULT_N_DEV else None

    topics = Counter(t for r in ok for t in (r.get("topics") or []))
    trace_lens = [len(t) for p in score if p["label"] == "called" for t in p["traces"]]
    called_imported = label_counts(imported)

    return {
        "summary": summary,
        "selection": {
            "candidates": summary["n_candidates"],
            "candidates_listed_at": summary["candidates_listed_at"],
            "draws": len(repos),
            "skipped": dict(Counter(r["reason"] for r in repos if r["status"] == "skipped")),
            "scans_attempted": len(attempted),
            "scans_ok": len(ok),
            "scans_failed": len(failed),
            "failure_rate": round(len(failed) / len(attempted), 4) if attempted else None,
            "failures_by_reason": dict(Counter(r["reason"] for r in failed)),
            "failures_cgo_suspected": sum(bool(r.get("cgo_suspected")) for r in failed),
            "failed_repos": [{"repo": r["full_name"], "tag": r["tag"], "reason": r["reason"],
                              "cgo_suspected": r.get("cgo_suspected"),
                              "error_first_line": _first_error_line(r.get("error_tail"))} for r in failed],
            "stop_reason": summary["stop_reason"],
            "all_clones_left_clean": all(r.get("repo_left_clean") for r in attempted if r.get("repo_left_clean") is not None),
        },
        "cost": {
            "scan_seconds": describe([r.get("scan_seconds") for r in attempted]),
            "peak_rss_mb": describe([r.get("peak_rss_mb") for r in attempted]),
            "clone_mb": describe([round(r["clone_bytes"] / 2**20, 1) for r in attempted if r.get("clone_bytes")]),
            "modcache_gb_final": round(max((r.get("modcache_bytes_after") or 0) for r in repos) / 2**30, 2) if repos else 0,
        },
        "pairs": {
            "total": len(pairs),
            "basis_x_label": basis_x_label,
            "scoreable": len(score),
            "not_scoreable": len(pairs) - len(score),
            "withdrawn": sum(p["is_withdrawn"] for p in pairs),
            "stdlib_findings_excluded": summary["excluded"]["stdlib_findings"],
            "stdlib_advisory_repo_pairs_excluded": summary["excluded"]["stdlib_advisory_repo_pairs"],
            "a_all_scoreable": label_counts(score),
            "b_imported_only_vs_called": {k: called_imported[k] for k in ("imported_only", "called")},
            "noise_pct_called_of_scoreable": round(100 * called_imported["called"] / len(score), 1) if score else None,
            "called_pct_of_imported": round(100 * called_imported["called"] / len(imported), 1) if imported else None,
            "repos_with_called": sum(1 for r in per_repo if r["called"] > 0),
            "repos_with_imported_only": sum(1 for r in per_repo if r["imported_only"] > 0),
            "repos_with_no_scoreable_pairs": sum(1 for r in per_repo if r["scoreable_pairs"] == 0),
            "called_trace_length": describe(trace_lens),
        },
        "per_repo": per_repo,
        "per_kind": kinds,
        "advisories": {
            "unique_scoreable": len(adv_seen),
            "by_published_year": dict(sorted(adv_pub_year.items())),
            "by_review_status": dict(Counter(a["review_status"] for a in adv_seen.values())),
            "pairs_per_advisory": describe(list(pairs_per_adv.values())),
            "in_only_one_repo": sum(1 for v in pairs_per_adv.values() if v == 1),
        },
        "concentration": {"top_advisories": top_adv, "top_modules": top_mod, "flags": flags,
                          "unique_modules": len({p["module"] for p in score})},
        "topics_top20": topics.most_common(20),
        "proposed_split": None if split is None else {
            "seed": SEED, "n_dev": len(split["dev"]), "n_test": len(split["test"]), "repos": split,
            "label_counts": split_label_counts(split, pairs), "frozen": frozen_meta is not None,
            "frozen_at": frozen_meta["frozen_at"] if frozen_meta else None,
        },
    }


def _first_error_line(tail: str | None) -> str | None:
    if not tail:
        return None
    lines = [ln.strip() for ln in tail.splitlines() if ln.strip()]
    for ln in lines:
        if any(s in ln for s in (".go:", "go: ", "error", "missing", "requires")) and "There are errors" not in ln:
            return ln[:200]
    return lines[0][:200] if lines else None


def render(d: dict[str, Any]) -> str:
    s, sel, cost, pr = d["summary"], d["selection"], d["cost"], d["pairs"]
    L: list[str] = []
    w = L.append
    w("# Phase 1 report: Job 2 (reachability) ground truth\n")
    w("_Generated by `python -m vulnsieve.job2.report` from `datasets/job2/`. Do not edit by hand._\n")
    w("## Setup\n")
    w(f"- govulncheck `{s['govulncheck_version']}`, Go `{s['go_version']}`, GOOS/GOARCH `{s['goos']}/{s['goarch']}`")
    w(f"- Vuln DB snapshot (Phase 0): modified `{s['db_modified']}`, sha256 `{s['db_sha256'][:16]}…`")
    w(f"- Safe env: `{' '.join(f'{k}={v}' for k, v in s['env'].items())}`")
    w(f"- Third-party advisories only. Test files excluded (govulncheck default).\n")

    w("## Repo selection\n")
    w(f"- Candidates matching the rule: **{sel['candidates']}** (listed {sel['candidates_listed_at']})")
    w(f"- Draws examined: **{sel['draws']}** (limit {s['max_draws']}); stop reason: **{sel['stop_reason']}**")
    w(f"- Skipped before scanning: {sel['skipped'] or 0}")
    w(f"- Scans attempted: {sel['scans_attempted']}; ok: **{sel['scans_ok']}**; failed: **{sel['scans_failed']}** "
      f"(failure rate **{pct(sel['scans_failed'], sel['scans_attempted'])}**)")
    w(f"- Failed scans where the error mentions cgo / build constraints (likely caused by CGO_ENABLED=0): "
      f"**{sel['failures_cgo_suspected']}**")
    w(f"- Every scanned clone left unmodified (`git status` clean): {sel['all_clones_left_clean']}\n")
    if sel["failed_repos"]:
        w("| Failed repo | Tag | Reason | cgo? | First error line |")
        w("|---|---|---|---|---|")
        for f in sel["failed_repos"]:
            e = (f["error_first_line"] or "").replace("|", "\\|")
            w(f"| {f['repo']} | {f['tag']} | {f['reason']} | {'yes' if f['cgo_suspected'] else ''} | `{e}` |")
        w("")

    w("## Cost (measured)\n")
    w("| Metric | n | min | median | max | sum |")
    w("|---|---|---|---|---|---|")
    for name, k in (("Scan time (s)", "scan_seconds"), ("Peak RAM of govulncheck + children (MB)", "peak_rss_mb"),
                    ("Shallow clone size (MB)", "clone_mb")):
        x = cost[k]
        w(f"| {name} | {x.get('n', 0)} | {x.get('min', '')} | {x.get('median', '')} | {x.get('max', '')} | {x.get('sum', '')} |")
    w(f"\nGo module cache at the end: **{cost['modcache_gb_final']} GB**.\n")

    w("## Labels\n")
    w(f"Total (repo, advisory, module) pairs: **{pr['total']}**. Scoreable (advisory has a symbol list for this "
      f"module, not withdrawn): **{pr['scoreable']}**. Not scoreable: {pr['not_scoreable']}.")
    w(f"Stdlib/toolchain findings excluded: {pr['stdlib_findings_excluded']} "
      f"({pr['stdlib_advisory_repo_pairs_excluded']} advisory-repo pairs).\n")
    w("### Label basis x label (all pairs)\n")
    w("| label_basis | required_only | imported_only | called | total |")
    w("|---|---|---|---|---|")
    for b, c in pr["basis_x_label"].items():
        w(f"| {b} | {c['required_only']} | {c['imported_only']} | {c['called']} | {sum(c.values())} |")
    w("\n`whole_package` / `whole_module` advisories have no symbol list, so govulncheck treats every function "
      "(including package `init`, which runs on import) as vulnerable. Their `imported_only` count above shows "
      "how often 'imported but not called' even happens for them. They are excluded from scoring.\n")

    a, b = pr["a_all_scoreable"], pr["b_imported_only_vs_called"]
    n_a, n_b = sum(a.values()), sum(b.values())
    w("### (a) All scoreable pairs\n")
    w("| required_only | imported_only | called | total |")
    w("|---|---|---|---|")
    w(f"| {a['required_only']} ({pct(a['required_only'], n_a)}) | {a['imported_only']} ({pct(a['imported_only'], n_a)}) "
      f"| {a['called']} ({pct(a['called'], n_a)}) | {n_a} |\n")
    w("### (b) Only pairs where the vulnerable package is imported (the real Job 2 challenge)\n")
    w("`required_only` is solved by one check ('is the package imported?'). The hard question is imported_only vs called.\n")
    w("| imported_only | called | total |")
    w("|---|---|---|")
    w(f"| {b['imported_only']} ({pct(b['imported_only'], n_b)}) | {b['called']} ({pct(b['called'], n_b)}) | {n_b} |\n")
    w(f"**Headline noise stat:** of {n_a} scoreable third-party alerts, **{pr['noise_pct_called_of_scoreable']}%** are "
      f"`called`. The other {pct(n_a - a['called'], n_a)} are alerts a dependency scanner would raise although "
      f"govulncheck finds no path to a vulnerable function.\n")
    w(f"- Repos with at least one `called` pair: **{pr['repos_with_called']} / {sel['scans_ok']}**")
    w(f"- Repos with at least one `imported_only` pair: {pr['repos_with_imported_only']} / {sel['scans_ok']}")
    w(f"- Repos with no scoreable pairs at all: {pr['repos_with_no_scoreable_pairs']}")
    t = pr["called_trace_length"]
    if t.get("n"):
        w(f"- Call-trace length (frames) for called pairs: n={t['n']}, min {t['min']}, median {t['median']}, max {t['max']}")
    w("")

    w("### By repo kind (scoreable pairs)\n")
    w("`app` = at least one `main` package under `./...` (linux build); `library` = none.\n")
    w("| Kind | Repos | required_only | imported_only | called | pairs |")
    w("|---|---|---|---|---|---|")
    for k, c in d["per_kind"].items():
        w(f"| {k} | {c['repos']} | {c['required_only']} | {c['imported_only']} | {c['called']} | {c['pairs']} |")
    w("")

    w("### Per repo (scoreable pairs)\n")
    w("| Repo | Tag | Kind | go | required_only | imported_only | called | scoreable | all pairs |")
    w("|---|---|---|---|---|---|---|---|---|")
    for r in sorted(d["per_repo"], key=lambda r: -r["scoreable_pairs"]):
        w(f"| {r['repo']} | {r['tag']} | {r['repo_kind']} | {r['go_directive']} | {r['required_only']} | "
          f"{r['imported_only']} | {r['called']} | {r['scoreable_pairs']} | {r['all_pairs']} |")
    w("")

    ad = d["advisories"]
    w("## Advisories (scoreable pairs)\n")
    w(f"- Unique advisories: {ad['unique_scoreable']}; appear in only one repo: {ad['in_only_one_repo']}")
    ppa = ad["pairs_per_advisory"]
    if ppa.get("n"):
        w(f"- Pairs per advisory: median {ppa['median']}, max {ppa['max']}")
    w(f"- By published year: {ad['by_published_year']}")
    w(f"- By review status: {ad['by_review_status']}\n")

    c = d["concentration"]
    w("## Concentration\n")
    w(f"Unique modules: {c['unique_modules']}. Flags (advisory > {ADVISORY_SHARE_FLAG:.0%} or module > "
      f"{MODULE_SHARE_FLAG:.0%} of scoreable pairs): " + ("**" + "; ".join(c["flags"]) + "**" if c["flags"] else "none") + "\n")
    w("| Top advisories | Pairs | Share | Repos |")
    w("|---|---|---|---|")
    for x in c["top_advisories"]:
        w(f"| {x['advisory_id']} | {x['pairs']} | {x['share']:.1%} | {x['repos']} |")
    w("\n| Top modules | Pairs | Share | Repos |")
    w("|---|---|---|---|")
    for x in c["top_modules"]:
        w(f"| {x['module']} | {x['pairs']} | {x['share']:.1%} | {x['repos']} |")
    w("")

    w("## Domain mix (GitHub topics of scanned repos, top 20)\n")
    w(", ".join(f"{t} ({n})" for t, n in d["topics_top20"]) or "none")
    w("")

    sp = d["proposed_split"]
    if sp and sp["frozen"]:
        w("## Dev/test split (FROZEN)\n")
        w(f"Frozen on {sp['frozen_at']}, before any model or baseline was run. Read from `splits/job2_*`. "
          f"Group split by repo, seed {sp['seed']}: **{sp['n_dev']} dev / {sp['n_test']} test repos**.\n")
    else:
        w("## Proposed dev/test split (NOT frozen)\n")
    if sp and not sp["frozen"]:
        w(f"Group split by repo, seed {sp['seed']}: **{sp['n_dev']} dev / {sp['n_test']} test repos**. "
          "Not written to `splits/` until reviewed.\n")
    if sp:
        w("| Side | required_only | imported_only | called |")
        w("|---|---|---|---|")
        for side in ("dev", "test"):
            lc = sp["label_counts"].get(side, {})
            w(f"| {side} | {lc.get('required_only', 0)} | {lc.get('imported_only', 0)} | {lc.get('called', 0)} |")
        w(f"\nDev repos: {', '.join(sp['repos']['dev'])}\n")
    else:
        w("Not enough repos for a split.\n")
    return "\n".join(L) + "\n"


def main() -> int:
    repos = list(read_jsonl(DATASET_DIR / "repos.jsonl"))
    pairs = list(read_jsonl(DATASET_DIR / "pairs.jsonl"))
    summary = json.loads((DATASET_DIR / "run_summary.json").read_text(encoding="utf-8"))
    d = compute(repos, pairs, summary)
    REPORTS_DIR.mkdir(exist_ok=True)
    (REPORTS_DIR / "job2.json").write_text(json.dumps(d, indent=1, sort_keys=True), encoding="utf-8", newline="\n")
    (REPORTS_DIR / "JOB2_REPORT.md").write_text(render(d), encoding="utf-8", newline="\n")
    print(f"wrote {REPORTS_DIR / 'JOB2_REPORT.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
