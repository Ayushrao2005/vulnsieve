"""Phase 2 non-LLM baselines for Job 2. They compute every answer from the code itself.

LEAKAGE RULE: this module reads only datasets/job2/tasks.jsonl (questions + oracle symbol lists, no
answers), the cached clones and the Go module cache. It must never open the dataset's labelled pairs
file or the govulncheck scan folder. A test checks this.

Methods (each predicts "called" / "not_called" for every task):
    B0   alert everything (what a plain dependency scanner does)
    B1   package imported: a vulnerable package is in the linux build (`go list -deps`)
    B2a  text search, own code only, methods matched by name (`.M(`)
    B2b  text search, every package in the build that imports the vulnerable package, methods by name
    B2c  as B2b, but a method only counts if the file also names its type (`pkg.T`)
    B3   typed call-site search (tools/b3callsites): a call that the type checker resolves to a
         vulnerable function/method, anywhere in the build. No interfaces, no call graph, no reachability.

Commands:
    python -m vulnsieve.job2.baselines dev             # all methods on DEV -> results/job2/predictions/dev/
    python -m vulnsieve.job2.baselines choose          # pick the B2 variant on DEV (F2, view b) -> b2_choice.json
    python -m vulnsieve.job2.baselines test --final --method B0 --method B1 ...
        # TEST, once per method, logged in results/job2/test_runs.jsonl. Refuses if the git tree is dirty,
        # if a B2 variant is not the dev-chosen one, or if the method already ran (unless --rerun-reason).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable

from vulnsieve import PROJECT_ROOT, SPLITS_DIR
from vulnsieve.job2 import DATA_JOB2, REPOS_DIR
from vulnsieve.job2.env import GOBIN, GOMODCACHE, safe_go_env
from vulnsieve.job2.gotext import clean, find_call, imports
from vulnsieve.job2.scan import PeakRSS, _kill_tree
from vulnsieve.job2.split import DEV_FILE, TEST_FILE, read_repo_list
from vulnsieve.job2.tasks import TASKS_PATH, read_tasks

RESULTS_DIR = PROJECT_ROOT / "results" / "job2"
PRED_DIR = RESULTS_DIR / "predictions"
TEST_LOG = RESULTS_DIR / "test_runs.jsonl"
B2_CHOICE = RESULTS_DIR / "b2_choice.json"
GOLIST_DIR = DATA_JOB2 / "golist"  # gitignored caches
B3_DIR = DATA_JOB2 / "b3"
B3_SRC = PROJECT_ROOT / "tools" / "b3callsites"
B3_BIN = GOBIN / ("b3callsites.exe" if os.name == "nt" else "b3callsites")
GO_TIMEOUT_S = 30 * 60

METHODS: dict[str, str] = {
    "B0": "alert everything",
    "B1": "package imported (go list -deps, linux build)",
    "B2a": "text search: own code only; methods by name",
    "B2b": "text search: every importing package in the build; methods by name",
    "B2c": "text search: every importing package in the build; methods by name + type named in file",
    "B3": "typed call-site search (go/types), whole build, no interfaces, no reachability",
}
B2_VARIANTS = {"B2a": ("own", "loose"), "B2b": ("build", "loose"), "B2c": ("build", "typed")}
B2_RULE = "highest F2 in view (b) on DEV; tie -> fewer missed called pairs; tie -> name order"


def split_repos(split: str) -> list[str]:
    return read_repo_list(SPLITS_DIR / {"dev": DEV_FILE, "test": TEST_FILE}[split])


def offline_go_env() -> dict[str, str]:
    """Phase 1's safe environment, plus no network at all: missing modules fail instead of downloading."""
    env = safe_go_env()
    env["GOPROXY"] = "off"
    return env


def clone_dir(repo: str) -> Path:
    return REPOS_DIR / repo.replace("/", "__")


def rel_path(path: str, repo: str) -> str:
    """Short, machine-independent path for evidence (no home or drive paths in committed files)."""
    p = Path(path)
    for root, prefix in ((clone_dir(repo), ""), (GOMODCACHE, "modcache/")):
        try:
            return prefix + p.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            continue
    return p.name


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# --------------------------------------------------------------------------- go list (B1, B2)

GOLIST_FIELDS = "ImportPath,Name,Dir,GoFiles,Imports,Module,Standard,Error,DepsErrors"


def _parse_json_stream(text: str) -> list[dict[str, Any]]:
    dec, i, out = json.JSONDecoder(), 0, []
    while True:
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            return out
        obj, i = dec.raw_decode(text, i)
        out.append(obj)


def go_list(repo: str, sha: str) -> dict[str, Any]:
    """`go list -deps -json ./...` of the linux/no-cgo build, cached per (repo, commit)."""
    cache = GOLIST_DIR / repo.replace("/", "__") / f"{sha}.json"
    if cache.exists():
        return json.loads(cache.read_text(encoding="utf-8"))
    d = clone_dir(repo)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=d, capture_output=True, text=True).stdout.strip()
    if head != sha:
        raise RuntimeError(f"{repo}: clone HEAD {head!r} != task commit {sha}")
    t0 = time.monotonic()
    r = subprocess.run(["go", "list", "-e", "-deps", f"-json={GOLIST_FIELDS}", "./..."], cwd=d,
                       capture_output=True, text=True, encoding="utf-8", errors="replace",
                       env=offline_go_env(), timeout=GO_TIMEOUT_S)
    pkgs = _parse_json_stream(r.stdout)
    if r.returncode != 0 or not pkgs:
        raise RuntimeError(f"{repo}: go list failed ({r.returncode}): {r.stderr[-500:]}")
    res = {"repo": repo, "commit_sha": sha, "seconds": round(time.monotonic() - t0, 1),
           "n_packages": len(pkgs), "n_package_errors": sum(1 for p in pkgs if p.get("Error")),
           "packages": pkgs}
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(res), encoding="utf-8")
    return res


@lru_cache(maxsize=20000)
def _file_info(path: str) -> tuple[str, tuple[str, ...], tuple[tuple[str, str], ...]]:
    src = Path(path).read_text(encoding="utf-8", errors="replace")
    imps = imports(clean(src, blank_strings=False))
    return clean(src), tuple(src.splitlines()), tuple(imps.items())


class RepoBuild:
    """The packages of one repo's build, as `go list` sees them."""

    def __init__(self, repo: str, sha: str, packages: list[dict[str, Any]] | None = None):
        self.repo, self.sha = repo, sha
        if packages is None:
            packages = go_list(repo, sha)["packages"]
        self.packages = [p for p in packages if not p.get("Standard")]
        self.by_path = {p["ImportPath"]: p for p in self.packages}

    def has(self, pkg: str) -> bool:
        return pkg in self.by_path

    def importers(self, pkg: str, scope: str) -> list[dict[str, Any]]:
        out = [q for q in self.packages if pkg in (q.get("Imports") or []) and q["ImportPath"] != pkg]
        if scope == "own":
            out = [q for q in out if (q.get("Module") or {}).get("Main")]
        return sorted(out, key=lambda q: q["ImportPath"])


# --------------------------------------------------------------------------- B3 (typed call sites)

def build_b3() -> None:
    """Build tools/b3callsites (our own code) offline, for the host OS, from the cached x/tools."""
    env = offline_go_env()
    for k in ("GOOS", "GOARCH"):
        env.pop(k, None)  # the tool runs here (Windows); only its *analysis* targets linux
    B3_BIN.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["go", "build", "-o", str(B3_BIN), "."], cwd=B3_SRC, env=env, check=True,
                   capture_output=True, text=True, timeout=600)


def b3_targets(tasks: list[dict[str, Any]]) -> list[dict[str, str]]:
    return sorted({(v["package"], s) for t in tasks for v in t["vulnerable"] for s in v["symbols"]})


def run_b3(repo: str, sha: str, targets: list[tuple[str, str]]) -> dict[str, Any]:
    """Run B3 on one repo (cached per repo, commit, target list and tool binary)."""
    if not B3_BIN.exists():
        build_b3()
    tgt = json.dumps([{"pkg": p, "sym": s} for p, s in targets], sort_keys=True).encode()
    key = {"targets_sha256": sha256_bytes(tgt), "tool_sha256": sha256_bytes(B3_BIN.read_bytes())}
    cdir = B3_DIR / repo.replace("/", "__")
    cache = cdir / f"{sha}.json"
    if cache.exists():
        res = json.loads(cache.read_text(encoding="utf-8"))
        if all(res.get(k) == v for k, v in key.items()):
            return res
    cdir.mkdir(parents=True, exist_ok=True)
    tpath = cdir / f"{sha}.targets.json"  # outside the clone: we never write into untrusted repos
    tpath.write_bytes(tgt)
    t0 = time.monotonic()
    proc = subprocess.Popen([str(B3_BIN), "-targets", str(tpath), "./..."], cwd=clone_dir(repo),
                            env=offline_go_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    with PeakRSS(proc.pid) as mem:
        try:
            out, err = proc.communicate(timeout=GO_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            _kill_tree(proc.pid)
            raise RuntimeError(f"{repo}: b3callsites timed out")
    if proc.returncode != 0:
        raise RuntimeError(f"{repo}: b3callsites failed ({proc.returncode}): {err.decode(errors='replace')[-500:]}")
    res = {"repo": repo, "commit_sha": sha, **key, "seconds": round(time.monotonic() - t0, 1),
           "peak_rss_mb": round(mem.peak / 2**20, 1), "output": json.loads(out)}
    cache.write_text(json.dumps(res), encoding="utf-8")
    return res


# --------------------------------------------------------------------------- the methods

Prediction = tuple[str, str | None]  # (prediction, evidence)


def predict_b0(task: dict[str, Any], build: RepoBuild | None = None) -> Prediction:
    return "called", "alert everything"


def predict_b1(task: dict[str, Any], build: RepoBuild) -> Prediction:
    for v in task["vulnerable"]:
        if build.has(v["package"]):
            imp = build.importers(v["package"], "build")
            return "called", f"{v['package']} in build, imported by {imp[0]['ImportPath'] if imp else '?'}"
    return "not_called", None


def predict_b2(task: dict[str, Any], build: RepoBuild, scope: str, rule: str) -> Prediction:
    best: tuple[str, int, str] | None = None
    for v in task["vulnerable"]:
        pkg = v["package"]
        if not build.has(pkg):
            continue
        own_name = build.by_path[pkg]["Name"]
        for q in build.importers(pkg, scope):
            for fname in q.get("GoFiles") or []:
                path = os.path.join(q["Dir"], fname)
                code, lines, imps = _file_info(path)
                local = dict(imps).get(pkg)
                if local is None or local == "_":
                    continue  # this file does not import it (another file of the package does), or blank import
                m = find_call(code, list(lines), local or own_name, v["symbols"], rule)
                if m:
                    cand = (rel_path(path, build.repo), m.line, f"{pkg}.{m.symbol}: {m.text}")
                    if best is None or cand[:2] < best[:2]:
                        best = cand
    if best:
        return "called", f"{best[0]}:{best[1]} {best[2]}"
    return "not_called", None


def predict_b3(task: dict[str, Any], b3: dict[str, Any], repo: str) -> Prediction:
    want = {(v["package"], s) for v in task["vulnerable"] for s in v["symbols"]}
    hits = [h for h in b3["output"]["hits"] if (h["pkg"], h["sym"]) in want]
    if not hits:
        return "not_called", None
    hs = sorted(hits, key=lambda h: (rel_path(h["file"], repo), h["line"]))
    h = hs[0]
    return "called", (f"{rel_path(h['file'], repo)}:{h['line']} {h['pkg']}.{h['sym']} "
                      f"({sum(x['n_sites'] for x in hits)} typed call site(s))")


def run_methods(tasks: list[dict[str, Any]], methods: list[str],
                log: Callable[[str], None] = print) -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any]]:
    """Predictions per method + run info (timings per repo)."""
    by_repo: dict[str, list[dict[str, Any]]] = {}
    for t in tasks:
        by_repo.setdefault(t["repo"], []).append(t)
    preds: dict[str, list[dict[str, Any]]] = {m: [] for m in methods}
    info: dict[str, Any] = {"repos": {}}
    for repo in sorted(by_repo, key=str.lower):
        ts = by_repo[repo]
        sha = ts[0]["commit_sha"]
        ri: dict[str, Any] = {}
        build = None
        if any(m != "B0" and m != "B3" for m in methods):
            build = RepoBuild(repo, sha)
            gl = go_list(repo, sha)
            ri.update(golist_seconds=gl["seconds"], n_packages=gl["n_packages"],
                      n_package_errors=gl["n_package_errors"])
        b3 = None
        if "B3" in methods:
            b3 = run_b3(repo, sha, b3_targets(ts))
            ri.update(b3_seconds=b3["seconds"], b3_peak_rss_mb=b3["peak_rss_mb"],
                      b3_n_packages=b3["output"]["n_packages"], b3_n_load_errors=b3["output"]["n_load_errors"])
        for m in methods:
            t0 = time.monotonic()
            for t in ts:
                if m == "B0":
                    p, ev = predict_b0(t)
                elif m == "B1":
                    p, ev = predict_b1(t, build)
                elif m in B2_VARIANTS:
                    p, ev = predict_b2(t, build, *B2_VARIANTS[m])
                elif m == "B3":
                    p, ev = predict_b3(t, b3, repo)
                else:
                    raise ValueError(f"unknown method {m}")
                preds[m].append({"repo": t["repo"], "commit_sha": t["commit_sha"], "advisory_id": t["advisory_id"],
                                 "module": t["module"], "prediction": p, "evidence": ev})
            ri[f"{m}_seconds"] = round(time.monotonic() - t0, 2)
        info["repos"][repo] = ri
        log(f"  {repo}: {len(ts)} tasks " + " ".join(f"{k}={v}" for k, v in ri.items() if "seconds" in k))
    return preds, info


def write_predictions(path: Path, rows: list[dict[str, Any]]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows).encode("utf-8")
    path.write_bytes(data)
    return sha256_bytes(data)


# --------------------------------------------------------------------------- dev / choose / test

def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=PROJECT_ROOT, capture_output=True, text=True, check=True).stdout


def read_test_log(path: Path = TEST_LOG) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def cmd_dev(methods: list[str]) -> int:
    tasks = read_tasks(TASKS_PATH, set(split_repos("dev")))
    print(f"DEV: {len(tasks)} tasks, methods {methods}")
    preds, info = run_methods(tasks, methods)
    for m, rows in preds.items():
        write_predictions(PRED_DIR / "dev" / f"{m}.jsonl", rows)
    info_path = PRED_DIR / "dev" / "run_info.json"
    old = json.loads(info_path.read_text(encoding="utf-8")) if info_path.exists() else {"repos": {}}
    for repo, ri in info["repos"].items():
        old["repos"].setdefault(repo, {}).update(ri)
    info_path.write_text(json.dumps(old, indent=1, sort_keys=True), encoding="utf-8")
    print(f"wrote predictions -> {PRED_DIR / 'dev'}")
    return 0


def choose_b2(dev_scores: dict[str, dict[str, Any]]) -> str:
    """dev_scores[variant] = score() result. Rule fixed before results: see B2_RULE."""
    def k(v: str):
        m = dev_scores[v]["views"]["b"]["overall"]
        return (-(m["f2"] if m["f2"] is not None else -1.0), m["missed_called"], v)
    return min(dev_scores, key=k)


def cmd_choose() -> int:
    from vulnsieve.job2.score import score_file
    if any(r["method"] in B2_VARIANTS for r in read_test_log()):
        print("refusing: a B2 variant already ran on TEST; the choice is final", file=sys.stderr)
        return 1
    scores = {v: score_file(PRED_DIR / "dev" / f"{v}.jsonl", "dev", with_ci=False) for v in B2_VARIANTS}
    chosen = choose_b2(scores)
    out = {"rule": B2_RULE, "chosen": chosen, "chosen_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "git_commit": git("rev-parse", "HEAD").strip(),
           "dev_view_b_overall": {v: {k: s["views"]["b"]["overall"][k]
                                      for k in ("f2", "f1", "precision", "recall", "missed_called", "called_total")}
                                  for v, s in scores.items()}}
    B2_CHOICE.write_text(json.dumps(out, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    for v, m in out["dev_view_b_overall"].items():
        print(f"  {v}: F2={m['f2']} missed={m['missed_called']}/{m['called_total']}")
    print(f"chosen: {chosen}  -> {B2_CHOICE}")
    return 0


def check_test_allowed(methods: list[str], log: list[dict[str, Any]], choice: dict[str, Any] | None,
                       tree_clean: bool, rerun_reason: str | None) -> list[str]:
    """Return the reasons to refuse a TEST run (empty list = allowed)."""
    problems = []
    if not tree_clean:
        problems.append("git working tree has uncommitted changes: commit first, so the logged commit is the code that ran")
    for m in methods:
        if m not in METHODS:
            problems.append(f"unknown method {m}")
        if m in B2_VARIANTS:
            if choice is None:
                problems.append("no B2 choice yet: run `choose` on DEV first")
            elif m != choice["chosen"]:
                problems.append(f"{m} is not the dev-chosen B2 variant ({choice['chosen']}); only that one may run on TEST")
        if any(r["method"] == m for r in log) and not rerun_reason:
            problems.append(f"{m} already ran on TEST; a re-run needs --rerun-reason (it is logged)")
    return problems


def cmd_test(methods: list[str], final: bool, rerun_reason: str | None) -> int:
    if not final:
        print("refusing: TEST runs need --final (each one is logged, once per method)", file=sys.stderr)
        return 1
    choice = json.loads(B2_CHOICE.read_text(encoding="utf-8")) if B2_CHOICE.exists() else None
    clean_tree = git("status", "--porcelain").strip() == ""
    problems = check_test_allowed(methods, read_test_log(), choice, clean_tree, rerun_reason)
    if problems:
        for p in problems:
            print(f"refusing: {p}", file=sys.stderr)
        return 1
    commit = git("rev-parse", "HEAD").strip()
    tasks = read_tasks(TASKS_PATH, set(split_repos("test")))
    print(f"TEST (final): {len(tasks)} tasks, methods {methods}, commit {commit[:12]}")
    preds, info = run_methods(tasks, methods)
    (PRED_DIR / "test").mkdir(parents=True, exist_ok=True)
    info_path = PRED_DIR / "test" / "run_info.json"
    old = json.loads(info_path.read_text(encoding="utf-8")) if info_path.exists() else {"repos": {}}
    for repo, ri in info["repos"].items():
        old["repos"].setdefault(repo, {}).update(ri)
    info_path.write_text(json.dumps(old, indent=1, sort_keys=True), encoding="utf-8")
    with TEST_LOG.open("a", encoding="utf-8", newline="\n") as f:
        for m in methods:
            path = PRED_DIR / "test" / f"{m}.jsonl"
            sha = write_predictions(path, preds[m])
            entry = {"utc": datetime.now(timezone.utc).isoformat(timespec="seconds"), "method": m,
                     "description": METHODS[m], "git_commit": commit, "predictions": path.relative_to(PROJECT_ROOT).as_posix(),
                     "predictions_sha256": sha, "n_predictions": len(preds[m]), "rerun_reason": rerun_reason}
            f.write(json.dumps(entry, sort_keys=True) + "\n")
            print(f"  logged {m}: {len(preds[m])} predictions, sha256 {sha[:12]}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("dev")
    d.add_argument("--method", action="append", choices=list(METHODS))
    sub.add_parser("choose")
    t = sub.add_parser("test")
    t.add_argument("--method", action="append", required=True, choices=list(METHODS))
    t.add_argument("--final", action="store_true")
    t.add_argument("--rerun-reason")
    args = ap.parse_args(argv)
    if args.cmd == "dev":
        return cmd_dev(args.method or list(METHODS))
    if args.cmd == "choose":
        return cmd_choose()
    return cmd_test(args.method, args.final, args.rerun_reason)


if __name__ == "__main__":
    sys.exit(main())
