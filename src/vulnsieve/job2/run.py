"""Build the Job 2 dataset: select repos, scan them with govulncheck, write labelled pairs.

Usage:
    python -m vulnsieve.job2.run                 # resume-safe: finished scans are reused
    python -m vulnsieve.job2.run --retry-failed  # scan failed repos again
    python -m vulnsieve.job2.run --build-only    # only rebuild datasets from cached scans

Stop rule (fixed in advance): walk the seeded shuffle until TARGET_OK repos scanned
successfully, or MAX_DRAWS candidates examined, whichever comes first. If the draw limit is
hit first we STOP and report; the limit is never raised.

Writes (committed):
    datasets/job2/candidates.json   full candidate list + the rule + when it was listed
    datasets/job2/repos.jsonl       one row per draw (selected / skipped / failed, with reason)
    datasets/job2/pairs.jsonl       one row per (repo, commit, advisory, module)
    datasets/job2/run_summary.json  stop reason, counts, tool versions, settings
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from pathlib import Path
from typing import Any

from vulnsieve import DATA_PROCESSED, PROJECT_ROOT
from vulnsieve.job2 import DATA_JOB2, DATASET_DIR, SCANS_DIR
from vulnsieve.job2 import selection
from vulnsieve.job2.env import GOARCH, GOOS, GOVULNCHECK_VERSION, go_version, require_pinned_govulncheck
from vulnsieve.job2.labels import classify_failure, label_basis, parse_output
from vulnsieve.job2.scan import cgo_evidence, scan_dir, scan_repo, utcnow
from vulnsieve.job2.vulndb_local import db_url, ensure_extracted
from vulnsieve.parse import read_jsonl

TARGET_OK = 35
MAX_DRAWS = 70
MAX_MODCACHE_GB = 40
SELECTION_CACHE = DATA_JOB2 / "selection_cache.json"


def sanitize(text: str | None) -> str | None:
    """Remove local paths (which contain the user's name) from text we commit."""
    if text is None:
        return None
    reps = [(str(PROJECT_ROOT), "<project>"), (str(Path.home()), "<home>")]
    for a, b in list(reps):
        reps.append((a.replace("\\", "/"), b))
    for a, b in reps:
        text = text.replace(a, b)
    # IP addresses (ours appear in network errors) are private
    text = _IPV6_RE.sub("<ip>", text)
    return _IPV4_RE.sub("<ip>", text)


_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"\[?\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F:]*[0-9a-fA-F]{1,4}\b\]?(?::\d+)?")


def error_tail(stderr: str, max_chars: int = 800) -> str | None:
    """Last lines of stderr, sanitized FIRST (so a cut never splits a path before it is hidden)."""
    lines = [ln for ln in sanitize(stderr).splitlines() if ln.strip()]
    out: list[str] = []
    for ln in reversed(lines):
        if sum(len(x) + 1 for x in out) + len(ln) > max_chars:
            break
        out.insert(0, ln)
    return "\n".join(out) or None


def load_candidates(path: Path) -> dict[str, Any]:
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    print("Listing candidates from GitHub search ...")
    cands = selection.list_candidates()
    obj = {
        "listed_at": utcnow(),
        "rule": {"search": selection.SEARCH_BASE, "star_bands": selection.STAR_BANDS,
                 "release_window": [selection.RELEASE_FROM, selection.RELEASE_BEFORE + " (exclusive)"],
                 "seed": selection.SEED, "target_ok": TARGET_OK, "max_draws": MAX_DRAWS},
        "n": len(cands),
        "candidates": cands,
    }
    selection.save_json(path, obj)
    return obj


def check_cached(full_name: str, cache: dict[str, Any]) -> dict[str, Any]:
    if full_name not in cache:
        cache[full_name] = selection.check_candidate(full_name)
        selection.save_json(SELECTION_CACHE, cache)
    return cache[full_name]


def run_draws(cands: list[dict[str, Any]], retry_failed: bool, db: dict[str, Any], url: str,
              build_only: bool) -> tuple[list[dict[str, Any]], str]:
    cache = json.loads(SELECTION_CACHE.read_text(encoding="utf-8")) if SELECTION_CACHE.exists() else {}
    rows: list[dict[str, Any]] = []
    n_ok = 0
    stop = "draw_limit_reached"
    for i, c in enumerate(selection.shuffled(cands)[:MAX_DRAWS], start=1):
        name = c["full_name"]
        row = {"draw": i, **{k: c[k] for k in ("full_name", "stars", "size_kb", "topics", "created_at")}}
        if build_only and name not in cache:
            break
        chk = check_cached(name, cache)
        row.update({k: chk.get(k) for k in ("tag", "release_published_at", "commit_sha")})
        if not chk["eligible"]:
            row.update(status="skipped", reason=chk["reason"])
            rows.append(row)
            print(f"[{i:2}] {name}: skipped ({chk['reason']})")
            continue
        sha = chk["commit_sha"]
        if retry_failed:
            meta_path = scan_dir(name, sha) / "meta.json"
            if meta_path.exists() and json.loads(meta_path.read_text(encoding="utf-8")).get("status") == "failed":
                meta_path.unlink()
        meta_path, err_file = scan_dir(name, sha) / "meta.json", scan_dir(name, sha) / "stderr.txt"
        if meta_path.exists() and err_file.exists() and not build_only:
            old = json.loads(meta_path.read_text(encoding="utf-8"))
            if old.get("status") == "failed" and \
                    classify_failure(err_file.read_text(encoding="utf-8", errors="replace")) == "network_error":
                print(f"[{i:2}] {name}: cached failure was a network error -> scanning again", flush=True)
                meta_path.unlink()
        if build_only and not meta_path.exists():
            break
        meta = scan_repo(name, chk["tag"], sha, url, db["db_sha256"])
        err = err_file.read_text(encoding="utf-8", errors="replace") if err_file.exists() else ""
        if meta["status"] == "failed" and meta.get("failure") not in ("timeout", "clone_failed", "no_root_go_mod") and err:
            # re-classify from the saved stderr, so improved patterns never need a re-scan
            meta["failure"] = classify_failure(err)
            meta["cgo_suspected"] = cgo_evidence(err)
        row.update({
            "status": "ok" if meta["status"] == "ok" else "failed",
            "reason": meta.get("failure"),
            "go_directive": meta.get("go_directive"),
            "toolchain_directive": meta.get("toolchain_directive"),
            "repo_kind": meta.get("repo_kind"),
            "n_packages": meta.get("n_packages"),
            "n_main_packages": len(meta.get("main_packages") or []) if meta["status"] == "ok" else None,
            "scan_seconds": meta.get("seconds"),
            "peak_rss_mb": meta.get("peak_rss_mb"),
            "clone_bytes": meta.get("clone_bytes"),
            "modcache_bytes_after": meta.get("modcache_bytes_after"),
            "modcache_growth_bytes": meta.get("modcache_growth_bytes"),
            "repo_left_clean": meta.get("repo_left_clean"),
            "cgo_suspected": meta.get("cgo_suspected"),
            "error_tail": error_tail(err) if meta["status"] == "failed" else None,
        })
        rows.append(row)
        src = "cache" if meta.get("from_cache") else f"{meta.get('seconds')}s, peak {meta.get('peak_rss_mb')} MB"
        print(f"[{i:2}] {name}@{chk['tag']}: {row['status']} {row['reason'] or ''} ({src})", flush=True)
        if row["status"] == "ok":
            n_ok += 1
            if n_ok >= TARGET_OK:
                stop = "target_reached"
                break
        mc = meta.get("modcache_bytes_after") or 0
        if mc > MAX_MODCACHE_GB * 2**30:
            stop = "modcache_limit_reached"
            break
    else:
        stop = "draw_limit_reached"
    if build_only and stop != "target_reached":
        stop = stop if len(rows) == MAX_DRAWS else "incomplete"
    return rows, stop


def build_pairs(rows: list[dict[str, Any]], advisories: dict[str, dict], db: dict, gv_go: str) -> tuple[list[dict], dict]:
    pairs: list[dict[str, Any]] = []
    excluded = {"stdlib_findings": 0, "stdlib_advisory_repo_pairs": 0}
    for row in rows:
        if row["status"] != "ok":
            continue
        d = scan_dir(row["full_name"], row["commit_sha"])
        res = parse_output((d / "govulncheck.json").read_text(encoding="utf-8"))
        cfg = res.config or {}
        if cfg.get("scanner_version") != GOVULNCHECK_VERSION or cfg.get("db_last_modified") != db["db_modified"]:
            raise RuntimeError(f"{row['full_name']}: scan config does not match the pinned setup: {cfg}")
        excluded["stdlib_findings"] += res.stdlib_findings
        excluded["stdlib_advisory_repo_pairs"] += len(res.stdlib_advisories)
        row["stdlib_findings_excluded"] = res.stdlib_findings
        counts = {"required_only": 0, "imported_only": 0, "called": 0}
        for p in res.pairs:
            adv = advisories.get(p.advisory_id)
            basis = label_basis(adv, p.module)
            withdrawn = bool(adv and adv.get("is_withdrawn"))
            scoreable = basis == "symbols" and not withdrawn
            counts[p.label] += 1
            pairs.append({
                "repo": row["full_name"],
                "repo_url": f"https://github.com/{row['full_name']}",
                "tag": row["tag"],
                "commit_sha": row["commit_sha"],
                "go_directive": row["go_directive"],
                "repo_kind": row["repo_kind"],
                "module": p.module,
                "module_version": p.module_version,
                "fixed_version": p.fixed_version,
                "advisory_id": p.advisory_id,
                "label": p.label,
                "label_basis": basis,
                "symbol_status": adv.get("symbol_status") if adv else None,
                "review_status": adv.get("review_status") if adv else None,
                "advisory_published": adv.get("published") if adv else None,
                "is_withdrawn": withdrawn,
                "scoreable": scoreable,
                "n_called_symbols": len(p.called_symbols()),
                # Non-scoreable pairs (no symbol list) can have thousands of "vulnerable" functions
                # (every function of the module), so their traces are left out of the committed file.
                # The full raw output stays in data/job2/scans/.
                "called_symbols": p.called_symbols() if scoreable else [],
                "traces": [[_frame(f) for f in t] for t in p.traces] if scoreable else [],
                "traces_omitted": bool(p.traces) and not scoreable,
                "govulncheck_version": cfg.get("scanner_version"),
                "go_version": cfg.get("go_version", gv_go),
                "db_modified": cfg.get("db_last_modified"),
                "db_sha256": db["db_sha256"],
                "goos": GOOS,
                "goarch": GOARCH,
            })
        row["label_counts_all"] = counts
    return pairs, excluded


def _frame(f: dict[str, Any]) -> dict[str, Any]:
    pos = f.get("position") or {}
    out = {k: f[k] for k in ("module", "version", "package", "function", "receiver") if f.get(k)}
    if pos:
        out["file"] = sanitize(pos.get("filename"))
        out["line"] = pos.get("line")
        out["column"] = pos.get("column")
    return out


def write_jsonl(path: Path, rows: list[dict]) -> None:
    tmp = path.with_name(path.name + ".part")
    with tmp.open("w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n")
    tmp.replace(path)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--retry-failed", action="store_true")
    ap.add_argument("--build-only", action="store_true")
    args = ap.parse_args(argv)
    if shutil.which("git") is None or shutil.which("gh") is None:
        raise SystemExit("git and gh must be installed")
    require_pinned_govulncheck()
    db = ensure_extracted()
    url = db_url()
    gv_go = go_version()
    DATASET_DIR.mkdir(parents=True, exist_ok=True)

    cobj = load_candidates(DATASET_DIR / "candidates.json")
    print(f"{cobj['n']} candidates (listed {cobj['listed_at']}); govulncheck {GOVULNCHECK_VERSION}, {gv_go}, "
          f"DB {db['db_modified']}")
    rows, stop = run_draws(cobj["candidates"], args.retry_failed, db, url, args.build_only)

    advisories = {a["id"]: a for a in read_jsonl(DATA_PROCESSED / "advisories.jsonl")}
    pairs, excluded = build_pairs(rows, advisories, db, gv_go)
    write_jsonl(DATASET_DIR / "repos.jsonl", rows)
    write_jsonl(DATASET_DIR / "pairs.jsonl", pairs)
    n_ok = sum(r["status"] == "ok" for r in rows)
    summary = {
        "generated_at": utcnow(),
        "stop_reason": stop,
        "draws": len(rows),
        "ok": n_ok,
        "skipped": sum(r["status"] == "skipped" for r in rows),
        "failed": sum(r["status"] == "failed" for r in rows),
        "target_ok": TARGET_OK,
        "max_draws": MAX_DRAWS,
        "pairs": len(pairs),
        "excluded": excluded,
        "govulncheck_version": GOVULNCHECK_VERSION,
        "go_version": gv_go,
        "db_modified": db["db_modified"],
        "db_sha256": db["db_sha256"],
        "goos": GOOS,
        "goarch": GOARCH,
        "env": {"CGO_ENABLED": "0", "GOTOOLCHAIN": "local", "GOFLAGS": "-mod=readonly",
                "GOPROXY": "https://proxy.golang.org", "GOVCS": "*:off", "GOWORK": "off", "GOENV": "off"},
        "candidates_listed_at": cobj["listed_at"],
        "n_candidates": cobj["n"],
    }
    selection.save_json(DATASET_DIR / "run_summary.json", summary)
    print(json.dumps({k: summary[k] for k in ("stop_reason", "draws", "ok", "skipped", "failed", "pairs")}))
    if stop != "target_reached":
        print(f"STOP: {stop}. Not raising any limit; reporting as is.")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
