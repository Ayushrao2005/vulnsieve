"""Code index for the agent's tools: built ONCE per (repo, commit) by tools/reachindex, no LLM.

reachindex (Go, go/ssa) type-checks the linux/no-cgo build (it never builds or runs the repo) and
writes local facts: functions, static calls, interface calls, calls through function values,
functions used as values, conversions of concrete types to interfaces, and implementations.
This module turns that into a read-only SQLite database with LOGICAL paths:

    repo:<path in the clone>     mod:<module@version/path in the Go module cache>     std:<path in GOROOT/src>

so that no machine path (home folder, drive letter) reaches the LLM, a log or a committed file.

It does not compute reachability. Each query answers one step ("who calls X?"); following the chain
to an entry point is the agent's job.

    python -m vulnsieve.agent.index --split dev        # build indexes for DEV repos that have view-(b) tasks
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import time
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

from vulnsieve import PROJECT_ROOT
from vulnsieve.agent import INDEX_DIR
from vulnsieve.job2.baselines import GO_TIMEOUT_S, clone_dir, offline_go_env
from vulnsieve.job2.env import GOBIN, GOMODCACHE

TOOL_SRC = PROJECT_ROOT / "tools" / "reachindex"
TOOL_BIN = GOBIN / ("reachindex.exe" if os.name == "nt" else "reachindex")
SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE fn (id INTEGER PRIMARY KEY, pkg TEXT, name TEXT, path TEXT, line INT, end_line INT,
                 parent INT, synthetic INT, root INT, main_pkg INT, entry INT);
CREATE TABLE call (src INT, dst INT, path TEXT, line INT);
CREATE TABLE icall (src INT, iface TEXT, method TEXT, path TEXT, line INT);
CREATE TABLE dcall (src INT, sig TEXT, path TEXT, line INT);
CREATE TABLE ref (src INT, dst INT, path TEXT, line INT);
CREATE TABLE conv (src INT, type TEXT, iface TEXT, path TEXT, line INT);
CREATE TABLE impl (iface TEXT, type TEXT);
"""
INDEXES = """
CREATE INDEX fn_pkg_name ON fn(pkg, name);
CREATE INDEX fn_path ON fn(path, line);
CREATE INDEX call_dst ON call(dst); CREATE INDEX call_src ON call(src);
CREATE INDEX icall_m ON icall(method, iface);
CREATE INDEX ref_dst ON ref(dst);
CREATE INDEX conv_type ON conv(type); CREATE INDEX conv_iface ON conv(iface);
CREATE INDEX impl_iface ON impl(iface); CREATE INDEX impl_type ON impl(type);
"""


# --------------------------------------------------------------------------- paths

@lru_cache(maxsize=1)
def goroot() -> Path:
    r = subprocess.run(["go", "env", "GOROOT"], capture_output=True, text=True, env=offline_go_env(), timeout=60)
    return Path(r.stdout.strip())


def path_roots(repo_dir: Path) -> list[tuple[Path, str]]:
    return [(repo_dir.resolve(), "repo:"), (GOMODCACHE.resolve(), "mod:"), ((goroot() / "src").resolve(), "std:")]


def logical_path(abs_path: str, roots: list[tuple[Path, str]]) -> str:
    """Absolute file path -> 'repo:...', 'mod:...' or 'std:...'. Unknown places become '?:<file name>'."""
    if not abs_path:
        return ""
    p = Path(abs_path)
    for root, prefix in roots:
        try:
            return prefix + p.resolve().relative_to(root).as_posix()
        except ValueError:
            continue
    return "?:" + p.name


def is_exported(name: str) -> bool:
    return name[:1].isupper()


def is_entry(name: str, synthetic: bool, parent: int, root: bool, main_pkg: bool) -> bool:
    """govulncheck v1.11.0's rule (internal/vulncheck/entries.go), applied to root packages (./...):
    main package -> main, init, init#N; other package -> package init + declared exported funcs/methods."""
    if not root:
        return False
    if main_pkg:
        return name in ("main", "init") or name.startswith("init#")
    if name == "init":
        return True
    return not synthetic and not parent and "$" not in name and is_exported(name.rsplit(".", 1)[-1])


# --------------------------------------------------------------------------- build

def build_tool() -> None:
    """Build tools/reachindex (our own code) offline, for the host OS, from the cached x/tools."""
    env = offline_go_env()
    for k in ("GOOS", "GOARCH"):
        env.pop(k, None)  # the tool runs here; only its analysis targets linux
    TOOL_BIN.parent.mkdir(parents=True, exist_ok=True)
    # -buildvcs=false -trimpath: otherwise Go stamps the git state into the binary and every commit changes it
    subprocess.run(["go", "build", "-buildvcs=false", "-trimpath", "-o", str(TOOL_BIN), "."], cwd=TOOL_SRC, env=env,
                   check=True, capture_output=True, text=True, timeout=600)


def tool_sha256() -> str:
    """Cache key for the index: hash of the tool's SOURCE (main.go, go.mod, go.sum), not of the binary."""
    h = hashlib.sha256()
    for name in ("main.go", "go.mod", "go.sum"):
        h.update(name.encode() + b"\0" + (TOOL_SRC / name).read_bytes().replace(b"\r\n", b"\n"))
    return h.hexdigest()


def run_tool(module_dir: Path, out_jsonl: Path) -> dict[str, Any]:
    if not TOOL_BIN.exists():
        build_tool()
    out_jsonl.parent.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()
    r = subprocess.run([str(TOOL_BIN), "-out", str(out_jsonl), "./..."], cwd=module_dir, env=offline_go_env(),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=GO_TIMEOUT_S)
    if r.returncode != 0:
        raise RuntimeError(f"reachindex failed ({r.returncode}): {r.stderr[-500:]}")
    return {"seconds": round(time.monotonic() - t0, 1)}


def jsonl_to_sqlite(jsonl: Path, db: Path, roots: list[tuple[Path, str]], extra_meta: dict[str, Any]) -> None:
    tmp = db.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    con = sqlite3.connect(tmp)
    con.executescript(SCHEMA)
    lp = lru_cache(maxsize=200_000)(lambda s: logical_path(s, roots))
    meta: dict[str, Any] = {}
    fns: list[tuple] = []
    rows: dict[str, list[tuple]] = {k: [] for k in ("call", "icall", "dcall", "ref", "conv", "impl")}
    with jsonl.open(encoding="utf-8") as f:
        for line in f:
            o = json.loads(line)
            t = o["t"]
            if t == "meta":
                meta = o
            elif t == "fn":
                fns.append(o)
            elif t in ("call", "ref"):
                rows[t].append((o["from"], o["to"], lp(o.get("file", "")), o.get("line", 0)))
            elif t == "icall":
                rows[t].append((o["from"], o["iface"], o["method"], lp(o.get("file", "")), o.get("line", 0)))
            elif t == "dcall":
                rows[t].append((o["from"], o["sig"], lp(o.get("file", "")), o.get("line", 0)))
            elif t == "conv":
                rows[t].append((o["from"], o["type"], o["iface"], lp(o.get("file", "")), o.get("line", 0)))
            elif t == "impl":
                rows[t].append((o["iface"], o["type"]))
    roots_set, mains = set(meta.get("roots", [])), set(meta.get("main_pkgs", []))
    fn_rows = []
    for o in fns:
        root, main = o["pkg"] in roots_set, o["pkg"] in mains
        syn, par = bool(o.get("synthetic")), o.get("parent", 0)
        fn_rows.append((o["id"], o["pkg"], o["name"], lp(o.get("file", "")), o.get("line", 0), o.get("end", 0),
                        par, int(syn), int(root), int(main), int(is_entry(o["name"], syn, par, root, main))))
    con.executemany("INSERT INTO fn VALUES (?,?,?,?,?,?,?,?,?,?,?)", fn_rows)
    con.executemany("INSERT INTO call VALUES (?,?,?,?)", rows["call"])
    con.executemany("INSERT INTO icall VALUES (?,?,?,?,?)", rows["icall"])
    con.executemany("INSERT INTO dcall VALUES (?,?,?,?)", rows["dcall"])
    con.executemany("INSERT INTO ref VALUES (?,?,?,?)", rows["ref"])
    con.executemany("INSERT INTO conv VALUES (?,?,?,?,?)", rows["conv"])
    con.executemany("INSERT INTO impl VALUES (?,?)", rows["impl"])
    con.executescript(INDEXES)
    all_meta = {**{k: v for k, v in meta.items() if k != "t"}, **extra_meta, "schema_version": SCHEMA_VERSION,
                "counts": {"fn": len(fn_rows), **{k: len(v) for k, v in rows.items()}}}
    con.executemany("INSERT INTO meta VALUES (?,?)", [(k, json.dumps(v)) for k, v in all_meta.items()])
    con.commit()
    con.close()
    os.replace(tmp, db)


def build_index(module_dir: Path, db: Path, extra_meta: dict[str, Any] | None = None) -> Path:
    """Build (or reuse) the index of one module. Rebuilt if the tool binary or schema changed."""
    if not TOOL_BIN.exists():
        build_tool()
    key = {"tool_sha256": tool_sha256(), "schema_version": SCHEMA_VERSION, **(extra_meta or {})}
    if db.exists():
        try:
            m = CodeIndex(db).meta
            if all(m.get(k) == v for k, v in key.items()):
                return db
        except sqlite3.DatabaseError:
            pass
    jsonl = db.with_suffix(".jsonl")
    info = run_tool(module_dir, jsonl)
    jsonl_to_sqlite(jsonl, db, path_roots(module_dir), {**key, **info})
    jsonl.unlink(missing_ok=True)
    return db


def repo_index_path(repo: str, sha: str) -> Path:
    return INDEX_DIR / repo.replace("/", "__") / f"{sha}.sqlite"


def build_repo_index(repo: str, sha: str) -> Path:
    d = clone_dir(repo)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=d, capture_output=True, text=True).stdout.strip()
    if head != sha:
        raise RuntimeError(f"{repo}: clone HEAD {head!r} != task commit {sha}")
    return build_index(d, repo_index_path(repo, sha), {"repo": repo, "commit_sha": sha})


# --------------------------------------------------------------------------- queries (read-only)

class CodeIndex:
    """Read-only view of one index. Every query is one local step; nothing searches the whole graph."""

    def __init__(self, db: Path):
        self.db = Path(db)
        self.con = sqlite3.connect(f"file:{self.db.as_posix()}?mode=ro", uri=True)
        self.con.row_factory = sqlite3.Row
        self.meta = {r["k"]: json.loads(r["v"]) for r in self.con.execute("SELECT k, v FROM meta")}

    def close(self) -> None:
        self.con.close()

    def q(self, sql: str, args: Iterable[Any] = ()) -> list[dict[str, Any]]:
        return [dict(r) for r in self.con.execute(sql, tuple(args))]

    def fn(self, fid: int) -> dict[str, Any] | None:
        r = self.q("SELECT * FROM fn WHERE id=?", (fid,))
        return r[0] if r else None

    def find_fn(self, pkg: str, name: str) -> list[dict[str, Any]]:
        return self.q("SELECT * FROM fn WHERE pkg=? AND name=? ORDER BY id", (pkg, name))

    def callers(self, fid: int) -> list[dict[str, Any]]:
        """Static call sites of fn `fid`, with the calling function."""
        return self.q("SELECT c.path, c.line, f.* FROM call c JOIN fn f ON f.id=c.src WHERE c.dst=? "
                      "ORDER BY c.path, c.line", (fid,))

    def value_refs(self, fid: int) -> list[dict[str, Any]]:
        """Places where fn `fid` is used as a value (passed, stored, closure created)."""
        return self.q("SELECT r.path, r.line, f.* FROM ref r JOIN fn f ON f.id=r.src WHERE r.dst=? "
                      "ORDER BY r.path, r.line", (fid,))

    def iface_calls(self, method: str, iface: str | None = None) -> list[dict[str, Any]]:
        sql = "SELECT i.iface, i.method, i.path, i.line, f.* FROM icall i JOIN fn f ON f.id=i.src WHERE i.method=?"
        args: list[Any] = [method]
        if iface:
            sql += " AND i.iface=?"
            args.append(iface)
        return self.q(sql + " ORDER BY i.path, i.line", args)

    def conversions(self, type_name: str) -> list[dict[str, Any]]:
        """Where a concrete type (T or *T, full path) becomes an interface value."""
        return self.q("SELECT c.type, c.iface, c.path, c.line, f.* FROM conv c JOIN fn f ON f.id=c.src "
                      "WHERE c.type IN (?, ?) ORDER BY c.path, c.line", (type_name, "*" + type_name.lstrip("*")))

    def implementations(self, iface: str) -> list[str]:
        return [r["type"] for r in self.q("SELECT type FROM impl WHERE iface=? ORDER BY type", (iface,))]

    def entry_points(self, limit: int = 1000) -> list[dict[str, Any]]:
        return self.q("SELECT * FROM fn WHERE entry=1 ORDER BY main_pkg DESC, pkg, name LIMIT ?", (limit,))

    def fn_at(self, path: str, line: int) -> list[dict[str, Any]]:
        """Functions whose body contains path:line (innermost first)."""
        return self.q("SELECT * FROM fn WHERE path=? AND line<=? AND end_line>=? ORDER BY line DESC",
                      (path, line, line))


# --------------------------------------------------------------------------- CLI

def main(argv: list[str] | None = None) -> int:
    from vulnsieve.agent.tasks import view_b_groups  # local import: avoids a cycle in tests

    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--split", choices=["dev"], default="dev", help="Phase 3 is DEV only")
    args = p.parse_args(argv)
    build_tool()
    repos = sorted({(g["repo"], g["commit_sha"]) for g in view_b_groups(args.split)})
    for repo, sha in repos:
        t0 = time.monotonic()
        db = build_repo_index(repo, sha)
        m = CodeIndex(db).meta
        print(f"{repo}: {m['counts']} load_errors={m['n_load_errors']} tool={m['seconds']}s "
              f"total={time.monotonic() - t0:.1f}s size={db.stat().st_size / 2**20:.1f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
