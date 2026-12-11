"""Clone one repo at one commit (safely) and run the pinned govulncheck on it. Results are cached.

Only two programs ever touch an untrusted repo: `git clone` and `govulncheck`
(plus `go list` to find main packages, which loads packages the same way govulncheck does).
We never run `go build`, `go test`, `go generate` or any project script.

Cache layout (gitignored):
    data/job2/scans/<owner>__<repo>/<commit_sha>/
        govulncheck.json   raw JSON stream
        stderr.txt
        meta.json          status, timings, peak RAM, disk, settings; written LAST (atomic)
A scan counts as finished only when meta.json exists with the same cache key.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

from vulnsieve.job2 import REPOS_DIR, SCANS_DIR
from vulnsieve.job2.env import (
    GIT_SAFE_CONFIG,
    GOARCH,
    GOMODCACHE,
    GOOS,
    GOVULNCHECK_BIN,
    GOVULNCHECK_VERSION,
    safe_git_env,
    safe_go_env,
)
from vulnsieve.job2.labels import classify_failure, read_go_directives

SCAN_TIMEOUT_S = 30 * 60
CLONE_TIMEOUT_S = 10 * 60
CGO_HINT_RE = r"\bcgo\b|build constraints exclude all Go files"  # searched in message text only
NOCGO_FILE_RE = re.compile(r"_no[n]?cgo\.go:\d+:\d+:", re.I)  # Go picked this file BECAUSE cgo is off
_last_modcache_bytes: int | None = None  # module-cache size after the previous scan (saves a walk)


_ERR_PATH_RE = re.compile(r"^(?:-: .*? in )?([A-Za-z]:[\\/][^:\n]+?|/[^:\n]+?)(?:\.go:\d+:\d+:|$)", re.M)
_IMPORT_C_RE = re.compile(r'^\s*import\s+(?:"C"|\(\s*"C")', re.M)


def cgo_evidence(stderr: str) -> bool:
    """True if a load error is likely caused by CGO_ENABLED=0.

    Evidence = the error text mentions cgo / "build constraints exclude all Go files", OR a folder
    named in an error line contains a .go file with `import "C"` (its cgo half was switched off).
    """
    if NOCGO_FILE_RE.search(stderr):
        return True
    messages = _ERR_PATH_RE.sub("", stderr)  # drop file paths: "cgo" inside a path is not evidence
    if re.search(CGO_HINT_RE, messages, re.I):
        return True
    dirs = set()
    for m in _ERR_PATH_RE.finditer(stderr):
        path = Path(m.group(1).strip())
        dirs.add(path.parent if path.suffix == "" and not path.is_dir() else (path if path.is_dir() else path.parent))
    # Also follow qualified names in the error ("undefined: sqlite3.Version") to the imported
    # package in the module cache: its cgo files are what CGO_ENABLED=0 switched off.
    for m in _QUALIFIED_ERR_RE.finditer(stderr):
        file, qual = Path(m.group(1)), m.group(2)
        for imp in _imports_named(file, qual):
            dirs.update(_modcache_dirs(imp))
    for d in sorted(dirs)[:100]:
        if _dir_has_import_c(d):
            return True
    return False


_QUALIFIED_ERR_RE = re.compile(r"^([A-Za-z]:[\\/][^:\n]+?\.go):\d+:\d+:.*?\b([a-z][a-z0-9_]*)\.[A-Z]\w*", re.M)
_IMPORT_LINE_RE = re.compile(r'^\s*(?:import\s+)?(?:([\w.]+)\s+)?"([^"]+)"\s*$', re.M)


def _dir_has_import_c(d: Path) -> bool:
    try:
        return any(_IMPORT_C_RE.search(f.read_text(encoding="utf-8", errors="replace")) for f in d.glob("*.go"))
    except OSError:
        return False


def _imports_named(file: Path, name: str) -> list[str]:
    """Import paths in `file` that are referred to as `name` (alias or last path element)."""
    try:
        text = file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    out = []
    for alias, path in _IMPORT_LINE_RE.findall(text):
        last = path.rsplit("/", 1)[-1]
        if alias == name or (not alias and (last == name or last.removeprefix("go-") == name)):
            out.append(path)
    return out


def _escape_module_path(path: str) -> str:
    return "".join("!" + c.lower() if c.isupper() else c for c in path)


def _modcache_dirs(import_path: str) -> set[Path]:
    """Folders in our module cache that may hold this package (any cached version)."""
    parts = _escape_module_path(import_path).split("/")
    out: set[Path] = set()
    for i in range(len(parts), 1, -1):
        mod, rest = "/".join(parts[:i]), parts[i:]
        parent = GOMODCACHE / Path(mod).parent
        if not parent.is_dir():
            continue
        for cand in parent.glob(Path(mod).name + "@*"):
            d = cand.joinpath(*rest)
            if d.is_dir():
                out.add(d)
        if out:
            break
    return out


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def slug(full_name: str) -> str:
    return full_name.replace("/", "__")


def cache_key(full_name: str, sha: str, db_sha256: str) -> dict[str, str]:
    return {
        "repo": full_name,
        "commit_sha": sha,
        "govulncheck_version": GOVULNCHECK_VERSION,
        "db_sha256": db_sha256,
        "goos": GOOS,
        "goarch": GOARCH,
    }


def scan_dir(full_name: str, sha: str, root: Path = SCANS_DIR) -> Path:
    return root / slug(full_name) / sha


def load_cached(full_name: str, sha: str, db_sha256: str, root: Path = SCANS_DIR) -> dict | None:
    """Return meta.json if this exact scan already finished, else None. *.part files never count."""
    meta_path = scan_dir(full_name, sha, root) / "meta.json"
    if not meta_path.exists():
        return None
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    if meta.get("key") != cache_key(full_name, sha, db_sha256):
        return None
    return meta


def write_atomic(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".part")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def dir_size(path: Path) -> int:
    total = 0
    for p in path.rglob("*"):
        try:
            if p.is_file() and not p.is_symlink():
                total += p.stat().st_size
        except OSError:
            pass
    return total


# --------------------------------------------------------------------------- running

class PeakRSS:
    """Poll the RSS of a process and all its children (govulncheck runs `go list`)."""

    def __init__(self, pid: int, interval: float = 0.5):
        self.pid, self.interval, self.peak = pid, interval, 0
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        try:
            root = psutil.Process(self.pid)
        except psutil.Error:
            return
        while not self._stop.is_set():
            total = 0
            try:
                procs = [root] + root.children(recursive=True)
            except psutil.Error:
                break
            for p in procs:
                try:
                    total += p.memory_info().rss
                except psutil.Error:
                    pass
            self.peak = max(self.peak, total)
            self._stop.wait(self.interval)

    def __enter__(self):
        self._t.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._t.join(timeout=5)


def _kill_tree(pid: int) -> None:
    try:
        parent = psutil.Process(pid)
        for c in parent.children(recursive=True):
            c.kill()
        parent.kill()
    except psutil.Error:
        pass


def run_govulncheck(repo_dir: Path, out_json: Path, out_err: Path, db_url: str,
                    timeout: int = SCAN_TIMEOUT_S) -> dict[str, Any]:
    cmd = [str(GOVULNCHECK_BIN), "-format", "json", "-db", db_url, "./..."]
    t0 = time.monotonic()
    with out_json.open("wb") as fo, out_err.open("wb") as fe:
        proc = subprocess.Popen(cmd, cwd=repo_dir, stdout=fo, stderr=fe, env=safe_go_env())
        with PeakRSS(proc.pid) as mem:
            try:
                rc = proc.wait(timeout=timeout)
                timed_out = False
            except subprocess.TimeoutExpired:
                _kill_tree(proc.pid)
                proc.wait()
                rc, timed_out = None, True
    return {
        "exit_code": rc,
        "timed_out": timed_out,
        "seconds": round(time.monotonic() - t0, 1),
        "peak_rss_mb": round(mem.peak / 2**20, 1) if mem.peak else None,
    }


def list_packages(repo_dir: Path) -> list[dict[str, str]]:
    """`go list` (same safe env, linux build) -> [{"import_path", "name"}] for ./..."""
    r = subprocess.run(
        ["go", "list", "-e", "-f", "{{.ImportPath}}\t{{.Name}}", "./..."],
        cwd=repo_dir, capture_output=True, text=True, encoding="utf-8", env=safe_go_env(), timeout=600,
    )
    out = []
    for line in r.stdout.splitlines():
        if "\t" in line:
            ip, name = line.split("\t", 1)
            out.append({"import_path": ip, "name": name})
    return out


def repo_kind(packages: list[dict[str, str]]) -> str:
    return "app" if any(p["name"] == "main" for p in packages) else "library"


def clone(full_name: str, tag: str, sha: str, dest: Path) -> None:
    """Shallow clone at the tag; verify HEAD is the expected commit."""
    if dest.exists():
        head = _git(["rev-parse", "HEAD"], cwd=dest).strip()
        if head == sha and not _git(["status", "--porcelain"], cwd=dest).strip():
            return
        _rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", *GIT_SAFE_CONFIG, "clone", "--quiet", "--depth", "1", "--branch", tag,
         "--no-recurse-submodules", f"https://github.com/{full_name}.git", str(dest)],
        check=True, capture_output=True, text=True, encoding="utf-8", errors="replace",
        env=safe_git_env(), timeout=CLONE_TIMEOUT_S,
    )
    head = _git(["rev-parse", "HEAD"], cwd=dest).strip()
    if head != sha:
        raise RuntimeError(f"clone HEAD {head} != expected {sha}")


def _git(args: list[str], cwd: Path) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=safe_git_env(), timeout=300).stdout


def _rmtree(path: Path) -> None:
    def onerror(func, p, _exc):  # git marks pack files read-only on Windows
        Path(p).chmod(0o700)
        func(p)
    shutil.rmtree(path, onerror=onerror)


# --------------------------------------------------------------------------- one repo

def scan_repo(full_name: str, tag: str, sha: str, db_url: str, db_sha256: str,
              repos_root: Path = REPOS_DIR, scans_root: Path = SCANS_DIR) -> dict[str, Any]:
    """Clone + scan one repo, or return the cached result. Never raises for repo problems."""
    cached = load_cached(full_name, sha, db_sha256, scans_root)
    if cached is not None:
        cached["from_cache"] = True
        return cached

    out_dir = scan_dir(full_name, sha, scans_root)
    out_dir.mkdir(parents=True, exist_ok=True)
    repo_dir = repos_root / slug(full_name)
    meta: dict[str, Any] = {"key": cache_key(full_name, sha, db_sha256), "tag": tag, "started_at": utcnow()}

    try:
        clone(full_name, tag, sha, repo_dir)
    except Exception as e:  # noqa: BLE001 - every failure is recorded, never dropped
        msg = getattr(e, "stderr", None) or str(e)
        meta.update(status="failed", failure="clone_failed", error_tail=str(msg)[-2000:])
        return _finish(out_dir, meta)

    go_mod = repo_dir / "go.mod"
    if not go_mod.exists():
        meta.update(status="failed", failure="no_root_go_mod")
        return _finish(out_dir, meta)
    meta["go_directive"], meta["toolchain_directive"] = read_go_directives(go_mod.read_text(encoding="utf-8", errors="replace"))
    meta["clone_bytes"] = dir_size(repo_dir)

    global _last_modcache_bytes
    if _last_modcache_bytes is None:
        _last_modcache_bytes = dir_size(GOMODCACHE) if GOMODCACHE.exists() else 0
    cache_before = _last_modcache_bytes
    run = run_govulncheck(repo_dir, out_dir / "govulncheck.json", out_dir / "stderr.txt", db_url)
    meta.update(run)
    meta["modcache_bytes_after"] = dir_size(GOMODCACHE)
    meta["modcache_growth_bytes"] = meta["modcache_bytes_after"] - cache_before
    _last_modcache_bytes = meta["modcache_bytes_after"]
    stderr = (out_dir / "stderr.txt").read_text(encoding="utf-8", errors="replace")

    if run["timed_out"]:
        meta.update(status="failed", failure="timeout")
    elif run["exit_code"] != 0:
        meta.update(status="failed", failure=classify_failure(stderr), error_tail=stderr[-2000:])
    else:
        pkgs = list_packages(repo_dir)
        meta.update(status="ok", repo_kind=repo_kind(pkgs), n_packages=len(pkgs),
                    main_packages=[p["import_path"] for p in pkgs if p["name"] == "main"])
    if meta["status"] == "failed":
        meta["cgo_suspected"] = cgo_evidence(stderr)

    dirty = _git(["status", "--porcelain"], cwd=repo_dir).strip()
    meta["repo_left_clean"] = not dirty  # proves nothing was written into the clone
    return _finish(out_dir, meta)


def _finish(out_dir: Path, meta: dict[str, Any]) -> dict[str, Any]:
    meta["finished_at"] = utcnow()
    write_atomic(out_dir / "meta.json", json.dumps(meta, indent=2, sort_keys=True))
    meta["from_cache"] = False
    return meta
