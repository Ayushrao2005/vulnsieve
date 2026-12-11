"""Pick repos by a fixed rule, then sample at random with a fixed seed (no hand-picking).

Rule (one GitHub search, listed in 4 star bands so no band hits GitHub's 1000-result cap):
    language:Go stars:1000..30000 archived:false fork:false mirror:false template:false
    created:<2022-01-01 pushed:>=2024-01-01 size:<=100000      (size is in KB)

Then, walking the seeded shuffle, a repo must also have:
    * a non-draft, non-prerelease GitHub release published 2022-01-01 .. 2023-12-31
      (we take the LATEST such release), and
    * a go.mod at the repository root at that release's commit.

All GitHub calls go through the `gh` CLI, which already holds the login: no token is ever
read or printed by this code.
"""

from __future__ import annotations

import json
import random
import subprocess
import time
from urllib.parse import quote
from pathlib import Path
from typing import Any

SEARCH_BASE = (
    "language:Go archived:false fork:false is:public mirror:false template:false "
    "created:<2022-01-01 pushed:>=2024-01-01 size:<=100000"
)
STAR_BANDS = ["1000..1500", "1501..2500", "2501..5000", "5001..30000"]
SEED = 42
RELEASE_FROM = "2022-01-01"
RELEASE_BEFORE = "2024-01-01"  # exclusive: releases up to 2023-12-31
MAX_RELEASE_PAGES = 10


class GhError(RuntimeError):
    def __init__(self, msg: str, status: int | None = None):
        super().__init__(msg)
        self.status = status


def gh_api(path: str, params: dict[str, Any] | None = None, attempts: int = 5) -> Any:
    """GET a GitHub API path via `gh api`. Retries rate limits and 5xx; 404 raises GhError(404)."""
    args = ["gh", "api", "-X", "GET", path]
    for k, v in (params or {}).items():
        args += ["-f", f"{k}={v}"]
    delay = 5.0
    for i in range(attempts):
        r = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        if r.returncode == 0:
            return json.loads(r.stdout)
        err = (r.stderr or "") + (r.stdout or "")
        if "HTTP 404" in err:
            raise GhError(f"404 for {path}", 404)
        retryable = any(s in err for s in ("HTTP 403", "HTTP 429", "HTTP 5", "rate limit", "timeout",
                                             "EOF", "dial tcp", "connectex", "connection reset", "TLS handshake"))
        if not retryable or i == attempts - 1:
            raise GhError(f"gh api {path} failed: {err.strip()[:300]}")
        time.sleep(delay)
        delay = min(delay * 2, 120)
    raise AssertionError("unreachable")


def list_candidates() -> list[dict[str, Any]]:
    """Every repo matching the rule. Order does not matter (we sort before shuffling)."""
    out: dict[str, dict[str, Any]] = {}
    for band in STAR_BANDS:
        q = f"{SEARCH_BASE} stars:{band}"
        total = None
        for page in range(1, 11):
            d = gh_api("search/repositories", {"q": q, "per_page": 100, "page": page, "sort": "stars"})
            total = d["total_count"]
            if total > 1000:
                raise RuntimeError(f"band {band} has {total} > 1000 results; split it further")
            for it in d["items"]:
                out[it["full_name"]] = {
                    "full_name": it["full_name"],
                    "stars": it["stargazers_count"],
                    "size_kb": it["size"],
                    "topics": it.get("topics", []),
                    "created_at": it["created_at"],
                    "pushed_at": it["pushed_at"],
                    "default_branch": it["default_branch"],
                }
            time.sleep(2.5)  # search API allows 30 requests/minute
            if len(d["items"]) < 100:
                break
        got = sum(1 for r in out.values() if _in_band(r["stars"], band))
        if got < total:
            # star counts move while we page; record it instead of hiding it
            print(f"note: band {band}: search said {total}, listed {got}")
    return sorted(out.values(), key=lambda r: r["full_name"].lower())


def _in_band(stars: int, band: str) -> bool:
    lo, hi = band.split("..")
    return int(lo) <= stars <= int(hi)


def shuffled(candidates: list[dict[str, Any]], seed: int = SEED) -> list[dict[str, Any]]:
    """Deterministic order: sort by lowercase name, then shuffle with the seed."""
    order = sorted(candidates, key=lambda r: r["full_name"].lower())
    random.Random(seed).shuffle(order)
    return order


def pick_release(releases: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Latest non-draft, non-prerelease release published in [RELEASE_FROM, RELEASE_BEFORE)."""
    ok = [
        r for r in releases
        if not r.get("draft") and not r.get("prerelease") and r.get("published_at")
        and RELEASE_FROM <= r["published_at"] < RELEASE_BEFORE
    ]
    if not ok:
        return None
    return max(ok, key=lambda r: (r["published_at"], r["tag_name"]))


def fetch_releases(full_name: str) -> list[dict[str, Any]]:
    """Releases, newest first, paging until we pass RELEASE_FROM (or run out)."""
    out: list[dict[str, Any]] = []
    for page in range(1, MAX_RELEASE_PAGES + 1):
        rels = gh_api(f"repos/{full_name}/releases", {"per_page": 100, "page": page})
        out += rels
        if len(rels) < 100:
            break
        dates = [r["published_at"] for r in rels if r.get("published_at")]
        if dates and min(dates) < RELEASE_FROM:
            break
    return out


def resolve_commit(full_name: str, tag: str) -> str:
    """Commit SHA a tag points to (annotated tags are followed to the commit)."""
    return gh_api(f"repos/{full_name}/commits/{quote(tag, safe='')}")["sha"]


def has_root_go_mod(full_name: str, sha: str) -> bool:
    try:
        gh_api(f"repos/{full_name}/contents/go.mod", {"ref": sha})
        return True
    except GhError as e:
        if e.status == 404:
            return False
        raise


def check_candidate(full_name: str) -> dict[str, Any]:
    """Apply the release + go.mod rules. Returns {"eligible": bool, "reason"?, "tag"?, ...}."""
    rel = pick_release(fetch_releases(full_name))
    if rel is None:
        return {"eligible": False, "reason": "no_release_in_window"}
    sha = resolve_commit(full_name, rel["tag_name"])
    info = {"tag": rel["tag_name"], "release_published_at": rel["published_at"], "commit_sha": sha}
    if not has_root_go_mod(full_name, sha):
        return {"eligible": False, "reason": "no_root_go_mod", **info}
    return {"eligible": True, **info}


def save_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".part")
    tmp.write_text(json.dumps(obj, indent=1, sort_keys=True), encoding="utf-8")
    tmp.replace(path)
