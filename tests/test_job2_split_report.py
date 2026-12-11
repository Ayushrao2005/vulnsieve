"""Group split (no repo on both sides) and report numbers on a tiny synthetic dataset."""

import pytest

from vulnsieve.job2.report import compute, render
from vulnsieve.job2.split import propose_split, split_label_counts


def test_split_is_by_repo_disjoint_and_deterministic():
    repos = [f"o/r{i}" for i in range(35)]
    s = propose_split(repos, 10, 42)
    assert len(s["dev"]) == 10 and len(s["test"]) == 25
    assert not set(s["dev"]) & set(s["test"])
    assert set(s["dev"]) | set(s["test"]) == set(repos)
    assert propose_split(list(reversed(repos)), 10, 42) == s
    assert propose_split(repos, 10, 7) != s


def test_split_needs_test_repos():
    with pytest.raises(ValueError):
        propose_split(["a", "b"], 2)


def pair(repo, adv, module, label, basis="symbols", kind="app"):
    return {"repo": repo, "advisory_id": adv, "module": module, "label": label, "label_basis": basis,
            "scoreable": basis == "symbols", "is_withdrawn": False, "repo_kind": kind,
            "advisory_published": "2024-01-01T00:00:00Z", "review_status": "REVIEWED",
            "traces": [[{}, {}, {}]] if label == "called" else []}


def repo(name, status="ok", kind="app", reason=None):
    return {"full_name": name, "status": status, "reason": reason, "tag": "v1", "repo_kind": kind,
            "go_directive": "1.20", "topics": ["cli"], "scan_seconds": 10.0, "peak_rss_mb": 100.0,
            "clone_bytes": 2**20, "modcache_bytes_after": 2**30, "repo_left_clean": True,
            "cgo_suspected": status == "failed", "error_tail": "x.go:1: impossible type", "label_counts_all": {}}


SUMMARY = {"n_candidates": 100, "candidates_listed_at": "t", "stop_reason": "target_reached", "max_draws": 70,
           "govulncheck_version": "v1.11.0", "go_version": "go1.27.5", "goos": "linux", "goarch": "amd64",
           "db_modified": "d", "db_sha256": "0" * 64, "env": {"CGO_ENABLED": "0"},
           "excluded": {"stdlib_findings": 3, "stdlib_advisory_repo_pairs": 2}}


def test_report_numbers():
    repos = [repo("o/a"), repo("o/b", kind="library"), repo("o/c", status="failed", reason="load_type_error"),
             {"full_name": "o/d", "status": "skipped", "reason": "no_release_in_window", "topics": []}]
    pairs = [pair("o/a", "GO-1", "m1", "called"), pair("o/a", "GO-2", "m1", "imported_only"),
             pair("o/a", "GO-3", "m2", "required_only"), pair("o/b", "GO-1", "m1", "required_only", kind="library"),
             pair("o/b", "GO-9", "m9", "called", basis="whole_module", kind="library")]
    d = compute(repos, pairs, SUMMARY)
    p = d["pairs"]
    assert p["total"] == 5 and p["scoreable"] == 4
    assert p["a_all_scoreable"] == {"required_only": 2, "imported_only": 1, "called": 1}
    assert p["b_imported_only_vs_called"] == {"imported_only": 1, "called": 1}
    assert p["noise_pct_called_of_scoreable"] == 25.0
    assert p["repos_with_called"] == 1
    assert d["selection"]["scans_attempted"] == 3 and d["selection"]["failure_rate"] == round(1 / 3, 4)
    assert d["selection"]["failures_cgo_suspected"] == 1
    assert d["per_kind"]["library"] == {"repos": 1, "required_only": 1, "imported_only": 0, "called": 0, "pairs": 1}
    top = d["concentration"]["top_advisories"][0]
    assert top["advisory_id"] == "GO-1" and top["share"] == 0.5 and top["repos"] == 2
    assert any("GO-1" in f for f in d["concentration"]["flags"])  # 50% > 10%
    assert any("m1" in f for f in d["concentration"]["flags"])  # 75% > 25%
    assert "Headline noise stat" in render(d)


def test_split_label_counts_only_scoreable():
    s = {"dev": ["o/a"], "test": ["o/b"]}
    pairs = [pair("o/a", "GO-1", "m", "called"), pair("o/b", "GO-2", "m", "called", basis="whole_package")]
    assert split_label_counts(s, pairs) == {"dev": {"called": 1}, "test": {}}


# ------------------------------------------------------------------ spot-check links

from vulnsieve.job2.spotcheck import frame_link, pick  # noqa: E402


def test_frame_links():
    sha = "a" * 40
    own = {"module": "github.com/o/r", "package": "github.com/o/r/cmd", "function": "main", "file": "cmd/main.go", "line": 9}
    assert frame_link(own, "o/r", sha) == f"https://github.com/o/r/blob/{sha}/cmd/main.go#L9"
    dep = {"module": "github.com/ulikunitz/xz", "version": "v0.5.11", "file": "format.go", "line": 189}
    assert frame_link(dep, "o/r", sha) == "https://github.com/ulikunitz/xz/blob/v0.5.11/format.go#L189"
    v3 = {"module": "github.com/mholt/archiver/v3", "version": "v3.5.1", "file": "archiver.go", "line": 45}
    assert frame_link(v3, "o/r", sha) == "https://github.com/mholt/archiver/blob/v3.5.1/archiver.go#L45"
    sub = {"module": "github.com/a/b/sdk/v2", "version": "v2.0.0+incompatible", "file": "x.go", "line": 1}
    assert frame_link(sub, "o/r", sha) == "https://github.com/a/b/blob/v2.0.0/sdk/x.go#L1"
    xnet = {"module": "golang.org/x/net", "version": "v0.0.0-20210614182718-04defd469f4e", "file": "html/token.go", "line": 950}
    assert frame_link(xnet, "o/r", sha) == "https://github.com/golang/net/blob/04defd469f4e/html/token.go#L950"
    std = {"module": "stdlib", "version": "v1.27.5", "file": "src/fmt/print.go", "line": 666}
    assert frame_link(std, "o/r", sha) == "https://github.com/golang/go/blob/go1.27.5/src/fmt/print.go#L666"
    assert frame_link({"module": "gopkg.in/yaml.v2", "version": "v2.4.0", "file": "a.go", "line": 1}, "o/r", sha) is None


def test_pick_spreads_over_repos_and_is_seeded():
    pairs = [pair(f"o/r{i % 3}", f"GO-{i}", "m", lab) for i in range(30) for lab in ("called", "imported_only")]
    s = pick(pairs, 42, 5)
    assert [p["label"] for p in s] == ["called"] * 5 + ["imported_only"] * 5
    assert len({p["repo"] for p in s[:5]}) == 3  # all 3 repos used before repeating
    assert pick(pairs, 42, 5) == s


def test_freeze_writes_files_and_refuses_overwrite(tmp_path):
    import json as _json

    from vulnsieve.job2.split import DEV_FILE, META_FILE, TEST_FILE, freeze, read_repo_list
    ds = tmp_path / "ds"
    ds.mkdir()
    repos = [{"full_name": f"o/r{i}", "status": "ok"} for i in range(12)] + [{"full_name": "o/x", "status": "failed"}]
    pairs = [pair(f"o/r{i}", "GO-1", "m", "called") for i in range(12)]
    (ds / "repos.jsonl").write_text("\n".join(_json.dumps(r) for r in repos) + "\n", encoding="utf-8")
    (ds / "pairs.jsonl").write_text("\n".join(_json.dumps(p) for p in pairs) + "\n", encoding="utf-8")
    (ds / "run_summary.json").write_text(_json.dumps({"db_modified": "d", "db_sha256": "s", "govulncheck_version": "v",
                                                      "go_version": "g"}), encoding="utf-8")
    out = tmp_path / "splits"
    meta = freeze(ds, out, n_dev=4, seed=42)
    dev, test = read_repo_list(out / DEV_FILE), read_repo_list(out / TEST_FILE)
    assert len(dev) == 4 and len(test) == 8 and "o/x" not in dev + test
    assert meta["label_counts"]["dev"]["scoreable"]["called"] == 4
    assert (out / META_FILE).exists()
    with pytest.raises(FileExistsError):
        freeze(ds, out, n_dev=4, seed=42)
