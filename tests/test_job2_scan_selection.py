"""Cache/resume, safe environment, release picking, seeded shuffle, sanitising. No network."""

import json

from vulnsieve.job2 import scan
from vulnsieve.job2.env import safe_go_env
from vulnsieve.job2.run import sanitize
from vulnsieve.job2.selection import pick_release, shuffled


def test_safe_go_env_locks_settings_and_drops_user_go_vars():
    env = safe_go_env({"PATH": "x", "GOFLAGS": "-mod=mod", "GOPROXY": "direct", "GONOSUMDB": "*",
                       "GOINSECURE": "*", "CGO_CFLAGS": "-evil", "GIT_SSH_COMMAND": "evil"})
    assert env["PATH"] == "x"
    assert env["CGO_ENABLED"] == "0" and env["GOTOOLCHAIN"] == "local"
    assert env["GOFLAGS"] == "-mod=readonly" and env["GOPROXY"] == "https://proxy.golang.org"
    assert env["GOVCS"] == "*:off" and env["GOWORK"] == "off" and env["GOENV"] == "off"
    assert env["GONOSUMDB"] == "" and env["GOINSECURE"] == ""
    assert env["GOOS"] == "linux" and env["GOARCH"] == "amd64"
    assert "CGO_CFLAGS" not in env and "GIT_SSH_COMMAND" not in env


def test_cache_hit_needs_meta_with_same_key(tmp_path):
    d = scan.scan_dir("o/r", "abc", tmp_path)
    d.mkdir(parents=True)
    assert scan.load_cached("o/r", "abc", "dbsha", tmp_path) is None
    # an interrupted write leaves only a .part file: not finished
    (d / "meta.json.part").write_text("{}", encoding="utf-8")
    assert scan.load_cached("o/r", "abc", "dbsha", tmp_path) is None
    scan.write_atomic(d / "meta.json", json.dumps({"key": scan.cache_key("o/r", "abc", "dbsha"), "status": "ok"}))
    assert scan.load_cached("o/r", "abc", "dbsha", tmp_path)["status"] == "ok"
    # a different DB snapshot must not reuse the result
    assert scan.load_cached("o/r", "abc", "otherdb", tmp_path) is None


def test_repo_kind():
    assert scan.repo_kind([{"import_path": "x", "name": "x"}, {"import_path": "x/cmd", "name": "main"}]) == "app"
    assert scan.repo_kind([{"import_path": "x", "name": "x"}]) == "library"


def rel(tag, date, draft=False, pre=False):
    return {"tag_name": tag, "published_at": date, "draft": draft, "prerelease": pre}


def test_pick_release_latest_in_window_only():
    rels = [rel("v3", "2024-02-01T00:00:00Z"), rel("v2.1-rc", "2023-12-30T00:00:00Z", pre=True),
            rel("v2.0", "2023-11-01T00:00:00Z"), rel("v2.0-draft", "2023-12-01T00:00:00Z", draft=True),
            rel("v1", "2022-03-01T00:00:00Z"), rel("v0", "2021-12-31T23:59:59Z")]
    assert pick_release(rels)["tag_name"] == "v2.0"
    assert pick_release([rel("v0", "2021-06-01T00:00:00Z"), rel("v9", "2024-01-01T00:00:00Z")]) is None


def test_shuffle_is_deterministic_and_independent_of_input_order():
    c = [{"full_name": f"o/r{i}"} for i in range(50)]
    a = [x["full_name"] for x in shuffled(c)]
    b = [x["full_name"] for x in shuffled(list(reversed(c)))]
    assert a == b and a != sorted(a)


def test_sanitize_removes_local_paths():
    from pathlib import Path

    from vulnsieve import PROJECT_ROOT
    s = f"{PROJECT_ROOT}\\data\\x.go and {Path.home()}/go and {str(PROJECT_ROOT).replace(chr(92), '/')}/y"
    out = sanitize(s)
    assert str(Path.home()) not in out and "<project>" in out and "<home>" in out


def test_cgo_evidence(tmp_path, monkeypatch):
    # dependency in a fake module cache whose real code is behind cgo
    cache = tmp_path / "modcache"
    dep = cache / "github.com" / "mattn" / "go-sqlite3@v1.14.0"
    dep.mkdir(parents=True)
    (dep / "sqlite3.go").write_text('package sqlite3\n\nimport "C"\n', encoding="utf-8")
    monkeypatch.setattr(scan, "GOMODCACHE", cache)
    repo = tmp_path / "repo" / "db"
    repo.mkdir(parents=True)
    (repo / "db.go").write_text('package db\n\nimport (\n\t"fmt"\n\t"github.com/mattn/go-sqlite3"\n)\n', encoding="utf-8")
    # govulncheck prints absolute Windows paths (D:\...), which is what tmp_path gives on Windows
    assert scan.cgo_evidence(f"{repo / 'db.go'}:62:28: undefined: sqlite3.Version\n")
    assert scan.cgo_evidence("x.go:1:1: build constraints exclude all Go files in /x")
    # same file, but the missing name is from a package without cgo files -> no evidence
    assert not scan.cgo_evidence(f"{repo / 'db.go'}:1:1: undefined: fmt.Nope\n")
    assert not scan.cgo_evidence("missing go.sum entry for module providing package x")
    # a file picked only because cgo is off (real case: foxcpp/maddy dependency go-imap-sql)
    assert scan.cgo_evidence("D:\\m\\go-imap-sql@v0.5.1\\errors_noncgo.go:12:18: impossible type assertion")


def test_sanitize_hides_ip_addresses_and_error_tail_sanitizes_before_cutting():
    from vulnsieve import PROJECT_ROOT
    from vulnsieve.job2.run import error_tail
    s = "read tcp [2001:db8:85a3:8d3:1319:8a2e:370:7348]:63830->[2001:db8:4007:833::2]:443 and 192.0.2.10:80"
    out = sanitize(s)
    assert "2001:db8" not in out and "192.0.2" not in out and out.count("<ip>") == 3
    long = "\n".join(f"{PROJECT_ROOT}\\data\\file{i}.go:1:1: undefined: X" for i in range(100))
    tail = error_tail(long, 300)
    assert len(tail) <= 300 and "vulnsieve" not in tail and tail.startswith("<project>")
