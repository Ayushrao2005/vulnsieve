"""Code index (tools/reachindex + vulnsieve.agent.index) and the agent's task grouping. No LLM, no network."""

import inspect
from pathlib import Path

import pytest

from vulnsieve.agent import index as I
from vulnsieve.agent import tasks as T

FIX = Path(__file__).parent / "fixtures" / "agentmod"
VULN = "example.com/vulndep/vuln"
SVC = "example.com/agentmod/internal/svc"
APP = "example.com/agentmod/cmd/app"


# --------------------------------------------------------------------------- pure functions

def test_logical_path(tmp_path):
    repo, mod, std = tmp_path / "r", tmp_path / "m", tmp_path / "s"
    for d in (repo, mod, std):
        d.mkdir()
    roots = [(repo.resolve(), "repo:"), (mod.resolve(), "mod:"), (std.resolve(), "std:")]
    assert I.logical_path(str(repo / "cmd" / "a.go"), roots) == "repo:cmd/a.go"
    assert I.logical_path(str(mod / "golang.org" / "x" / "net@v0.1.0" / "h.go"), roots) == "mod:golang.org/x/net@v0.1.0/h.go"
    assert I.logical_path(str(tmp_path / "elsewhere" / "secret.go"), roots) == "?:secret.go"  # never the full path
    assert I.logical_path("", roots) == ""


@pytest.mark.parametrize("name,syn,parent,root,main,want", [
    ("main", False, 0, True, True, True),
    ("init", True, 0, True, True, True),
    ("init#1", False, 0, True, True, True),
    ("Exported", False, 0, True, True, False),      # main package: only main/init
    ("Exported", False, 0, True, False, True),
    ("T.Method", False, 0, True, False, True),      # exported method name
    ("T.method", False, 0, True, False, False),
    ("init#1", False, 0, True, False, False),       # library: only the package initializer
    ("init", True, 0, True, False, True),
    ("Exported$1", False, 5, True, False, False),   # closures are never entries
    ("Exported", True, 0, True, False, False),      # synthetic wrappers are not entries
    ("Exported", False, 0, False, False, False),    # not a root package (a dependency)
])
def test_is_entry_matches_govulncheck_rule(name, syn, parent, root, main, want):
    assert I.is_entry(name, syn, parent, root, main) is want


def test_group_sessions_chunks_by_repo_module():
    ts = [{"repo": "a/b", "commit_sha": "c" * 40, "module": "m1", "advisory_id": f"GO-2026-{i:04d}"} for i in range(6)]
    ts.append({"repo": "a/b", "commit_sha": "c" * 40, "module": "m2", "advisory_id": "GO-2026-9999"})
    g = T.group_sessions(ts, max_adv=4)
    assert [len(x["tasks"]) for x in g] == [4, 2, 1]
    assert g[0]["group_id"] == "a/b@cccccccccccc:m1#0" and g[1]["group_id"].endswith("m1#1")
    assert [t["advisory_id"] for t in g[0]["tasks"]] == sorted(t["advisory_id"] for t in g[0]["tasks"])


def test_agent_task_code_never_reads_labels():
    src = inspect.getsource(T) + inspect.getsource(I)
    for banned in ("pairs.jsonl", "SCANS_DIR", '"label"', "'label'", "traces"):
        assert banned not in src, banned


# --------------------------------------------------------------------------- the Go tool on a fixture module

@pytest.fixture(scope="module")
def ix(agentmod_index):
    return agentmod_index


def one(ix, pkg, name):
    (f,) = ix.find_fn(pkg, name)
    return f


def test_fixture_loads_cleanly(ix):
    assert ix.meta["n_load_errors"] == 0
    assert ix.meta["roots"] == [APP, SVC] and ix.meta["main_pkgs"] == [APP]


def test_entry_points(ix):
    got = {(e["pkg"], e["name"]) for e in ix.entry_points()}
    assert {(APP, "main"), (APP, "init"), (SVC, "Serve"), (SVC, "Start"), (SVC, "Register"), (SVC, "Run"),
            (SVC, "init")} <= got
    assert not any(p.startswith("example.com/vulndep") for p, _ in got)  # dependencies are not entries


def test_static_callers_with_logical_paths(ix):
    callers = ix.callers(one(ix, VULN, "Parse")["id"])
    assert [(c["pkg"], c["name"], c["path"], c["line"]) for c in callers] == [
        ("example.com/vulndep/lib", "Use", "repo:vulndep/lib/lib.go", 7)]


def test_unreached_dependency_caller_is_not_an_entry(ix):
    (c,) = ix.callers(one(ix, VULN, "Unreached")["id"])
    assert c["name"] == "neverCalled" and c["entry"] == 0
    assert ix.callers(c["id"]) == []


def test_closure_has_parent_and_its_own_calls(ix):
    run = one(ix, SVC, "Run")
    clo = one(ix, SVC, "Run$1")
    assert clo["parent"] == run["id"]
    assert [c["name"] for c in ix.callers(one(ix, "example.com/vulndep/lib", "Use")["id"])] == ["Run$1"]


def test_function_value_reference(ix):
    refs = ix.value_refs(one(ix, VULN, "Callback")["id"])
    assert [(r["name"], r["path"], r["line"]) for r in refs] == [("Run", "repo:internal/svc/svc.go", 22)]
    assert ix.callers(one(ix, VULN, "Callback")["id"]) == []  # never called directly


def test_interface_call_conversion_and_implementation(ix):
    (ic,) = ix.iface_calls("Accept", "net.Listener")
    assert (ic["name"], ic["path"], ic["line"]) == ("Serve", "repo:internal/svc/svc.go", 11)
    (cv,) = ix.conversions(f"{VULN}.Listener")
    assert (cv["iface"], cv["name"], cv["line"]) == ("net.Listener", "Start", 14)
    assert f"*{VULN}.Listener" in ix.implementations("net.Listener")
    assert ix.find_fn(VULN, "Listener.Accept")  # methods use the vuln DB's T.M naming


def test_fn_at_and_spans(ix):
    (f,) = ix.fn_at("repo:internal/svc/svc.go", 17)
    assert f["name"] == "Register" and f["line"] <= 17 <= f["end_line"]


def test_no_machine_paths_in_index(ix):
    for table, col in (("fn", "path"), ("call", "path"), ("icall", "path"), ("ref", "path"), ("conv", "path")):
        for (p,) in ix.con.execute(f"SELECT DISTINCT {col} FROM {table}"):
            assert p == "" or p.split(":", 1)[0] in ("repo", "mod", "std"), p
            assert "\\" not in p and "Users" not in p


def test_index_is_read_only(ix):
    import sqlite3
    with pytest.raises(sqlite3.OperationalError):
        ix.con.execute("DELETE FROM fn")


def test_build_index_reuses_cache(ix, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("must not rerun the tool when the cache is valid")
    monkeypatch.setattr(I, "run_tool", boom)
    assert I.build_index(FIX, ix.db) == ix.db


def test_cache_key_is_the_tool_source_not_the_binary(monkeypatch, tmp_path):
    k1 = I.tool_sha256()
    fake_bin = tmp_path / "reachindex.exe"
    fake_bin.write_bytes(b"a different binary")
    monkeypatch.setattr(I, "TOOL_BIN", fake_bin)
    assert I.tool_sha256() == k1  # rebuilding (or git state stamped into the binary) does not invalidate indexes
