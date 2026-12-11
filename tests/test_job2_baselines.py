"""Phase 2 baselines: text helpers, B1/B2 on small fixtures, B3 on a tiny Go module, guards."""

import inspect
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from vulnsieve.job2 import baselines as B
from vulnsieve.job2 import tasks as T
from vulnsieve.job2.gotext import clean, find_call, imports

FIX = Path(__file__).parent / "fixtures"


# --------------------------------------------------------------------------- gotext

def test_clean_blanks_comments_and_strings_but_keeps_lines():
    src = 'a := "x // y" // Parse(\nb := `raw\nParse(` /* Parse( */ c(\'"\')\nd := "esc\\"Parse("'
    out = clean(src)
    assert out.count("\n") == src.count("\n")
    assert "Parse" not in out
    assert "a :=" in out and "c(" in out and "d :=" in out
    keep = clean(src, blank_strings=False)
    assert '"x // y"' in keep and "/*" not in keep


def test_imports_aliases_dot_blank_grouped():
    src = clean('''package p
import "fmt"
import h "golang.org/x/net/html"
import (
    "io"
    . "example.com/dot"
    _ "example.com/blank" // side effects
    // "example.com/commented"
    y "gopkg.in/yaml.v2"
)
''', blank_strings=False)
    assert imports(src) == {"fmt": "", "golang.org/x/net/html": "h", "io": "", "example.com/dot": ".",
                            "example.com/blank": "_", "gopkg.in/yaml.v2": "y"}


def _match(src, local, syms, rule):
    return find_call(clean(src), src.splitlines(), local, syms, rule)


def test_find_call_function_rules():
    src = 'x := html.Parse(r)\n// html.ParseFragment(r)\ns := "html.ParseFragment("\nhtml.Map[int](1)'
    assert _match(src, "html", ["Parse"], "loose").line == 1
    assert _match(src, "html", ["ParseFragment"], "loose") is None  # comment / string only
    assert _match(src, "html", ["Map"], "loose").line == 4          # generic call
    assert _match(src, "other", ["Parse"], "loose") is None          # different local name
    assert _match("y := xhtml.Parse(r)", "html", ["Parse"], "loose") is None
    assert _match("y := Parse(r)", ".", ["Parse"], "loose").line == 1  # dot import
    assert _match("y := p.Parse(r)", ".", ["Parse"], "loose") is None


def test_find_call_method_loose_vs_typed():
    common = "f.Close()\n"  # a common name, receiver type unknown
    typed = "var c *ssh.Client\nc.Close()\n"
    ctor = "c := ssh.NewClient()\nc.Close()\n"
    for src in (common, typed, ctor):
        assert _match(src, "ssh", ["Client.Close"], "loose") is not None  # loose: any .Close(
    assert _match(common, "ssh", ["Client.Close"], "typed") is None
    assert _match(typed, "ssh", ["Client.Close"], "typed").line == 2
    assert _match(ctor, "ssh", ["Client.Close"], "typed") is None  # known weakness: type never named
    with pytest.raises(ValueError):
        _match(common, "ssh", ["Client.Close"], "fuzzy")


# --------------------------------------------------------------------------- B1 / B2 on a fake build

def _fake_build(tmp_path):
    own = tmp_path / "own"
    dep = tmp_path / "dep"
    own.mkdir()
    dep.mkdir()
    (own / "a.go").write_text('package own\nimport v "ex.com/vuln"\nfunc A() { v.Reader{}.Close() }\n')
    (own / "b.go").write_text('package own\nfunc B() { /* v.Parse() */ }\n')
    (dep / "d.go").write_text('package dep\nimport "ex.com/vuln"\nfunc D() { vuln.Parse("x") }\n')
    pkgs = [
        {"ImportPath": "ex.com/app/own", "Name": "own", "Dir": str(own), "GoFiles": ["a.go", "b.go"],
         "Imports": ["ex.com/vuln"], "Module": {"Path": "ex.com/app", "Main": True}},
        {"ImportPath": "ex.com/dep", "Name": "dep", "Dir": str(dep), "GoFiles": ["d.go"],
         "Imports": ["ex.com/vuln"], "Module": {"Path": "ex.com/dep"}},
        {"ImportPath": "ex.com/vuln", "Name": "vuln", "Dir": str(dep), "GoFiles": [], "Imports": [],
         "Module": {"Path": "ex.com/vuln"}},
        {"ImportPath": "fmt", "Name": "fmt", "Standard": True},
    ]
    return B.RepoBuild("o/app", "c1", packages=pkgs)


def _task(pkg, syms):
    return {"repo": "o/app", "commit_sha": "c1", "advisory_id": "A", "module": "ex.com/vuln",
            "vulnerable": [{"package": pkg, "symbols": syms}]}


def test_b1_package_imported(tmp_path):
    build = _fake_build(tmp_path)
    assert B.predict_b1(_task("ex.com/vuln", ["Parse"]), build)[0] == "called"
    assert B.predict_b1(_task("ex.com/vuln/other", ["Parse"]), build) == ("not_called", None)
    assert B.predict_b0(_task("x", ["y"]))[0] == "called"


def test_b2_scopes_and_rules(tmp_path):
    build = _fake_build(tmp_path)
    parse = _task("ex.com/vuln", ["Parse"])
    close = _task("ex.com/vuln", ["Reader.Close"])
    assert B.predict_b2(parse, build, "own", "loose")[0] == "not_called"  # only a comment in own code
    pred, ev = B.predict_b2(parse, build, "build", "loose")                 # the call is in dep
    assert pred == "called" and "d.go:3" in ev
    assert B.predict_b2(close, build, "own", "loose")[0] == "called"
    assert B.predict_b2(close, build, "own", "typed")[0] == "called"  # file names vuln.Reader via alias v
    assert B.predict_b2(_task("ex.com/vuln", ["Writer.Close"]), build, "own", "typed")[0] == "not_called"
    assert B.predict_b2(_task("ex.com/missing", ["Parse"]), build, "build", "loose")[0] == "not_called"


def test_choose_b2_rule():
    def s(f2, missed):
        return {"views": {"b": {"overall": {"f2": f2, "missed_called": missed}}}}
    assert B.choose_b2({"B2a": s(0.5, 1), "B2b": s(0.9, 5), "B2c": s(0.7, 0)}) == "B2b"
    assert B.choose_b2({"B2a": s(0.9, 3), "B2b": s(0.9, 2), "B2c": s(None, 0)}) == "B2b"  # tie -> fewer missed
    assert B.choose_b2({"B2b": s(0.9, 2), "B2a": s(0.9, 2)}) == "B2a"  # full tie -> name order


# --------------------------------------------------------------------------- guards

def test_test_run_guard():
    choice = {"chosen": "B2b"}
    log = [{"method": "B1"}]
    assert B.check_test_allowed(["B0", "B2b"], log, choice, True, None) == []
    assert any("uncommitted" in p for p in B.check_test_allowed(["B0"], [], choice, False, None))
    assert any("not the dev-chosen" in p for p in B.check_test_allowed(["B2a"], [], choice, True, None))
    assert any("no B2 choice" in p for p in B.check_test_allowed(["B2b"], [], None, True, None))
    assert any("already ran" in p for p in B.check_test_allowed(["B1"], log, choice, True, None))
    assert B.check_test_allowed(["B1"], log, choice, True, "bug fix in X") == []


def test_test_command_needs_final(capsys):
    assert B.cmd_test(["B0"], final=False, rerun_reason=None) == 1
    assert "--final" in capsys.readouterr().err


def test_tasks_hold_no_answers():
    pairs = [{"repo": "o/r", "repo_url": "u", "tag": "v1", "commit_sha": "c", "advisory_id": "A", "module": "m",
              "module_version": "v1", "fixed_version": "v2", "goos": "linux", "goarch": "amd64",
              "scoreable": True, "label": "called", "traces": [[{"function": "F"}]], "called_symbols": ["F"],
              "n_called_symbols": 1, "traces_omitted": False},
             {"repo": "o/r", "advisory_id": "B", "module": "m", "scoreable": False, "label": "called"}]
    symbols = [{"id": "A", "module": "m", "package": "m/p", "symbol_normalized": "F"},
               {"id": "A", "module": "m", "package": "m/p", "symbol_normalized": "T.M"}]
    tasks = T.build_tasks(pairs, symbols)
    assert len(tasks) == 1
    assert set(tasks[0]) == set(T.TASK_FIELDS)
    assert not set(tasks[0]) & set(T.ANSWER_FIELDS)
    assert tasks[0]["vulnerable"] == [{"package": "m/p", "symbols": ["F", "T.M"]}]


def test_committed_tasks_file_has_no_answer_fields():
    if not T.TASKS_PATH.exists():
        pytest.skip("tasks.jsonl not built")
    for t in T.read_tasks():
        assert set(t) == set(T.TASK_FIELDS)


def test_baselines_never_read_labels_or_scans():
    src = inspect.getsource(B)
    for forbidden in ("pairs.jsonl", "SCANS_DIR", "load_gold", "traces", "['label']", '["label"]'):
        assert forbidden not in src, forbidden
    # the only scoring import is score_file, used by `choose` (a DEV scoring step), never by a method
    pred_src = "".join(inspect.getsource(f) for f in (B.run_methods, B.predict_b0, B.predict_b1,
                                                      B.predict_b2, B.predict_b3, B.RepoBuild, B.go_list, B.run_b3))
    assert "score" not in pred_src.replace("b3callsites", "")


# --------------------------------------------------------------------------- B3 on a tiny Go module

@pytest.mark.skipif(shutil.which("go") is None, reason="Go not installed")
def test_b3_tool_on_fixture_module():
    if not B.B3_BIN.exists():
        try:
            B.build_b3()
        except subprocess.CalledProcessError as e:
            pytest.skip(f"cannot build b3callsites offline: {e.stderr[-200:]}")
    mod = FIX / "b3mod"
    r = subprocess.run([str(B.B3_BIN), "-targets", str(mod / "targets.json"), "./..."], cwd=mod,
                       capture_output=True, text=True, env=B.offline_go_env(), timeout=300)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    hits = {h["sym"]: h for h in out["hits"]}
    assert out["n_load_errors"] == 0
    assert set(hits) == {"Parse", "Map", "Reader.Read", "Reader.Name"}  # Unused: only in a _test file; Thing: never
    # direct + dot import + vuln2 (another TARGET package: still counts); NOT the func value, NOT inside vuln itself
    assert hits["Parse"]["n_sites"] == 3
    assert hits["Parse"]["line"] == 11 and hits["Parse"]["caller_pkg"] == "example.com/b3mod/app"
    assert hits["Reader.Read"]["n_sites"] == 1  # the io.Reader interface call is not resolved
    assert "Reader.Close" not in hits


def test_error_tags_use_the_task_symbol_list():
    from vulnsieve.job2.baselines_report import fp_tags, matched_symbol
    task = {"vulnerable": [{"package": "gopkg.in/yaml.v2", "symbols": ["Unmarshal", "Decoder.Decode"]}]}
    ev_fn = "modcache/x@v1/a.go:3 gopkg.in/yaml.v2.Unmarshal: yaml.Unmarshal(b, &v)"
    ev_m = "src/b.go:9 gopkg.in/yaml.v2.Decoder.Decode: d.Decode(&v)"
    assert matched_symbol(ev_fn, task) == "Unmarshal"  # the dot in "yaml.v2" is not a method
    assert matched_symbol(ev_m, task) == "Decoder.Decode"
    assert fp_tags(ev_fn, "called", task)[:2] == ["function-call match", "in dependency code"]
    assert fp_tags(ev_m, "not_called", task)[:2] == ["method-name match (receiver type unknown)",
                                                    "in the repo's own code"]
