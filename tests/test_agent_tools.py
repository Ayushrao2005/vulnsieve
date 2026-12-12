"""The agent's read-only tools and their sandbox. No LLM, no network."""

import os

import pytest

from vulnsieve.agent import tools as TL
from vulnsieve.agent.tools import MAX_RESULT_BYTES, Sandbox, ToolError, cap

VULN = "example.com/vulndep/vuln"
SVC = "example.com/agentmod/internal/svc"


# --------------------------------------------------------------------------- sandbox (no Go needed)

@pytest.fixture
def box(tmp_path):
    root = tmp_path / "clone"
    (root / "cmd").mkdir(parents=True)
    (root / "cmd" / "main.go").write_text("package main\n\nfunc main() {}\n", encoding="utf-8")
    (root / "big.go").write_bytes(b"x" * (TL.MAX_FILE_BYTES + 1))
    (root / "blob.go").write_bytes(b"\x00\x01\x02binary")
    (tmp_path / ".env").write_text("GROQ" + "_API_KEY=" + "fake-not-a-key\n", encoding="utf-8")  # next to root
    mod = tmp_path / "modcache"
    mod.mkdir()
    return Sandbox({"repo": root, "mod": mod}), tmp_path


def test_reads_a_file_inside_the_root(box):
    sb, _ = box
    assert sb.read_lines("repo:cmd/main.go")[0] == "package main"


@pytest.mark.parametrize("path", [
    "repo:../.env", "repo:cmd/../../.env", "repo:..", "repo:/etc/passwd", "repo:C:/Windows/win.ini",
    "repo:c:x", "repo:..\\.env", "repo:cmd\\main.go", "repo:cmd//main.go", "repo:cmd/main.go\x00.txt",
    "../.env", ".env", "D:/projects/vulnsieve/.env", "file:.env", "etc:passwd", "repo:", "mod:",
    "repo:" + "a/" * 200, "\\\\server\\share\\x",
])
def test_traversal_and_bad_paths_refused(box, path):
    sb, _ = box
    with pytest.raises(ToolError):
        sb.read_lines(path)


@pytest.mark.parametrize("path,msg", [("repo:nope.go", "not found"), ("repo:cmd", "regular file"),
                                      ("repo:big.go", "too large"), ("repo:blob.go", "binary")])
def test_missing_dirs_big_and_binary_refused(box, path, msg):
    sb, _ = box
    with pytest.raises(ToolError, match=msg):
        sb.read_lines(path)


def test_symlink_escaping_the_root_is_refused(box):
    sb, tmp = box
    link = sb.roots["repo"] / "innocent.go"
    try:
        os.symlink(tmp / ".env", link)
    except (OSError, NotImplementedError):
        pytest.skip("cannot create symlinks here (Windows without developer mode)")
    with pytest.raises(ToolError, match="outside the sandbox"):
        sb.read_lines("repo:innocent.go")


def test_error_messages_never_contain_machine_paths(box):
    sb, tmp = box
    for p in ("repo:../.env", "repo:nope.go", "repo:big.go"):
        with pytest.raises(ToolError) as e:
            sb.read_lines(p)
        assert str(tmp) not in str(e.value) and "Users" not in str(e.value)


def test_cap_truncates_with_marker():
    text = "\n".join("line %d" % i for i in range(5000))
    out = cap(text, 1000)
    assert len(out.encode()) < 1100 and out.endswith("more bytes]") and out.startswith("line 0")
    assert cap("short") == "short"


# --------------------------------------------------------------------------- tools on the fixture index

@pytest.fixture(scope="module")
def tb(agentmod_toolbox):
    return agentmod_toolbox


def test_callers_static(tb):
    out = tb.call("callers", {"package": VULN, "name": "Parse"})
    assert "example.com/vulndep/lib.Use at repo:vulndep/lib/lib.go:7" in out
    assert "interface calls that may dispatch here: none" in out


def test_callers_follows_interface_dispatch(tb):
    out = tb.call("callers", {"package": VULN, "name": "Listener.Accept"})
    assert "static calls: none" in out
    assert f"{SVC}.Serve calls net.Listener.Accept at repo:internal/svc/svc.go:11 [ENTRY POINT]" in out


def test_callers_shows_function_values(tb):
    out = tb.call("callers", {"package": VULN, "name": "Callback"})
    assert f"{SVC}.Run at repo:internal/svc/svc.go:22 [ENTRY POINT]" in out
    assert "static calls: none" in out


def test_function_info_closure_and_entry(tb):
    out = tb.call("function_info", {"package": SVC, "name": "Run$1"})
    assert "closure inside example.com/agentmod/internal/svc.Run" in out and "entry_point=no" in out
    assert "entry_point=yes" in tb.call("function_info", {"package": SVC, "name": "Serve"})


def test_conversions_implementations_entry_points(tb):
    assert f"to net.Listener in {SVC}.Start at repo:internal/svc/svc.go:14" in \
        tb.call("conversions", {"type": f"{VULN}.Listener"})
    assert f"*{VULN}.Listener" in tb.call("implementations", {"interface": "net.Listener"})
    ep = tb.call("entry_points", {"package": ""})
    assert "example.com/agentmod/cmd/app.main" in ep
    assert "no entry points" in tb.call("entry_points", {"package": VULN})  # a dependency


def test_read_file_numbered_and_capped(tb):
    out = tb.call("read_file", {"path": "repo:internal/svc/svc.go", "start": 11, "end": 11})
    assert "   11  func Serve(ln net.Listener) { ln.Accept() }" in out
    long = tb.call("read_file", {"path": "repo:internal/svc/svc.go", "start": 1, "end": 10_000})
    assert f"lines 1-" in long and len(long.splitlines()) <= TL.MAX_READ_LINES + 1


def test_read_file_traversal_returns_error_text(tb):
    out = tb.call("read_file", {"path": "repo:../../../../.env", "start": 1, "end": 5})
    assert out.startswith("error: path refused")


def test_search_is_literal_and_bounded(tb):
    assert "repo:internal/svc/svc.go:11" in tb.call("search_code", {"text": "ln.Accept()", "path_prefix": "repo:"})
    assert tb.call("search_code", {"text": ".*", "path_prefix": "repo:"}).startswith("error")  # too short
    assert "no matches" in tb.call("search_code", {"text": "Acc.pt", "path_prefix": "repo:"})  # not a regex


@pytest.mark.parametrize("name,args,msg", [
    ("rm_rf", {}, "unknown tool"),
    ("callers", "not a dict", "JSON object"),
    ("callers", {"package": 3, "name": "x"}, "must be a string"),
    ("read_file", {"path": "repo:x.go", "start": "1", "end": 2}, "integer"),
    ("read_file", {"path": "repo:x.go", "start": True, "end": 2}, "integer"),
    ("callers", {"package": "p" * 1000, "name": "x"}, "at most"),
    ("callers", {"package": "nope", "name": "x"}, "no function"),
])
def test_bad_calls_return_errors_not_exceptions(tb, name, args, msg):
    out = tb.call(name, args)
    assert out.startswith("error:") and msg in out


def test_every_result_is_capped(tb):
    for name in TL.TOOL_NAMES:
        args = {"package": "", "functions": ["net/http.Get"] * 3 + [f"net/http.x{i}" for i in range(7)],
                "interface": "error", "type": "x", "path": "std:net/net.go",
                "start": 1, "end": 80, "text": "func ", "path_prefix": "std:"}
        spec = next(t for t in TL.TOOL_SPECS if t["name"] == name)
        out = tb.call(name, {k: args[k] for k in spec["parameters"]["properties"]})
        assert len(out.encode()) <= MAX_RESULT_BYTES + 60, name


def test_specs_match_methods():
    for name in TL.TOOL_NAMES:
        assert callable(getattr(TL.Toolbox, f"t_{name}"))
