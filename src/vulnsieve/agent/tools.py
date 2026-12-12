"""The agent's READ-ONLY tools, and the sandbox they run in.

Every tool answers ONE local step from the code index (vulnsieve.agent.index) or reads a small piece of
a source file. No tool writes anything, runs any command, or touches the network. Following a chain of
callers back to an entry point is the LLM's job.

Sandbox rules (all paths the LLM sees or sends are LOGICAL: repo:..., mod:..., std:...):
  - a path must start with repo:, mod: or std: and is resolved under that root only;
  - no absolute paths, drive letters, backslashes, NUL bytes or '..' parts; after resolving (which
    follows symlinks) the file must still be inside its root, so the project's .env can't be reached;
  - only regular text files up to MAX_FILE_BYTES; at most MAX_READ_LINES lines per read;
  - every tool result is capped at MAX_RESULT_BYTES; search is literal text (no regex, no slow patterns).

Tool output is repo-derived and UNTRUSTED (function names, file text). The agent loop wraps it in
random delimiters before the LLM sees it; tools return plain text.
"""

from __future__ import annotations

import difflib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from vulnsieve.agent.index import CodeIndex

MAX_RESULT_BYTES = 8000
MAX_READ_LINES = 80
MAX_FILE_BYTES = 2_000_000
MAX_LIST = 40
MAX_SEARCH_HITS = 50
MAX_SEARCH_FILES = 20_000
MAX_ARG_LEN = 300
MAX_BATCH = 10  # p3: function_info / callers take up to this many functions per call
MAX_SUGGEST = 5
PREFIXES = ("repo", "mod", "std")
_BAD_PATH = re.compile(r"(^|/)\.\.(/|$)|\\|\x00|^[A-Za-z]:|^/|//")


class ToolError(Exception):
    """A refused or invalid tool call. Its message is safe to show to the LLM (no machine paths)."""


# --------------------------------------------------------------------------- sandbox

@dataclass
class Sandbox:
    roots: dict[str, Path]  # "repo"/"mod"/"std" -> directory

    def __post_init__(self):
        self.roots = {k: Path(v).resolve() for k, v in self.roots.items()}

    def resolve(self, logical: str) -> Path:
        if not isinstance(logical, str) or len(logical) > MAX_ARG_LEN:
            raise ToolError("path must be a short string like repo:cmd/main.go")
        prefix, sep, rel = logical.partition(":")
        if not sep or prefix not in self.roots:
            raise ToolError("path must start with repo:, mod: or std:")
        if not rel or _BAD_PATH.search(rel):
            raise ToolError("path refused: no '..', absolute paths, drive letters or backslashes")
        root = self.roots[prefix]
        try:
            p = (root / rel).resolve(strict=True)
        except (OSError, RuntimeError):
            raise ToolError("file not found") from None
        if not p.is_relative_to(root):
            raise ToolError("path refused: outside the sandbox")
        if not p.is_file():
            raise ToolError("not a regular file")
        if p.stat().st_size > MAX_FILE_BYTES:
            raise ToolError("file too large to read")
        return p

    def read_lines(self, logical: str) -> list[str]:
        p = self.resolve(logical)
        data = p.read_bytes()
        if b"\x00" in data[:8192]:
            raise ToolError("binary file refused")
        return data.decode("utf-8", errors="replace").splitlines()


def cap(text: str, limit: int = MAX_RESULT_BYTES) -> str:
    b = text.encode("utf-8")
    if len(b) <= limit:
        return text
    cut = b[:limit].decode("utf-8", errors="ignore")
    cut = cut[: cut.rfind("\n")] if "\n" in cut else cut
    return cut + f"\n[truncated: {len(b) - len(cut.encode('utf-8'))} more bytes]"


# --------------------------------------------------------------------------- tool specs (shown to the LLM)

def _p(**props: dict) -> dict:
    return {"type": "object", "properties": props, "required": list(props), "additionalProperties": False}


_S = {"type": "string"}
_I = {"type": "integer"}
_FNS = {"type": "array", "items": {"type": "string"},
        "description": f"up to {MAX_BATCH} full function names: package/path.F, package/path.T.M or package/path.F$1"}

TOOL_SPECS: list[dict[str, Any]] = [
    {"name": "function_info",
     "description": f"Location, body span and entry-point status of up to {MAX_BATCH} functions in one call.",
     "parameters": _p(functions=_FNS)},
    {"name": "callers",
     "description": f"For up to {MAX_BATCH} functions in one call: who can call each one: static call sites, interface "
                    "calls that may dispatch to it (for methods), and places where it is used as a value (callbacks). "
                    "One step only.",
     "parameters": _p(functions=_FNS)},
    {"name": "implementations",
     "description": "Concrete types that implement an interface (full name like net.Listener or "
                    "golang.org/x/pkg.Iface) and are converted to an interface somewhere in the build.",
     "parameters": _p(interface=_S)},
    {"name": "conversions",
     "description": "Where a concrete type (full name like golang.org/x/pkg.T) becomes an interface value.",
     "parameters": _p(type=_S)},
    {"name": "entry_points",
     "description": "Entry points of the repo in a package (main/init in main packages; init and exported "
                    "functions in other packages of the repo). Empty package = list main packages' entries first.",
     "parameters": _p(package=_S)},
    {"name": "read_file",
     "description": f"Read lines start..end (max {MAX_READ_LINES}) of a file. path is repo:..., mod:... or std:...",
     "parameters": _p(path=_S, start=_I, end=_I)},
    {"name": "search_code",
     "description": f"Literal text search (not regex) in the build's Go files; max {MAX_SEARCH_HITS} hits. "
                    "path_prefix limits it, e.g. repo: or repo:cmd/ (empty = all).",
     "parameters": _p(text=_S, path_prefix=_S)},
]
TOOL_NAMES = [t["name"] for t in TOOL_SPECS]

# p3 sends exactly the specs above (kept unchanged so p3 runs stay reproducible); p4 changes only `conversions`,
# which takes a list of types. Toolbox.call validates against the p4 specs and maps the p3 form (type) to it.
TOOL_SPECS_P3 = TOOL_SPECS
_TYPES = {"type": "array", "items": {"type": "string"},
          "description": f"up to {MAX_BATCH} full type names, e.g. golang.org/x/pkg.T (pointer or not)"}
TOOL_SPECS_P4 = [
    {"name": "conversions",
     "description": f"For up to {MAX_BATCH} concrete types in one call: every place in the build (repository, "
                    "dependencies, standard library) where the type becomes a (non-empty) interface value.",
     "parameters": _p(types=_TYPES)} if t["name"] == "conversions" else t for t in TOOL_SPECS_P3]


def tool_specs(version: str) -> list[dict[str, Any]]:
    return TOOL_SPECS_P3 if version == "p3" else TOOL_SPECS_P4


# --------------------------------------------------------------------------- the tools

def split_full_name(package: str, name: str) -> tuple[str, str]:
    """("pkg/path", "pkg/path.T.M") -> ("pkg/path", "T.M"); ("", "pkg/path.T.M") -> ("pkg/path", "T.M").
    Anything else is returned unchanged."""
    if package and name.startswith(package + ".") and len(name) > len(package) + 1:
        return package, name[len(package) + 1:]
    if not package and "." in name:
        slash = name.rfind("/")
        dot = name.find(".", slash + 1)
        if dot > 0 and dot < len(name) - 1:
            return name[:dot], name[dot + 1:]
    return package, name


def resolve_full_name(index: CodeIndex, full: str) -> list[dict[str, Any]]:
    """Functions named "package/path.Name" (Name may be T.M or F$1). The last path segment may itself contain dots
    (gopkg.in/yaml.v3), so every '.' after the last '/' is tried as the package/name boundary."""
    slash = full.rfind("/")
    i = full.find(".", slash + 1)
    while 0 < i < len(full) - 1:
        fns = index.find_fn(full[:i], full[i + 1:])
        if fns:
            return fns
        i = full.find(".", i + 1)
    return []


def _loc(r: dict[str, Any]) -> str:
    return f"{r['path']}:{r['line']}" if r.get("path") else "(no source position)"


def _fn_label(r: dict[str, Any]) -> str:
    return f"{r['pkg']}.{r['name']}"


@dataclass
class Toolbox:
    index: CodeIndex
    sandbox: Sandbox
    _files: list[str] | None = field(default=None, repr=False)

    # ---- dispatch
    def call(self, name: str, args: Any) -> str:
        """Run one tool. Never raises: errors come back as text for the LLM."""
        try:
            fn: Callable[..., str] | None = getattr(self, f"t_{name}", None) if name in TOOL_NAMES else None
            if fn is None:
                raise ToolError(f"unknown tool {str(name)[:40]!r}; tools: {', '.join(TOOL_NAMES)}")
            if not isinstance(args, dict):
                raise ToolError("arguments must be a JSON object")
            spec = next(t for t in TOOL_SPECS_P4 if t["name"] == name)["parameters"]
            if "functions" in spec["properties"] and "functions" not in args and ("name" in args or "package" in args):
                args = {"functions": [self._legacy_name(args.get("package", ""), args.get("name", ""))]}
            if "types" in spec["properties"] and "types" not in args and "type" in args:
                args = {"types": args["type"]}
            clean = {}
            for k, sch in spec["properties"].items():
                v = args.get(k, [] if sch["type"] == "array" else "" if sch["type"] == "string" else None)
                if sch["type"] == "array":
                    if isinstance(v, str):
                        v = [v]
                    if not isinstance(v, list) or not v or not all(isinstance(x, str) and 0 < len(x) <= MAX_ARG_LEN for x in v):
                        raise ToolError(f"argument {k} must be a non-empty list of names (strings of at most "
                                        f"{MAX_ARG_LEN} characters)")
                    if len(v) > MAX_BATCH:
                        raise ToolError(f"argument {k}: at most {MAX_BATCH} names per call")
                elif sch["type"] == "string":
                    if not isinstance(v, str) or len(v) > MAX_ARG_LEN:
                        raise ToolError(f"argument {k} must be a string of at most {MAX_ARG_LEN} characters")
                else:
                    if isinstance(v, bool) or not isinstance(v, int):
                        raise ToolError(f"argument {k} must be an integer")
                clean[k] = v
            return cap(fn(**clean))
        except ToolError as e:
            return f"error: {e}"
        except Exception as e:  # noqa: BLE001 - never leak a traceback or machine path
            return f"error: tool failed ({type(e).__name__})"

    @staticmethod
    def _legacy_name(package: Any, name: Any) -> str:
        """Old form (package, name) -> one full name (p1/p2 calls, and models that still use it)."""
        for k, v in (("package", package), ("name", name)):
            if not isinstance(v, str) or len(v) > MAX_ARG_LEN:
                raise ToolError(f"argument {k} must be a string of at most {MAX_ARG_LEN} characters")
        if not package or name.startswith(package + "."):
            return name
        return f"{package}.{name}"

    def resolve(self, full: str) -> list[dict[str, Any]]:
        """One full name -> functions; raises a ToolError with helpful suggestions (p3) when there is none."""
        fns = resolve_full_name(self.index, full)
        if fns:
            return fns
        raise ToolError(f"no function {full[:120]!r} in this build" + self._suggest(full))

    def _suggest(self, full: str) -> str:
        slash = full.rfind("/")
        dot = full.find(".", slash + 1)
        pkg, short = (full[:dot], full[dot + 1:]) if dot > 0 else ("", full)
        # a type name: list its methods
        for cut in [i for i in range(len(full)) if full[i] == "." and i > slash]:
            p, t = full[:cut], full[cut + 1:]
            ms = self.index.q("SELECT name FROM fn WHERE pkg=? AND name LIKE ? AND name NOT LIKE '%$%' ORDER BY name LIMIT 21",
                              (p, t.replace("%", "") + ".%"))
            ms = [m["name"] for m in ms if m["name"].count(".") == t.count(".") + 1]
            if ms:
                more = " ..." if len(ms) > 20 else ""
                return f". {full[:120]} is a type; its methods: " + ", ".join(f"{p}.{m}" for m in ms[:20]) + more
        last = short.rsplit(".", 1)[-1].lstrip("*")
        same = [f"{pkg}.{r['name']}" for r in self.index.q("SELECT name FROM fn WHERE pkg=?", (pkg,))] if pkg else []
        out = difflib.get_close_matches(full, same, n=MAX_SUGGEST, cutoff=0.5)
        if len(out) < MAX_SUGGEST and len(last) >= 3:
            rows = self.index.q("SELECT pkg, name FROM fn WHERE name LIKE ? LIMIT 400", ("%" + last.replace("%", "") + "%",))
            other = [f"{r['pkg']}.{r['name']}" for r in rows if f"{r['pkg']}.{r['name']}" not in out]
            out += difflib.get_close_matches(full, other, n=MAX_SUGGEST - len(out), cutoff=0.4)
        if not out and pkg and not same:
            pkgs = [r["pkg"] for r in self.index.q("SELECT DISTINCT pkg FROM fn")]
            close = difflib.get_close_matches(pkg, pkgs, n=3, cutoff=0.6)
            return f". No package {pkg[:100]!r} in this build" + (f"; close packages: {', '.join(close)}" if close else "")
        return (". Closest existing names: " + ", ".join(out)) if out else ""

    def _batch(self, functions: list[str], one: Callable[[str], str]) -> str:
        """Run `one` per name; a name that fails gives an 'error:' line, the others still answer."""
        parts = []
        for full in dict.fromkeys(functions):
            try:
                parts.append(one(full))
            except ToolError as e:
                parts.append(f"error: {e}")
        return "\n".join(parts)

    def t_function_info(self, functions: list[str]) -> str:
        return self._batch(functions, self._function_info)

    def t_callers(self, functions: list[str]) -> str:
        return self._batch(functions, self._callers)

    def _function_info(self, full: str) -> str:
        out = []
        for f in self.resolve(full):
            par = self.index.fn(f["parent"]) if f["parent"] else None
            out.append(f"{_fn_label(f)} at {_loc(f)}" + (f"-{f['end_line']}" if f["end_line"] else "")
                       + f" | entry_point={'yes' if f['entry'] else 'no'}"
                       + f" | repo_package={'yes' if f['root'] else 'no'}"
                       + (f" | closure inside {_fn_label(par)}" if par else ""))
        return "\n".join(out)

    def _callers(self, full: str) -> str:
        lines = []
        for f in self.resolve(full):
            st = self.index.callers(f["id"])
            vr = self.index.value_refs(f["id"])
            ic = self.dispatching_iface_calls(f)
            lines.append(f"callers of {_fn_label(f)}:")
            lines += self._section("static calls", st, lambda r: f"{_fn_label(r)} at {_loc(r)}"
                                   + (" [ENTRY POINT]" if r["entry"] else ""))
            lines += self._section("interface calls that may dispatch here", ic,
                                   lambda r: f"{_fn_label(r)} calls {r['iface']}.{r['method']} at {_loc(r)}"
                                   + (" [ENTRY POINT]" if r["entry"] else ""))
            lines += self._section("used as a value (callback, stored, closure)", vr,
                                   lambda r: f"{_fn_label(r)} at {_loc(r)}" + (" [ENTRY POINT]" if r["entry"] else ""))
            if f["parent"]:
                par = self.index.fn(f["parent"])
                lines.append(f"  note: closure created inside {_fn_label(par)} (see 'used as a value' / its callers)")
        return "\n".join(lines)

    def dispatching_iface_calls(self, f: dict[str, Any]) -> list[dict[str, Any]]:
        """For a method T.M: calls of M on an interface that T or *T implements (per the impl table)."""
        if "." not in f["name"] or "$" in f["name"]:
            return []
        tname, method = f["name"].rsplit(".", 1)
        full = f"{f['pkg']}.{tname}"
        return self.index.q(
            "SELECT DISTINCT i.iface, i.method, i.path, i.line, fn.* FROM impl m "
            "JOIN icall i ON i.iface = m.iface AND i.method = ? "
            "JOIN fn ON fn.id = i.src WHERE m.type IN (?, ?) ORDER BY i.path, i.line",
            (method, full, "*" + full))

    @staticmethod
    def _section(title: str, rows: list[dict[str, Any]], fmt: Callable[[dict[str, Any]], str]) -> list[str]:
        if not rows:
            return [f"  {title}: none"]
        out = [f"  {title} ({len(rows)}):"] + [f"   - {fmt(r)}" for r in rows[:MAX_LIST]]
        if len(rows) > MAX_LIST:
            out.append(f"   ... {len(rows) - MAX_LIST} more not shown")
        return out

    def t_implementations(self, interface: str) -> str:
        ts = self.index.implementations(interface)
        if not ts:
            return f"no implementing types recorded for {interface!r} (it may never be called through, or the name is not exact)"
        return "\n".join([f"types implementing {interface} ({len(ts)}):"] + [f" - {t}" for t in ts[:MAX_LIST]]
                         + ([f" ... {len(ts) - MAX_LIST} more"] if len(ts) > MAX_LIST else []))

    def t_conversions(self, types: list[str]) -> str:
        return self._batch(types, self._conversions)

    def _conversions(self, type_name: str) -> str:
        rows = self.index.conversions(type_name)
        return "\n".join(self._section(f"places where {type_name} becomes an interface value", rows,
                                       lambda r: f"to {r['iface']} in {_fn_label(r)} at {_loc(r)}"
                                       + (" [ENTRY POINT]" if r["entry"] else "")))

    def t_entry_points(self, package: str) -> str:
        if package:
            rows = self.index.q("SELECT * FROM fn WHERE entry=1 AND pkg=? ORDER BY name", (package,))
        else:
            rows = self.index.entry_points()
        if not rows:
            return f"no entry points in {package!r}" if package else "no entry points"
        return "\n".join(self._section("entry points", rows, lambda r: f"{_fn_label(r)} at {_loc(r)}"))

    def t_read_file(self, path: str, start: int, end: int) -> str:
        lines = self.sandbox.read_lines(path)
        start = max(1, start)
        end = min(len(lines), end, start + MAX_READ_LINES - 1)
        if start > len(lines):
            raise ToolError(f"file has only {len(lines)} lines")
        body = "\n".join(f"{i:5d}  {lines[i - 1][:300]}" for i in range(start, end + 1))
        return f"{path} lines {start}-{end} of {len(lines)}:\n{body}"

    def build_files(self) -> list[str]:
        if self._files is None:
            self._files = [r["path"] for r in self.index.q(
                "SELECT DISTINCT path FROM fn WHERE path != '' AND path NOT LIKE '?:%' ORDER BY path")][:MAX_SEARCH_FILES]
        return self._files

    def t_search_code(self, text: str, path_prefix: str) -> str:
        if len(text) < 3:
            raise ToolError("search text must be at least 3 characters")
        hits, n_files = [], 0
        for path in self.build_files():
            if path_prefix and not path.startswith(path_prefix):
                continue
            n_files += 1
            try:
                lines = self.sandbox.read_lines(path)
            except ToolError:
                continue
            for i, ln in enumerate(lines, 1):
                if text in ln:
                    hits.append(f"{path}:{i}: {ln.strip()[:200]}")
                    if len(hits) >= MAX_SEARCH_HITS:
                        return "\n".join(hits + [f"[stopped at {MAX_SEARCH_HITS} hits; narrow path_prefix]"])
        return "\n".join(hits) if hits else f"no matches in {n_files} files"


def tool_specs_json() -> str:
    return json.dumps(TOOL_SPECS, sort_keys=True)


def toolbox_for_repo(repo: str, sha: str) -> Toolbox:
    """Toolbox over a real Phase 1 clone: sandbox roots = the clone, the Go module cache, GOROOT/src."""
    from vulnsieve.agent.index import build_repo_index, goroot
    from vulnsieve.job2.baselines import clone_dir
    from vulnsieve.job2.env import GOMODCACHE

    idx = CodeIndex(build_repo_index(repo, sha))
    return Toolbox(idx, Sandbox({"repo": clone_dir(repo), "mod": GOMODCACHE, "std": goroot() / "src"}))
