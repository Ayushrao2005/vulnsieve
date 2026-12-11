"""Turn govulncheck's JSON output into (advisory, module) labels. Pure functions, no I/O.

govulncheck `-format json` writes a stream of JSON objects (not one array), each with one
key: "config", "progress", "SBOM", "osv" or "finding". A finding looks like:

    {"finding": {"osv": "GO-2025-3922", "fixed_version": "v0.5.15",
                 "trace": [{"module": ..., "version": ..., "package": ..., "function": ...,
                            "receiver": ..., "position": {...}}, ...]}}

trace[0] is the vulnerable spot. Which fields it has gives the level:
    function set          -> symbol level  -> label "called"
    package set, no func  -> package level -> label "imported_only"
    only module           -> module level  -> label "required_only"
For symbol level, trace[1:] walks back up the call chain to an entry point in the project.

One advisory produces several findings (one per level, one per vulnerable symbol),
so the label of an (advisory, module) pair is the HIGHEST level seen.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterator

LEVELS = ("module", "package", "symbol")
LABEL_OF_LEVEL = {"module": "required_only", "package": "imported_only", "symbol": "called"}
LABELS = ("required_only", "imported_only", "called")
STDLIB_MODULES = {"stdlib", "toolchain"}


class GovulncheckOutputError(ValueError):
    pass


def iter_messages(text: str) -> Iterator[dict[str, Any]]:
    """Yield each JSON object in a govulncheck JSON stream."""
    dec = json.JSONDecoder()
    i, n = 0, len(text)
    while True:
        while i < n and text[i].isspace():
            i += 1
        if i >= n:
            return
        try:
            obj, i = dec.raw_decode(text, i)
        except json.JSONDecodeError as e:
            raise GovulncheckOutputError(f"invalid JSON at offset {i}: {e.msg}") from e
        if not isinstance(obj, dict) or len(obj) != 1:
            raise GovulncheckOutputError(f"unexpected message shape at offset {i}")
        yield obj


def finding_level(finding: dict[str, Any]) -> str:
    trace = finding.get("trace") or []
    if not trace:
        raise GovulncheckOutputError(f"finding without trace: {finding.get('osv')}")
    top = trace[0]
    if top.get("function"):
        return "symbol"
    if top.get("package"):
        return "package"
    return "module"


@dataclass
class PairResult:
    advisory_id: str
    module: str
    module_version: str | None
    fixed_version: str | None
    level: str = "module"
    traces: list[list[dict[str, Any]]] = field(default_factory=list)

    @property
    def label(self) -> str:
        return LABEL_OF_LEVEL[self.level]

    def called_symbols(self) -> list[str]:
        out = set()
        for t in self.traces:
            f = t[0]
            name = f"{f['receiver']}.{f['function']}" if f.get("receiver") else f["function"]
            out.add(f"{f.get('package')}.{name}")
        return sorted(out)


@dataclass
class ScanResult:
    config: dict[str, Any] | None
    pairs: list[PairResult]
    stdlib_findings: int  # findings dropped because they are about the Go toolchain itself
    stdlib_advisories: list[str]
    n_findings: int


def parse_output(text: str) -> ScanResult:
    """Parse a whole govulncheck JSON stream into third-party (advisory, module) pairs."""
    config = None
    by_key: dict[tuple[str, str], PairResult] = {}
    stdlib_findings = 0
    stdlib_ids: set[str] = set()
    n_findings = 0
    for msg in iter_messages(text):
        if "config" in msg:
            config = msg["config"]
            continue
        if "finding" not in msg:
            continue
        f = msg["finding"]
        n_findings += 1
        level = finding_level(f)
        top = f["trace"][0]
        module = top.get("module")
        if not module:
            raise GovulncheckOutputError(f"finding without module: {f.get('osv')}")
        if module in STDLIB_MODULES:
            stdlib_findings += 1
            stdlib_ids.add(f["osv"])
            continue
        key = (f["osv"], module)
        pr = by_key.get(key)
        if pr is None:
            pr = by_key[key] = PairResult(f["osv"], module, top.get("version"), f.get("fixed_version"))
        if LEVELS.index(level) > LEVELS.index(pr.level):
            pr.level = level
        if level == "symbol":
            pr.traces.append(f["trace"])
        if pr.module_version is None:
            pr.module_version = top.get("version")
        if pr.fixed_version is None:
            pr.fixed_version = f.get("fixed_version")
    if config is None:
        raise GovulncheckOutputError("no config message: output is empty or truncated")
    pairs = sorted(by_key.values(), key=lambda p: (p.advisory_id, p.module))
    return ScanResult(config, pairs, stdlib_findings, sorted(stdlib_ids), n_findings)


def label_basis(advisory: dict[str, Any] | None, module: str) -> str:
    """What govulncheck's label for this advisory+module is based on (from Phase 0 data).

    "symbols"       every listed package of this module has a symbol list: the label really
                    says whether a vulnerable FUNCTION is reachable. Only these are scoreable.
    "whole_package" some listed package has no symbol list: govulncheck treats every function
                    of that package as vulnerable, including its `init`, which runs whenever the
                    package is imported. So "called" is close to "imported" here.
    "whole_module"  no packages listed at all: every package of the module counts as vulnerable,
                    same problem, one level up (seen in the pilot: GO-2024-2698 "called" via init).
    "unknown"       advisory not found in the Phase 0 snapshot (should not happen).
    """
    if advisory is None:
        return "unknown"
    pkgs = [p for a in advisory.get("affected", []) if a.get("module") == module for p in a.get("packages") or []]
    if not pkgs:
        return "whole_module"
    if all(p.get("symbols") for p in pkgs):
        return "symbols"
    return "whole_package"


# ---------------------------------------------------------------- failure classification

FAILURE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    # Our own network failed while downloading modules: says nothing about the repo, so it is
    # never a final result (run.py always retries these).
    ("network_error", re.compile(r"read tcp |dial tcp |connection reset|i/o timeout|TLS handshake timeout|connectex", re.I)),
    # Windows Defender quarantined a file in the clone (seen: an exploit-code file in cdk-team/CDK).
    ("blocked_by_antivirus", re.compile(r"contains a virus|potentially unwanted software", re.I)),
    ("go_directive_too_new", re.compile(r"requires go >= |go\.mod requires go|toolchain not available|GOTOOLCHAIN=local", re.I)),
    ("missing_go_sum_entry", re.compile(r"missing go\.sum entry|updates to go\.sum needed|go: updates to go\.mod needed", re.I)),
    ("module_not_on_proxy", re.compile(r"(404|410) Not Found|unknown revision|not found: |invalid version|disabled by GOVCS|verifying .*: checksum mismatch|SECURITY ERROR", re.I)),
    # old golang.org/x/tools (< v0.24) uses a trick that newer Go rejects: an old-repo-vs-new-Go failure
    # and old libraries that link into Go runtime internals newer Go removed (seen: godeltaprof)
    ("dep_incompatible_with_new_go", re.compile(r"tokeninternal\.go:\d+:\d+: invalid array length|invalid array length -delta|undefined: runtime_\w+", re.I)),
    ("load_type_error", re.compile(r"There are errors with the provided package patterns|could not import|undefined: |impossible type|cannot use |build constraints exclude all Go files", re.I)),
    ("no_go_packages", re.compile(r"no Go files|matched no packages|pattern \./\.\.\.: directory prefix", re.I)),
]


def classify_failure(stderr: str) -> str:
    for name, pat in FAILURE_PATTERNS:
        if pat.search(stderr):
            return name
    return "other"


GO_DIRECTIVE_RE = re.compile(r"^\s*go\s+(\d+(?:\.\d+){0,2}(?:[a-z]+\d*)?)\s*(?://.*)?$", re.M)
TOOLCHAIN_RE = re.compile(r"^\s*toolchain\s+(\S+)", re.M)


def read_go_directives(go_mod_text: str) -> tuple[str | None, str | None]:
    """Return (go directive, toolchain directive) from go.mod text, by plain text parsing."""
    g = GO_DIRECTIVE_RE.search(go_mod_text)
    t = TOOLCHAIN_RE.search(go_mod_text)
    return (g.group(1) if g else None, t.group(1) if t else None)
