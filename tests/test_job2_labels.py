"""govulncheck JSON parsing and label mapping.

Fixture govulncheck_shuffledns_trimmed.json is REAL output (projectdiscovery/shuffledns v1.1.0,
govulncheck v1.11.0, our DB snapshot), trimmed to a few findings. Edge cases are built inline.
"""

import json
from pathlib import Path

import pytest

from vulnsieve.job2.labels import (
    GovulncheckOutputError,
    classify_failure,
    finding_level,
    iter_messages,
    label_basis,
    parse_output,
    read_go_directives,
)

FIX = Path(__file__).parent / "fixtures" / "job2"
CONFIG = {"config": {"protocol_version": "v1.0.0", "scanner_version": "v1.11.0", "go_version": "go1.27.5",
                     "db_last_modified": "2026-12-04T21:12:45Z"}}


def stream(*msgs) -> str:
    return "\n".join(json.dumps(m, indent=2) for m in msgs)


def finding(osv, module, package=None, function=None, extra_frames=(), version="v1.0.0", fixed=None):
    top = {"module": module, "version": version}
    if package:
        top["package"] = package
    if function:
        top["function"] = function
    f = {"osv": osv, "trace": [top, *extra_frames]}
    if fixed:
        f["fixed_version"] = fixed
    return {"finding": f}


# ------------------------------------------------------------------ real fixture

@pytest.fixture
def real():
    return parse_output((FIX / "govulncheck_shuffledns_trimmed.json").read_text(encoding="utf-8"))


def test_real_config_is_read(real):
    assert real.config["scanner_version"] == "v1.11.0"
    assert real.config["db_last_modified"] == "2026-12-04T21:12:45Z"


def test_real_labels_take_highest_level(real):
    labels = {p.advisory_id: p.label for p in real.pairs}
    assert labels == {"GO-2025-3922": "called", "GO-2024-3333": "imported_only", "GO-2024-3321": "required_only"}


def test_real_called_pair_keeps_full_trace(real):
    p = next(p for p in real.pairs if p.label == "called")
    assert p.module == "github.com/ulikunitz/xz" and p.module_version == "v0.5.11"
    assert p.fixed_version == "v0.5.15"
    assert len(p.traces) == 1 and len(p.traces[0]) == 7
    assert p.traces[0][0]["function"] == "String"  # trace[0] = the vulnerable symbol
    assert p.called_symbols() == ["github.com/ulikunitz/xz.footer.String"]


def test_real_non_called_pairs_have_no_traces(real):
    assert all(p.traces == [] for p in real.pairs if p.label != "called")
    assert real.n_findings == 6 and real.stdlib_findings == 0


# ------------------------------------------------------------------ edge cases

def test_finding_level():
    assert finding_level(finding("A", "m")["finding"]) == "module"
    assert finding_level(finding("A", "m", "m/p")["finding"]) == "package"
    assert finding_level(finding("A", "m", "m/p", "F")["finding"]) == "symbol"


def test_stdlib_and_toolchain_findings_are_dropped_and_counted():
    r = parse_output(stream(CONFIG, finding("GO-1", "stdlib", "net/http", "Serve"),
                            finding("GO-2", "toolchain"), finding("GO-3", "example.com/m")))
    assert [p.advisory_id for p in r.pairs] == ["GO-3"]
    assert r.stdlib_findings == 2 and r.stdlib_advisories == ["GO-1", "GO-2"]


def test_one_advisory_two_modules_gives_two_pairs():
    r = parse_output(stream(CONFIG, finding("GO-1", "a.com/m", "a.com/m", "F"), finding("GO-1", "b.com/m")))
    assert {(p.module, p.label) for p in r.pairs} == {("a.com/m", "called"), ("b.com/m", "required_only")}


def test_several_symbol_traces_are_all_kept_and_order_does_not_matter():
    caller = {"module": "me", "package": "me/cmd", "function": "main"}
    r = parse_output(stream(CONFIG,
                            finding("GO-1", "a.com/m", "a.com/m", "F", [caller]),
                            finding("GO-1", "a.com/m", "a.com/m"),
                            finding("GO-1", "a.com/m"),
                            finding("GO-1", "a.com/m", "a.com/m", "G", [caller])))
    (p,) = r.pairs
    assert p.label == "called" and len(p.traces) == 2
    assert p.called_symbols() == ["a.com/m.F", "a.com/m.G"]


def test_method_symbol_name_uses_receiver():
    f = finding("GO-1", "a.com/m", "a.com/m", "Read")
    f["finding"]["trace"][0]["receiver"] = "*Reader"
    (p,) = parse_output(stream(CONFIG, f)).pairs
    assert p.called_symbols() == ["a.com/m.*Reader.Read"]


def test_no_findings_is_fine():
    r = parse_output(stream(CONFIG, {"progress": {"message": "x"}}, {"osv": {"id": "GO-1"}}))
    assert r.pairs == [] and r.n_findings == 0


@pytest.mark.parametrize("text", ["", "   \n", stream({"progress": {"message": "x"}})])
def test_missing_config_means_empty_or_truncated(text):
    with pytest.raises(GovulncheckOutputError):
        parse_output(text)


def test_cut_off_json_raises():
    text = stream(CONFIG, finding("GO-1", "a.com/m"))[:-10]
    with pytest.raises(GovulncheckOutputError):
        list(iter_messages(text))


def test_finding_without_trace_raises():
    with pytest.raises(GovulncheckOutputError):
        parse_output(stream(CONFIG, {"finding": {"osv": "GO-1", "trace": []}}))


# ------------------------------------------------------------------ label basis (scoreable?)

def adv(*affected):
    return {"id": "GO-X", "affected": list(affected)}


def test_label_basis_symbols():
    a = adv({"module": "m", "packages": [{"path": "m/p", "symbols": ["F"]}]})
    assert label_basis(a, "m") == "symbols"


def test_label_basis_whole_package_if_any_package_lacks_symbols():
    a = adv({"module": "m", "packages": [{"path": "m/p", "symbols": ["F"]}, {"path": "m/q", "symbols": []}]})
    assert label_basis(a, "m") == "whole_package"


def test_label_basis_whole_module_and_per_module():
    a = adv({"module": "m", "packages": []}, {"module": "n", "packages": [{"path": "n", "symbols": ["F"]}]})
    assert label_basis(a, "m") == "whole_module"
    assert label_basis(a, "n") == "symbols"
    assert label_basis(None, "m") == "unknown"


# ------------------------------------------------------------------ failures and go.mod

def test_classify_real_maddy_type_error():
    assert classify_failure((FIX / "stderr_maddy_type_error.txt").read_text(encoding="utf-8")) == "load_type_error"


@pytest.mark.parametrize("stderr,expected", [
    ("go: go.mod requires go >= 1.28 (running go 1.27.5; GOTOOLCHAIN=local)", "go_directive_too_new"),
    ("There are errors with the provided package patterns:\nmissing go.sum entry for module providing package x", "missing_go_sum_entry"),
    ("go: example.com/x@v1.2.3: reading https://proxy.golang.org/...: 410 Gone\n\tnot found: unknown revision", "module_not_on_proxy"),
    ("<gomodcache>/golang.org/x/tools@v0.12.0/internal/tokeninternal/tokeninternal.go:78:9: invalid array length -delta * delta (constant -256 of type int64)", "dep_incompatible_with_new_go"),
    ("go: x@v1: Get \"https://proxy.golang.org/x\": read tcp [::1]:1->[::2]:443: wsarecv: connection reset", "network_error"),
    ("open conf/x.go: Operation did not complete successfully because the file contains a virus or potentially unwanted software.", "blocked_by_antivirus"),
    ("godeltaprof@v0.1.2/internal/pprof/delta_mutex.go:25:20: undefined: runtime_cyclesPerSecond", "dep_incompatible_with_new_go"),
    ("something unexpected", "other"),
])
def test_classify_failure(stderr, expected):
    assert classify_failure(stderr) == expected


def test_read_go_directives():
    assert read_go_directives("module x\n\ngo 1.21.3\n\ntoolchain go1.22.1\n") == ("1.21.3", "go1.22.1")
    assert read_go_directives("module x\ngo 1.19 // comment\n") == ("1.19", None)
    assert read_go_directives("module x\n") == (None, None)
