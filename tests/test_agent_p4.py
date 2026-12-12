"""p4 (DEV prompt version 4 of 4, the last), with a FAKE LLM on the fixture repo. NO network.

1. K block: every interface a vulnerable type is converted to anywhere in the build; a not_called answer needs a
   reason per shown K entry (missing -> called, cause missing_reason)
2. conversions tool takes a list of types        3. chain repair may use one round of tools (2 extra replies, cap 12)
4. p3 stays runnable unchanged (prompt hash, tool specs, packet)   5. prompt hygiene for every version
"""

import json

import pytest

from vulnsieve.agent import agent as AG
from vulnsieve.agent import packet as PK
from vulnsieve.agent import prompt as PR
from vulnsieve.agent import run as RN
from vulnsieve.agent.llm import FakeClient, MeteredLLM, fake_reply
from vulnsieve.agent.packet import build_packet, conv_block, render_packet
from vulnsieve.agent.tools import TOOL_SPECS_P3, tool_specs

from test_agent_loop import GOOD, GROUP, SALT, SVC, VULN, ans, answer

LIB = "example.com/vulndep/lib"
NAMES = [f"{SVC}.Run", f"{SVC}.Run$1", f"{LIB}.Use", f"{VULN}.Parse"]
P3_SHA = "e8e95d1fa94f75e2e42daff5808486297f3948f2a79f05b7ff33a24f81501581"  # the frozen p3 (DEV runs used it)


@pytest.fixture(scope="module")
def tb(agentmod_toolbox):
    return agentmod_toolbox


def llm_with(tmp_path, script):
    fc = FakeClient(list(script))
    return MeteredLLM(client=fc, cache_dir=None, budget=None, pacer=None, log_path=tmp_path / "calls.jsonl"), fc


def cfg(**k):
    return AG.SessionConfig(**{"max_output_tokens": 512, "context_tokens": 60_000, **k})


A3_ITEMS = {"A3-I1": "the interface call in Serve only sees other listeners", "A3-C1": "Start is never run"}


def a3_not_called(**extra_items):
    return ans("A3", "not_called", 0.9, items={**A3_ITEMS, **extra_items})


# --------------------------------------------------------------------------- 1. K block + reasons

def test_k_block_is_shown_in_p4_only(tb):
    p4 = render_packet(build_packet(tb.index, GROUP, tb.dispatching_iface_calls, with_conv=True))
    assert ("A3-K1 *example.com/vulndep/vuln.Listener becomes net.Listener, first in example.com/agentmod/internal/svc.Start "
            "at repo:internal/svc/svc.go:14; net.Listener.Accept is called through in the build "
            "(a vulnerable method of a listed type)") in p4
    p3 = render_packet(build_packet(tb.index, GROUP, tb.dispatching_iface_calls))
    assert "-K1" not in p3 and "interface conversions" not in p3


def test_not_called_with_every_k_reason_stands(tmp_path, tb):
    llm, _ = llm_with(tmp_path, [fake_reply(answer(GOOD[0], GOOD[1], a3_not_called(**{"A3-K1": "no reachable call"}),
                                                   GOOD[3]))])
    d = AG.run_session(GROUP, tb, llm, cfg(chain_repair=False), SALT).decisions[2]
    assert (d.prediction, d.fallback) == ("not_called", None)


def test_not_called_missing_a_k_reason_becomes_called(tmp_path, tb):
    llm, _ = llm_with(tmp_path, [fake_reply(answer(GOOD[0], GOOD[1], a3_not_called(), GOOD[3]))])
    d = AG.run_session(GROUP, tb, llm, cfg(chain_repair=False), SALT).decisions[2]
    assert (d.prediction, d.fallback, d.unaccounted, d.model_verdict) == ("called", "missing_reason", ["A3-K1"],
                                                                          "not_called")
    llm2, _ = llm_with(tmp_path, [fake_reply(answer(GOOD[0], GOOD[1], a3_not_called(**{"A3-K1": "  "}), GOOD[3]))])
    assert AG.run_session(GROUP, tb, llm2, cfg(chain_repair=False), SALT).decisions[2].fallback == "missing_reason"


def test_p3_session_needs_no_k_reason(tmp_path, tb):
    llm, fc = llm_with(tmp_path, [fake_reply(answer(GOOD[0], GOOD[1], a3_not_called(), GOOD[3]))])
    r = AG.run_session(GROUP, tb, llm, cfg(chain_repair=False), SALT, prompt_version="p3")
    assert r.decisions[2].fallback is None and "-K1" not in fc.requests[0]["messages"][1]["content"]


def test_larger_answer_format_still_parses(tmp_path, tb):
    """Invalid-JSON risk of the larger answer: K keys are ordinary "items" keys, extra keys are harmless."""
    items = {**A3_ITEMS, "A3-K1": "x", "A3-K2": "not in the packet: ignored", "note": "free text"}
    llm, _ = llm_with(tmp_path, [fake_reply("```json\n" + answer(GOOD[0], GOOD[1],
                                                                ans("A3", "not_called", 0.9, items=items), GOOD[3]) + "\n```")])
    r = AG.run_session(GROUP, tb, llm, cfg(chain_repair=False), SALT)
    assert r.invalid_json_first == 0 and r.decisions[2].prediction == "not_called"


class StubIndex:
    """conversions(): 13 interfaces for one type; io.Closer and fmt.Stringer are called through; the vulnerable
    method Read is called through x/i.I05."""
    def conversions(self, t):
        rows = []
        for i in range(11):
            for s in range(i % 3 + 1):
                rows.append({"type": "*" + t, "iface": f"x/i.I{i:02d}", "path": f"mod:x/f{s}.go", "line": 10 + s,
                             "pkg": "x/i", "name": "F"})
        rows += [{"type": "*" + t, "iface": "io.Closer", "path": "mod:x/c.go", "line": 1, "pkg": "x/i", "name": "G"},
                 {"type": "*" + t, "iface": "fmt.Stringer", "path": "mod:x/s.go", "line": 2, "pkg": "x/i", "name": "H"}]
        return rows

    def q(self, sql, args):
        if "method IN" in sql:
            assert set(args[1:]) == {"Read"}  # only methods of the converted type, not plain functions
            return [{"method": "Read"}] if args[0] == "x/i.I05" else []
        return [1] if args[0] in ("io.Closer", "fmt.Stringer", "x/i.I05") else []


def test_k_block_cap_and_order():
    task = {"vulnerable": [{"package": "x/v", "symbols": ["T.Read", "Func"]}]}
    convs, total = conv_block(StubIndex(), "A1", task)
    assert total == 13 and len(convs) == PK.MAX_CONV_SHOWN == 8
    # vulnerable method called through first, then called-through interfaces, then by sites
    assert [c.iface for c in convs[:3]] == ["x/i.I05", "fmt.Stringer", "io.Closer"]
    assert convs[0].via == ("Read",) and convs[1].via == () and convs[1].called_through
    assert "x/i.I05.Read is called through in the build" in convs[0].line()
    assert convs[3].n_sites == 3 and [c.id for c in convs] == [f"A1-K{i}" for i in range(1, 9)]
    p = PK.AdvisoryPacket("A1", "GO-X", "x", ["x/v.T.Read"], [], convs=convs, n_conv_total=total)
    text = render_packet([p])
    assert "(K, 8 of 13 interfaces)" in text and "+5 more interfaces not shown; use the conversions tool" in text
    assert p.conv_ids == [f"A1-K{i}" for i in range(1, 9)]


# --------------------------------------------------------------------------- 2. conversions takes a list

def test_conversions_tool_takes_a_list_and_the_old_form(tb):
    both = tb.call("conversions", {"types": [f"{VULN}.Listener", f"{VULN}.Nope"]})
    assert "becomes an interface value" in both and "to net.Listener in example.com/agentmod/internal/svc.Start" in both
    old = tb.call("conversions", {"type": f"{VULN}.Listener"})
    assert old.strip().startswith(f"places where {VULN}.Listener becomes an interface value")
    spec = next(t for t in tool_specs("p4") if t["name"] == "conversions")
    assert list(spec["parameters"]["properties"]) == ["types"]
    assert next(t for t in tool_specs("p3") if t["name"] == "conversions")["parameters"]["properties"] == {"type": {"type": "string"}}


# --------------------------------------------------------------------------- 3. chain repair with tools

def bad_first():
    bad = [f"{SVC}.Start", *NAMES[1:]]  # Start does not call Run$1
    return answer(ans("A1", "called", 0.9, bad), *GOOD[1:])


def test_chain_repair_with_one_tool_round_fixes_the_chain(tmp_path, tb):
    look = fake_reply(tool_calls=[{"name": "callers", "args": {"functions": [f"{SVC}.Run$1"]}}])
    fixed = answer(ans("A1", "called", 0.9, NAMES), *GOOD[1:])
    llm, fc = llm_with(tmp_path, [fake_reply(bad_first()), look, fake_reply(fixed)])
    r = AG.run_session(GROUP, tb, llm, cfg(), SALT)
    assert r.chain_repair_used and r.chain_repair_tool_calls == 1 and r.llm_calls == 3
    assert fc.requests[1]["tools"] and fc.requests[2]["tools"] == []  # tools offered in the repair, then answer-only
    contents = [m["content"] for m in fc.requests[2]["messages"] if m["role"] == "user"]
    i = next(n for n, c in enumerate(contents) if "You may call tools" in c)
    assert contents[-1] == PR.P4_CHAIN_REPAIR_FINAL and i < len(contents) - 1
    assert r.decisions[0].evidence_check["chain_valid"] is True and (r.chains_called_first, r.chains_valid_first) == (3, 0)


def test_chain_repair_verdict_change_is_still_ignored(tmp_path, tb):
    flip = answer(ans("A1", "not_called", 0.99, items={"A1-S1": "x"}), *GOOD[1:])
    llm, _ = llm_with(tmp_path, [fake_reply(bad_first()), fake_reply(flip)])
    r = AG.run_session(GROUP, tb, llm, cfg(), SALT)
    assert r.decisions[0].prediction == "called" and r.chain_repair_verdict_changes >= 1 and r.llm_calls == 2


def test_chain_repair_never_exceeds_max_plus_two(tmp_path, tb):
    loop = [fake_reply(tool_calls=[{"name": "entry_points", "args": {"package": ""}}]) for _ in range(8)]
    look = fake_reply(tool_calls=[{"name": "callers", "args": {"functions": [f"{SVC}.Run$1"]}}])
    llm, _ = llm_with(tmp_path, loop + [fake_reply(bad_first()), fake_reply(bad_first()), look, fake_reply(bad_first())])
    r = AG.run_session(GROUP, tb, llm, cfg(), SALT)  # answer at reply 9, JSON repair... no: valid at 9
    assert r.llm_calls <= AG.SessionConfig().max_llm_calls + AG.REPAIR_EXTRA_REPLIES == 12
    assert r.chain_repair_used and r.answer_now_used


def test_p3_chain_repair_is_unchanged(tmp_path, tb):
    llm, fc = llm_with(tmp_path, [fake_reply(bad_first()), fake_reply(bad_first())])
    r = AG.run_session(GROUP, tb, llm, cfg(), SALT, prompt_version="p3")
    assert r.llm_calls == 2 and fc.requests[1]["tools"] == [] and "Do not call tools" in fc.requests[1]["messages"][-1]["content"]


# --------------------------------------------------------------------------- 4. p3 frozen, runner records version

def test_p3_is_frozen():
    assert PR.prompt_sha256("p3") == P3_SHA and tool_specs("p3") is TOOL_SPECS_P3
    assert PR.PROMPT_VERSION == "p4" and PR.prompt_sha256("p4") != P3_SHA
    assert not PR.PROMPTS["p3"].conv_block and PR.PROMPTS["p4"].conv_block and PR.PROMPTS["p4"].repair_tools


def test_runner_records_the_prompt_version(tmp_path, tb, monkeypatch):
    monkeypatch.setitem(RN.PROVIDER, "fake-model", "gemini")
    monkeypatch.setattr(RN, "limits_for", lambda p, m: {})
    monkeypatch.setattr("vulnsieve.agent.llm.limits_for", lambda p, m: {"rpd": 100})
    for v in ("p3", "p4"):
        RN.run("fake-model", "all", f"r-{v}", client=FakeClient([fake_reply(answer(*GOOD))] * 3), groups=[GROUP],
               toolbox_factory=lambda r, s: tb, results_dir=tmp_path / "res", data_dir=tmp_path / "data",
               cache_dir=tmp_path / "c", budget_file=tmp_path / "b.json", prompt_version=v)
        meta = json.loads((tmp_path / "res" / f"r-{v}" / "run_meta.json").read_text())
        assert meta["prompt_version"] == v and meta["prompt_sha256"] == PR.prompt_sha256(v)


# --------------------------------------------------------------------------- 5. prompt hygiene, every version

def test_every_prompt_version_has_no_dev_names_ids_modules_or_packages():
    from vulnsieve.agent.tasks import read_tasks
    dev = read_tasks("dev")
    bad = {t["repo"].lower() for t in dev} | {t["repo"].split("/")[1].lower() for t in dev}
    bad |= {t["advisory_id"].lower() for t in dev} | {t["module"].lower() for t in dev}
    bad |= {v["package"].lower() for t in dev for v in t["vulnerable"]}
    for ps in PR.PROMPTS.values():
        text = "\n".join([ps.system, ps.user, ps.answer_now, ps.repair, ps.chain_repair, ps.text_tools,
                          ps.chain_repair_final]).lower()
        assert not [x for x in bad if x in text], ps.version
    assert not [m for m in bad if m.startswith("example.org/shapes")]


def test_p4_example_is_invented_and_avoids_the_dev_miss_interfaces():
    added = PR.P4_SYSTEM
    for line in PR.P3_SYSTEM.splitlines():
        added = added.replace(line, "")
    assert "example.org/shapes.Polygon" in added and "sort.Interface" in added
    for iface in ("io.Reader", "io.ReadCloser", "RoundTripper", "error.Error", "fmt."):
        assert iface not in added, iface
