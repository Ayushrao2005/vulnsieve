"""p3 changes (after the p2 pilot), with a FAKE LLM on the fixture repo. NO network.

1. evidence = function names only; code fills in call sites from the index and checks every link
2. function_info / callers take a list of functions        3. helpful errors (close names, a type's methods)
4. 10 replies / 30 tool calls (answer at reply 9)          5. text protocol: first JSON object only; gpt-oss reasoning_effort
"""

import json

import pytest

from vulnsieve.agent import agent as AG
from vulnsieve.agent import llm as L
from vulnsieve.agent import prompt as PR
from vulnsieve.agent import run as RN
from vulnsieve.agent.llm import FakeClient, MeteredLLM, ToolCallParseFailed, fake_reply
from vulnsieve.agent.tools import MAX_BATCH, resolve_full_name
from vulnsieve.agent.verify import AnswerError, check_evidence, extract_json, validate_answers

from test_agent_loop import GOOD, GROUP, SALT, SVC, VULN, ans, answer

LIB = "example.com/vulndep/lib"
NAMES = [f"{SVC}.Run", f"{SVC}.Run$1", f"{LIB}.Use", f"{VULN}.Parse"]  # entry -> closure -> dependency -> vulnerable


@pytest.fixture(scope="module")
def tb(agentmod_toolbox):
    return agentmod_toolbox


def llm_with(tmp_path, script):
    fc = FakeClient(list(script))
    return MeteredLLM(client=fc, cache_dir=None, budget=None, pacer=None, log_path=tmp_path / "calls.jsonl"), fc


def cfg(**k):
    return AG.SessionConfig(**{"max_output_tokens": 512, "context_tokens": 60_000, **k})


# --------------------------------------------------------------------------- 1. evidence by name

def test_chain_of_names_is_checked_and_sites_filled_by_code(tb):
    ec = check_evidence(tb.index, tb.sandbox, NAMES, "called", [f"{VULN}.Parse"])
    assert ec.chain_valid and ec.n_valid == 4 and len(ec.sites) == 3
    assert [s["kind"] for s in ec.sites] == ["call", "call", "call"]  # Run calls its closure directly
    assert all(s["path"].startswith("repo:") and s["line"] > 0 for s in ec.sites)
    assert ec.sites[2]["src"] == f"{LIB}.Use" and ec.sites[2]["dst"] == f"{VULN}.Parse"


@pytest.mark.parametrize("names,problem", [
    (NAMES[1:], "is not an entry point"),
    (NAMES[:-1], "is not one of the vulnerable symbols"),
    (list(reversed(NAMES)), "does not call or use"),
    ([f"{SVC}.Start", *NAMES[1:]], "step 1 (example.com/agentmod/internal/svc.Start) does not call or use step 2"),
    ([*NAMES[:2], f"{LIB}.Usee", NAMES[3]], "not in this build"),
    ([], "empty"),
])
def test_bad_chains_are_explained(tb, names, problem):
    ec = check_evidence(tb.index, tb.sandbox, names, "called", [f"{VULN}.Parse"])
    assert ec.chain_valid is False and problem in " | ".join(ec.problems + ec.chain_problems)


def test_answers_take_names_and_old_step_objects_are_read_by_name():
    got = validate_answers({"answers": [ans("A1", "called", 0.9, NAMES)]}, ["A1"])
    assert got["A1"]["evidence"] == NAMES
    old = [{"function": n, "path": "repo:x.go", "line": 1} for n in NAMES]
    assert validate_answers({"answers": [ans("A1", "called", 0.9, old)]}, ["A1"])["A1"]["evidence"] == NAMES
    for bad in ["x", [1], [""], [{"path": "repo:x"}]]:
        with pytest.raises(AnswerError, match="evidence"):
            validate_answers({"answers": [{**ans("A1", "called"), "evidence": bad}]}, ["A1"])


def test_session_with_name_chain_needs_no_chain_repair(tmp_path, tb):
    llm, _ = llm_with(tmp_path, [fake_reply(answer(ans("A1", "called", 0.9, NAMES), *GOOD[1:2],
                                                   ans("A3", "not_called", 0.9, items={"A3-I1": "x", "A3-C1": "y"}),
                                                   ans("A4", "not_called", 0.9, items={"A4-V1": "z"})))])
    r = AG.run_session(GROUP, tb, llm, cfg(), SALT)
    d = r.decisions[0]
    assert not r.chain_repair_used and (r.chains_called_first, r.chains_valid_first) == (1, 1)
    assert d.evidence_check["chain_valid"] and len(d.evidence_check["sites"]) == 3


def test_prompt_asks_for_names_only():
    s = PR.PROMPTS["p3"].system
    assert PR.PROMPTS["p3"].version == "p3" and '"evidence": ["full/package/path.Name"' in s
    assert "no files or lines" in s and '"line"' not in s
    assert '["example.com/shop/cmd/server.main", "example.com/shop/internal/api.Handle", "example.org/parser.Decode"]' in s


# --------------------------------------------------------------------------- 2. batched lookups

def test_callers_and_function_info_take_a_list(tb):
    out = tb.call("callers", {"functions": [f"{LIB}.neverCalled", f"{VULN}.Parse", f"{LIB}.neverCalled"]})
    assert out.count("callers of ") == 2  # duplicates asked once
    info = tb.call("function_info", {"functions": NAMES})
    assert info.count(" at repo:") == 4 and "entry_point=yes" in info
    assert tb.call("callers", {"functions": f"{VULN}.Parse"}).startswith(f"callers of {VULN}.Parse")  # one string is ok
    too_many = tb.call("callers", {"functions": [f"{VULN}.Parse"] * (MAX_BATCH + 1)})
    assert too_many.startswith("error:") and f"at most {MAX_BATCH}" in too_many
    assert tb.call("callers", {"functions": []}).startswith("error:")
    assert "list of up to 10 functions" in PR.SYSTEM_TEMPLATE.replace("LIST", "list")


def test_partial_batch_failure_answers_the_rest_and_counts_one_tool_error(tmp_path, tb):
    out = tb.call("callers", {"functions": [f"{VULN}.Parse", f"{VULN}.Nope"]})
    assert out.startswith(f"callers of {VULN}.Parse") and "\nerror: no function" in out
    llm, _ = llm_with(tmp_path, [fake_reply(tool_calls=[{"name": "callers", "args": {"functions": [f"{VULN}.Parse", f"{VULN}.Nope"]}}]),
                                 fake_reply(answer(*GOOD))])
    r = AG.run_session(GROUP, tb, llm, cfg(chain_repair=False), SALT)
    assert (r.tool_calls, r.tool_errors, r.broken_tool_calls) == (1, 1, 0)


# --------------------------------------------------------------------------- 3. helpful errors

def test_unknown_name_suggests_close_names_and_type_lists_methods(tb):
    typo = tb.call("callers", {"functions": [f"{LIB}.neverCaled"]})
    assert "no function" in typo and f"Closest existing names: {LIB}.neverCalled" in typo
    typ = tb.call("function_info", {"functions": [f"{VULN}.Listener"]})
    assert "is a type; its methods:" in typ and f"{VULN}.Listener.Accept" in typ
    nopkg = tb.call("callers", {"functions": ["example.com/vulndepp/vuln.Parse"]})
    assert "error: no function" in nopkg and ("Closest existing names" in nopkg or "No package" in nopkg)
    # the type written into the package (seen in the p2 pilot) still resolves through the old form
    assert tb.call("callers", {"package": f"{VULN}.Listener", "name": "Accept"}).startswith(f"callers of {VULN}.Listener.Accept")


def test_resolve_full_name_handles_dots_in_the_last_path_segment():
    class Ix:
        def find_fn(self, pkg, name):
            return [{"id": 1}] if (pkg, name) == ("gopkg.in/yaml.v3", "Decoder.Decode") else []
    assert resolve_full_name(Ix(), "gopkg.in/yaml.v3.Decoder.Decode") == [{"id": 1}]
    assert resolve_full_name(Ix(), "gopkg.in/yaml.v3") == [] and resolve_full_name(Ix(), "nodot") == []


# --------------------------------------------------------------------------- 4. turn budget

def test_p3_turn_budget():
    for c in RN.CONFIGS.values():
        assert (c.max_llm_calls, c.max_tool_calls, c.answer_at) == (10, 30, 9)
    assert "asked for the answer at reply 9" in PR.system_prompt(10, 30, 9)


# --------------------------------------------------------------------------- 5. text protocol and reasoning effort

def test_text_protocol_reads_only_the_first_json_object():
    calls = AG.parse_text_tool_calls('{"tool_calls": [{"name": "a", "args": {}}]}{"tool_calls": [{"name": "b", "args": {}}]}')
    assert [c["name"] for c in calls] == ["a"]
    assert AG.parse_text_tool_calls('Sure: {"tool_calls": [{"name": "a", "args": {}}]} done')[0]["name"] == "a"
    assert AG.parse_text_tool_calls('{"tool_calls": [{"name": "a"') is None  # incomplete
    assert extract_json('{"answers": []} trailing {"x": 1}', first_object=True) == {"answers": []}
    with pytest.raises(AnswerError):  # native sessions keep the strict rule
        extract_json('{"answers": []} trailing', first_object=False)


def test_text_session_tool_call_followed_by_junk_and_answer_followed_by_junk(tmp_path, tb):
    looped = json.dumps({"tool_calls": [{"name": "callers", "args": {"functions": [f"{LIB}.neverCalled"]}}]})
    llm, fc = llm_with(tmp_path, [ToolCallParseFailed("x"), ToolCallParseFailed("y"), fake_reply(looped + looped[:30]),
                                  fake_reply(answer(*GOOD) + '\n{"tool_calls": []}')])
    r = AG.run_session(GROUP, tb, llm, cfg(chain_repair=False), SALT)
    assert r.text_protocol and (r.tool_calls, r.invalid_json_first) == (1, 0)
    assert r.decisions[1].prediction == "not_called"
    assert "Write exactly ONE JSON object per reply" in fc.requests[-1]["messages"][0]["content"]


def test_groq_body_sets_reasoning_effort_for_gpt_oss_only():
    assert L.REASONING_EFFORT["openai/gpt-oss-120b"] == "medium"
    g = L.GroqClient("openai/gpt-oss-120b", "k", reasoning_effort="medium").request_body([{"role": "user", "content": "x"}], [], 10)
    assert g["reasoning_effort"] == "medium"
    q = L.GroqClient("qwen/qwen3.8-27b", "k").request_body([{"role": "user", "content": "x"}], [], 10)
    assert "reasoning_effort" not in q
    assert "reasoning_effort" not in json.dumps(L.GeminiClient("m", "k").request_body([{"role": "user", "content": "x"}], [], 10))


# --------------------------------------------------------------------------- budget file shared by parallel runs

def test_budget_updates_from_two_processes_are_not_lost(tmp_path):
    import subprocess, sys
    code = ("import sys; from pathlib import Path; from vulnsieve.agent.llm import DailyBudget\n"
            "b = DailyBudget(Path(sys.argv[1]), sys.argv[2], 'm', {})\n"
            "for _ in range(200): b.add(1, 10)\n")
    path = tmp_path / "budget.json"
    ps = [subprocess.Popen([sys.executable, "-c", code, str(path), prov]) for prov in ("gemini", "groq", "gemini")]
    assert all(p.wait(timeout=120) == 0 for p in ps)
    d = json.loads(path.read_text())
    gem = next(iter(d["gemini/m"].values()))
    assert gem == {"requests": 400, "tokens": 4000} and next(iter(d["groq/m"].values()))["requests"] == 200
    assert not path.with_suffix(".lock").exists()
