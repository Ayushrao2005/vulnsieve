"""p2 changes (after the p1 pilot), with a FAKE LLM on the fixture repo. NO network.

a. advisory ID accepted as an alias of its key      b. one reply reserved for repair (in test_agent_loop)
c. full package/path.Name accepted by the tools     d. several tools per reply (prompt + counted)
e. invented chain example + one chain-repair turn   f. Groq 400 tool-call parse errors: retry once, then text protocol
"""

import json

import pytest

from vulnsieve.agent import agent as AG
from vulnsieve.agent import prompt as PR
from vulnsieve.agent import run as RN
from vulnsieve.agent import llm as L
from vulnsieve.agent.llm import FakeClient, MeteredLLM, ToolCallParseFailed, fake_reply
from vulnsieve.agent.tools import split_full_name
from vulnsieve.agent.verify import AnswerError, validate_answers

from test_agent_loop import CHAIN, GOOD, GROUP, SALT, SVC, VULN, ans, answer


@pytest.fixture(scope="module")
def tb(agentmod_toolbox):
    return agentmod_toolbox


def llm_with(tmp_path, script):
    fc = FakeClient(list(script))
    return MeteredLLM(client=fc, cache_dir=None, budget=None, pacer=None, log_path=tmp_path / "calls.jsonl"), fc


def cfg(**k):
    return AG.SessionConfig(**{"max_llm_calls": 8, "max_tool_calls": 25, "max_output_tokens": 512,
                               "context_tokens": 60_000, **k})


def valid_called(key):  # a "called" answer whose chain passes the check (A1 = Parse in the fixture)
    return ans(key, "called", 0.9, CHAIN) if key == "A1" else ans(key, "called", 0.7)


# --------------------------------------------------------------------------- a. alias keys

def test_advisory_id_is_accepted_as_alias_parsing_only():
    got = validate_answers({"answers": [ans("GO-T-0001", "called")]}, ["A1", "A2"], {"GO-T-0001": "A1"})
    assert list(got) == ["A1"] and got["A1"]["verdict"] == "called"
    with pytest.raises(AnswerError, match="unknown advisory key"):  # unknown IDs are still refused
        validate_answers({"answers": [ans("GO-T-9999", "called")]}, ["A1"], {"GO-T-0001": "A1"})
    with pytest.raises(AnswerError, match="two answers"):  # ID and key for the same advisory
        validate_answers({"answers": [ans("GO-T-0001", "called"), ans("A1", "called")]}, ["A1"], {"GO-T-0001": "A1"})


def test_session_with_id_keys_is_valid_first_try_and_counted(tmp_path, tb):
    by_id = [dict(a, advisory=t["advisory_id"]) for a, t in zip(GOOD, GROUP["tasks"])]
    llm, _ = llm_with(tmp_path, [fake_reply(answer(*by_id))])
    r = AG.run_session(GROUP, tb, llm, cfg(chain_repair=False), SALT)
    assert (r.invalid_json_first, r.alias_keys_used, r.llm_calls) == (0, 4, 1)
    assert r.decisions[1].prediction == "not_called" and r.decisions[0].evidence_check["chain_valid"] is True


# --------------------------------------------------------------------------- c. full names in tools

def test_split_full_name():
    assert split_full_name("golang.org/x/net/idna", "golang.org/x/net/idna.ToASCII") == ("golang.org/x/net/idna", "ToASCII")
    assert split_full_name("a/b", "a/b.T.M") == ("a/b", "T.M")
    assert split_full_name("", "golang.org/x/net/http2.Framer.ReadFrame") == ("golang.org/x/net/http2", "Framer.ReadFrame")
    assert split_full_name("", "fmt.Println") == ("fmt", "Println")
    for same in [("a/b", "T.M"), ("a/b", "other/pkg.F"), ("", "F"), ("a/b", "a/b.")]:
        assert split_full_name(*same) == same


def test_tools_accept_full_package_path_names(tb):
    short = tb.call("callers", {"package": "example.com/vulndep/lib", "name": "neverCalled"})
    full = tb.call("callers", {"package": "example.com/vulndep/lib", "name": "example.com/vulndep/lib.neverCalled"})
    nopkg = tb.call("callers", {"package": "", "name": "example.com/vulndep/lib.neverCalled"})
    assert not short.startswith("error") and short == full == nopkg
    info = tb.call("function_info", {"package": SVC, "name": f"{SVC}.Run$1"})
    assert info.startswith(f"{SVC}.Run$1 at repo:internal/svc/svc.go")
    assert tb.call("callers", {"package": SVC, "name": "example.com/other.Run"}).startswith("error: no function")


def test_tool_errors_are_counted_apart_from_broken_calls(tmp_path, tb):
    llm, _ = llm_with(tmp_path, [
        fake_reply(tool_calls=[{"name": "callers", "args": {"package": SVC, "name": "NoSuchFunc"}, "id": "a"},
                               {"name": "read_file", "args": {"path": "repo:missing.go", "start": 1, "end": 5}, "id": "b"},
                               {"name": "nope_tool", "args": {}, "id": "c"},
                               {"name": "callers", "args": {"package": SVC, "name": "Run"}, "id": "d"}]),
        fake_reply(answer(*GOOD))])
    r = AG.run_session(GROUP, tb, llm, cfg(chain_repair=False), SALT)
    assert (r.tool_calls, r.broken_tool_calls, r.tool_errors, r.tool_replies) == (4, 1, 2, 1)


# --------------------------------------------------------------------------- d. parallel tool calls

def test_prompt_allows_several_tools_per_reply_and_states_answer_reply():
    s = PR.system_prompt(8, 25, 7)
    assert "SEVERAL tools in one reply" in s and "asked for the answer at reply 7" in s
    assert PR.PROMPT_VERSION in ("p2", "p3", "p4")


def test_several_tool_calls_in_one_reply_all_run_before_the_next_reply(tmp_path, tb):
    many = [{"name": "callers", "args": {"package": "example.com/vulndep/lib", "name": n}, "id": f"c{i}"}
            for i, n in enumerate(["Use", "neverCalled", "Use"])]
    llm, fc = llm_with(tmp_path, [fake_reply(tool_calls=many), fake_reply(answer(*GOOD))])
    r = AG.run_session(GROUP, tb, llm, cfg(chain_repair=False), SALT)
    assert (r.tool_calls, r.tool_replies, r.llm_calls) == (3, 1, 2)
    assert [m["tool_call_id"] for m in fc.requests[1]["messages"] if m["role"] == "tool"] == ["c0", "c1", "c2"]


# --------------------------------------------------------------------------- e. evidence chain

def bad_chain():
    bad = [dict(s) for s in CHAIN]
    bad[0]["function"], bad[0]["line"] = f"{SVC}.Start", 14  # Start does not call Run$1
    return bad


def test_chain_example_is_invented_and_in_call_order():
    s = PR.SYSTEM_TEMPLATE
    assert "Example (invented" in s and "example.com/shop/cmd/server.main" in s
    assert s.index("example.com/shop/cmd/server.main") < s.index("example.org/parser.Decode")


def test_chain_repair_turn_fixes_evidence_only(tmp_path, tb):
    first = answer(ans("A1", "called", 0.9, bad_chain()), *GOOD[1:2], valid_called("A3"), valid_called("A4"))
    # the repair reply fixes A1's chain; it also tries to flip A3 (not in the problem list: ignored)
    fixed = answer(ans("A1", "called", 0.9, CHAIN), GOOD[1], ans("A3", "not_called", 0.9), valid_called("A4"))
    llm, fc = llm_with(tmp_path, [fake_reply(first), fake_reply(fixed)])
    r = AG.run_session(GROUP, tb, llm, cfg(), SALT, prompt_version="p3")
    d = {x.advisory_id: x for x in r.decisions}
    assert r.chain_repair_used and r.llm_calls == 2 and r.chains_called_first == 3
    assert d["GO-T-0001"].evidence_check["chain_valid"] is True and d["GO-T-0001"].prediction == "called"
    assert d["GO-T-0003"].prediction == "called"  # the flip in the repair reply is not used
    msg = fc.requests[1]["messages"][-1]["content"]
    assert fc.requests[1]["tools"] == [] and "<<<UNTRUSTED-" in msg  # problems are wrapped (they echo model text)
    assert "A1: " in msg and "does not call or use step 2" in msg and "A3:" in msg  # A3/A4 have empty chains


def test_chain_repair_never_changes_a_prediction(tmp_path, tb):
    first = answer(ans("A1", "called", 0.6, bad_chain()), *GOOD[1:])
    flip = answer(ans("A1", "not_called", 0.95, items={"A1-S1": "x"}), *GOOD[1:])
    llm, _ = llm_with(tmp_path, [fake_reply(first), fake_reply(flip)])
    r = AG.run_session(GROUP, tb, llm, cfg(), SALT)
    d = r.decisions[0]
    assert (d.prediction, d.model_verdict, d.score) == ("called", "called", 0.6)
    assert d.evidence_check["chain_valid"] is False and r.chain_repair_verdict_changes >= 1


def test_invalid_chain_repair_reply_keeps_the_first_answer(tmp_path, tb):
    llm, _ = llm_with(tmp_path, [fake_reply(answer(ans("A1", "called", 0.9, bad_chain()), *GOOD[1:])), fake_reply("sorry")])
    r = AG.run_session(GROUP, tb, llm, cfg(), SALT)
    assert r.chain_repair_used and {d.fallback for d in r.decisions} == {None}
    assert r.decisions[1].prediction == "not_called" and r.invalid_json_first == 0


def test_no_chain_repair_without_a_reply_left_or_when_chains_are_valid(tmp_path, tb):
    llm, _ = llm_with(tmp_path, [fake_reply(answer(ans("A1", "called", 0.9, bad_chain()), *GOOD[1:]))])
    r = AG.run_session(GROUP, tb, llm, cfg(max_llm_calls=1), SALT, prompt_version="p3")
    assert not r.chain_repair_used and r.llm_calls == 1
    ok = answer(valid_called("A1"), GOOD[1], ans("A3", "not_called", 0.9, items={"A3-I1": "x", "A3-C1": "y"}),
                ans("A4", "not_called", 0.9, items={"A4-V1": "z"}))
    llm2, _ = llm_with(tmp_path, [fake_reply(ok)])
    r2 = AG.run_session(GROUP, tb, llm2, cfg(), SALT, prompt_version="p3")
    assert not r2.chain_repair_used and (r2.chains_called_first, r2.chains_valid_first) == (1, 1)


# --------------------------------------------------------------------------- f. Groq 400 tool-call parse errors

class Resp:
    def __init__(self, code, body):
        self.status_code, self._b, self.headers = code, body, {}

    def json(self):
        return self._b


def test_classify_groq_tool_parse_400():
    for kind in ("tool_use_failed", "output_parse_failed"):
        with pytest.raises(ToolCallParseFailed):
            L.classify(Resp(400, {"error": {"code": kind, "message": "Failed to call a function"}}))
    with pytest.raises(L.LLMError) as e:
        L.classify(Resp(400, {"error": {"code": "invalid_request_error"}}))
    assert not isinstance(e.value, ToolCallParseFailed)


def test_metered_retries_a_tool_parse_400_exactly_once(tmp_path):
    ok = MeteredLLM(client=FakeClient([ToolCallParseFailed("HTTP 400 tool_use_failed"), fake_reply("hi")]),
                    cache_dir=None, budget=None, pacer=None, log_path=tmp_path / "c.jsonl")
    assert ok.chat([{"role": "user", "content": "x"}], [], 10).text == "hi" and ok.parse_retries == 1
    assert json.loads((tmp_path / "c.jsonl").read_text().splitlines()[0])["parse_retry"] is True
    bad = MeteredLLM(client=FakeClient([ToolCallParseFailed("a"), ToolCallParseFailed("b"), fake_reply("never")]),
                     cache_dir=None, budget=None, pacer=None, log_path=None)
    with pytest.raises(ToolCallParseFailed):
        bad.chat([{"role": "user", "content": "x"}], [], 10)
    assert bad.client.script and bad.parse_retries == 1  # the third item was never requested


def test_session_switches_to_text_tool_protocol_after_the_retry_fails(tmp_path, tb):
    text_call = json.dumps({"tool_calls": [{"name": "callers", "args": {"package": "example.com/vulndep/lib",
                                                                      "name": "neverCalled"}},
                                           {"name": "entry_points"}]})  # second call has no args: broken
    llm, fc = llm_with(tmp_path, [ToolCallParseFailed("x"), ToolCallParseFailed("y"), fake_reply(text_call),
                                  fake_reply(answer(*GOOD))])
    r = AG.run_session(GROUP, tb, llm, cfg(chain_repair=False), SALT)
    assert r.text_protocol and r.parse_retries == 1 and r.error is None
    assert (r.tool_calls, r.broken_tool_calls, r.llm_calls) == (2, 1, 2)
    assert r.decisions[1].prediction == "not_called"
    later = fc.requests[2:]
    assert all(q["tools"] == [] for q in later)
    msgs = later[-1]["messages"]
    assert "TOOL PROTOCOL (plain text)" in msgs[0]["content"] and not any(m["role"] == "tool" for m in msgs)
    res_msg = [m for m in msgs if m.get("tool_result")][0]["content"]
    assert "callers of example.com/vulndep/lib.neverCalled" in res_msg and res_msg.count("<<<UNTRUSTED-") == 2


def test_text_protocol_conversion_and_second_failure_is_llm_error(tmp_path, tb):
    conv = AG.to_text_protocol([
        {"role": "system", "content": "S"}, {"role": "user", "content": "U"},
        {"role": "assistant", "content": None, "tool_calls": [{"id": "1", "name": "callers", "args": {"package": "p", "name": "n"}}]},
        {"role": "tool", "tool_call_id": "1", "name": "callers", "content": "<<<UNTRUSTED-n\nres\nUNTRUSTED-n>>>"}])
    assert [m["role"] for m in conv] == ["system", "user", "assistant", "user"] and conv[3]["tool_result"]
    assert json.loads(conv[2]["content"]) == {"tool_calls": [{"name": "callers", "args": {"package": "p", "name": "n"}}]}
    llm, _ = llm_with(tmp_path, [ToolCallParseFailed("1"), ToolCallParseFailed("2"), ToolCallParseFailed("3"),
                                 ToolCallParseFailed("4")])
    r = AG.run_session(GROUP, tb, llm, cfg(), SALT)
    assert r.text_protocol and {d.fallback for d in r.decisions} == {"llm_error"}
    assert r.error.startswith("ToolCallParseFailed")


def test_text_tool_call_parser():
    assert AG.parse_text_tool_calls('```json\n{"tool_calls": [{"name": "a", "args": {}}]}\n```')[0]["name"] == "a"
    assert AG.parse_text_tool_calls('{"answers": []}') is None and AG.parse_text_tool_calls("hello") is None
    assert AG.parse_text_tool_calls('{"tool_calls": ["x"]}')[0]["args_error"]


# --------------------------------------------------------------------------- prompt hygiene and pilot 2

def test_p2_prompt_has_no_dev_names_ids_modules_or_packages():
    from vulnsieve.agent.tasks import read_tasks
    text = "\n".join([PR.SYSTEM_TEMPLATE, PR.USER_TEMPLATE, PR.ANSWER_NOW, PR.REPAIR, PR.CHAIN_REPAIR,
                      PR.TEXT_TOOLS]).lower()
    dev = read_tasks("dev")
    bad = {t["repo"].lower() for t in dev} | {t["repo"].split("/")[1].lower() for t in dev}
    bad |= {t["advisory_id"].lower() for t in dev} | {t["module"].lower() for t in dev}
    bad |= {v["package"].lower() for t in dev for v in t["vulnerable"]}
    assert not [x for x in bad if x in text]
    for example in ("example.com/shop", "example.org/parser"):  # the invented example is not a DEV module
        assert not [m for m in bad if m.startswith(example) or example.startswith(m + "/")]


def test_pilot2_is_seeded_fresh_and_disjoint_from_pilot1():
    gs = [{"group_id": f"g{i:02d}"} for i in range(54)]
    p1 = {g["group_id"] for g in RN.select_groups(gs, "pilot")}
    p2 = RN.select_groups(gs, "pilot2")
    ids = {g["group_id"] for g in p2}
    assert len(ids) == 5 and not ids & p1 and p2 == RN.select_groups(list(reversed(gs)), "pilot2")
    sub = [f"s{i:02d}" for i in range(20)]
    s2 = RN.pilot2_ids(sub, sub[:5])
    assert len(set(s2)) == 5 and not set(s2) & set(sub[:5]) and set(s2) <= set(sub)
    assert RN.seed_of("pilot2") == RN.PILOT2_SEED != RN.PILOT_SEED and RN.seed_of("all") is None
    assert RN.PROVIDER["qwen/qwen3.8-27b"] == "groq"
