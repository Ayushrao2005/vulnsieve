"""LLM clients and their layers (cache, budget, pacing, retries, version guard, log). NO network."""

import email.utils
import json

import pytest

from vulnsieve.agent import llm as L
from vulnsieve.agent.tools import TOOL_SPECS

KEY_G = "gsk_" + "k" * 40
KEY_M = "AIza" + "m" * 35


class Resp:
    def __init__(self, status, body, headers=None):
        self.status_code, self._body, self.headers = status, body, headers or {}

    def json(self):
        return self._body


def recorder(*responses):
    seen = []

    def post(url, json, timeout, headers):
        seen.append({"url": url, "json": json, "headers": headers})
        return responses[min(len(seen) - 1, len(responses) - 1)]
    return post, seen


MSGS = [
    {"role": "system", "content": "SYS"},
    {"role": "user", "content": "Q"},
    {"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "name": "callers", "args": {"package": "p", "name": "F"}}]},
    {"role": "tool", "tool_call_id": "c1", "name": "callers", "content": "R1"},
]


# --------------------------------------------------------------------------- Groq

def test_groq_body_and_parse():
    post, seen = recorder(Resp(200, {"model": "openai/gpt-oss-120b", "usage": {"prompt_tokens": 50, "completion_tokens": 7},
                                     "choices": [{"finish_reason": "tool_calls", "message": {"content": None, "tool_calls": [
                                         {"id": "x", "function": {"name": "read_file", "arguments": '{"path":"repo:a.go","start":1,"end":2}'}},
                                         {"id": "y", "function": {"name": "callers", "arguments": "{not json"}}]}}]}))
    c = L.GroqClient("openai/gpt-oss-120b", KEY_G, post=post)
    body = c.request_body(MSGS, TOOL_SPECS, 512)
    assert body["tools"][0]["type"] == "function" and body["max_completion_tokens"] == 512
    assert body["messages"][2]["tool_calls"][0]["function"]["arguments"] == '{"package": "p", "name": "F"}'
    assert body["messages"][3] == {"role": "tool", "tool_call_id": "c1", "content": "R1"}
    r = c.send(body)
    assert (r.tokens_in, r.tokens_out, r.reported_model) == (50, 7, "openai/gpt-oss-120b")
    assert r.tool_calls[0]["args"] == {"path": "repo:a.go", "start": 1, "end": 2}
    assert r.tool_calls[1]["args"] is None and "not valid JSON" in r.tool_calls[1]["args_error"]
    assert KEY_G not in seen[0]["url"] and seen[0]["headers"]["Authorization"] == f"Bearer {KEY_G}"


# --------------------------------------------------------------------------- Gemini

def test_gemini_body_groups_tool_results_strips_schema_and_replays_raw():
    c = L.GeminiClient("gemini-3.5-flash-lite", KEY_M)
    raw = [{"functionCall": {"name": "callers", "args": {}}, "thoughtSignature": "sig=="}]
    msgs = MSGS[:2] + [{"role": "assistant", "content": None, "raw": raw,
                        "tool_calls": [{"id": "a", "name": "callers", "args": {}}, {"id": "b", "name": "callers", "args": {}}]},
                       {"role": "tool", "tool_call_id": "a", "name": "callers", "content": "R1", "gemini_id": "g1"},
                       {"role": "tool", "tool_call_id": "b", "name": "callers", "content": "R2"}]
    b = c.request_body(msgs, TOOL_SPECS, 256)
    assert b["systemInstruction"]["parts"][0]["text"] == "SYS"
    assert b["contents"][1] == {"role": "model", "parts": raw}  # thought signature replayed unchanged
    assert [p["functionResponse"]["response"]["result"] for p in b["contents"][2]["parts"]] == ["R1", "R2"]
    assert b["contents"][2]["parts"][0]["functionResponse"]["id"] == "g1"
    assert "additionalProperties" not in json.dumps(b["tools"])


def test_gemini_parse_skips_thoughts_counts_thinking_tokens():
    post, seen = recorder(Resp(200, {"modelVersion": "gemini-3.5-flash-lite", "candidates": [{"finishReason": "STOP", "content": {"parts": [
        {"text": "thinking...", "thought": True}, {"text": '{"verdicts": []}'},
        {"functionCall": {"name": "callers", "args": {"package": "p", "name": "F"}, "id": "fc1"}}]}}],
        "usageMetadata": {"promptTokenCount": 900, "candidatesTokenCount": 40, "thoughtsTokenCount": 60}}))
    c = L.GeminiClient("gemini-3.5-flash-lite", KEY_M, post=post)
    r = c.send(c.request_body(MSGS[:2], [], 64))
    assert r.text == '{"verdicts": []}' and r.tokens_out == 100 and r.tokens_in == 900
    assert r.tool_calls[0]["gemini_id"] == "fc1" and r.raw[0]["thought"] is True
    assert KEY_M not in seen[0]["url"] and seen[0]["headers"]["x-goog-api-key"] == KEY_M


# --------------------------------------------------------------------------- error classification

def test_classify():
    with pytest.raises(L.RetryableError) as e:
        L.classify(Resp(429, {"error": {"status": "RESOURCE_EXHAUSTED"}}, {"Retry-After": "7"}))
    assert e.value.retry_after == 7.0
    with pytest.raises(L.DailyQuotaExhausted):
        L.classify(Resp(429, {"error": {"details": [{"violations": [{"quotaId": "GenerateRequestsPerDayPerProjectPerModel"}]}]}}))
    with pytest.raises(L.DailyQuotaExhausted):
        L.classify(Resp(429, {"error": {"message": "Rate limit reached ... on requests per day (RPD): Limit 1000"}}))
    with pytest.raises(L.RequestTooLarge):
        L.classify(Resp(413, {"error": {"message": "Request too large for model ... tokens per minute (TPM)"}}))
    with pytest.raises(L.RetryableError):
        L.classify(Resp(503, {}))
    with pytest.raises(L.LLMError) as e:
        L.classify(Resp(400, {"error": {"status": "INVALID_ARGUMENT", "message": f"bad key {KEY_M}"}}))
    assert not isinstance(e.value, L.RetryableError) and KEY_M not in str(e.value) and "bad key" not in str(e.value)


def test_retry_after_http_date():
    future = email.utils.formatdate(1_000_030, usegmt=True)
    assert L.parse_retry_after(future, now=1_000_000) == pytest.approx(30, abs=1)
    assert L.parse_retry_after(None) is None and L.parse_retry_after("soon") is None


# --------------------------------------------------------------------------- MeteredLLM layers

def metered(tmp_path, script, limits=None, **kw):
    sleeps = []
    fc = L.FakeClient(list(script))
    budget = L.DailyBudget(tmp_path / "budget.json", "fake", "fake-model",
                           limits or {"rpd": 100, "tpd": 1_000_000}, clock=lambda: 1_700_000_000)
    m = L.MeteredLLM(client=fc, cache_dir=tmp_path / "cache", budget=budget, pacer=None,
                     log_path=tmp_path / "calls.jsonl", sleep=sleeps.append, **kw)
    return m, fc, sleeps, budget


def test_retries_honour_retry_after_then_backoff(tmp_path):
    m, fc, sleeps, budget = metered(tmp_path, [L.RetryableError("HTTP 429", 7.0), L.RetryableError("HTTP 503"),
                                                L.fake_reply("ok")])
    r = m.chat(MSGS[:2], [], 64)
    assert r.text == "ok" and r.attempts == 3
    assert sleeps[0] == 7.0 and 4.0 <= sleeps[1] < 5.0  # Retry-After first, then 2**2 + jitter
    assert budget.usage()["requests"] == 3  # failed requests count against requests-per-day


def test_gives_up_after_max_attempts(tmp_path):
    m, fc, sleeps, _ = metered(tmp_path, [L.RetryableError("HTTP 503")] * L.MAX_ATTEMPTS)
    with pytest.raises(L.LLMError, match="gave up"):
        m.chat(MSGS[:2], [], 64)
    assert len(sleeps) == L.MAX_ATTEMPTS - 1 and all(s <= L.MAX_WAIT_S for s in sleeps)


@pytest.mark.parametrize("exc", [L.DailyQuotaExhausted("HTTP 429 daily"), L.RequestTooLarge("413"), L.LLMError("HTTP 400")])
def test_no_retry_for_daily_quota_too_large_and_4xx(tmp_path, exc):
    m, fc, sleeps, _ = metered(tmp_path, [exc, L.fake_reply("never")])
    with pytest.raises(type(exc)):
        m.chat(MSGS[:2], [], 64)
    assert sleeps == [] and len(fc.requests) == 1


def test_cache_hit_miss_and_version_check(tmp_path):
    m, fc, _, _ = metered(tmp_path, [L.fake_reply("first"), L.fake_reply("second")])
    assert m.chat(MSGS[:2], [], 64).text == "first"
    r = m.chat(MSGS[:2], [], 64)
    assert r.text == "first" and r.cache_hit and len(fc.requests) == 1
    assert m.chat(MSGS[:2] + [{"role": "user", "content": "more"}], [], 64).text == "second"  # different prompt
    # a later run that expects a different model version must not reuse the cached answer
    m2, fc2, _, _ = metered(tmp_path, [L.fake_reply("fresh", reported_model="fake-model-002")],
                            expected_version="fake-model-002")
    assert m2.chat(MSGS[:2], [], 64).text == "fresh" and len(fc2.requests) == 1


def test_model_change_mid_run_stops(tmp_path):
    m, _, _, _ = metered(tmp_path, [L.fake_reply("a", reported_model="v1"), L.fake_reply("b", reported_model="v2")])
    m.chat(MSGS[:2], [], 64)
    with pytest.raises(L.ModelChanged, match="v1 -> v2"):
        m.chat(MSGS[:1] + [{"role": "user", "content": "other"}], [], 64)
    log = [json.loads(x) for x in (tmp_path / "calls.jsonl").read_text().splitlines()]
    assert log[-1]["error"].startswith("ModelChanged") and log[-1]["model_reported"] == "v2"


def test_daily_budget_stops_at_90_percent_and_persists(tmp_path):
    m, fc, _, budget = metered(tmp_path, [L.fake_reply(str(i)) for i in range(20)], limits={"rpd": 10, "tpd": None})
    for i in range(9):
        m.chat([{"role": "user", "content": f"q{i}"}], [], 8)
    with pytest.raises(L.BudgetStop, match="9/10"):
        m.chat([{"role": "user", "content": "q9"}], [], 8)
    again = L.DailyBudget(tmp_path / "budget.json", "fake", "fake-model", {"rpd": 10}, clock=lambda: 1_700_000_000)
    assert again.usage()["requests"] == 9
    tomorrow = L.DailyBudget(tmp_path / "budget.json", "fake", "fake-model", {"rpd": 10},
                             clock=lambda: 1_700_000_000 + 86_400)
    assert tomorrow.usage()["requests"] == 0


def test_token_budget(tmp_path):
    m, _, _, _ = metered(tmp_path, [L.fake_reply("a", tokens_in=950, tokens_out=0)], limits={"rpd": None, "tpd": 1000})
    m.chat([{"role": "user", "content": "x"}], [], 8)
    with pytest.raises(L.BudgetStop, match="token"):
        m.chat([{"role": "user", "content": "y"}], [], 8)


def test_pacer_rpm_and_tpm():
    t = [0.0]
    slept = []

    def sleep(s):
        slept.append(s)
        t[0] += s
    p = L.MinutePacer(rpm=2, tpm=1000, clock=lambda: t[0], sleep=sleep)
    for _ in range(2):
        assert p.wait(100) == 0
        p.record(100)
    assert p.wait(100) >= 59  # third request in the same minute waits
    p2 = L.MinutePacer(rpm=None, tpm=1000, clock=lambda: t[0], sleep=sleep)
    p2.wait(900)
    p2.record(900)
    assert p2.wait(200) > 0  # 900 + 200 > 1000 tokens per minute
    p3 = L.MinutePacer(rpm=None, tpm=1000, clock=lambda: t[0], sleep=sleep)
    assert p3.wait(5000) == 0  # an empty window never blocks forever


def test_log_has_no_key_and_no_prompt(tmp_path):
    post, _ = recorder(Resp(200, {"model": "m", "choices": [{"message": {"content": "hi"}}], "usage": {}}))
    m = L.MeteredLLM(client=L.GroqClient("openai/gpt-oss-120b", KEY_G, post=post), cache_dir=tmp_path / "c",
                     budget=None, pacer=None, log_path=tmp_path / "calls.jsonl")
    m.chat([{"role": "user", "content": "SECRET-PROMPT-TEXT"}], [], 8, meta={"group_id": "g1"})
    log = (tmp_path / "calls.jsonl").read_text()
    assert KEY_G not in log and "SECRET-PROMPT-TEXT" not in log and '"group_id": "g1"' in log
    cached = "".join(p.read_text() for p in (tmp_path / "c").rglob("*.json"))
    assert KEY_G not in cached


def test_make_client_without_key(monkeypatch):
    monkeypatch.setattr("vulnsieve.llm.smoke.load_keys", lambda: {"groq": "", "gemini": ""})
    with pytest.raises(L.LLMError, match="not set"):
        L.make_client("groq", "openai/gpt-oss-120b")


def test_limits_recorded_for_both_pilot_models():
    from vulnsieve.agent.limits import limits_for
    assert limits_for("gemini", "gemini-3.5-flash-lite")["rpd"] == 500
    assert limits_for("groq", "openai/gpt-oss-120b")["tpm"] == 8000
    with pytest.raises(KeyError):
        limits_for("gemini", "gemini-3.8-flash")  # the 20-RPD models are deliberately not configured
