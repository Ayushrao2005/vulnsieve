"""Smoke-test script, tested WITHOUT network (a fake `post`). Main check: the key is never printed."""

import requests

from vulnsieve.llm import smoke

FAKE_GROQ = "gsk_" + "x" * 40
FAKE_GEMINI = "AIza" + "y" * 35


class FakeResp:
    def __init__(self, status, body):
        self.status_code, self._body = status, body

    def json(self):
        return self._body


def test_ok_prints_reported_model_and_no_key():
    seen = {}

    def post(url, headers, json, timeout):
        seen[url] = headers
        assert FAKE_GROQ not in url and FAKE_GEMINI not in url  # key never in the URL
        if "groq" in url:
            return FakeResp(200, {"model": "openai/gpt-oss-120b"})
        return FakeResp(200, {"modelVersion": "gemini-3.5-flash-lite-001"})

    lines = smoke.run({"groq": FAKE_GROQ, "gemini": FAKE_GEMINI}, "openai/gpt-oss-120b", "gemini-3.5-flash-lite", post)
    out = "\n".join(lines)
    assert "reported=gemini-3.5-flash-lite-001" in out and out.count(" OK") == 2
    assert FAKE_GROQ not in out and FAKE_GEMINI not in out


def test_http_error_shows_status_only():
    def post(url, headers, json, timeout):
        return FakeResp(401, {"error": f"bad key {FAKE_GROQ}"})  # a server echoing the key must not leak

    out = "\n".join(smoke.run({"groq": FAKE_GROQ, "gemini": FAKE_GEMINI}, "m", "m", post))
    assert "FAIL (HTTP 401)" in out and FAKE_GROQ not in out and "bad key" not in out


def test_exception_message_is_not_printed():
    def post(url, headers, json, timeout):
        raise requests.ConnectionError(f"boom {headers}")  # message contains the key header

    out = "\n".join(smoke.run({"groq": FAKE_GROQ, "gemini": FAKE_GEMINI}, "m", "m", post))
    assert "FAIL (ConnectionError)" in out and FAKE_GROQ not in out and FAKE_GEMINI not in out


def test_missing_key_makes_no_call():
    def post(*a, **k):
        raise AssertionError("must not call without a key")

    out = "\n".join(smoke.run({"groq": "", "gemini": ""}, "m", "m", post))
    assert out.count("key not set in .env") == 2
