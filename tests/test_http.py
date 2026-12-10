import pytest
import requests

from vulnsieve import http


class FakeResp:
    def __init__(self, status: int, body: bytes = b"ok"):
        self.status_code = status
        self.content = body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(http.get_bytes.retry, "sleep", lambda s: None)


def test_retries_on_5xx_then_succeeds(monkeypatch):
    answers = iter([FakeResp(503), FakeResp(429), FakeResp(200, b"data")])
    calls = []
    monkeypatch.setattr(http.requests, "get", lambda *a, **k: calls.append(1) or next(answers))
    assert http.get_bytes("https://example.invalid") == b"data"
    assert len(calls) == 3


def test_no_retry_on_404(monkeypatch):
    calls = []
    monkeypatch.setattr(http.requests, "get", lambda *a, **k: calls.append(1) or FakeResp(404))
    with pytest.raises(requests.HTTPError):
        http.get_bytes("https://example.invalid")
    assert len(calls) == 1


def test_gives_up_after_max_attempts(monkeypatch):
    calls = []
    def boom(*a, **k):
        calls.append(1)
        raise requests.ConnectionError("down")
    monkeypatch.setattr(http.requests, "get", boom)
    with pytest.raises(requests.ConnectionError):
        http.get_bytes("https://example.invalid")
    assert len(calls) == http.MAX_ATTEMPTS
