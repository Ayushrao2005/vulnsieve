"""LLM clients for the agent (Groq = OpenAI format, Gemini = generateContent), plus the layers every call
goes through. No vendor SDKs: plain HTTP with `requests`, so we control exactly what is logged.

    MeteredLLM.chat(messages, tools)
      1. cache      on disk, key = provider + requested model + the full request; an entry is used only if
                    its reported model version equals the run's expected version (so: version + prompt hash)
      2. budget     daily requests/tokens per model (persisted); stops the run at STOP_FRACTION of a limit
      3. pacing     waits so requests/tokens per minute stay under the free-tier limits
      4. retries    429 / 5xx / connection errors, exponential backoff + jitter, honours Retry-After;
                    a DAILY-quota 429 stops the run instead of retrying
      5. guard      the model version the API reports is fixed at the first live call; a change stops the run
      6. log        one JSON line per call: tokens, latency, attempts, versions, cache hit (never the key,
                    never prompts)

Keys: read from the environment (.env via python-dotenv), sent ONLY in a request header, never in a URL,
log line or error message.

Neutral message format (translated per provider):
    {"role": "system"|"user", "content": str}
    {"role": "assistant", "content": str|None, "tool_calls": [{"id","name","args","args_error"}], "raw": ...}
    {"role": "tool", "tool_call_id": str, "name": str, "content": str}
"""

from __future__ import annotations

import email.utils
import hashlib
import json
import os
import random
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Protocol

import requests

from vulnsieve.agent.limits import STOP_FRACTION, limits_for

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
TIMEOUT_S = 120
MAX_ATTEMPTS = 6
MAX_WAIT_S = 120
TEMPERATURE = 0.0
# p3: Groq's gpt-oss models accept reasoning_effort low/medium/high (console.groq.com/docs/api-reference#chat-create,
# read 2026-12-12; that page says medium is the default, the reasoning page disagrees). Set explicitly and recorded.
REASONING_EFFORT = {"openai/gpt-oss-120b": "medium", "openai/gpt-oss-20b": "medium"}


# --------------------------------------------------------------------------- errors

class LLMError(Exception):
    """A failed call. Messages hold only status codes / error kinds, never keys or bodies."""


class RetryableError(LLMError):
    def __init__(self, msg: str, retry_after: float | None = None):
        super().__init__(msg)
        self.retry_after = retry_after


class DailyQuotaExhausted(LLMError):
    """Provider says the per-day quota is used up: stop the run and resume another day."""


class BudgetStop(LLMError):
    """Our own daily budget tracker reached STOP_FRACTION of a daily limit."""


class RequestTooLarge(LLMError):
    """One request is larger than the provider's per-minute token limit (Groq free tier: 8K TPM)."""


class ToolCallParseFailed(LLMError):
    """Groq HTTP 400 tool_use_failed / output_parse_failed: the provider could not parse the model's own tool
    call. Retried ONCE by MeteredLLM; if it fails again the agent switches that session to the plain-JSON-in-text
    tool protocol (p2, one fix attempt)."""


TOOL_PARSE_KINDS = ("tool_use_failed", "output_parse_failed")


class ModelChanged(LLMError):
    """The provider reported a different model version than at the start of the run."""


# --------------------------------------------------------------------------- response

@dataclass
class LLMResponse:
    text: str | None
    tool_calls: list[dict[str, Any]]
    tokens_in: int
    tokens_out: int
    reported_model: str
    finish: str = ""
    raw: Any = None  # provider-specific assistant content to replay (Gemini parts with thought signatures)
    latency_s: float = 0.0
    attempts: int = 1
    cache_hit: bool = False

    def to_json(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in ("text", "tool_calls", "tokens_in", "tokens_out", "reported_model",
                                               "finish", "raw")}

    @classmethod
    def from_json(cls, d: dict[str, Any]) -> "LLMResponse":
        return cls(**d)

    def as_message(self) -> dict[str, Any]:
        return {"role": "assistant", "content": self.text, "tool_calls": self.tool_calls, "raw": self.raw}


class Client(Protocol):
    provider: str
    model: str

    def request_body(self, messages: list[dict], tools: list[dict], max_tokens: int) -> dict[str, Any]: ...

    def send(self, body: dict[str, Any]) -> LLMResponse: ...


# --------------------------------------------------------------------------- HTTP helpers

def parse_retry_after(value: str | None, now: float | None = None) -> float | None:
    """Retry-After is seconds or an HTTP date. Returns seconds to wait (None if absent/invalid)."""
    if not value:
        return None
    value = value.strip()
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if dt is None:
        return None
    now = time.time() if now is None else now
    return max(0.0, dt.timestamp() - now)


def _error_kind(resp: Any) -> str:
    """Short, safe description of an error body (status/code words only, never echoed text)."""
    try:
        e = resp.json().get("error", {})
    except Exception:  # noqa: BLE001
        return ""
    if isinstance(e, dict):
        kind = str(e.get("status") or e.get("code") or e.get("type") or "")
        return "".join(ch for ch in kind if ch.isalnum() or ch in "_-")[:40]
    return ""


def is_daily_quota(resp: Any) -> bool:
    """True when a 429 is about a PER-DAY quota (retrying today is pointless)."""
    try:
        body = json.dumps(resp.json()).lower()
    except Exception:  # noqa: BLE001
        body = ""
    return any(s in body for s in ("perday", "per day", "per_day", "requests per day", "tokens per day", "(rpd)", "(tpd)"))


def is_too_large(resp: Any) -> bool:
    """Groq: one request bigger than the TPM limit is refused outright; retrying cannot help."""
    try:
        body = json.dumps(resp.json()).lower()
    except Exception:  # noqa: BLE001
        body = ""
    return resp.status_code == 413 or "request too large" in body


def classify(resp: Any) -> None:
    """Raise the right error for a non-200 response."""
    code = resp.status_code
    if code == 200:
        return
    kind = _error_kind(resp)
    if code in (413, 429) and is_too_large(resp):
        raise RequestTooLarge(f"HTTP {code} request too large for the per-minute token limit")
    if code == 429:
        if is_daily_quota(resp):
            raise DailyQuotaExhausted(f"HTTP 429 daily quota {kind}".strip())
        raise RetryableError(f"HTTP 429 {kind}".strip(), parse_retry_after(resp.headers.get("Retry-After")))
    if code >= 500:
        raise RetryableError(f"HTTP {code} {kind}".strip(), parse_retry_after(resp.headers.get("Retry-After")))
    if code == 400 and kind in TOOL_PARSE_KINDS:
        raise ToolCallParseFailed(f"HTTP 400 {kind}")
    raise LLMError(f"HTTP {code} {kind}".strip())


def _parse_args(raw: Any) -> tuple[dict | None, str | None]:
    if isinstance(raw, dict):
        return raw, None
    try:
        v = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return None, "arguments are not valid JSON"
    return (v, None) if isinstance(v, dict) else (None, "arguments are not a JSON object")


# --------------------------------------------------------------------------- Groq (OpenAI format)

@dataclass
class GroqClient:
    model: str
    api_key: str = field(repr=False)
    post: Callable[..., Any] = requests.post
    provider: str = "groq"
    reasoning_effort: str | None = None

    def request_body(self, messages: list[dict], tools: list[dict], max_tokens: int) -> dict[str, Any]:
        msgs = []
        for m in messages:
            if m["role"] in ("system", "user"):
                msgs.append({"role": m["role"], "content": m["content"]})
            elif m["role"] == "assistant":
                o: dict[str, Any] = {"role": "assistant", "content": m.get("content") or ""}
                if m.get("tool_calls"):
                    o["tool_calls"] = [{"id": c["id"], "type": "function", "function": {
                        "name": c["name"], "arguments": json.dumps(c["args"]) if c.get("args") is not None
                        else c.get("raw_args", "{}")}} for c in m["tool_calls"]]
                msgs.append(o)
            elif m["role"] == "tool":
                msgs.append({"role": "tool", "tool_call_id": m["tool_call_id"], "content": m["content"]})
        body: dict[str, Any] = {"model": self.model, "messages": msgs, "temperature": TEMPERATURE,
                                "max_completion_tokens": max_tokens}
        if self.reasoning_effort:
            body["reasoning_effort"] = self.reasoning_effort
        if tools:
            body["tools"] = [{"type": "function", "function": t} for t in tools]
            body["tool_choice"] = "auto"
        return body

    def send(self, body: dict[str, Any]) -> LLMResponse:
        resp = self.post(GROQ_URL, json=body, timeout=TIMEOUT_S,
                         headers={"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"})
        classify(resp)
        d = resp.json()
        ch = (d.get("choices") or [{}])[0]
        msg = ch.get("message") or {}
        calls = []
        for i, c in enumerate(msg.get("tool_calls") or []):
            f = c.get("function") or {}
            args, err = _parse_args(f.get("arguments"))
            calls.append({"id": c.get("id") or f"call_{i}", "name": f.get("name", ""), "args": args,
                          "args_error": err, "raw_args": f.get("arguments") if err else None})
        u = d.get("usage") or {}
        return LLMResponse(text=msg.get("content"), tool_calls=calls, tokens_in=int(u.get("prompt_tokens", 0)),
                           tokens_out=int(u.get("completion_tokens", 0)), reported_model=str(d.get("model", "?")),
                           finish=str(ch.get("finish_reason", "")))


# --------------------------------------------------------------------------- Gemini

def gemini_schema(s: Any) -> Any:
    """Gemini's function schemas accept an OpenAPI subset: drop keys it rejects."""
    if isinstance(s, dict):
        return {k: gemini_schema(v) for k, v in s.items() if k not in ("additionalProperties", "$schema")}
    if isinstance(s, list):
        return [gemini_schema(v) for v in s]
    return s


@dataclass
class GeminiClient:
    model: str
    api_key: str = field(repr=False)
    post: Callable[..., Any] = requests.post
    provider: str = "gemini"

    def request_body(self, messages: list[dict], tools: list[dict], max_tokens: int) -> dict[str, Any]:
        system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
        contents: list[dict[str, Any]] = []
        pending: list[dict[str, Any]] = []  # consecutive tool results -> one user turn

        def flush():
            if pending:
                contents.append({"role": "user", "parts": list(pending)})
                pending.clear()

        for m in messages:
            if m["role"] == "tool":
                fr: dict[str, Any] = {"name": m["name"], "response": {"result": m["content"]}}
                if m.get("gemini_id"):
                    fr["id"] = m["gemini_id"]
                pending.append({"functionResponse": fr})
                continue
            flush()
            if m["role"] == "user":
                contents.append({"role": "user", "parts": [{"text": m["content"]}]})
            elif m["role"] == "assistant":
                if m.get("raw"):
                    contents.append({"role": "model", "parts": m["raw"]})  # replay as-is (thought signatures)
                else:
                    parts: list[dict[str, Any]] = [{"text": m["content"]}] if m.get("content") else []
                    parts += [{"functionCall": {"name": c["name"], "args": c.get("args") or {}}}
                              for c in m.get("tool_calls") or []]
                    contents.append({"role": "model", "parts": parts})
        flush()
        body: dict[str, Any] = {"contents": contents,
                                "generationConfig": {"temperature": TEMPERATURE, "maxOutputTokens": max_tokens}}
        if system:
            body["systemInstruction"] = {"parts": [{"text": system}]}
        if tools:
            body["tools"] = [{"functionDeclarations": [gemini_schema(t) for t in tools]}]
        return body

    def send(self, body: dict[str, Any]) -> LLMResponse:
        resp = self.post(GEMINI_URL.format(model=self.model), json=body, timeout=TIMEOUT_S,
                         headers={"x-goog-api-key": self.api_key, "Content-Type": "application/json"})
        classify(resp)
        d = resp.json()
        cand = (d.get("candidates") or [{}])[0]
        parts = (cand.get("content") or {}).get("parts") or []
        texts, calls = [], []
        for i, p in enumerate(parts):
            if p.get("thought"):
                continue  # thought summaries are not the answer
            if "text" in p:
                texts.append(p["text"])
            if "functionCall" in p:
                fc = p["functionCall"]
                args, err = _parse_args(fc.get("args", {}))
                calls.append({"id": fc.get("id") or f"call_{i}", "gemini_id": fc.get("id"), "name": fc.get("name", ""),
                              "args": args, "args_error": err})
        u = d.get("usageMetadata") or {}
        return LLMResponse(text="".join(texts) or None, tool_calls=calls,
                           tokens_in=int(u.get("promptTokenCount", 0)),
                           tokens_out=int(u.get("candidatesTokenCount", 0)) + int(u.get("thoughtsTokenCount", 0)),
                           reported_model=str(d.get("modelVersion", "?")), finish=str(cand.get("finishReason", "")),
                           raw=parts or None)


# --------------------------------------------------------------------------- fake client (tests)

@dataclass
class FakeClient:
    """Plays back scripted responses. `script` items are LLMResponse objects, or callables
    (messages, tools) -> LLMResponse, or exceptions to raise. No network."""
    script: list[Any]
    model: str = "fake-model"
    provider: str = "fake"
    reported_model: str = "fake-model-001"
    requests: list[dict[str, Any]] = field(default_factory=list)

    def request_body(self, messages: list[dict], tools: list[dict], max_tokens: int) -> dict[str, Any]:
        return {"messages": messages, "tools": tools, "max_tokens": max_tokens}

    def send(self, body: dict[str, Any]) -> LLMResponse:
        self.requests.append(body)
        if not self.script:
            raise AssertionError("FakeClient script exhausted")
        item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        r = item(body["messages"], body["tools"]) if callable(item) else item
        if not r.reported_model:
            r.reported_model = self.reported_model
        return r


def fake_reply(text: str | None = None, tool_calls: list[dict] | None = None, tokens_in: int = 100,
               tokens_out: int = 20, reported_model: str = "") -> LLMResponse:
    calls = [{"id": c.get("id", f"call_{i}"), "name": c["name"], "args": c.get("args", {}),
              "args_error": c.get("args_error")} for i, c in enumerate(tool_calls or [])]
    return LLMResponse(text=text, tool_calls=calls, tokens_in=tokens_in, tokens_out=tokens_out,
                       reported_model=reported_model)


# --------------------------------------------------------------------------- layers

def day_key(now: float | None = None) -> str:
    """Quota day. Gemini resets at midnight Pacific; we use UTC-8 for every provider (conservative in summer)."""
    t = datetime.fromtimestamp(time.time() if now is None else now, tz=timezone(timedelta(hours=-8)))
    return t.date().isoformat()


class file_lock:
    """Cross-process lock: create `path` exclusively; wait while another process holds it (a lock older than
    STALE_S is treated as left over from a killed process and removed)."""
    STALE_S = 30.0

    def __init__(self, path: Path, timeout_s: float = 60.0):
        self.path, self.timeout_s = Path(path), timeout_s

    def __enter__(self):
        t0 = time.monotonic()
        while True:
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.close(fd)
                return self
            except (FileExistsError, PermissionError):  # Windows: PermissionError while the old lock is being deleted
                try:
                    if time.time() - self.path.stat().st_mtime > self.STALE_S:
                        self.path.unlink(missing_ok=True)
                        continue
                except (FileNotFoundError, PermissionError):
                    pass
                if time.monotonic() - t0 > self.timeout_s:
                    raise LLMError("budget file lock timeout")
                time.sleep(0.05)

    def __exit__(self, *exc):
        self.path.unlink(missing_ok=True)
        return False


@dataclass
class DailyBudget:
    """Persisted per-day usage of one provider/model; refuses calls past STOP_FRACTION of a daily limit."""
    path: Path
    provider: str
    model: str
    limits: dict[str, int | None]
    stop_fraction: float = STOP_FRACTION
    clock: Callable[[], float] = time.time

    def _load(self) -> dict[str, Any]:
        return json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}

    def _load_locked(self) -> dict[str, Any]:
        if not self.path.parent.exists():
            return {}
        with file_lock(self.path.with_suffix(".lock")):
            return self._load()

    def usage(self) -> dict[str, int]:
        return self._load_locked().get(f"{self.provider}/{self.model}", {}).get(day_key(self.clock()),
                                                                         {"requests": 0, "tokens": 0})

    def check(self, est_tokens: int = 0) -> None:
        u = self.usage()
        rpd, tpd = self.limits.get("rpd"), self.limits.get("tpd")
        if rpd and u["requests"] + 1 > self.stop_fraction * rpd:
            raise BudgetStop(f"daily request budget reached ({u['requests']}/{rpd}, stop at {self.stop_fraction:.0%})")
        if tpd and u["tokens"] + est_tokens > self.stop_fraction * tpd:
            raise BudgetStop(f"daily token budget reached ({u['tokens']}/{tpd}, stop at {self.stop_fraction:.0%})")

    def add(self, requests_: int, tokens: int) -> None:
        """Read-modify-write under a lock file, so two runs (e.g. Gemini and Groq in parallel) never lose counts."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with file_lock(self.path.with_suffix(".lock")):
            d = self._load()
            m = d.setdefault(f"{self.provider}/{self.model}", {})
            u = m.setdefault(day_key(self.clock()), {"requests": 0, "tokens": 0})
            u["requests"] += requests_
            u["tokens"] += tokens
            tmp = self.path.with_suffix(f".{os.getpid()}.tmp")
            tmp.write_text(json.dumps(d, indent=1, sort_keys=True), encoding="utf-8")
            os.replace(tmp, self.path)


@dataclass
class MinutePacer:
    """Sliding 60 s window: waits before a call so RPM and TPM limits are not exceeded."""
    rpm: int | None
    tpm: int | None
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    events: list[tuple[float, int]] = field(default_factory=list)  # (time, tokens)

    def wait(self, est_tokens: int) -> float:
        waited = 0.0
        while True:
            now = self.clock()
            self.events = [(t, n) for t, n in self.events if now - t < 60]
            ok_r = not self.rpm or len(self.events) < self.rpm
            ok_t = not self.tpm or sum(n for _, n in self.events) + est_tokens <= self.tpm or not self.events
            if ok_r and ok_t:
                return waited
            dt = max(0.5, 60 - (now - self.events[0][0]))
            self.sleep(dt)
            waited += dt

    def record(self, tokens: int) -> None:
        self.events.append((self.clock(), tokens))


def estimate_tokens(body: dict[str, Any], max_tokens: int) -> int:
    return len(json.dumps(body)) // 4 + max_tokens


@dataclass
class MeteredLLM:
    client: Any
    cache_dir: Path | None
    budget: DailyBudget | None
    pacer: MinutePacer | None
    log_path: Path | None = None
    expected_version: str | None = None  # fixed by the first live call (or given from an earlier run)
    sleep: Callable[[float], None] = time.sleep
    rng: random.Random = field(default_factory=lambda: random.Random(0))
    monotonic: Callable[[], float] = time.monotonic
    calls_live: int = 0
    calls_cached: int = 0
    parse_retries: int = 0  # ToolCallParseFailed retries (each also counts as a request)

    def cache_key(self, body: dict[str, Any]) -> str:
        blob = json.dumps({"provider": self.client.provider, "model": self.client.model, "body": body},
                          sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()

    def _cache_path(self, key: str) -> Path | None:
        return None if self.cache_dir is None else self.cache_dir / self.client.provider / key[:2] / f"{key}.json"

    def chat(self, messages: list[dict], tools: list[dict], max_tokens: int, meta: dict[str, Any] | None = None
             ) -> LLMResponse:
        body = self.client.request_body(messages, tools, max_tokens)
        key = self.cache_key(body)
        cp = self._cache_path(key)
        if cp is not None and cp.exists():
            r = LLMResponse.from_json(json.loads(cp.read_text(encoding="utf-8")))
            if self.expected_version in (None, r.reported_model):
                self.expected_version = self.expected_version or r.reported_model
                r.cache_hit = True
                self.calls_cached += 1
                self._log(r, key, meta, None)
                return r
        est = estimate_tokens(body, max_tokens)
        if self.budget:
            self.budget.check(est)
        before = self.parse_retries
        r, err = self._send_with_retries(body, est)
        if self.parse_retries > before:
            meta = {**(meta or {}), "parse_retry": True}
        if err is not None:
            self._log(None, key, meta, err)
            raise err
        if self.expected_version is None:
            self.expected_version = r.reported_model
        elif r.reported_model != self.expected_version:
            e = ModelChanged(f"model version changed mid-run: {self.expected_version} -> {r.reported_model}")
            self._log(r, key, meta, e)
            raise e
        if cp is not None:
            cp.parent.mkdir(parents=True, exist_ok=True)
            tmp = cp.with_suffix(".tmp")
            tmp.write_text(json.dumps(r.to_json()), encoding="utf-8")
            os.replace(tmp, cp)
        self.calls_live += 1
        self._log(r, key, meta, None)
        return r

    def _send_with_retries(self, body: dict[str, Any], est: int) -> tuple[LLMResponse | None, LLMError | None]:
        parse_retry_used = False
        for attempt in range(1, MAX_ATTEMPTS + 1):
            if self.pacer:
                self.pacer.wait(est)
            t0 = self.monotonic()
            try:
                r = self.client.send(body)
            except (requests.ConnectionError, requests.Timeout) as e:
                err: LLMError = RetryableError(type(e).__name__)
            except RetryableError as e:
                err = e
            except ToolCallParseFailed as e:  # retried exactly once, without backoff
                if self.pacer:
                    self.pacer.record(0)
                if self.budget is not None:
                    self.budget.add(1, 0)
                if parse_retry_used:
                    return None, e
                parse_retry_used = True
                self.parse_retries += 1
                continue
            except LLMError as e:  # daily quota, 4xx: no retry
                if self.budget is not None and not isinstance(e, DailyQuotaExhausted):
                    self.budget.add(1, 0)
                return None, e
            else:
                r.latency_s = round(self.monotonic() - t0, 3)
                r.attempts = attempt
                if self.pacer:
                    self.pacer.record(r.tokens_in + r.tokens_out)
                if self.budget:
                    self.budget.add(1, r.tokens_in + r.tokens_out)
                return r, None
            if self.pacer:
                self.pacer.record(0)
            if self.budget:
                self.budget.add(1, 0)  # a failed request still counts against requests-per-day
            if attempt == MAX_ATTEMPTS:
                return None, LLMError(f"gave up after {attempt} attempts: {err}")
            ra = getattr(err, "retry_after", None)
            wait = min(MAX_WAIT_S, ra if ra is not None else min(60.0, 2.0 ** attempt) + self.rng.uniform(0, 1))
            self.sleep(wait)
        return None, LLMError("unreachable")

    def _log(self, r: LLMResponse | None, key: str, meta: dict[str, Any] | None, err: Exception | None) -> None:
        if self.log_path is None:
            return
        rec = {"ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "provider": self.client.provider,
               "model_requested": self.client.model, "model_reported": r.reported_model if r else None,
               "tokens_in": r.tokens_in if r else 0, "tokens_out": r.tokens_out if r else 0,
               "latency_s": r.latency_s if r else None, "attempts": r.attempts if r else None,
               "cache_hit": bool(r and r.cache_hit), "n_tool_calls": len(r.tool_calls) if r else 0,
               "finish": r.finish if r else None, "cache_key": key[:16],
               "error": f"{type(err).__name__}: {err}" if err else None, **(meta or {})}
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")


def make_client(provider: str, model: str, post: Callable[..., Any] = requests.post) -> Any:
    """Real client with the key from .env. Raises if the key is missing (without showing anything of it)."""
    from vulnsieve.llm.smoke import load_keys

    key = load_keys()[provider]
    if not key:
        raise LLMError(f"{provider} key not set in .env")
    if provider == "groq":
        return GroqClient(model=model, api_key=key, post=post, reasoning_effort=REASONING_EFFORT.get(model))
    return GeminiClient(model=model, api_key=key, post=post)


def make_metered(provider: str, model: str, run_dir: Path, cache_dir: Path, budget_path: Path,
                 client: Any | None = None) -> MeteredLLM:
    lim = limits_for(provider, model)
    c = client if client is not None else make_client(provider, model)
    return MeteredLLM(client=c, cache_dir=cache_dir, budget=DailyBudget(budget_path, provider, model, lim),
                      pacer=MinutePacer(lim.get("rpm"), lim.get("tpm")), log_path=run_dir / "calls.jsonl")
