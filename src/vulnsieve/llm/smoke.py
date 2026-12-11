"""Smoke test: ONE tiny call per provider, to check that the keys in .env work.

Prints only: provider, the model version the API reports, and OK/FAIL.
It never prints, logs or puts the key in an error message (not even partly).

    python -m vulnsieve.llm.smoke
    python -m vulnsieve.llm.smoke --groq-model openai/gpt-oss-20b --gemini-model gemini-3.1-flash-lite

Keys are read from .env in the project root (GROQ_API_KEY, GEMINI_API_KEY) with python-dotenv.
The key travels only in a request HEADER, never in the URL, so it cannot leak through URLs in
exception messages or server logs.
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Any, Callable

import requests
from dotenv import load_dotenv

from vulnsieve import PROJECT_ROOT

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b"
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"  # 500 RPD free; never default to a 20-RPD model
TIMEOUT = 30  # seconds
PROMPT = "Reply with the single word OK."

Post = Callable[..., Any]  # requests.post, or a fake in tests


def load_keys(env_file=PROJECT_ROOT / ".env") -> dict[str, str]:
    """Read keys from .env. Values already in the environment win (override=False)."""
    load_dotenv(env_file, override=False)
    return {"groq": os.environ.get("GROQ_API_KEY", "").strip(),
            "gemini": os.environ.get("GEMINI_API_KEY", "").strip()}


def redact(text: str, secrets: list[str]) -> str:
    """Remove every secret from a text before it is printed (belt and braces)."""
    for s in secrets:
        if s:
            text = text.replace(s, "[REDACTED]")
    return text


def call_groq(key: str, model: str, post: Post = requests.post) -> str:
    resp = post(
        GROQ_URL,
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
        json={"model": model, "messages": [{"role": "user", "content": PROMPT}],
              "max_completion_tokens": 64, "temperature": 0},
        timeout=TIMEOUT,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"HTTP {resp.status_code}")  # status only: never echo the body
    return str(resp.json().get("model", "?"))


def call_gemini(key: str, model: str, post: Post = requests.post) -> str:
    resp = post(
        GEMINI_URL.format(model=model),
        headers={"x-goog-api-key": key, "Content-Type": "application/json"},
        json={"contents": [{"role": "user", "parts": [{"text": PROMPT}]}],
              "generationConfig": {"maxOutputTokens": 64, "temperature": 0}},
        timeout=TIMEOUT,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"HTTP {resp.status_code}")
    return str(resp.json().get("modelVersion", "?"))


def run(keys: dict[str, str], groq_model: str, gemini_model: str, post: Post = requests.post) -> list[str]:
    """Return one printable line per provider. Never includes a key."""
    secrets = [v for v in keys.values() if v]
    lines = []
    for provider, model, fn in (("groq", groq_model, call_groq), ("gemini", gemini_model, call_gemini)):
        if not keys.get(provider):
            lines.append(f"{provider:7s} requested={model:24s} reported=-            FAIL (key not set in .env)")
            continue
        try:
            reported = fn(keys[provider], model, post)
            lines.append(f"{provider:7s} requested={model:24s} reported={reported:12s} OK")
        except Exception as e:  # noqa: BLE001 - report the error type, never details that could hold a key
            msg = str(e) if isinstance(e, RuntimeError) else type(e).__name__
            lines.append(redact(f"{provider:7s} requested={model:24s} reported=-            FAIL ({msg})", secrets))
    return lines


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--groq-model", default=DEFAULT_GROQ_MODEL)
    p.add_argument("--gemini-model", default=DEFAULT_GEMINI_MODEL)
    args = p.parse_args(argv)
    lines = run(load_keys(), args.groq_model, args.gemini_model)
    print("\n".join(lines))
    return 0 if all(ln.endswith(" OK") for ln in lines) else 1


if __name__ == "__main__":
    sys.exit(main())
