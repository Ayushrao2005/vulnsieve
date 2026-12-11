"""Free-tier limits, copied by Ayush from his Groq limits page and AI Studio rate-limit page on 2026-12-11.

Not guessed from blogs. If the provider changes them, update this file (and the date).
rpd/tpd = per day, rpm/tpm = per minute. None = no limit shown.
"""

LIMITS_DATE = "2026-12-11"

LIMITS: dict[tuple[str, str], dict[str, int | None]] = {
    ("gemini", "gemini-3.5-flash-lite"): {"rpm": 15, "tpm": 250_000, "rpd": 500, "tpd": None},
    ("gemini", "gemini-3.1-flash-lite"): {"rpm": 15, "tpm": 250_000, "rpd": 500, "tpd": None},
    ("groq", "openai/gpt-oss-120b"): {"rpm": 30, "tpm": 8_000, "rpd": 1_000, "tpd": 200_000},
    ("groq", "openai/gpt-oss-20b"): {"rpm": 30, "tpm": 8_000, "rpd": 1_000, "tpd": 200_000},
    ("groq", "qwen/qwen3.8-27b"): {"rpm": 30, "tpm": 8_000, "rpd": 1_000, "tpd": 200_000},
}

# Stop a run cleanly when this fraction of a DAILY limit is used (leave room for manual checks).
STOP_FRACTION = 0.9


def limits_for(provider: str, model: str) -> dict[str, int | None]:
    try:
        return LIMITS[(provider, model)]
    except KeyError:
        raise KeyError(f"no recorded free-tier limits for {provider}/{model}; add them to limits.py first") from None
