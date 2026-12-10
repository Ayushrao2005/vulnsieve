"""One shared way to make HTTP requests: timeout + retries with exponential backoff.

We retry only when trying again could help:
  - connection problems and timeouts
  - HTTP 429 (rate limited) and 5xx (server error)
A 4xx like 404 means "this does not exist", so we fail immediately.
"""

from __future__ import annotations

import logging

import requests
from tenacity import (
    before_sleep_log,
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

log = logging.getLogger(__name__)

USER_AGENT = "vulnsieve-research/0.1"
DEFAULT_TIMEOUT = 60  # seconds
MAX_ATTEMPTS = 5


class RetryableHTTPError(Exception):
    """A server answer that is worth retrying (429 or 5xx)."""


@retry(
    retry=retry_if_exception_type(
        (requests.ConnectionError, requests.Timeout, RetryableHTTPError)
    ),
    stop=stop_after_attempt(MAX_ATTEMPTS),
    wait=wait_exponential(multiplier=1, min=1, max=30),  # 1s, 2s, 4s, 8s ... capped at 30s
    before_sleep=before_sleep_log(log, logging.WARNING),
    reraise=True,
)
def get_bytes(url: str, timeout: float = DEFAULT_TIMEOUT) -> bytes:
    """GET a URL and return the body bytes, retrying on temporary failures."""
    resp = requests.get(url, timeout=timeout, headers={"User-Agent": USER_AGENT})
    if resp.status_code == 429 or resp.status_code >= 500:
        raise RetryableHTTPError(f"HTTP {resp.status_code} for {url}")
    resp.raise_for_status()  # other 4xx: fail now, no retry
    return resp.content
