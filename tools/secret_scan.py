"""Scan STAGED changes for secrets before a commit. Exit 1 if anything looks like a secret.

    python tools/secret_scan.py

Prints only the file, the line number in the staged diff and the pattern name, NEVER the matched value,
so a real key is not copied into a terminal or a log. Also refuses a staged .env file.
"""

from __future__ import annotations

import re
import subprocess
import sys

PATTERNS = {
    "groq_key": re.compile(r"gsk_[A-Za-z0-9]{20,}"),
    "google_api_key": re.compile(r"AIza[0-9A-Za-z_\-]{30,}"),
    "env_assignment": re.compile(r"(GROQ|GEMINI|GOOGLE|OPENAI|ANTHROPIC)_API_KEY\s*=\s*\S+"),
    "private_key": re.compile(r"BEGIN [A-Z ]*PRIVATE KEY"),
    "github_token": re.compile(r"(ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})"),
}


def main() -> int:
    names = subprocess.run(["git", "diff", "--cached", "--name-only"], capture_output=True, text=True,
                           check=True).stdout.split()
    bad = [n for n in names if n == ".env" or n.endswith("/.env")]
    diff = subprocess.run(["git", "diff", "--cached", "-U0", "--no-color"], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", check=True).stdout
    hits, cur = [], "?"
    for i, line in enumerate(diff.splitlines(), 1):
        if line.startswith("+++ "):
            cur = line[6:] if line.startswith("+++ b/") else line[4:]
        elif line.startswith("+") and not line.startswith("+++"):
            hits += [f"{cur} (diff line {i}): {name}" for name, rx in PATTERNS.items() if rx.search(line)]
    for n in bad:
        print(f"STAGED .env FILE: {n}")
    for h in hits:
        print(f"POSSIBLE SECRET: {h}")
    if bad or hits:
        print("secret scan FAILED: unstage or fix before committing")
        return 1
    print(f"secret scan OK: {len(names)} staged files, no secrets found")
    return 0


if __name__ == "__main__":
    sys.exit(main())
