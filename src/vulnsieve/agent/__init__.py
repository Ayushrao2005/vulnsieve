"""Phase 3: the Job 2 LLM agent (code index, read-only tools, LLM clients, agent loop)."""

from vulnsieve.job2 import DATA_JOB2

INDEX_DIR = DATA_JOB2 / "index"  # gitignored: one SQLite code index per (repo, commit)
