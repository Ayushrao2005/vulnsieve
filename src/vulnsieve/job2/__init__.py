"""Job 2 (reachability) ground truth: label (repo @ commit, advisory) pairs with govulncheck.

Phase 1. No LLM code. See README.md, section "Phase 1".
"""

from vulnsieve import PROJECT_ROOT

DATA_JOB2 = PROJECT_ROOT / "data" / "job2"  # gitignored: clones, Go caches, raw scan outputs
REPOS_DIR = DATA_JOB2 / "repos"  # untrusted clones live here, never under src/
SCANS_DIR = DATA_JOB2 / "scans"  # one folder per (repo, commit): cached govulncheck results
VULNDB_DIR = PROJECT_ROOT / "data" / "vulndb"  # extracted copy of data/raw/vulndb.zip
TOOLS_DIR = PROJECT_ROOT / "data" / "tools"  # pinned govulncheck binary
DATASET_DIR = PROJECT_ROOT / "datasets" / "job2"  # committed outputs (small)
