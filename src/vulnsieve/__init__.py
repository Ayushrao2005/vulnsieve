"""VulnSieve: reduce vulnerability-alert noise by checking reachability.

Phase 0: download and analyse the Go vulnerability database (no LLM code).
Phase 1: Job 2 ground truth with govulncheck (vulnsieve.job2, no LLM code).
"""

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_RAW = PROJECT_ROOT / "data" / "raw"
DATA_PROCESSED = PROJECT_ROOT / "data" / "processed"
REPORTS_DIR = PROJECT_ROOT / "reports"
SPLITS_DIR = PROJECT_ROOT / "splits"
