"""Guards for the FROZEN Job 1 split (splits/dev_ids.txt, test_ids.txt, split_meta.json, job1_ghsa_dates.json).

Frozen 2026-12-11 at the start of Phase 3, before any LLM call: cutoff 2026-04-01, dev from AFTER the
cutoff, alias rule (effective date = earliest of Go published and GHSA published).

If one of these fails, the split or its inputs changed after the freeze. Do not "fix" the test by
editing the numbers: find out what changed first.
"""

import hashlib
import json
from datetime import date

import pytest

from vulnsieve import DATA_PROCESSED, DATA_RAW, SPLITS_DIR
from vulnsieve.alias_dates import load_ghsa_dates
from vulnsieve.parse import read_jsonl
from vulnsieve.split import MIN_TEST_SIZE, effective_date, make_split

ADVISORIES = DATA_PROCESSED / "advisories.jsonl"
needs_data = pytest.mark.skipif(not ADVISORIES.exists(), reason="data/processed not built (gitignored)")


def _ids(name):
    return [ln for ln in (SPLITS_DIR / name).read_text(encoding="utf-8").splitlines() if ln.strip()]


@pytest.fixture(scope="module")
def frozen():
    meta = json.loads((SPLITS_DIR / "split_meta.json").read_text(encoding="utf-8"))
    return _ids("dev_ids.txt"), _ids("test_ids.txt"), meta


@pytest.fixture(scope="module")
def alias_dates(frozen):
    return load_ghsa_dates(SPLITS_DIR / frozen[2]["alias_dates_file"])


def test_frozen_parameters(frozen):
    _, _, meta = frozen
    assert (meta["cutoff"], meta["dev_source"], meta["seed"]) == ("2026-04-01", "after", 42)
    assert meta["alias_rule"] == "earliest of Go published and GHSA published"


def test_no_overlap_and_no_duplicates(frozen):
    dev, test, _ = frozen
    assert not set(dev) & set(test)
    assert len(dev) == len(set(dev)) and len(test) == len(set(test))


def test_sizes_match_meta(frozen):
    dev, test, meta = frozen
    assert (len(dev), len(test)) == (meta["n_dev"], meta["n_test"]) == (60, 237)
    assert len(test) >= MIN_TEST_SIZE and meta["test_below_minimum"] is False


def test_ghsa_dates_file_unchanged(frozen):
    _, _, meta = frozen
    got = hashlib.sha256((SPLITS_DIR / meta["alias_dates_file"]).read_bytes()).hexdigest()
    assert got == meta["alias_dates_sha256"], "job1_ghsa_dates.json changed after the freeze"


def test_snapshot_recorded(frozen):
    _, _, meta = frozen
    assert meta["snapshot"]["sha256"] == "2852263518bdd713669e9933f20b63e6574d361ef7849c77df4038d806bdbe80"
    assert meta["snapshot"]["db_modified"] == "2026-12-04T21:12:45Z"


@pytest.mark.skipif(not (DATA_RAW / "manifest.json").exists(), reason="data/raw not downloaded (gitignored)")
def test_local_snapshot_is_the_frozen_one(frozen):
    _, _, meta = frozen
    manifest = json.loads((DATA_RAW / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["sha256"] == meta["snapshot"]["sha256"], "local vuln DB snapshot differs from the frozen one"


@needs_data
def test_every_split_id_is_on_or_after_cutoff_by_effective_date(frozen, alias_dates):
    dev, test, meta = frozen
    cutoff = date.fromisoformat(meta["cutoff"])
    recs = {r["id"]: r for r in read_jsonl(ADVISORIES)}
    for i in dev + test:  # dev_source=after: dev must be after the cutoff too
        assert recs[i]["job1_eligible"], i
        assert effective_date(recs[i], alias_dates) >= cutoff, i
    for i in meta["moved_before_cutoff_by_alias_rule"]:
        assert i not in set(dev) | set(test)


@needs_data
def test_rebuildable_from_seed_and_committed_ghsa_dates(frozen, alias_dates):
    dev, test, meta = frozen
    s = make_split(read_jsonl(ADVISORIES), date.fromisoformat(meta["cutoff"]), meta["dev_size_requested"],
                   meta["seed"], meta["dev_source"], meta["dev_window_days"], alias_dates)
    assert (s["dev_ids"], s["test_ids"]) == (dev, test)
    assert s["meta"]["moved_before_cutoff_by_alias_rule"] == meta["moved_before_cutoff_by_alias_rule"]
