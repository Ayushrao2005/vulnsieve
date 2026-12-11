"""Guards for the FROZEN Job 2 split (splits/job2_*). These run on the committed files.

If one of these fails, the split or the dataset changed after the freeze. Do not "fix" the
test by editing the numbers: find out what changed first.
"""

import json

import pytest

from vulnsieve import SPLITS_DIR
from vulnsieve.job2 import DATASET_DIR
from vulnsieve.job2.split import (
    DEV_FILE,
    META_FILE,
    TEST_FILE,
    label_counts_by_side,
    propose_split,
    read_repo_list,
    sha256_file,
)


@pytest.fixture(scope="module")
def frozen():
    dev = read_repo_list(SPLITS_DIR / DEV_FILE)
    test = read_repo_list(SPLITS_DIR / TEST_FILE)
    meta = json.loads((SPLITS_DIR / META_FILE).read_text(encoding="utf-8"))
    return {"dev": dev, "test": test}, meta


@pytest.fixture(scope="module")
def pairs():
    return [json.loads(ln) for ln in (DATASET_DIR / "pairs.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]


@pytest.fixture(scope="module")
def ok_repos():
    rows = [json.loads(ln) for ln in (DATASET_DIR / "repos.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
    return {r["full_name"] for r in rows if r["status"] == "ok"}


def test_no_repo_in_both_sides(frozen):
    split, _ = frozen
    assert not set(split["dev"]) & set(split["test"]), "a repo is in both dev and test"
    assert len(split["dev"]) == len(set(split["dev"])) and len(split["test"]) == len(set(split["test"]))


def test_sizes_match_meta(frozen):
    split, meta = frozen
    assert (len(split["dev"]), len(split["test"])) == (meta["n_dev_repos"], meta["n_test_repos"]) == (10, 25)


def test_split_covers_exactly_the_scanned_repos(frozen, ok_repos):
    split, _ = frozen
    assert set(split["dev"]) | set(split["test"]) == ok_repos


def test_every_pair_belongs_to_one_side(frozen, pairs):
    split, _ = frozen
    sides = set(split["dev"]) | set(split["test"])
    assert all(p["repo"] in sides for p in pairs)


def test_label_counts_still_match_pairs_jsonl(frozen, pairs):
    split, meta = frozen
    assert label_counts_by_side(split, pairs) == meta["label_counts"], \
        "pairs.jsonl labels changed after the freeze"


def test_dataset_files_unchanged_since_freeze(frozen):
    _, meta = frozen
    assert sha256_file(DATASET_DIR / "pairs.jsonl") == meta["dataset"]["pairs_jsonl_sha256"], \
        "pairs.jsonl changed after the freeze"
    assert sha256_file(DATASET_DIR / "repos.jsonl") == meta["dataset"]["repos_jsonl_sha256"], \
        "repos.jsonl changed after the freeze"


def test_split_is_reproducible_from_seed(frozen, ok_repos):
    split, meta = frozen
    assert propose_split(sorted(ok_repos), meta["n_dev_repos"], meta["seed"]) == split
