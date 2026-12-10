from datetime import date

import pytest

from vulnsieve.split import candidate_table, make_split, pools, write_split


def _rec(i: int, published: str, eligible: bool = True) -> dict:
    return {"id": f"GO-2025-{i:04d}", "published": published, "job1_eligible": eligible}


@pytest.fixture
def records():
    rs = [_rec(i, f"2025-{(i % 12) + 1:02d}-15T00:00:00Z") for i in range(240)]
    rs.append(_rec(999, "2025-06-15T00:00:00Z", eligible=False))
    return rs


def test_pools_use_only_eligible_and_cutoff_is_inclusive_for_test(records):
    records.append(_rec(1000, "2025-07-01T00:00:00Z"))
    before, after = pools(records, date(2025, 7, 1))
    assert all(r["published"] < "2025-07-01" for r in before)
    assert "GO-2025-1000" in {r["id"] for r in after}
    assert "GO-2025-0999" not in {r["id"] for r in before + after}


def test_split_before_no_overlap_and_deterministic(records):
    a = make_split(records, date(2025, 7, 1), dev_size=30, seed=1)
    b = make_split(records, date(2025, 7, 1), dev_size=30, seed=1)
    assert a == b
    assert len(a["dev_ids"]) == 30
    assert not set(a["dev_ids"]) & set(a["test_ids"])
    assert a["meta"]["cutoff"] == "2025-07-01"


def test_split_after_takes_dev_from_after_pool(records):
    s = make_split(records, date(2025, 7, 1), dev_size=20, dev_source="after")
    _, after = pools(records, date(2025, 7, 1))
    assert len(s["dev_ids"]) + len(s["test_ids"]) == len(after)
    assert not set(s["dev_ids"]) & set(s["test_ids"])


def test_different_cutoffs_give_different_splits(records):
    a = make_split(records, date(2025, 4, 1))
    b = make_split(records, date(2025, 10, 1))
    assert len(a["test_ids"]) > len(b["test_ids"])


def test_bad_dev_source(records):
    with pytest.raises(ValueError):
        make_split(records, date(2025, 7, 1), dev_source="sideways")


def test_candidate_table(records):
    rows = candidate_table(records, ["2025-07-01"], dev_window_days=365, dev_size=60, min_test=150)
    (row,) = rows
    assert row["test_pool_after_cutoff"] == 120
    assert row["dev_pool_before_cutoff"] == 120
    assert row["after_pool_ge_210"] is False


def test_write_split(tmp_path, records):
    s = make_split(records, date(2025, 7, 1), dev_size=5)
    write_split(s, tmp_path, snapshot={"db_modified": "x"})
    assert len((tmp_path / "dev_ids.txt").read_text().split()) == 5
    assert (tmp_path / "split_meta.json").exists()
