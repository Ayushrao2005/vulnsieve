"""GHSA date fetcher, without network (fake fetch)."""

import json

from vulnsieve.alias_dates import GHSA_RE, fetch_all, gh_fetch, load_ghsa_dates


def test_ghsa_id_check_blocks_odd_strings():
    assert GHSA_RE.match("GHSA-f2g3-hh2r-cwgc")
    for bad in ["GHSA-f2g3-hh2r-cwgc; rm -rf /", "../x", "GHSA-AAAA-BBBB-CCCC", "--paginate"]:
        assert not GHSA_RE.match(bad)
        assert gh_fetch(bad) == {"error": "bad_id"}  # rejected before any subprocess


def test_fetch_all_skips_known_and_retries_errors():
    calls = []

    def fake(g):
        calls.append(g)
        return {"published_at": "2026-04-06T17:53:40Z", "withdrawn_at": None}

    existing = {"GHSA-aaaa": {"published_at": "2026-01-01T00:00:00Z"}, "GHSA-bbbb": {"error": "gh_exit_1"}}
    out = fetch_all(["GHSA-aaaa", "GHSA-bbbb", "GHSA-cccc"], existing, fake)
    assert calls == ["GHSA-bbbb", "GHSA-cccc"]
    assert out["GHSA-aaaa"]["published_at"].startswith("2026-01-01")


def test_load_ghsa_dates_drops_errors(tmp_path):
    p = tmp_path / "d.json"
    p.write_text(json.dumps({"ghsas": {"GHSA-a": {"published_at": "2026-04-06T23:30:00Z"},
                                       "GHSA-b": {"error": "not_found"}}}))
    d = load_ghsa_dates(p)
    assert list(d) == ["GHSA-a"] and d["GHSA-a"].isoformat() == "2026-04-06"
