import io
import json
import zipfile

import pytest

from vulnsieve.parse import iter_raw_from_zip, normalize_symbol, parse_advisory, symbol_rows


# ---------------------------------------------------------------- normalize_symbol

@pytest.mark.parametrize(
    "given, expected",
    [
        ("Reader.Read", "Reader.Read"),
        ("(*Reader).Read", "Reader.Read"),
        ("(Reader).Read", "Reader.Read"),
        ("( *Reader ).Read", "Reader.Read"),
        ("*Reader.Read", "Reader.Read"),
        ("(*List[T]).Push", "List.Push"),
        ("ParseQuery", "ParseQuery"),
        ("init#1", "init"),
        ("  Dial ", "Dial"),
    ],
)
def test_normalize_symbol(given, expected):
    assert normalize_symbol(given) == expected


def test_pointer_and_value_receiver_are_same_symbol():
    assert normalize_symbol("(*Reader).Read") == normalize_symbol("Reader.Read") == normalize_symbol("(Reader).Read")


# ---------------------------------------------------------------- parse_advisory

def test_normal_advisory(rec):
    r = rec("normal")
    assert r["id"] == "GO-2024-0001"
    assert r["cves"] == ["CVE-2024-00001"]
    assert r["ghsas"] == ["GHSA-aaaa-bbbb-cccc"]
    assert r["is_reviewed"] and not r["is_withdrawn"]
    assert r["module_kind"] == "third_party"
    assert r["symbol_status"] == "symbols"
    assert r["unique_symbols"] == ["ParseQuery", "Reader.Read"]
    assert r["n_symbols"] == 2
    assert r["n_packages"] == 1
    assert r["job1_eligible"] and r["job1_exclusion_reasons"] == []
    assert r["id_year"] == 2024
    assert r["references"] == [{"type": "FIX", "url": "https://example.com/fix"}]


def test_missing_symbols_means_whole_package(rec):
    r = rec("whole_package_stdlib")
    assert r["symbol_status"] == "whole_package"
    assert r["module_kind"] == "stdlib"
    assert r["n_symbols"] == 0 and r["unique_symbols"] == []
    assert r["affected"][0]["packages"][0] == {
        "path": "runtime", "symbols": [], "symbols_normalized": [], "goos": [], "goarch": []
    }
    assert not r["job1_eligible"]
    assert r["job1_exclusion_reasons"] == ["symbol_status:whole_package"]


def test_multiple_modules_and_packages(rec):
    r = rec("multi_package")
    assert r["n_modules"] == 3
    assert [a["module"] for a in r["affected"]] == ["example.com/mod", "example.com/mod/v2", "stdlib"]
    assert r["module_kind"] == "mixed"
    # same package+symbols under v1 and v2 modules are counted once
    assert r["n_symbols"] == 3
    assert r["unique_symbols"] == ["Dial", "NewServer", "Server.Serve"]
    assert r["n_packages"] == 3  # server, client, net/http
    # net/http listed without symbols -> partial, not eligible for Job 1 scoring
    assert r["symbol_status"] == "partial"
    assert not r["job1_eligible"]
    assert r["ghsas"] == ["GHSA-dddd-eeee-ffff"] and r["cves"] == []


def test_withdrawn_is_kept_but_flagged(rec):
    r = rec("withdrawn")
    assert r["is_withdrawn"] and r["withdrawn"] == "2024-05-20T00:00:00Z"
    assert r["symbol_status"] == "symbols"
    assert r["job1_exclusion_reasons"] == ["withdrawn"]
    assert not r["job1_eligible"]


def test_goos_goarch_restrictions(rec):
    r = rec("goos_goarch")
    pkg = r["affected"][0]["packages"][0]
    assert pkg["goos"] == ["windows"]
    assert pkg["goarch"] == ["amd64", "arm64"]
    assert r["has_platform_restriction"]
    assert r["job1_eligible"]


def test_unreviewed_without_packages_or_aliases(rec):
    r = rec("unreviewed_no_packages")
    assert r["aliases"] == [] and r["cves"] == [] and r["references"] == []
    assert r["symbol_status"] == "no_packages"
    assert r["review_status"] == "UNREVIEWED" and not r["is_reviewed"]
    assert r["job1_exclusion_reasons"] == ["unreviewed", "symbol_status:no_packages"]
    assert not r["has_platform_restriction"]


def test_minimal_advisory_does_not_crash():
    r = parse_advisory({"id": "GO-2021-0001", "published": "2021-01-01T00:00:00Z"})
    assert r["symbol_status"] == "no_packages"
    assert r["module_kind"] == "none"
    assert r["summary"] == "" and r["details"] == ""
    assert r["review_status"] is None and not r["job1_eligible"]


def test_symbol_rows(rec):
    rows = list(symbol_rows(rec("multi_package")))
    assert len(rows) == 5  # 3 under v1 module + 2 under v2 module (raw rows, not de-duplicated)
    assert {r["symbol"] for r in rows} == {"Server.Serve", "NewServer", "Dial"}
    assert all(r["id"] == "GO-2025-0003" for r in rows)


# ---------------------------------------------------------------- zip reading

def _zip_with(members: dict[str, bytes]) -> io.BytesIO:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
    buf.seek(0)
    return buf


def test_iter_raw_from_zip_only_reads_expected_members(tmp_path, raw):
    good = json.dumps(raw("normal")).encode()
    zpath = tmp_path / "vulndb.zip"
    zpath.write_bytes(_zip_with({
        "ID/GO-2024-0001.json": good,
        "index/db.json": b'{"modified":"2026-01-01T00:00:00Z"}',
        "../evil.json": b"{}",
        "ID/../../evil.json": b"{}",
        "ID/notes.txt": b"hello",
    }).getvalue())
    got = list(iter_raw_from_zip(zpath))
    assert [g["id"] for g in got] == ["GO-2024-0001"]
