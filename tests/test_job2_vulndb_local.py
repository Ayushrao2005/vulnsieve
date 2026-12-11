"""Safe extraction of the vuln DB zip: only expected names, no path tricks, sha256 checked."""

import hashlib
import stat
import zipfile

import pytest

from vulnsieve.job2.vulndb_local import UnsafeZipError, db_url, extract, is_allowed_name

GOOD = {
    "index/db.json": b'{"modified":"2026-12-04T21:12:45Z"}',
    "index/modules.json": b"[]",
    "index/vulns.json": b"[]",
    "ID/GO-2020-0001.json": b'{"id":"GO-2020-0001"}',
}


def make_zip(path, members, symlink=None):
    with zipfile.ZipFile(path, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
        if symlink:
            info = zipfile.ZipInfo(symlink)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(info, "../../etc/passwd")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_good_zip_extracts_and_is_skipped_next_time(tmp_path):
    zp = tmp_path / "db.zip"
    sha = make_zip(zp, GOOD)
    dest = tmp_path / "out"
    assert extract(zp, dest, sha) == 4
    assert (dest / "ID" / "GO-2020-0001.json").read_bytes() == GOOD["ID/GO-2020-0001.json"]
    assert extract(zp, dest, sha) == 0  # marker matches: nothing rewritten
    assert db_url(dest).startswith("file:///")


@pytest.mark.parametrize("bad_name", [
    "../evil.json",
    "ID/../../evil.json",
    "/abs/GO-2020-0001.json",
    "C:/x/GO-2020-0001.json",
    "ID/GO-2020-0001.json.exe",
    "ID/sub/GO-2020-0001.json",
    "index/other.json",
    "README.md",
])
def test_unexpected_names_are_rejected(tmp_path, bad_name):
    zp = tmp_path / "db.zip"
    sha = make_zip(zp, {**GOOD, bad_name: b"x"})
    with pytest.raises(UnsafeZipError):
        extract(zp, tmp_path / "out", sha)
    assert not (tmp_path / "evil.json").exists()
    assert not (tmp_path / "out").exists()


def test_symlink_member_is_rejected(tmp_path):
    zp = tmp_path / "db.zip"
    sha = make_zip(zp, GOOD, symlink="ID/GO-2020-0002.json")
    with pytest.raises(UnsafeZipError, match="symlink"):
        extract(zp, tmp_path / "out", sha)


def test_oversized_member_is_rejected(tmp_path, monkeypatch):
    import vulnsieve.job2.vulndb_local as m
    monkeypatch.setattr(m, "MAX_MEMBER_BYTES", 10)
    zp = tmp_path / "db.zip"
    sha = make_zip(zp, {**GOOD, "ID/GO-2020-0002.json": b"x" * 100})
    with pytest.raises(UnsafeZipError, match="too large"):
        extract(zp, tmp_path / "out", sha)


def test_sha256_mismatch_is_rejected(tmp_path):
    zp = tmp_path / "db.zip"
    make_zip(zp, GOOD)
    with pytest.raises(UnsafeZipError, match="sha256"):
        extract(zp, tmp_path / "out", "0" * 64)


def test_missing_index_is_rejected(tmp_path):
    zp = tmp_path / "db.zip"
    sha = make_zip(zp, {"ID/GO-2020-0001.json": b"{}"})
    with pytest.raises(UnsafeZipError, match="index"):
        extract(zp, tmp_path / "out", sha)


def test_allowed_names():
    assert is_allowed_name("ID/GO-2026-12345.json")
    assert not is_allowed_name("ID/GO-26-1.json")
