"""Extract our Phase 0 snapshot (data/raw/vulndb.zip) into a folder govulncheck can read.

govulncheck accepts a local database with `-db file:///<folder>`. Using the same snapshot
as Phase 0 means every Job 2 label is tied to one known DB version.

The zip is treated as untrusted:
  * its sha256 must match data/raw/manifest.json;
  * only the exact member names govulncheck needs are accepted (anything else -> error);
  * we build every output path ourselves (no zipfile.extract), so "../" or absolute
    names can never write outside the target folder;
  * symlink entries and oversized members are rejected.

Usage:
    python -m vulnsieve.job2.vulndb_local
"""

from __future__ import annotations

import json
import re
import shutil
import stat
import sys
import zipfile
from pathlib import Path

from vulnsieve import DATA_RAW
from vulnsieve.download import sha256_of
from vulnsieve.job2 import VULNDB_DIR

INDEX_MEMBERS = {"index/db.json", "index/modules.json", "index/vulns.json"}
ID_MEMBER_RE = re.compile(r"ID/GO-\d{4}-\d{4,}\.json")
MAX_MEMBER_BYTES = 50 * 1024 * 1024  # the largest real member is far below this
MARKER = ".extracted_sha256"


class UnsafeZipError(ValueError):
    pass


def is_allowed_name(name: str) -> bool:
    return name in INDEX_MEMBERS or ID_MEMBER_RE.fullmatch(name) is not None


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = info.external_attr >> 16
    return stat.S_ISLNK(mode)


def check_members(z: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    """Return the members to extract, or raise UnsafeZipError. Directory entries are skipped."""
    out = []
    for info in z.infolist():
        name = info.filename
        if name.endswith("/") and name.rstrip("/") in {"index", "ID"}:
            continue  # harmless directory entry
        if not is_allowed_name(name):
            raise UnsafeZipError(f"unexpected member name in zip: {name!r}")
        if _is_symlink(info):
            raise UnsafeZipError(f"symlink member in zip: {name!r}")
        if info.file_size > MAX_MEMBER_BYTES:
            raise UnsafeZipError(f"member too large: {name!r} ({info.file_size} bytes)")
        out.append(info)
    if not INDEX_MEMBERS <= {i.filename for i in out}:
        raise UnsafeZipError(f"zip is missing index files: {sorted(INDEX_MEMBERS)}")
    return out


def extract(zip_path: Path, dest: Path, expected_sha256: str) -> int:
    """Extract safely into dest. Returns the number of files written. Skips if already done."""
    actual = sha256_of(zip_path)
    if actual != expected_sha256:
        raise UnsafeZipError(f"sha256 mismatch: {actual} != {expected_sha256}")
    marker = dest / MARKER
    if marker.exists() and marker.read_text(encoding="utf-8").strip() == actual:
        return 0
    if dest.exists():
        shutil.rmtree(dest)  # stale or partial extraction of another snapshot
    tmp = dest.with_name(dest.name + ".part")
    if tmp.exists():
        shutil.rmtree(tmp)
    with zipfile.ZipFile(zip_path) as z:
        members = check_members(z)
        for info in members:
            parts = info.filename.split("/")  # names are validated: exactly 2 safe parts
            target = tmp.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            data = z.read(info)
            if len(data) > MAX_MEMBER_BYTES:
                raise UnsafeZipError(f"member too large after decompression: {info.filename!r}")
            target.write_bytes(data)
    (tmp / MARKER).write_text(actual, encoding="utf-8")
    tmp.replace(dest)
    return len(members)


def db_url(dest: Path = VULNDB_DIR) -> str:
    """file:/// URL for govulncheck, e.g. file:///D:/projects/vulnsieve/data/vulndb."""
    return dest.resolve().as_uri()


def ensure_extracted(raw_dir: Path = DATA_RAW, dest: Path = VULNDB_DIR) -> dict:
    manifest = json.loads((raw_dir / "manifest.json").read_text(encoding="utf-8"))
    n = extract(raw_dir / "vulndb.zip", dest, manifest["sha256"])
    return {"files_written": n, "db_sha256": manifest["sha256"], "db_modified": manifest["db_modified"]}


def main() -> int:
    info = ensure_extracted()
    print(f"{VULNDB_DIR}: {info}  url={db_url()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
