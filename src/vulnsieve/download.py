"""Download the Go vulnerability database ONCE and record exactly what we got.

Usage:
    python -m vulnsieve.download            # downloads only if missing
    python -m vulnsieve.download --refresh  # deliberately fetch a new snapshot

Files written (both gitignored):
    data/raw/vulndb.zip       the official Go vuln DB (OSV format)
    data/raw/manifest.json    url, time, sha256, size, and the DB's own "modified" stamp
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from vulnsieve import DATA_RAW
from vulnsieve.http import get_bytes

log = logging.getLogger(__name__)

VULNDB_ZIP_URL = "https://vuln.go.dev/vulndb.zip"
ZIP_NAME = "vulndb.zip"
MANIFEST_NAME = "manifest.json"


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_db_modified(zip_path: Path) -> str | None:
    """The zip carries index/db.json = {"modified": "..."}: the snapshot's own timestamp."""
    with zipfile.ZipFile(zip_path) as z:
        try:
            return json.loads(z.read("index/db.json")).get("modified")
        except KeyError:
            return None


def download(dest_dir: Path = DATA_RAW, refresh: bool = False) -> dict:
    dest_dir.mkdir(parents=True, exist_ok=True)
    zip_path = dest_dir / ZIP_NAME
    manifest_path = dest_dir / MANIFEST_NAME

    if zip_path.exists() and manifest_path.exists() and not refresh:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        actual = sha256_of(zip_path)
        if actual != manifest["sha256"]:
            raise RuntimeError(
                f"{zip_path} does not match its manifest (sha256 {actual} != "
                f"{manifest['sha256']}). Run with --refresh to download again."
            )
        log.info("Using cached snapshot (db modified %s); not downloading.", manifest["db_modified"])
        return manifest

    log.info("Downloading %s ...", VULNDB_ZIP_URL)
    body = get_bytes(VULNDB_ZIP_URL, timeout=120)

    # Write to a temp file first, then rename: a half-finished download never looks complete.
    tmp = zip_path.with_suffix(".zip.part")
    tmp.write_bytes(body)
    with zipfile.ZipFile(tmp) as z:  # fails loudly if the body is not a valid zip
        bad = z.testzip()
        if bad is not None:
            raise RuntimeError(f"Corrupt member in downloaded zip: {bad}")
    tmp.replace(zip_path)

    manifest = {
        "url": VULNDB_ZIP_URL,
        "downloaded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sha256": sha256_of(zip_path),
        "size_bytes": zip_path.stat().st_size,
        "db_modified": read_db_modified(zip_path),
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    log.info("Saved %s (%d bytes, db modified %s)", zip_path, manifest["size_bytes"], manifest["db_modified"])
    return manifest


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--refresh", action="store_true", help="download a new snapshot even if one exists")
    p.add_argument("--dest", type=Path, default=DATA_RAW)
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    manifest = download(args.dest, args.refresh)
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
