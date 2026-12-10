"""Turn raw OSV advisories from the Go vuln DB into clean, flat-ish records.

Usage:
    python -m vulnsieve.parse

Reads  data/raw/vulndb.zip
Writes data/processed/advisories.jsonl   one advisory per line (ALL advisories, with flags)
       data/processed/symbols.jsonl      one line per (advisory, module, package, symbol)

Key ideas
---------
* We keep EVERY advisory, including withdrawn, unreviewed and whole-package ones.
  Instead of deleting them we add flags, and `job1_eligible` says whether an
  advisory can be used to score Job 1 (finding vulnerable symbols).
* symbol_status:
    "symbols"        every listed package has a symbol list
    "partial"        some packages have symbols, some do not (= whole package affected)
    "whole_package"  packages are listed but none has symbols
    "no_packages"    no package/import info at all
* The zip is untrusted input: we only read members named like ID/GO-YYYY-NNNN.json,
  straight from the zip into memory (nothing is extracted to disk).
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
import zipfile
from pathlib import Path
from typing import Any, Iterable, Iterator

from vulnsieve import DATA_PROCESSED, DATA_RAW

log = logging.getLogger(__name__)

STDLIB_MODULES = {"stdlib", "toolchain"}
MEMBER_RE = re.compile(r"^ID/GO-\d{4}-\d{4,}\.json$")
MAX_MEMBER_BYTES = 5 * 1024 * 1024  # one advisory is a few KB; refuse anything huge
GO_ID_RE = re.compile(r"^GO-(\d{4})-\d+$")


# ---------------------------------------------------------------- symbols

_RECEIVER_RE = re.compile(r"^\(\s*\*?\s*([A-Za-z_]\w*)(?:\[[^\]]*\])?\s*\)\.(\w+)$")
_INIT_SUFFIX_RE = re.compile(r"#\d+$")


def normalize_symbol(sym: str) -> str:
    """Give every spelling of a Go symbol one canonical form.

    "(*Reader).Read" -> "Reader.Read"
    "(Reader).Read"  -> "Reader.Read"
    "*Reader.Read"   -> "Reader.Read"
    "Reader.Read"    -> "Reader.Read"
    "init#1"         -> "init"        (the DB numbers multiple init funcs)
    "ParseQuery"     -> "ParseQuery"
    """
    s = sym.strip()
    s = _INIT_SUFFIX_RE.sub("", s)
    m = _RECEIVER_RE.match(s)
    if m:
        return f"{m.group(1)}.{m.group(2)}"
    return s.lstrip("*")


# ---------------------------------------------------------------- parsing

def _go_id_year(adv_id: str) -> int | None:
    m = GO_ID_RE.match(adv_id)
    return int(m.group(1)) if m else None


def parse_advisory(raw: dict[str, Any]) -> dict[str, Any]:
    """Convert one raw OSV advisory dict into our record format."""
    adv_id = raw["id"]
    aliases = list(raw.get("aliases") or [])
    review_status = (raw.get("database_specific") or {}).get("review_status")
    withdrawn = raw.get("withdrawn")

    affected = []
    for af in raw.get("affected") or []:
        module = (af.get("package") or {}).get("name", "")
        eco = af.get("ecosystem_specific") or {}
        packages = []
        for imp in eco.get("imports") or []:
            symbols = list(imp.get("symbols") or [])
            packages.append(
                {
                    "path": imp.get("path", ""),
                    "symbols": symbols,
                    "symbols_normalized": sorted({normalize_symbol(s) for s in symbols}),
                    "goos": list(imp.get("goos") or []),
                    "goarch": list(imp.get("goarch") or []),
                }
            )
        affected.append(
            {
                "module": module,
                "is_stdlib": module in STDLIB_MODULES,
                "ranges": af.get("ranges") or [],
                "packages": packages,
            }
        )

    all_packages = [p for af in affected for p in af["packages"]]
    with_syms = [p for p in all_packages if p["symbols"]]
    if not all_packages:
        symbol_status = "no_packages"
    elif len(with_syms) == len(all_packages):
        symbol_status = "symbols"
    elif with_syms:
        symbol_status = "partial"
    else:
        symbol_status = "whole_package"

    stdlib_flags = {af["is_stdlib"] for af in affected}
    if stdlib_flags == {True}:
        module_kind = "stdlib"
    elif stdlib_flags == {False}:
        module_kind = "third_party"
    elif stdlib_flags:
        module_kind = "mixed"
    else:
        module_kind = "none"

    # Unique (package, symbol) pairs: the same package can appear under several
    # module entries (e.g. different major versions), so de-duplicate.
    pkg_syms = sorted({(p["path"], s) for p in all_packages for s in p["symbols_normalized"]})
    unique_symbols = sorted({s for _, s in pkg_syms})

    is_reviewed = review_status == "REVIEWED"
    reasons = []
    if withdrawn:
        reasons.append("withdrawn")
    if not is_reviewed:
        reasons.append("unreviewed")
    if symbol_status != "symbols":
        reasons.append(f"symbol_status:{symbol_status}")

    return {
        "id": adv_id,
        "schema_version": raw.get("schema_version"),
        "published": raw.get("published"),
        "modified": raw.get("modified"),
        "withdrawn": withdrawn,
        "is_withdrawn": bool(withdrawn),
        "id_year": _go_id_year(adv_id),
        "summary": raw.get("summary") or "",
        "details": raw.get("details") or "",
        "aliases": aliases,
        "cves": [a for a in aliases if a.startswith("CVE-")],
        "ghsas": [a for a in aliases if a.startswith("GHSA-")],
        "related": list(raw.get("related") or []),
        "review_status": review_status,
        "is_reviewed": is_reviewed,
        "references": [
            {"type": r.get("type"), "url": r.get("url")} for r in raw.get("references") or []
        ],
        "affected": affected,
        "module_kind": module_kind,
        "symbol_status": symbol_status,
        "has_platform_restriction": any(p["goos"] or p["goarch"] for p in all_packages),
        "n_modules": len(affected),
        "n_packages": len({p["path"] for p in all_packages}),
        "n_symbols": len(pkg_syms),
        "unique_symbols": unique_symbols,
        "job1_eligible": not reasons,
        "job1_exclusion_reasons": reasons,
    }


def symbol_rows(rec: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Explode one record into rows of (advisory, module, package, symbol)."""
    for af in rec["affected"]:
        for p in af["packages"]:
            for s in p["symbols"]:
                yield {
                    "id": rec["id"],
                    "module": af["module"],
                    "package": p["path"],
                    "symbol": s,
                    "symbol_normalized": normalize_symbol(s),
                    "is_stdlib": af["is_stdlib"],
                }


# ---------------------------------------------------------------- IO

def iter_raw_from_zip(zip_path: Path) -> Iterator[dict[str, Any]]:
    """Yield raw advisory dicts from vulndb.zip, reading only safe, expected members."""
    with zipfile.ZipFile(zip_path) as z:
        for info in z.infolist():
            if info.is_dir() or not MEMBER_RE.match(info.filename):
                continue
            if info.file_size > MAX_MEMBER_BYTES:
                raise ValueError(f"Refusing oversized member {info.filename} ({info.file_size} bytes)")
            yield json.loads(z.read(info))


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
            n += 1
    return n


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def build(zip_path: Path = DATA_RAW / "vulndb.zip", out_dir: Path = DATA_PROCESSED) -> tuple[int, int]:
    records = sorted((parse_advisory(r) for r in iter_raw_from_zip(zip_path)), key=lambda r: r["id"])
    n_adv = write_jsonl(out_dir / "advisories.jsonl", records)
    n_sym = write_jsonl(out_dir / "symbols.jsonl", (row for r in records for row in symbol_rows(r)))
    return n_adv, n_sym


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--zip", type=Path, default=DATA_RAW / "vulndb.zip")
    p.add_argument("--out", type=Path, default=DATA_PROCESSED)
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if not args.zip.exists():
        log.error("%s not found. Run `python -m vulnsieve.download` first.", args.zip)
        return 1
    n_adv, n_sym = build(args.zip, args.out)
    log.info("Wrote %d advisories and %d symbol rows to %s", n_adv, n_sym, args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
