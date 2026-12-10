"""How hard is Job 1? Does the advisory text already name the vulnerable symbols?

For each symbol of an advisory we search summary + details and label it:
    exact    the full symbol appears as a whole word. All receiver spellings
             count: "Reader.Read", "(*Reader).Read", "(Reader).Read",
             and package-qualified "bufio.(*Reader).Read".
    partial  only part of a Type.Method symbol appears ("Read" or "Reader").
             For a plain function symbol there is no "partial".
    absent   no mention at all.

Then per advisory:
    easy   every symbol is exact
    hard   no symbol is exact or partial
    mixed  anything in between

Main method: case-SENSITIVE (Go names are case-sensitive: "Parse" != "parse").
Extra column: the same with case-INSENSITIVE matching, to see if it matters.
"""

from __future__ import annotations

import re
from collections import Counter
from functools import lru_cache
from typing import Any, Iterable

from vulnsieve.parse import normalize_symbol

EXACT, PARTIAL, ABSENT = "exact", "partial", "absent"
EASY, MIXED, HARD = "easy", "mixed", "hard"


def _word(s: str) -> str:
    return rf"(?<!\w){re.escape(s)}(?!\w)"


@lru_cache(maxsize=None)
def _patterns(symbol: str, ignore_case: bool) -> tuple[re.Pattern, list[re.Pattern]]:
    flags = re.IGNORECASE if ignore_case else 0
    canon = normalize_symbol(symbol)
    if "." in canon:
        typ, meth = canon.split(".", 1)
        t, m = re.escape(typ), re.escape(meth)
        # Reader.Read | *Reader.Read | (*Reader).Read | (Reader).Read | (*Reader[T]).Read
        receiver = rf"(?:\(\s*\*?\s*{t}(?:\[[^\]]*\])?\s*\)|\*?{t})"
        exact = re.compile(rf"(?<!\w){receiver}\.{m}(?!\w)", flags)
        partial = [re.compile(_word(meth), flags), re.compile(_word(typ), flags)]
    else:
        exact = re.compile(_word(canon), flags)
        partial = []
    return exact, partial


def classify_symbol(symbol: str, text: str, ignore_case: bool = False) -> str:
    exact, partial = _patterns(symbol, ignore_case)
    if exact.search(text):
        return EXACT
    if any(p.search(text) for p in partial):
        return PARTIAL
    return ABSENT


def classify_advisory(symbols: Iterable[str], text: str, ignore_case: bool = False) -> tuple[str, dict[str, str]]:
    labels = {s: classify_symbol(s, text, ignore_case) for s in sorted(set(symbols))}
    values = set(labels.values())
    if not labels:
        raise ValueError("advisory has no symbols")
    if values == {EXACT}:
        level = EASY
    elif values == {ABSENT}:
        level = HARD
    else:
        level = MIXED
    return level, labels


def advisory_text(rec: dict[str, Any]) -> str:
    return f"{rec.get('summary', '')}\n{rec.get('details', '')}"


def analyse(records: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Difficulty stats over the given records (each must have unique_symbols)."""
    records = list(records)
    out: dict[str, Any] = {}
    per_adv = []
    for mode, ic in (("case_sensitive", False), ("case_insensitive", True)):
        adv_levels: Counter = Counter()
        sym_labels: Counter = Counter()
        by_kind: dict[str, Counter] = {}
        any_exact = 0
        for rec in records:
            level, labels = classify_advisory(rec["unique_symbols"], advisory_text(rec), ic)
            adv_levels[level] += 1
            any_exact += EXACT in labels.values()
            sym_labels.update(labels.values())
            by_kind.setdefault(rec["module_kind"], Counter())[level] += 1
            if not ic:
                per_adv.append({"id": rec["id"], "level": level, "labels": labels})
        out[mode] = {
            "advisories": dict(adv_levels),
            "advisories_with_at_least_one_exact": any_exact,
            "symbols": dict(sym_labels),
            "advisories_by_module_kind": {k: dict(v) for k, v in sorted(by_kind.items())},
        }
    out["n_advisories"] = sum(out["case_sensitive"]["advisories"].values())
    out["per_advisory"] = per_adv
    return out
