"""Plain-text helpers for baseline B2 ("text search"). No Go parser, no types: just text.

- `clean()` blanks out comments (and, optionally, string literals) but keeps every newline,
  so line numbers stay correct and `Parse(` inside a comment or a string never counts.
- `imports()` reads a file's imports: which local name the file uses for each package.
- `find_call()` applies one of B2's matching rules to one file.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# --------------------------------------------------------------------------- cleaning


def clean(src: str, blank_strings: bool = True) -> str:
    """Replace comments (and string/rune literals if blank_strings) with spaces, keeping newlines."""
    out: list[str] = []
    i, n = 0, len(src)

    def blank(s: str) -> str:
        return "".join("\n" if ch == "\n" else " " for ch in s)

    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            j = src.find("\n", i)
            j = n if j == -1 else j
            out.append(blank(src[i:j]))
            i = j
        elif ch == "/" and nxt == "*":
            j = src.find("*/", i + 2)
            j = n if j == -1 else j + 2
            out.append(blank(src[i:j]))
            i = j
        elif ch in "\"'`":
            j = i + 1
            if ch == "`":
                k = src.find("`", j)
                j = n if k == -1 else k + 1
            else:
                while j < n and src[j] != ch and src[j] != "\n":
                    j += 2 if src[j] == "\\" else 1
                j = min(j + 1, n)
            lit = src[i:j]
            out.append(ch + blank(lit[1:-1]) + ch if blank_strings and len(lit) >= 2 else lit)
            i = j
        else:
            out.append(ch)
            i += 1
    return "".join(out)


# --------------------------------------------------------------------------- imports

_IMPORT_SPEC = re.compile(r'(?:([A-Za-z_]\w*|\.)\s+)?"([^"\n]+)"')
_IMPORT_DECL = re.compile(r"\bimport\s*(\((?P<group>[^)]*)\)|(?P<single>(?:[A-Za-z_]\w*\s+|\.\s+)?\"[^\"\n]+\"))")


def imports(src_no_comments: str) -> dict[str, str]:
    """{import path: local name} for one file. Local name: alias, "." (dot import), "_" (blank),
    or "" (no alias: the caller must use the package's own name)."""
    out: dict[str, str] = {}
    for m in _IMPORT_DECL.finditer(src_no_comments):
        body = m.group("group") if m.group("group") is not None else m.group("single")
        for spec in _IMPORT_SPEC.finditer(body):
            out[spec.group(2)] = spec.group(1) or ""
    return out


# --------------------------------------------------------------------------- matching

RULES = ("loose", "typed")


@dataclass(frozen=True)
class Match:
    symbol: str
    line: int
    text: str  # the matched line, stripped


def _line_of(code: str, pos: int) -> int:
    return code.count("\n", 0, pos) + 1


def find_call(code: str, raw_lines: list[str], local: str, symbols: list[str], rule: str) -> Match | None:
    """First call of any symbol in one file (code = clean(src), comments and strings blanked).

    local = the name this file uses for the vulnerable package ("." for a dot import).
    Function F: `local.F(` (or `F(` after a dot import), generic `local.F[...](` too.
    Method T.M: rule "loose" -> any `.M(` in the file (we cannot know the receiver's type from text);
                rule "typed" -> `.M(` AND the file names the type `local.T` somewhere.
    """
    if rule not in RULES:
        raise ValueError(f"unknown rule {rule!r}")
    qual = r"(?<![\w.])" if local == "." else r"(?<![\w.])" + re.escape(local) + r"\s*\.\s*"
    best: Match | None = None
    for sym in symbols:
        if "." in sym:
            typ, meth = sym.split(".", 1)
            pat = re.compile(r"\.\s*" + re.escape(meth) + r"\s*(?:\[[^\]\n]*\])?\s*\(")
            if rule == "typed" and not re.search(qual + re.escape(typ) + r"\b", code):
                continue
        else:
            pat = re.compile(qual + re.escape(sym) + r"\s*(?:\[[^\]\n]*\])?\s*\(")
        m = pat.search(code)
        if m:
            line = _line_of(code, m.start())
            if best is None or line < best.line:
                text = raw_lines[line - 1].strip() if line - 1 < len(raw_lines) else ""
                best = Match(sym, line, text[:160])
    return best
