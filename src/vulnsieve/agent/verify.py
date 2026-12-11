"""Checks done by CODE on the model's answer (never by the model): JSON shape, evidence, item accounting,
and the fail-safe that turns anything unverified into `called`.

Evidence check (hallucination rate): every cited step must name a function that exists in the index, at a
file that exists in the sandbox, with a line inside that function's body. For `called`, we also check the
chain: first step is an entry point, last step is a vulnerable symbol of the advisory, and every step to
the next is an edge in the index (static call, use as a value, closure, interface call that may dispatch
to it, or a call through a function value to a function that is used as a value somewhere).

Fail-safe (approved 2026-12-11): errors, budget exhaustion, invalid JSON, a missing answer, or a
`not_called` that is not verified -> `called`. A `not_called` is verified only if the packet was not
truncated, EVERY packet item of that advisory has a non-empty reason, no packet item shows an ENTRY POINT
calling a vulnerable symbol directly (an S item with an entry-point caller is reachable by definition; added
in step 5 as an injection defence: a fooled model can write reasons, but cannot change the index), and every
cited evidence step is valid.
A `called` answer stays `called` even if its evidence is wrong (that only counts as a hallucination).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from vulnsieve.agent.index import CodeIndex
from vulnsieve.agent.packet import AdvisoryPacket
from vulnsieve.agent.tools import Sandbox, ToolError

VERDICTS = ("called", "not_called")
FALLBACK_CAUSES = ("llm_error", "too_large", "budget", "invalid_json", "missing_answer", "packet_truncated",
                   "unaccounted_items", "contradicts_index", "bad_evidence")


class AnswerError(ValueError):
    pass


def extract_json(text: str | None) -> dict[str, Any]:
    """The model must reply with only a JSON object; we tolerate a ```json fence around it."""
    if not text or not text.strip():
        raise AnswerError("empty reply")
    t = text.strip()
    m = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", t, flags=re.S)
    if m:
        t = m.group(1)
    try:
        obj = json.loads(t)
    except ValueError:
        raise AnswerError("not valid JSON") from None
    if not isinstance(obj, dict) or not isinstance(obj.get("answers"), list):
        raise AnswerError('missing "answers" list')
    return obj


def validate_answers(obj: dict[str, Any], keys: list[str], aliases: dict[str, str] | None = None
                     ) -> dict[str, dict[str, Any]]:
    """-> {advisory key: answer}. Raises AnswerError for a malformed answer (missing ones are allowed here).
    aliases (p2): the advisory ID shown in the packet is accepted for its key ("GO-..." -> "A1"); parsing only."""
    out: dict[str, dict[str, Any]] = {}
    for a in obj["answers"]:
        if not isinstance(a, dict):
            raise AnswerError("an answer is not an object")
        k = a.get("advisory")
        if aliases and isinstance(k, str) and k in aliases:
            k = aliases[k]
        if k not in keys:
            raise AnswerError(f"unknown advisory key {str(k)[:20]!r}")
        if k in out:
            raise AnswerError(f"two answers for {k}")
        if a.get("verdict") not in VERDICTS:
            raise AnswerError(f"{k}: verdict must be called or not_called")
        c = a.get("confidence")
        if isinstance(c, bool) or not isinstance(c, (int, float)) or not 0 <= c <= 1:
            raise AnswerError(f"{k}: confidence must be a number from 0 to 1")
        ev = a.get("evidence", [])
        if not isinstance(ev, list) or not all(isinstance(s, dict) for s in ev):
            raise AnswerError(f"{k}: evidence must be a list of objects")
        items = a.get("items", {})
        if not isinstance(items, dict):
            raise AnswerError(f"{k}: items must be an object")
        out[k] = {"verdict": a["verdict"], "confidence": float(c), "evidence": ev,
                  "items": {str(i): r for i, r in items.items()}}
    return out


# --------------------------------------------------------------------------- evidence

@dataclass
class EvidenceCheck:
    n_steps: int = 0
    n_valid: int = 0
    problems: list[str] = field(default_factory=list)
    chain_valid: bool | None = None  # only for called
    chain_problems: list[str] = field(default_factory=list)  # why the chain is not valid (shown in a repair turn)
    fn_ids: list[int | None] = field(default_factory=list)

    @property
    def all_valid(self) -> bool:
        return self.n_valid == self.n_steps


def _find_fns(ix: CodeIndex, function: str) -> list[dict[str, Any]]:
    return ix.q("SELECT * FROM fn WHERE pkg || '.' || name = ?", (function,))


def check_step(ix: CodeIndex, sb: Sandbox, step: dict[str, Any]) -> tuple[bool, str, int | None]:
    fnname, path, line = step.get("function"), step.get("path"), step.get("line")
    if not isinstance(fnname, str) or not isinstance(path, str) or isinstance(line, bool) or not isinstance(line, int):
        return False, "step needs function (string), path (string) and line (integer)", None
    fns = _find_fns(ix, fnname)
    if not fns:
        return False, f"function {fnname[:80]} not in index", None
    try:
        n_lines = len(sb.read_lines(path))
    except ToolError as e:
        return False, f"{path[:80]}: {e}", None
    if not 1 <= line <= n_lines:
        return False, f"{path[:80]}:{line} out of range", None
    for f in fns:
        if f["path"] == path and f["line"] <= line <= max(f["end_line"], f["line"]):
            return True, "", f["id"]
    return False, f"{path[:80]}:{line} is not inside {fnname[:80]}", None


def edge_ok(ix: CodeIndex, a: int, b: int) -> bool:
    if ix.q("SELECT 1 FROM call WHERE src=? AND dst=? LIMIT 1", (a, b)):
        return True
    if ix.q("SELECT 1 FROM ref WHERE src=? AND dst=? LIMIT 1", (a, b)):
        return True
    fb = ix.fn(b)
    if fb and fb["parent"] == a:
        return True
    if fb and "." in fb["name"] and "$" not in fb["name"]:
        tname, method = fb["name"].rsplit(".", 1)
        full = f"{fb['pkg']}.{tname}"
        if ix.q("SELECT 1 FROM icall i JOIN impl m ON m.iface=i.iface WHERE i.src=? AND i.method=? "
                "AND m.type IN (?, ?) LIMIT 1", (a, method, full, "*" + full)):
            return True
    if ix.q("SELECT 1 FROM dcall WHERE src=? LIMIT 1", (a,)) and ix.q("SELECT 1 FROM ref WHERE dst=? LIMIT 1", (b,)):
        return True
    return False


def check_evidence(ix: CodeIndex, sb: Sandbox, evidence: list[dict[str, Any]], verdict: str,
                   vuln_symbols: list[str]) -> EvidenceCheck:
    ec = EvidenceCheck(n_steps=len(evidence))
    for n, s in enumerate(evidence, 1):
        ok, why, fid = check_step(ix, sb, s)
        ec.n_valid += ok
        ec.fn_ids.append(fid)
        if not ok:
            ec.problems.append(f"step {n}: {why}")
    if verdict == "called":
        ids = ec.fn_ids
        if not ids:
            ec.chain_problems.append("the chain is empty")
        elif any(i is None for i in ids):
            ec.chain_problems.append("some steps are not valid (see above)")
        else:
            first, last = ix.fn(ids[0]), ix.fn(ids[-1])
            if not first["entry"]:
                ec.chain_problems.append(f"first step {_label(first)} is not an entry point of the repository")
            if f"{last['pkg']}.{last['name']}" not in vuln_symbols:
                ec.chain_problems.append(f"last step {_label(last)} is not one of the vulnerable symbols")
            for n, (a, b) in enumerate(zip(ids, ids[1:]), 1):
                if not edge_ok(ix, a, b):
                    ec.chain_problems.append(f"step {n} ({_label(ix.fn(a))}) does not call or use step {n + 1} "
                                             f"({_label(ix.fn(b))})")
        ec.chain_valid = not ec.chain_problems
    return ec


def _label(f: dict[str, Any]) -> str:
    return f"{f['pkg']}.{f['name']}"[:100]


# --------------------------------------------------------------------------- decision

@dataclass
class Decision:
    advisory_id: str
    prediction: str  # final, after the fail-safe
    score: float  # P(called) used for the DEV curve; 1.0 for fallbacks
    model_verdict: str | None
    confidence: float | None
    fallback: str | None  # one of FALLBACK_CAUSES, or None
    evidence: list[dict[str, Any]] = field(default_factory=list)
    evidence_check: dict[str, Any] = field(default_factory=dict)
    unaccounted: list[str] = field(default_factory=list)
    reasons: dict[str, str] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        return dict(self.__dict__)


def fallback(p: AdvisoryPacket, cause: str, answer: dict[str, Any] | None = None) -> Decision:
    return Decision(p.advisory_id, "called", 1.0, answer["verdict"] if answer else None,
                    answer["confidence"] if answer else None, cause,
                    evidence=answer["evidence"] if answer else [], reasons=answer["items"] if answer else {})


def decide(p: AdvisoryPacket, answer: dict[str, Any] | None, ix: CodeIndex, sb: Sandbox) -> Decision:
    if answer is None:
        return fallback(p, "missing_answer")
    ec = check_evidence(ix, sb, answer["evidence"], answer["verdict"], p.symbols)
    ecj = {"n_steps": ec.n_steps, "n_valid": ec.n_valid, "chain_valid": ec.chain_valid,
           "problems": (ec.problems + ec.chain_problems)[:10]}
    if answer["verdict"] == "called":
        return Decision(p.advisory_id, "called", answer["confidence"], "called", answer["confidence"], None,
                        answer["evidence"], ecj, reasons=answer["items"])
    if p.truncated:
        d = fallback(p, "packet_truncated", answer)
    else:
        missing = [i for i in p.item_ids if not str(answer["items"].get(i, "")).strip()]
        if missing:
            d = fallback(p, "unaccounted_items", answer)
            d.unaccounted = missing
        elif any(i.kind == "S" and i.caller_entry for i in p.items):
            d = fallback(p, "contradicts_index", answer)
        elif not ec.all_valid:
            d = fallback(p, "bad_evidence", answer)
        else:
            return Decision(p.advisory_id, "not_called", 1.0 - answer["confidence"], "not_called",
                            answer["confidence"], None, answer["evidence"], ecj, reasons=answer["items"])
    d.evidence_check = ecj
    return d
