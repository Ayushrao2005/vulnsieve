"""Checks done by CODE on the model's answer (never by the model): JSON shape, evidence, item accounting,
and the fail-safe that turns anything unverified into `called`.

Evidence check (hallucination rate). p3: evidence is a list of FULL FUNCTION NAMES only (don't ask the LLM for
facts the tools already know); a step is valid if that function exists in the index. For `called`, we also check
the chain: first step is an entry point, last step is a vulnerable symbol of the advisory, and every step to
the next is an edge in the index (static call, use as a value, closure, interface call that may dispatch
to it, or a call through a function value to a function that is used as a value somewhere). Code then fills in
the call site (file:line) of every link from the index. (p1/p2 answers with {"function","path","line"} steps are
read by their function name.)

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
from vulnsieve.agent.tools import Sandbox, resolve_full_name

VERDICTS = ("called", "not_called")
FALLBACK_CAUSES = ("llm_error", "too_large", "budget", "invalid_json", "missing_answer", "packet_truncated",
                   "unaccounted_items", "missing_reason", "contradicts_index", "bad_evidence")
# missing_reason (p4): a not_called answer without a reason for every shown K entry (interface conversion of a
# vulnerable type) of the packet.


class AnswerError(ValueError):
    pass


def first_json_object(text: str) -> Any:
    """p3, text tool protocol: the FIRST complete JSON object in the reply; anything after it is ignored."""
    t = text.strip()
    m = re.match(r"```(?:json)?\s*", t)
    if m:
        t = t[m.end():]
    i = t.find("{")
    if i < 0:
        raise ValueError("no JSON object")
    obj, _ = json.JSONDecoder().raw_decode(t, i)
    return obj


def extract_json(text: str | None, first_object: bool = False) -> dict[str, Any]:
    """The model must reply with only a JSON object; we tolerate a ```json fence around it.
    first_object (text tool protocol sessions, p3): take the first complete JSON object and ignore the rest."""
    if not text or not text.strip():
        raise AnswerError("empty reply")
    t = text.strip()
    m = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", t, flags=re.S)
    if m:
        t = m.group(1)
    try:
        obj = first_json_object(t) if first_object else json.loads(t)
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
        if not isinstance(ev, list):
            raise AnswerError(f"{k}: evidence must be a list of function names")
        ev = [s.get("function") if isinstance(s, dict) else s for s in ev]
        if not all(isinstance(s, str) and s for s in ev):
            raise AnswerError(f"{k}: evidence must be a list of function names (strings)")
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
    sites: list[dict[str, Any]] = field(default_factory=list)  # filled in by code: how each step reaches the next
    fn_ids: list[int | None] = field(default_factory=list)

    @property
    def all_valid(self) -> bool:
        return self.n_valid == self.n_steps


def link_site(ix: CodeIndex, a: int, b: int) -> dict[str, Any] | None:
    """How function a reaches function b in the index, with the site (file:line) in a; None if it does not."""
    r = ix.q("SELECT path, line FROM call WHERE src=? AND dst=? ORDER BY path, line LIMIT 1", (a, b))
    if r:
        return {"kind": "call", **r[0]}
    r = ix.q("SELECT path, line FROM ref WHERE src=? AND dst=? ORDER BY path, line LIMIT 1", (a, b))
    if r:
        return {"kind": "value", **r[0]}
    fb = ix.fn(b)
    if fb and fb["parent"] == a:
        return {"kind": "closure", "path": fb["path"], "line": fb["line"]}
    if fb and "." in fb["name"] and "$" not in fb["name"]:
        tname, method = fb["name"].rsplit(".", 1)
        full = f"{fb['pkg']}.{tname}"
        r = ix.q("SELECT i.path, i.line FROM icall i JOIN impl m ON m.iface=i.iface WHERE i.src=? AND i.method=? "
                 "AND m.type IN (?, ?) ORDER BY i.path, i.line LIMIT 1", (a, method, full, "*" + full))
        if r:
            return {"kind": "interface", **r[0]}
    if ix.q("SELECT 1 FROM ref WHERE dst=? LIMIT 1", (b,)):
        r = ix.q("SELECT path, line FROM dcall WHERE src=? ORDER BY path, line LIMIT 1", (a,))
        if r:
            return {"kind": "function_value", **r[0]}
    return None


def edge_ok(ix: CodeIndex, a: int, b: int) -> bool:
    return link_site(ix, a, b) is not None


def check_evidence(ix: CodeIndex, sb: Sandbox | None, evidence: list[Any], verdict: str,
                   vuln_symbols: list[str]) -> EvidenceCheck:
    names = [e.get("function") if isinstance(e, dict) else e for e in evidence]
    ec = EvidenceCheck(n_steps=len(names))
    cands: list[list[dict[str, Any]]] = []
    for n, name in enumerate(names, 1):
        fns = resolve_full_name(ix, name) if isinstance(name, str) and name else []
        cands.append(fns)
        ec.fn_ids.append(fns[0]["id"] if fns else None)
        if fns:
            ec.n_valid += 1
        else:
            ec.problems.append(f"step {n}: function {str(name)[:100]} is not in this build")
    if verdict == "called":
        if not names:
            ec.chain_problems.append("the chain is empty")
        elif not all(cands):
            ec.chain_problems.append("some steps are not functions of this build (see above)")
        else:
            if not any(f["entry"] for f in cands[0]):
                ec.chain_problems.append(f"first step {_label(cands[0][0])} is not an entry point of the repository")
            if not any(_label(f) in vuln_symbols for f in cands[-1]):
                ec.chain_problems.append(f"last step {_label(cands[-1][0])} is not one of the vulnerable symbols")
            for n in range(len(cands) - 1):
                site = next((dict(st, src=_label(a), dst=_label(b)) for a in cands[n] for b in cands[n + 1]
                             if (st := link_site(ix, a["id"], b["id"]))), None)
                if site is None:
                    ec.chain_problems.append(f"step {n + 1} ({_label(cands[n][0])}) does not call or use step {n + 2} "
                                             f"({_label(cands[n + 1][0])}) in this build")
                else:
                    ec.sites.append(site)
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
           "problems": (ec.problems + ec.chain_problems)[:10], "sites": ec.sites[:20]}
    if answer["verdict"] == "called":
        return Decision(p.advisory_id, "called", answer["confidence"], "called", answer["confidence"], None,
                        answer["evidence"], ecj, reasons=answer["items"])
    if p.truncated:
        d = fallback(p, "packet_truncated", answer)
    else:
        missing = [i for i in p.item_ids if not str(answer["items"].get(i, "")).strip()]
        missing_k = [k for k in p.conv_ids if not str(answer["items"].get(k, "")).strip()]
        if missing:
            d = fallback(p, "unaccounted_items", answer)
            d.unaccounted = missing
        elif missing_k:
            d = fallback(p, "missing_reason", answer)
            d.unaccounted = missing_k
        elif any(i.kind == "S" and i.caller_entry for i in p.items):
            d = fallback(p, "contradicts_index", answer)
        elif not ec.all_valid:
            d = fallback(p, "bad_evidence", answer)
        else:
            return Decision(p.advisory_id, "not_called", 1.0 - answer["confidence"], "not_called",
                            answer["confidence"], None, answer["evidence"], ecj, reasons=answer["items"])
    d.evidence_check = ecj
    return d
