"""The agent loop: one session per group (same repo + module, up to 4 advisories).

    system prompt + packet  ->  [LLM reply with tool calls -> run tools -> wrapped results]*  ->  JSON answer
                                                                                              -> code checks + fail-safe

Hard caps per session: max_llm_calls replies, max_tool_calls tool calls, context_tokens per request (older
tool results are elided first; the packet is never elided). The model may call several tools in one reply.

p2 changes (after the p1 pilot):
  - ANSWER_NOW (no tools offered) comes at reply max_llm_calls - reserve_replies (7 of 8), so one reply is left
    for the REPAIR of an invalid JSON answer (one repair turn, counted);
  - the advisory ID is accepted as an alias of its key (GO-... -> A1), parsing only (counted);
  - CHAIN_REPAIR: if a valid answer has "called" answers whose evidence chain fails the code check and a reply
    is left, ONE turn lists the problems; only the evidence of those answers is taken from that reply (a verdict
    or confidence change there is ignored and counted). Chain validity never changes the prediction;
  - Groq HTTP 400 tool_use_failed / output_parse_failed: MeteredLLM retries once; if it fails again, this session
    switches to the plain-JSON-in-text tool protocol (TEXT_TOOLS): tools are listed in the system prompt, the
    model replies {"tool_calls": [...]}, results come back in user messages. One fix attempt: a second failure
    ends the session with fail-safe `called` (cause llm_error).

Run-stopping errors (daily quota, our budget stop, a model-version change) propagate to the runner, so the
session is redone on resume. Other LLM errors end the session with fail-safe `called` (cause llm_error).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from vulnsieve.agent import prompt as PR
from vulnsieve.agent.llm import (BudgetStop, DailyQuotaExhausted, LLMError, ModelChanged, RequestTooLarge,
                                 ToolCallParseFailed)
from vulnsieve.agent.packet import AdvisoryPacket, build_packet, render_packet
from vulnsieve.agent.tools import Toolbox, tool_specs
from vulnsieve.agent.verify import (AnswerError, Decision, check_evidence, decide, extract_json, fallback,
                                    first_json_object, validate_answers)

RUN_STOPPERS = (BudgetStop, DailyQuotaExhausted, ModelChanged)
REPAIR_EXTRA_REPLIES = 2
ELIDED = "[older tool result removed to fit the context limit; call the tool again if you still need it]"


@dataclass
class SessionConfig:
    max_llm_calls: int = 10
    max_tool_calls: int = 30
    max_output_tokens: int = 4096
    context_tokens: int = 60_000  # per request (Groq free tier needs far less: 8K TPM)
    reserve_replies: int = 1  # p2: ANSWER_NOW comes this many replies before the last (room for one repair)
    chain_repair: bool = True  # p2: one CHAIN_REPAIR turn for "called" answers whose chain fails the check
    # p4: the chain repair may use one round of tools: at most REPAIR_EXTRA_REPLIES replies, so a session never
    # exceeds max_llm_calls + REPAIR_EXTRA_REPLIES (10 + 2 = 12). Not a field, so p3 configs stay byte-identical.

    @property
    def answer_at(self) -> int:
        """1-based reply number at which ANSWER_NOW is sent."""
        return max(1, self.max_llm_calls - self.reserve_replies)


@dataclass
class SessionResult:
    group_id: str
    decisions: list[Decision]
    llm_calls: int = 0
    tool_calls: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    latency_s: float = 0.0
    cache_hits: int = 0
    broken_tool_calls: int = 0  # bad JSON arguments or unknown tool
    tool_errors: int = 0  # other tool calls whose result had an error (bad name, missing file, ...); for a batched
    # call (p3: several functions in one call) it counts once if any of its names failed
    tool_replies: int = 0  # replies that contained tool calls (tool_calls / tool_replies = calls per reply)
    alias_keys_used: int = 0  # answers keyed by the advisory ID instead of A1.. (accepted from p2)
    invalid_json_first: int = 0  # final replies that were not valid JSON at the first try
    repaired: int = 0
    answer_now_used: bool = False
    answer_now_reason: str | None = None  # "reply_cap" or "tool_cap"
    max_request_tokens_est: int = 0  # largest request we sent (chars/4 estimate), to compare with tokens_in
    elided_results: int = 0
    parse_retries: int = 0  # Groq 400 tool_use_failed/output_parse_failed retried once by MeteredLLM
    text_protocol: bool = False  # session switched to the plain-JSON-in-text tool protocol
    chains_called_first: int = 0  # "called" answers in the first valid answer
    chains_valid_first: int = 0  # ... whose chain passed the check before any chain repair
    chain_repair_used: bool = False
    chain_repair_verdict_changes: int = 0  # verdict/confidence changes in the chain-repair reply (ignored)
    chain_repair_tool_calls: int = 0  # p4: tool calls made during the chain repair
    prompt_version: str = ""
    error: str | None = None
    packet_tokens_est: int = 0
    transcript: list[dict[str, Any]] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        d = {k: v for k, v in self.__dict__.items() if k not in ("decisions", "transcript")}
        d["decisions"] = [x.to_json() for x in self.decisions]
        return d


def est_tokens(messages: list[dict[str, Any]]) -> int:
    return len(json.dumps(messages, ensure_ascii=False)) // 4


def fit_context(messages: list[dict[str, Any]], limit: int) -> int:
    """Elide the oldest tool results until the request fits. Returns how many were elided."""
    n = 0
    for m in messages:
        if est_tokens(messages) <= limit:
            break
        if (m["role"] == "tool" or m.get("tool_result")) and m["content"] != ELIDED:
            m["content"] = ELIDED
            n += 1
    return n


def parse_text_tool_calls(text: str | None, start_id: int = 0) -> list[dict[str, Any]] | None:
    """TEXT_TOOLS protocol: {"tool_calls": [{"name": ..., "args": {...}}]} -> neutral tool calls, else None.
    p3: only the FIRST complete JSON object of the reply is read; anything after it is ignored."""
    try:
        obj = first_json_object(text or "")
    except ValueError:
        obj = None
    if not isinstance(obj, dict) or not isinstance(obj.get("tool_calls"), list) or "answers" in obj:
        return None
    calls = []
    for i, c in enumerate(obj["tool_calls"], start_id):
        name = c.get("name") if isinstance(c, dict) else None
        args = c.get("args") if isinstance(c, dict) else None
        ok = isinstance(name, str) and isinstance(args, dict)
        calls.append({"id": f"t{i}", "name": name if isinstance(name, str) else "", "args": args if ok else None,
                      "args_error": None if ok else "each tool call needs a name (string) and args (object)"})
    return calls


def to_text_protocol(messages: list[dict[str, Any]], version: str = PR.PROMPT_VERSION) -> list[dict[str, Any]]:
    """Rewrite a native-tool conversation for the TEXT_TOOLS protocol (same content, no tool roles)."""
    out: list[dict[str, Any]] = []
    for m in messages:
        if m["role"] == "system":
            out.append({"role": "system", "content": m["content"] + PR.text_tools_addendum(tool_specs(version), version)})
        elif m["role"] == "assistant" and m.get("tool_calls"):
            calls = [{"name": c["name"], "args": c.get("args") or {}} for c in m["tool_calls"]]
            out.append({"role": "assistant", "content": json.dumps({"tool_calls": calls})})
        elif m["role"] == "assistant":
            out.append({"role": "assistant", "content": m.get("content") or ""})
        elif m["role"] == "tool":
            out.append({"role": "user", "tool_result": True, "content": f"Result of {m['name']}:\n{m['content']}"})
        else:
            out.append(dict(m))
    return out


def run_session(group: dict[str, Any], toolbox: Toolbox, llm: Any, cfg: SessionConfig, salt: str,
                packets: list[AdvisoryPacket] | None = None, prompt_version: str = PR.PROMPT_VERSION) -> SessionResult:
    sid = group["group_id"]
    ps = PR.PROMPTS[prompt_version]
    specs = tool_specs(prompt_version)
    if packets is None:
        packets = build_packet(toolbox.index, group, toolbox.dispatching_iface_calls, with_conv=ps.conv_block)
    keys = [p.key for p in packets]
    aliases = {p.advisory_id: p.key for p in packets}
    nonce_i = 0

    def next_nonce() -> str:
        nonlocal nonce_i
        nonce_i += 1
        return PR.nonce(salt, sid, nonce_i)

    packet_text = render_packet(packets)
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": PR.system_prompt(cfg.max_llm_calls, cfg.max_tool_calls, cfg.answer_at,
                                                      prompt_version)},
        {"role": "user", "content": PR.user_prompt(packet_text, next_nonce(), prompt_version)},
    ]
    res = SessionResult(group_id=sid, decisions=[], packet_tokens_est=len(packet_text) // 4,
                        prompt_version=prompt_version)
    answers: dict[str, dict[str, Any]] | None = None
    final_mode = False
    repair_used = False
    meta = {"group_id": sid}
    parse_retries_before = getattr(llm, "parse_retries", 0)

    def send(tools_on: bool):
        res.elided_results += fit_context(messages, cfg.context_tokens)
        est = est_tokens(messages)
        res.max_request_tokens_est = max(res.max_request_tokens_est, est)
        native = specs if tools_on and not res.text_protocol else []
        m = {**meta, "turn": res.llm_calls + 1, "est_in": est, **({"text_protocol": True} if res.text_protocol else {})}
        return llm.chat(messages, native, cfg.max_output_tokens, meta=m)

    def call(tools_on: bool):
        nonlocal messages
        try:
            r = send(tools_on)
        except ToolCallParseFailed:
            if res.text_protocol:
                raise
            res.text_protocol = True  # the one fix attempt: same conversation, tools as plain JSON text
            messages = to_text_protocol(messages, prompt_version)
            r = send(tools_on)
        res.llm_calls += 1
        res.tokens_in += r.tokens_in
        res.tokens_out += r.tokens_out
        res.latency_s += r.latency_s or 0.0
        res.cache_hits += int(r.cache_hit)
        res.transcript.append({"turn": res.llm_calls, "text": r.text, "tool_calls": r.tool_calls,
                               "tokens_in": r.tokens_in, "tokens_out": r.tokens_out,
                               "text_protocol": res.text_protocol})
        return r

    def run_tools(calls: list[dict[str, Any]]) -> list[tuple[dict[str, Any], str]]:
        res.tool_replies += 1
        outs = []
        for c in calls:
            if res.tool_calls >= cfg.max_tool_calls:
                out = "error: tool-call limit reached for this session; answer now"
            elif c.get("args_error"):
                res.broken_tool_calls += 1
                res.tool_calls += 1
                out = f"error: {c['args_error']}"
            else:
                res.tool_calls += 1
                out = toolbox.call(c["name"], c["args"])
                if out.startswith("error: unknown tool"):
                    res.broken_tool_calls += 1
                elif out.startswith("error:") or "\nerror: " in out:
                    res.tool_errors += 1
            outs.append((c, out))
        return outs

    def parse_answer(text: str | None) -> dict[str, dict[str, Any]]:
        obj = extract_json(text, first_object=res.text_protocol)
        got = validate_answers(obj, keys, aliases)
        res.alias_keys_used += sum(1 for a in obj["answers"] if isinstance(a, dict) and a.get("advisory") in aliases)
        return got

    def tool_round(r, calls: list[dict[str, Any]]) -> None:
        """Run the reply's tool calls and append the reply and the wrapped results to the conversation."""
        if res.text_protocol:
            messages.append({"role": "assistant", "content": r.text or ""})
            outs = run_tools(calls)
            body = "\n\n".join(f"Result of {c['name'] or '?'}:\n{PR.wrap_untrusted(o, next_nonce())}" for c, o in outs)
            messages.append({"role": "user", "tool_result": True, "content": body})
        else:
            messages.append(r.as_message())
            for c, out in run_tools(calls):
                messages.append({"role": "tool", "tool_call_id": c["id"], "name": c["name"],
                                 "gemini_id": c.get("gemini_id"), "content": PR.wrap_untrusted(out, next_nonce())})

    def calls_of(r) -> list[dict[str, Any]]:
        if r.tool_calls:
            return r.tool_calls
        return (parse_text_tool_calls(r.text, start_id=res.tool_calls) or []) if res.text_protocol else []

    try:
        while res.llm_calls < cfg.max_llm_calls:
            at_answer = res.llm_calls + 1 >= cfg.answer_at
            if (at_answer or res.tool_calls >= cfg.max_tool_calls) and not final_mode:
                final_mode = True
                res.answer_now_used = True
                res.answer_now_reason = "reply_cap" if at_answer else "tool_cap"
                messages.append({"role": "user", "content": ps.answer_now})
            r = call(tools_on=not final_mode)
            calls = calls_of(r)
            if calls and not final_mode:
                tool_round(r, calls)
                continue
            # a reply without tool calls (or in final mode): it must be the JSON answer
            try:
                answers = parse_answer(r.text)
                if repair_used:
                    res.repaired += 1
                last_reply = r
                break
            except AnswerError as e:
                if not repair_used:
                    res.invalid_json_first += 1
                if repair_used or res.llm_calls >= cfg.max_llm_calls:
                    answers = None
                    break
                repair_used = True
                final_mode = True
                messages.append({"role": "assistant", "content": r.text or "", "raw": r.raw})
                messages.append({"role": "user", "content": ps.repair.format(problem=str(e))})

        if answers is not None:
            by_key = {p.key: p for p in packets}
            problems: dict[str, list[str]] = {}
            for k, a in answers.items():
                if a["verdict"] != "called":
                    continue
                res.chains_called_first += 1
                ec = check_evidence(toolbox.index, toolbox.sandbox, a["evidence"], "called", by_key[k].symbols)
                if ec.chain_valid:
                    res.chains_valid_first += 1
                else:
                    problems[k] = (ec.problems + ec.chain_problems)[:6]
            room = res.llm_calls < cfg.max_llm_calls or (ps.repair_tools and
                                                        res.llm_calls < cfg.max_llm_calls + REPAIR_EXTRA_REPLIES)
            if problems and cfg.chain_repair and room:
                res.chain_repair_used = True
                messages.append({"role": "assistant", "content": last_reply.text or "", "raw": last_reply.raw})
                messages.append({"role": "user", "content": PR.chain_repair(problems, next_nonce(), prompt_version)})
                r2 = call(tools_on=ps.repair_tools and res.tool_calls < cfg.max_tool_calls)
                rcalls = calls_of(r2) if ps.repair_tools else []
                if rcalls:  # p4: one round of tools, then an answer-only reply (2 extra replies at most)
                    before = res.tool_calls
                    tool_round(r2, rcalls)
                    res.chain_repair_tool_calls += res.tool_calls - before
                    messages.append({"role": "user", "content": ps.chain_repair_final})
                    r2 = call(tools_on=False)
                try:
                    fixed = validate_answers(extract_json(r2.text, first_object=res.text_protocol), keys, aliases)
                except AnswerError:
                    fixed = {}
                for k in problems:
                    new = fixed.get(k)
                    if new is None:
                        continue
                    if new["verdict"] != "called" or new["confidence"] != answers[k]["confidence"]:
                        res.chain_repair_verdict_changes += 1
                    if new["verdict"] == "called":
                        answers[k] = {**answers[k], "evidence": new["evidence"]}
    except RUN_STOPPERS:
        raise
    except LLMError as e:
        res.error = f"{type(e).__name__}: {e}"
        res.parse_retries = getattr(llm, "parse_retries", 0) - parse_retries_before
        cause = "too_large" if isinstance(e, RequestTooLarge) else "llm_error"
        res.decisions = [fallback(p, cause) for p in packets]
        return res
    res.parse_retries = getattr(llm, "parse_retries", 0) - parse_retries_before

    if answers is None:
        res.decisions = [fallback(p, "invalid_json") for p in packets]
    else:
        res.decisions = [decide(p, answers.get(p.key), toolbox.index, toolbox.sandbox) for p in packets]
    return res
