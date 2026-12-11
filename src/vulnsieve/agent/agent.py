"""The agent loop: one session per group (same repo + module, up to 4 advisories).

    system prompt + packet  ->  [LLM reply with tool calls -> run tools -> wrapped results]*  ->  JSON answer
                                                                                              -> code checks + fail-safe

Hard caps per session: max_llm_calls replies, max_tool_calls tool calls, context_tokens per request (older
tool results are elided first; the packet is never elided). At the last reply, or when a cap is hit, the model
gets ANSWER_NOW with no tools offered. One REPAIR turn is allowed for an invalid JSON answer (counted).

Run-stopping errors (daily quota, our budget stop, a model-version change) propagate to the runner, so the
session is redone on resume. Other LLM errors end the session with fail-safe `called` (cause llm_error).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from vulnsieve.agent import prompt as PR
from vulnsieve.agent.llm import BudgetStop, DailyQuotaExhausted, LLMError, ModelChanged, RequestTooLarge
from vulnsieve.agent.packet import AdvisoryPacket, build_packet, render_packet
from vulnsieve.agent.tools import TOOL_SPECS, Toolbox
from vulnsieve.agent.verify import AnswerError, Decision, decide, extract_json, fallback, validate_answers

RUN_STOPPERS = (BudgetStop, DailyQuotaExhausted, ModelChanged)
ELIDED = "[older tool result removed to fit the context limit; call the tool again if you still need it]"


@dataclass
class SessionConfig:
    max_llm_calls: int = 8
    max_tool_calls: int = 25
    max_output_tokens: int = 4096
    context_tokens: int = 60_000  # per request (Groq free tier needs far less: 8K TPM)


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
    invalid_json_first: int = 0  # final replies that were not valid JSON at the first try
    repaired: int = 0
    answer_now_used: bool = False
    answer_now_reason: str | None = None  # "reply_cap" or "tool_cap"
    max_request_tokens_est: int = 0  # largest request we sent (chars/4 estimate), to compare with tokens_in
    elided_results: int = 0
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
        if m["role"] == "tool" and m["content"] != ELIDED:
            m["content"] = ELIDED
            n += 1
    return n


def run_session(group: dict[str, Any], toolbox: Toolbox, llm: Any, cfg: SessionConfig, salt: str,
                packets: list[AdvisoryPacket] | None = None) -> SessionResult:
    sid = group["group_id"]
    if packets is None:
        packets = build_packet(toolbox.index, group, toolbox.dispatching_iface_calls)
    keys = [p.key for p in packets]
    nonce_i = 0

    def next_nonce() -> str:
        nonlocal nonce_i
        nonce_i += 1
        return PR.nonce(salt, sid, nonce_i)

    packet_text = render_packet(packets)
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": PR.system_prompt(cfg.max_llm_calls, cfg.max_tool_calls)},
        {"role": "user", "content": PR.user_prompt(packet_text, next_nonce())},
    ]
    res = SessionResult(group_id=sid, decisions=[], packet_tokens_est=len(packet_text) // 4)
    answers: dict[str, dict[str, Any]] | None = None
    final_mode = False
    repair_used = False
    meta = {"group_id": sid}

    def call(tools_on: bool):
        res.elided_results += fit_context(messages, cfg.context_tokens)
        est = est_tokens(messages)
        res.max_request_tokens_est = max(res.max_request_tokens_est, est)
        r = llm.chat(messages, TOOL_SPECS if tools_on else [], cfg.max_output_tokens,
                     meta={**meta, "turn": res.llm_calls + 1, "est_in": est})
        res.llm_calls += 1
        res.tokens_in += r.tokens_in
        res.tokens_out += r.tokens_out
        res.latency_s += r.latency_s or 0.0
        res.cache_hits += int(r.cache_hit)
        res.transcript.append({"turn": res.llm_calls, "text": r.text, "tool_calls": r.tool_calls,
                               "tokens_in": r.tokens_in, "tokens_out": r.tokens_out})
        return r

    try:
        while res.llm_calls < cfg.max_llm_calls:
            last = res.llm_calls == cfg.max_llm_calls - 1
            if (last or res.tool_calls >= cfg.max_tool_calls) and not final_mode:
                final_mode = True
                res.answer_now_used = True
                res.answer_now_reason = "reply_cap" if last else "tool_cap"
                messages.append({"role": "user", "content": PR.ANSWER_NOW})
            r = call(tools_on=not final_mode)
            if r.tool_calls and not final_mode:
                messages.append(r.as_message())
                for c in r.tool_calls:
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
                    messages.append({"role": "tool", "tool_call_id": c["id"], "name": c["name"],
                                     "gemini_id": c.get("gemini_id"), "content": PR.wrap_untrusted(out, next_nonce())})
                continue
            # a reply without tool calls (or in final mode): it must be the JSON answer
            try:
                answers = validate_answers(extract_json(r.text), keys)
                if repair_used:
                    res.repaired += 1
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
                messages.append({"role": "user", "content": PR.REPAIR.format(problem=str(e))})
    except RUN_STOPPERS:
        raise
    except LLMError as e:
        res.error = f"{type(e).__name__}: {e}"
        cause = "too_large" if isinstance(e, RequestTooLarge) else "llm_error"
        res.decisions = [fallback(p, cause) for p in packets]
        return res

    if answers is None:
        res.decisions = [fallback(p, "invalid_json") for p in packets]
    else:
        res.decisions = [decide(p, answers.get(p.key), toolbox.index, toolbox.sandbox) for p in packets]
    return res
