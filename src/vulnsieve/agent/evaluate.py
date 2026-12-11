"""Measured summary of an agent run on DEV (pilot or full), and the DEV run log.

    python -m vulnsieve.agent.evaluate <run_id>            # print the summary
    python -m vulnsieve.agent.evaluate <run_id> --log      # also append it to results/job2/dev_runs.jsonl

Everything here is measured from the run's own files (sessions.jsonl, calls.jsonl, run_meta.json).
This module reads the LABELS (to report accuracy), so the agent code never imports it.

Pilot model rule (fixed 2026-12-11, before the pilot): gemini-3.5-flash-lite stays the main model unless
more than 20% of its sessions give invalid JSON at the first try, or more than 20% of its tool calls are
broken (bad JSON arguments or an unknown tool). Pilot accuracy is never used for any choice.
The rule is unchanged for p2. Reported next to it (not part of the rule): the tool-error rate (tool calls whose
result was an error, e.g. a wrong name or missing file), tool calls per tool reply, alias keys used, chain
validity before/after the chain repair, and the comparison-model rule: if more than 25% of the comparison
model's p2 pilot sessions fail with an LLM error, it is replaced by qwen/qwen3.8-27b (decided 2026-12-11).
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vulnsieve import PROJECT_ROOT
from vulnsieve.agent.run import RESULTS_DIR
from vulnsieve.job2.score import counts, key_of, load_gold, metrics

DEV_RUNS = PROJECT_ROOT / "results" / "job2" / "dev_runs.jsonl"
MODEL_RULE_MAX = 0.20
SIZE_FALLBACK_STOP = 0.25  # gpt-oss: stop and ask if more size-driven fallbacks than this
COMPARISON_FAIL_MAX = 0.25  # comparison model: replaced by qwen/qwen3.8-27b if more sessions fail than this


def _read_jsonl(p: Path) -> list[dict[str, Any]]:
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()] if p.exists() else []


def _stats(vals: list[float]) -> dict[str, Any]:
    if not vals:
        return {"n": 0}
    return {"n": len(vals), "mean": round(statistics.mean(vals), 1), "median": statistics.median(vals),
            "max": max(vals), "sum": sum(vals)}


def _rate(a: int, b: int) -> float | None:
    return round(a / b, 3) if b else None


def summarize(run_id: str, results_dir: Path = RESULTS_DIR, with_accuracy: bool = True) -> dict[str, Any]:
    rdir = results_dir / run_id
    meta = json.loads((rdir / "run_meta.json").read_text(encoding="utf-8"))
    sessions = _read_jsonl(rdir / "sessions.jsonl")
    calls = _read_jsonl(rdir / "calls.jsonl")
    live = [c for c in calls if not c["cache_hit"] and not c["error"]]
    decisions = [d for s in sessions for d in s["decisions"]]
    n_s = len(sessions)
    tool_calls = sum(s["tool_calls"] for s in sessions)
    causes = Counter(d["fallback"] or "none" for d in decisions)
    est_pairs = [(c["est_in"], c["tokens_in"]) for c in live if c.get("est_in") and c.get("tokens_in")]
    ev = [d["evidence_check"] for d in decisions if d.get("evidence_check")]
    steps, valid = sum(e.get("n_steps", 0) for e in ev), sum(e.get("n_valid", 0) for e in ev)
    s = {
        "run_id": run_id, "model_requested": meta["model_requested"], "provider": meta["provider"],
        "prompt_version": meta["prompt_version"], "prompt_sha256": meta["prompt_sha256"], "groups": meta["groups"],
        "git_commit": meta["git"]["commit"], "git_dirty": meta["git"]["dirty"],
        "sessions": n_s, "advisories": len(decisions),
        "model_versions_seen": sorted({c["model_reported"] for c in calls if c.get("model_reported")}),
        "calls_total": len(calls), "calls_live": len(live), "calls_cached": sum(c["cache_hit"] for c in calls),
        "calls_failed": sum(1 for c in calls if c["error"]), "call_errors": sorted({c["error"] for c in calls if c["error"]}),
        "per_session": {
            "replies": _stats([x["llm_calls"] for x in sessions]),
            "tool_calls": _stats([x["tool_calls"] for x in sessions]),
            "tokens_in": _stats([x["tokens_in"] for x in sessions]),
            "tokens_out": _stats([x["tokens_out"] for x in sessions]),
            "latency_s": _stats([round(x["latency_s"], 1) for x in sessions]),
            "packet_tokens_est": _stats([x["packet_tokens_est"] for x in sessions]),
        },
        "per_call_tokens_in": _stats([c["tokens_in"] for c in live]),
        "token_estimate_ratio_real_over_est": (round(statistics.median(r / e for e, r in est_pairs), 2)
                                              if est_pairs else None),
        "invalid_json_first_rate": _rate(sum(1 for x in sessions if x["invalid_json_first"]), n_s),
        "repaired_sessions": sum(x["repaired"] for x in sessions),
        "broken_tool_call_rate": _rate(sum(x["broken_tool_calls"] for x in sessions), tool_calls),
        "tool_error_rate": _rate(sum(x.get("tool_errors", 0) for x in sessions), tool_calls),
        "tool_calls_per_tool_reply": (round(tool_calls / sum(x["tool_replies"] for x in sessions), 2)
                                      if sessions and "tool_replies" in sessions[0]
                                      and sum(x["tool_replies"] for x in sessions) else None),
        "alias_keys_used": sum(x.get("alias_keys_used", 0) for x in sessions),
        "llm_error_session_rate": _rate(sum(1 for x in sessions if x.get("error")
                                            and not x["error"].startswith("RequestTooLarge")), n_s),
        "parse_retry_sessions": sum(1 for x in sessions if x.get("parse_retries")),
        "text_protocol_sessions": sum(1 for x in sessions if x.get("text_protocol")),
        "chain_repair_sessions": sum(1 for x in sessions if x.get("chain_repair_used")),
        "chain_repair_verdict_changes_ignored": sum(x.get("chain_repair_verdict_changes", 0) for x in sessions),
        "called_chains_valid_first": (f"{sum(x['chains_valid_first'] for x in sessions)}/"
                                      f"{sum(x['chains_called_first'] for x in sessions)}"
                                      if sessions and "chains_called_first" in sessions[0] else None),
        "elision_rate": _rate(sum(1 for x in sessions if x["elided_results"]), n_s),
        "answer_now_rate": _rate(sum(1 for x in sessions if x["answer_now_used"]), n_s),
        "answer_now_reasons": dict(Counter(x.get("answer_now_reason") for x in sessions if x["answer_now_used"])),
        "size_fallback_session_rate": _rate(sum(1 for x in sessions if (x.get("error") or "").startswith("RequestTooLarge")), n_s),
        "fallback_rate": _rate(sum(v for k, v in causes.items() if k != "none"), len(decisions)),
        "fallback_by_cause": dict(causes),
        "verdicts_model": dict(Counter(d["model_verdict"] for d in decisions)),
        "predictions_final": dict(Counter(d["prediction"] for d in decisions)),
        "evidence_steps": steps, "evidence_steps_valid": valid,
        "hallucination_rate": _rate(steps - valid, steps),
        "called_chains_valid": f"{sum(1 for e in ev if e.get('chain_valid'))}/{sum(1 for e in ev if e.get('chain_valid') is not None)}",
    }
    inv, brk = s["invalid_json_first_rate"] or 0, s["broken_tool_call_rate"] or 0
    s["model_rule"] = {"invalid_json_first_rate": inv, "broken_tool_call_rate": brk, "limit": MODEL_RULE_MAX,
                       "passes": inv <= MODEL_RULE_MAX and brk <= MODEL_RULE_MAX}
    fail = s["llm_error_session_rate"] or 0
    s["comparison_rule"] = {"llm_error_session_rate": fail, "limit": COMPARISON_FAIL_MAX,
                            "passes": fail <= COMPARISON_FAIL_MAX}
    s["accuracy_note"] = "pilot: few sessions, NOT used for any choice" if meta["groups"] != "all" else "full DEV"
    s["accuracy_on_covered_pairs"] = accuracy(decisions) if with_accuracy else None
    return s


def accuracy(decisions: list[dict[str, Any]]) -> dict[str, Any]:
    gold = {key_of(g): g for g in load_gold("dev")}
    rows = []
    for d in decisions:
        g = gold[key_of(d)]
        rows.append({"truth": g["label"] == "called", "pred": d["prediction"], "repo": d["repo"]})
    m = metrics(counts(rows))
    return {k: m[k] for k in ("n", "tp", "fp", "fn", "tn", "precision", "recall", "f2", "missed_called",
                              "alerts_removed_share")}


def log_dev_run(summary: dict[str, Any], path: Path = DEV_RUNS, dev_prompt_version_index: int | None = None) -> None:
    rec = {"logged_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "dev_prompt_version_index": dev_prompt_version_index, **summary}
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(rec) + "\n")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("run_id")
    p.add_argument("--log", action="store_true", help="append to results/job2/dev_runs.jsonl")
    p.add_argument("--dev-prompt-version-index", type=int, help="which of the max 4 DEV prompt versions (1-4)")
    args = p.parse_args(argv)
    s = summarize(args.run_id)
    print(json.dumps(s, indent=1))
    if args.log:
        if args.dev_prompt_version_index not in (1, 2, 3, 4):
            print("--dev-prompt-version-index must be 1..4 (max 4 DEV prompt versions)", file=sys.stderr)
            return 2
        log_dev_run(s, dev_prompt_version_index=args.dev_prompt_version_index)
    return 0


if __name__ == "__main__":
    sys.exit(main())
