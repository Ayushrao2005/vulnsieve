"""DEV report for an agent run, scored with the Phase 2 scorer (this module READS LABELS; agent code never imports it).

    python -m vulnsieve.agent.report --main-run dev-p3-gemini-3.5-flash-lite --comparison-run dev-p3-gpt-oss-120b

Pipeline predictions: B1 decides every pair; pairs B1 marks `called` (package imported) get the agent's answer.
Written to results/job2/predictions/dev/AGENT-<name>.jsonl (same format as the baselines, plus "score").

Reported (DEV only):
  - views (a)/(b), slices (overall, excl. x/net+x/crypto, per module), repo-bootstrap 95% CIs;
  - paired repo bootstrap vs B1 and B2b;
  - confidence curve: agent pairs called iff score = P(called) >= t (fail-safe fallbacks have score 1.0);
  - operating point. AMENDED rule (decided 2026-12-12 on DEV, before any TEST run): among thresholds missing at
    most MAX_MISSED_VIEW_B `called` pairs of DEV view (b), the one with the HIGHEST F2; ties -> fewer missed, then
    higher t. Reason: the original rule (2026-12-11: most alerts removed with <= 1 miss) picked t=0.05 over t=0.01,
    trading 1 real miss for 1 extra removed alert. The original rule's result is still reported. Both are chosen
    AND measured on DEV, so they are optimistic; only TEST (Phase 4) can measure them fairly;
  - fallback rate by cause (flag if > 30%), chain validity, hallucination rate (from evaluate.summarize);
  - comparison model vs main model on the SAME advisories (the comparison subset);
  - the agent's DEV errors (misses and false alarms) for hand analysis -> reports/job2_agent_dev_errors.json.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from vulnsieve import PROJECT_ROOT
from vulnsieve.agent.evaluate import summarize
from vulnsieve.agent.run import RESULTS_DIR
from vulnsieve.job2.baselines_report import main_table, module_table, paired_table
from vulnsieve.job2.score import (counts, fmt, join, key_of, load_gold, metrics, paired_bootstrap,
                                  read_predictions, score, validate, view_rows)

PRED_DIR = PROJECT_ROOT / "results" / "job2" / "predictions" / "dev"
REPORTS = PROJECT_ROOT / "reports"
MAX_MISSED_VIEW_B = 1
FALLBACK_FLAG = 0.30


def run_decisions(run_id: str, results_dir: Path = RESULTS_DIR) -> dict[tuple, dict[str, Any]]:
    out = {}
    for ln in (results_dir / run_id / "sessions.jsonl").read_text(encoding="utf-8").splitlines():
        if ln.strip():
            for d in json.loads(ln)["decisions"]:
                out[(d["repo"], d["commit_sha"], d["advisory_id"], d["module"])] = d
    return out


def pipeline_predictions(decisions: dict[tuple, dict[str, Any]], allow_partial: bool = False
                         ) -> tuple[list[dict[str, Any]], set[tuple]]:
    """B1 for every pair; the agent's answer for pairs B1 marks called. -> (prediction lines, agent keys)."""
    b1 = read_predictions(PRED_DIR / "B1.jsonl")
    agent_keys = {key_of(p) for p in b1 if p["prediction"] == "called"}
    missing = agent_keys - set(decisions)
    if missing and not allow_partial:
        raise SystemExit(f"run is incomplete: {len(missing)} agent pairs have no decision")
    lines = []
    for p in b1:
        k = key_of(p)
        d = decisions.get(k)
        if k in agent_keys and d is not None:
            lines.append({**{f: p[f] for f in ("repo", "commit_sha", "advisory_id", "module")},
                          "prediction": d["prediction"], "score": d["score"],
                          "evidence": {"by": "agent", "model_verdict": d["model_verdict"], "fallback": d["fallback"]}})
        else:
            lines.append({**p, "score": 1.0 if p["prediction"] == "called" else 0.0,
                          "evidence": {"by": "B1" if k not in agent_keys else "B1 (no agent decision)"}})
    return lines, agent_keys & set(decisions)


def rows_for(lines: list[dict[str, Any]], gold: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return join(gold, validate(lines, gold))


def at_threshold(lines: list[dict[str, Any]], agent_keys: set[tuple], t: float) -> list[dict[str, Any]]:
    return [{**p, "prediction": ("called" if p["score"] >= t else "not_called")} if key_of(p) in agent_keys else p
            for p in lines]


def curve(lines: list[dict[str, Any]], agent_keys: set[tuple], gold: list[dict[str, Any]]) -> list[dict[str, Any]]:
    ts = sorted({p["score"] for p in lines if key_of(p) in agent_keys} | {float("inf")})
    pts = []
    for t in ts:
        m = metrics(counts(view_rows(rows_for(at_threshold(lines, agent_keys, t), gold), "b")))
        pts.append({"threshold": t, "precision": m["precision"], "recall": m["recall"], "f2": m["f2"],
                    "missed_called": m["missed_called"], "alerts_removed_share": m["alerts_removed_share"],
                    "alerts_kept": m["alerts_kept"]})
    return pts


RULE_AMENDED = f"highest F2 with <= {MAX_MISSED_VIEW_B} missed called pair(s) in DEV view (b) (amended 2026-12-12)"
RULE_ORIGINAL = f"most alerts removed with <= {MAX_MISSED_VIEW_B} missed called pair(s) in DEV view (b) (original, 2026-12-11)"


def operating_point(pts: list[dict[str, Any]], rule: str = "amended") -> dict[str, Any] | None:
    """rule "amended": highest F2; rule "original": most alerts removed. Both: <= MAX_MISSED_VIEW_B misses;
    ties -> fewer missed, then higher t."""
    ok = [p for p in pts if p["missed_called"] <= MAX_MISSED_VIEW_B and p["threshold"] != float("inf")]
    if not ok:
        return None
    first = (lambda p: -(p["f2"] or 0.0)) if rule == "amended" else (lambda p: -p["alerts_removed_share"])
    return sorted(ok, key=lambda p: (first(p), p["missed_called"], -p["threshold"]))[0]


def compare_on_same(main: dict[tuple, dict], comp: dict[tuple, dict], gold: list[dict[str, Any]]) -> dict[str, Any]:
    truth = {key_of(g): g["label"] == "called" for g in gold}
    keys = sorted(set(main) & set(comp))
    out: dict[str, Any] = {"n": len(keys), "n_comparison_only": len(set(comp) - set(main))}
    for name, dec in (("main", main), ("comparison", comp)):
        rows = [{"truth": truth[k], "pred": dec[k]["prediction"], "repo": k[0]} for k in keys]
        m = metrics(counts(rows))
        out[name] = {x: m[x] for x in ("n", "tp", "fp", "fn", "tn", "precision", "recall", "f2", "missed_called",
                                       "alerts_removed_share")}
        out[name]["fallbacks"] = sum(1 for k in keys if dec[k]["fallback"])
    out["agree"] = sum(1 for k in keys if main[k]["prediction"] == comp[k]["prediction"])
    out["only_main_right"] = sum(1 for k in keys if (main[k]["prediction"] == "called") == truth[k]
                                 and (comp[k]["prediction"] == "called") != truth[k])
    out["only_comparison_right"] = sum(1 for k in keys if (comp[k]["prediction"] == "called") == truth[k]
                                       and (main[k]["prediction"] == "called") != truth[k])
    return out


def errors(decisions: dict[tuple, dict], gold: list[dict[str, Any]]) -> list[dict[str, Any]]:
    lab = {key_of(g): g["label"] for g in gold}
    out = []
    for k, d in sorted(decisions.items()):
        truth = lab[k] == "called"
        if (d["prediction"] == "called") == truth:
            continue
        out.append({"kind": "miss" if truth else "false_alarm", "repo": k[0], "advisory_id": k[2], "module": k[3],
                    "label": lab[k], "model_verdict": d["model_verdict"], "confidence": d["confidence"],
                    "score": d["score"], "fallback": d["fallback"], "evidence": d["evidence"],
                    "chain": d.get("evidence_check", {}), "reasons": d.get("reasons", {})})
    return out


def build(main_run: str, comparison_run: str | None, allow_partial: bool = False) -> dict[str, Any]:
    gold = load_gold("dev")
    main_dec = run_decisions(main_run)
    lines, agent_keys = pipeline_predictions(main_dec, allow_partial)
    name = f"AGENT-{main_run}"
    pts = curve(lines, agent_keys, gold)
    op = operating_point(pts, "amended")
    op_old = operating_point(pts, "original")
    methods = {m: rows_for(read_predictions(PRED_DIR / f"{m}.jsonl"), gold) for m in ("B1", "B2b")}
    methods["agent (as answered)"] = rows_for(lines, gold)
    op_lines = at_threshold(lines, agent_keys, op["threshold"]) if op else None
    if op_lines is not None:
        methods[f"agent (operating point t={op['threshold']:.2f})"] = rows_for(op_lines, gold)
    if op_old and op and op_old["threshold"] != op["threshold"]:
        methods[f"agent (original rule t={op_old['threshold']:.2f})"] = rows_for(
            at_threshold(lines, agent_keys, op_old["threshold"]), gold)
    n_conf = len({d["confidence"] for d in main_dec.values() if d["confidence"] is not None})
    scored = {m: score(r) for m, r in methods.items()}
    paired = []
    for a in [m for m in methods if m.startswith("agent")]:
        for b in ("B1", "B2b"):
            for v in ("a", "b"):
                paired.append((f"{a} vs {b}", v, paired_bootstrap(view_rows(methods[a], v), view_rows(methods[b], v))))
    summ = summarize(main_run)
    comp = None
    if comparison_run:
        comp_dec = run_decisions(comparison_run)
        comp = {"run": summarize(comparison_run), "same_advisories": compare_on_same(main_dec, comp_dec, gold)}
    return {"main_run": main_run, "predictions_name": name, "lines": lines, "op_lines": op_lines,
            "n_agent_pairs": len(agent_keys), "curve": pts, "operating_point": op, "operating_point_original": op_old,
            "operating_rule": RULE_AMENDED, "operating_rule_original": RULE_ORIGINAL, "n_confidence_values": n_conf,
            "scores": scored, "paired": paired, "summary": summ, "comparison": comp,
            "errors": errors(main_dec, gold), "fallback_flag": (summ["fallback_rate"] or 0) > FALLBACK_FLAG}


def out_names(suffix: str = "") -> dict[str, str]:
    """Report file names; a suffix (e.g. "p4") keeps an earlier prompt version's reports."""
    sfx = f"_{suffix}" if suffix else ""
    return {"md": f"JOB2_AGENT_DEV{sfx}.md", "json": f"job2_agent_dev{sfx}.json",
            "errors": f"job2_agent_dev_errors{sfx}.json", "errors_md": f"job2_agent_dev_errors{sfx}.md"}


def render(r: dict[str, Any], suffix: str = "") -> str:
    s, op = r["summary"], r["operating_point"]
    L = [f"# Job 2 agent on DEV: {r['main_run']}", "",
         "Generated by `python -m vulnsieve.agent.report`. **DEV only** (Phase 3). Pipeline: B1 decides every pair; "
         f"the {r['n_agent_pairs']} pairs B1 marks `called` (package imported) get the agent's answer. "
         "The operating point is chosen and measured on DEV, so it is optimistic.", "",
         f"Model `{s['model_requested']}` (reported: {', '.join(s['model_versions_seen'])}), prompt {s['prompt_version']} "
         f"(sha256 {s['prompt_sha256'][:16]}), commit {s['git_commit'][:7]}{' (dirty tree)' if s['git_dirty'] else ''}.", ""]
    for v in ("a", "b"):
        for sl in ("overall", "excl_xnet_xcrypto"):
            L += [f"## View ({v}), {sl.replace('_', ' ')}", ""] + main_table(r["scores"], v, sl) + [""]
    L += ["## Paired repo bootstrap (A - B, same resampled repos)", ""] + paired_table(r["paired"]) + [""]
    L += ["**Honest reading (DEV, view b, vs B2b):**", ""]
    for name, v, p in r["paired"]:
        if v == "b" and name.endswith("vs B2b"):
            f = p["f2"]
            crosses = f["lo"] is not None and f["lo"] <= 0 <= f["hi"]
            L.append(f"- {name}: F2 {f['diff']:+.3f} [{f['lo']:+.3f}, {f['hi']:+.3f}] -> "
                     + ("**not significant** (the interval crosses 0)." if crosses else
                        "the interval is above 0, but " + ("this threshold was tuned on these same DEV pairs, so "
                                                           "this is not evidence of a real gain."
                                                           if "operating point" in name or "original rule" in name
                                                           else "DEV has only 8 repos with view-(b) pairs.")))
    s_ = r["summary"]
    L += [f"- Only {s_['called_chains_valid']} `called` evidence chains are valid: the verdicts are often right, "
          "but the cited paths often are not.", ""]
    L += ["## Per module, view (b)", ""] + module_table(r["scores"], "b") + [""]
    L += ["## Confidence curve (view b; agent pairs called iff P(called) >= t)", "",
          "| t | Precision | Recall | F2 | Missed called | Alerts removed |", "|---|---|---|---|---|---|"]
    for p in r["curve"]:
        t = "inf (agent pairs all not_called)" if p["threshold"] == float("inf") else f"{p['threshold']:.3f}"
        L.append(f"| {t} | {fmt(p['precision'])} | {fmt(p['recall'])} | {fmt(p['f2'])} | {p['missed_called']} | "
                 f"{fmt(p['alerts_removed_share'], True)} |")
    def op_text(o):
        return (f"t = {o['threshold']:.3f}, F2 {fmt(o['f2'])}, missed {o['missed_called']}, alerts removed "
                f"{fmt(o['alerts_removed_share'], True)}") if o else "none meets the rule"
    L += ["", f"**Operating point** ({r['operating_rule']}): {op_text(op)}.", "",
          f"Original rule ({r['operating_rule_original']}): {op_text(r['operating_point_original'])}. "
          "Amendment reason: the original rule traded one real miss for one extra removed alert.", "",
          f"**The threshold is fragile:** the model used only {r['n_confidence_values']} different confidence values, "
          "so the curve has few points and a small change in how the model words its confidence can move many pairs "
          "across the threshold.", ""]
    L += ["## Reliability (measured from the run files)", "",
          f"- Sessions {s['sessions']}, advisories {s['advisories']}, LLM calls {s['calls_total']} "
          f"({s['calls_failed']} failed); replies/session mean {s['per_session']['replies'].get('mean')}, "
          f"tool calls/session mean {s['per_session']['tool_calls'].get('mean')}, "
          f"input tokens/session mean {s['per_session']['tokens_in'].get('mean')}.",
          f"- Invalid JSON at first try {fmt(s['invalid_json_first_rate'], True)}; broken tool calls "
          f"{fmt(s['broken_tool_call_rate'], True)}; tool-error rate {fmt(s['tool_error_rate'], True)}; "
          f"tool calls per tool reply {s['tool_calls_per_tool_reply']}.",
          f"- Forced answer-now {fmt(s['answer_now_rate'], True)} {s['answer_now_reasons']}; elision "
          f"{fmt(s['elision_rate'], True)}; size fallbacks {fmt(s['size_fallback_session_rate'], True)}.",
          f"- **Fallback to called: {fmt(s['fallback_rate'], True)}** by cause {s['fallback_by_cause']}"
          + (" **(above the 30% flag)**" if r["fallback_flag"] else ""),
          f"- Called chains valid: first try {s['called_chains_valid_first']}, final {s['called_chains_valid']}; "
          f"evidence steps not in the build {s['evidence_steps'] - s['evidence_steps_valid']} of {s['evidence_steps']} "
          f"(hallucination rate {fmt(s['hallucination_rate'], True)}).", ""]
    c = r["comparison"]
    if c:
        cs, sa = c["run"], c["same_advisories"]
        L += [f"## Comparison: {cs['model_requested']} vs {s['model_requested']} on the same {sa['n']} advisories", "",
              "Comparison subset: one-advisory sessions with a packet <= 2,500 tokens (small packets, likely easier "
              "pairs). Both models' answers as given (no threshold).", "",
              "| Model | n | TP | FP | FN | TN | Precision | Recall | F2 | Missed called | Fallbacks |",
              "|---|---|---|---|---|---|---|---|---|---|---|"]
        for nm, x in ((cs["model_requested"], sa["comparison"]), (s["model_requested"], sa["main"])):
            L.append(f"| {nm} | {x['n']} | {x['tp']} | {x['fp']} | {x['fn']} | {x['tn']} | {fmt(x['precision'])} | "
                     f"{fmt(x['recall'])} | {fmt(x['f2'])} | {x['missed_called']} | {x['fallbacks']} |")
        L += ["", f"Agree on {sa['agree']} of {sa['n']}; only {s['model_requested']} right: {sa['only_main_right']}; "
              f"only {cs['model_requested']} right: {sa['only_comparison_right']}.", "",
              f"{cs['model_requested']} run: invalid JSON first try {fmt(cs['invalid_json_first_rate'], True)}, "
              f"fallback {fmt(cs['fallback_rate'], True)} {cs['fallback_by_cause']}, sessions with an LLM error "
              f"{fmt(cs['llm_error_session_rate'], True)}, text tool protocol {cs['text_protocol_sessions']} sessions, "
              f"called chains valid {cs['called_chains_valid']}.", ""]
    L += [f"## Errors of the agent on DEV: {sum(e['kind'] == 'miss' for e in r['errors'])} misses, "
          f"{sum(e['kind'] == 'false_alarm' for e in r['errors'])} false alarms (as answered)", "",
          f"Listed in `reports/{out_names(suffix)['errors']}`; hand-written analysis in "
          f"`reports/{out_names(suffix)['errors_md']}`.", ""]
    return "\n".join(L) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--main-run", required=True)
    ap.add_argument("--comparison-run")
    ap.add_argument("--allow-partial", action="store_true", help="for checking an unfinished run (writes nothing)")
    ap.add_argument("--suffix", default="", help="report file name suffix, e.g. p4 -> reports/JOB2_AGENT_DEV_p4.md")
    args = ap.parse_args(argv)
    if args.suffix and not args.suffix.replace("-", "").isalnum():
        ap.error("--suffix: letters, digits and '-' only")
    names = out_names(args.suffix)
    r = build(args.main_run, args.comparison_run, args.allow_partial)
    if args.allow_partial:
        print(render(r, args.suffix))
        return 0
    PRED_DIR.mkdir(parents=True, exist_ok=True)
    with (PRED_DIR / f"{r['predictions_name']}.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for p in r["lines"]:
            f.write(json.dumps(p, sort_keys=True) + "\n")
    REPORTS.mkdir(exist_ok=True)
    (REPORTS / names["md"]).write_text(render(r, args.suffix), encoding="utf-8", newline="\n")
    keep = {k: v for k, v in r.items() if k not in ("lines", "op_lines", "paired")}
    keep["paired"] = [{"name": n, "view": v, **p} for n, v, p in r["paired"]]
    keep["curve"] = [{**p, "threshold": None if p["threshold"] == float("inf") else p["threshold"]} for p in r["curve"]]
    (REPORTS / names["json"]).write_text(json.dumps(keep, indent=1, default=str) + "\n", encoding="utf-8",
                                                 newline="\n")
    (REPORTS / names["errors"]).write_text(json.dumps(r["errors"], indent=1) + "\n", encoding="utf-8",
                                                        newline="\n")
    print(f"wrote {PRED_DIR / (r['predictions_name'] + '.jsonl')}, reports/{names['md']}, "
          f"reports/{names['json']}, reports/{names['errors']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
