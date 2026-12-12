"""Run the agent on DEV sessions (Phase 3 is DEV only: this runner refuses --split test).

    python -m vulnsieve.agent.run --model gemini-3.5-flash-lite --groups pilot --dry-run   # no LLM call
    python -m vulnsieve.agent.run --model gemini-3.5-flash-lite --groups pilot
    python -m vulnsieve.agent.run --model gemini-3.5-flash-lite --groups all --run-id <id>    # resumes

Outputs:
    results/job2/agent_runs/<run_id>/run_meta.json      model, prompt version + sha256, caps, git commit, selection
    results/job2/agent_runs/<run_id>/sessions.jsonl     one line per finished session: decisions, calls, tokens,
                                                        latency, fallback causes (no prompts, no code)
    results/job2/agent_runs/<run_id>/calls.jsonl        one line per LLM call (no prompts, no keys)
    data/job2/agent_runs/<run_id>/transcripts/          full transcripts for error analysis (gitignored)
    data/job2/agent_runs/<run_id>/salt                  random salt for the untrusted-block nonces (gitignored)

Resume: sessions already in sessions.jsonl are skipped; the LLM cache makes replays free.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import secrets
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vulnsieve import PROJECT_ROOT
from vulnsieve.agent import prompt as PR
from vulnsieve.agent.agent import RUN_STOPPERS, SessionConfig, run_session
from vulnsieve.agent.limits import LIMITS_DATE, limits_for
from vulnsieve.agent.llm import REASONING_EFFORT, make_metered
from vulnsieve.agent.packet import build_packet, render_packet
from vulnsieve.agent.tasks import MAX_ADVISORIES_PER_SESSION, view_b_groups
from vulnsieve.job2 import DATA_JOB2

RESULTS_DIR = PROJECT_ROOT / "results" / "job2" / "agent_runs"
DATA_RUNS = DATA_JOB2 / "agent_runs"
CACHE_DIR = DATA_JOB2 / "llm_cache"
BUDGET_FILE = DATA_JOB2 / "llm_budget.json"
PILOT_SEED = 20261211
PILOT_N = 5
# p2 pilot (decided 2026-12-11 after the p1 pilot): a FRESH draw with a NEW seed, excluding the p1 pilot sessions,
# so the p2 fixes are tested on sessions not seen before. Main model: 5 of the 49 other DEV sessions. Comparison
# model: 5 of the 15 subset sessions not in its p1 pilot (the 20-session subset itself stays fixed).
PILOT2_SEED = 20261212
PROVIDER = {"gemini-3.5-flash-lite": "gemini", "openai/gpt-oss-120b": "groq", "qwen/qwen3.8-27b": "groq"}
# Per-model session settings. Groq free tier: 8K tokens per minute, and one request may not exceed it.
CONFIGS = {
    # p3: 10 replies / 30 tool calls (100% of p2 pilot sessions hit the 8-reply cap); answer asked at reply 9.
    "gemini": SessionConfig(max_llm_calls=10, max_tool_calls=30, max_output_tokens=4096, context_tokens=60_000),
    # Groq: one request may not exceed 8K tokens (input + max output). The gemini pilot measured real tokens
    # = 1.46 x our chars/4 estimate, so 4,400 estimated ~ 6,400 real input + 1,536 output ~ 7,900.
    "groq": SessionConfig(max_llm_calls=10, max_tool_calls=30, max_output_tokens=1536, context_tokens=4_400),
}
# gpt-oss comparison subset (approved 2026-12-11): one-advisory sessions whose packet is <= 2,500 tokens;
# a seeded sample of 20 of them; its pilot = the first 5 of that seeded order (so they count toward the 20).
GPTOSS_PACKET_MAX = 2_500
GPTOSS_N = 20
SUBSET_FILE = "gptoss_subset.json"


def gptoss_subset(toolbox_factory=None, out_dir: Path = RESULTS_DIR) -> dict[str, Any]:
    """Eligible one-advisory sessions (packet <= GPTOSS_PACKET_MAX tokens), the seeded 20, and the pilot 5."""
    from vulnsieve.agent.tasks import b1_split, group_sessions, read_tasks

    if toolbox_factory is None:
        from vulnsieve.agent.tools import toolbox_for_repo as toolbox_factory
    _, agent = b1_split(read_tasks("dev"))
    tbs: dict[tuple[str, str], Any] = {}
    sizes = {}
    for g in group_sessions(agent, max_adv=1):
        k = (g["repo"], g["commit_sha"])
        if k not in tbs:
            tbs[k] = toolbox_factory(*k)
        sizes[g["group_id"]] = (g, len(render_packet(build_packet(tbs[k].index, g, tbs[k].dispatching_iface_calls))) // 4)
    eligible = sorted(gid for gid, (_, t) in sizes.items() if t <= GPTOSS_PACKET_MAX)
    order = random.Random(PILOT_SEED).sample(eligible, GPTOSS_N)
    doc = {"rule": f"one-advisory sessions with packet <= {GPTOSS_PACKET_MAX} tokens (chars/4); seeded sample of "
                   f"{GPTOSS_N} (seed {PILOT_SEED}); pilot = first {PILOT_N} of that order",
           "n_sessions_total": len(sizes), "n_eligible": len(eligible), "eligible": eligible,
           "sample_order": order, "pilot": order[:PILOT_N],
           "packet_tokens": {gid: sizes[gid][1] for gid in order}}
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / SUBSET_FILE).write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8", newline="\n")
    doc["groups"] = {gid: sizes[gid][0] for gid in order}
    return doc


SUBSET_MODES = ("gptoss-pilot", "gptoss-20", "subset-pilot2")
GROUP_MODES = ("pilot", "pilot2", "all") + SUBSET_MODES


def pilot2_ids(ids: list[str], exclude: list[str]) -> list[str]:
    """Fresh pilot: PILOT_N of `ids` minus `exclude`, drawn with PILOT2_SEED (sorted input -> stable)."""
    pool = sorted(set(ids) - set(exclude))
    return random.Random(PILOT2_SEED).sample(pool, PILOT_N)


def select_groups(groups: list[dict[str, Any]], which: str) -> list[dict[str, Any]]:
    if which in SUBSET_MODES:
        sub = gptoss_subset()
        if which == "gptoss-pilot":
            ids = sub["pilot"]
        elif which == "gptoss-20":
            ids = sub["sample_order"]
        else:
            ids = pilot2_ids(sub["sample_order"], sub["pilot"])
        return [sub["groups"][i] for i in ids]
    groups = sorted(groups, key=lambda g: g["group_id"])
    if which == "all":
        return groups
    p1 = sorted(random.Random(PILOT_SEED).sample(groups, PILOT_N), key=lambda g: g["group_id"])
    if which == "pilot":
        return p1
    if which == "pilot2":
        ids = set(pilot2_ids([g["group_id"] for g in groups], [g["group_id"] for g in p1]))
        return [g for g in groups if g["group_id"] in ids]
    raise ValueError(f"unknown group selection {which!r}")


def seed_of(which: str) -> int | None:
    return {"all": None, "pilot2": PILOT2_SEED, "subset-pilot2": PILOT2_SEED}.get(which, PILOT_SEED)


def safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s)[:150]


def git_state() -> dict[str, Any]:
    def g(*a):
        return subprocess.run(["git", *a], cwd=PROJECT_ROOT, capture_output=True, text=True).stdout.strip()
    return {"commit": g("rev-parse", "HEAD"), "dirty": bool(g("status", "--porcelain", "--untracked-files=no"))}


def done_sessions(path: Path) -> set[str]:
    if not path.exists():
        return set()
    return {json.loads(ln)["group_id"] for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()}


def load_salt(path: Path) -> str:
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    path.parent.mkdir(parents=True, exist_ok=True)
    s = secrets.token_hex(16)
    path.write_text(s, encoding="utf-8")
    return s


def dry_run(groups: list[dict[str, Any]], model: str, prompt_version: str = PR.PROMPT_VERSION) -> dict[str, Any]:
    """Packet sizes for the selected sessions, without any LLM call."""
    from vulnsieve.agent.tools import toolbox_for_repo

    tbs: dict[tuple[str, str], Any] = {}
    rows = []
    for g in groups:
        k = (g["repo"], g["commit_sha"])
        if k not in tbs:
            tbs[k] = toolbox_for_repo(*k)
        ps = build_packet(tbs[k].index, g, tbs[k].dispatching_iface_calls,
                          with_conv=PR.PROMPTS[prompt_version].conv_block)
        text = render_packet(ps)
        rows.append({"group_id": g["group_id"], "n_advisories": len(g["tasks"]),
                     "advisories": [t["advisory_id"] for t in g["tasks"]],
                     "items": [p.n_items_total for p in ps], "packet_tokens_est": len(text) // 4})
    return {"model": model, "prompt_version": prompt_version, "sessions": rows}


def run(model: str, which: str, run_id: str | None, client: Any | None = None, groups: list[dict] | None = None,
        prompt_version: str = PR.PROMPT_VERSION,
        toolbox_factory=None, results_dir: Path = RESULTS_DIR, data_dir: Path = DATA_RUNS,
        cache_dir: Path = CACHE_DIR, budget_file: Path = BUDGET_FILE) -> dict[str, Any]:
    provider = PROVIDER[model]
    cfg = CONFIGS[provider]
    limits_for(provider, model)  # refuse models without recorded limits
    groups = select_groups(groups if groups is not None else (
        [] if which in SUBSET_MODES else view_b_groups("dev")), which)
    run_id = run_id or f"{datetime.now(timezone.utc):%Y%m%d}-{prompt_version}-{safe_name(model)}-{which}"
    rdir, ddir = results_dir / run_id, data_dir / run_id
    rdir.mkdir(parents=True, exist_ok=True)
    (ddir / "transcripts").mkdir(parents=True, exist_ok=True)
    meta_path = rdir / "run_meta.json"
    meta = {"run_id": run_id, "split": "dev", "provider": provider, "model_requested": model,
            "prompt_version": prompt_version, "prompt_sha256": PR.prompt_sha256(prompt_version),
            "session_config": cfg.__dict__,
            "answer_now_at_reply": cfg.answer_at, "reasoning_effort": REASONING_EFFORT.get(model) if provider == "groq" else None,
            "max_advisories_per_session": 1 if which in SUBSET_MODES else MAX_ADVISORIES_PER_SESSION, "groups": which,
            "pilot_seed": seed_of(which), "group_ids": [g["group_id"] for g in groups],
            "limits_date": LIMITS_DATE, "git": git_state(),
            "started_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    if meta_path.exists():
        old = json.loads(meta_path.read_text(encoding="utf-8"))
        for k in ("model_requested", "prompt_sha256", "group_ids", "session_config"):
            if old.get(k) != meta[k]:
                raise SystemExit(f"run {run_id} exists with a different {k}; use a new --run-id")
        meta = {**old, "resumed_utc": meta["started_utc"], "git_at_resume": meta["git"]}
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8", newline="\n")

    llm = make_metered(provider, model, rdir, cache_dir, budget_file, client=client)
    llm.expected_version = meta.get("model_reported")
    salt = load_salt(ddir / "salt")
    sessions_path = rdir / "sessions.jsonl"
    done = done_sessions(sessions_path)
    if toolbox_factory is None:
        from vulnsieve.agent.tools import toolbox_for_repo as toolbox_factory
    tbs: dict[tuple[str, str], Any] = {}
    status = "complete"
    for g in groups:
        if g["group_id"] in done:
            continue
        k = (g["repo"], g["commit_sha"])
        if k not in tbs:
            tbs[k] = toolbox_factory(*k)
        try:
            res = run_session(g, tbs[k], llm, cfg, salt, prompt_version=prompt_version)
        except RUN_STOPPERS as e:
            status = f"stopped: {type(e).__name__}: {e}"
            break
        if llm.expected_version and not meta.get("model_reported"):
            meta["model_reported"] = llm.expected_version
            meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8", newline="\n")
        tasks = {t["advisory_id"]: t for t in g["tasks"]}
        summary = res.summary()
        for d in summary["decisions"]:
            t = tasks[d["advisory_id"]]
            d.update(repo=t["repo"], commit_sha=t["commit_sha"], module=t["module"])
        with sessions_path.open("a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(summary) + "\n")
        (ddir / "transcripts" / f"{safe_name(g['group_id'])}.json").write_text(
            json.dumps(res.transcript, indent=1), encoding="utf-8")
    remaining = len(groups) - len(done_sessions(sessions_path))
    return {"run_id": run_id, "status": status if remaining or status != "complete" else "complete",
            "remaining_sessions": remaining, "live_calls": llm.calls_live, "cached_calls": llm.calls_cached}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--model", required=True, choices=sorted(PROVIDER))
    p.add_argument("--groups", default="pilot", choices=list(GROUP_MODES))
    p.add_argument("--split", default="dev", choices=["dev", "test"])
    p.add_argument("--prompt-version", default=PR.PROMPT_VERSION, choices=sorted(PR.PROMPTS),
                   help="p4 = default; p3 stays runnable unchanged (resume p3 runs with --prompt-version p3)")
    p.add_argument("--run-id")
    p.add_argument("--dry-run", action="store_true", help="show the sessions and packet sizes; no LLM call")
    args = p.parse_args(argv)
    if args.split != "dev":
        print("Phase 3 is DEV only: the agent is never run on TEST in this phase.", file=sys.stderr)
        return 2
    if args.dry_run:
        print(json.dumps(dry_run(select_groups(view_b_groups("dev"), args.groups), args.model, args.prompt_version),
                         indent=1))
        return 0
    out = run(args.model, args.groups, args.run_id, prompt_version=args.prompt_version)
    print(json.dumps(out, indent=2))
    return 0 if out["status"] == "complete" else 3


if __name__ == "__main__":
    sys.exit(main())
