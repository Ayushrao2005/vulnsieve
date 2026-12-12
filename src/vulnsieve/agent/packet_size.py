"""Packet size on DEV, p3 vs p4 (no LLM call).

    python -m vulnsieve.agent.packet_size

Tokens are estimated as characters / 4 (the same estimate the runner's dry run uses).
Counts the first user message (packet) and the system prompt. Also lists the p4 K block of each p3 DEV miss
(from reports/job2_agent_dev_errors.json), as an offline check. Writes reports/job2_p4_packet_size.json.
"""
from __future__ import annotations

import json
import statistics

from vulnsieve import PROJECT_ROOT
from vulnsieve.agent import prompt as PR
from vulnsieve.agent.run import select_groups
from vulnsieve.agent.tasks import view_b_groups
from vulnsieve.agent.tools import toolbox_for_repo
from vulnsieve.agent.packet import build_packet, render_packet

OUT = PROJECT_ROOT / "reports" / "job2_p4_packet_size.json"


def est(text: str) -> int:
    return len(text) // 4


def measure() -> dict:
    groups = select_groups(view_b_groups("dev"), "all")
    tbs: dict = {}
    errs = PROJECT_ROOT / "reports" / "job2_agent_dev_errors.json"
    miss = {(x["repo"], x["advisory_id"]) for x in json.loads(errs.read_text(encoding="utf-8")) if x["kind"] == "miss"}
    miss_k = []
    rows = []
    for g in groups:
        k = (g["repo"], g["commit_sha"])
        if k not in tbs:
            tbs[k] = toolbox_for_repo(*k)
        tb = tbs[k]
        row = {"group_id": g["group_id"]}
        for v in ("p3", "p4"):
            ps = build_packet(tb.index, g, tb.dispatching_iface_calls, with_conv=PR.PROMPTS[v].conv_block)
            row[v] = est(PR.user_prompt(render_packet(ps), "0" * 16, v))
            if v == "p4":
                row["k_entries"] = sum(len(p.convs) for p in ps)
                row["k_more_not_shown"] = sum(max(0, p.n_conv_total - len(p.convs)) for p in ps)
                for t, p in zip(g["tasks"], ps):
                    if (g["repo"], t["advisory_id"]) in miss:
                        miss_k.append({"repo": g["repo"], "advisory_id": t["advisory_id"], "k_total": p.n_conv_total,
                                       "k": [{"id": c.id.split("-")[1], "iface": c.iface, "types": c.types,
                                              "via": list(c.via)} for c in p.convs]})
        row["increase"] = row["p4"] - row["p3"]
        rows.append(row)

    def stats(xs):
        return {"median": statistics.median(xs), "max": max(xs), "min": min(xs)}

    return {
        "estimate": "characters / 4",
        "n_sessions": len(rows),
        "user_packet_tokens_p3": stats([r["p3"] for r in rows]),
        "user_packet_tokens_p4": stats([r["p4"] for r in rows]),
        "increase_tokens": stats([r["increase"] for r in rows]),
        "increase_pct": stats([round(100 * r["increase"] / r["p3"], 1) for r in rows]),
        "sessions_with_k_entries": sum(1 for r in rows if r["k_entries"]),
        "k_entries_per_session": stats([r["k_entries"] for r in rows]),
        "sessions_with_hidden_k": sum(1 for r in rows if r["k_more_not_shown"]),
        "system_prompt_tokens": {v: est(PR.system_prompt(10, 30, 9, version=v)) for v in ("p3", "p4")},
        "p3_misses_k_block": miss_k,
        "sessions": rows,
    }


def main() -> None:
    res = measure()
    OUT.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({k: v for k, v in res.items() if k not in ("sessions", "p3_misses_k_block")}, indent=2))
    for m in res["p3_misses_k_block"]:
        print(m["repo"], m["advisory_id"], [(k["id"], k["iface"]) for k in m["k"]])


if __name__ == "__main__":
    main()
