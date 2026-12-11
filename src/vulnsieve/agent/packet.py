"""The precomputed packet: the first facts the agent gets for each advisory, computed from the code index
WITHOUT any LLM. It saves calls (easy cases can be answered at once) and defines what a `not_called`
answer must account for.

For every vulnerable symbol of an advisory we collect the places OUTSIDE the symbol's own package where it
can be entered (calls inside the vulnerable package are its internal plumbing; the Go vuln DB already lists
the exported functions that lead to the vulnerable code):

    S  static call sites            (grouped per calling function)
    I  interface calls that may dispatch to a vulnerable method (via the impl table), grouped per
       INTERFACE METHOD (e.g. io.Reader.Read): common method names would otherwise turn every
       io.Reader call in the build into an item (measured on DEV: 15,564 of 15,814 items)
    V  uses of a vulnerable function as a value (callback, stored, closure)
    C  conversions of a vulnerable method's receiver type into an interface value

Each item gets an ID (A1-S1, A1-I2, ... where A1 = first advisory of the session). Approved rule
(2026-12-11): a `not_called` verdict must give a reason for EVERY item of that advisory; code checks it.
If an advisory has more than MAX_ITEMS items, the packet is truncated and `not_called` is impossible for
it (fail-safe -> called), because the agent could not account for what it was not shown.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from vulnsieve.agent.index import CodeIndex

MAX_ITEMS = 60  # DEV max is 49 after grouping interface items (measured from packet sizes only)
MAX_SITES_SHOWN = 3


@dataclass
class Item:
    id: str
    kind: str  # S, I, V, C
    caller: str  # pkg.Name of the function where it happens
    caller_entry: bool
    symbols: list[str]  # vulnerable symbols involved
    sites: list[str]  # path:line
    detail: str = ""  # e.g. "net.Listener.Accept" (I), "*T to net.Listener" (C)
    n_sites: int = 0  # I items: number of call sites of the interface method
    n_callers: int = 0
    examples: list[str] = field(default_factory=list)  # I items: a few callers (entry points first)

    def line(self) -> str:
        if self.kind == "I":
            return (f"{self.id} interface call {self.detail} may dispatch to {', '.join(self.symbols)}: "
                    f"{self.n_sites} call sites in {self.n_callers} functions, e.g. " + "; ".join(self.examples))
        where = ", ".join(self.sites[:MAX_SITES_SHOWN]) + (f" (+{len(self.sites) - MAX_SITES_SHOWN} more)"
                                                          if len(self.sites) > MAX_SITES_SHOWN else "")
        what = {"S": "calls", "I": "interface call may dispatch to", "V": "uses as a value",
                "C": "converts receiver type of"}[self.kind]
        extra = f" [{self.detail}]" if self.detail else ""
        entry = " [ENTRY POINT]" if self.caller_entry else ""
        return f"{self.id} {self.caller}{entry} {what} {', '.join(self.symbols)}{extra} at {where}"


@dataclass
class AdvisoryPacket:
    key: str  # A1, A2, ...
    advisory_id: str
    module: str
    symbols: list[str]  # pkg.Name, as listed in the task
    missing: list[str]  # listed symbols not found in this build
    items: list[Item] = field(default_factory=list)
    n_items_total: int = 0

    @property
    def truncated(self) -> bool:
        return self.n_items_total > len(self.items)

    @property
    def item_ids(self) -> list[str]:
        return [i.id for i in self.items]


def _sym(pkg: str, name: str) -> str:
    return f"{pkg}.{name}"


def build_advisory_packet(ix: CodeIndex, key: str, task: dict[str, Any], dispatch) -> AdvisoryPacket:
    """`dispatch(fn_row)` -> interface-call rows that may dispatch to a method (Toolbox.dispatching_iface_calls)."""
    symbols, missing = [], []
    groups: dict[tuple[str, str, str], dict[str, Any]] = {}

    def add(kind: str, row: dict[str, Any], sym: str, detail: str = ""):
        k = (kind, _sym(row["pkg"], row["name"]), detail)
        g = groups.setdefault(k, {"entry": bool(row["entry"]), "symbols": [], "sites": []})
        if sym not in g["symbols"]:
            g["symbols"].append(sym)
        site = f"{row['path']}:{row['line']}" if row.get("path") else "(no position)"
        if site not in g["sites"]:
            g["sites"].append(site)

    for v in task["vulnerable"]:
        pkg = v["package"]
        for name in v["symbols"]:
            sym = _sym(pkg, name)
            symbols.append(sym)
            fns = ix.find_fn(pkg, name)
            if not fns:
                missing.append(sym)
                continue
            for f in fns:
                for r in ix.callers(f["id"]):
                    if r["pkg"] != pkg:
                        add("S", r, sym)
                for r in ix.value_refs(f["id"]):
                    if r["pkg"] != pkg:
                        add("V", r, sym)
                for r in dispatch(f):
                    if r["pkg"] != pkg:
                        k = ("I", "", f"{r['iface']}.{r['method']}")
                        g = groups.setdefault(k, {"entry": False, "symbols": [], "sites": [], "callers": {}})
                        if sym not in g["symbols"]:
                            g["symbols"].append(sym)
                        site = f"{r['path']}:{r['line']}"
                        if site not in g["sites"]:
                            g["sites"].append(site)
                        c = g["callers"].setdefault(_sym(r["pkg"], r["name"]), [bool(r["entry"]), site])
                        g["entry"] = g["entry"] or c[0]
                if "." in name and "$" not in name:
                    tname = name.rsplit(".", 1)[0]
                    for r in ix.conversions(f"{pkg}.{tname}"):
                        if r["pkg"] != pkg:
                            add("C", r, sym, f"{r['type']} to {r['iface']}")
    order = {"S": 0, "I": 1, "V": 2, "C": 3}
    keys = sorted(groups, key=lambda k: (order[k[0]], not groups[k]["entry"], k[1], k[2]))
    counters = {"S": 0, "I": 0, "V": 0, "C": 0}
    items = []
    for kind, caller, detail in keys[:MAX_ITEMS]:
        counters[kind] += 1
        g = groups[(kind, caller, detail)]
        it = Item(id=f"{key}-{kind}{counters[kind]}", kind=kind, caller=caller, caller_entry=g["entry"],
                  symbols=g["symbols"], sites=g["sites"], detail=detail)
        if kind == "I":
            callers = sorted(g["callers"].items(), key=lambda kv: (not kv[1][0], kv[0]))
            it.n_sites, it.n_callers = len(g["sites"]), len(callers)
            it.examples = [f"{c}{' [ENTRY POINT]' if e else ''} at {s}" for c, (e, s) in callers[:MAX_SITES_SHOWN]]
        items.append(it)
    return AdvisoryPacket(key=key, advisory_id=task["advisory_id"], module=task["module"], symbols=symbols,
                          missing=missing, items=items, n_items_total=len(keys))


def build_packet(ix: CodeIndex, group: dict[str, Any], dispatch) -> list[AdvisoryPacket]:
    return [build_advisory_packet(ix, f"A{i}", t, dispatch) for i, t in enumerate(group["tasks"], 1)]


def render_packet(packets: list[AdvisoryPacket]) -> str:
    """Items with the same content in several advisories (common: advisories of one module listing the
    same symbols) are printed once; later ones say "= same as <first ID>" (halves DEV packet tokens).
    Every ID still needs its own reason in a not_called answer."""
    out = []
    first_id: dict[str, str] = {}
    for p in packets:
        out.append(f"== {p.key}: advisory {p.advisory_id} (module {p.module})")
        out.append("vulnerable symbols: " + ", ".join(p.symbols))
        if p.missing:
            out.append("not found in this build (never compiled in): " + ", ".join(p.missing))
        if not p.items:
            out.append("items: none (no call site, interface dispatch, value use or conversion outside the "
                       "vulnerable package was found)")
        else:
            out.append(f"items ({len(p.items)}" + (f" of {p.n_items_total}, TRUNCATED" if p.truncated else "") + "):")
            for i in p.items:
                body = i.line().split(" ", 1)[1]
                if body in first_id:
                    out.append(f" {i.id} = same as {first_id[body]}")
                else:
                    first_id[body] = i.id
                    out.append(" " + i.line())
            if p.truncated:
                out.append(" (truncated: not_called cannot be accepted for this advisory)")
    return "\n".join(out)
