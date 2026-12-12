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

p4 adds a K block per advisory: every interface a vulnerable method's receiver type is converted to ANYWHERE in the
build (repository, dependencies, standard library; the C items above only cover conversions outside the vulnerable
package), one entry per interface (the vulnerable types converted to it, first site, number of sites). Order: a
vulnerable method of a listed type is called through that interface somewhere (index icall, same interface and
method name), then the interface is called through at all, then by number of sites. Only the positive fact is
stated: a value can move from one interface to another (io.ReadCloser -> io.Reader), which an exact match misses.
At most MAX_CONV_SHOWN are shown (A1-K1 ...); a `not_called` needs a reason for each shown K entry (decided 2026-12-12: "if the model can skip a fact silently, it
will"). Local facts only (index conv + icall tables), no reachability. Conversions to the empty interface are not
indexed. Measured on DEV before this was added: 2,555 conversion sites in 718 (type, interface) groups; as items they
would push 12 advisories over MAX_ITEMS.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from vulnsieve.agent.index import CodeIndex

MAX_ITEMS = 60  # DEV max is 49 after grouping interface items (measured from packet sizes only)
MAX_SITES_SHOWN = 3
MAX_CONV_SHOWN = 8
MAX_CONV_TYPES_SHOWN = 3  # type names per K line


@dataclass
class Conv:
    id: str  # A1-K1
    iface: str
    types: list[str]  # vulnerable receiver types converted to `iface`, as recorded (*T or T)
    site: str  # first site, path:line, in function `where`
    where: str
    n_sites: int
    called_through: bool  # some interface call on `iface` exists in the build
    via: tuple[str, ...] = ()  # vulnerable methods (of a listed type) called through `iface` somewhere in the build

    def line(self) -> str:
        shown = ", ".join(self.types[:MAX_CONV_TYPES_SHOWN])
        if len(self.types) > MAX_CONV_TYPES_SHOWN:
            shown += f" +{len(self.types) - MAX_CONV_TYPES_SHOWN} more"
        what = f"{shown} becomes" if len(self.types) == 1 else f"{len(self.types)} vulnerable types ({shown}) become"
        more = f" ({self.n_sites} sites)" if self.n_sites > 1 else ""
        if self.via:
            ct = (f"; {', '.join(self.iface + '.' + m for m in self.via)} is called through in the build "
                  "(a vulnerable method of a listed type)")
        else:
            ct = "; that interface is called through in the build" if self.called_through else ""
        return f"{self.id} {what} {self.iface}, first in {self.where} at {self.site}{more}{ct}"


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
    convs: list[Conv] = field(default_factory=list)  # p4 K block
    n_conv_total: int = 0

    @property
    def truncated(self) -> bool:
        return self.n_items_total > len(self.items)

    @property
    def item_ids(self) -> list[str]:
        return [i.id for i in self.items]

    @property
    def conv_ids(self) -> list[str]:
        return [c.id for c in self.convs]


def _sym(pkg: str, name: str) -> str:
    return f"{pkg}.{name}"


def conv_block(ix: CodeIndex, key: str, task: dict[str, Any]) -> tuple[list[Conv], int]:
    """K block: per interface, the conversions of vulnerable receiver types to it, anywhere in the build."""
    methods: dict[str, set[str]] = {}  # receiver type (full path, no *) -> vulnerable method names
    for v in task["vulnerable"]:
        for name in v["symbols"]:
            if "." in name and "$" not in name:
                recv, m = name.rsplit(".", 1)
                methods.setdefault(f"{v['package']}.{recv}", set()).add(m)
    groups: dict[str, list[dict[str, Any]]] = {}
    for t in methods:
        for r in ix.conversions(t):
            groups.setdefault(r["iface"], []).append(r)
    info = {}
    for iface, rows in groups.items():
        ms = sorted(set().union(*(methods.get(r["type"].lstrip("*"), set()) for r in rows)))
        via = tuple(sorted({x["method"] for x in ix.q(
            f"SELECT DISTINCT method FROM icall WHERE iface=? AND method IN ({','.join('?' * len(ms))})",
            (iface, *ms))})) if ms else ()
        called = bool(via) or bool(ix.q("SELECT 1 FROM icall WHERE iface=? LIMIT 1", (iface,)))
        info[iface] = (via, called)
    # a vulnerable method called through the interface first, then any call through it, then by number of sites
    keys = sorted(groups, key=lambda k: (not info[k][0], not info[k][1], -len(groups[k]), k))
    out = []
    for n, k in enumerate(keys[:MAX_CONV_SHOWN], 1):
        rows = sorted(groups[k], key=lambda r: (r["path"], r["line"]))
        types = sorted({r["type"] for r in rows}, key=lambda t: (-sum(r["type"] == t for r in rows), t))
        out.append(Conv(id=f"{key}-K{n}", iface=k, types=types, site=f"{rows[0]['path']}:{rows[0]['line']}",
                        where=_sym(rows[0]["pkg"], rows[0]["name"]), n_sites=len(rows),
                        called_through=info[k][1], via=info[k][0]))
    return out, len(keys)


def build_advisory_packet(ix: CodeIndex, key: str, task: dict[str, Any], dispatch, with_conv: bool = False
                          ) -> AdvisoryPacket:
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
    convs, n_conv = conv_block(ix, key, task) if with_conv else ([], 0)
    return AdvisoryPacket(key=key, advisory_id=task["advisory_id"], module=task["module"], symbols=symbols,
                          missing=missing, items=items, n_items_total=len(keys), convs=convs, n_conv_total=n_conv)


def build_packet(ix: CodeIndex, group: dict[str, Any], dispatch, with_conv: bool = False) -> list[AdvisoryPacket]:
    return [build_advisory_packet(ix, f"A{i}", t, dispatch, with_conv) for i, t in enumerate(group["tasks"], 1)]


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
        if p.convs:
            out.append(f"interface conversions of vulnerable types anywhere in the build (K, {len(p.convs)}"
                       + (f" of {p.n_conv_total} interfaces" if p.n_conv_total > len(p.convs) else "") + "):")
            for c in p.convs:
                body = c.line().split(" ", 1)[1]
                if body in first_id:
                    out.append(f" {c.id} = same as {first_id[body]}")
                else:
                    first_id[body] = c.id
                    out.append(" " + c.line())
            if p.n_conv_total > len(p.convs):
                out.append(f" (+{p.n_conv_total - len(p.convs)} more interfaces not shown; use the conversions tool)")
    return "\n".join(out)
