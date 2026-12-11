// Command reachindex writes a code index of one Go module for the VulnSieve Phase 3 agent's tools.
//
// It type-checks the module and builds its SSA form (it never builds a binary or runs any code of
// the module) and writes LOCAL facts, one JSON object per line:
//
//	meta   load summary: packages, load errors, the root packages matched by ./..., main packages
//	fn     a function: package, symbol name (F, T.M, F$1 for closures), file, start/end line, flags
//	call   a static call:              caller fn -> callee fn, at file:line
//	icall  an interface method call:   caller fn calls method M on interface type I (r.Read())
//	dcall  a call through a func value: caller fn calls a value of signature S (f(), callbacks)
//	ref    a function used as a VALUE (passed, stored, returned, closure created) at file:line
//	conv   a concrete type converted to a non-empty interface type (x becomes a net.Listener)
//	impl   a concrete type that implements an interface that is called through (icall), restricted
//	       to types that are converted to some interface somewhere (others can't be behind one)
//
// It does NOT compute reachability (no call graph search, no CHA/VTA): following chains of callers is
// the agent's job. Each record is one step that the agent can look up.
//
// Calls inside a closure belong to the closure's own fn record (with "parent" = enclosing fn).
// Production code only (no _test.go files), like govulncheck's default.
//
// Usage (run from the module root, with VulnSieve's safe offline Go environment):
//
//	reachindex -out /path/outside/the/clone/index.jsonl ./...
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"go/token"
	"go/types"
	"os"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

type fnRec struct {
	T         string `json:"t"`
	ID        int    `json:"id"`
	Pkg       string `json:"pkg"`
	Name      string `json:"name"`
	File      string `json:"file,omitempty"`
	Line      int    `json:"line,omitempty"`
	End       int    `json:"end,omitempty"`
	Parent    int    `json:"parent,omitempty"` // enclosing fn id, for closures (0 = none)
	Synthetic bool   `json:"synthetic,omitempty"`
}

type edge struct {
	T      string `json:"t"`
	From   int    `json:"from"`
	To     int    `json:"to,omitempty"`
	Iface  string `json:"iface,omitempty"`
	Method string `json:"method,omitempty"`
	Sig    string `json:"sig,omitempty"`
	Type   string `json:"type,omitempty"`
	File   string `json:"file,omitempty"`
	Line   int    `json:"line,omitempty"`
}

type implRec struct {
	T     string `json:"t"`
	Iface string `json:"iface"`
	Type  string `json:"type"`
}

type meta struct {
	T           string   `json:"t"`
	NPackages   int      `json:"n_packages"`
	NLoadErrors int      `json:"n_load_errors"`
	LoadErrors  []string `json:"load_errors"`
	Roots       []string `json:"roots"`
	MainPkgs    []string `json:"main_pkgs"`
	StdPkgs     int      `json:"n_std_packages"`
}

type indexer struct {
	prog  *ssa.Program
	fset  *token.FileSet
	ids   map[*ssa.Function]int
	w     *json.Encoder
	isStd map[string]bool
}

func main() {
	out := flag.String("out", "", "output JSONL path (must be outside the analysed module)")
	flag.Parse()
	patterns := flag.Args()
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}
	if *out == "" {
		fail("-out is required")
	}
	cfg := &packages.Config{Mode: packages.LoadAllSyntax | packages.NeedModule, Tests: false}
	initial, err := packages.Load(cfg, patterns...)
	if err != nil {
		fail("load: %v", err)
	}
	m := meta{T: "meta", LoadErrors: []string{}, Roots: []string{}, MainPkgs: []string{}}
	isStd := map[string]bool{}
	packages.Visit(initial, nil, func(p *packages.Package) {
		m.NPackages++
		isStd[p.PkgPath] = p.Module == nil
		if p.Module == nil {
			m.StdPkgs++
		}
		for _, e := range p.Errors {
			m.NLoadErrors++
			if len(m.LoadErrors) < 20 {
				m.LoadErrors = append(m.LoadErrors, e.Error())
			}
		}
	})
	for _, p := range initial {
		m.Roots = append(m.Roots, p.PkgPath)
		if p.Name == "main" {
			m.MainPkgs = append(m.MainPkgs, p.PkgPath)
		}
	}
	sort.Strings(m.Roots)
	sort.Strings(m.MainPkgs)

	prog, _ := ssautil.AllPackages(initial, ssa.InstantiateGenerics)
	prog.Build()

	f, err := os.Create(*out)
	if err != nil {
		fail("create: %v", err)
	}
	bw := bufio.NewWriterSize(f, 1<<20)
	ix := &indexer{prog: prog, fset: prog.Fset, ids: map[*ssa.Function]int{}, w: json.NewEncoder(bw), isStd: isStd}
	ix.emit(m)

	// Deterministic order: by position, then name.
	all := []*ssa.Function{}
	for fn := range ssautil.AllFunctions(prog) {
		all = append(all, fn)
	}
	sort.Slice(all, func(i, j int) bool { return ix.less(all[i], all[j]) })

	convTypes := map[string]types.Type{} // concrete types converted to ANY interface (incl. empty), by name
	icallIfaces := map[string]*types.Interface{}
	ifaceNames := map[*types.Interface]string{}
	for _, fn := range all {
		if fn.Blocks == nil {
			continue // external or abstract: no body
		}
		from := ix.id(fn)
		for _, b := range fn.Blocks {
			for k, instr := range b.Instrs {
				ix.visit(fn, from, b, k, instr, convTypes, icallIfaces, ifaceNames)
			}
		}
	}
	// impl: (interface called through, concrete type converted somewhere) pairs.
	ifaceKeys := make([]string, 0, len(icallIfaces))
	for k := range icallIfaces {
		ifaceKeys = append(ifaceKeys, k)
	}
	sort.Strings(ifaceKeys)
	typeNames := make([]string, 0, len(convTypes))
	for n := range convTypes {
		typeNames = append(typeNames, n)
	}
	sort.Strings(typeNames)
	for _, k := range ifaceKeys {
		it := icallIfaces[k]
		for _, n := range typeNames {
			if types.Implements(convTypes[n], it) {
				ix.emit(implRec{T: "impl", Iface: k, Type: n})
			}
		}
	}
	if err := bw.Flush(); err != nil {
		fail("write: %v", err)
	}
	if err := f.Close(); err != nil {
		fail("close: %v", err)
	}
}

func (ix *indexer) visit(fn *ssa.Function, from int, b *ssa.BasicBlock, k int, instr ssa.Instruction,
	convTypes map[string]types.Type, icallIfaces map[string]*types.Interface, ifaceNames map[*types.Interface]string) {
	var callee ssa.Value
	if ci, ok := instr.(ssa.CallInstruction); ok {
		c := ci.Common()
		file, line := ix.pos(ci.Pos(), fn, b, k)
		switch {
		case c.IsInvoke():
			iface := types.TypeString(c.Value.Type(), nil)
			if it, ok := c.Value.Type().Underlying().(*types.Interface); ok {
				icallIfaces[iface] = it
			}
			ix.emit(edge{T: "icall", From: from, Iface: iface, Method: c.Method.Name(), File: file, Line: line})
		case c.StaticCallee() != nil:
			callee = c.Value
			ix.emit(edge{T: "call", From: from, To: ix.id(c.StaticCallee()), File: file, Line: line})
		default:
			if _, isBuiltin := c.Value.(*ssa.Builtin); !isBuiltin {
				ix.emit(edge{T: "dcall", From: from, Sig: types.TypeString(c.Signature(), nil), File: file, Line: line})
			}
		}
	}
	if mi, ok := instr.(*ssa.MakeInterface); ok {
		t := mi.X.Type()
		convTypes[types.TypeString(t, nil)] = t
		if it, ok := mi.Type().Underlying().(*types.Interface); ok && it.NumMethods() > 0 && ix.thirdParty(t) {
			file, line := ix.pos(mi.Pos(), fn, b, k)
			ix.emit(edge{T: "conv", From: from, Type: types.TypeString(t, nil),
				Iface: types.TypeString(mi.Type(), nil), File: file, Line: line})
		}
	}
	// Functions used as values: any *ssa.Function operand that is not the callee of a static call.
	var ops [8]*ssa.Value
	for _, op := range instr.Operands(ops[:0]) {
		if op == nil || *op == nil || *op == callee {
			continue
		}
		g, ok := (*op).(*ssa.Function)
		if !ok {
			continue
		}
		file, line := ix.pos(instr.Pos(), fn, b, k)
		ix.emit(edge{T: "ref", From: from, To: ix.id(g), File: file, Line: line})
	}
}

// thirdParty: the concrete type (or the type it points to) is declared in a non-standard-library package.
func (ix *indexer) thirdParty(t types.Type) bool {
	if p, ok := types.Unalias(t).(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := types.Unalias(t).(*types.Named)
	if !ok || n.Obj().Pkg() == nil {
		return false
	}
	return !ix.isStd[n.Obj().Pkg().Path()]
}

// canon maps generic instances to their origin and wrappers (promoted, bound, thunk) to the declared method.
func (ix *indexer) canon(f *ssa.Function) *ssa.Function {
	if o := f.Origin(); o != nil {
		f = o
	}
	if f.Synthetic != "" {
		if obj, ok := f.Object().(*types.Func); ok {
			if g := ix.prog.FuncValue(obj.Origin()); g != nil && g != f {
				return ix.canon(g)
			}
		}
	}
	return f
}

func (ix *indexer) id(f *ssa.Function) int {
	f = ix.canon(f)
	if id, ok := ix.ids[f]; ok {
		return id
	}
	id := len(ix.ids) + 1
	ix.ids[f] = id
	pkg, name := ix.symName(f)
	r := fnRec{T: "fn", ID: id, Pkg: pkg, Name: name, Synthetic: f.Synthetic != ""}
	if f.Pos().IsValid() {
		p := ix.fset.Position(f.Pos())
		r.File, r.Line = p.Filename, p.Line
	}
	if syn := f.Syntax(); syn != nil {
		r.End = ix.fset.Position(syn.End()).Line
		if r.Line == 0 {
			p := ix.fset.Position(syn.Pos())
			r.File, r.Line = p.Filename, p.Line
		}
	}
	if par := f.Parent(); par != nil {
		r.Parent = ix.id(par)
	}
	ix.emit(r)
	return id
}

// symName returns (package path, symbol) in the Go vuln DB style: F, T.M (pointer or value receiver), F$1.
func (ix *indexer) symName(f *ssa.Function) (string, string) {
	if par := f.Parent(); par != nil {
		pp, pn := ix.symName(ix.canon(par))
		return pp, pn + strings.TrimPrefix(f.Name(), par.Name())
	}
	pkg := ""
	if f.Pkg != nil {
		pkg = f.Pkg.Pkg.Path()
	} else if obj := f.Object(); obj != nil && obj.Pkg() != nil {
		pkg = obj.Pkg().Path()
	}
	if f.Synthetic == "package initializer" {
		return pkg, "init"
	}
	if f.Synthetic != "" && f.Object() == nil {
		return pkg, f.String()
	}
	if recv := f.Signature.Recv(); recv != nil {
		t := types.Unalias(recv.Type())
		if p, ok := t.(*types.Pointer); ok {
			t = types.Unalias(p.Elem())
		}
		if n, ok := t.(*types.Named); ok {
			return pkg, n.Origin().Obj().Name() + "." + f.Name()
		}
		return pkg, types.TypeString(t, nil) + "." + f.Name()
	}
	return pkg, f.Name()
}

// pos returns file:line of an instruction. Implicit operations have no position: use the next
// instruction in the block that has one, else the function's own position.
func (ix *indexer) pos(p token.Pos, fn *ssa.Function, b *ssa.BasicBlock, k int) (string, int) {
	if !p.IsValid() {
		for _, in := range b.Instrs[k:] {
			if in.Pos().IsValid() {
				p = in.Pos()
				break
			}
		}
	}
	if !p.IsValid() {
		p = fn.Pos()
	}
	if !p.IsValid() {
		return "", 0
	}
	q := ix.fset.Position(p)
	return q.Filename, q.Line
}

func (ix *indexer) less(a, b *ssa.Function) bool {
	pa, pb := ix.fset.Position(a.Pos()), ix.fset.Position(b.Pos())
	if pa.Filename != pb.Filename {
		return pa.Filename < pb.Filename
	}
	if pa.Offset != pb.Offset {
		return pa.Offset < pb.Offset
	}
	return a.String() < b.String()
}

func (ix *indexer) emit(v any) {
	if err := ix.w.Encode(v); err != nil {
		fail("encode: %v", err)
	}
}


func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "reachindex: "+format+"\n", args...)
	os.Exit(2)
}
