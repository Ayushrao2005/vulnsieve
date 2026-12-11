// Command b3callsites is VulnSieve baseline B3: "typed call-site search, no reachability".
//
// It type-checks a Go module (it never builds or runs it) and reports every target function or
// method that has at least one DIRECT call site anywhere in the build: the project's own packages
// and all their dependencies, non-test files only, skipping the target's own package.
//
// "Direct" means the type checker knows exactly which function is called:
//   - pkg.F(...) and F(...) (dot import), including generic F[T](...)
//   - x.M(...) where x has a concrete type (pointer or value receiver, promoted methods included)
//   - (*T).M(x, ...) method expressions
//
// NOT resolved, on purpose (that would need a call graph):
//   - calls through an interface (r.Read(...) where r is an io.Reader)
//   - calls through function values or func-typed struct fields
//
// It also does not check that the call site itself is reachable from main or an exported function.
//
// Usage (run from the module root, with VulnSieve's safe Go environment):
//
//	b3callsites -targets targets.json ./...
//
// targets.json: [{"pkg": "golang.org/x/net/html", "sym": "Parse"}, {"pkg": "...", "sym": "Type.Method"}]
// Output (stdout): JSON with the first call site (by file, line) and the number of call sites per target.
package main

import (
	"encoding/json"
	"fmt"
	"flag"
	"go/ast"
	"go/types"
	"os"
	"sort"

	"golang.org/x/tools/go/packages"
)

type target struct {
	Pkg string `json:"pkg"`
	Sym string `json:"sym"`
}

type hit struct {
	Pkg       string `json:"pkg"`
	Sym       string `json:"sym"`
	CallerPkg string `json:"caller_pkg"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	NSites    int    `json:"n_sites"`
}

type output struct {
	NPackages   int      `json:"n_packages"`
	NLoadErrors int      `json:"n_load_errors"`
	LoadErrors  []string `json:"load_errors"` // first 20 only
	Hits        []hit    `json:"hits"`
}

func main() {
	targetsPath := flag.String("targets", "", "JSON file with [{pkg, sym}]")
	flag.Parse()
	patterns := flag.Args()
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}
	raw, err := os.ReadFile(*targetsPath)
	if err != nil {
		fail("read targets: %v", err)
	}
	var targets []target
	if err := json.Unmarshal(raw, &targets); err != nil {
		fail("parse targets: %v", err)
	}
	want := map[string]bool{}
	for _, t := range targets {
		want[t.Pkg+"\x00"+t.Sym] = true
	}

	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedImports | packages.NeedDeps |
			packages.NeedTypes | packages.NeedSyntax | packages.NeedTypesInfo | packages.NeedModule,
		Tests: false, // production code only, like govulncheck's default
	}
	pkgs, err := packages.Load(cfg, patterns...)
	if err != nil {
		fail("load: %v", err)
	}

	out := output{LoadErrors: []string{}, Hits: []hit{}}
	found := map[string]*hit{}
	packages.Visit(pkgs, nil, func(p *packages.Package) {
		out.NPackages++
		for _, e := range p.Errors {
			out.NLoadErrors++
			if len(out.LoadErrors) < 20 {
				out.LoadErrors = append(out.LoadErrors, e.Error())
			}
		}
		if p.TypesInfo == nil {
			return
		}
		for _, f := range p.Syntax {
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				fn := callee(p.TypesInfo, call.Fun)
				if fn == nil {
					return true
				}
				key := symKey(fn)
				if key == "" || !want[key] || fn.Pkg().Path() == p.PkgPath {
					return true // not a target, or a call inside the target's own package (skipped)
				}
				pos := p.Fset.Position(call.Lparen)
				h := found[key]
				if h == nil {
					h = &hit{Pkg: fn.Pkg().Path(), Sym: key[len(fn.Pkg().Path())+1:], CallerPkg: p.PkgPath,
						File: pos.Filename, Line: pos.Line}
					found[key] = h
				} else if pos.Filename < h.File || (pos.Filename == h.File && pos.Line < h.Line) {
					h.CallerPkg, h.File, h.Line = p.PkgPath, pos.Filename, pos.Line
				}
				h.NSites++
				return true
			})
		}
	})
	for _, h := range found {
		out.Hits = append(out.Hits, *h)
	}
	sort.Slice(out.Hits, func(i, j int) bool {
		if out.Hits[i].Pkg != out.Hits[j].Pkg {
			return out.Hits[i].Pkg < out.Hits[j].Pkg
		}
		return out.Hits[i].Sym < out.Hits[j].Sym
	})
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	if err := enc.Encode(out); err != nil {
		fail("write: %v", err)
	}
}

// callee returns the function a call expression calls, if the type checker knows it statically.
func callee(info *types.Info, fun ast.Expr) *types.Func {
	fun = ast.Unparen(fun)
	switch e := fun.(type) { // generic instantiation F[T](...)
	case *ast.IndexExpr:
		fun = ast.Unparen(e.X)
	case *ast.IndexListExpr:
		fun = ast.Unparen(e.X)
	}
	var obj types.Object
	switch e := fun.(type) {
	case *ast.Ident:
		obj = info.Uses[e]
	case *ast.SelectorExpr:
		if sel, ok := info.Selections[e]; ok {
			if sel.Kind() == types.FieldVal {
				return nil // calling a func-typed field = a function value
			}
			obj = sel.Obj()
		} else {
			obj = info.Uses[e.Sel] // qualified identifier pkg.F
		}
	default:
		return nil // calling the result of an expression, a func literal, ...
	}
	fn, ok := obj.(*types.Func)
	if !ok {
		return nil // a variable of func type, a conversion, a builtin
	}
	return fn.Origin()
}

// symKey is "pkgpath\x00F" or "pkgpath\x00T.M"; "" for interface methods (not resolved).
func symKey(fn *types.Func) string {
	if fn.Pkg() == nil {
		return ""
	}
	recv := fn.Type().(*types.Signature).Recv()
	if recv == nil {
		return fn.Pkg().Path() + "\x00" + fn.Name()
	}
	t := types.Unalias(recv.Type())
	if ptr, ok := t.(*types.Pointer); ok {
		t = types.Unalias(ptr.Elem())
	}
	named, ok := t.(*types.Named)
	if !ok {
		return ""
	}
	if _, isIface := named.Underlying().(*types.Interface); isIface {
		return ""
	}
	return fn.Pkg().Path() + "\x00" + named.Origin().Obj().Name() + "." + fn.Name()
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "b3callsites: "+format+"\n", args...)
	os.Exit(2)
}
