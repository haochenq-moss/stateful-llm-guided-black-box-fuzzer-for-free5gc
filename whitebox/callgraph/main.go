// Command callgraph extracts a function-level call graph from one Go module.
// Only packages matched by the patterns have their bodies analyzed; calls into
// other packages are dropped, except generated free5GC OpenAPI client
// operations, which are listed as cross-process service calls.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/token"
	"go/types"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/callgraph/vta"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

const openAPIPrefix = "github.com/free5gc/openapi/"

// Node is a declared function or method; closures are merged into it.
type Node struct {
	ID   string `json:"id"`
	Pkg  string `json:"pkg"`
	File string `json:"file"` // import path plus file name, as in coverage output
	Line int    `json:"line"`
	Name string `json:"name"`
}

// Edge is a caller-to-callee relation. Kind is "static" only if every call
// site found for the pair names its callee directly.
type Edge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Kind  string `json:"kind"`
	Async bool   `json:"async"`
}

// ServiceCall is a call to a generated client operation of another NF.
type ServiceCall struct {
	From      string `json:"from"`
	NF        string `json:"nf"`
	Service   string `json:"service"`
	Operation string `json:"operation"`
	Site      string `json:"site"`
}

// Graph is the extractor output.
type Graph struct {
	Settings     map[string]string `json:"settings"`
	Nodes        []Node            `json:"nodes"`
	Edges        []Edge            `json:"edges"`
	ServiceCalls []ServiceCall     `json:"service_calls"`
	Transitions  []Transition      `json:"fsm_transitions"`
	Cases        []Case            `json:"fsm_cases"`
	Sends        []Send            `json:"fsm_sends"`
	Unresolved   []Unresolved      `json:"unresolved_calls"`
}

type extractor struct {
	fset     *token.FileSet
	analyzed map[string]bool
}

// declared maps a closure or generic instance to the function that declares it.
func declared(fn *ssa.Function) *ssa.Function {
	for fn.Parent() != nil {
		fn = fn.Parent()
	}
	if origin := fn.Origin(); origin != nil {
		return origin
	}
	return fn
}

func (e *extractor) node(fn *ssa.Function) (Node, bool) {
	fn = declared(fn)
	if fn.Pkg == nil || fn.Synthetic != "" || fn.Syntax() == nil {
		return Node{}, false
	}
	pkg := fn.Pkg.Pkg.Path()
	if !e.analyzed[pkg] {
		return Node{}, false
	}
	position := e.fset.Position(fn.Syntax().Pos())
	return Node{
		ID:   fn.String(),
		Pkg:  pkg,
		File: path.Join(pkg, filepath.Base(position.Filename)),
		Line: position.Line,
		Name: fn.Name(),
	}, true
}

// targets follows wrappers, thunks and package initializers to declared callees.
func (e *extractor) targets(graph *callgraph.Graph, fn *ssa.Function,
	seen map[*ssa.Function]bool,
) []Node {
	if found, ok := e.node(fn); ok {
		return []Node{found}
	}
	if seen[fn] || declared(fn).Synthetic == "" {
		return nil // outside the analyzed packages
	}
	seen[fn] = true
	var out []Node
	if node := graph.Nodes[fn]; node != nil {
		for _, edge := range node.Out {
			out = append(out, e.targets(graph, edge.Callee.Func, seen)...)
		}
	}
	return out
}

func serviceOperation(call ssa.CallInstruction) (nf, service, operation string, ok bool) {
	callee := call.Common().StaticCallee()
	if callee == nil || callee.Signature.Recv() == nil || callee.Object() == nil ||
		callee.Object().Pkg() == nil {
		return "", "", "", false
	}
	parts := strings.Split(strings.TrimPrefix(callee.Object().Pkg().Path(), openAPIPrefix), "/")
	if !strings.HasPrefix(callee.Object().Pkg().Path(), openAPIPrefix) || len(parts) != 2 {
		return "", "", "", false
	}
	receiver := callee.Signature.Recv().Type()
	if pointer, isPointer := receiver.(*types.Pointer); isPointer {
		receiver = pointer.Elem()
	}
	named, isNamed := receiver.(*types.Named)
	if !isNamed || !strings.HasSuffix(named.Obj().Name(), "Service") {
		return "", "", "", false
	}
	return parts[0], parts[1], callee.Name(), true
}

// Extract loads the module in dir and builds its graph with "cha" or "vta".
func Extract(dir, algorithm string, patterns []string) (*Graph, error) {
	config := &packages.Config{
		Dir: dir,
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles |
			packages.NeedImports | packages.NeedTypes | packages.NeedTypesSizes |
			packages.NeedSyntax | packages.NeedTypesInfo,
	}
	initial, err := packages.Load(config, patterns...)
	if err != nil {
		return nil, err
	}
	if len(initial) == 0 {
		return nil, fmt.Errorf("no packages match %v", patterns)
	}
	analyzed := map[string]bool{}
	for _, pkg := range initial {
		if len(pkg.Errors) > 0 {
			return nil, fmt.Errorf("%s: %v", pkg.PkgPath, pkg.Errors[0])
		}
		analyzed[pkg.PkgPath] = true
	}
	program, _ := ssautil.Packages(initial, ssa.InstantiateGenerics)
	program.Build()

	calls := cha.CallGraph(program)
	switch algorithm {
	case "cha":
	case "vta":
		calls = vta.CallGraph(ssautil.AllFunctions(program), calls)
	default:
		return nil, fmt.Errorf("unknown algorithm %q", algorithm)
	}

	e := &extractor{fset: program.Fset, analyzed: analyzed}
	nodes := map[string]Node{}
	edges := map[[2]string]*Edge{}
	services := map[ServiceCall]bool{}
	sends := map[Send]bool{}
	unresolved := map[Unresolved]bool{}
	for fn := range ssautil.AllFunctions(program) {
		from, ok := e.node(fn)
		if !ok {
			continue
		}
		nodes[from.ID] = from
		resolved := map[ssa.CallInstruction]bool{}
		if node := calls.Nodes[fn]; node != nil {
			for _, out := range node.Out {
				resolved[out.Site] = true
			}
		}
		site := func(pos token.Pos) string {
			position := e.fset.Position(pos)
			return fmt.Sprintf("%s:%d", path.Join(from.Pkg,
				filepath.Base(position.Filename)), position.Line)
		}
		for _, block := range fn.Blocks {
			for _, instruction := range block.Instrs {
				call, isCall := instruction.(ssa.CallInstruction)
				if !isCall {
					continue
				}
				if event, found := sendOf(call); found {
					sends[Send{From: from.ID, Event: event, Site: site(call.Pos())}] = true
				}
				common := call.Common()
				_, builtin := common.Value.(*ssa.Builtin)
				if common.StaticCallee() == nil && !builtin && !resolved[call] {
					kind := "function-value"
					if common.IsInvoke() {
						kind = "interface"
					}
					unresolved[Unresolved{From: from.ID, Kind: kind, Site: site(call.Pos())}] = true
				}
				if nf, service, operation, found := serviceOperation(call); found {
					position := e.fset.Position(call.Pos())
					services[ServiceCall{
						From: from.ID, NF: nf, Service: service, Operation: operation,
						Site: fmt.Sprintf("%s:%d", path.Join(from.Pkg,
							filepath.Base(position.Filename)), position.Line),
					}] = true
				}
			}
		}
		node := calls.Nodes[fn]
		if node == nil {
			continue
		}
		for _, out := range node.Out {
			kind, async := "dynamic", false
			if out.Site != nil {
				if out.Site.Common().StaticCallee() != nil {
					kind = "static"
				}
				_, async = out.Site.(*ssa.Go)
			}
			for _, to := range e.targets(calls, out.Callee.Func, map[*ssa.Function]bool{}) {
				nodes[to.ID] = to
				if to.ID == from.ID {
					continue
				}
				key := [2]string{from.ID, to.ID}
				if existing := edges[key]; existing == nil {
					edges[key] = &Edge{From: from.ID, To: to.ID, Kind: kind, Async: async}
				} else {
					if kind == "dynamic" {
						existing.Kind = kind
					}
					existing.Async = existing.Async || async
				}
			}
		}
	}

	graph := &Graph{Settings: map[string]string{
		"algorithm": algorithm,
		"patterns":  strings.Join(patterns, ","),
		"go":        runtime.Version(),
		"x_tools":   toolsVersion(),
		"tests":     "false",
	}}
	for _, node := range nodes {
		graph.Nodes = append(graph.Nodes, node)
	}
	for _, edge := range edges {
		graph.Edges = append(graph.Edges, *edge)
	}
	for call := range services {
		graph.ServiceCalls = append(graph.ServiceCalls, call)
	}
	facts := extractFSM(program.Fset, initial)
	graph.Transitions, graph.Cases = facts.transitions, facts.cases
	for send := range sends {
		graph.Sends = append(graph.Sends, send)
	}
	for call := range unresolved {
		graph.Unresolved = append(graph.Unresolved, call)
	}
	sort.Slice(graph.Sends, func(i, j int) bool {
		a, b := graph.Sends[i], graph.Sends[j]
		return a.From+a.Site+a.Event < b.From+b.Site+b.Event
	})
	sort.Slice(graph.Unresolved, func(i, j int) bool {
		a, b := graph.Unresolved[i], graph.Unresolved[j]
		return a.From+a.Site < b.From+b.Site
	})
	sort.Slice(graph.Nodes, func(i, j int) bool { return graph.Nodes[i].ID < graph.Nodes[j].ID })
	sort.Slice(graph.Edges, func(i, j int) bool {
		a, b := graph.Edges[i], graph.Edges[j]
		return a.From < b.From || a.From == b.From && a.To < b.To
	})
	sort.Slice(graph.ServiceCalls, func(i, j int) bool {
		a, b := graph.ServiceCalls[i], graph.ServiceCalls[j]
		return a.From+a.Site+a.Operation < b.From+b.Site+b.Operation
	})
	return graph, nil
}

func toolsVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, module := range info.Deps {
			if module.Path == "golang.org/x/tools" {
				return module.Version
			}
		}
	}
	return "unknown"
}

func main() {
	dir := flag.String("dir", ".", "module directory to analyze")
	algorithm := flag.String("algo", "vta", "cha or vta")
	flag.Parse()
	graph, err := Extract(*dir, *algorithm, flag.Args())
	if err == nil {
		err = json.NewEncoder(os.Stdout).Encode(graph)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "callgraph:", err)
		os.Exit(1)
	}
}
