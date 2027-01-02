// State-machine facts that a plain call graph loses: github.com/free5gc/util/fsm
// dispatches every event through one SendEvent, so a points-to analysis connects
// every state handler with every other one. The facts here are read from the
// source, so that a consumer can follow one (state, event, message) at a time.
package main

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"path"
	"path/filepath"
	"sort"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/types/typeutil"
)

const (
	fsmPackage = "github.com/free5gc/util/fsm"
	sendEvent  = "(*" + fsmPackage + ".FSM).SendEvent"
)

// Transition is one entry of an fsm.Transitions literal.
type Transition struct {
	Event string `json:"event"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// Case is what one state callback does for one event and, inside a type switch,
// one message type. Message is empty for code that runs for any message.
type Case struct {
	State   string   `json:"state"`
	Handler string   `json:"handler"`
	Event   string   `json:"event"`
	Message string   `json:"message"`
	Calls   []string `json:"calls"`
	Sends   []string `json:"sends"`
	Site    string   `json:"site"`
}

// Send is a SendEvent call site. Event is empty if it is not a constant.
type Send struct {
	From  string `json:"from"`
	Event string `json:"event"`
	Site  string `json:"site"`
}

// Unresolved is a dynamic call site for which the analysis found no callee.
type Unresolved struct {
	From string `json:"from"`
	Kind string `json:"kind"` // interface or function-value
	Site string `json:"site"`
}

func constantString(info *types.Info, expr ast.Expr) (string, bool) {
	value := info.Types[expr].Value
	if value == nil || value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(value), true
}

// isFSMType reports whether t is the named type of the fsm package.
func isFSMType(t types.Type, name string) bool {
	named, ok := t.(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == fsmPackage &&
		named.Obj().Name() == name
}

type fsmFacts struct {
	transitions []Transition
	cases       []Case
}

// extractFSM reads the transition table, the callback table and the switches of
// the callbacks from every analyzed package.
func extractFSM(fset *token.FileSet, initial []*packages.Package) fsmFacts {
	facts := fsmFacts{}
	for _, pkg := range initial {
		info := pkg.TypesInfo
		states := map[*types.Func][]string{}
		for _, file := range pkg.Syntax {
			ast.Inspect(file, func(n ast.Node) bool {
				literal, ok := n.(*ast.CompositeLit)
				if !ok {
					return true
				}
				switch {
				case isFSMType(info.Types[literal].Type, "Transitions"):
					facts.transitions = append(facts.transitions, transitionsOf(info, literal)...)
				case isFSMType(info.Types[literal].Type, "Callbacks"):
					for _, element := range literal.Elts {
						pair, isPair := element.(*ast.KeyValueExpr)
						if !isPair {
							continue
						}
						state, isState := constantString(info, pair.Key)
						ident, isIdent := pair.Value.(*ast.Ident)
						if !isState || !isIdent {
							continue
						}
						if fn, isFunc := info.Uses[ident].(*types.Func); isFunc {
							states[fn] = append(states[fn], state)
						}
					}
				}
				return true
			})
		}
		for _, file := range pkg.Syntax {
			for _, declaration := range file.Decls {
				function, ok := declaration.(*ast.FuncDecl)
				if !ok || function.Body == nil {
					continue
				}
				fn, ok := info.Defs[function.Name].(*types.Func)
				if !ok {
					continue
				}
				for _, state := range states[fn] {
					walker := caseWalker{fset: fset, info: info, pkg: pkg.PkgPath,
						state: state, handler: fn.FullName()}
					facts.cases = append(facts.cases, walker.walk(function.Body)...)
				}
			}
		}
	}
	sort.SliceStable(facts.cases, func(i, j int) bool {
		a, b := facts.cases[i], facts.cases[j]
		return a.State+"\x00"+a.Event+"\x00"+a.Message < b.State+"\x00"+b.Event+"\x00"+b.Message
	})
	return facts
}

func transitionsOf(info *types.Info, literal *ast.CompositeLit) []Transition {
	var out []Transition
	for _, element := range literal.Elts {
		entry, ok := element.(*ast.CompositeLit)
		if !ok {
			continue
		}
		values := map[string]string{}
		for _, field := range entry.Elts {
			pair, isPair := field.(*ast.KeyValueExpr)
			if !isPair {
				continue
			}
			if key, isIdent := pair.Key.(*ast.Ident); isIdent {
				values[key.Name], _ = constantString(info, pair.Value)
			}
		}
		out = append(out, Transition{Event: values["Event"], From: values["From"], To: values["To"]})
	}
	return out
}

type caseWalker struct {
	fset                *token.FileSet
	info                *types.Info
	pkg, state, handler string
}

// walk returns the cases of every `switch event` in body.
func (w caseWalker) walk(body *ast.BlockStmt) []Case {
	var out []Case
	ast.Inspect(body, func(n ast.Node) bool {
		statement, ok := n.(*ast.SwitchStmt)
		if !ok || statement.Tag == nil || !isFSMType(w.info.Types[statement.Tag].Type, "EventType") {
			return true
		}
		clauses := statement.Body.List
		for i, raw := range clauses {
			clause := raw.(*ast.CaseClause)
			var statements []ast.Stmt
			// A fallthrough runs the next clause's body as well.
			for j := i; j < len(clauses); j++ {
				list := clauses[j].(*ast.CaseClause).Body
				statements = append(statements, list...)
				if len(list) == 0 {
					break
				}
				last, isBranch := list[len(list)-1].(*ast.BranchStmt)
				if !isBranch || last.Tok != token.FALLTHROUGH {
					break
				}
			}
			for _, expr := range clause.List {
				if event, isConstant := constantString(w.info, expr); isConstant {
					out = append(out, w.cases(event, clause.Pos(), statements)...)
				}
			}
		}
		return false
	})
	return out
}

// messageTypes names the types of one type-switch clause.
func (w caseWalker) messageTypes(clause *ast.CaseClause) []string {
	var names []string
	for _, expr := range clause.List {
		t := w.info.Types[expr].Type
		if pointer, ok := t.(*types.Pointer); ok {
			t = pointer.Elem()
		}
		if named, ok := t.(*types.Named); ok {
			names = append(names, named.Obj().Name())
		}
	}
	return names
}

func (w caseWalker) site(pos token.Pos) string {
	position := w.fset.Position(pos)
	return fmt.Sprintf("%s:%d", path.Join(w.pkg, filepath.Base(position.Filename)), position.Line)
}

func (w caseWalker) cases(event string, pos token.Pos, statements []ast.Stmt) []Case {
	common := &Case{State: w.state, Handler: w.handler, Event: event, Site: w.site(pos)}
	var messages []Case
	var collect func(into *Case, root ast.Node)
	collect = func(into *Case, root ast.Node) {
		ast.Inspect(root, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.TypeSwitchStmt:
				if into != common {
					return true
				}
				for _, raw := range node.Body.List {
					clause := raw.(*ast.CaseClause)
					for _, name := range w.messageTypes(clause) {
						entry := Case{State: w.state, Handler: w.handler, Event: event,
							Message: name, Site: w.site(clause.Pos())}
						for _, statement := range clause.Body {
							collect(&entry, statement)
						}
						messages = append(messages, entry)
					}
				}
				return false
			case *ast.CallExpr:
				fn, ok := typeutil.Callee(w.info, node).(*types.Func)
				if !ok {
					return true
				}
				if fn.FullName() == sendEvent && len(node.Args) > 1 {
					if sent, isConstant := constantString(w.info, node.Args[1]); isConstant {
						into.Sends = append(into.Sends, sent)
					}
					return true
				}
				into.Calls = append(into.Calls, fn.FullName())
			}
			return true
		})
	}
	for _, statement := range statements {
		collect(common, statement)
	}
	return append([]Case{*common}, messages...)
}

// sendOf reports the event of an SSA call to SendEvent.
func sendOf(call ssa.CallInstruction) (event string, ok bool) {
	callee := call.Common().StaticCallee()
	if callee == nil || callee.String() != sendEvent || len(call.Common().Args) < 3 {
		return "", false
	}
	if value, isConstant := call.Common().Args[2].(*ssa.Const); isConstant && value.Value != nil &&
		value.Value.Kind() == constant.String {
		event = constant.StringVal(value.Value)
	}
	return event, true
}
