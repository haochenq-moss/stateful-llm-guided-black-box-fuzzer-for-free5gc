package main

import (
	"os"
	"path/filepath"
	"testing"
)

const fixture = `package main

type handler interface{ handle() }
type impl struct{}

func (impl) handle()  {}
func (impl) method()  {}
func direct()     {}
func inClosure()  {}
func background() {}
func fromTable()  {}
func uncalled()   {}

var table = map[int]func(){1: fromTable}

func dispatch(h handler, key int) {
	direct()
	h.handle()
	func() { inClosure() }()
	go background()
	table[key]()
	m := impl{}.method
	m()
}

func main() { dispatch(impl{}, 1) }
`

func TestExtractResolvesIndirectCalls(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"go.mod": "module fixture\n\ngo 1.22\n", "main.go": fixture,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	graph, err := Extract(dir, "vta", []string{"./..."})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Edge{}
	for _, edge := range graph.Edges {
		if edge.From == "fixture.dispatch" {
			got[edge.To] = edge
		}
	}
	for to, want := range map[string]struct {
		kind  string
		async bool
	}{
		"fixture.direct":        {"static", false},
		"(fixture.impl).handle": {"dynamic", false},
		"fixture.inClosure":     {"static", false},
		"fixture.background":    {"static", true},
		"fixture.fromTable":     {"dynamic", false},
		"(fixture.impl).method": {"static", false}, // the method value is known locally
	} {
		edge, found := got[to]
		if !found || edge.Kind != want.kind || edge.Async != want.async {
			t.Errorf("edge to %s = %+v (found %v), want %+v", to, edge, found, want)
		}
	}
	if _, found := got["fixture.uncalled"]; found {
		t.Error("an uncalled function must not get an edge")
	}
}
