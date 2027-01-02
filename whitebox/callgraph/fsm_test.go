package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

const fsmStub = `package fsm

type (
	EventType string
	StateType string
)

type Transition struct {
	Event    EventType
	From, To StateType
}

type (
	Transitions []Transition
	Callback    func(EventType)
	Callbacks   map[StateType]Callback
	FSM         struct{ callbacks Callbacks }
)

const EntryEvent EventType = "Entry event"

func (f *FSM) SendEvent(state StateType, event EventType, n int) { f.callbacks[state](event) }
`

const fsmFixture = `package main

import "github.com/free5gc/util/fsm"

const (
	Message fsm.EventType = "Message"
	Go      fsm.EventType = "Go"
	Idle    fsm.StateType = "Idle"
	Busy    fsm.StateType = "Busy"
)

type Request struct{}
type Reply struct{}

var machine = &fsm.FSM{}
var table = fsm.Transitions{{Event: Go, From: Idle, To: Busy}}
var callbacks = fsm.Callbacks{Idle: idle}
var payload any

func common()  {}
func entered() {}
func restart() {}
func request() { machine.SendEvent(Idle, Go, 0) }
func reply()   {}

func idle(event fsm.EventType) {
	switch event {
	case fsm.EntryEvent:
		entered()
		fallthrough
	case Go:
		restart()
	case Message:
		common()
		switch payload.(type) {
		case *Request:
			request()
		case *Reply:
			reply()
			machine.SendEvent(Idle, Go, 0)
		}
	}
}

func dynamic(f func()) { f() }

func main() {
	machine.SendEvent(Idle, fsm.EventType(os.Args[0]), 0)
	idle(Message)
	dynamic(nil)
}
`

func TestExtractReadsStateMachine(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"go.mod": "module fixture\n\ngo 1.22\n\nrequire github.com/free5gc/util v0.0.0\n\n" +
			"replace github.com/free5gc/util => ./util\n",
		"main.go":         "package main\n\nimport \"os\"\n" + fsmFixture[len("package main\n"):],
		"util/go.mod":     "module github.com/free5gc/util\n\ngo 1.22\n",
		"util/fsm/fsm.go": fsmStub,
	} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	graph, err := Extract(dir, "vta", []string{".", "github.com/free5gc/util/fsm"})
	if err != nil {
		t.Fatal(err)
	}

	if want := []Transition{{Event: "Go", From: "Idle", To: "Busy"}}; !reflect.DeepEqual(
		graph.Transitions, want) {
		t.Errorf("transitions %+v, want %+v", graph.Transitions, want)
	}
	cases := map[string]Case{}
	for _, c := range graph.Cases {
		cases[c.State+"/"+c.Event+"/"+c.Message] = c
	}
	for key, want := range map[string][2][]string{
		"Idle/Entry event/":    {{"fixture.entered", "fixture.restart"}, nil},
		"Idle/Go/":             {{"fixture.restart"}, nil},
		"Idle/Message/":        {{"fixture.common"}, nil},
		"Idle/Message/Request": {{"fixture.request"}, nil},
		"Idle/Message/Reply":   {{"fixture.reply"}, {"Go"}},
	} {
		got, found := cases[key]
		if !found || !reflect.DeepEqual(got.Calls, want[0]) || !reflect.DeepEqual(got.Sends, want[1]) {
			t.Errorf("case %s = %+v (found %v), want %v", key, got, found, want)
		}
	}
	sends := map[string]string{}
	for _, send := range graph.Sends {
		sends[send.From] = send.Event
	}
	if want := map[string]string{"fixture.request": "Go", "fixture.idle": "Go", "fixture.main": ""}; !reflect.DeepEqual(sends, want) {
		t.Errorf("sends %v, want %v", sends, want)
	}
	unresolved := map[string]bool{}
	for _, call := range graph.Unresolved {
		unresolved[call.From] = true
	}
	if !unresolved["fixture.dynamic"] {
		t.Errorf("a call of a nil-only function value must be unresolved: %+v", graph.Unresolved)
	}
}
