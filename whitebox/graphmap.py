#!/usr/bin/env python3
"""Map each fuzz target to the AMF functions its messages can run.

A plain call graph cannot tell the targets apart: util/fsm dispatches every
event through SendEvent, so every GMM state handler reaches every other one.
Here SendEvent is cut out of the graph. A unit is one (GMM state, message type)
case read from the state handlers' source, and an event sent while it runs is
followed through the transition table.

A target's score sums, over the functions of the units it can reach,
decay^(messages needed to get there) * ln(units / units containing the
function). It is a scheduling heuristic, not a vulnerability score.
"""

import argparse
import json
import math
import sys
from collections import Counter
from pathlib import Path

import rank

ROOT = Path(__file__).resolve().parent
AMF = "github.com/free5gc/amf/internal/"
ENTRY = AMF + "nas.HandleNAS"
SEND_EVENT = "(*github.com/free5gc/util/fsm.FSM).SendEvent"
NAS_MESSAGE = "github.com/free5gc/nas/message."
MESSAGE_EVENT = "Gmm Message"
ENTRY_EVENT, EXIT_EVENT = "Entry event", "Exit event"
# The order a successful registration visits the states in.
REGISTRATION_PATH = (
    "Deregistered",
    "Authentication",
    "SecurityMode",
    "ContextSetup",
    "Registered",
)
DEFAULT_DECAY = 0.5


def short(name):
    return name.replace(AMF, "").replace("github.com/free5gc/", "")


def decoder(message):
    return "(*{}{}).UnmarshalBinary".format(NAS_MESSAGE, message)


class Model:
    """The AMF graph with the state machine made explicit."""

    def __init__(self, graph):
        self.nodes = {n["id"]: n for n in graph["nodes"]}
        self.callbacks = {c["handler"] for c in graph["fsm_cases"]}
        self.transitions = {
            (t["event"], t["from"]): t["to"] for t in graph["fsm_transitions"]
        }
        self.cases = {}
        for case in graph["fsm_cases"]:
            self.cases.setdefault((case["state"], case["event"]), []).append(case)
        self.adjacency = {n: set() for n in self.nodes}
        for edge in graph["edges"]:
            # The dispatcher and the state callbacks are replaced by the cases.
            if edge["from"] != SEND_EVENT and edge["to"] not in self.callbacks:
                if edge["from"] in self.adjacency and edge["to"] in self.adjacency:
                    self.adjacency[edge["from"]].add(edge["to"])
        self.sends = {}
        self.unknown_sends = []
        for send in graph["fsm_sends"]:
            if not send["event"]:
                self.unknown_sends.append(send)
            elif send["from"] not in self.callbacks:
                self.sends.setdefault(send["from"], set()).add(send["event"])
        self.unresolved = Counter(c["from"] for c in graph["unresolved_calls"])
        self.units = sorted(
            (state, case["message"])
            for (state, event), cases in self.cases.items()
            if event == MESSAGE_EVENT
            for case in cases
            if case["message"]
        )
        self.pipeline = self._pipeline()
        self.closures = {unit: self.closure(*unit) for unit in self.units}

    def _pipeline(self):
        """What runs for any message: decoding, security and dispatch."""
        # message.Parse can call every decoder, but one message runs only its own.
        decoders = {decoder(message) for _, message in self.units}
        found, queue = {ENTRY}, [ENTRY]
        for node in queue:
            for target in sorted(self.adjacency.get(node, ())):
                if target not in found and target not in decoders:
                    found.add(target)
                    queue.append(target)
        return found

    def closure(self, state, message):
        """Search over (function, state) for one message in one state.

        Each function gets the fewest state transitions before it runs: 0 for
        the message's own handler, 1 for the entry action it leads to, and so on.
        """
        hops, calls, next_states = {}, {}, {state}
        levels, seen, sent, send_depth = {0: []}, set(), set(), []

        def push(function, current, level, distance):
            if (function, current) not in seen and function in self.adjacency:
                seen.add((function, current))
                levels.setdefault(level, []).append((function, current, distance))

        def run_case(current, event, level, distance, only=None):
            for case in self.cases.get((current, event), ()):
                if only is not None and case["message"] not in ("", only):
                    continue
                for call in case["calls"] or ():
                    push(call, current, level, distance)
                for name in case["sends"] or ():
                    send(name, current, level, distance)

        def send(event, current, level, distance):
            send_depth.append(distance)
            target = self.transitions.get((event, current))
            if target is None or (event, current) in sent:
                return
            sent.add((event, current))
            run_case(current, event, level, distance)
            if target != current:
                next_states.add(target)
                run_case(current, EXIT_EVENT, level + 1, distance)
                # The message carried into the entry action is not known.
                run_case(target, ENTRY_EVENT, level + 1, distance)

        push(decoder(message), state, 0, 0)
        run_case(state, MESSAGE_EVENT, 0, 0, only=message)
        level = 0
        while level <= max(levels):
            queue = levels.get(level, [])
            for function, current, distance in queue:
                hops.setdefault(function, level)
                calls.setdefault(function, distance)
                for event in sorted(self.sends.get(function, ())):
                    send(event, current, level, distance)
                for target in sorted(self.adjacency[function]):
                    push(target, current, level, distance + 1)
            level += 1
        return {
            "functions": hops,
            "call_depth": calls,
            "next_states": next_states,
            "distance_to_transition": min(send_depth) if send_depth else None,
        }

    def state_distances(self, start):
        """Fewest messages needed to be in each state, beginning in start."""
        found, frontier = {start: 0}, [start]
        for state in frontier:
            for unit in self.units:
                if unit[0] != state:
                    continue
                for target in sorted(self.closures[unit]["next_states"]):
                    if target not in found:
                        found[target] = found[state] + 1
                        frontier.append(target)
        return found

    def relevance(self, start, decay):
        """Best decay^(messages + transitions) per function reachable from start."""
        distances = self.state_distances(start)
        best = {}
        for unit in self.units:
            if unit[0] in distances:
                for function, hops in self.closures[unit]["functions"].items():
                    weight = decay ** (distances[unit[0]] + hops)
                    best[function] = max(weight, best.get(function, 0.0))
        return best

    def specificity(self, decay):
        """ln(units / units containing the function), discounted like relevance."""
        count = Counter()
        for unit in self.units:
            for function, hops in self.closures[unit]["functions"].items():
                count[function] += decay**hops
        return {
            f: 0.0 if f in self.pipeline else max(0.0, math.log(len(self.units) / n))
            for f, n in count.items()
        }

    def direct(self, state):
        """Functions one message in state runs before any state transition."""
        return {
            f
            for unit in self.units
            if unit[0] == state
            for f, hops in self.closures[unit]["functions"].items()
            if hops == 0
        }


def features(model, families, decay=DEFAULT_DECAY):
    """Graph features and the normalized share of each target.

    families maps a target name to its start state.
    """
    idf = model.specificity(decay)
    direct, relevance = {}, {}
    for target, state in families.items():
        if not any(u[0] == state for u in model.units):
            raise ValueError("No message case in state {!r}".format(state))
        direct[target] = model.direct(state) - model.pipeline
        relevance[target] = model.relevance(state, decay)
    scores = {
        target: sum(weight * idf.get(f, 0.0) for f, weight in found.items())
        for target, found in relevance.items()
    }
    total = sum(scores.values())
    if not total:
        raise ValueError("The graph gives no target any specific function")
    callers = {}
    for source, targets in model.adjacency.items():
        for node in targets:
            callers.setdefault(node, set()).add(source)

    def edges(functions):
        return {
            (a, b) for a in functions for b in model.adjacency[a] if b in functions
        }

    result = {}
    for target, state in families.items():
        own = direct[target]
        others = set().union(*[direct[t] for t in families if t != target] or [set()])
        other_edges = set().union(
            *[edges(direct[t]) for t in families if t != target] or [set()]
        )
        units = [u for u in model.units if u[0] == state]
        distances = [
            model.closures[u]["distance_to_transition"]
            for u in units
            if model.closures[u]["distance_to_transition"] is not None
        ]
        neighbours = set()
        for function in own:
            neighbours |= callers.get(function, set()) | model.adjacency[function]
        result[target] = {
            "start_state": state,
            "messages": [m for _, m in units],
            "score": round(scores[target], 3),
            "share": scores[target] / total,
            "direct_functions": len(own),
            "reachable_functions": len(relevance[target]),
            "shared_functions": len(own & others),
            "target_only_functions": len(own - others),
            "relevant_nodes": sum(idf.get(f, 0) > 0 for f in own),
            "target_specific_edges": len(edges(own) - other_edges),
            "distance_to_transition": min(distances) if distances else None,
            "neighbourhood_functions": len(neighbours),
            "unresolved_dynamic_calls": sum(model.unresolved[f] for f in own),
        }
    return result


def family_units(family):
    """The (state, message) pairs a family's fixed prefix executes."""
    return list(zip(REGISTRATION_PATH, family["prefix_types"]))


def static_prediction(model, family):
    """All functions the prefix and the target's messages can reach.

    State callbacks are modelled as their cases, so the callbacks of every state
    the target can be in count as predicted.
    """
    found = set(model.pipeline)
    for unit in family_units(family):
        if unit in model.closures:
            found |= set(model.closures[unit]["functions"])
    states = set(model.state_distances(family["state"]))
    states |= set(REGISTRATION_PATH[: len(family["prefix_types"])])
    found |= {
        case["handler"]
        for (state, _), cases in model.cases.items()
        if state in states
        for case in cases
    }
    return found | set(model.relevance(family["state"], 1.0))


def runtime_report(model, families, executed, prefix_only):
    """Compare static predictions with the functions that actually ran.

    executed and prefix_only map a target to sets of (file, line) from corpus
    replay coverage and from running its fixed prefix alone.
    """
    locations = {(n["file"], n["line"]): key for key, n in model.nodes.items()}
    measured_packages = (AMF, NAS_MESSAGE[:-1], "github.com/free5gc/nas/ie")

    def measured(names):
        return {
            n
            for n in names
            if n in model.nodes
            and model.nodes[n]["pkg"].startswith(measured_packages)
            and not model.nodes[n]["name"].startswith("init")
        }

    def ratio(part, whole):
        return round(len(part) / len(whole), 4) if whole else None

    ran, predicted = {}, {}
    for target, family in families.items():
        ran[target] = measured({locations.get(x) for x in executed[target]})
        predicted[target] = measured(static_prediction(model, family))
    report = {}
    for target, family in families.items():
        before = measured({locations.get(x) for x in prefix_only[target]})
        fuzzed = ran[target] - before
        depth0 = measured(model.direct(family["state"]))
        others = set().union(*[ran[t] for t in families if t != target] or [set()])
        report[target] = {
            "static_functions": len(predicted[target]),
            "executed_functions": len(ran[target]),
            "executed_and_predicted": len(ran[target] & predicted[target]),
            "precision": ratio(ran[target] & predicted[target], predicted[target]),
            "recall": ratio(ran[target] & predicted[target], ran[target]),
            "executed_by_prefix": len(before),
            "executed_only_by_fuzzed_messages": len(fuzzed),
            "fuzzed_explained_by_first_handler": ratio(fuzzed & depth0, fuzzed),
            "executed_only_by_this_target": sorted(map(short, ran[target] - others)),
            "executed_but_not_predicted": sorted(
                map(short, ran[target] - predicted[target] - before)
            ),
            # Also run without any fuzzed message: harness setup and seed building.
            "not_predicted_run_by_prefix": sorted(
                map(short, (ran[target] - predicted[target]) & before)
            ),
        }
    shared = set.intersection(*ran.values()) if ran else set()
    return {
        "note": "Static reachability over-approximates: it ignores branch "
        "conditions, and unresolved dynamic calls are missing. It is not proof "
        "of runtime reachability. Functions, not lines, are compared, for AMF "
        "internal, nas/message and nas/ie.",
        "executed_by_every_target": len(shared),
        "targets": report,
    }


def overlap(model, families):
    """Pairwise Jaccard of the functions each target's first message runs."""
    sets = {
        target: model.direct(state) - model.pipeline
        for target, state in families.items()
    }
    names = list(families)
    return {
        "{}~{}".format(a, b): round(rank.jaccard(sets[a], sets[b]), 3)
        for i, a in enumerate(names)
        for b in names[i + 1 :]
    }


def load(graph_dir):
    graph = json.loads((Path(graph_dir) / "amf-vta.json").read_text(encoding="utf-8"))
    if "fsm_cases" not in graph:
        raise SystemExit("{} predates the state-machine extraction; re-run rank.py".format(graph_dir))
    return Model(graph), graph


def mapping_report(model, graph, families, decay=DEFAULT_DECAY):
    """Markdown with the evidence behind every target-to-function relation."""
    states = {name: f["state"] for name, f in families.items()}
    found = features(model, states, decay)
    services = {}
    for call in graph["service_calls"]:
        services.setdefault(call["from"], set()).add(
            "{nf}.{operation}".format(**call)
        )
    lines = [
        "# Target to call-graph mapping",
        "",
        "Generated by `graphmap.py` from `amf-vta.json` ({}). Every case below is "
        "read from the pinned AMF source; `site` is that case.".format(
            ", ".join("{}={}".format(k, v) for k, v in sorted(graph["settings"].items()) if k != "patterns")
        ),
        "",
        "NRF, AUSF, UDM, PCF, NSSF and SMF are loopback stubs in the harness: a "
        "service call listed here shows what the AMF asks for, and no real NF "
        "code runs.",
        "",
        "## Features (decay {})".format(decay),
        "",
    ]
    columns = (
        "start_state",
        "share",
        "direct_functions",
        "reachable_functions",
        "target_only_functions",
        "shared_functions",
        "target_specific_edges",
        "relevant_nodes",
        "distance_to_transition",
        "neighbourhood_functions",
        "unresolved_dynamic_calls",
    )
    lines.append("| target | " + " | ".join(columns) + " |")
    lines.append("|" + " --- |" * (len(columns) + 1))
    for target, values in found.items():
        cells = [
            "{:.3f}".format(values[c]) if c == "share" else str(values[c])
            for c in columns
        ]
        lines.append("| " + target + " | " + " | ".join(cells) + " |")
    lines += ["", "## Pairwise Jaccard of first-handler functions", ""]
    lines += ["- {}: {}".format(k, v) for k, v in overlap(model, states).items()]
    lines += ["", "## Evidence", ""]
    for target, family in families.items():
        state = family["state"]
        lines += [
            "### {}".format(target),
            "",
            "Harness: `whitebox/amf/trace_test.go`, prefix {} , start state `{}`.".format(
                family["prefix_types"] or "none", state
            ),
            "",
            "| message | site | direct calls | events sent | next states | SMF/NF operations reachable |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for case in model.cases.get((state, MESSAGE_EVENT), ()):
            if not case["message"]:
                continue
            closure = model.closures[(state, case["message"])]
            operations = set()
            for function in closure["functions"]:
                operations |= services.get(function, set())
            lines.append(
                "| {} | {} | {} | {} | {} | {} |".format(
                    case["message"],
                    short(case["site"]),
                    ", ".join(
                        short(c) for c in case["calls"] or () if "gmm" in c
                    ),
                    ", ".join(case["sends"] or ()),
                    ", ".join(sorted(closure["next_states"])),
                    ", ".join(sorted(operations)),
                )
            )
        lines.append("")
    lines += ["## Not resolved", ""]
    lines += [
        "- non-constant event at {}".format(short(s["site"])) for s in model.unknown_sends
    ]
    kinds = Counter(c["kind"] for c in graph["unresolved_calls"])
    lines.append(
        "- {} dynamic call sites without a callee in the AMF graph ({}); they "
        "contribute no edge.".format(sum(kinds.values()), dict(kinds))
    )
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--graph-dir", type=Path, required=True)
    parser.add_argument(
        "--families", type=Path, required=True,
        help="families.json written by experiment.py",
    )
    parser.add_argument("--decay", type=float, default=DEFAULT_DECAY)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    model, graph = load(args.graph_dir)
    families = json.loads(args.families.read_text(encoding="utf-8"))
    text = mapping_report(model, graph, families, args.decay)
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
