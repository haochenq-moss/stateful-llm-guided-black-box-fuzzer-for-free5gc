import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "whitebox"))

import graphmap  # noqa: E402

SEND = graphmap.SEND_EVENT


def graph():
    """Two states whose handlers reach each other through SendEvent."""
    decoders = [graphmap.decoder(m) for m in ("RegReq", "AuthRsp")]
    names = [graphmap.ENTRY, "parse", SEND, "idle", "auth"] + decoders
    names += ["handleReg", "regHelper", "handleAuth", "authHelper", "onEnterAuth"]
    edges = [
        (graphmap.ENTRY, "parse"),
        (graphmap.ENTRY, SEND),
        ("parse", decoders[0]),
        ("parse", decoders[1]),
        (SEND, "idle"),
        (SEND, "auth"),
        ("idle", SEND),
        ("auth", SEND),
        ("handleReg", "regHelper"),
        ("handleReg", SEND),
        ("handleAuth", "authHelper"),
    ]

    def case(state, handler, event, message, calls=(), sends=()):
        return {
            "state": state,
            "handler": handler,
            "event": event,
            "message": message,
            "calls": list(calls),
            "sends": list(sends),
            "site": "sm.go:1",
        }

    return {
        "nodes": [
            {"id": n, "pkg": "p", "file": n, "line": 1, "name": n} for n in names
        ],
        "edges": [{"from": a, "to": b} for a, b in edges],
        "fsm_transitions": [{"event": "Start", "from": "Idle", "to": "Auth"}],
        "fsm_cases": [
            case("Idle", "idle", "Gmm Message", "RegReq", ["handleReg"], ["Start"]),
            case("Auth", "auth", "Entry event", "", ["onEnterAuth"]),
            case("Auth", "auth", "Gmm Message", "AuthRsp", ["handleAuth"]),
        ],
        "fsm_sends": [{"from": "idle", "event": "Start", "site": "sm.go:2"}],
        "unresolved_calls": [],
        "service_calls": [],
        "settings": {},
    }


class GraphMapTests(unittest.TestCase):
    def test_states_are_followed_by_event_not_through_the_dispatcher(self):
        model = graphmap.Model(graph())
        registration = model.closures[("Idle", "RegReq")]
        # handleAuth is reachable only through SendEvent in the plain graph.
        self.assertNotIn("handleAuth", registration["functions"])
        self.assertEqual(registration["functions"]["regHelper"], 0)
        self.assertEqual(registration["functions"]["onEnterAuth"], 1)
        self.assertEqual(registration["next_states"], {"Idle", "Auth"})
        self.assertNotIn(graphmap.decoder("AuthRsp"), registration["functions"])

    def test_targets_get_different_functions_and_shares(self):
        model = graphmap.Model(graph())
        found = graphmap.features(model, {"R": "Idle", "A": "Auth"})
        self.assertEqual(model.direct("Auth") - model.pipeline,
                         {"handleAuth", "authHelper", graphmap.decoder("AuthRsp")})
        self.assertEqual(found["A"]["target_only_functions"], 3)
        self.assertNotEqual(found["R"]["share"], found["A"]["share"])
        self.assertAlmostEqual(sum(f["share"] for f in found.values()), 1.0)
        # Registration reaches the Auth unit one message later, at a discount.
        self.assertEqual(model.state_distances("Idle"), {"Idle": 0, "Auth": 1})
        self.assertEqual(model.relevance("Idle", 0.5)["handleAuth"], 0.5)

    def test_runtime_report_compares_functions_and_subtracts_the_prefix(self):
        model = graphmap.Model(graph())
        for node in model.nodes.values():
            node["pkg"] = graphmap.AMF + "gmm"
        families = {"A": {"state": "Auth", "prefix_types": ["RegReq"]}}
        # the prefix state name is the first step of the registration path
        model.closures[("Deregistered", "RegReq")] = model.closures[("Idle", "RegReq")]
        ran = {("handleAuth", 1), ("handleReg", 1), ("parse", 1)}
        report = graphmap.runtime_report(
            model, families, {"A": ran}, {"A": {("handleReg", 1), ("parse", 1)}}
        )["targets"]["A"]
        self.assertEqual(report["recall"], 1.0)
        self.assertEqual(report["executed_only_by_fuzzed_messages"], 1)
        self.assertEqual(report["fuzzed_explained_by_first_handler"], 1.0)
        self.assertLess(report["precision"], 1.0)


if __name__ == "__main__":
    unittest.main()
