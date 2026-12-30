import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "whitebox"))

import rank  # noqa: E402
import schedule  # noqa: E402

# a -> b -> c, a -> d -> c, c -> e
DIAMOND = {"a": ["b", "d"], "b": ["c"], "c": ["e"], "d": ["c"], "e": []}


class CentralityTests(unittest.TestCase):
    def test_measures_on_a_known_graph(self):
        self.assertEqual(
            rank.degree(DIAMOND), {"a": 2, "b": 2, "c": 3, "d": 2, "e": 1}
        )
        # b and d split a->c and a->e; c carries every path into e.
        self.assertEqual(
            rank.betweenness(DIAMOND),
            {"a": 0.0, "b": 1.0, "c": 3.0, "d": 1.0, "e": 0.0},
        )
        scores = rank.pagerank(DIAMOND)
        self.assertAlmostEqual(sum(scores.values()), 1.0)
        self.assertEqual(rank.top(scores, 2), ["e", "c"])


class ServiceGraphTests(unittest.TestCase):
    def test_processes_connect_only_through_service_edges(self):
        def graph(ids, edges, calls=()):
            return {
                "nodes": [{"id": i} for i in ids],
                "edges": [
                    {"from": a, "to": b, "kind": "static", "async": False}
                    for a, b in edges
                ],
                "service_calls": list(calls),
            }

        call = {"from": "send", "nf": "smf", "service": "S", "operation": "Do"}
        graphs = {
            "amf": graph(["send", "shared"], [("send", "shared")], [call]),
            "smf": graph(["handle", "shared", "other"], [("shared", "other")]),
        }
        nodes, adjacency, _ = rank.combine(
            graphs, {"smf/S.Do": {"handler": "handle"}}
        )
        self.assertEqual(
            rank.reachable(adjacency, ["amf:send"]),
            {"amf:send", "amf:shared", "op:smf/S.Do", "smf:handle"},
        )
        with self.assertRaisesRegex(ValueError, "unknown handler"):
            rank.combine(graphs, {"smf/S.Do": {"handler": "missing"}})

    def test_cover_func_keeps_only_executed_functions(self):
        report = (
            "example.org/p/a.go:5:\tRan\t40.0%\n"
            "example.org/p/a.go:9:\tSkipped\t0.0%\n"
            "total:\t(statements)\t20.0%\n"
        )
        self.assertEqual(rank.parse_cover_func(report), {("example.org/p/a.go", 5)})


class SchedulerTests(unittest.TestCase):
    def test_shared_code_counts_once_and_only_amf_callees_are_near(self):
        adjacency = {
            "amf:a": ["amf:shared", "op:smf/S.Do"],
            "amf:b": ["amf:shared"],
            "amf:shared": [],
            "amf:far": [],
            "op:smf/S.Do": ["smf:h"],
            "smf:h": [],
        }
        near = {
            "one": schedule.neighbourhood({"amf:a"}, adjacency),
            "two": schedule.neighbourhood({"amf:b"}, adjacency),
        }
        self.assertEqual(near["one"], {"amf:a", "amf:shared"})
        centrality = {"amf:a": 3.0, "amf:b": 1.0, "amf:shared": 4.0}
        self.assertEqual(
            schedule.target_scores(near, centrality), {"one": 5.0, "two": 3.0}
        )

    def test_allocation_spends_the_budget_and_keeps_a_floor(self):
        seconds = schedule.allocate({"a": 9.0, "b": 1.0, "c": 0.0}, 100, 0.25)
        self.assertEqual(sum(seconds.values()), 100)
        self.assertEqual(seconds["c"], 8)
        self.assertGreater(seconds["a"], seconds["b"])
        uniform = schedule.allocate(dict.fromkeys("abc", 0), 100, 0.25)
        self.assertEqual(sorted(uniform.values()), [33, 33, 34])
        with self.assertRaisesRegex(ValueError, "too small"):
            schedule.allocate(dict.fromkeys("abc", 0), 2, 0.25)

    def test_schedule_with_a_failed_slot_is_not_pooled(self):
        def slot(code, locations):
            return {"exit_code": code, "executions": 5, "executed_locations": locations}

        summary = schedule.summarize(
            [
                {"policy": "graph", "slots": [slot(0, ["x", "y"]), slot(0, ["y"])]},
                {"policy": "graph", "slots": [slot(1, ["x", "y", "z"])]},
            ]
        )["graph"]
        self.assertEqual(summary["union_functions"], [2])
        self.assertEqual(
            (summary["incomplete_schedules"], summary["failed_slots"]), (1, 1)
        )


if __name__ == "__main__":
    unittest.main()
