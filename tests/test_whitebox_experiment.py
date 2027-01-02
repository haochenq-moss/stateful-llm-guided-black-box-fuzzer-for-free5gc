import json
import random
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "whitebox"))

import experiment  # noqa: E402

SHARES = {"a": 0.6, "b": 0.3, "c": 0.1}
STATES = dict.fromkeys(SHARES, "Registered")
CONFIG = json.loads(
    (Path(experiment.__file__).parent / "scheduler.json").read_text(encoding="utf-8")
)
UNIFORM = {"policy": "uniform"}
SCORE = {"policy": "score", "factors": ["novelty", "lifecycle", "exploration"]}


def schedule(arm, result=lambda target: {}, windows=30):
    rng = random.Random(1)
    history = []
    for _ in range(windows):
        target, _ = experiment.choose(arm, history, SHARES, STATES, CONFIG, rng)
        window = {"target": target, "new_transitions": 0, "lifecycle": []}
        window.update(result(target))
        history.append(window)
    return [w["target"] for w in history]


class SchedulerTests(unittest.TestCase):
    def test_every_arm_warms_up_all_targets_and_prunes_none(self):
        for name, arm in CONFIG["arms"].items():
            chosen = schedule(arm)
            self.assertEqual(chosen[:3], ["a", "b", "c"], name)
            if arm["policy"] != "random":
                self.assertEqual(set(chosen), {"a", "b", "c"}, name)

    def test_uniform_ignores_feedback(self):
        chosen = schedule(UNIFORM, lambda t: {"new_transitions": 9 if t == "c" else 0})
        self.assertEqual([chosen.count(t) for t in "abc"], [10, 10, 10])

    def test_each_feedback_signal_moves_time_to_its_target(self):
        novelty = schedule(SCORE, lambda t: {"new_transitions": 5 if t == "c" else 0})
        self.assertGreater(novelty.count("c"), 15)
        # c never completes a lifecycle stage; a and b complete all of theirs.
        stages = list(experiment.EXPECTED_LIFECYCLE["Registered"])
        lifecycle = schedule(SCORE, lambda t: {"lifecycle": [] if t == "c" else stages})
        self.assertGreater(lifecycle.count("c"), lifecycle.count("a"))
        coverage = schedule(
            dict(SCORE, factors=["coverage", "exploration"]),
            lambda t: {"new_blocks": 40 if t == "b" else 0},
        )
        self.assertGreater(coverage.count("b"), 15)

    def test_a_window_without_a_progress_line_counts_as_nothing(self):
        chosen = schedule(SCORE, lambda t: {"new_interesting": None, "new_blocks": None})
        self.assertEqual(set(chosen), {"a", "b", "c"})

    def test_graph_share_breaks_ties_when_enabled(self):
        plain = schedule(SCORE)
        self.assertEqual([plain.count(t) for t in "abc"], [10, 10, 10])
        graph = schedule(dict(SCORE, graph=True))
        self.assertGreater(graph.count("a"), graph.count("b"))
        self.assertGreater(graph.count("b"), graph.count("c"))


class CheckpointTests(unittest.TestCase):
    def test_a_partial_last_record_from_a_crash_is_ignored(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "decisions.jsonl"
            path.write_text('{"window": 0}\n{"window": 1}\n{"wind', encoding="utf-8")
            self.assertEqual(
                [r["window"] for r in experiment.read_jsonl(path)], [0, 1]
            )

    def test_stop_file_and_low_disk_pause_the_run(self):
        with tempfile.TemporaryDirectory() as temp:
            settings = {"min_free_disk_mb": 0, "max_hours": 0}
            experiment.check_limits(Path(temp), settings, 0)
            with self.assertRaisesRegex(experiment.Paused, "disk"):
                experiment.check_limits(
                    Path(temp), dict(settings, min_free_disk_mb=10**12), 0
                )
            (Path(temp) / "STOP").touch()
            with self.assertRaisesRegex(experiment.Paused, "STOP"):
                experiment.check_limits(Path(temp), settings, 0)


class MinimizeTests(unittest.TestCase):
    def test_corpus_replay_time_is_read_or_extrapolated_from_the_go_log(self):
        line = "fuzz: elapsed: {}, gathering baseline coverage: {}/69 completed"
        done = "\n".join([line.format("3s", 9), line.format("1m3s", 69)])
        self.assertEqual(experiment.baseline_seconds(done), 63)
        self.assertEqual(experiment.baseline_seconds(line.format("15s", 23)), 45)
        self.assertEqual(experiment.baseline_seconds("PASS"), 0)
    def test_trace_is_reduced_by_step_then_by_byte(self):
        trace = experiment.encode_trace([b"aaaa", b"xxBxx", b"cccc"])

        def fails(data):
            return any(b"B" in m for m in experiment.decode_trace(data))

        smaller, used = experiment.minimize_input(trace, True, fails, 100)
        self.assertEqual(experiment.decode_trace(smaller), [b"B"])
        self.assertLessEqual(used, 100)
        single, _ = experiment.minimize_input(b"xxBxx", False, lambda d: b"B" in d, 50)
        self.assertEqual(single, b"B")

    def test_signature_ignores_numbers_but_not_the_kind_of_failure(self):
        first = experiment.failure_signature("panic: index out of range [5]\n")
        self.assertEqual(
            first, experiment.failure_signature("panic: index out of range [9]\n")
        )
        self.assertNotEqual(first, experiment.failure_signature("hang: HandleNAS"))


class AnalysisTests(unittest.TestCase):
    def test_profile_excludes_the_harness(self):
        blocks = experiment.parse_profile(
            "mode: set\n"
            "x/amf/internal/gmm/a.go:1.1,2.2 3 1\n"
            "x/amf/internal/gmm/a.go:3.1,4.2 1 0\n"
            "x/amf/internal/whitebox/h_test.go:1.1,2.2 50 1\n"
        )
        self.assertEqual(experiment.statement_percent(blocks), 75.0)

    def test_runs_with_different_budgets_are_not_pooled(self):
        with tempfile.TemporaryDirectory() as temp:
            runs = []
            for budget in (60, 120):
                run = Path(temp) / str(budget)
                run.mkdir()
                (run / "experiment.json").write_text(
                    json.dumps({"budget_seconds": budget, "arms": []}),
                    encoding="utf-8",
                )
                runs.append(run)
            with self.assertRaisesRegex(ValueError, "budget_seconds"):
                experiment.analyze(runs)


if __name__ == "__main__":
    unittest.main()
