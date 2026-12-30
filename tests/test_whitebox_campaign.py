import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "whitebox"))

import campaign  # noqa: E402
import seeds  # noqa: E402

MATCHED_METADATA = {
    "free5gc_commit": "core-sha",
    "amf_commit": "amf-sha",
    "nas_module": "github.com/free5gc/nas",
    "nas_version": "v1.3.0",
    "go_version": "go version test",
    "host_platform": "Linux-test",
    "host_cpu_count": 1,
    "harness_sha256": "harness-sha",
    "target_entry_point": "message.Parse(data, nil)",
    "requested_fuzz_seconds": 10,
    "parallel_workers": 1,
    "minimization_enabled": True,
    "fuzz_minimize_time_budget": "5s",
}


class CampaignTests(unittest.TestCase):
    def test_parse_native_fuzz_progress(self):
        log = (
            "fuzz: elapsed: 3s, execs: 1200 (400/sec), "
            "new interesting: 7 (total: 11)\n"
        )
        self.assertEqual(
            campaign.parse_progress(log),
            [
                {
                    "elapsed": "3s",
                    "execs": 1200,
                    "rate": 400.0,
                    "new_interesting": 7,
                    "corpus_total_reported": 11,
                }
            ],
        )

    def test_last_nonzero_rate_skips_terminal_zero_rate(self):
        progress = campaign.parse_progress(
            "fuzz: elapsed: 3s, execs: 1200 (400/sec), "
            "new interesting: 7 (total: 11)\n"
            "fuzz: elapsed: 3s, execs: 1200 (0/sec), "
            "new interesting: 7 (total: 11)\n"
        )
        self.assertEqual(campaign.last_nonzero_rate(progress), 400.0)

    def test_parse_go_elapsed_duration(self):
        self.assertEqual(campaign.parse_go_elapsed_seconds("1m2.5s"), 62.5)
        self.assertEqual(campaign.parse_go_elapsed_seconds("0s"), 0.0)
        self.assertIsNone(campaign.parse_go_elapsed_seconds("unknown"))

    def test_candidate_record_is_updated_from_individual_replay_result(self):
        with tempfile.TemporaryDirectory() as temp:
            run = Path(temp)
            (run / "corpus" / "FuzzNASSeeded").mkdir(parents=True)
            input_path = run / "corpus" / "FuzzNASSeeded" / "774c846851842d2a"
            input_path.write_bytes(b"corpus input")
            candidate_path = run / "candidate-774c846851842d2a.json"
            candidate_path.write_text(
                json.dumps(
                    {
                        "minimized_input_path": str(input_path.relative_to(run)),
                        "clean_replay": "not_run",
                        "control_replay": "not_run",
                    }
                ),
                encoding="utf-8",
            )
            replay_log = (
                "--- FAIL: FuzzNASSeeded/774c846851842d2a (0.00s)\n"
                "--- PASS: FuzzNASSeeded/b303025052753c0f (0.00s)\n"
            )
            campaign.update_candidate_replay_records(
                run,
                "FuzzNASSeeded",
                {"exit_code": 1},
                replay_log,
            )
            candidate = json.loads(candidate_path.read_text(encoding="utf-8"))
            self.assertEqual(candidate["clean_replay"], "reproduced_test_failure")
            self.assertEqual(candidate["control_replay"], "not_run")
            self.assertEqual(candidate["clean_replay_result"], "corpus-replay.json")
            self.assertNotIn("clean_replay_note", candidate)

    def test_analysis_refuses_missing_campaign_manifest(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, "Missing campaign.json"):
                campaign.analyze_runs([Path(temp)], Path(temp) / "summary.json")

    def test_analysis_uses_recorded_campaign_values_only(self):
        with tempfile.TemporaryDirectory() as temp:
            run = Path(temp) / "run"
            run.mkdir()
            manifest = {
                "run_dir": str(run),
                "status": "completed",
                "arm": "raw",
                "fuzz_target": "FuzzNASRaw",
                "free5gc_commit": "core-sha",
                "amf_commit": "amf-sha",
                "go_version": "go version test",
                "requested_fuzz_seconds": 10,
                "parallel_workers": 1,
                "exit_code": 0,
                "wall_seconds_including_build": 12.0,
                "average_execs_per_second": 100.0,
                "executions_last_reported": 1000,
                "saved_go_fuzz_cache_inputs": 5,
            }
            (run / "campaign.json").write_text(json.dumps(manifest), encoding="utf-8")
            output = Path(temp) / "summary.json"
            campaign.analyze_runs([run], output)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertIsNone(report["arms"]["raw"]["median_execs_per_second"])
            self.assertTrue(
                any("No AMF/service coverage" in note for note in report["limitations"])
            )

    def test_analysis_does_not_pool_failed_run_throughput(self):
        with tempfile.TemporaryDirectory() as temp:
            runs = []
            for name, exit_code, rate in (
                ("success", 0, 100.0),
                ("failure", 1, 900.0),
            ):
                run = Path(temp) / name
                run.mkdir()
                manifest = {
                    "run_dir": str(run),
                    "status": "completed" if exit_code == 0 else "failed",
                    "arm": "raw",
                    "fuzz_target": "FuzzNASRaw",
                    "exit_code": exit_code,
                    "wall_seconds_including_build": 12.0,
                    "average_execs_per_second": rate,
                    "executions_last_reported": 1000,
                    "saved_go_fuzz_cache_inputs": 5,
                    **MATCHED_METADATA
                }
                (run / "campaign.json").write_text(
                    json.dumps(manifest), encoding="utf-8"
                )
                runs.append(run)
            output = Path(temp) / "summary.json"
            campaign.analyze_runs(runs, output)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertIsNone(report["arms"]["raw"]["median_execs_per_second"])

    def test_patched_and_unpatched_runs_cannot_be_pooled_or_misreplayed(self):
        with tempfile.TemporaryDirectory() as temp:
            runs = []
            for name, patches in (("a", []), ("b", campaign.nas_patches())):
                run = Path(temp) / name
                run.mkdir()
                manifest = {
                    "run_dir": str(run),
                    "status": "completed",
                    "arm": "raw",
                    "fuzz_target": "FuzzNASRaw",
                    "exit_code": 0,
                    "wall_seconds_including_build": 12.0,
                    "nas_patches": patches,
                    **MATCHED_METADATA,
                }
                (run / "campaign.json").write_text(
                    json.dumps(manifest), encoding="utf-8"
                )
                runs.append(run)
            with self.assertRaisesRegex(ValueError, "nas_patches"):
                campaign.analyze_runs(runs, Path(temp) / "summary.json")
        changed = dict(campaign.nas_patches()[0], sha256="0" * 64)
        with self.assertRaisesRegex(ValueError, "no longer matches"):
            campaign.recorded_patches({"nas_patches": [changed]})

    def test_analysis_rejects_mismatched_comparison_budgets(self):
        with tempfile.TemporaryDirectory() as temp:
            runs = []
            for name, arm, seconds in (
                ("raw", "raw", 10),
                ("seeded", "valid-seeded", 30),
            ):
                run = Path(temp) / name
                run.mkdir()
                manifest = {
                    "run_dir": str(run),
                    "status": "completed",
                    "arm": arm,
                    "fuzz_target": campaign.ARMS[arm][0],
                    "exit_code": 0,
                    "wall_seconds_including_build": 12.0,
                    "average_execs_per_second": 100.0,
                    "executions_last_reported": 1000,
                    "saved_go_fuzz_cache_inputs": 5,
                    **MATCHED_METADATA,
                }
                manifest["requested_fuzz_seconds"] = seconds
                (run / "campaign.json").write_text(
                    json.dumps(manifest), encoding="utf-8"
                )
                runs.append(run)
            with self.assertRaisesRegex(ValueError, "not matched"):
                campaign.analyze_runs(runs, Path(temp) / "summary.json")


class SeedPipelineTests(unittest.TestCase):
    def test_mutator_is_deterministic_and_rejects_out_of_range(self):
        ops = [
            {"op": "set", "offset": 2, "hex": "41"},
            {"op": "flip", "offset": 0, "bit": 0},
            {"op": "insert", "offset": 3, "hex": "ffff"},
            {"op": "delete", "offset": 1, "length": 1},
        ]
        self.assertEqual(seeds.apply_ops(bytes.fromhex("7e0043"), ops).hex(), "7f41ffff")
        with self.assertRaises(ValueError):
            seeds.apply_ops(b"\x7e", [{"op": "set", "offset": 1, "hex": "00"}])

    def test_every_proposal_gets_a_record(self):
        sources = {"reg_complete": "7e0043"}
        append = {"op": "append", "hex": "00"}
        proposals = [
            {"source_seed": "reg_complete", "ops": [append]},
            {"source_seed": "reg_complete", "ops": [append]},
            {"source_seed": "missing", "ops": [append]},
            {"source_seed": "reg_complete", "ops": [{"op": "set", "offset": True}]},
            {"source_seed": "reg_complete", "ops": [{"op": "truncate", "length": 9}]},
        ]

        def fake_tool(requests):
            return [
                {
                    "ok": False,
                    "hex": request["hex"],
                    "error": "bad",
                    "roundtrip_equal": False,
                    "recovered_panic": False,
                }
                for request in requests
            ]

        records = seeds.build_records(proposals, "mutate", sources, set(), fake_tool)
        self.assertEqual(
            [(r["status"], r.get("stage")) for r in records],
            [
                ("accepted", None),
                ("duplicate", "dedup"),
                ("rejected", "schema"),
                ("rejected", "schema"),
                ("rejected", "mutate"),
            ],
        )
        self.assertFalse(records[0]["decoder_ok"])
        self.assertEqual(records[0]["input_mode"], "mutated-malformed")

    def test_encode_proposal_with_unknown_field_is_rejected(self):
        proposals = [{"message": "Status5GMM", "fields": {"cause": 1, "x": 2}}]
        records = seeds.build_records(proposals, "encode", {}, set(), lambda _: [])
        self.assertEqual(records[0]["status"], "rejected")
        self.assertIn("unknown fields ['x']", records[0]["error"])

    def test_cover_func_summary_lists_unexecuted_message_decoders_first(self):
        report = (
            "github.com/free5gc/nas/ie/a.go:5:\tUnmarshalBinary\t0.0%\n"
            "github.com/free5gc/nas/message/b.go:9:\tUnmarshalBinary\t0.0%\n"
            "github.com/free5gc/nas/message/c.go:9:\tMsgType\t100.0%\n"
            "total:\t\t(statements)\t2.5%\n"
        )
        total, functions, uncovered = campaign.summarize_cover_func(report)
        self.assertEqual((total, functions), (2.5, 3))
        self.assertEqual(
            uncovered,
            ["message/b.go:UnmarshalBinary", "ie/a.go:UnmarshalBinary"],
        )


class MemoryGuardTests(unittest.TestCase):
    def test_command_is_stopped_when_memory_runs_out(self):
        with tempfile.TemporaryDirectory() as temp:
            log = Path(temp) / "run.log"
            with mock.patch.object(campaign, "free_memory_kb", return_value=1):
                code, seconds = campaign.run_command(
                    ["sh", "-c", "sleep 30 & wait"], temp, None, log, poll_seconds=0.1
                )
            self.assertNotEqual(code, 0)
            self.assertLess(seconds, 10)
            self.assertIn("campaign.py: stopped", log.read_text(encoding="utf-8"))


class AmfWorkspaceTests(unittest.TestCase):
    def test_amf_arm_builds_in_a_copy_with_the_harness(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "free5gc"
            (root / "NFs" / "amf" / ".git").mkdir(parents=True)
            (root / "NFs" / "amf" / "internal").mkdir()
            (root / "config").mkdir()
            (root / "config" / "amfcfg.yaml").write_text("info: {}\n", encoding="utf-8")
            workspace = Path(temp) / "work"
            workspace.mkdir()
            package = campaign.prepare_target(workspace, "amf-session", [], root)
            self.assertEqual(package, workspace / "amf" / "internal" / "whitebox")
            self.assertEqual(
                sorted(p.name for p in package.iterdir()),
                ["amfcfg.yaml", "harness_test.go"],
            )
            self.assertFalse((workspace / "amf" / ".git").exists())
            self.assertFalse((root / "NFs" / "amf" / "internal" / "whitebox").exists())

    def test_ambient_environment_cannot_remove_the_stub_nssf(self):
        with mock.patch.dict("os.environ", {"WHITEBOX_AMF_NO_NSSF": "1"}):
            self.assertNotIn("WHITEBOX_AMF_NO_NSSF", campaign.go_env())


class PinningTests(unittest.TestCase):
    def test_pin_mismatches_name_only_what_differs(self):
        pins = json.loads((campaign.ROOT / "pins.json").read_text(encoding="utf-8"))
        self.assertEqual(campaign.pin_mismatches(dict(pins)), [])
        changed = campaign.pin_mismatches(dict(pins, amf_commit="other"))
        self.assertEqual(len(changed), 1)
        self.assertIn("amf_commit", changed[0])

    def test_go_is_found_when_missing_from_path(self):
        with mock.patch.dict("os.environ", {"PATH": "/nonexistent", "GOROOT": "/g"}):
            self.assertEqual(campaign.go_env()["PATH"], "/nonexistent:/g/bin")


if __name__ == "__main__":
    unittest.main()
