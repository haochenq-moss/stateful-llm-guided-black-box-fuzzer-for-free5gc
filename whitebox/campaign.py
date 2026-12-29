#!/usr/bin/env python3
"""Run bounded Go native fuzz campaigns against the pinned free5GC NAS parser."""

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent
FREE5GC_ROOT = ROOT.parents[1] / "free5gc"
MODULE_IMPORT = "example.org/free5gc-nas-whitebox"
NAS_MODULE = "github.com/free5gc/nas"
NAS_VERSION = "v1.3.0"
COVER_PACKAGES = "github.com/free5gc/nas/message,github.com/free5gc/nas/ie"
ARMS = {
    "raw": ("FuzzNASRaw", "One empty-byte seed; same message.Parse entry point."),
    "valid-seeded": (
        "FuzzNASSeeded",
        "Four verified valid NAS messages; same message.Parse entry point.",
    ),
    "llm-seeded": (
        "FuzzNASCorpus",
        "Only the supplied LLM generation corpus; same message.Parse entry point.",
    ),
}
PROGRESS_RE = re.compile(
    r"fuzz: elapsed: (?P<elapsed>[^,]+), execs: (?P<execs>\d+) "
    r"\((?P<rate>[\d.]+)/sec\), new interesting: (?P<new>\d+) "
    r"\(total: (?P<total>\d+)\)"
)
FUZZ_TEST_DURATION_RE = re.compile(
    r"^--- (?:PASS|FAIL): (?P<target>Fuzz[^ ]+) "
    r"\((?P<seconds>[\d.]+)s\)$",
    re.MULTILINE,
)
CORPUS_TEST_RESULT_RE = re.compile(
    r"^\s*--- (?P<status>PASS|FAIL): (?P<target>Fuzz[^/]+)/"
    r"(?P<input>[a-f0-9]+)(?: \(|$)",
    re.MULTILINE,
)
MATCHED_CONFIG_FIELDS = (
    "free5gc_commit",
    "amf_commit",
    "nas_module",
    "nas_version",
    "nas_patches",
    "go_version",
    "host_platform",
    "host_cpu_count",
    "harness_sha256",
    "target_entry_point",
    "requested_fuzz_seconds",
    "parallel_workers",
    "minimization_enabled",
    "fuzz_minimize_time_budget",
)


def go_env():
    env = os.environ.copy()
    env.update(GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local", GOWORK="off")
    return env


def go_version():
    return subprocess.run(
        ["go", "version"],
        cwd=str(ROOT),
        env=go_env(),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    ).stdout.strip()


def proc_value(path, key):
    try:
        with open(path, encoding="utf-8") as source:
            for line in source:
                name, _, value = line.partition(":")
                if name.strip() == key:
                    return value.strip()
    except OSError:
        pass
    return None


def load_seed_set(seed_dirs):
    """Collect accepted corpus files and their provenance from generation dirs."""
    files, generations = {}, []
    for seed_dir in seed_dirs:
        seed_dir = seed_dir.resolve()
        info_path = seed_dir / "generation.json"
        if not info_path.is_file():
            raise ValueError("Missing generation.json in {}".format(seed_dir))
        info = json.loads(info_path.read_text(encoding="utf-8"))
        entries = sorted(p for p in (seed_dir / "corpus").iterdir() if p.is_file())
        files.update({entry.name: entry for entry in entries})
        generation = {
            key: info.get(key)
            for key in (
                "kind",
                "mode",
                "provider",
                "model",
                "response_model",
                "model_digest",
                "temperature",
                "prompt_version",
                "prompt_sha256",
                "rag_enabled",
                "latency_sec",
            )
        }
        generation["coverage_feedback"] = bool(info.get("coverage_feedback"))
        generation["generation_dir"] = str(seed_dir)
        generation["corpus_files"] = [entry.name for entry in entries]
        generations.append(generation)
    if not files:
        raise ValueError("The supplied generation directories contain no seeds")
    digest = hashlib.sha256("\n".join(sorted(files)).encode("ascii")).hexdigest()
    labels = sorted(
        {
            "{}/{}:{}:rag={}:coverage={}".format(
                g["provider"],
                g["model"],
                g["mode"],
                "on" if g["rag_enabled"] else "off",
                "on" if g["coverage_feedback"] else "off",
            )
            for g in generations
        }
    )
    return files, {
        "input_count": len(files),
        "sha256": digest,
        "group": "llm-seeded[{}]:{}".format(";".join(labels), digest[:8]),
        "generations": generations,
    }


def git_revision(path):
    result = subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    return result.stdout.strip() if result.returncode == 0 else None


def parse_progress(log_text):
    rows = []
    for line in log_text.splitlines():
        match = PROGRESS_RE.search(line)
        if match:
            row = match.groupdict()
            row["execs"] = int(row["execs"])
            row["rate"] = float(row["rate"])
            row["new_interesting"] = int(row.pop("new"))
            row["corpus_total_reported"] = int(row.pop("total"))
            rows.append(row)
    return rows


def last_nonzero_rate(progress):
    return next(
        (row["rate"] for row in reversed(progress) if row["rate"] > 0),
        None,
    )


def parse_go_elapsed_seconds(value):
    factors = {"h": 3600, "m": 60, "s": 1}
    parts = re.findall(r"([\d.]+)([hms])", value)
    if not parts or "".join(number + unit for number, unit in parts) != value:
        return None
    return sum(float(number) * factors[unit] for number, unit in parts)


def parse_fuzz_test_duration(log_text, target):
    for match in FUZZ_TEST_DURATION_RE.finditer(log_text):
        if match.group("target") == target:
            return float(match.group("seconds"))
    return None


def parse_corpus_test_results(log_text, target):
    return {
        match.group("input"): (
            "reproduced_test_failure"
            if match.group("status") == "FAIL"
            else "passed"
        )
        for match in CORPUS_TEST_RESULT_RE.finditer(log_text)
        if match.group("target") == target
    }


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def run_command(command, cwd, env, log_path):
    start = time.monotonic()
    with log_path.open("w", encoding="utf-8") as log:
        completed = subprocess.run(
            command,
            cwd=str(cwd),
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
            check=False,
        )
    return completed.returncode, time.monotonic() - start


def collect_fuzz_corpus(fuzz_cache_dir, target, destination):
    source = fuzz_cache_dir / target
    destination.mkdir(parents=True, exist_ok=True)
    copied = 0
    total_bytes = 0
    if source.is_dir():
        for item in sorted(source.iterdir()):
            if not item.is_file():
                continue
            shutil.copy2(str(item), str(destination / item.name))
            copied += 1
            total_bytes += item.stat().st_size
    return copied, total_bytes


def copy_failure_corpus(worktree, target, destination):
    source = worktree / "testdata" / "fuzz" / target
    destination.mkdir(parents=True, exist_ok=True)
    copied = []
    if source.is_dir():
        for item in sorted(source.iterdir()):
            if not item.is_file():
                continue
            target_path = destination / item.name
            shutil.copy2(str(item), str(target_path))
            copied.append(target_path)
    return copied


def build_finding_records(run_dir, corpus_files, log_text, manifest):
    if manifest["exit_code"] == 0:
        return []
    records = []
    for corpus_file in corpus_files:
        input_hash = sha256_file(corpus_file)
        record = {
            "schema_version": 1,
            "testcase_sha256": input_hash,
            "minimized_input_path": str(corpus_file.relative_to(run_dir)),
            "free5gc_commit": manifest["free5gc_commit"],
            "amf_commit": manifest["amf_commit"],
            "nas_module": manifest["nas_module"],
            "nas_version": manifest["nas_version"],
            "go_version": manifest["go_version"],
            "fuzz_target": manifest["fuzz_target"],
            "arm": manifest["arm"],
            "requested_fuzz_seconds": manifest["requested_fuzz_seconds"],
            "parallel_workers": manifest["parallel_workers"],
            "run_manifest": "campaign.json",
            "failure_log": "go-fuzz.log",
            "failure_log_sha256": manifest["log_sha256"],
            "failure_excerpt": log_text[-12000:],
            "affected_location": None,
            "observed_failure": None,
            "security_impact": "unknown",
            "triage_status": "untriaged",
            "root_cause_notes": None,
            "clean_replay": "not_run",
            "control_replay": "not_run",
            "downstream_nf_interaction": [],
            "cwe": None,
            "classification_note": (
                "A failing Go fuzz run is a candidate for triage, not a confirmed "
                "crash or vulnerability. Fill classifications only after review."
            ),
        }
        name = "candidate-{}.json".format(input_hash[:16])
        (run_dir / name).write_text(
            json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        records.append(name)
    return records


def update_candidate_replay_records(run_dir, target, replay_result, log_text):
    outcomes = parse_corpus_test_results(log_text, target)
    for candidate_path in sorted(run_dir.glob("candidate-*.json")):
        candidate = json.loads(candidate_path.read_text(encoding="utf-8"))
        input_name = Path(candidate["minimized_input_path"]).name
        outcome = outcomes.get(input_name, "not_found_in_replay_output")
        candidate["clean_replay"] = outcome
        candidate["clean_replay_result"] = "corpus-replay.json"
        candidate["clean_replay_test_name"] = "{}/{}".format(target, input_name)
        candidate["clean_replay_log"] = "corpus-replay.log"
        if replay_result["exit_code"] != 0 and outcome == "not_found_in_replay_output":
            candidate["clean_replay_note"] = (
                "The corpus replay failed, but this candidate had no matching "
                "individual test result in the log; inspect the replay log."
            )
        else:
            candidate.pop("clean_replay_note", None)
        candidate_path.write_text(
            json.dumps(candidate, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )


def nas_patches():
    return [
        {"name": path.name, "sha256": sha256_file(path)}
        for path in sorted((ROOT / "patches").glob("*.patch"))
    ]


def recorded_patches(manifest):
    """The patches a run used; refuse to reproduce it with changed files."""
    patches = manifest.get("nas_patches") or []
    if any(patch not in nas_patches() for patch in patches):
        raise ValueError("whitebox/patches no longer matches the recorded run")
    return patches


def prepare_workspace(workspace, patches):
    """Copy the harness; optionally swap in a patched copy of the NAS module."""
    for name in ("decoder_test.go", "go.mod", "go.sum"):
        shutil.copy2(str(ROOT / name), str(workspace / name))
    if not patches:
        return

    def go(*arguments):
        return subprocess.run(
            ["go", *arguments],
            cwd=str(workspace),
            env=go_env(),
            text=True,
            stdout=subprocess.PIPE,
            check=True,
        ).stdout.strip()

    source = Path(go("list", "-m", "-f", "{{.Dir}}", NAS_MODULE))
    patched = workspace / "nas-patched"
    # Module cache entries are read-only, so copy contents without permissions.
    for item in source.rglob("*"):
        if item.is_file():
            target = patched / item.relative_to(source)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(str(item), str(target))
    for patch in patches:
        subprocess.run(
            [
                "patch",
                "-p1",
                "--forward",
                "--fuzz=0",
                "--no-backup-if-mismatch",
                "-i",
                str(ROOT / "patches" / patch["name"]),
            ],
            cwd=str(patched),
            stdout=subprocess.PIPE,
            check=True,
        )
    go("mod", "edit", "-replace={}=./nas-patched".format(NAS_MODULE))


def test_patched():
    with tempfile.TemporaryDirectory(prefix="nas-patched-test-") as temp:
        workspace = Path(temp)
        prepare_workspace(workspace, nas_patches())
        shutil.copy2(str(ROOT / "patched_test.go"), str(workspace))
        return subprocess.run(
            ["go", "test", "-tags=naspatched", "-run=^Test", "-count=1", "-v", "."],
            cwd=str(workspace),
            env=go_env(),
            check=False,
        ).returncode


def run_campaign(args):
    target, arm_description = ARMS[args.arm]
    seed_files, seed_set = {}, None
    if args.arm == "llm-seeded":
        seed_files, seed_set = load_seed_set(args.seed_dir)
    duration = "{}s".format(args.seconds)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = args.output_dir.resolve() / "{}_{}_{}".format(
        timestamp, args.arm, os.getpid()
    )
    run_dir.mkdir(parents=True, exist_ok=False)

    fuzz_cache_dir = run_dir / ".fuzz-cache" / MODULE_IMPORT
    worktree = run_dir / ".worktree"
    worktree.mkdir()
    patches = nas_patches() if args.patched else []
    prepare_workspace(worktree, patches)
    if seed_files:
        seed_target = worktree / "testdata" / "fuzz" / target
        seed_target.mkdir(parents=True)
        for name, source in seed_files.items():
            shutil.copy2(str(source), str(seed_target / name))
    env = go_env()

    command = [
        "go",
        "test",
        "-run=^$",
        "-fuzz=^{}$".format(target),
        "-fuzztime={}".format(duration),
        "-fuzzminimizetime={}".format("0s" if args.no_minimize else "5s"),
        "-parallel={}".format(args.parallel),
        "-v",
        "-args",
        "-test.fuzzcachedir={}".format(fuzz_cache_dir),
    ]
    started_at = datetime.now(timezone.utc).isoformat()
    exit_code, wall_seconds = run_command(
        command, worktree, env, run_dir / "go-fuzz.log"
    )
    log_text = (run_dir / "go-fuzz.log").read_text(encoding="utf-8", errors="replace")
    progress = parse_progress(log_text)
    fuzz_target_duration = parse_fuzz_test_duration(log_text, target)
    fuzz_elapsed = (
        parse_go_elapsed_seconds(progress[-1]["elapsed"]) if progress else None
    )

    saved_corpus = run_dir / "corpus" / target
    cache_corpus_count, cache_corpus_bytes = collect_fuzz_corpus(
        fuzz_cache_dir, target, saved_corpus
    )
    failure_files = [
        path
        for path in copy_failure_corpus(worktree, target, saved_corpus)
        # A supplied seed is a candidate only if Go named it in a failure.
        if path.name not in seed_files
        or (exit_code != 0 and "{}/{}".format(target, path.name) in log_text)
    ]
    corpus_paths = sorted(p for p in saved_corpus.iterdir() if p.is_file())
    corpus_count = len(corpus_paths)
    corpus_bytes = sum(p.stat().st_size for p in corpus_paths)
    shutil.rmtree(str(worktree))
    # This corpus cache is created solely for this run.
    if (run_dir / ".fuzz-cache").exists():
        shutil.rmtree(str(run_dir / ".fuzz-cache"))

    free5gc_root = args.free5gc_root.resolve()
    amf_root = free5gc_root / "NFs" / "amf"

    manifest = {
        "schema_version": 1,
        "run_dir": str(run_dir),
        "status": "completed" if exit_code == 0 else "failed",
        "arm": args.arm,
        "arm_description": arm_description,
        "fuzz_target": target,
        "target_entry_point": "github.com/free5gc/nas/message.Parse(data, nil)",
        "target_scope": (
            "In-process NAS message decoder only; no AMF handler, NGAP transport, "
            "security-context validation, or downstream NF processing."
        ),
        "nas_module": NAS_MODULE,
        "nas_version": NAS_VERSION,
        "nas_patches": patches,
        "free5gc_commit": git_revision(free5gc_root),
        "amf_commit": git_revision(amf_root),
        "go_version": go_version(),
        "host_platform": platform.platform(),
        "host_cpu_model": proc_value("/proc/cpuinfo", "model name"),
        "host_memory_total": proc_value("/proc/meminfo", "MemTotal"),
        "host_cpu_count": os.cpu_count(),
        "harness_sha256": sha256_file(ROOT / "decoder_test.go"),
        "fuzzer_rng_seed": (
            "Go testing.F does not expose a seed flag; seed corpus and source "
            "hash are recorded instead."
        ),
        "seed_corpus_description": arm_description,
        "seed_set": seed_set,
        "group": seed_set["group"] if seed_set else args.arm,
        "started_at_utc": started_at,
        "requested_fuzz_seconds": args.seconds,
        "parallel_workers": args.parallel,
        "minimization_enabled": not args.no_minimize,
        "fuzz_minimize_time_budget": "0s" if args.no_minimize else "5s",
        "command": command,
        "exit_code": exit_code,
        "wall_seconds_including_build": round(wall_seconds, 3),
        "fuzz_target_test_duration_seconds": fuzz_target_duration,
        "fuzz_elapsed_last_reported_seconds": fuzz_elapsed,
        "requested_fuzz_budget_completed": exit_code == 0,
        "average_execs_per_second": (
            round(progress[-1]["execs"] / fuzz_elapsed, 3)
            if exit_code == 0 and progress and fuzz_elapsed
            else None
        ),
        "go_fuzz_progress": progress,
        "executions_last_reported": progress[-1]["execs"] if progress else None,
        "last_nonzero_execs_per_second_reported": last_nonzero_rate(progress),
        "go_reported_new_interesting_last_interval": (
            progress[-1]["new_interesting"] if progress else None
        ),
        "go_reported_corpus_total": (
            progress[-1]["corpus_total_reported"] if progress else None
        ),
        "saved_go_fuzz_cache_inputs": cache_corpus_count,
        "saved_corpus_inputs": corpus_count,
        "saved_go_fuzz_cache_bytes": cache_corpus_bytes,
        "saved_corpus_bytes": corpus_bytes,
        "saved_corpus_files": [
            {
                "path": str(Path("corpus") / target / item.name),
                "sha256": sha256_file(item),
                "size_bytes": item.stat().st_size,
            }
            for item in corpus_paths
        ],
        "go_fuzz_cache_inputs_copied": cache_corpus_count,
        "go_fuzz_cache_bytes_copied": cache_corpus_bytes,
        "coverage": {
            "type": "native Go fuzz coverage feedback",
            "statement_percentage": None,
            "note": (
                "The run does not collect a whole-service or statement coverage "
                "percentage. Go's reported interesting inputs are not a branch count."
            ),
        },
        "log_path": "go-fuzz.log",
        "log_sha256": sha256_file(run_dir / "go-fuzz.log"),
        "corpus_path": str(Path("corpus") / target),
        "replay_command": (
            "python3 whitebox/campaign.py replay {}".format(run_dir)
        ),
    }
    (run_dir / "campaign.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    candidate_records = build_finding_records(
        run_dir, failure_files, log_text, manifest
    )
    if candidate_records:
        manifest["candidate_records"] = candidate_records
        (run_dir / "campaign.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    print(json.dumps({"run_dir": str(run_dir), "manifest": manifest}, indent=2))
    return exit_code


def replay_corpus(run_dir, force_patched=False):
    run_dir = run_dir.resolve()
    manifest_path = run_dir / "campaign.json"
    if not manifest_path.is_file():
        raise ValueError("Missing campaign.json in {}".format(run_dir))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    target = manifest.get("fuzz_target")
    if target not in {value[0] for value in ARMS.values()}:
        raise ValueError("Unknown or missing fuzz target in campaign manifest")
    corpus_dir = run_dir / "corpus" / target
    if not corpus_dir.is_dir() or not any(corpus_dir.iterdir()):
        raise ValueError("No Go fuzz-cache corpus was saved for this run")
    patches = recorded_patches(manifest)
    # Checking an older run against newer fixes must not overwrite its evidence.
    check_fix = force_patched and patches != nas_patches()
    if check_fix:
        patches = nas_patches()
    stem = "corpus-replay-patched" if check_fix else "corpus-replay"

    with tempfile.TemporaryDirectory(prefix="nas-fuzz-replay-") as temp:
        replay_root = Path(temp)
        prepare_workspace(replay_root, patches)
        target_corpus = replay_root / "testdata" / "fuzz" / target
        target_corpus.mkdir(parents=True)
        for item in corpus_dir.iterdir():
            if item.is_file():
                shutil.copy2(str(item), str(target_corpus / item.name))

        env = go_env()
        command = ["go", "test", "-run=^{}$".format(target), "-count=1", "-v"]
        log_path = run_dir / (stem + ".log")
        code, wall_seconds = run_command(command, replay_root, env, log_path)

    replay_result = {
        "status": "passed" if code == 0 else "failed",
        "command": command,
        "exit_code": code,
        "ordinary_test_mode": True,
        "fuzz_mutation_enabled": False,
        "replayed_corpus_inputs": sum(1 for p in corpus_dir.iterdir() if p.is_file()),
        "wall_seconds": round(wall_seconds, 3),
        "log_path": stem + ".log",
        "log_sha256": sha256_file(log_path),
        "nas_patches": patches,
    }
    (run_dir / (stem + ".json")).write_text(
        json.dumps(replay_result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    if not check_fix:
        update_candidate_replay_records(
            run_dir,
            target,
            replay_result,
            log_path.read_text(encoding="utf-8", errors="replace"),
        )
    print(json.dumps(replay_result, indent=2))
    return code


def summarize_cover_func(text):
    """Parse `go tool cover -func` output into a total and unexecuted functions."""
    total, uncovered, functions = None, [], 0
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3 or not parts[-1].endswith("%"):
            continue
        percent = float(parts[-1][:-1])
        if parts[0] == "total:":
            total = percent
            continue
        functions += 1
        if percent == 0:
            source = parts[0].split(":")[0]
            package_file = "/".join(source.split("/")[-2:])
            uncovered.append("{}:{}".format(package_file, parts[1]))
    # Message decoders first: they are the most useful hint for seed generation.
    uncovered.sort(
        key=lambda item: (
            not item.startswith("message/"),
            "Unmarshal" not in item,
            item,
        )
    )
    return total, functions, uncovered


def measure_coverage(run_dir):
    run_dir = run_dir.resolve()
    manifest = json.loads((run_dir / "campaign.json").read_text(encoding="utf-8"))
    target = manifest.get("fuzz_target")
    if target not in {value[0] for value in ARMS.values()}:
        raise ValueError("Unknown or missing fuzz target in campaign manifest")
    with tempfile.TemporaryDirectory(prefix="nas-fuzz-cover-") as temp:
        work = Path(temp)
        prepare_workspace(work, recorded_patches(manifest))
        shutil.copytree(
            str(run_dir / "corpus" / target), str(work / "testdata" / "fuzz" / target)
        )
        command = [
            "go",
            "test",
            "-run=^{}$".format(target),
            "-count=1",
            "-coverpkg={}".format(COVER_PACKAGES),
            "-coverprofile=cover.out",
        ]
        log_path = run_dir / "coverage.log"
        code, _ = run_command(command, work, go_env(), log_path)
        if not (work / "cover.out").is_file():
            raise ValueError("No coverage profile; see {}".format(log_path))
        report = subprocess.run(
            ["go", "tool", "cover", "-func=cover.out"],
            cwd=str(work),
            env=go_env(),
            text=True,
            stdout=subprocess.PIPE,
            check=True,
        ).stdout
    total, functions, uncovered = summarize_cover_func(report)
    result = {
        "label": "corpus-replay statement coverage (not fuzz-engine edge feedback)",
        "fuzz_target": target,
        "packages": COVER_PACKAGES,
        "group": manifest.get("group"),
        "nas_patches": manifest.get("nas_patches") or [],
        "replay_exit_code": code,
        "statement_percent": total,
        "functions_total": functions,
        "functions_uncovered": len(uncovered),
        "uncovered_functions": uncovered,
    }
    (run_dir / "coverage.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(
        json.dumps({k: v for k, v in result.items() if k != "uncovered_functions"})
    )
    return code


def analyze_runs(paths, output_path):
    manifests = []
    seen_run_dirs = set()
    for path in paths:
        resolved_path = path.resolve()
        if resolved_path in seen_run_dirs:
            raise ValueError("Duplicate campaign run supplied: {}".format(resolved_path))
        seen_run_dirs.add(resolved_path)
        manifest_path = resolved_path / "campaign.json"
        if not manifest_path.is_file():
            raise ValueError("Missing campaign.json: {}".format(manifest_path))
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        required = (
            "status",
            "arm",
            "fuzz_target",
            "free5gc_commit",
            "amf_commit",
            "go_version",
            "requested_fuzz_seconds",
            "parallel_workers",
            "exit_code",
            "wall_seconds_including_build",
        )
        if any(key not in manifest for key in required):
            raise ValueError("Incomplete campaign data: {}".format(manifest_path))
        if manifest.get("arm") not in ARMS:
            raise ValueError("Unknown campaign arm: {}".format(manifest_path))
        if manifest.get("fuzz_target") != ARMS[manifest["arm"]][0]:
            raise ValueError("Fuzz target does not match arm: {}".format(manifest_path))
        manifest.setdefault("nas_patches", [])
        manifests.append(manifest)

    matched_configuration = None
    if len(manifests) > 1:
        missing_fields = sorted(
            {
                field
                for item in manifests
                for field in MATCHED_CONFIG_FIELDS
                if field not in item
            }
        )
        if missing_fields:
            raise ValueError(
                "Campaigns lack matched-configuration metadata: {}".format(
                    ", ".join(missing_fields)
                )
            )
        reference = manifests[0]
        mismatches = {
            field: [item[field] for item in manifests]
            for field in MATCHED_CONFIG_FIELDS
            if any(item[field] != reference[field] for item in manifests[1:])
        }
        if mismatches:
            raise ValueError(
                "Campaign runs are not matched; analyze only comparable runs. "
                "Mismatched fields: {}".format(json.dumps(mismatches, sort_keys=True))
            )
        matched_configuration = {
            field: reference[field] for field in MATCHED_CONFIG_FIELDS
        }

    by_arm = {}
    for arm in sorted({item.get("group", item["arm"]) for item in manifests}):
        runs = [item for item in manifests if item.get("group", item["arm"]) == arm]
        rates = [
            item["average_execs_per_second"]
            for item in runs
            if item["exit_code"] == 0 and item.get("average_execs_per_second") is not None
        ]
        by_arm[arm] = {
            "run_count": len(runs),
            "successful_runs": sum(item["exit_code"] == 0 for item in runs),
            "independence_verified": False,
            "median_execs_per_second": (
                statistics.median(rates) if len(rates) >= 2 else None
            ),
            "runs": [
                {
                    "run_dir": item["run_dir"],
                    "fuzz_target": item["fuzz_target"],
                    "exit_code": item["exit_code"],
                    "executions_last_reported": item["executions_last_reported"],
                    "fuzz_target_test_duration_seconds": item.get(
                        "fuzz_target_test_duration_seconds"
                    ),
                    "fuzz_elapsed_last_reported_seconds": item.get(
                        "fuzz_elapsed_last_reported_seconds"
                    ),
                    "average_execs_per_second": item.get("average_execs_per_second"),
                    "saved_go_fuzz_cache_inputs": item[
                        "saved_go_fuzz_cache_inputs"
                    ],
                }
                for item in runs
            ],
        }

    report = {
        "analysis_scope": "actual Go fuzz campaign manifests only",
        "comparison_status": (
            "matched_configuration"
            if matched_configuration is not None
            else "single_arm_or_single_run_no_cross-run_comparison"
        ),
        "matched_configuration": matched_configuration,
        "run_count": len(manifests),
        "arms": by_arm,
        "limitations": [
            "No significance tests are run; independent-run counts may be small.",
            "The analyzer counts supplied run manifests but does not establish statistical independence.",
            "Recorded host metadata does not prove identical physical hardware.",
            "Per-arm throughput medians require at least two successful runs; failed runs are not pooled.",
            "Native fuzz interesting inputs are not equivalent to unique code branches.",
            "No AMF/service coverage or downstream-NF reachability is inferred.",
            "Only metrics recorded in the supplied campaign manifests are summarized.",
        ],
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps({"analysis_path": str(output_path), "run_count": len(manifests)}))
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        description="White-box free5GC NAS decoder fuzz campaigns (local Go target only)"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run = subparsers.add_parser("run", help="run one bounded native Go fuzz arm")
    run.add_argument("--arm", choices=sorted(ARMS), required=True)
    run.add_argument(
        "--seed-dir",
        type=Path,
        action="append",
        default=[],
        help="seeds.py generation directory (required for llm-seeded; repeatable)",
    )
    run.add_argument(
        "--patched",
        action="store_true",
        help="apply patches/*.patch to a temporary copy of the NAS module",
    )
    run.add_argument("--seconds", type=int, default=30)
    run.add_argument("--parallel", type=int, default=1)
    run.add_argument(
        "--no-minimize",
        action="store_true",
        help="Disable Go's failing-input minimization for this ablation.",
    )
    run.add_argument(
        "--free5gc-root",
        type=Path,
        default=FREE5GC_ROOT,
        help="local free5GC checkout used only to record revision metadata",
    )
    run.add_argument(
        "--output-dir", type=Path, default=ROOT / "results" / "go-fuzz"
    )

    replay = subparsers.add_parser(
        "replay", help="replay saved corpus as ordinary Go seed tests"
    )
    replay.add_argument("run_dir", type=Path)
    replay.add_argument(
        "--patched",
        action="store_true",
        help="check a run's corpus against all of patches/ (kept separately)",
    )
    subparsers.add_parser("test-patched", help="run Go tests against patches/")

    coverage = subparsers.add_parser(
        "coverage", help="statement coverage of the NAS library for a saved corpus"
    )
    coverage.add_argument("run_dir", type=Path)

    analyze = subparsers.add_parser(
        "analyze", help="summarize actual campaign manifests without inventing metrics"
    )
    analyze.add_argument("run_dirs", nargs="+", type=Path)
    analyze.add_argument("--output", type=Path, required=True)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.command == "run":
        if args.seconds < 1:
            raise SystemExit("--seconds must be at least 1")
        if args.parallel < 1:
            raise SystemExit("--parallel must be at least 1")
        if not args.free5gc_root.is_dir():
            raise SystemExit("free5GC checkout not found: {}".format(args.free5gc_root))
        if (args.arm == "llm-seeded") != bool(args.seed_dir):
            raise SystemExit("--seed-dir is required for llm-seeded and only for it")
        return run_campaign(args)
    if args.command == "replay":
        return replay_corpus(args.run_dir, args.patched)
    if args.command == "test-patched":
        return test_patched()
    if args.command == "coverage":
        return measure_coverage(args.run_dir)
    return analyze_runs(args.run_dirs, args.output.resolve())


if __name__ == "__main__":
    sys.exit(main())
