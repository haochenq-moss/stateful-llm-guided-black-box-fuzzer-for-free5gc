#!/usr/bin/env python3
"""Compare outer campaign schedulers over the stateful AMF NAS fuzz targets.

Each arm gets the same time budget, cut into fixed windows. The outer scheduler
only chooses which Go fuzz target (seed family) runs in the next window; inside
a window Go's own coverage-guided mutation and corpus selection are unchanged.
LLM generation and validation time is taken out of the LLM arms' budget.

Everything is written as it happens, and `resume` continues an interrupted
experiment at its next window without repeating finished ones.
"""

import argparse
import fcntl
import hashlib
import json
import math
import os
import platform
import random
import re
import shutil
import signal
import socket
import statistics
import sys
import tempfile
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import campaign
import graphmap
import llm
import llm_seeds
import rank
import seeds
from llm_seeds import decode_trace, encode_trace

ROOT = Path(__file__).resolve().parent
CONFIG = ROOT / "scheduler.json"
ARM_NAMES = ("B0", "B1", "B2", "B3", "B4", "Full", "random")
DEFAULT_ARMS = [name for name in ARM_NAMES if name != "random"]
# Lifecycle stages a UE that starts in each state can complete next; see
# milestones() in amf/trace_test.go.
EXPECTED_LIFECYCLE = {
    "Deregistered": ("registration_requested", "authentication_started"),
    "Authentication": ("authentication_succeeded", "authentication_failed"),
    "SecurityMode": ("security_mode_completed", "security_mode_failed"),
    "ContextSetup": ("registration_completed",),
    "Registered": (
        "pdu_establishment_forwarded",
        "pdu_modification_forwarded",
        "pdu_release_forwarded",
        "deregistration",
    ),
}
OBSERVED = ("gmm", "pdu", "lifecycle", "paths")
COVERAGE_METHOD = (
    "corpus-replay statement coverage: the target's seeds and saved Go corpus "
    "replayed as ordinary tests after each window; AMF internal, nas/message and "
    "nas/ie, harness excluded. It includes the fixed prefix. It is not "
    "fuzz-engine edge feedback, and Go has no branch coverage."
)
MATCHED = (
    "budget_seconds",
    "window_seconds",
    "minimize_seconds",
    "shrink_replays",
    "seed_count",
    "free5gc_commit",
    "amf_commit",
    "nas_version",
    "go_version",
    "harness_sha256",
    "amf_config_sha256",
    "scheduler_sha256",
    "llm",
    "host_platform",
    "host_cpu_count",
)
PAUSED = 75  # exit status: stopped between windows, `resume` continues


class Interrupted(BaseException):
    """SIGTERM or SIGINT; derives from BaseException so nothing swallows it."""


class Paused(Exception):
    """A limit or a STOP file; the run can be resumed."""


def write_json(path, value):
    llm.write_atomic(Path(path), json.dumps(value, indent=2) + "\n")


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def read_jsonl(path):
    """Complete records only: a crash may leave a partial last line."""
    records = []
    if Path(path).is_file():
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            try:
                records.append(json.loads(line))
            except ValueError:
                break
    return records


def write_jsonl(path, records):
    llm.write_atomic(Path(path), "".join(json.dumps(r) + "\n" for r in records))


def now():
    return datetime.now(timezone.utc).isoformat()


def recent_mean(history, target, key, count):
    # Go prints no counts for a window too short to report progress.
    values = [w.get(key) or 0 for w in history if w["target"] == target]
    return statistics.mean(values[-count:]) if values else 0.0


def choose(arm, history, shares, states, config, rng):
    """Pick the next window's target and say why.

    history holds per finished window the target, new_transitions, new_blocks,
    new_interesting and the lifecycle stages observed. shares are the graph
    priorities, summing to 1; their order breaks ties. Every target gets one
    window first, so no target is ever pruned.
    """
    targets = list(shares)
    done = Counter(window["target"] for window in history)
    for target in targets:
        if not done[target]:
            return target, {"rule": "warm-up"}
    if arm["policy"] == "uniform":
        return min(targets, key=lambda t: done[t]), {"rule": "round-robin"}
    if arm["policy"] == "random":
        return rng.choice(targets), {"rule": "random"}
    recent = config["recent_windows"]
    keys = {
        "novelty": "new_transitions",
        "coverage": "new_blocks",
        "productivity": "new_interesting",
    }
    largest = {
        factor: max([w.get(key) or 0 for w in history] + [1])
        for factor, key in keys.items()
    }
    scores, parts = {}, {}
    for target in targets:
        seen = {
            stage
            for w in history
            if w["target"] == target
            for stage in w.get("lifecycle", ())
        }
        expected = EXPECTED_LIFECYCLE[states[target]]
        values = {
            factor: recent_mean(history, target, key, recent) / largest[factor]
            for factor, key in keys.items()
        }
        values["lifecycle"] = len(set(expected) - seen) / len(expected)
        # Windows are equal, so this is also the share of time already spent.
        values["exploration"] = math.sqrt(math.log(len(history)) / done[target])
        total = sum(config["weights"][f] * values[f] for f in arm["factors"])
        weight = 1.0
        if arm.get("graph"):
            weight = (shares[target] * len(targets)) ** config["graph_exponent"]
        scores[target] = total * weight
        parts[target] = dict(
            {f: round(values[f], 4) for f in arm["factors"]},
            graph_weight=round(weight, 4),
            score=round(scores[target], 4),
        )
    return max(targets, key=scores.get), {"rule": "score", "scores": parts}


def parse_profile(text):
    """Blocks of a Go cover profile, without the harness's own files."""
    blocks = {}
    for line in text.splitlines()[1:]:
        location, statements, count = line.rsplit(" ", 2)
        if "/internal/whitebox/" in location:
            continue
        covered = blocks.get(location, (0, False))[1] or int(count) > 0
        blocks[location] = (int(statements), covered)
    return blocks


def statement_percent(blocks):
    total = sum(statements for statements, _ in blocks.values())
    covered = sum(statements for statements, hit in blocks.values() if hit)
    return round(100 * covered / total, 3) if total else None


def hit_blocks(blocks):
    return {key for key, (_, hit) in blocks.items() if hit}


def merge_trace_logs(directory):
    """Sum the per-process files one window wrote."""
    merged = dict(
        {key: {} for key in OBSERVED},
        traces=0,
        handled_traces=0,
        steps=0,
        handled_steps=0,
        context={},
    )
    for path in sorted(Path(directory).glob("*.json")):
        data = read_json(path)
        for key in ("traces", "handled_traces", "steps", "handled_steps"):
            merged[key] += data[key]
        for kind in OBSERVED:
            for name, first in data.get(kind, {}).items():
                if name not in merged[kind] or first < merged[kind][name]:
                    merged[kind][name] = first
                    if name in data.get("context", {}):
                        merged["context"][name] = data["context"][name]
    return merged


def guarded(command, cwd, env, log, poll_seconds=1):
    """campaign.run_command, pausing the run if it was stopped to save memory."""
    code, wall = campaign.run_command(command, cwd, env, log, poll_seconds)
    if code < 0:
        with open(log, "rb") as handle:
            handle.seek(max(0, os.path.getsize(log) - 300))
            if b"campaign.py: stopped," in handle.read():
                raise Paused("too little memory and swap; see {}".format(log))
    return code, wall


class Harness:
    """The AMF copy and the two test binaries shared by every arm."""

    def __init__(self, workspace, free5gc_root, run_dir, coverage=True):
        self.package = campaign.prepare_target(
            workspace, "amf-session", [], free5gc_root
        )
        shutil.copy2(str(campaign.TRACE_HARNESS), str(self.package))
        self.fuzz_binary = workspace / "fuzz.test"
        self.cover_binary = workspace / "cover.test"
        self.build_seconds = {}
        flags = ["go", "test", "-c", *campaign.go_test_flags("amf-session")]
        builds = [("fuzz", self.fuzz_binary, ["-fuzz=."])]
        if coverage:
            cover = ["-cover", "-coverpkg=" + campaign.AMF_COVER_PACKAGES]
            builds.append(("coverage", self.cover_binary, cover))
        for name, binary, extra in builds:
            print("building the {} binary".format(name), flush=True)
            log = run_dir / "build-{}.log".format(name)
            code, wall = guarded(
                flags + extra + ["-o", str(binary), "."],
                self.package,
                dict(campaign.go_env(), GOGC="30"),
                log,
                poll_seconds=5,
            )
            if code != 0:
                raise SystemExit("Build failed; see {}".format(log))
            self.build_seconds[name] = round(wall, 1)

    def run(self, binary, arguments, log, **env):
        return guarded(
            [str(binary), *arguments],
            self.package,
            dict(campaign.go_env(), **env),
            log,
        )

    def testdata(self, target, files=()):
        """Replace the target's testdata corpus with copies of files."""
        directory = self.package / "testdata" / "fuzz" / target
        if directory.exists():
            shutil.rmtree(str(directory))
        directory.mkdir(parents=True)
        for path in files:
            shutil.copy2(str(path), str(directory / path.name))
        return directory


def corpus_files(directory):
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.iterdir() if p.is_file())


def write_seed(directory, data):
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / hashlib.sha256(data).hexdigest()[:16]
    path.write_text(seeds.go_corpus_entry(data), encoding="utf-8")
    return path


def replay_coverage(harness, target, inputs, output, env, test=None):
    """Replay the built-in seeds and inputs; return blocks and executed functions."""
    output.mkdir(parents=True, exist_ok=True)
    profile = output / (target + ".cover")
    if profile.exists():
        profile.unlink()
    harness.testdata(target, inputs)
    code, wall = harness.run(
        harness.cover_binary,
        [
            "-test.run=^{}$".format(test or target),
            "-test.coverprofile={}".format(profile),
        ],
        output / (target + ".log"),
        **env
    )
    harness.testdata(target)
    if not profile.is_file():
        return {"error": "no coverage profile", "exit_code": code}, {}, set()
    report_path = output / (target + ".func")
    guarded(
        ["go", "tool", "cover", "-func={}".format(profile)],
        harness.package,
        campaign.go_env(),
        report_path,
    )
    executed = {
        location
        for location in rank.parse_cover_func(report_path.read_text(encoding="utf-8"))
        if "/internal/whitebox/" not in location[0]
    }
    blocks = parse_profile(profile.read_text(encoding="utf-8"))
    summary = {
        "statement_percent": statement_percent(blocks),
        "functions_executed": len(executed),
        "replay_exit_code": code,
        "replay_seconds": round(wall, 2),
        "corpus_inputs": len(inputs),
    }
    return summary, blocks, executed


def failure_signature(text):
    """The panic or hang line, without numbers that vary between inputs."""
    found = re.search(r"(panic: .*|hang: .*|fatal error: .*|harness .*)", text)
    return re.sub(r"0x[0-9a-f]+|\d+|for [0-9a-f]+$", "N", found.group(1)) if found else ""


def shrink(items, fails, budget):
    """Delete chunks while the same failure remains; returns items, calls used."""
    used = 0
    chunk = max(1, len(items) // 2)
    while chunk and used < budget:
        start = 0
        while start < len(items) and used < budget:
            candidate = items[:start] + items[start + chunk :]
            used += 1
            if fails(candidate):
                items = candidate
            else:
                start += chunk
        chunk //= 2
    return items, used


def minimize_input(data, is_trace, fails, budget):
    """Smaller input with the same failure: whole trace steps first, then bytes."""
    if not is_trace:
        kept, used = shrink(list(data), lambda b: fails(bytes(b)), budget)
        return bytes(kept), used
    messages, used = shrink(
        decode_trace(data), lambda m: fails(encode_trace(m)), budget
    )
    for index in range(len(messages)):

        def without(values, index=index):
            trial = messages[:index] + [bytes(values)] + messages[index + 1 :]
            return fails(encode_trace(trial))

        kept, spent = shrink(list(messages[index]), without, budget - used)
        messages[index] = bytes(kept)
        used += spent
    return encode_trace(messages), used


def replay_failure(harness, target, entry, path, log, env):
    """Run one input by itself; its failure signature, or None if it passes."""
    harness.testdata(target, [path] if path else [])
    code, _ = harness.run(
        harness.fuzz_binary,
        ["-test.run=^{}$/^{}$".format(target, re.escape(entry))],
        log,
        **env
    )
    harness.testdata(target)
    if code == 0:
        return None
    return failure_signature(log.read_text(encoding="utf-8", errors="replace"))


def minimize_candidate(harness, target, path, signature, budget, directory, env):
    """Write a smaller reproducer beside path, checked by replay."""
    outcome = seeds.nastool([{"op": "corpus", "path": str(path)}])[0]
    if "hex" not in outcome:
        return path, 0
    trial = directory / "minimize"
    log = directory / "minimize.log"

    def fails(data):
        if trial.exists():
            shutil.rmtree(str(trial))
        candidate = write_seed(trial, data)
        return (
            replay_failure(harness, target, candidate.name, candidate, log, env)
            == signature
        )

    original = bytes.fromhex(outcome["hex"])
    data, used = minimize_input(original, True, fails, budget)
    if data == original or not fails(data):
        return path, used
    candidate = corpus_files(trial)[0]
    kept = path.parent / ("min-" + candidate.name)
    shutil.copy2(str(candidate), str(kept))
    return kept, used


def drop_from_corpus(directory, failing):
    """Remove saved inputs with the failing bytes; Go renames and requotes them."""
    files = corpus_files(directory)
    outcomes = seeds.nastool(
        [{"op": "corpus", "path": str(p)} for p in [failing, *files]]
    )
    wanted = outcomes[0].get("hex")
    for path, outcome in zip(files, outcomes[1:]):
        if wanted and outcome.get("hex") == wanted:
            path.unlink()


def triage(harness, target, entry, kept, directory, shrink_replays, shrunk, env):
    """Replay a kept failing input twice and minimize it if it fails the same way."""
    outcomes = [
        replay_failure(
            harness,
            target,
            entry,
            kept,
            directory / "candidate-replay-{}-{}.log".format(entry, attempt),
            env,
        )
        for attempt in (1, 2)
    ]
    reproducible = None not in outcomes and outcomes[0] == outcomes[1]
    minimized, used = kept, 0
    if reproducible and kept and shrink_replays:
        # Minimizing a recurring failure again could take minutes each time.
        if (target, outcomes[0]) not in shrunk:
            shrunk.add((target, outcomes[0]))
            minimized, used = minimize_candidate(
                harness, target, kept, outcomes[0], shrink_replays, directory, env
            )
    steps = env.get("WHITEBOX_MAX_STEPS")
    return {
        "target": target,
        "entry": entry,
        "input_path": str(kept) if kept else None,
        "minimized_input_path": str(minimized) if minimized else None,
        "sha256": campaign.sha256_file(minimized) if minimized else None,
        "failure_signature": outcomes[0],
        "reproducible": reproducible,
        "minimization": "{} replay-based deletion trials; not proved minimal".format(
            used
        ),
        "triage_status": "untriaged",
        "security_impact": "unknown",
        "replay_command": (
            "python3 experiment.py replay {} {}{}".format(
                target, minimized, " --max-steps " + steps if steps else ""
            )
            if minimized
            else None
        ),
    }


def collect_failure(
    harness, target, exit_code, log_text, corpus, directory, shrink_replays, shrunk, env
):
    """Keep the failing input of a window and triage it."""
    found = corpus_files(harness.package / "testdata" / "fuzz" / target)
    if exit_code == 0:
        return []
    entries = [(p.name, p) for p in found]
    if not entries:
        # A seed that fails during baseline replay is only named in the log.
        named = re.search(
            r"{}/(seed#\d+|[a-f0-9]{{16}})".format(re.escape(target)), log_text
        )
        if named:
            cached = corpus / target / named.group(1)
            entries = [(named.group(1), cached if cached.is_file() else None)]
    records = []
    for entry, path in entries:
        kept = None
        if path:
            kept = directory / "candidates" / target / entry
            kept.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(str(path), str(kept))
            # A supplied input left in the corpus would fail every later window.
            drop_from_corpus(corpus / target, kept)
        records.append(
            triage(harness, target, entry, kept, directory, shrink_replays, shrunk, env)
        )
    harness.testdata(target)
    return records


def baseline_seconds(log_text):
    """How long a window spent replaying the saved corpus before fuzzing new input.

    Extrapolated if the window ended before the replay did.
    """
    found = re.findall(
        r"fuzz: elapsed: ([^,]+), gathering baseline coverage: (\d+)/(\d+) completed",
        log_text,
    )
    if not found:
        return 0.0
    elapsed, done, total = found[-1]
    seconds = campaign.parse_go_elapsed_seconds(elapsed) or 0.0
    return seconds * int(total) / max(int(done), 1)


def run_window(harness, target, seconds, minimize, corpus, directory, env):
    """One `-test.fuzz` run; the corpus of the target persists across windows."""
    if directory.exists():
        # Left by an interrupted process; its corpus entries are already saved.
        directory.rename(
            directory.with_name("{}.interrupted-{}".format(directory.name, int(time.time())))
        )
    observed = directory / "trace"
    observed.mkdir(parents=True)
    harness.testdata(target)
    log = directory / "go-fuzz.log"
    started = time.time()
    code, wall = harness.run(
        harness.fuzz_binary,
        [
            "-test.run=^$",
            "-test.fuzz=^{}$".format(target),
            "-test.fuzztime={}s".format(seconds),
            "-test.fuzzminimizetime={}s".format(minimize),
            "-test.parallel=1",
            "-test.fuzzcachedir={}".format(corpus),
            "-test.v",
        ],
        log,
        WHITEBOX_TRACE_LOG=str(observed),
        **env
    )
    text = log.read_text(encoding="utf-8", errors="replace")
    progress = campaign.parse_progress(text)
    return dict(
        merge_trace_logs(observed),
        started_epoch=started,
        baseline_seconds=baseline_seconds(text),
        exit_code=code,
        wall_seconds=round(wall, 3),
        executions=progress[-1]["execs"] if progress else None,
        new_interesting=progress[-1]["new_interesting"] if progress else None,
        go_corpus_total=progress[-1]["corpus_total_reported"] if progress else None,
        log=str(log),
    ), text


def observe_seeds(harness, target, inputs, directory, env):
    """What the seeds alone do without mutation: observations and coverage."""
    observed = directory / target / "trace"
    if observed.exists():
        shutil.rmtree(str(observed))
    observed.mkdir(parents=True)
    harness.testdata(target, inputs)
    harness.run(
        harness.fuzz_binary,
        ["-test.run=^{}$".format(target)],
        directory / target / "replay.log",
        WHITEBOX_TRACE_LOG=str(observed),
        **env
    )
    summary, blocks, executed = replay_coverage(
        harness, target, inputs, directory / target, env
    )
    merged = merge_trace_logs(observed)
    return {
        "observed": {kind: sorted(merged[kind]) for kind in OBSERVED},
        "blocks": sorted(hit_blocks(blocks)),
        "executed": sorted(map(list, executed)),
        "coverage": summary,
    }


def seed_executor(harness, directory, env):
    """The execute(target, data) of llm_seeds.validate."""

    def execute(target, data):
        trial = directory / "execute" / hashlib.sha256(data).hexdigest()[:16]
        if trial.exists():
            shutil.rmtree(str(trial))
        observed = trial / "trace"
        observed.mkdir(parents=True)
        path = write_seed(trial / "input", data)
        harness.testdata(target, [path])
        code, _ = harness.run(
            harness.fuzz_binary,
            ["-test.run=^{}$/^{}$".format(target, path.name)],
            trial / "run.log",
            WHITEBOX_TRACE_LOG=str(observed),
            **env
        )
        harness.testdata(target)
        merged = merge_trace_logs(observed)
        failure = None
        if code != 0:
            text = (trial / "run.log").read_text(encoding="utf-8", errors="replace")
            failure = failure_signature(text) or "exit status {}".format(code)
        return {
            "failure": failure,
            "steps": merged["steps"],
            "handled_steps": merged["handled_steps"],
        }

    return execute


class LLMRound:
    """One generation request per target, charged by its recorded duration."""

    def __init__(self, context, number):
        self.context = context
        self.number = number

    def run(self, directory, targets, corpus, env, feedback=None, uncovered=None):
        context = self.context
        execute = seed_executor(context["harness"], directory, env)
        summary = {"round": self.number, "seconds": 0.0, "targets": {}}
        for target in targets:
            folder = directory / "llm" / "round{}".format(self.number) / target
            timing = folder / "timing.json"
            started = time.monotonic()
            info = llm_seeds.generate(
                context["client"],
                folder,
                target,
                context["packs"][target],
                [bytes.fromhex(h) for h in context["dumped"][target]["prefix"]],
                context["dumped"][target]["seeds"],
                execute,
                count=context["seed_count"],
                context={
                    "experiment": context["experiment_id"],
                    "repetition": context["repetition"],
                    "round": self.number,
                },
                feedback=(feedback or {}).get(target, ()),
                uncovered=(uncovered or {}).get(target, ()),
            )
            call = info.get("call") or {}
            if not timing.is_file():
                elapsed = time.monotonic() - started
                latency = call.get("latency_sec") or 0.0
                # A cached answer cost its original latency when first made.
                if call.get("cache_hit"):
                    elapsed += latency
                write_json(timing, {"seconds": round(max(elapsed, latency), 3)})
            seconds = read_json(timing)["seconds"]
            records = read_jsonl(folder / "records.jsonl")
            for record in records:
                if record["status"] == "accepted":
                    write_seed(corpus / target, bytes.fromhex(record["hex"]))
            summary["seconds"] = round(summary["seconds"] + seconds, 3)
            summary["targets"][target] = {
                "status": info["status"],
                "error": info.get("error"),
                "counts": info["counts"],
                "seconds": seconds,
                "call": {
                    key: call.get(key)
                    for key in (
                        "provider",
                        "model",
                        "response_model",
                        "mode",
                        "cache_hit",
                        "requested_at",
                        "responded_at",
                        "latency_sec",
                        "input_tokens",
                        "output_tokens",
                        "cost",
                        "attempts",
                        "errors",
                    )
                },
                "accepted": [r["hex"] for r in records if r["status"] == "accepted"],
                "candidate_failures": [
                    r["hex"] for r in records if r["status"] == "candidate-failure"
                ],
            }
        statuses = {t["status"] for t in summary["targets"].values()}
        if self.number == 1 and statuses == {"llm_error"}:
            # Running on would silently turn an LLM arm into a non-LLM arm.
            error = next(iter(summary["targets"].values()))["error"]
            shutil.rmtree(str(directory / "llm" / "round1"))
            raise Paused("no LLM request succeeded; resume retries: {}".format(error))
        return summary


def feedback_for_refinement(context, directory, targets, executed_by_target):
    """Rejected proposals of round 1 and reachable functions not yet run."""
    model = context["model"]
    feedback, uncovered = {}, {}
    for target in targets:
        folder = directory / "llm" / "round1" / target
        feedback[target] = [
            {"seed_hex": r["proposal"].get("seed_hex"), "reason": r.get("error")}
            for r in read_jsonl(folder / "records.jsonl")
            if r["status"] == "rejected" and isinstance(r.get("proposal"), dict)
        ][:6]
        ran = executed_by_target.get(target, set())
        state = context["states"][target]
        missing = []
        for name in sorted(model.direct(state) - model.pipeline):
            node = model.nodes[name]
            if "/internal/gmm" in node["pkg"] and (node["file"], node["line"]) not in ran:
                missing.append(graphmap.short(name))
        uncovered[target] = missing[:20]
    return feedback, uncovered


def check_limits(run_dir, settings, process_started):
    if (run_dir / "STOP").exists():
        raise Paused("STOP file present")
    free = shutil.disk_usage(str(run_dir)).free // (1024 * 1024)
    if free < settings["min_free_disk_mb"]:
        raise Paused("only {} MB of disk left".format(free))
    hours = (time.monotonic() - process_started) / 3600
    if settings["max_hours"] and hours >= settings["max_hours"]:
        raise Paused("--max-hours reached")


def run_arm(name, repetition, context, directory):
    """Run or continue one arm; arm.json marks it complete."""
    settings, harness = context["settings"], context["harness"]
    config = settings["scheduler"]
    arm = config["arms"][name]
    env = (
        {"WHITEBOX_MAX_STEPS": str(arm["max_steps"])} if arm.get("max_steps") else {}
    )
    dumped = context["dumped"]
    corpus = directory / "corpus"
    directory.mkdir(parents=True, exist_ok=True)
    order = sorted(dumped)
    # The same seeded order for every arm of a repetition.
    random.Random("{}:{}".format(settings["order_seed"], repetition)).shuffle(order)
    if arm.get("graph"):
        shares = {t: context["features"][t]["share"] for t in order}
    else:
        shares = dict.fromkeys(order, 1 / len(order))
    initial = {
        t: dumped[t]["messages" if arm.get("max_steps") == 1 else "seeds"] for t in order
    }

    prep_path = directory / "prep.json"
    if prep_path.is_file():
        prep = read_json(prep_path)
    else:
        started = time.monotonic()
        prep = {"started_at": now(), "baseline": {}}
        for target in order:
            inputs = [
                write_seed(corpus / target, bytes.fromhex(h)) for h in initial[target]
            ]
            prep["baseline"][target] = observe_seeds(
                harness, target, inputs, directory / "baseline", env
            )
        prep["baseline_seconds"] = round(time.monotonic() - started, 2)
        write_json(prep_path, prep)

    rounds = arm.get("llm_rounds", 0)
    generations = []
    context["repetition"] = repetition
    if rounds:
        generations.append(LLMRound(context, 1).run(directory, order, corpus, env))

    window_seconds = settings["window_seconds"]
    budget = settings["budget_seconds"]
    history = read_jsonl(directory / "decisions.jsonl")
    charged = sum(g["seconds"] for g in generations)
    if not history and (budget - charged) // window_seconds < len(order):
        raise SystemExit(
            "{}: the budget leaves fewer windows than targets after {:.1f}s of "
            "seed generation".format(name, charged)
        )

    blocks = set()
    seen = {kind: set() for kind in OBSERVED}
    executed = {}
    for target in order:
        base = prep["baseline"][target]
        blocks |= set(base["blocks"])
        executed[target] = {tuple(x) for x in base["executed"]}
        for kind in OBSERVED:
            seen[kind] |= set(base["observed"][kind])
    for record in history:
        blocks |= set(record["new_block_ids"])
        for kind in OBSERVED:
            seen[kind] |= set(record["new"][kind])
    shrunk = {
        (f["target"], f["failure_signature"])
        for record in history
        for f in record["failures"]
    }

    refined = False
    while True:
        spent = sum(record["fuzz_seconds"] for record in history)
        # Refine halfway through the fuzzing time, once there is feedback.
        if rounds >= 2 and not refined and history and spent >= (budget - charged) / 2:
            for record in history:
                for target, found in record.get("executed", {}).items():
                    executed[target] |= {tuple(x) for x in found}
            feedback, uncovered = feedback_for_refinement(
                context, directory, order, executed
            )
            generations.append(
                LLMRound(context, 2).run(
                    directory, order, corpus, env, feedback, uncovered
                )
            )
            charged = sum(g["seconds"] for g in generations)
            refined = True
        if spent + charged + window_seconds > budget:
            break
        check_limits(context["run_dir"], settings, context["process_started"])
        index = len(history)
        rng = random.Random(
            "{}:{}:{}".format(settings["order_seed"], repetition, index)
        )
        history_view = [
            dict(
                record,
                lifecycle=record["observed_lifecycle"]
                + (
                    prep["baseline"][record["target"]]["observed"]["lifecycle"]
                ),
            )
            for record in history
        ]
        target, reason = choose(
            arm, history_view, shares, context["states"], config, rng
        )
        context["state"](
            status="running", repetition=repetition, arm=name, window=index, target=target
        )
        # Every window replays the corpus first. That time is added to the
        # window, and charged, so that a large corpus still gets new inputs.
        replay = next(
            (r["baseline_seconds"] for r in reversed(history) if r["target"] == target),
            0.0,
        )
        fuzz_seconds = int(
            min(window_seconds + math.ceil(replay), budget - spent - charged)
        )
        folder = directory / "windows" / "{:04d}".format(index)
        window, text = run_window(
            harness,
            target,
            fuzz_seconds,
            settings["minimize_seconds"],
            corpus,
            folder,
            env,
        )
        failures = collect_failure(
            harness,
            target,
            window["exit_code"],
            text,
            corpus,
            folder,
            settings["shrink_replays"],
            shrunk,
            env,
        )
        snapshot_started = time.monotonic()
        summary, snapshot, ran = replay_coverage(
            harness,
            target,
            corpus_files(corpus / target),
            directory / "coverage",
            env,
        )
        new_blocks = sorted(hit_blocks(snapshot) - blocks)
        blocks.update(new_blocks)
        executed[target] |= ran
        new = {kind: sorted(set(window[kind]) - seen[kind]) for kind in OBSERVED}
        for kind in OBSERVED:
            seen[kind].update(new[kind])
        firsts = [
            window[kind][key] - window["started_epoch"]
            for kind in ("gmm", "pdu")
            for key in new[kind]
        ]
        record = {
            "window": index,
            "arm": name,
            "repetition": repetition,
            "target": target,
            "window_seconds": window_seconds,
            "fuzz_seconds": fuzz_seconds,
            "baseline_seconds": round(window["baseline_seconds"], 2),
            "finished_at": now(),
            "decision": reason,
            "graph_share": shares[target],
            "new": new,
            "new_transitions": len(new["gmm"]) + len(new["pdu"]) + len(new["lifecycle"]),
            "first_new_transition_after": round(max(0.0, min(firsts)), 3) if firsts else None,
            "observed_lifecycle": sorted(window["lifecycle"]),
            "context": {
                key: window["context"][key]
                for kind in ("gmm", "pdu", "lifecycle")
                for key in new[kind]
                if key in window["context"]
            },
            "new_blocks": len(new_blocks),
            "new_block_ids": new_blocks,
            "coverage": summary,
            "executed": {target: sorted(map(list, ran))},
            "union_blocks_hit": len(blocks),
            "union_functions_executed": len(set().union(*executed.values())),
            "snapshot_seconds": round(time.monotonic() - snapshot_started, 2),
            "failures": failures,
        }
        for key in (
            "exit_code",
            "wall_seconds",
            "executions",
            "new_interesting",
            "go_corpus_total",
            "traces",
            "handled_traces",
            "steps",
            "handled_steps",
            "log",
        ):
            record[key] = window[key]
        history.append(record)
        write_jsonl(directory / "decisions.jsonl", history)
        print(
            "rep{} {} [{}] {} execs={} new_transitions={} new_blocks={} exit={}".format(
                repetition,
                name,
                index + 1,
                target,
                window["executions"],
                record["new_transitions"],
                len(new_blocks),
                window["exit_code"],
            ),
            flush=True,
        )

    result = finish_arm(
        name, repetition, context, directory, env, prep, history, generations, shares
    )
    write_json(directory / "arm.json", result)
    return result


def finish_arm(
    name, repetition, context, directory, env, prep, history, generations, shares
):
    """Final coverage, LLM seed contribution and the arm summary."""
    settings, harness = context["settings"], context["harness"]
    corpus = directory / "corpus"
    coverage, per_target_blocks, executed, union = {}, {}, {}, {}
    for target in shares:
        coverage[target], blocks, ran = replay_coverage(
            harness, target, corpus_files(corpus / target), directory / "coverage", env
        )
        per_target_blocks[target] = hit_blocks(blocks)
        executed[target] = sorted(map(list, ran))
        for key, (statements, hit) in blocks.items():
            union[key] = (statements, hit or union.get(key, (0, False))[1])
    for target, found in per_target_blocks.items():
        others = set().union(
            *[v for t, v in per_target_blocks.items() if t != target] or [set()]
        )
        coverage[target]["blocks_only_this_target"] = len(found - others)

    contributions = {"seeds": 0, "with_new_blocks": 0, "candidates": []}
    candidates, unreproduced = [], []
    shrunk = set()
    for generation in generations:
        for target, found in generation["targets"].items():
            base = set(prep["baseline"][target]["blocks"])
            for value in found["accepted"]:
                trial = directory / "contribution"
                shutil.rmtree(str(trial), ignore_errors=True)
                path = write_seed(trial / "input", bytes.fromhex(value))
                _, blocks, _ = replay_coverage(harness, target, [path], trial, env)
                contributions["seeds"] += 1
                contributions["with_new_blocks"] += bool(hit_blocks(blocks) - base)
            for value in found["candidate_failures"]:
                kept = write_seed(
                    directory / "llm-candidates" / target, bytes.fromhex(value)
                )
                record = triage(
                    harness,
                    target,
                    kept.name,
                    kept,
                    directory / "llm-candidates",
                    settings["shrink_replays"],
                    shrunk,
                    env,
                )
                (candidates if record["reproducible"] else unreproduced).append(
                    dict(record, source="llm-seed", fuzz_seconds=0)
                )

    elapsed, first_transition, first_block, first_defect = 0, None, None, None
    timeline = []
    for record in history:
        if first_transition is None and record["first_new_transition_after"] is not None:
            first_transition = round(elapsed + record["first_new_transition_after"], 3)
        elapsed += record["fuzz_seconds"]
        if first_block is None and record["new_blocks"]:
            first_block = elapsed
        for failure in record["failures"]:
            failure = dict(failure, source="fuzzing", fuzz_seconds=elapsed)
            (candidates if failure["reproducible"] else unreproduced).append(failure)
            if failure["reproducible"] and first_defect is None:
                first_defect = elapsed
        timeline.append(
            {
                "fuzz_seconds": elapsed,
                "union_blocks_hit": record["union_blocks_hit"],
                "union_functions_executed": record["union_functions_executed"],
            }
        )

    seen = {kind: set() for kind in OBSERVED}
    baseline = {kind: set() for kind in OBSERVED}
    for target in shares:
        for kind in OBSERVED:
            baseline[kind] |= set(prep["baseline"][target]["observed"][kind])
            seen[kind] |= set(prep["baseline"][target]["observed"][kind])
    context_of = {}
    for record in history:
        for kind in OBSERVED:
            seen[kind] |= set(record["new"][kind])
        context_of.update(record["context"])

    def total(key):
        return sum(record[key] or 0 for record in history)

    wall = total("wall_seconds")
    calls = [t for g in generations for t in g["targets"].values()]
    costs = [c["call"]["cost"] for c in calls]
    llm_summary = None
    if generations:
        counts = Counter()
        for found in calls:
            counts.update(found["counts"])
        llm_summary = {
            "generations": generations,
            "counts": dict(counts),
            "acceptance_rate": (
                counts["accepted"] / counts["proposed"] if counts["proposed"] else None
            ),
            "decoder_valid_rate": (
                counts["decoder_valid"] / counts["proposed"]
                if counts["proposed"]
                else None
            ),
            "contribution": contributions,
            "input_tokens": sum(c["call"]["input_tokens"] or 0 for c in calls),
            "output_tokens": sum(c["call"]["output_tokens"] or 0 for c in calls),
            "api_seconds": round(sum(c["call"]["latency_sec"] or 0 for c in calls), 3),
            "cache_hits": sum(bool(c["call"]["cache_hit"]) for c in calls),
            "failed_calls": sum(c["status"] != "completed" for c in calls),
            "cost": sum(costs) if costs and None not in costs else None,
        }
    charged = sum(g["seconds"] for g in generations)
    return {
        "arm": name,
        "repetition": repetition,
        "definition": settings["scheduler"]["arms"][name],
        "started_at": prep["started_at"],
        "finished_at": now(),
        "windows": len(history),
        "windows_per_target": dict(Counter(w["target"] for w in history)),
        "graph_shares": shares,
        "fuzz_seconds": elapsed,
        "corpus_replay_seconds": round(total("baseline_seconds"), 2),
        "generation_seconds_charged": round(charged, 3),
        "transitions_5gmm": sorted(seen["gmm"]),
        "transitions_pdu": sorted(seen["pdu"]),
        "lifecycle": sorted(seen["lifecycle"]),
        "trace_paths": len(seen["paths"]),
        "seed_only": {kind: len(baseline[kind]) for kind in OBSERVED},
        "seed_only_blocks": len(
            set().union(*[set(prep["baseline"][t]["blocks"]) for t in shares])
        ),
        "transition_context": context_of,
        "blocks_hit": len(hit_blocks(union)),
        "union_statement_percent": statement_percent(union),
        "union_functions_executed": len(
            {tuple(x) for found in executed.values() for x in found}
        ),
        "coverage": coverage,
        "executed": executed,
        "coverage_over_time": timeline,
        "coverage_method": COVERAGE_METHOD,
        "executions": total("executions"),
        "executions_per_second": round(total("executions") / wall, 2) if wall else None,
        "new_interesting": total("new_interesting"),
        "traces": total("traces"),
        "handled_traces": total("handled_traces"),
        "handler_reaching_trace_rate": (
            round(total("handled_traces") / total("traces"), 4)
            if total("traces")
            else None
        ),
        "time_to_first_new_transition": first_transition,
        "time_to_first_new_coverage": first_block,
        "time_to_first_reproducible_failure": first_defect,
        "failed_windows": sum(record["exit_code"] != 0 for record in history),
        # Replaying the corpus used the whole window: nothing new was fuzzed.
        "windows_without_progress": sum(
            record["executions"] is None for record in history
        ),
        "time_seconds": {
            "fuzz_windows_wall": round(wall, 2),
            "generation_and_validation": round(charged, 2),
            "baseline": prep["baseline_seconds"],
            "coverage_snapshots": round(total("snapshot_seconds"), 2),
        },
        "llm": llm_summary,
        "candidates": candidates,
        "unreproduced_failures": unreproduced,
    }


def describe_checkout(free5gc_root):
    mismatches = campaign.pin_mismatches(campaign.observe_checkout(free5gc_root))
    if campaign.dirty_entries(free5gc_root / "NFs" / "amf") != 0:
        mismatches.append("amf_dirty_entries: the AMF source has uncommitted changes")
    return mismatches


def check_checkout(free5gc_root, allow_unpinned):
    mismatches = describe_checkout(free5gc_root)
    if mismatches and not allow_unpinned:
        raise SystemExit(
            "Checkout or toolchain differs from whitebox/pins.json "
            "(--allow-unpinned records and continues):\n" + "\n".join(mismatches)
        )
    return mismatches


def source_hashes():
    return {
        str(path.relative_to(ROOT)): campaign.sha256_file(path)
        for path in (
            ROOT / "amf" / "harness_test.go",
            campaign.TRACE_HARNESS,
            ROOT / "experiment.py",
            ROOT / "graphmap.py",
            ROOT / "llm.py",
            ROOT / "llm_seeds.py",
        )
    }


def create_experiment(args):
    """Write experiment.json; everything a resume needs is taken from it."""
    free5gc_root = args.free5gc_root.resolve()
    config = read_json(args.scheduler)
    names = DEFAULT_ARMS if "all" in args.arm else list(dict.fromkeys(args.arm))
    if args.window < 1 or args.budget < args.window or args.minimize_seconds < 0:
        raise SystemExit("--window must be positive and fit inside --budget")
    mismatches = check_checkout(free5gc_root, args.allow_unpinned)
    llm_public = None
    if any(config["arms"][n].get("llm_rounds") for n in names):
        try:
            llm_public = llm.load_config(env_file=args.env_file).public()
        except llm.LLMError as error:
            raise SystemExit("LLM arms need a working configuration: {}".format(error))
    graph_dir = args.graph_dir.resolve()
    if not (graph_dir / "amf-vta.json").is_file():
        raise SystemExit("No call graph in {}; run rank.py first".format(graph_dir))
    experiment_id = args.experiment_id or "{}-{}".format(
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"), uuid.uuid4().hex[:6]
    )
    run_dir = args.output_dir.resolve() / experiment_id
    run_dir.mkdir(parents=True)
    repository = ROOT.parent
    manifest = {
        "schema_version": 2,
        "experiment_id": experiment_id,
        "label": args.label,
        "created_at_utc": now(),
        "arms": names,
        "repetitions": args.repetitions,
        "budget_seconds": args.budget,
        "window_seconds": args.window,
        "minimize_seconds": args.minimize_seconds,
        "shrink_replays": args.shrink_replays,
        "order_seed": args.order_seed,
        "seed_count": args.seed_count,
        "min_free_disk_mb": args.min_free_disk_mb,
        "max_hours": args.max_hours,
        "free5gc_root": str(free5gc_root),
        "graph_dir": str(graph_dir),
        "env_file": str(args.env_file.resolve()),
        "scheduler": config,
        "scheduler_sha256": campaign.sha256_file(args.scheduler),
        "llm": llm_public,
        "llm_prompt_version": llm_seeds.PROMPT_VERSION,
        **campaign.observe_checkout(free5gc_root),
        "pin_mismatches": mismatches,
        "repository_commit": campaign.git_revision(repository),
        "repository_dirty_entries": campaign.dirty_entries(repository),
        "go_version": campaign.go_version(),
        **campaign.build_metadata(),
        "harness_sha256": source_hashes(),
        "amf_config_sha256": campaign.sha256_file(
            campaign.amf_config_path(free5gc_root)
        ),
        "host_platform": platform.platform(),
        "host_cpu_count": os.cpu_count(),
        "host_memory": campaign.proc_value("/proc/meminfo", "MemTotal"),
    }
    write_json(run_dir / "experiment.json", manifest)
    return run_dir


def prepare_context(run_dir, settings, harness, workspace):
    free5gc_root = Path(settings["free5gc_root"])
    seed_path = run_dir / "seeds.json"
    code, _ = harness.run(
        harness.fuzz_binary,
        ["-test.run=^TestDumpExperimentSeeds$"],
        run_dir / "seed-dump.log",
        WHITEBOX_SEED_DUMP=str(seed_path),
    )
    if code != 0 or not seed_path.is_file():
        raise SystemExit("Seed dump failed; see {}".format(run_dir))
    dumped = read_json(seed_path)
    model, graph = graphmap.load(settings["graph_dir"])
    families = {}
    for target, family in dumped.items():
        parsed = seeds.nastool([{"op": "parse", "hex": h} for h in family["prefix"]])
        families[target] = {
            "state": family["state"],
            "prefix_types": [p["parsed_type"] for p in parsed],
        }
    states = {t: f["state"] for t, f in families.items()}
    decay = settings["scheduler"]["graph_decay"]
    features = graphmap.features(model, states, decay)
    write_json(run_dir / "families.json", families)
    write_json(run_dir / "graph-features.json", features)
    llm.write_atomic(
        run_dir / "mapping.md",
        graphmap.mapping_report(model, graph, families, decay),
    )
    prefix_only = {}
    for target in dumped:
        _, _, ran = replay_coverage(
            harness,
            target,
            [],
            workspace / "prefix",
            {"WHITEBOX_PREFIX": target},
            test="TestPrefixOnly",
        )
        prefix_only[target] = sorted(map(list, ran))
    write_json(run_dir / "prefix-coverage.json", prefix_only)

    client, packs = None, {}
    if settings["llm"]:
        config = llm.load_config(env_file=Path(settings["env_file"]))
        if config.public() != settings["llm"]:
            raise SystemExit("The LLM settings changed since the experiment began")
        client = llm.Client(config, cache_dir=run_dir / "llm-cache")
        nas_dir = rank.go(
            ["go", "list", "-m", "-f", "{{.Dir}}", campaign.NAS_MODULE],
            free5gc_root / "NFs" / "amf",
        ).strip()
        roots = {
            "github.com/free5gc/amf/": free5gc_root / "NFs" / "amf",
            campaign.NAS_MODULE + "/": Path(nas_dir),
        }
        packs = {t: llm_seeds.context_pack(model, roots, s) for t, s in states.items()}
    return {
        "dumped": dumped,
        "families": families,
        "states": states,
        "features": features,
        "model": model,
        "client": client,
        "packs": packs,
        "seed_count": settings["seed_count"],
        "experiment_id": settings["experiment_id"],
    }


def arm_directories(run_dir):
    return sorted(p.parent for p in Path(run_dir).glob("rep*/*/arm.json"))


def execute(run_dir):
    """Run every unfinished arm of the experiment in run_dir."""
    settings = read_json(run_dir / "experiment.json")
    lock = (run_dir / "lock").open("w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise SystemExit("Another process is running {}".format(run_dir))
    free5gc_root = Path(settings["free5gc_root"])
    mismatches = describe_checkout(free5gc_root)
    if mismatches != settings["pin_mismatches"]:
        raise SystemExit("The checkout changed since the experiment began")
    if source_hashes() != settings["harness_sha256"]:
        raise SystemExit("The harness or runner changed since the experiment began")

    def state(**values):
        write_json(
            run_dir / "state.json",
            dict(
                values,
                experiment_id=settings["experiment_id"],
                updated_at=now(),
                host=socket.gethostname(),
                pid=os.getpid(),
                arms_completed=len(arm_directories(run_dir)),
                arms_total=len(settings["arms"]) * settings["repetitions"],
            ),
        )

    def stop(signum, frame):
        raise Interrupted()

    handlers = {s: signal.signal(s, stop) for s in (signal.SIGTERM, signal.SIGINT)}
    history = read_jsonl(run_dir / "sessions.jsonl")
    history.append({"started_at": now(), "host": socket.gethostname(), "pid": os.getpid()})
    write_jsonl(run_dir / "sessions.jsonl", history)

    def end(status, detail, code):
        state(status=status, detail=detail)
        history[-1].update(finished_at=now(), status=status, detail=detail, exit_status=code)
        write_jsonl(run_dir / "sessions.jsonl", history)
        print("{}: {}".format(status, detail), flush=True)
        return code

    try:
        state(status="building")
        with tempfile.TemporaryDirectory(prefix="nas-experiment-") as temp:
            workspace = Path(temp)
            harness = Harness(workspace, free5gc_root, run_dir)
            context = prepare_context(run_dir, settings, harness, workspace)
            context.update(
                settings=settings,
                harness=harness,
                run_dir=run_dir,
                state=state,
                process_started=time.monotonic(),
            )
            for repetition in range(1, settings["repetitions"] + 1):
                names = list(settings["arms"])
                # Arm order changes between repetitions, to spread host drift.
                random.Random(
                    "arms:{}:{}".format(settings["order_seed"], repetition)
                ).shuffle(names)
                for name in names:
                    directory = run_dir / "rep{}".format(repetition) / name
                    if (directory / "arm.json").is_file():
                        continue
                    check_limits(run_dir, settings, context["process_started"])
                    run_arm(name, repetition, context, directory)
                    write_reports(run_dir)
        write_reports(run_dir)
        return end("completed", "every arm and repetition has finished", 0)
    except Paused as reason:
        return end("paused", str(reason), PAUSED)
    except Interrupted:
        return end("interrupted", "signal received; resume continues", PAUSED)
    except BaseException as error:
        end("failed", "{}: {}".format(type(error).__name__, error)[:500], 1)
        raise
    finally:
        for number, handler in handlers.items():
            signal.signal(number, handler)
        lock.close()


def load_run(directory):
    directory = Path(directory).resolve()
    manifest = read_json(directory / "experiment.json")
    manifest["results"] = [read_json(p / "arm.json") for p in arm_directories(directory)]
    manifest["run_dir"] = str(directory)
    return manifest


def at_time(result, seconds):
    """The coverage an arm had after its last window within seconds of fuzzing."""
    reached = [p for p in result["coverage_over_time"] if p["fuzz_seconds"] <= seconds]
    return reached[-1]["union_blocks_hit"] if reached else result["seed_only_blocks"]


def summarize(values):
    numbers = [v for v in values if v is not None]
    return {
        "per_run": values,
        "median": statistics.median(numbers) if numbers else None,
    }


def analyze(run_dirs):
    """Put matched runs side by side. Only finished arms are read."""
    runs = [load_run(d) for d in run_dirs]
    if len({run["run_dir"] for run in runs}) != len(runs):
        raise ValueError("Duplicate experiment run supplied")
    mismatched = [
        field
        for field in MATCHED
        if any(run.get(field) != runs[0].get(field) for run in runs[1:])
    ]
    if mismatched:
        raise ValueError(
            "Runs are not matched and cannot be pooled: {}".format(
                ", ".join(mismatched)
            )
        )
    results = [r for run in runs for r in run["results"]]
    common = min((r["fuzz_seconds"] for r in results), default=0)
    arms = {}
    for name in ARM_NAMES:
        found = [r for r in results if r["arm"] == name]
        if not found:
            continue

        def column(read, found=found):
            return summarize([read(r) for r in found])

        signatures = {c["failure_signature"] for r in found for c in r["candidates"]}
        entry = {
            "runs": len(found),
            "end_to_end": {
                "unique_5gmm_transitions": column(lambda r: len(r["transitions_5gmm"])),
                "unique_pdu_transitions": column(lambda r: len(r["transitions_pdu"])),
                "lifecycle_stages": column(lambda r: len(r["lifecycle"])),
                "trace_paths": column(lambda r: r["trace_paths"]),
                "blocks_hit": column(lambda r: r["blocks_hit"]),
                "union_statement_percent": column(lambda r: r["union_statement_percent"]),
                "union_functions_executed": column(
                    lambda r: r["union_functions_executed"]
                ),
                "executions": column(lambda r: r["executions"]),
                "windows_without_progress": column(
                    lambda r: r["windows_without_progress"]
                ),
                "executions_per_second": column(lambda r: r["executions_per_second"]),
                "new_interesting": column(lambda r: r["new_interesting"]),
                "handler_reaching_trace_rate": column(
                    lambda r: r["handler_reaching_trace_rate"]
                ),
                "time_to_first_new_transition": column(
                    lambda r: r["time_to_first_new_transition"]
                ),
                "time_to_first_new_coverage": column(
                    lambda r: r["time_to_first_new_coverage"]
                ),
                "fuzz_seconds": column(lambda r: r["fuzz_seconds"]),
                "corpus_replay_seconds": column(
                    lambda r: r["corpus_replay_seconds"]
                ),
                "generation_seconds": column(lambda r: r["generation_seconds_charged"]),
            },
            "fuzzing_only": {
                "at_fuzz_seconds": common,
                "blocks_hit": column(lambda r: at_time(r, common)),
            },
            "defects": {
                "reproducible_failures": sum(len(r["candidates"]) for r in found),
                "deduplicated_by_signature": sorted(signatures),
                "unreproduced_failures": sum(
                    len(r["unreproduced_failures"]) for r in found
                ),
                "confirmed_defects": 0,
                "time_to_first_reproducible_failure": column(
                    lambda r: r["time_to_first_reproducible_failure"]
                ),
            },
        }
        used = [r["llm"] for r in found if r["llm"]]
        if used:
            entry["llm"] = {
                key: summarize([u[key] for u in used])
                for key in (
                    "acceptance_rate",
                    "decoder_valid_rate",
                    "api_seconds",
                    "input_tokens",
                    "output_tokens",
                    "cache_hits",
                    "failed_calls",
                    "cost",
                )
            }
            entry["llm"]["counts"] = dict(sum((Counter(u["counts"]) for u in used), Counter()))
            entry["llm"]["seeds_with_new_blocks"] = sum(
                u["contribution"]["with_new_blocks"] for u in used
            )
            entry["llm"]["seeds_measured"] = sum(u["contribution"]["seeds"] for u in used)
        arms[name] = entry
    repetitions = min((a["runs"] for a in arms.values()), default=0)
    return {
        "runs": [run["run_dir"] for run in runs],
        "label": runs[0].get("label"),
        "complete_repetitions": repetitions,
        "status": "per-run values and medians; no significance test"
        + ("" if repetitions >= 3 else " (fewer than 3 repetitions: descriptive only)"),
        "matched_configuration": {field: runs[0].get(field) for field in MATCHED},
        "coverage_method": COVERAGE_METHOD,
        "arms": arms,
        "limitations": [
            "AMF NAS handling only, in process; NRF, AUSF, UDM, PCF, NSSF and SMF "
            "are loopback stubs, so nothing is inferred about a downstream NF.",
            "Transitions are those observed in handled inputs; a PDU session "
            "transition is the AMF's SM context, not the SMF's session state.",
            "A failing input is a candidate until triaged by hand; none is called "
            "a vulnerability.",
            "executions/second is Go's execution count over window wall time, "
            "which includes process start and baseline corpus replay.",
        ],
    }


def write_reports(run_dir):
    """report.json, and the static against runtime comparison of all arms."""
    run = load_run(run_dir)
    if not run["results"]:
        return
    write_json(run_dir / "report.json", analyze([run_dir]))
    model, _ = graphmap.load(run["graph_dir"])
    families = read_json(run_dir / "families.json")
    executed = {target: set() for target in families}
    for result in run["results"]:
        for target, found in result["executed"].items():
            executed[target] |= {tuple(x) for x in found}
    prefix_only = {
        t: {tuple(x) for x in v}
        for t, v in read_json(run_dir / "prefix-coverage.json").items()
    }
    write_json(
        run_dir / "runtime-report.json",
        graphmap.runtime_report(model, families, executed, prefix_only),
    )


def print_report(report):
    print(report["status"])
    columns = (
        ("5gmm", "unique_5gmm_transitions"),
        ("pdu", "unique_pdu_transitions"),
        ("life", "lifecycle_stages"),
        ("blocks", "blocks_hit"),
        ("stmt%", "union_statement_percent"),
        ("funcs", "union_functions_executed"),
        ("exec/s", "executions_per_second"),
        ("fuzz_s", "fuzz_seconds"),
        ("gen_s", "generation_seconds"),
    )
    row = "{:8}{:>5}" + "{:>9}" * len(columns) + "{:>6}"
    print(row.format("arm", "runs", *[c for c, _ in columns], "cand"))
    for name, arm in report["arms"].items():
        print(
            row.format(
                name,
                arm["runs"],
                *[str(arm["end_to_end"][key]["median"]) for _, key in columns],
                arm["defects"]["reproducible_failures"]
            )
        )


def status(run_dir):
    state = read_json(run_dir / "state.json") if (run_dir / "state.json").is_file() else {}
    settings = read_json(run_dir / "experiment.json")
    lock = (run_dir / "lock").open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        running = False
    except OSError:
        running = True
    finally:
        lock.close()
    done = [str(p.relative_to(run_dir)) for p in arm_directories(run_dir)]
    print(
        json.dumps(
            {
                "experiment_id": settings["experiment_id"],
                "process_running": running,
                "state": state,
                "completed_arms": done,
                "arms_total": len(settings["arms"]) * settings["repetitions"],
                "windows_recorded": sum(
                    len(read_jsonl(p)) for p in run_dir.glob("rep*/*/decisions.jsonl")
                ),
            },
            indent=2,
        )
    )
    return 0


def replay(args):
    """Rebuild the harness and run one saved failing input."""
    free5gc_root = args.free5gc_root.resolve()
    check_checkout(free5gc_root, args.allow_unpinned)
    path = args.input.resolve()
    if not path.is_file():
        raise SystemExit("No such input: {}".format(path))
    env = {"WHITEBOX_MAX_STEPS": str(args.max_steps)} if args.max_steps else {}
    with tempfile.TemporaryDirectory(prefix="nas-experiment-replay-") as temp:
        harness = Harness(Path(temp), free5gc_root, Path(temp), coverage=False)
        log = Path(temp) / "replay.log"
        failed = replay_failure(harness, args.target, path.name, path, log, env)
        print(log.read_text(encoding="utf-8", errors="replace")[-6000:])
    return 1 if failed is not None else 0


def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--free5gc-root", type=Path, default=campaign.FREE5GC_ROOT)
    common.add_argument(
        "--allow-unpinned",
        action="store_true",
        help="record a pins.json mismatch instead of stopping",
    )
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    subparsers = parser.add_subparsers(dest="command", required=True)
    run = subparsers.add_parser("run", parents=[common], help="start an experiment")
    run.add_argument(
        "--arm", nargs="+", choices=[*ARM_NAMES, "all"], required=True,
        help="'all' is every arm except random",
    )
    run.add_argument("--repetitions", type=int, default=3)
    run.add_argument("--budget", type=int, default=900, help="seconds per arm")
    run.add_argument("--window", type=int, default=30, help="seconds per decision")
    run.add_argument("--order-seed", type=int, default=1)
    run.add_argument("--experiment-id")
    run.add_argument("--label", default="pilot")
    run.add_argument(
        "--minimize-seconds",
        type=int,
        default=0,
        help="Go's -fuzzminimizetime. Off by default: Go also spends it on every "
        "new-coverage input, which took most of an AMF window",
    )
    run.add_argument(
        "--shrink-replays",
        type=int,
        default=60,
        help="replays spent minimizing each reproducible candidate",
    )
    run.add_argument("--seed-count", type=int, default=8, help="LLM seeds per request")
    run.add_argument("--env-file", type=Path, default=llm.DEFAULT_ENV_FILE)
    run.add_argument("--scheduler", type=Path, default=CONFIG)
    run.add_argument("--graph-dir", type=Path, default=ROOT / "results" / "graph-v2")
    run.add_argument("--output-dir", type=Path, default=ROOT / "results" / "experiment")
    run.add_argument("--min-free-disk-mb", type=int, default=500)
    run.add_argument("--max-hours", type=float, default=0, help="0 means no limit")
    for name, text in (
        ("resume", "continue an interrupted experiment"),
        ("status", "show progress"),
    ):
        one = subparsers.add_parser(name, help=text)
        one.add_argument("run_dir", type=Path)
    report = subparsers.add_parser("analyze", help="compare matched runs")
    report.add_argument("run_dirs", nargs="+", type=Path)
    report.add_argument("--output", type=Path)
    one = subparsers.add_parser("replay", parents=[common], help="rerun one input")
    one.add_argument("target")
    one.add_argument("input", type=Path)
    one.add_argument("--max-steps", type=int)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.command == "run":
        run_dir = create_experiment(args)
        print("experiment: {}".format(run_dir), flush=True)
        code = execute(run_dir)
        if code == 0:
            print_report(read_json(run_dir / "report.json"))
        return code
    if args.command == "resume":
        run_dir = args.run_dir.resolve()
        code = execute(run_dir)
        if code == 0:
            print_report(read_json(run_dir / "report.json"))
        return code
    if args.command == "status":
        return status(args.run_dir.resolve())
    if args.command == "replay":
        return replay(args)
    report = analyze(args.run_dirs)
    if args.output:
        write_json(args.output.resolve(), report)
    print_report(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
