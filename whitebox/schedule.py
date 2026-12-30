#!/usr/bin/env python3
"""Split one fuzzing budget among the AMF targets and compare the policies.

The scheduler only decides how long each target runs. Go's mutation and
coverage feedback inside a run are unchanged.

A target's graph features come from the functions its seeds execute plus their
direct AMF callees. Each function's centrality is divided by the number of
targets that have it, so shared code counts once across the targets.
"""

import argparse
import json
import random
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import campaign
import rank

ROOT = Path(__file__).resolve().parent
ARMS = ("amf-registration", "amf-authentication", "amf-session", "amf-security")
POLICIES = ("uniform", "graph", "random")


def load_graph(graph_dir):
    """The VTA graph of rank.py, restricted to what HandleNAS can reach."""
    summary = json.loads((graph_dir / "summary.json").read_text(encoding="utf-8"))
    mismatches = campaign.pin_mismatches(summary["checkout"])
    if mismatches:
        raise SystemExit("Re-run rank.py; its graph is stale:\n" + "\n".join(mismatches))
    graphs = {
        nf: json.loads(
            (graph_dir / "{}-vta.json".format(nf)).read_text(encoding="utf-8")
        )
        for nf in ("amf", "smf")
    }
    services = json.loads(
        (ROOT / "callgraph" / "services.json").read_text(encoding="utf-8")
    )
    nodes, adjacency, _ = rank.combine(graphs, services)
    scope = rank.reachable(adjacency, [rank.ENTRY])
    subgraph = {n: [t for t in adjacency[n] if t in scope] for n in scope}
    return nodes, subgraph, rank.scores_for(subgraph)


def seed_coverage(arm, free5gc_root, work):
    """(file, line) of the functions that one target's seeds execute."""
    package_dir = campaign.prepare_target(work, arm, [], free5gc_root)
    command = [
        "go",
        "test",
        *campaign.go_test_flags(arm),
        "-run=^{}$".format(campaign.AMF_ARMS[arm]["target"]),
        "-count=1",
        "-coverpkg={}".format(campaign.AMF_COVER_PACKAGES),
        "-coverprofile=cover.out",
    ]
    log = work / "seeds.log"
    code, _ = campaign.run_command(command, package_dir, campaign.go_env(), log)
    if code != 0:
        raise SystemExit(
            "Seed coverage failed for {}:\n{}".format(
                arm, log.read_text(encoding="utf-8", errors="replace")[-2000:]
            )
        )
    report = subprocess.run(
        ["go", "tool", "cover", "-func=cover.out"],
        cwd=str(package_dir),
        env=campaign.go_env(),
        text=True,
        stdout=subprocess.PIPE,
        check=True,
    ).stdout
    return rank.parse_cover_func(report)


def neighbourhood(executed, adjacency):
    """Executed functions and their direct callees, inside the AMF only."""
    near = set(executed)
    for node in executed:
        near.update(adjacency.get(node, ()))
    # An AMF target cannot execute SMF code, and op: nodes are not functions.
    return {node for node in near if node.startswith("amf:") and node in adjacency}


def target_scores(neighbourhoods, centrality):
    sharing = Counter(n for near in neighbourhoods.values() for n in near)
    return {
        arm: sum(centrality[n] / sharing[n] for n in near)
        for arm, near in neighbourhoods.items()
    }


def allocate(scores, budget, floor_fraction):
    """Whole seconds per target: a guaranteed floor, the rest by score."""
    count = len(scores)
    floor = max(1, int(floor_fraction * budget / count))
    remaining = budget - floor * count
    if remaining < 0:
        raise ValueError("budget is too small for {} targets".format(count))
    total = sum(scores.values())
    exact = {
        arm: remaining * (score / total if total else 1 / count)
        for arm, score in scores.items()
    }
    seconds = {arm: floor + int(value) for arm, value in exact.items()}
    # Largest remainders get the seconds lost to rounding.
    order = sorted(exact, key=lambda arm: (int(exact[arm]) - exact[arm], arm))
    for arm in order[: budget - sum(seconds.values())]:
        seconds[arm] += 1
    return seconds


def build_plan(args, work_root):
    started = time.monotonic()
    nodes, adjacency, centrality = load_graph(args.graph_dir.resolve())
    features, neighbourhoods = {}, {}
    for arm in ARMS:
        work = work_root / arm
        work.mkdir()
        locations = seed_coverage(arm, args.free5gc_root, work)
        executed = {
            key
            for key, node in nodes.items()
            if node["process"] == "amf"
            and (node["file"], node["line"]) in locations
            and key in adjacency
        }
        neighbourhoods[arm] = neighbourhood(executed, adjacency)
        features[arm] = {"seed_executed_functions": len(executed)}

    sharing = Counter(n for near in neighbourhoods.values() for n in near)
    scores = {
        measure: target_scores(neighbourhoods, centrality[measure])
        for measure in rank.MEASURES
    }
    for arm in ARMS:
        best = sorted(
            neighbourhoods[arm],
            key=lambda n: (-centrality[args.measure][n] / sharing[n], n),
        )[:5]
        features[arm].update(
            neighbourhood_functions=len(neighbourhoods[arm]),
            functions_only_this_target_has=sum(
                sharing[n] == 1 for n in neighbourhoods[arm]
            ),
            score={m: scores[m][arm] for m in rank.MEASURES},
            top_contributors=best,
        )

    rng = random.Random(args.order_seed)
    allocations = {
        "uniform": allocate(dict.fromkeys(ARMS, 0), args.budget, args.floor),
        "random": allocate(
            {arm: rng.random() for arm in ARMS}, args.budget, args.floor
        ),
    }
    by_measure = {
        m: allocate(scores[m], args.budget, args.floor) for m in rank.MEASURES
    }
    allocations["graph"] = by_measure[args.measure]
    total = sum(scores[args.measure].values())
    reasons = {
        arm: (
            "{:.0%} of the {} score; {} functions near its seeds, {} of them "
            "near no other target".format(
                scores[args.measure][arm] / total if total else 0,
                args.measure,
                features[arm]["neighbourhood_functions"],
                features[arm]["functions_only_this_target_has"],
            )
        )
        for arm in ARMS
    }
    return {
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "budget_seconds": args.budget,
        "floor_fraction_of_uniform_share": args.floor,
        "measure": args.measure,
        "order_seed": args.order_seed,
        "features": features,
        "graph_reasons": reasons,
        "allocations": allocations,
        "graph_allocation_by_measure": by_measure,
        "feature_overhead_seconds": round(time.monotonic() - started, 1),
    }


def run_slot(arm, seconds, slot_dir, args):
    """One ordinary campaign and its corpus-replay coverage, as subprocesses."""
    slot_dir.mkdir(parents=True)
    command = [sys.executable, str(ROOT / "campaign.py")]
    with (slot_dir / "slot.log").open("w", encoding="utf-8") as log:
        subprocess.run(
            command
            + ["run", "--arm", arm, "--seconds", str(seconds)]
            + ["--free5gc-root", str(args.free5gc_root)]
            + ["--output-dir", str(slot_dir)],
            stdout=log,
            stderr=subprocess.STDOUT,
            check=False,
        )
        runs = [p.parent for p in slot_dir.glob("*/campaign.json")]
        if len(runs) != 1:
            return {"arm": arm, "seconds": seconds, "error": "no campaign manifest"}
        subprocess.run(
            command + ["coverage", str(runs[0])],
            stdout=log,
            stderr=subprocess.STDOUT,
            check=False,
        )
    manifest = json.loads((runs[0] / "campaign.json").read_text(encoding="utf-8"))
    result = {
        "arm": arm,
        "seconds": seconds,
        "run_dir": str(runs[0]),
        "exit_code": manifest["exit_code"],
        "executions": manifest["executions_last_reported"],
        "candidates": len(manifest.get("candidate_records", [])),
    }
    coverage_path = runs[0] / "coverage.json"
    if not coverage_path.is_file():
        return dict(result, error="no coverage")
    coverage = json.loads(coverage_path.read_text(encoding="utf-8"))
    result["executed_locations"] = coverage["executed_locations"]
    return result


def summarize(schedules):
    """Per policy, functions covered by the union of its targets' corpora."""
    summary = {}
    for schedule in schedules:
        entry = summary.setdefault(
            schedule["policy"],
            {
                "union_functions": [],
                "executions": [],
                "incomplete_schedules": 0,
                "failed_slots": 0,
            },
        )
        slots = schedule["slots"]
        entry["failed_slots"] += sum(s.get("exit_code", 1) != 0 for s in slots)
        # A schedule with a failed slot did not get its full budget.
        if any(s.get("exit_code") != 0 or "error" in s for s in slots):
            entry["incomplete_schedules"] += 1
            continue
        union = set().union(*(s["executed_locations"] for s in slots))
        entry["union_functions"].append(len(union))
        entry["executions"].append(sum(s["executions"] or 0 for s in slots))
    for entry in summary.values():
        values = entry["union_functions"]
        entry["median_union_functions"] = statistics.median(values) if values else None
    return summary


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def compare(args, plan, run_dir, slot_runner=run_slot):
    rng = random.Random(args.order_seed)
    result = {
        "outcome": "functions executed by the union of the four targets' saved "
        "corpora (same packages for every policy)",
        "plan": "plan.json",
        "schedules": [],
    }
    for repeat in range(1, args.repeats + 1):
        # Alternate which policy goes first; both use the same target order.
        policies = list(args.policies)
        arms = list(ARMS)
        rng.shuffle(arms)
        if repeat % 2 == 0:
            policies.reverse()
        for policy in policies:
            schedule = {"repeat": repeat, "policy": policy, "slots": []}
            result["schedules"].append(schedule)
            for arm in arms:
                slot = slot_runner(
                    arm,
                    plan["allocations"][policy][arm],
                    run_dir / "r{}-{}".format(repeat, policy) / arm,
                    args,
                )
                schedule["slots"].append(slot)
                print(
                    repeat,
                    policy,
                    {k: v for k, v in slot.items() if k != "executed_locations"},
                    flush=True,
                )
                write_json(run_dir / "comparison.json", result)
    result["summary"] = summarize(result["schedules"])
    result["limitations"] = [
        "No significance test; see the raw per-repeat values.",
        "Fuzz seconds are equal per schedule; build and replay time are not budgeted.",
        "Function coverage is not statement coverage or a count of faults.",
        "Allocation is fixed before the runs; it does not adapt to results.",
    ]
    write_json(run_dir / "comparison.json", result)
    return result


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("plan", "compare"))
    parser.add_argument("--budget", type=int, default=120, help="fuzz seconds")
    parser.add_argument(
        "--measure",
        choices=rank.MEASURES,
        default="degree",
        help="degree is the default: it was the most stable in rank.py's test",
    )
    parser.add_argument(
        "--floor",
        type=float,
        default=0.25,
        help="share of the uniform slot that every target is guaranteed",
    )
    parser.add_argument("--repeats", type=int, default=2)
    parser.add_argument("--order-seed", type=int, default=1)
    parser.add_argument(
        "--policies", nargs="+", choices=POLICIES, default=["uniform", "graph"]
    )
    parser.add_argument("--free5gc-root", type=Path, default=campaign.FREE5GC_ROOT)
    parser.add_argument("--graph-dir", type=Path, default=ROOT / "results" / "graph")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "results" / "schedule")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    args.free5gc_root = args.free5gc_root.resolve()
    if args.repeats < 1 or not 0 <= args.floor <= 1:
        raise SystemExit("--repeats must be positive and --floor between 0 and 1")
    mismatches = campaign.pin_mismatches(campaign.observe_checkout(args.free5gc_root))
    if mismatches:
        raise SystemExit("Differs from pins.json:\n" + "\n".join(mismatches))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = args.output_dir.resolve() / "{}_{}".format(stamp, args.command)
    run_dir.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix="nas-schedule-") as temp:
        plan = build_plan(args, Path(temp))
    write_json(run_dir / "plan.json", plan)
    for arm in ARMS:
        print(
            "{:20} uniform {:4}s  graph {:4}s  {}".format(
                arm,
                plan["allocations"]["uniform"][arm],
                plan["allocations"]["graph"][arm],
                plan["graph_reasons"][arm],
            )
        )
    print("plan: {}".format(run_dir / "plan.json"))
    if args.command == "compare":
        print(json.dumps(compare(args, plan, run_dir)["summary"], indent=2))
        print("comparison: {}".format(run_dir / "comparison.json"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
