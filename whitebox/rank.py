#!/usr/bin/env python3
"""Build the AMF/SMF source and service graph and rank its functions.

Centrality is a target-prioritization heuristic, not a vulnerability score.
No function is removed from the output because it ranks low.
"""

import argparse
import csv
import json
import random
import subprocess
import sys
import tempfile
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

import campaign

ROOT = Path(__file__).resolve().parent
AMF = "github.com/free5gc/amf/internal/"
ENTRY = "amf:" + AMF + "nas.HandleNAS"
ALGORITHMS = ("vta", "cha")
MEASURES = ("degree", "betweenness", "pagerank")
# Existing upstream AMF targets, their entry points, and the functions their
# fixtures and seed builders call directly (read from the fuzz_test.go files).
NASMSG = "github.com/free5gc/nas/message."
MOCKS = "github.com/free5gc/amf/pkg/service."
HANDLER_FIXTURE = (
    AMF + "context.GetSelf",
    "(*" + AMF + "context.AMFContext).NewAmfUe",
    "(*github.com/free5gc/nas/ie.MobileId5GS).UnmarshalBinary",
    "(*" + NASMSG + "RegReq).MarshalBinary",
)
TARGETS = {
    "FuzzHandleNAS": {
        "package": "./internal/nas/",
        "entry": ENTRY,
        "fixture": HANDLER_FIXTURE
        + (
            "(*" + NASMSG + "DeregReqUEOrig).MarshalBinary",
            "(*" + NASMSG + "SvcReq).MarshalBinary",
        ),
    },
    "FuzzHandleNAS2": {
        "package": "./internal/nas/",
        "entry": ENTRY,
        "fixture": HANDLER_FIXTURE
        + (
            "(*" + NASMSG + "IdRsp).MarshalBinary",
            "(*" + NASMSG + "AuthRsp).MarshalBinary",
            "(*" + NASMSG + "AuthFailure).MarshalBinary",
            "(*" + NASMSG + "Status5GMM).MarshalBinary",
            AMF + "sbi/consumer.NewConsumer",
            MOCKS + "NewMockAmfAppInterface",
            "(*" + MOCKS + "MockAmfAppInterface).EXPECT",
            "(*" + MOCKS + "MockAmfAppInterfaceMockRecorder).Consumer",
        ),
    },
    "FuzzNASSecurity": {
        "package": "./internal/nas/nas_security/",
        "entry": "amf:" + AMF + "nas/nas_security.Decode",
        "fixture": (NASMSG + "NewSecCtx",),
    },
}


def reachable(adjacency, roots):
    seen = {root for root in roots if root in adjacency}
    queue = deque(seen)
    while queue:
        for target in adjacency[queue.popleft()]:
            if target not in seen:
                seen.add(target)
                queue.append(target)
    return seen


def degree(adjacency):
    scores = {node: len(targets) for node, targets in adjacency.items()}
    for targets in adjacency.values():
        for target in targets:
            scores[target] += 1
    return scores


def pagerank(adjacency, damping=0.85, tolerance=1e-10, limit=200):
    """Rank flows from caller to callee, so widely called functions score high."""
    count = len(adjacency)
    scores = dict.fromkeys(adjacency, 1.0 / count)
    for _ in range(limit):
        dangling = sum(scores[n] for n, targets in adjacency.items() if not targets)
        base = (1 - damping + damping * dangling) / count
        updated = dict.fromkeys(adjacency, base)
        for node, targets in adjacency.items():
            for target in targets:
                updated[target] += damping * scores[node] / len(targets)
        change = sum(abs(updated[n] - scores[n]) for n in adjacency)
        scores = updated
        if change < tolerance:
            break
    return scores


def betweenness(adjacency):
    """Exact directed, unweighted betweenness (Brandes)."""
    scores = dict.fromkeys(adjacency, 0.0)
    for source in adjacency:
        order, parents = [], {source: []}
        paths, distance = {source: 1}, {source: 0}
        queue = deque([source])
        while queue:
            node = queue.popleft()
            order.append(node)
            for target in adjacency[node]:
                if target not in distance:
                    distance[target] = distance[node] + 1
                    paths[target], parents[target] = 0, []
                    queue.append(target)
                if distance[target] == distance[node] + 1:
                    paths[target] += paths[node]
                    parents[target].append(node)
        dependency = dict.fromkeys(order, 0.0)
        for node in reversed(order):
            for parent in parents[node]:
                dependency[parent] += paths[parent] / paths[node] * (1 + dependency[node])
            if node != source:
                scores[node] += dependency[node]
    return scores


def scores_for(adjacency):
    return {
        "degree": degree(adjacency),
        "betweenness": betweenness(adjacency),
        "pagerank": pagerank(adjacency),
    }


def top(scores, k):
    """The k best functions; service operation nodes are not fuzz targets."""
    functions = [node for node in scores if not node.startswith("op:")]
    return sorted(functions, key=lambda node: (-scores[node], node))[:k]


def jaccard(left, right):
    union = set(left) | set(right)
    return len(set(left) & set(right)) / len(union) if union else 1.0


def without_edges(adjacency, fraction, seed):
    edges = sorted((s, t) for s, targets in adjacency.items() for t in targets)
    removed = set(random.Random(seed).sample(edges, int(len(edges) * fraction)))
    return {
        source: [t for t in targets if (source, t) not in removed]
        for source, targets in adjacency.items()
    }


def combine(graphs, services):
    """Join per-process graphs; processes connect only through service edges."""
    nodes, adjacency, kinds = {}, {}, {}

    def add(source, target, kind):
        adjacency.setdefault(source, set()).add(target)
        adjacency.setdefault(target, set())
        kinds[kind] = kinds.get(kind, 0) + 1

    for process, graph in sorted(graphs.items()):
        for node in graph["nodes"]:
            key = process + ":" + node["id"]
            nodes[key] = dict(node, process=process)
            adjacency.setdefault(key, set())
        for edge in graph["edges"]:
            kind = "async-" + edge["kind"] if edge["async"] else edge["kind"]
            add(process + ":" + edge["from"], process + ":" + edge["to"], kind)
    operations = set()
    for process, graph in sorted(graphs.items()):
        for call in graph["service_calls"]:
            name = "{nf}/{service}.{operation}".format(**call)
            operations.add(name)
            add(process + ":" + call["from"], "op:" + name, "service-client")
    for name, mapping in sorted(services.items()):
        handler = name.split("/")[0] + ":" + mapping["handler"]
        if handler not in nodes:
            raise ValueError("services.json names an unknown handler: " + handler)
        if name in operations:
            add("op:" + name, handler, "service-server")
    return nodes, {n: sorted(t) for n, t in adjacency.items()}, kinds


def parse_cover_func(text):
    """Return (file, line) of functions with any executed statement."""
    executed = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[0] == "total:" or parts[-1] == "0.0%":
            continue
        path, number = parts[0].rstrip(":").rsplit(":", 1)
        executed.add((path, int(number)))
    return executed


def go(arguments, cwd):
    env = campaign.go_env()
    env["GOFLAGS"] = "-mod=readonly"
    return subprocess.run(
        arguments, cwd=str(cwd), env=env, text=True, stdout=subprocess.PIPE, check=True
    ).stdout


def patterns_for(nf_root):
    local = ["./cmd/...", "./internal/...", "./pkg/..."]
    dependencies = go(["go", "list", "-deps", *local], nf_root).split()
    # Listed explicitly: a wildcard would need uncached modules.
    wanted = [
        name
        for name in dependencies
        if name.startswith("github.com/free5gc/nas/")
        or name == "github.com/free5gc/util/fsm"
    ]
    return local + wanted


def extract(free5gc_root, workdir, output_dir):
    binary = workdir / "callgraph"
    go(["go", "build", "-o", str(binary), "."], ROOT / "callgraph")
    graphs, patterns = {}, {}
    for nf in ("amf", "smf"):
        nf_root = free5gc_root / "NFs" / nf
        patterns[nf] = patterns_for(nf_root)
        for algorithm in ALGORITHMS:
            text = go(
                [str(binary), "-dir", ".", "-algo", algorithm, *patterns[nf]], nf_root
            )
            (output_dir / "{}-{}.json".format(nf, algorithm)).write_text(
                text, encoding="utf-8"
            )
            graphs[nf, algorithm] = json.loads(text)
    return graphs, patterns


def observe(free5gc_root, workdir, patterns):
    """Run each existing AMF target on its seeds only and record what executed."""
    amf = free5gc_root / "NFs" / "amf"
    executed = {}
    for name, target in TARGETS.items():
        profile = workdir / (name + ".cover")
        go(
            [
                "go",
                "test",
                "-p=1",
                "-vet=off",
                "-count=1",
                "-run=^{}$".format(name),
                "-coverpkg="
                + ",".join(p for p in patterns if p != "./cmd/..."),
                "-coverprofile=" + str(profile),
                target["package"],
            ],
            amf,
        )
        executed[name] = parse_cover_func(
            go(["go", "tool", "cover", "-func=" + str(profile)], amf)
        )
    return executed


def analyze(nodes, adjacency, cha_adjacency, executed, k, seeds):
    scope = reachable(adjacency, [ENTRY])
    subgraph = {n: [t for t in adjacency[n] if t in scope] for n in scope}
    scores = scores_for(subgraph)
    functions = [n for n in scope if not n.startswith("op:")]
    by_location = {
        (node["file"], node["line"]): key
        for key, node in nodes.items()
        if node["process"] == "amf"
    }

    observed, seen_by_any = {}, set()
    for name, locations in executed.items():
        ran = {by_location[x] for x in locations if x in by_location}
        ran = {key for key in ran if not nodes[key]["name"].startswith("init")}
        seen_by_any |= ran
        entry = TARGETS[name]["entry"]
        from_entry = reachable(adjacency, [entry])
        from_fixture = reachable(
            adjacency, ["amf:" + f for f in TARGETS[name]["fixture"]]
        )
        amf_reachable = {n for n in from_entry if n.startswith("amf:")}
        observed[name] = {
            "entry": entry,
            "executed_functions": len(ran),
            "reachable_amf_functions": len(amf_reachable),
            "executed_reachable": len(ran & amf_reachable),
            "explained_by_fixture_only": len((ran & from_fixture) - amf_reachable),
            "possible_missed_paths": sorted(ran - amf_reachable - from_fixture),
        }

    amf_functions = [n for n in functions if n.startswith("amf:")]
    result = {
        "entry": ENTRY,
        "reachable_nodes": len(scope),
        "reachable_functions": {
            process: sum(n.startswith(process + ":") for n in functions)
            for process in ("amf", "smf")
        },
        "service_operations": sorted(n[3:] for n in scope if n.startswith("op:")),
        "top": {m: top(scores[m], k) for m in MEASURES},
        "agreement_jaccard": {
            "{}~{}".format(a, b): jaccard(top(scores[a], k), top(scores[b], k))
            for i, a in enumerate(MEASURES)
            for b in MEASURES[i + 1 :]
        },
        "random_jaccard_expectation": k / (2 * len(functions) - k),
        "observed": observed,
        "ranking_vs_execution": {
            "note": "Executed means run by any existing AMF target's seeds; SMF "
            "was not executed, so only AMF functions are compared.",
            "executed_share_all_reachable_amf": len(seen_by_any & set(amf_functions))
            / len(amf_functions),
            "executed_share_top": {},
            "top_never_executed": {},
        },
    }
    for measure in MEASURES:
        best = top({n: scores[measure][n] for n in amf_functions}, k)
        comparison = result["ranking_vs_execution"]
        comparison["executed_share_top"][measure] = len(seen_by_any & set(best)) / len(
            best
        )
        comparison["top_never_executed"][measure] = [
            n for n in best if n not in seen_by_any
        ]

    sensitivity = {}
    for fraction in (0.1, 0.3):
        overlaps = {m: [] for m in MEASURES}
        for seed in range(seeds):
            damaged = scores_for(without_edges(subgraph, fraction, seed))
            for measure in MEASURES:
                overlaps[measure].append(
                    jaccard(top(scores[measure], k), top(damaged[measure], k))
                )
        sensitivity["remove_{}pct_edges".format(int(fraction * 100))] = {
            m: sum(v) / len(v) for m, v in overlaps.items()
        }
    result["sensitivity_top_jaccard"] = sensitivity

    cha_scope = reachable(cha_adjacency, [ENTRY])
    cha_scores = scores_for(
        {n: [t for t in cha_adjacency[n] if t in cha_scope] for n in cha_scope}
    )
    result["graph_design"] = {
        "cha_reachable_nodes": len(cha_scope),
        "vta_top_vs_cha_top_jaccard": {
            m: jaccard(top(scores[m], k), top(cha_scores[m], k)) for m in MEASURES
        },
    }
    return result, scores, seen_by_any


def write_ranking(path, nodes, scores, executed):
    ranks = {
        m: {n: i + 1 for i, n in enumerate(top(scores[m], len(scores[m])))}
        for m in MEASURES
    }
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(
            ["node", "process", "file", "line", "reachable_from_entry"]
            + ["executed_by_amf_targets"]
            + [prefix + m for m in MEASURES for prefix in ("", "rank_")]
        )
        for key, node in sorted(nodes.items()):
            row = [key, node["process"], node["file"], node["line"]]
            row += [key in scores["degree"], key in executed]
            for measure in MEASURES:
                row += [scores[measure].get(key, ""), ranks[measure].get(key, "")]
            writer.writerow(row)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--free5gc-root", type=Path, default=campaign.FREE5GC_ROOT)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "results" / "graph")
    parser.add_argument("--top", type=int, default=20)
    parser.add_argument("--removal-seeds", type=int, default=10)
    args = parser.parse_args(argv)
    free5gc_root = args.free5gc_root.resolve()
    observed_checkout = campaign.observe_checkout(free5gc_root)
    mismatches = campaign.pin_mismatches(observed_checkout)
    if mismatches:
        raise SystemExit("Differs from pins.json:\n" + "\n".join(mismatches))
    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="nas-graph-") as temp:
        graphs, patterns = extract(free5gc_root, Path(temp), output_dir)
        executed = observe(free5gc_root, Path(temp), patterns["amf"])

    services = json.loads(
        (ROOT / "callgraph" / "services.json").read_text(encoding="utf-8")
    )
    combined = {
        algorithm: combine(
            {nf: graphs[nf, algorithm] for nf in ("amf", "smf")}, services
        )
        for algorithm in ALGORITHMS
    }
    nodes, adjacency, kinds = combined["vta"]
    result, scores, seen = analyze(
        nodes, adjacency, combined["cha"][1], executed, args.top, args.removal_seeds
    )
    result.update(
        created_at_utc=datetime.now(timezone.utc).isoformat(),
        checkout=observed_checkout,
        settings={nf: graphs[nf, "vta"]["settings"] for nf in ("amf", "smf")},
        top_k=args.top,
        removal_seeds=args.removal_seeds,
        graph_nodes=len(adjacency),
        graph_edges_by_kind=kinds,
        dynamic_service_observations="not collected: no running testbed",
    )
    (output_dir / "summary.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    write_ranking(output_dir / "ranking.csv", nodes, scores, seen)
    print(json.dumps({k: v for k, v in result.items() if k != "top"}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
