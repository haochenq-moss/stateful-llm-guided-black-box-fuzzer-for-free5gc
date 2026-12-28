"""Offline statistical analysis of completed experiment CSV logs.

This module is deliberately post-hoc: it reads result files only and is not
imported by the fuzzing runner, controller, proxy, or oracle.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import statistics
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

METRIC_NAMES = (
    "unique_observable_states",
    "unique_transitions",
    "unique_cause_codes",
    "throughput_seq_per_min",
    "valid_nas_pct",
    "rejection_to_pass_pct",
    "ttfb_sec",
    "unique_crashes",
    "unique_logic_deviations",
    "reset_overhead_pct",
    "posthoc_coverage",
)


@dataclass(frozen=True)
class RunMetrics:
    """Metrics derivable from one completed run log."""

    arm: str
    trial: str
    model: str
    steps: int
    unique_observable_states: Optional[float]
    unique_transitions: Optional[float]
    unique_cause_codes: Optional[float]
    throughput_seq_per_min: Optional[float]
    valid_nas_pct: Optional[float]
    rejection_to_pass_pct: Optional[float]
    ttfb_sec: Optional[float]
    unique_crashes: Optional[float]
    unique_logic_deviations: Optional[float]
    reset_overhead_pct: Optional[float]
    posthoc_coverage: Optional[float]
    action_mix_pct: Mapping[str, float]


def _float_values(rows: Sequence[Mapping[str, str]], column: str) -> List[float]:
    values: List[float] = []
    for row in rows:
        raw = row.get(column, "")
        if raw in (None, ""):
            continue
        try:
            value = float(raw)
        except (TypeError, ValueError):
            continue
        if math.isfinite(value):
            values.append(value)
    return values


def _truthy(value: Optional[str]) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "y"}


def _elapsed_seconds(rows: Sequence[Mapping[str, str]]) -> Optional[float]:
    explicit = _float_values(rows, "elapsed_sec")
    if explicit:
        return max(explicit)
    timestamps: List[datetime] = []
    for row in rows:
        raw = row.get("timestamp")
        if not raw:
            continue
        try:
            timestamps.append(datetime.fromisoformat(raw.replace("Z", "+00:00")))
        except ValueError:
            continue
    if len(timestamps) < 2:
        return None
    return max(0.0, (max(timestamps) - min(timestamps)).total_seconds())


def _run_metrics(
    rows: Sequence[Mapping[str, str]],
    *,
    source: Path,
    group_key: Tuple[str, str, str],
) -> RunMetrics:
    arm, trial, model = group_key
    states = [row.get("state", "") for row in rows]
    unique_states = {state for state in states if state}
    transitions = {
        (left, right)
        for left, right in zip(states, states[1:])
        if left and right
    }
    causes = {row.get("cause_code", "") for row in rows if row.get("cause_code", "")}

    valid_values = [row.get("valid_encoded", "") for row in rows]
    valid_values = [value for value in valid_values if value != ""]
    valid_pct = (
        100.0 * sum(_truthy(value) for value in valid_values) / len(valid_values)
        if valid_values
        else None
    )

    repair_values = [row.get("repair_passed", "") for row in rows]
    repair_values = [value for value in repair_values if value != ""]
    repair_pct = (
        100.0 * sum(_truthy(value) for value in repair_values) / len(repair_values)
        if repair_values
        else None
    )

    elapsed = _elapsed_seconds(rows)
    throughput = len(rows) * 60.0 / elapsed if elapsed and elapsed > 0 else None

    crash_rows = [row for row in rows if _truthy(row.get("crashed_or_hung"))]
    crash_ids = {
        row.get("crash_signature") or row.get("crash_id") or row.get("step") or str(index)
        for index, row in enumerate(crash_rows)
    }
    deviation_rows = [row for row in rows if _truthy(row.get("spec_deviation"))]
    deviation_keys = {
        (
            row.get("state", ""),
            row.get("msg_type") or row.get("response_type", ""),
            row.get("security_header", ""),
            row.get("cause_code", ""),
        )
        for row in deviation_rows
    }

    reset_seconds = sum(_float_values(rows, "reset_sec"))
    reset_pct = (
        100.0 * reset_seconds / elapsed
        if elapsed is not None and elapsed > 0 and any(row.get("reset_sec") for row in rows)
        else None
    )

    action_counts = Counter(row.get("action", "unknown") or "unknown" for row in rows)
    action_mix = {
        action: 100.0 * count / len(rows)
        for action, count in sorted(action_counts.items())
    } if rows else {}

    coverage_values = _float_values(rows, "posthoc_coverage")
    if not coverage_values:
        coverage_values = _float_values(rows, "coverage_edges")
    coverage = max(coverage_values) if coverage_values else None

    return RunMetrics(
        arm=arm,
        trial=trial,
        model=model,
        steps=len(rows),
        unique_observable_states=float(len(unique_states)),
        unique_transitions=float(len(transitions)),
        unique_cause_codes=float(len(causes)),
        throughput_seq_per_min=throughput,
        valid_nas_pct=valid_pct,
        rejection_to_pass_pct=repair_pct,
        ttfb_sec=(statistics.mean(_float_values(rows, "ttfb_sec"))
                  if _float_values(rows, "ttfb_sec") else None),
        unique_crashes=float(len(crash_ids)),
        unique_logic_deviations=float(len(deviation_keys)),
        reset_overhead_pct=reset_pct,
        posthoc_coverage=coverage,
        action_mix_pct=action_mix,
    )


def load_run_metrics(paths: Iterable[Path]) -> List[RunMetrics]:
    """Load CSV run files and derive trial-level metrics without target access."""
    metrics: List[RunMetrics] = []
    for path in paths:
        path = Path(path)
        with path.open(newline="", encoding="utf-8") as handle:
            rows = list(csv.DictReader(handle))
        if not rows:
            continue

        grouped: Dict[Tuple[str, str, str], List[Mapping[str, str]]] = defaultdict(list)
        for row in rows:
            arm = row.get("arm") or path.stem.split("_seed", 1)[0]
            trial = row.get("trial") or path.stem
            model = row.get("model") or "unknown"
            grouped[(arm, trial, model)].append(row)
        metrics.extend(
            _run_metrics(group_rows, source=path, group_key=key)
            for key, group_rows in grouped.items()
        )
    return metrics


def _quantile(sorted_values: Sequence[float], probability: float) -> Optional[float]:
    if not sorted_values:
        return None
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    position = (len(sorted_values) - 1) * probability
    lower = math.floor(position)
    upper = math.ceil(position)
    fraction = position - lower
    return float(sorted_values[lower] * (1.0 - fraction) + sorted_values[upper] * fraction)


def describe(values: Sequence[Optional[float]]) -> Dict[str, Optional[float]]:
    """Return n, median, IQR, mean, and sample standard deviation."""
    present = sorted(float(value) for value in values if value is not None and math.isfinite(value))
    if not present:
        return {"n": 0, "median": None, "q1": None, "q3": None, "iqr": None,
                "mean": None, "std": None}
    q1 = _quantile(present, 0.25)
    q3 = _quantile(present, 0.75)
    return {
        "n": len(present),
        "median": statistics.median(present),
        "q1": q1,
        "q3": q3,
        "iqr": q3 - q1 if q1 is not None and q3 is not None else None,
        "mean": statistics.mean(present),
        "std": statistics.stdev(present) if len(present) > 1 else 0.0,
    }


def mann_whitney_u(left: Sequence[float], right: Sequence[float]) -> Dict[str, Optional[float]]:
    """Two-sided tie-corrected normal approximation for the Mann-Whitney U test."""
    if not left or not right:
        return {"u": None, "p_value": None, "a12": None}
    wins = sum(1.0 if a > b else 0.5 if a == b else 0.0 for a in left for b in right)
    pooled = [(value, 0) for value in left] + [(value, 1) for value in right]
    pooled.sort(key=lambda item: item[0])

    rank_sum_left = 0.0
    tie_sum = 0.0
    index = 0
    while index < len(pooled):
        end = index + 1
        while end < len(pooled) and pooled[end][0] == pooled[index][0]:
            end += 1
        average_rank = ((index + 1) + end) / 2.0
        rank_sum_left += sum(average_rank for _, group in pooled[index:end] if group == 0)
        tie_count = end - index
        tie_sum += tie_count**3 - tie_count
        index = end

    n1 = len(left)
    n2 = len(right)
    total = n1 + n2
    u = rank_sum_left - n1 * (n1 + 1) / 2.0
    variance = n1 * n2 / 12.0 * (
        total + 1 - tie_sum / (total * (total - 1))
    ) if total > 1 else 0.0
    if variance <= 0:
        p_value = 1.0 if wins == n1 * n2 / 2 else 0.0
    else:
        distance = max(0.0, abs(u - n1 * n2 / 2.0) - 0.5)
        z = distance / math.sqrt(variance)
        p_value = math.erfc(z / math.sqrt(2.0))
    return {"u": u, "p_value": min(1.0, p_value), "a12": wins / (n1 * n2)}


def summarize(metrics: Sequence[RunMetrics]) -> Dict[str, Any]:
    """Aggregate per-run metrics by arm, preserving unavailable values as null."""
    by_arm: Dict[str, List[RunMetrics]] = defaultdict(list)
    for run in metrics:
        by_arm[run.arm].append(run)
    summary: Dict[str, Any] = {}
    for arm, runs in sorted(by_arm.items()):
        metric_summaries: Dict[str, Any] = {}
        for name in METRIC_NAMES:
            metric_summaries[name] = describe([getattr(run, name) for run in runs])
        actions = sorted({action for run in runs for action in run.action_mix_pct})
        metric_summaries["action_mix_pct"] = {
            action: describe([run.action_mix_pct.get(action) for run in runs])
            for action in actions
        }
        summary[arm] = {"trials": len(runs), "metrics": metric_summaries}
    return summary


def compare_arms(
    metrics: Sequence[RunMetrics],
    primary_arm: str,
    comparison_arms: Sequence[str],
    metric: str = "unique_observable_states",
) -> Dict[str, Any]:
    """Compare trial-level metric distributions using U and Vargha-Delaney A12."""
    output: Dict[str, Any] = {}
    for arm in comparison_arms:
        left = [
            float(getattr(run, metric))
            for run in metrics
            if run.arm == primary_arm and getattr(run, metric) is not None
        ]
        right = [
            float(getattr(run, metric))
            for run in metrics
            if run.arm == arm and getattr(run, metric) is not None
        ]
        output[arm] = {
            "primary_arm": primary_arm,
            "metric": metric,
            **mann_whitney_u(left, right),
            "primary_n": len(left),
            "comparison_n": len(right),
            "significant_p_lt_0_05": (
                mann_whitney_u(left, right)["p_value"] < 0.05
                if left and right else None
            ),
        }
    return output


def _markdown_table(summary: Mapping[str, Any]) -> str:
    rows = ["| Arm | Metric | n | Median [IQR] | Mean +/- SD |", "|---|---|---:|---:|---:|"]
    for arm, arm_data in summary.items():
        for metric, stats in arm_data["metrics"].items():
            if metric == "action_mix_pct":
                continue
            median = stats["median"]
            if median is None:
                med_text, mean_text = "N/A", "N/A"
            else:
                med_text = f"{median:.3f} [{stats['q1']:.3f}, {stats['q3']:.3f}]"
                mean_text = f"{stats['mean']:.3f} +/- {stats['std']:.3f}"
            rows.append(f"| {arm} | {metric} | {stats['n']} | {med_text} | {mean_text} |")
    return "\n".join(rows) + "\n"


def _latex_table(summary: Mapping[str, Any]) -> str:
    rows = [
        r"\begin{tabular}{llrll}",
        r"\toprule Arm & Metric & $n$ & Median [Q1, Q3] & Mean $\pm$ SD \\",
        r"\midrule",
    ]
    for arm, arm_data in summary.items():
        for metric, stats in arm_data["metrics"].items():
            if metric == "action_mix_pct":
                continue
            if stats["median"] is None:
                med_text, mean_text = "N/A", "N/A"
            else:
                med_text = f"{stats['median']:.3f} [{stats['q1']:.3f}, {stats['q3']:.3f}]"
                mean_text = f"{stats['mean']:.3f} $\\pm$ {stats['std']:.3f}"
            rows.append(f"{arm} & {metric} & {stats['n']} & {med_text} & {mean_text} \\\\")
    rows.extend([r"\bottomrule", r"\end{tabular}"])
    return "\n".join(rows) + "\n"


def _write_plots(metrics: Sequence[RunMetrics], rows_by_run: Mapping[Tuple[str, str, str], List[Mapping[str, str]]], out_dir: Path) -> None:
    try:
        import matplotlib.pyplot as plt
    except ImportError as exc:
        raise RuntimeError("Plot generation requires the optional extra: uv sync --extra analysis") from exc

    arms = sorted({run.arm for run in metrics})
    colors = {arm: plt.get_cmap("tab10")(index % 10) for index, arm in enumerate(arms)}

    fig, axis = plt.subplots()
    for key, rows in rows_by_run.items():
        arm = key[0]
        seen: set[str] = set()
        x_values: List[float] = []
        y_values: List[int] = []
        for index, row in enumerate(rows):
            elapsed = row.get("elapsed_sec", "")
            try:
                x = float(elapsed) if elapsed else float(row.get("step", index))
            except ValueError:
                x = float(index)
            state = row.get("state", "")
            if state:
                seen.add(state)
            x_values.append(x)
            y_values.append(len(seen))
        axis.plot(x_values, y_values, alpha=0.65, color=colors[arm], label=arm)
    axis.set(xlabel="Elapsed seconds (or step when unavailable)", ylabel="Cumulative unique states", title="Observable states over time")
    _dedupe_legend(axis)
    _save_figure(fig, out_dir / "observable_states_over_time")

    fig, axis = plt.subplots()
    for key, rows in rows_by_run.items():
        arm = key[0]
        bug_total = 0
        cause_seen: set[str] = set()
        x_values, bugs, causes = [], [], []
        for index, row in enumerate(rows):
            try:
                x = float(row.get("elapsed_sec") or row.get("step") or index)
            except ValueError:
                x = float(index)
            bug_total += int(_truthy(row.get("crashed_or_hung")) or _truthy(row.get("spec_deviation")))
            cause = row.get("cause_code", "")
            if cause:
                cause_seen.add(cause)
            x_values.append(x)
            bugs.append(bug_total)
            causes.append(len(cause_seen))
        axis.plot(x_values, bugs, color=colors[arm], alpha=0.7, label=f"{arm} bugs")
        axis.plot(x_values, causes, color=colors[arm], alpha=0.7, linestyle="--", label=f"{arm} causes")
    axis.set(xlabel="Elapsed seconds (or step when unavailable)", ylabel="Cumulative count", title="Crashes/deviations and causes over time")
    _dedupe_legend(axis)
    _save_figure(fig, out_dir / "cumulative_bugs_causes")

    actions = sorted({action for run in metrics for action in run.action_mix_pct})
    fig, axis = plt.subplots()
    bottoms = [0.0] * len(arms)
    for action in actions:
        heights = []
        for arm in arms:
            vals = [run.action_mix_pct.get(action, 0.0) for run in metrics if run.arm == arm]
            heights.append(statistics.mean(vals) if vals else 0.0)
        axis.bar(arms, heights, bottom=bottoms, label=action)
        bottoms = [base + height for base, height in zip(bottoms, heights)]
    axis.set(ylabel="Mean action share (%)", title="Action mix by arm", ylim=(0, 100))
    axis.tick_params(axis="x", labelrotation=25)
    axis.legend()
    _save_figure(fig, out_dir / "action_mix")

    latency_by_arm: Dict[str, List[float]] = defaultdict(list)
    for key, rows in rows_by_run.items():
        latency_by_arm[key[0]].extend(_float_values(rows, "llm_latency_sec"))
    fig, axis = plt.subplots()
    plotted_arms = [arm for arm in arms if latency_by_arm[arm]]
    if plotted_arms:
        axis.boxplot([latency_by_arm[arm] for arm in plotted_arms], tick_labels=plotted_arms)
    else:
        axis.text(0.5, 0.5, "No LLM latency values in inputs", ha="center", va="center")
        axis.set_xticks([])
    axis.set(ylabel="Seconds", title="LLM request latency distribution")
    axis.tick_params(axis="x", labelrotation=25)
    _save_figure(fig, out_dir / "llm_latency_distribution")


def _dedupe_legend(axis: Any) -> None:
    handles, labels = axis.get_legend_handles_labels()
    unique: Dict[str, Any] = {}
    for handle, label in zip(handles, labels):
        unique.setdefault(label, handle)
    if unique:
        axis.legend(unique.values(), unique.keys())


def _save_figure(fig: Any, base_path: Path) -> None:
    fig.tight_layout()
    fig.savefig(base_path.with_suffix(".png"), dpi=160)
    fig.savefig(base_path.with_suffix(".pdf"))
    import matplotlib.pyplot as plt

    plt.close(fig)


def analyze_files(
    inputs: Sequence[Path],
    output_dir: Path,
    *,
    primary_arm: str = "bandit_primary_llm",
    comparison_arms: Sequence[str] = ("corecrisis_baseline", "q_learning"),
    make_plots: bool = True,
) -> Dict[str, Any]:
    """Analyze completed CSVs and write JSON/Markdown/LaTeX and optional plots."""
    output_dir.mkdir(parents=True, exist_ok=True)
    metrics = load_run_metrics(inputs)
    if not metrics:
        raise ValueError("No non-empty CSV runs found in the supplied inputs")
    summary = summarize(metrics)
    comparisons = compare_arms(metrics, primary_arm, comparison_arms)
    payload = {
        "analysis_scope": "post_hoc_only",
        "input_files": [str(Path(path)) for path in inputs],
        "runs": [asdict(run) for run in metrics],
        "summary": summary,
        "comparisons": comparisons,
        "unavailable_metric_notes": {
            "rejection_to_pass_pct": "Requires a repair_passed column.",
            "ttfb_sec": "Requires a ttfb_sec column; llm_latency_sec is full request latency, not TTFB.",
            "reset_overhead_pct": "Requires reset_sec and elapsed_sec (or a multi-row timestamp span).",
            "posthoc_coverage": "Requires posthoc_coverage or coverage_edges in post-run logs.",
            "unique_logic_deviations": "Uses msg_type/security_header when present; otherwise response_type is a proxy.",
            "unique_transitions": "Inferred from consecutive state values in the CSV; explicit next_state is preferable.",
        },
    }
    (output_dir / "summary.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    (output_dir / "summary.md").write_text(_markdown_table(summary), encoding="utf-8")
    (output_dir / "summary.tex").write_text(_latex_table(summary), encoding="utf-8")

    if make_plots:
        raw_by_key: Dict[Tuple[str, str, str], List[Mapping[str, str]]] = defaultdict(list)
        for path in inputs:
            with Path(path).open(newline="", encoding="utf-8") as handle:
                rows = list(csv.DictReader(handle))
            for row in rows:
                key = (
                    row.get("arm") or Path(path).stem.split("_seed", 1)[0],
                    row.get("trial") or Path(path).stem,
                    row.get("model") or "unknown",
                )
                raw_by_key[key].append(row)
        _write_plots(metrics, raw_by_key, output_dir)
    return payload


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Post-hoc analysis of completed fuzzer CSV logs")
    parser.add_argument("inputs", nargs="+", type=Path, help="Completed per-run CSV files")
    parser.add_argument("--output-dir", type=Path, default=Path("analysis"))
    parser.add_argument("--primary-arm", default="bandit_primary_llm")
    parser.add_argument(
        "--compare-arms", default="corecrisis_baseline,q_learning",
        help="Comma-separated arm names compared with the primary arm.",
    )
    parser.add_argument("--no-plots", action="store_true")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    result = analyze_files(
        args.inputs,
        args.output_dir,
        primary_arm=args.primary_arm,
        comparison_arms=tuple(item for item in args.compare_arms.split(",") if item),
        make_plots=not args.no_plots,
    )
    print(json.dumps({"output_dir": str(args.output_dir), "arms": list(result["summary"])}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())