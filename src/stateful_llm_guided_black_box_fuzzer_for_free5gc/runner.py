"""
Experiment Logger & CLI Runner (`runner.py`).

Runs the stateful black-box fuzzing loop with configurable controllers,
ablation flags, deterministic seeding, Dual Oracle evaluation, and
timestamped CSV experiment logging.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .controllers import (
    ACTION_COST,
    ACTIONS,
    ActionName,
    ContextualBanditController,
    ControllerProtocol,
    FixedScheduleController,
    QLearningController,
    RandomController,
)
from .llm_client import (
    DEFAULT_OLLAMA_URL,
    EXPLORE_TEMPERATURE,
    REFINE_TEMPERATURE,
    OllamaClient,
    build_explore_prompt,
    build_refine_prompt,
)
from .nas_encoder import NASEncoder
from .nas_schema_and_controller import (
    ExecutionFeedback,
    ObservableState,
    SemanticStateTracker,
    TraceRecord,
    mutate_grammar_and_sec_header,
    reorder_or_replay,
)
from .oracle import DualOracle
from .spec_rag import SpecRAG
from .ue_proxy import BaseUEProxy, MockUEProxy

CSV_COLUMNS: Tuple[str, ...] = (
    "step",
    "timestamp",
    "state",
    "action",
    "response_type",
    "cause_code",
    "valid_encoded",
    "llm_latency_sec",
    "crashed_or_hung",
    "spec_deviation",
    "reward",
    "r_new",
    "r_depth",
    "r_bug",
    "r_cost",
)


@dataclass(frozen=True)
class ExperimentConfig:
    """Configuration for a single black-box fuzzing experiment run."""

    controller: str = "ucb"
    model: str = "qwen3:14b"
    budget_steps: int = 100
    seed: int = 42
    use_rag: bool = True
    use_state_context: bool = True
    use_live_context: bool = True
    delta_cost: float = 0.8
    disabled_actions: Tuple[ActionName, ...] = ()
    output_dir: Path = Path("results")
    ollama_url: str = DEFAULT_OLLAMA_URL
    ollama_timeout_sec: float = 180.0
    mock_llm: bool = False


def build_controller(cfg: ExperimentConfig) -> ControllerProtocol:
    """Instantiate the requested controller with ablation settings."""
    enabled_actions: Tuple[ActionName, ...] = tuple(
        a for a in ACTIONS if a not in cfg.disabled_actions
    )
    if not enabled_actions:
        raise ValueError("Cannot disable all actions; at least one action must remain enabled.")

    name = cfg.controller.lower()
    if name == "ucb":
        return ContextualBanditController(
            actions=enabled_actions,
            delta_cost=cfg.delta_cost,
            use_state_context=cfg.use_state_context,
        )
    if name == "qlearning":
        return QLearningController(
            actions=enabled_actions,
            delta_cost=cfg.delta_cost,
            use_state_context=cfg.use_state_context,
            seed=cfg.seed,
        )
    if name == "fixed":
        return FixedScheduleController(
            actions=enabled_actions,
            delta_cost=cfg.delta_cost,
            use_state_context=cfg.use_state_context,
        )
    if name == "random":
        return RandomController(
            actions=enabled_actions,
            delta_cost=cfg.delta_cost,
            use_state_context=cfg.use_state_context,
            seed=cfg.seed,
        )
    raise ValueError(f"Unsupported controller: {cfg.controller!r}")


def _make_mock_llm_transport(seed: int) -> Any:
    """Deterministic offline LLM transport for `--mock-llm` black-box studies."""
    rng = random.Random(seed)
    stage_next_msg = {
        "DEREGISTERED": ("5GMM", "RegistrationRequest", "plain", "AUTH_PENDING"),
        "AUTH_PENDING": ("5GMM", "AuthenticationResponse", "plain", "SMC_PENDING"),
        "SMC_PENDING": (
            "5GMM",
            "SecurityModeComplete",
            "integrity_and_ciphered_new_context",
            "REGISTERED",
        ),
        "REGISTERED": (
            "5GSM",
            "PDUSessionEstablishmentRequest",
            "integrity_and_ciphered",
            "PDU_EST",
        ),
        "PDU_EST": (
            "5GSM",
            "PDUSessionModificationRequest",
            "integrity_and_ciphered",
            "PDU_EST",
        ),
    }

    def transport(url: str, body: bytes, timeout: float) -> bytes:
        req = json.loads(body.decode("utf-8"))
        prompt = str(req.get("prompt", ""))
        chosen = stage_next_msg["DEREGISTERED"]
        for stage_key, spec in stage_next_msg.items():
            if stage_key in prompt:
                chosen = spec
                break
        proto, msg_type, sec_hdr, target_stage = chosen
        # Occasionally probe invalid_reserved under SEC_ON
        if target_stage in ("REGISTERED", "PDU_EST") and rng.random() < 0.15:
            sec_hdr = "invalid_reserved"
        seq = {
            "goal": f"Offline black-box probe {msg_type}",
            "target_state": target_stage,
            "messages": [
                {
                    "protocol": proto,
                    "msg_type": msg_type,
                    "security_header": sec_hdr,
                    "ies": {},
                }
            ],
        }
        return json.dumps(
            {"response": json.dumps(seq), "prompt_eval_count": 64, "eval_count": 32}
        ).encode("utf-8")

    return transport


def _default_benign_seed() -> TraceRecord:
    return TraceRecord(
        sequence={
            "goal": "Initial Registration",
            "target_state": "AUTH_PENDING",
            "messages": [
                {
                    "protocol": "5GMM",
                    "msg_type": "RegistrationRequest",
                    "security_header": "plain",
                    "ies": {"registration_type": 1, "ngksi": 0},
                }
            ],
        },
        state=ObservableState("DEREGISTERED", "NO_SEC", False),
    )


def run_experiment(
    cfg: ExperimentConfig,
    *,
    ue_proxy: Optional[BaseUEProxy] = None,
    llm_client: Optional[OllamaClient] = None,
    oracle: Optional[DualOracle] = None,
) -> Tuple[Path, Dict[str, Any]]:
    """
    Execute a black-box fuzzing experiment and write a timestamped CSV log.

    Returns `(csv_path, summary_dict)`.
    """
    random.seed(cfg.seed)

    proxy = ue_proxy or MockUEProxy(use_live_context=cfg.use_live_context)
    rag = SpecRAG(use_rag=cfg.use_rag)
    encoder = NASEncoder(seed=cfg.seed)
    controller = build_controller(cfg)
    dual_oracle = oracle or DualOracle()
    tracker = SemanticStateTracker()
    tracker.bootstrap([_default_benign_seed()])

    if llm_client is None:
        transport = _make_mock_llm_transport(cfg.seed) if cfg.mock_llm else None
        llm_client = OllamaClient(
            base_url=cfg.ollama_url,
            timeout_sec=cfg.ollama_timeout_sec,
            seed=cfg.seed,
            transport=transport,
        )

    cfg.output_dir.mkdir(parents=True, exist_ok=True)
    ts_tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    csv_path = cfg.output_dir / f"fuzz_{cfg.controller}_seed{cfg.seed}_{ts_tag}.csv"

    state = ObservableState(mm_stage="DEREGISTERED", sec_ctx="NO_SEC", pdu_active=False)
    last_fb: Optional[ExecutionFeedback] = None
    recent_responses: List[str] = []

    total_reward = 0.0
    total_bugs = 0

    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(CSV_COLUMNS))
        writer.writeheader()

        for step in range(cfg.budget_steps):
            action = controller.select_action(state, last_fb, tracker.stagnation_steps)
            seed_trace = tracker.pick_seed(state.key()) or _default_benign_seed()
            llm_latency_sec = 0.0

            if action == "explore":
                spec = rag.lookup(state.mm_stage)
                prompt = build_explore_prompt(state, spec, recent_responses=recent_responses)
                seq_json, stats = llm_client.generate_json(
                    cfg.model, prompt, EXPLORE_TEMPERATURE, seed=cfg.seed + step
                )
                llm_latency_sec = stats.latency_sec
            elif action == "refine":
                cause = last_fb.cause_code if last_fb else None
                resp_type = last_fb.response_type if last_fb else "None"
                spec = rag.lookup(state.mm_stage, cause_code=cause)
                prompt = build_refine_prompt(
                    state, seed_trace.sequence, cause, resp_type, spec
                )
                seq_json, stats = llm_client.generate_json(
                    cfg.model, prompt, REFINE_TEMPERATURE, seed=cfg.seed + step
                )
                llm_latency_sec = stats.latency_sec
            elif action == "mutate":
                seq_json = mutate_grammar_and_sec_header(seed_trace.sequence)
            else:
                seq_json = reorder_or_replay(seed_trace.sequence)

            encoded = encoder.encode(seq_json)
            raw_fb = proxy.send_in_live_context(encoded.frames)
            fb = dual_oracle.evaluate(state, seq_json, raw_fb)

            trace = TraceRecord(sequence=seq_json, state=state, feedback=fb)
            is_new, deeper = tracker.record(state, action, trace)

            alpha = getattr(controller, "alpha_new", 2.0)
            beta = getattr(controller, "beta_depth", 1.5)
            gamma = getattr(controller, "gamma_bug", 10.0)
            delta = getattr(controller, "delta_cost", cfg.delta_cost)

            r_new = alpha if is_new else 0.0
            r_depth = beta if deeper else 0.0
            r_bug = gamma if (fb.crashed_or_hung or fb.spec_deviation) else 0.0
            r_cost = delta * ACTION_COST[action]
            reward = controller.compute_reward(action, is_new, deeper, fb)

            if isinstance(controller, QLearningController):
                controller.update(
                    state,
                    last_fb,
                    tracker.stagnation_steps,
                    action,
                    reward,
                    next_state=fb.next_state,
                    next_last_fb=fb,
                    next_stagnation=tracker.stagnation_steps,
                )
            else:
                controller.update(state, last_fb, tracker.stagnation_steps, action, reward)

            total_reward += reward
            if fb.crashed_or_hung or fb.spec_deviation:
                total_bugs += 1
                proxy.log_and_minimize(trace)
                proxy.reset_target_if_unhealthy()

            writer.writerow(
                {
                    "step": step,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "state": state.key(),
                    "action": action,
                    "response_type": fb.response_type,
                    "cause_code": "" if fb.cause_code is None else fb.cause_code,
                    "valid_encoded": int(encoded.valid_encoded),
                    "llm_latency_sec": f"{llm_latency_sec:.6f}",
                    "crashed_or_hung": int(fb.crashed_or_hung),
                    "spec_deviation": int(fb.spec_deviation),
                    "reward": f"{reward:.4f}",
                    "r_new": f"{r_new:.4f}",
                    "r_depth": f"{r_depth:.4f}",
                    "r_bug": f"{r_bug:.4f}",
                    "r_cost": f"{r_cost:.4f}",
                }
            )

            recent_responses.append(fb.response_type)
            state = fb.next_state
            last_fb = fb

    summary = {
        "csv_path": str(csv_path),
        "steps": cfg.budget_steps,
        "unique_states": len(tracker.visited_states),
        "unique_causes": len(tracker.visited_causes),
        "total_bugs": total_bugs,
        "total_reward": total_reward,
    }
    return csv_path, summary


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Stateful LLM-Guided Black-Box Fuzzer for free5GC (N1/NAS)"
    )
    parser.add_argument(
        "--controller",
        choices=("ucb", "qlearning", "fixed", "random"),
        default="ucb",
    )
    parser.add_argument("--model", default="qwen3:14b")
    parser.add_argument("--budget-steps", type=int, default=100)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--use-rag",
        action=argparse.BooleanOptionalAction,
        default=True,
    )
    parser.add_argument(
        "--use-state-context",
        action=argparse.BooleanOptionalAction,
        default=True,
    )
    parser.add_argument(
        "--use-live-context",
        action=argparse.BooleanOptionalAction,
        default=True,
    )
    parser.add_argument("--delta-cost", type=float, default=0.8)
    parser.add_argument(
        "--disable-action",
        action="append",
        choices=ACTIONS,
        default=[],
        help="Disable one or more actions for ablation studies (repeatable).",
    )
    parser.add_argument("--output-dir", type=Path, default=Path("results"))
    parser.add_argument("--ollama-url", default=DEFAULT_OLLAMA_URL)
    parser.add_argument("--ollama-timeout-sec", type=float, default=180.0)
    parser.add_argument(
        "--mock-llm",
        action="store_true",
        help="Use deterministic offline LLM transport for mock black-box studies.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    cfg = ExperimentConfig(
        controller=args.controller,
        model=args.model,
        budget_steps=args.budget_steps,
        seed=args.seed,
        use_rag=args.use_rag,
        use_state_context=args.use_state_context,
        use_live_context=args.use_live_context,
        delta_cost=args.delta_cost,
        disabled_actions=tuple(args.disable_action),
        output_dir=args.output_dir,
        ollama_url=args.ollama_url,
        ollama_timeout_sec=args.ollama_timeout_sec,
        mock_llm=args.mock_llm,
    )
    csv_path, summary = run_experiment(cfg)
    print(f"Saved experiment log to {csv_path}")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
