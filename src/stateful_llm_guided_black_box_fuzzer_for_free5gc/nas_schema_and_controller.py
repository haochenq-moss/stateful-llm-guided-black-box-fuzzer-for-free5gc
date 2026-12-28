"""
JSON-to-NAS Sequence Schema & Adaptive Controller (Contextual Bandit UCB)
for a Stateful LLM-Guided Black-Box Fuzzer targeting free5GC (N1/NAS).

No source code, call graphs, or internal coverage from free5GC are used.
"""

from __future__ import annotations

import json
import math
import random
from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional, Tuple

# ---------------------------------------------------------------------------
# 1. JSON Schema for LLM Structured Output (Ollama: DeepSeek / Qwen 3)
# ---------------------------------------------------------------------------

NAS_SEQUENCE_JSON_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": ["goal", "target_state", "messages"],
    "properties": {
        "goal": {"type": "string", "description": "Short intent of the test sequence"},
        "target_state": {
            "type": "string",
            "enum": [
                "DEREGISTERED",
                "AUTH_PENDING",
                "SMC_PENDING",
                "REGISTERED",
                "PDU_EST",
            ],
        },
        "messages": {
            "type": "array",
            "minItems": 1,
            "maxItems": 8,
            "items": {
                "type": "object",
                "required": ["protocol", "msg_type", "security_header", "ies"],
                "properties": {
                    "protocol": {"type": "string", "enum": ["5GMM", "5GSM"]},
                    "msg_type": {
                        "type": "string",
                        "description": "e.g. RegistrationRequest, AuthenticationResponse, "
                        "SecurityModeComplete, ULNASTransport, PDUSessionEstablishmentRequest",
                    },
                    "security_header": {
                        "type": "string",
                        "enum": [
                            "plain",
                            "integrity_protected",
                            "integrity_and_ciphered",
                            "integrity_new_context",
                            "integrity_and_ciphered_new_context",
                            "invalid_reserved",
                        ],
                    },
                    "ies": {
                        "type": "object",
                        "description": "Key-value Information Elements; encoder fills defaults "
                        "for omitted mandatory fields unless marked explicit_omit.",
                        "additionalProperties": True,
                    },
                    "mutate_hints": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional IE names to fuzz or omit",
                    },
                    "delay_ms": {"type": "integer", "minimum": 0, "maximum": 5000},
                },
            },
        },
    },
}


# ---------------------------------------------------------------------------
# 2. Core Data Structures: Observable State (s) & Feedback (f)
# ---------------------------------------------------------------------------

ActionName = Literal["explore", "refine", "mutate", "reorder"]

ACTIONS: Tuple[ActionName, ...] = ("explore", "refine", "mutate", "reorder")

STAGE_DEPTH: Dict[str, float] = {
    "DEREGISTERED": 0.0,
    "AUTH_PENDING": 0.25,
    "SMC_PENDING": 0.50,
    "REGISTERED": 0.75,
    "PDU_EST": 1.0,
}

# Approximate relative execution cost per action (seconds/compute normalized)
ACTION_COST: Dict[ActionName, float] = {
    "explore": 1.0,   # Slow: local LLM synthesis
    "refine": 0.9,    # Slow: local LLM cause-driven repair
    "mutate": 0.05,   # Fast: deterministic IE/header mutation
    "reorder": 0.05,  # Fast: sequence swap/skip/duplicate/replay
}


@dataclass(frozen=True)
class ObservableState:
    """Compact black-box AMF state key inferred strictly from UE-facing responses."""

    mm_stage: str        # DEREGISTERED | AUTH_PENDING | SMC_PENDING | REGISTERED | PDU_EST
    sec_ctx: str         # NO_SEC | SEC_INIT | SEC_ON
    pdu_active: bool     # False | True

    def key(self) -> str:
        return f"{self.mm_stage}:{self.sec_ctx}:{int(self.pdu_active)}"

    def depth(self) -> float:
        return STAGE_DEPTH.get(self.mm_stage, 0.0)


@dataclass
class ExecutionFeedback:
    """Black-box feedback returned by the UE emulator + Dual Oracle."""

    next_state: ObservableState
    response_type: str                 # e.g. AuthenticationRequest, RegistrationReject, Timeout
    cause_code: Optional[int] = None   # 5GMM/5GSM cause code if rejected
    timed_out: bool = False
    crashed_or_hung: bool = False      # Availability Oracle
    spec_deviation: bool = False       # Logic / Spec Deviation Oracle
    deviation_id: Optional[str] = None
    latency_sec: float = 0.0


@dataclass
class TraceRecord:
    sequence: Dict[str, Any]
    state: ObservableState
    feedback: Optional[ExecutionFeedback] = None


# ---------------------------------------------------------------------------
# 3. Lightweight Semantic State Tracker (Replaces CoreCrisis's Active L*)
# ---------------------------------------------------------------------------

class SemanticStateTracker:
    """Bootstrapped from benign sessions; tracks observable states and seeds."""

    def __init__(self) -> None:
        self.visited_states: Dict[str, int] = {}
        self.visited_causes: set[Tuple[str, int]] = set()
        self.best_seeds: Dict[str, TraceRecord] = {}
        self.transitions: set[Tuple[str, str, str]] = set()
        self.stagnation_steps: int = 0

    def bootstrap(self, benign_traces: List[TraceRecord]) -> None:
        for tr in benign_traces:
            k = tr.state.key()
            self.visited_states[k] = self.visited_states.get(k, 0) + 1
            self.best_seeds[k] = tr

    def record(
        self, prev_state: ObservableState, action: ActionName, trace: TraceRecord
    ) -> Tuple[bool, bool]:
        """Returns (is_new_state_or_cause, progressed_deeper)."""
        assert trace.feedback is not None
        fb = trace.feedback
        next_key = fb.next_state.key()

        new_state = next_key not in self.visited_states
        self.visited_states[next_key] = self.visited_states.get(next_key, 0) + 1

        new_cause = False
        if fb.cause_code is not None:
            pair = (next_key, fb.cause_code)
            if pair not in self.visited_causes:
                self.visited_causes.add(pair)
                new_cause = True

        self.transitions.add((prev_state.key(), action, next_key))

        # Retain deepest/most informative valid seed per observable state
        if next_key not in self.best_seeds or not fb.timed_out:
            self.best_seeds[next_key] = trace

        progressed_deeper = fb.next_state.depth() > prev_state.depth()
        if new_state or new_cause or fb.crashed_or_hung or fb.spec_deviation:
            self.stagnation_steps = 0
        else:
            self.stagnation_steps += 1

        return (new_state or new_cause), progressed_deeper

    def pick_seed(self, state_key: str) -> Optional[TraceRecord]:
        if state_key in self.best_seeds:
            return self.best_seeds[state_key]
        if self.best_seeds:
            # Bias toward deeper valid states
            return max(self.best_seeds.values(), key=lambda t: t.state.depth())
        return None


# ---------------------------------------------------------------------------
# 4. Contextual Bandit Controller (UCB per Observable State Context)
# ---------------------------------------------------------------------------

class ContextualBanditController:
    """
    Selects fuzzing action a in {explore, refine, mutate, reorder}
    conditioned on coarse state context c = (mm_stage, has_rejection_cause).
    """

    def __init__(
        self,
        actions: Tuple[ActionName, ...] = ACTIONS,
        ucb_c: float = 1.2,
        alpha_new: float = 2.0,
        beta_depth: float = 1.5,
        gamma_bug: float = 10.0,
        delta_cost: float = 0.8,
        use_state_context: bool = True,
    ) -> None:
        self.actions = actions
        self.ucb_c = ucb_c
        self.alpha_new = alpha_new
        self.beta_depth = beta_depth
        self.gamma_bug = gamma_bug
        self.delta_cost = delta_cost
        self.use_state_context = use_state_context

        # Counts and mean rewards keyed by (context_key, action)
        self.counts: Dict[Tuple[str, ActionName], int] = {}
        self.values: Dict[Tuple[str, ActionName], float] = {}
        self.ctx_totals: Dict[str, int] = {}

    def _context_key(
        self,
        state: ObservableState,
        last_fb: Optional[ExecutionFeedback],
        stagnation: int,
    ) -> str:
        if not self.use_state_context:
            return "GLOBAL"  # Supports 'w/o State Tracker' ablation
        has_cause = int(last_fb is not None and last_fb.cause_code is not None)
        stagnant = int(stagnation >= 10)
        return f"{state.mm_stage}:cause={has_cause}:stag={stagnant}"

    def select_action(
        self,
        state: ObservableState,
        last_fb: Optional[ExecutionFeedback],
        stagnation: int,
    ) -> ActionName:
        ctx = self._context_key(state, last_fb, stagnation)
        total = self.ctx_totals.get(ctx, 0) + 1

        # Ensure every action is tried at least once in this context
        for act in self.actions:
            if self.counts.get((ctx, act), 0) == 0:
                return act

        best_act = self.actions[0]
        best_score = -1e9
        for act in self.actions:
            n = self.counts[(ctx, act)]
            mean_r = self.values[(ctx, act)]
            bonus = self.ucb_c * math.sqrt(math.log(total) / n)
            score = mean_r + bonus
            if score > best_score:
                best_score = score
                best_act = act
        return best_act

    def compute_reward(
        self,
        action: ActionName,
        is_new_state_or_cause: bool,
        progressed_deeper: bool,
        fb: ExecutionFeedback,
    ) -> float:
        r_new = self.alpha_new if is_new_state_or_cause else 0.0
        r_depth = self.beta_depth if progressed_deeper else 0.0
        r_bug = self.gamma_bug if (fb.crashed_or_hung or fb.spec_deviation) else 0.0
        c_act = self.delta_cost * ACTION_COST[action]
        return r_new + r_depth + r_bug - c_act

    def update(
        self,
        state: ObservableState,
        last_fb: Optional[ExecutionFeedback],
        stagnation: int,
        action: ActionName,
        reward: float,
    ) -> None:
        ctx = self._context_key(state, last_fb, stagnation)
        key = (ctx, action)
        n = self.counts.get(key, 0) + 1
        old_val = self.values.get(key, 0.0)
        self.counts[key] = n
        self.values[key] = old_val + (reward - old_val) / n
        self.ctx_totals[ctx] = self.ctx_totals.get(ctx, 0) + 1


# ---------------------------------------------------------------------------
# 5. Stub Interfaces for Action Engines & Main Black-Box Loop
# ---------------------------------------------------------------------------

def call_ollama_json(model: str, prompt: str, temperature: float) -> Dict[str, Any]:
    """Placeholder: POST to http://localhost:11434/api/generate with format=schema."""
    raise NotImplementedError("Wire to local Ollama HTTP API with NAS_SEQUENCE_JSON_SCHEMA.")


def encode_json_to_nas_frames(seq_json: Dict[str, Any]) -> List[bytes]:
    """Deterministic encoder translating structured JSON IEs -> 3GPP TS 24.501 bytes."""
    raise NotImplementedError("Implement using pycrate / custom 5GMM+5GSM IE encoder.")


def mutate_grammar_and_sec_header(seed: Dict[str, Any]) -> Dict[str, Any]:
    """Fast non-LLM IE boundary, optional-flag, and security-header mutation."""
    mutated = json.loads(json.dumps(seed))
    msg = random.choice(mutated["messages"])
    msg["security_header"] = random.choice(
        ["plain", "integrity_protected", "integrity_and_ciphered", "invalid_reserved"]
    )
    msg["mutate_hints"] = list(msg["ies"].keys())[:2]
    return mutated


def reorder_or_replay(seed: Dict[str, Any]) -> Dict[str, Any]:
    """Fast non-LLM sequence perturbation: swap, skip, or duplicate one message."""
    perturbed = json.loads(json.dumps(seed))
    msgs = perturbed["messages"]
    if len(msgs) >= 2:
        op = random.choice(["swap", "duplicate", "skip"])
        if op == "swap":
            i = random.randrange(len(msgs) - 1)
            msgs[i], msgs[i + 1] = msgs[i + 1], msgs[i]
        elif op == "duplicate":
            i = random.randrange(len(msgs))
            msgs.insert(i, msgs[i])
        elif op == "skip" and len(msgs) > 1:
            msgs.pop(random.randrange(len(msgs)))
    return perturbed


def fuzz_loop(
    ue_proxy: Any,           # Live-context UE emulator (handles MAC/ciphering/SQN in-flight)
    rag_lookup: Any,         # Mini-RAG returning TS 24.501 snippet for msg/cause
    model_name: str,         # e.g. "deepseek-r1:14b" or "qwen3:14b"
    budget_steps: int = 5000,
) -> None:
    tracker = SemanticStateTracker()
    controller = ContextualBanditController()

    state = ObservableState(mm_stage="DEREGISTERED", sec_ctx="NO_SEC", pdu_active=False)
    last_fb: Optional[ExecutionFeedback] = None

    for step in range(budget_steps):
        action = controller.select_action(state, last_fb, tracker.stagnation_steps)
        seed = tracker.pick_seed(state.key())

        if action == "explore":
            spec = rag_lookup(state.mm_stage, None)
            prompt = f"State: {state.key()}\n3GPP Spec:\n{spec}\nPropose a valid anomalous NAS sequence."
            seq_json = call_ollama_json(model_name, prompt, temperature=0.7)
        elif action == "refine":
            cause = last_fb.cause_code if last_fb else None
            spec = rag_lookup(state.mm_stage, cause)
            prompt = (
                f"Rejected trace: {json.dumps(seed.sequence if seed else {})}\n"
                f"Cause code: {cause}\n3GPP Spec:\n{spec}\n"
                "Make a minimal repair to pass validation while keeping anomalous intent."
            )
            seq_json = call_ollama_json(model_name, prompt, temperature=0.2)
        elif action == "mutate":
            seq_json = mutate_grammar_and_sec_header(seed.sequence)  # type: ignore[union-attr]
        else:
            seq_json = reorder_or_replay(seed.sequence)  # type: ignore[union-attr]

        frames = encode_json_to_nas_frames(seq_json)
        fb = ue_proxy.send_in_live_context(frames)  # Returns ExecutionFeedback

        trace = TraceRecord(sequence=seq_json, state=state, feedback=fb)
        is_new, deeper = tracker.record(state, action, trace)
        reward = controller.compute_reward(action, is_new, deeper, fb)
        controller.update(state, last_fb, tracker.stagnation_steps, action, reward)

        if fb.crashed_or_hung or fb.spec_deviation:
            ue_proxy.log_and_minimize(trace)
            ue_proxy.reset_target_if_unhealthy()

        state = fb.next_state
        last_fb = fb
