"""
Ablation-ready fuzzing controllers (`controllers.py`).

Re-exports `ContextualBanditController` from `nas_schema_and_controller.py`
without modifying it, and provides `QLearningController`,
`FixedScheduleController`, and `RandomController` implementing the same
`(select_action, compute_reward, update)` interface.
"""

from __future__ import annotations

import random
from typing import Dict, Optional, Protocol, Sequence, Tuple, runtime_checkable

from .nas_schema_and_controller import (
    ACTION_COST,
    ACTIONS,
    ActionName,
    ContextualBanditController,
    ExecutionFeedback,
    ObservableState,
)


@runtime_checkable
class ControllerProtocol(Protocol):
    """Unified interface shared by all fuzzing action controllers."""

    actions: Tuple[ActionName, ...]

    def select_action(
        self,
        state: ObservableState,
        last_fb: Optional[ExecutionFeedback],
        stagnation: int,
    ) -> ActionName: ...

    def compute_reward(
        self,
        action: ActionName,
        is_new_state_or_cause: bool,
        progressed_deeper: bool,
        fb: ExecutionFeedback,
    ) -> float: ...

    def update(
        self,
        state: ObservableState,
        last_fb: Optional[ExecutionFeedback],
        stagnation: int,
        action: ActionName,
        reward: float,
    ) -> None: ...


class _BaseRewardMixin:
    """Shared reward calculation so all controllers are evaluated identically."""

    def __init__(
        self,
        actions: Tuple[ActionName, ...] = ACTIONS,
        alpha_new: float = 2.0,
        beta_depth: float = 1.5,
        gamma_bug: float = 10.0,
        delta_cost: float = 0.8,
        use_state_context: bool = True,
    ) -> None:
        if not actions:
            raise ValueError("Controller requires at least one enabled action.")
        self.actions: Tuple[ActionName, ...] = actions
        self.alpha_new = alpha_new
        self.beta_depth = beta_depth
        self.gamma_bug = gamma_bug
        self.delta_cost = delta_cost
        self.use_state_context = use_state_context

    def _context_key(
        self,
        state: ObservableState,
        last_fb: Optional[ExecutionFeedback],
        stagnation: int,
    ) -> str:
        if not self.use_state_context:
            return "GLOBAL"
        has_cause = int(last_fb is not None and last_fb.cause_code is not None)
        stagnant = int(stagnation >= 10)
        return f"{state.mm_stage}:cause={has_cause}:stag={stagnant}"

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


class QLearningController(_BaseRewardMixin):
    """
    Tabular Q-Learning controller over `(context_key, action)` with
    epsilon-greedy exploration.
    """

    def __init__(
        self,
        actions: Tuple[ActionName, ...] = ACTIONS,
        learning_rate: float = 0.2,
        discount_factor: float = 0.9,
        epsilon: float = 0.2,
        epsilon_decay: float = 0.995,
        min_epsilon: float = 0.05,
        alpha_new: float = 2.0,
        beta_depth: float = 1.5,
        gamma_bug: float = 10.0,
        delta_cost: float = 0.8,
        use_state_context: bool = True,
        seed: Optional[int] = None,
    ) -> None:
        super().__init__(
            actions=actions,
            alpha_new=alpha_new,
            beta_depth=beta_depth,
            gamma_bug=gamma_bug,
            delta_cost=delta_cost,
            use_state_context=use_state_context,
        )
        self.learning_rate = learning_rate
        self.discount_factor = discount_factor
        self.epsilon = epsilon
        self.epsilon_decay = epsilon_decay
        self.min_epsilon = min_epsilon
        self._rng = random.Random(seed)
        self.q_table: Dict[Tuple[str, ActionName], float] = {}

    def select_action(
        self,
        state: ObservableState,
        last_fb: Optional[ExecutionFeedback],
        stagnation: int,
    ) -> ActionName:
        if self._rng.random() < self.epsilon:
            return self._rng.choice(self.actions)

        ctx = self._context_key(state, last_fb, stagnation)
        best_val = max(self.q_table.get((ctx, act), 0.0) for act in self.actions)
        best_actions = [
            act for act in self.actions if self.q_table.get((ctx, act), 0.0) == best_val
        ]
        return self._rng.choice(best_actions)

    def update(
        self,
        state: ObservableState,
        last_fb: Optional[ExecutionFeedback],
        stagnation: int,
        action: ActionName,
        reward: float,
        *,
        next_state: Optional[ObservableState] = None,
        next_last_fb: Optional[ExecutionFeedback] = None,
        next_stagnation: Optional[int] = None,
    ) -> None:
        ctx = self._context_key(state, last_fb, stagnation)
        old_q = self.q_table.get((ctx, action), 0.0)

        if next_state is not None:
            next_ctx = self._context_key(
                next_state,
                next_last_fb,
                stagnation if next_stagnation is None else next_stagnation,
            )
            max_next_q = max(
                self.q_table.get((next_ctx, act), 0.0) for act in self.actions
            )
        else:
            max_next_q = 0.0

        td_target = reward + self.discount_factor * max_next_q
        self.q_table[(ctx, action)] = old_q + self.learning_rate * (td_target - old_q)
        self.epsilon = max(self.min_epsilon, self.epsilon * self.epsilon_decay)


class FixedScheduleController(_BaseRewardMixin):
    """
    Deterministic cyclic schedule baseline (non-adaptive).

    Cycles through `schedule` filtered to enabled `actions`.
    """

    DEFAULT_SCHEDULE: Tuple[ActionName, ...] = (
        "explore",
        "mutate",
        "mutate",
        "refine",
        "reorder",
    )

    def __init__(
        self,
        actions: Tuple[ActionName, ...] = ACTIONS,
        schedule: Optional[Sequence[ActionName]] = None,
        alpha_new: float = 2.0,
        beta_depth: float = 1.5,
        gamma_bug: float = 10.0,
        delta_cost: float = 0.8,
        use_state_context: bool = True,
    ) -> None:
        super().__init__(
            actions=actions,
            alpha_new=alpha_new,
            beta_depth=beta_depth,
            gamma_bug=gamma_bug,
            delta_cost=delta_cost,
            use_state_context=use_state_context,
        )
        raw_schedule = tuple(schedule) if schedule is not None else self.DEFAULT_SCHEDULE
        filtered = tuple(act for act in raw_schedule if act in self.actions)
        self.schedule: Tuple[ActionName, ...] = filtered if filtered else self.actions
        self._cursor: int = 0

    def select_action(
        self,
        state: ObservableState,
        last_fb: Optional[ExecutionFeedback],
        stagnation: int,
    ) -> ActionName:
        action = self.schedule[self._cursor % len(self.schedule)]
        self._cursor += 1
        return action

    def update(
        self,
        state: ObservableState,
        last_fb: Optional[ExecutionFeedback],
        stagnation: int,
        action: ActionName,
        reward: float,
    ) -> None:
        return None


class RandomController(_BaseRewardMixin):
    """Uniform random action selection baseline with reproducible RNG seed."""

    def __init__(
        self,
        actions: Tuple[ActionName, ...] = ACTIONS,
        alpha_new: float = 2.0,
        beta_depth: float = 1.5,
        gamma_bug: float = 10.0,
        delta_cost: float = 0.8,
        use_state_context: bool = True,
        seed: Optional[int] = None,
    ) -> None:
        super().__init__(
            actions=actions,
            alpha_new=alpha_new,
            beta_depth=beta_depth,
            gamma_bug=gamma_bug,
            delta_cost=delta_cost,
            use_state_context=use_state_context,
        )
        self._rng = random.Random(seed)

    def select_action(
        self,
        state: ObservableState,
        last_fb: Optional[ExecutionFeedback],
        stagnation: int,
    ) -> ActionName:
        return self._rng.choice(self.actions)

    def update(
        self,
        state: ObservableState,
        last_fb: Optional[ExecutionFeedback],
        stagnation: int,
        action: ActionName,
        reward: float,
    ) -> None:
        return None


__all__ = [
    "ACTIONS",
    "ACTION_COST",
    "ActionName",
    "ControllerProtocol",
    "ContextualBanditController",
    "QLearningController",
    "FixedScheduleController",
    "RandomController",
]
