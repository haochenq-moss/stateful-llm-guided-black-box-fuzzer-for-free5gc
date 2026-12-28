"""Stateful LLM-Guided Black-Box Fuzzer for free5GC (N1/NAS)."""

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
    EXPLORE_TEMPERATURE,
    REFINE_TEMPERATURE,
    LLMCallStats,
    OllamaClient,
    OllamaClientError,
    build_explore_prompt,
    build_refine_prompt,
    call_ollama_json,
)
from .nas_encoder import (
    EPD_5GMM,
    EPD_5GSM,
    HAS_PYCRATE,
    MSG_TYPE_5GMM,
    MSG_TYPE_5GSM,
    SECURITY_HEADER_MAP,
    EncodedSequence,
    NASEncoder,
    encode_json_to_nas_frames,
)
from .nas_schema_and_controller import (
    NAS_SEQUENCE_JSON_SCHEMA,
    STAGE_DEPTH,
    ExecutionFeedback,
    ObservableState,
    SemanticStateTracker,
    TraceRecord,
    mutate_grammar_and_sec_header,
    reorder_or_replay,
)
from .oracle import AvailabilityOracle, DualOracle, SpecDeviationOracle
from .runner import CSV_COLUMNS, ExperimentConfig, build_controller, run_experiment
from .spec_rag import SpecRAG
from .ue_proxy import BaseUEProxy, MockUEProxy

__all__ = [
    "ACTION_COST",
    "ACTIONS",
    "ActionName",
    "AvailabilityOracle",
    "BaseUEProxy",
    "CSV_COLUMNS",
    "ContextualBanditController",
    "ControllerProtocol",
    "DualOracle",
    "EPD_5GMM",
    "EPD_5GSM",
    "EXPLORE_TEMPERATURE",
    "EncodedSequence",
    "ExecutionFeedback",
    "ExperimentConfig",
    "FixedScheduleController",
    "HAS_PYCRATE",
    "LLMCallStats",
    "MSG_TYPE_5GMM",
    "MSG_TYPE_5GSM",
    "MockUEProxy",
    "NASEncoder",
    "NAS_SEQUENCE_JSON_SCHEMA",
    "ObservableState",
    "OllamaClient",
    "OllamaClientError",
    "QLearningController",
    "REFINE_TEMPERATURE",
    "RandomController",
    "SECURITY_HEADER_MAP",
    "STAGE_DEPTH",
    "SemanticStateTracker",
    "SpecDeviationOracle",
    "SpecRAG",
    "TraceRecord",
    "build_controller",
    "build_explore_prompt",
    "build_refine_prompt",
    "call_ollama_json",
    "encode_json_to_nas_frames",
    "mutate_grammar_and_sec_header",
    "reorder_or_replay",
    "run_experiment",
]


def main() -> int:
    from .runner import main as runner_main

    return runner_main()
