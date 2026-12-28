"""
Local Ollama HTTP client and prompt templates for structured 5G N1/NAS
sequence synthesis (`explore`) and cause-code-driven minimal repair (`refine`).

Supports local reasoning and instruction models such as `deepseek-r1:14b`
and `qwen3:14b` via Ollama's structured JSON output (`format=schema`).
"""

from __future__ import annotations

import json
import logging
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Sequence, Tuple

from .nas_schema_and_controller import NAS_SEQUENCE_JSON_SCHEMA, ObservableState

logger = logging.getLogger(__name__)

DEFAULT_OLLAMA_URL = "http://localhost:11434"
EXPLORE_TEMPERATURE = 0.7
REFINE_TEMPERATURE = 0.2

SUPPORTED_LOCAL_MODELS: Tuple[str, ...] = (
    "deepseek-r1:14b",
    "qwen3:14b",
)

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.DOTALL | re.IGNORECASE)


class OllamaClientError(RuntimeError):
    """Raised when Ollama fails to return valid structured NAS JSON after retries."""


@dataclass(frozen=True)
class LLMCallStats:
    """Telemetry captured for a single Ollama `/api/generate` call."""

    model: str
    temperature: float
    seed: Optional[int]
    latency_sec: float
    prompt_eval_count: int = 0
    eval_count: int = 0
    attempts: int = 1


TransportFn = Callable[[str, bytes, float], bytes]


def _default_http_transport(url: str, body: bytes, timeout_sec: float) -> bytes:
    req = urllib.request.Request(
        url=url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        return resp.read()


def _extract_json_payload(raw_text: str) -> Dict[str, Any]:
    """Parse JSON from model text, stripping optional `<think>` tags or code fences."""
    cleaned = _THINK_BLOCK_RE.sub("", raw_text).strip()
    cleaned = _CODE_FENCE_RE.sub("", cleaned).strip()
    parsed = json.loads(cleaned)
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected JSON object, got {type(parsed).__name__}")
    return parsed


def _validate_nas_sequence_shape(seq: Dict[str, Any]) -> None:
    """Verify minimum structural requirements of `NAS_SEQUENCE_JSON_SCHEMA`."""
    for key in ("goal", "target_state", "messages"):
        if key not in seq:
            raise ValueError(f"Missing required top-level key: {key!r}")
    msgs = seq["messages"]
    if not isinstance(msgs, list) or not (1 <= len(msgs) <= 8):
        raise ValueError("'messages' must be a list of length 1..8")
    for idx, msg in enumerate(msgs):
        if not isinstance(msg, dict):
            raise ValueError(f"messages[{idx}] must be an object")
        for req_key in ("protocol", "msg_type", "security_header", "ies"):
            if req_key not in msg:
                raise ValueError(f"messages[{idx}] missing required key: {req_key!r}")


def build_explore_prompt(
    state: ObservableState,
    spec_snippet: str,
    recent_responses: Optional[Sequence[str]] = None,
) -> str:
    """
    Build the `explore` prompt (intended for temperature 0.7) to synthesize
    a protocol-valid yet anomalous 5G NAS sequence from observable state `s`.
    """
    history_block = (
        f"Recent UE-facing responses: {', '.join(recent_responses[-5:])}\n"
        if recent_responses
        else ""
    )
    return (
        "You are a black-box 5G Core (N1/NAS) protocol fuzzer.\n"
        "Generate a structured 5GMM/5GSM NAS message sequence strictly matching the JSON schema.\n"
        "Do NOT assume any internal target implementation details.\n\n"
        f"Current Observable AMF State: {state.key()}\n"
        f"  - mm_stage: {state.mm_stage}\n"
        f"  - sec_ctx: {state.sec_ctx}\n"
        f"  - pdu_active: {state.pdu_active}\n"
        f"{history_block}\n"
        "Relevant 3GPP TS 24.501 Specification Context:\n"
        f"{spec_snippet.strip() or 'No additional spec snippet provided.'}\n\n"
        "Objective:\n"
        "Propose a plausible NAS sequence (1-8 messages) that advances or probes edge-case "
        "transitions from this observable state (e.g., boundary IE values, unexpected "
        "security_header combinations, optional IE omissions, or cross-stage 5GSM/5GMM triggers)."
    )


def build_refine_prompt(
    state: ObservableState,
    rejected_sequence: Optional[Dict[str, Any]],
    cause_code: Optional[int],
    response_type: str,
    spec_snippet: str,
) -> str:
    """
    Build the `refine` prompt (intended for temperature 0.2) for cause-code-driven
    minimal repair of a rejected or timed-out NAS sequence.
    """
    seq_text = json.dumps(rejected_sequence or {}, indent=2)
    cause_text = f"#{cause_code}" if cause_code is not None else "None (timeout or no cause)"
    return (
        "You are a black-box 5G Core (N1/NAS) protocol fuzzer performing minimal repair.\n"
        "Modify the rejected NAS sequence ONLY as much as needed to satisfy 3GPP TS 24.501 "
        "validation while preserving the anomalous test intent.\n\n"
        f"Current Observable AMF State: {state.key()}\n"
        f"Observed Response Type: {response_type}\n"
        f"Observed 5GMM/5GSM Cause Code: {cause_text}\n\n"
        "Relevant 3GPP TS 24.501 Specification Context:\n"
        f"{spec_snippet.strip() or 'No additional spec snippet provided.'}\n\n"
        f"Previous Sequence:\n{seq_text}\n\n"
        "Return the repaired sequence strictly matching the JSON schema."
    )


class OllamaClient:
    """Stateful wrapper around Ollama's `/api/generate` endpoint with retries and telemetry."""

    def __init__(
        self,
        base_url: str = DEFAULT_OLLAMA_URL,
        timeout_sec: float = 60.0,
        max_retries: int = 3,
        retry_backoff_sec: float = 1.0,
        seed: Optional[int] = None,
        transport: Optional[TransportFn] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_sec = timeout_sec
        self.max_retries = max(1, max_retries)
        self.retry_backoff_sec = max(0.0, retry_backoff_sec)
        self.default_seed = seed
        self._transport = transport or _default_http_transport
        self.last_stats: Optional[LLMCallStats] = None

    def generate_json(
        self,
        model: str,
        prompt: str,
        temperature: float,
        *,
        seed: Optional[int] = None,
        schema: Dict[str, Any] = NAS_SEQUENCE_JSON_SCHEMA,
    ) -> Tuple[Dict[str, Any], LLMCallStats]:
        """Call Ollama `/api/generate` with structured JSON format and return `(payload, stats)`."""
        effective_seed = seed if seed is not None else self.default_seed
        options: Dict[str, Any] = {"temperature": temperature}
        if effective_seed is not None:
            options["seed"] = effective_seed

        request_body = json.dumps(
            {
                "model": model,
                "prompt": prompt,
                "stream": False,
                "format": schema,
                "options": options,
            }
        ).encode("utf-8")

        endpoint = f"{self.base_url}/api/generate"
        last_exc: Optional[Exception] = None
        start_time = time.perf_counter()

        for attempt in range(1, self.max_retries + 1):
            try:
                raw_bytes = self._transport(endpoint, request_body, self.timeout_sec)
                envelope = json.loads(raw_bytes.decode("utf-8"))
                raw_response = envelope.get("response", "")
                if not isinstance(raw_response, str) or not raw_response.strip():
                    raise ValueError("Ollama response envelope missing non-empty 'response' text")

                parsed = _extract_json_payload(raw_response)
                _validate_nas_sequence_shape(parsed)

                latency = time.perf_counter() - start_time
                stats = LLMCallStats(
                    model=model,
                    temperature=temperature,
                    seed=effective_seed,
                    latency_sec=latency,
                    prompt_eval_count=int(envelope.get("prompt_eval_count", 0) or 0),
                    eval_count=int(envelope.get("eval_count", 0) or 0),
                    attempts=attempt,
                )
                self.last_stats = stats
                logger.info(
                    "Ollama JSON call succeeded: model=%s temp=%.2f seed=%s "
                    "attempts=%d latency=%.3fs prompt_tokens=%d eval_tokens=%d",
                    model,
                    temperature,
                    effective_seed,
                    attempt,
                    latency,
                    stats.prompt_eval_count,
                    stats.eval_count,
                )
                return parsed, stats
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ValueError) as exc:
                last_exc = exc
                logger.warning(
                    "Ollama JSON call attempt %d/%d failed (model=%s): %s",
                    attempt,
                    self.max_retries,
                    model,
                    exc,
                )
                if attempt < self.max_retries and self.retry_backoff_sec > 0:
                    time.sleep(self.retry_backoff_sec * attempt)

        raise OllamaClientError(
            f"Ollama call failed after {self.max_retries} attempts for model={model!r}: {last_exc}"
        ) from last_exc


def call_ollama_json(
    model: str,
    prompt: str,
    temperature: float,
    *,
    seed: Optional[int] = None,
    base_url: str = DEFAULT_OLLAMA_URL,
    timeout_sec: float = 60.0,
    max_retries: int = 3,
) -> Dict[str, Any]:
    """
    POST to Ollama `/api/generate` with `format=NAS_SEQUENCE_JSON_SCHEMA`.

    Drop-in implementation for the stub in `nas_schema_and_controller.py`.
    """
    client = OllamaClient(
        base_url=base_url,
        timeout_sec=timeout_sec,
        max_retries=max_retries,
        seed=seed,
    )
    payload, _ = client.generate_json(model=model, prompt=prompt, temperature=temperature)
    return payload
