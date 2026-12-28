"""
Pluggable Dual Oracle (`oracle.py`).

1. AvailabilityOracle: Detects AMF/SMF crash, hang, consecutive timeouts, or
   NF heartbeat drop via an optional black-box health probe.
2. SpecDeviationOracle: Passively bootstraps normal state transitions from
   benign traces and flags unexpected transitions or security-header violations
   (e.g., accepting `plain` or `invalid_reserved` messages under `SEC_ON`).
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Callable, Dict, Iterable, Optional, Set, Tuple

from .nas_schema_and_controller import (
    ExecutionFeedback,
    ObservableState,
    TraceRecord,
)

# Default TS 24.501 baseline transitions: (prev_mm_stage, msg_type) -> allowed next_mm_stages
DEFAULT_NORMAL_TRANSITIONS: Dict[Tuple[str, str], Set[str]] = {
    ("DEREGISTERED", "RegistrationRequest"): {"DEREGISTERED", "AUTH_PENDING"},
    ("AUTH_PENDING", "AuthenticationResponse"): {"AUTH_PENDING", "SMC_PENDING", "DEREGISTERED"},
    ("AUTH_PENDING", "AuthenticationFailure"): {"AUTH_PENDING", "DEREGISTERED"},
    ("SMC_PENDING", "SecurityModeComplete"): {"SMC_PENDING", "REGISTERED", "DEREGISTERED"},
    ("SMC_PENDING", "SecurityModeReject"): {"SMC_PENDING", "DEREGISTERED"},
    ("REGISTERED", "ULNASTransport"): {"REGISTERED", "PDU_EST"},
    ("REGISTERED", "PDUSessionEstablishmentRequest"): {"REGISTERED", "PDU_EST"},
    ("REGISTERED", "ServiceRequest"): {"REGISTERED"},
    ("REGISTERED", "DeregistrationRequest"): {"DEREGISTERED", "REGISTERED"},
    ("PDU_EST", "PDUSessionModificationRequest"): {"PDU_EST"},
    ("PDU_EST", "PDUSessionReleaseRequest"): {"PDU_EST", "REGISTERED"},
    ("PDU_EST", "DeregistrationRequest"): {"DEREGISTERED", "PDU_EST"},
}

HealthProbeFn = Callable[[], bool]


class AvailabilityOracle:
    """Detects NF crash, hang, consecutive timeouts, or heartbeat failure."""

    def __init__(
        self,
        timeout_threshold_sec: float = 5.0,
        consecutive_timeout_limit: int = 3,
        health_probe: Optional[HealthProbeFn] = None,
    ) -> None:
        self.timeout_threshold_sec = timeout_threshold_sec
        self.consecutive_timeout_limit = max(1, consecutive_timeout_limit)
        self.health_probe = health_probe
        self.consecutive_timeouts: int = 0

    def check(self, fb: ExecutionFeedback) -> Tuple[bool, Optional[str]]:
        """Return `(crashed_or_hung, reason)`."""
        if fb.crashed_or_hung:
            self.consecutive_timeouts = 0
            return True, "PROXY_REPORTED_CRASH_OR_HANG"

        if fb.timed_out or fb.latency_sec >= self.timeout_threshold_sec:
            self.consecutive_timeouts += 1
        else:
            self.consecutive_timeouts = 0

        if self.health_probe is not None and not self.health_probe():
            return True, "NF_HEARTBEAT_DROP"

        if self.consecutive_timeouts >= self.consecutive_timeout_limit:
            self.consecutive_timeouts = 0
            return True, "CONSECUTIVE_TIMEOUT_HANG"

        return False, None


class SpecDeviationOracle:
    """
    Flags logic/spec deviations against passively bootstrapped normal
    transitions and 3GPP TS 24.501 security-header rules.
    """

    def __init__(self, use_default_baseline: bool = True) -> None:
        self.normal_transitions: Dict[Tuple[str, str], Set[str]] = (
            {k: set(v) for k, v in DEFAULT_NORMAL_TRANSITIONS.items()}
            if use_default_baseline
            else {}
        )
        self._bootstrapped_keys: Set[Tuple[str, str]] = set()

    def bootstrap(self, benign_traces: Iterable[TraceRecord]) -> None:
        """Passively learn allowed `(prev_mm_stage, msg_type) -> next_mm_stage` edges."""
        for tr in benign_traces:
            if tr.feedback is None:
                continue
            msgs = tr.sequence.get("messages") or []
            if not msgs:
                continue
            last_msg_type = str(msgs[-1].get("msg_type", ""))
            key = (tr.state.mm_stage, last_msg_type)
            self.normal_transitions.setdefault(key, set()).add(
                tr.feedback.next_state.mm_stage
            )
            self._bootstrapped_keys.add(key)

    def check(
        self,
        prev_state: ObservableState,
        seq_json: Dict[str, Any],
        fb: ExecutionFeedback,
    ) -> Tuple[bool, Optional[str]]:
        """Return `(spec_deviation, deviation_id)`."""
        if fb.spec_deviation:
            return True, fb.deviation_id or "PROXY_SPEC_DEVIATION"

        msgs = seq_json.get("messages") or []
        if not msgs:
            return False, None

        last_msg = msgs[-1]
        msg_type = str(last_msg.get("msg_type", ""))
        sec_hdr = str(last_msg.get("security_header", "plain"))
        is_accepted = (
            fb.cause_code is None
            and not fb.timed_out
            and fb.response_type not in {"Status5GMM", "Status5GSM", "EmptyFrameReject"}
            and "Reject" not in fb.response_type
        )

        # Rule 1: Reserved/invalid security header must never be accepted
        if sec_hdr == "invalid_reserved" and is_accepted:
            return True, "SEC_HDR_INVALID_RESERVED_ACCEPTED"

        # Rule 2: Plain NAS message accepted after security context is active (except Deregistration)
        if (
            prev_state.sec_ctx == "SEC_ON"
            and sec_hdr == "plain"
            and is_accepted
            and msg_type not in {"DeregistrationRequest", "IdentityResponse"}
        ):
            return True, "PLAIN_NAS_ACCEPTED_UNDER_SEC_ON"

        # Rule 3: Unexpected state transition relative to bootstrapped normal table
        key = (prev_state.mm_stage, msg_type)
        if key in self.normal_transitions:
            allowed_next = self.normal_transitions[key]
            if fb.next_state.mm_stage not in allowed_next:
                return (
                    True,
                    f"UNEXPECTED_TRANSITION:{prev_state.mm_stage}->{fb.next_state.mm_stage}",
                )
        elif is_accepted and fb.next_state.depth() > prev_state.depth() + 0.30:
            # Skipped intermediate stages (e.g., DEREGISTERED -> REGISTERED directly)
            return (
                True,
                f"STAGE_SKIP_TRANSITION:{prev_state.mm_stage}->{fb.next_state.mm_stage}",
            )

        return False, None


class DualOracle:
    """Combines `AvailabilityOracle` and `SpecDeviationOracle` into one evaluator."""

    def __init__(
        self,
        availability: Optional[AvailabilityOracle] = None,
        spec_deviation: Optional[SpecDeviationOracle] = None,
    ) -> None:
        self.availability = availability or AvailabilityOracle()
        self.spec_deviation = spec_deviation or SpecDeviationOracle()

    def bootstrap(self, benign_traces: Iterable[TraceRecord]) -> None:
        self.spec_deviation.bootstrap(benign_traces)

    def evaluate(
        self,
        prev_state: ObservableState,
        seq_json: Dict[str, Any],
        fb: ExecutionFeedback,
    ) -> ExecutionFeedback:
        crashed, crash_reason = self.availability.check(fb)
        deviated, dev_id = self.spec_deviation.check(prev_state, seq_json, fb)
        return replace(
            fb,
            crashed_or_hung=crashed,
            spec_deviation=deviated,
            deviation_id=dev_id or crash_reason or fb.deviation_id,
        )
