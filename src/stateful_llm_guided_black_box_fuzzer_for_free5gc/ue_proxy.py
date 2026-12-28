"""
Live-Context UE Proxy Interface (`ue_proxy.py`).

Defines the abstract `BaseUEProxy` interface (with `use_live_context` ablation
support and adapter hooks for a future live free5GC/UERANSIM or N1/NGAP
client) and a deterministic `MockUEProxy` for unit testing.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List, Tuple

from .nas_encoder import (
    EPD_5GMM,
    EPD_5GSM,
    MSG_TYPE_5GMM,
    MSG_TYPE_5GSM,
    SECURITY_HEADER_MAP,
)
from .nas_schema_and_controller import (
    ExecutionFeedback,
    ObservableState,
    TraceRecord,
)

_REV_5GMM = {v: k for k, v in MSG_TYPE_5GMM.items()}
_REV_5GSM = {v: k for k, v in MSG_TYPE_5GSM.items()}
_REV_SEC_HDR = {v: k for k, v in SECURITY_HEADER_MAP.items()}


def _parse_mock_frame(frame: bytes) -> Tuple[str, str]:
    """
    Extract `(msg_type_name, sec_hdr_name)` from either a binary TS 24.501
    frame produced by `NASEncoder` or a text-marker test frame.
    """
    if len(frame) >= 3 and frame[0] in (EPD_5GMM, EPD_5GSM):
        sec_hdr_code = frame[1] & 0x0F if frame[0] == EPD_5GMM else 0x00
        sec_hdr_name = _REV_SEC_HDR.get(sec_hdr_code, "plain")
        inner = frame[7:] if (frame[0] == EPD_5GMM and sec_hdr_code != 0x00 and len(frame) >= 10) else frame
        if len(inner) >= 3 and inner[0] == EPD_5GMM:
            return _REV_5GMM.get(inner[2], "Unknown5GMM"), sec_hdr_name
        if len(inner) >= 4 and inner[0] == EPD_5GSM:
            return _REV_5GSM.get(inner[3], "Unknown5GSM"), sec_hdr_name

    # Fallback for lightweight text-marker unit tests
    text = frame.decode("utf-8", errors="ignore")
    sec_hdr_name = "invalid_reserved" if "invalid_reserved" in text else "plain"
    for name in (
        "RegistrationRequest",
        "AuthenticationResponse",
        "SecurityModeComplete",
        "PDUSessionEstablishmentRequest",
        "ULNASTransport",
    ):
        if name in text:
            return name, sec_hdr_name
    return "Unknown", sec_hdr_name


class BaseUEProxy(ABC):
    """
    Abstract black-box UE proxy.

    When `use_live_context=True`, implementations handle in-flight NAS
    integrity protection (MAC), ciphering, and SQN synchronization so mutated
    messages are not trivially dropped at the outer security check.
    """

    def __init__(self, use_live_context: bool = True) -> None:
        self.use_live_context = use_live_context

    @abstractmethod
    def send_in_live_context(self, frames: List[bytes]) -> ExecutionFeedback:
        """Transmit encoded NAS frames to the target and return black-box feedback."""

    @abstractmethod
    def log_and_minimize(self, trace: TraceRecord) -> None:
        """Persist and optionally delta-minimize a bug-triggering trace."""

    @abstractmethod
    def reset_target_if_unhealthy(self) -> None:
        """Probe NF health and reset UE/target session state if needed."""


class MockUEProxy(BaseUEProxy):
    """
    Simulated black-box UE proxy for deterministic unit tests.

    Models a simplified 5G NAS lifecycle:
    DEREGISTERED -> AUTH_PENDING -> SMC_PENDING -> REGISTERED -> PDU_EST
    using strictly black-box observable responses and 5GMM/5GSM cause codes.
    """

    def __init__(self, use_live_context: bool = True) -> None:
        super().__init__(use_live_context=use_live_context)
        self.state = ObservableState(
            mm_stage="DEREGISTERED",
            sec_ctx="NO_SEC",
            pdu_active=False,
        )
        self.sqn: int = 0
        self.sent_batches: List[List[bytes]] = []
        self.logged_bugs: List[TraceRecord] = []
        self.reset_count: int = 0

    def send_in_live_context(self, frames: List[bytes]) -> ExecutionFeedback:
        self.sent_batches.append(frames)
        if not frames:
            return ExecutionFeedback(
                next_state=self.state,
                response_type="EmptyFrameReject",
                cause_code=96,
                latency_sec=0.001,
            )

        if self.use_live_context:
            self.sqn += 1

        last_frame = frames[-1]
        msg_type, sec_hdr = _parse_mock_frame(last_frame)

        # Simple deterministic mock rules driven by decoded message type / markers
        if b"CRASH" in last_frame:
            return ExecutionFeedback(
                next_state=self.state,
                response_type="Timeout",
                timed_out=True,
                crashed_or_hung=True,
                latency_sec=0.05,
            )

        if self.state.mm_stage == "DEREGISTERED" and msg_type == "RegistrationRequest":
            self.state = ObservableState("AUTH_PENDING", "NO_SEC", False)
            return ExecutionFeedback(
                next_state=self.state,
                response_type="AuthenticationRequest",
                latency_sec=0.002,
            )

        if self.state.mm_stage == "AUTH_PENDING" and msg_type == "AuthenticationResponse":
            self.state = ObservableState("SMC_PENDING", "SEC_INIT", False)
            return ExecutionFeedback(
                next_state=self.state,
                response_type="SecurityModeCommand",
                latency_sec=0.002,
            )

        if self.state.mm_stage == "SMC_PENDING" and msg_type == "SecurityModeComplete":
            if not self.use_live_context:
                return ExecutionFeedback(
                    next_state=self.state,
                    response_type="SecurityModeReject",
                    cause_code=24,
                    latency_sec=0.002,
                )
            self.state = ObservableState("REGISTERED", "SEC_ON", False)
            return ExecutionFeedback(
                next_state=self.state,
                response_type="RegistrationAccept",
                latency_sec=0.002,
            )

        if self.state.mm_stage == "REGISTERED" and msg_type in (
            "PDUSessionEstablishmentRequest",
            "ULNASTransport",
        ):
            self.state = ObservableState("PDU_EST", "SEC_ON", True)
            return ExecutionFeedback(
                next_state=self.state,
                response_type="PDUSessionEstablishmentAccept",
                latency_sec=0.002,
            )

        if sec_hdr == "invalid_reserved" and self.state.sec_ctx == "SEC_ON":
            return ExecutionFeedback(
                next_state=self.state,
                response_type="UnexpectedAccept",
                spec_deviation=True,
                deviation_id="SEC_HDR_INVALID_RESERVED_ACCEPTED",
                latency_sec=0.002,
            )

        return ExecutionFeedback(
            next_state=self.state,
            response_type="Status5GMM",
            cause_code=98,
            latency_sec=0.002,
        )

    def log_and_minimize(self, trace: TraceRecord) -> None:
        self.logged_bugs.append(trace)

    def reset_target_if_unhealthy(self) -> None:
        self.reset_count += 1
        self.state = ObservableState("DEREGISTERED", "NO_SEC", False)
        self.sqn = 0
