"""
3GPP TS 24.501 Mini-RAG (`spec_rag.py`).

Provides concise, black-box specification snippets keyed by `mm_stage`,
`msg_type`, and `5GMM`/`5GSM` cause codes, with an explicit `use_rag`
ablation flag (`w/o Spec-RAG`).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULT_STAGE_SPECS: Dict[str, str] = {
    "DEREGISTERED": (
        "[TS 24.501 §5.5.1] In 5GMM-DEREGISTERED, UE initiates Initial Registration via "
        "RegistrationRequest (plain or integrity_protected if valid 5G-GUTI/ngKSI exists). "
        "Mandatory IEs: 5GS registration type, ngKSI, 5GS mobile identity, UE security capability."
    ),
    "AUTH_PENDING": (
        "[TS 24.501 §5.4.1] Upon receiving AuthenticationRequest (RAND, AUTN, ngKSI, ABBA), "
        "UE replies with AuthenticationResponse (RES*) or AuthenticationFailure (#20 MAC failure, "
        "#21 Synch failure, #26 Non-5G authentication unacceptable). Security context is NO_SEC."
    ),
    "SMC_PENDING": (
        "[TS 24.501 §5.4.2] Upon receiving SecurityModeCommand (selected NAS security algorithms, "
        "replayed UE security capabilities, IMEISV request, ngKSI), UE verifies integrity with "
        "new K_NASint and replies with integrity_and_ciphered_new_context SecurityModeComplete "
        "(or plain/integrity SecurityModeReject on mismatch)."
    ),
    "REGISTERED": (
        "[TS 24.501 §5.4.5 / §6.4] In 5GMM-REGISTERED (SEC_ON), NAS messages use "
        "integrity_and_ciphered security header. UE may send ULNASTransport carrying a 5GSM "
        "payload (PDUSessionEstablishmentRequest, PDUSessionReleaseRequest) with PDU Session ID "
        "and Request type, or Mobility/Periodic RegistrationUpdate, or DeregistrationRequest."
    ),
    "PDU_EST": (
        "[TS 24.501 §6.4.1] In PDU_EST (SEC_ON, pdu_active=True), UE holds an active PDU session "
        "and may send 5GSM PDUSessionModificationRequest, PDUSessionReleaseRequest, "
        "additional ULNASTransport for new PDU Session IDs, ServiceRequest, or DeregistrationRequest."
    ),
}

DEFAULT_MSG_SPECS: Dict[str, str] = {
    "RegistrationRequest": (
        "[TS 24.501 §8.2.6] RegistrationRequest (5GMM, msgType=0x41): mandatory IEs include "
        "5GS registration type (initial=1, mobility=2, periodic=3, emergency=4), ngKSI, "
        "5GS mobile identity (SUCI or 5G-GUTI), and UE security capability (5G-EA0..EA3, 5G-IA0..IA3)."
    ),
    "AuthenticationResponse": (
        "[TS 24.501 §8.2.2] AuthenticationResponse (5GMM, msgType=0x57): carries Authentication "
        "response parameter (RES*, 16 octets). Sent in response to AuthenticationRequest."
    ),
    "AuthenticationFailure": (
        "[TS 24.501 §8.2.4] AuthenticationFailure (5GMM, msgType=0x59): carries 5GMM cause "
        "(#20, #21, #26) and optional Authentication failure parameter (AUTS, 14 octets for #21)."
    ),
    "IdentityResponse": (
        "[TS 24.501 §8.2.22] IdentityResponse (5GMM, msgType=0x5C): mandatory 5GS mobile identity "
        "(for example SUCI) answering an IdentityRequest."
    ),
    "Status5GMM": (
        "[TS 24.501 §8.2.29] 5GMM STATUS (5GMM, msgType=0x64): carries a mandatory 5GMM cause."
    ),
    "SecurityModeComplete": (
        "[TS 24.501 §8.2.26] SecurityModeComplete (5GMM, msgType=0x5E): must use "
        "integrity_and_ciphered_new_context security header; optional IMEISV and NAS message container."
    ),
    "SecurityModeReject": (
        "[TS 24.501 §8.2.27] SecurityModeReject (5GMM, msgType=0x5F): carries 5GMM cause "
        "(#23 UE security capabilities mismatch or #24 Security mode rejected, unspecified)."
    ),
    "ULNASTransport": (
        "[TS 24.501 §8.2.10] ULNASTransport (5GMM, msgType=0x67): carries Payload container type "
        "(N1 SM information=1), Payload container (5GSM frame), optional PDU session ID (1..15), "
        "Request type (initial request=1, existing PDU session=2), S-NSSAI, and DNN."
    ),
    "PDUSessionEstablishmentRequest": (
        "[TS 24.501 §8.3.1] PDUSessionEstablishmentRequest (5GSM, msgType=0xC1): carries "
        "PDU session ID, PTI, Integrity protection maximum data rate, optional PDU session type "
        "(IPv4=1, IPv6=2, IPv4v6=3), SSC mode, and 5GSM capability."
    ),
    "PDUSessionModificationRequest": (
        "[TS 24.501 §8.3.7] PDUSessionModificationRequest (5GSM, msgType=0xC9): modifies an "
        "existing PDU session's QoS rules, 5GSM capability, or mapped EPS bearer contexts."
    ),
    "PDUSessionReleaseRequest": (
        "[TS 24.501 §8.3.12] PDUSessionReleaseRequest (5GSM, msgType=0xD1): requests release "
        "of an active PDU session identified by PDU session ID and PTI."
    ),
    "DeregistrationRequest": (
        "[TS 24.501 §8.2.12] DeregistrationRequest (UE originating, 5GMM, msgType=0x45): "
        "carries De-registration type (switch off / normal), ngKSI, and 5GS mobile identity."
    ),
    "ServiceRequest": (
        "[TS 24.501 §8.2.16] ServiceRequest (5GMM, msgType=0x4C): sent in REGISTERED to activate "
        "user-plane resources; carries ngKSI, Service type, and 5G-S-TMSI."
    ),
}

DEFAULT_5GMM_CAUSE_SPECS: Dict[int, str] = {
    3: "5GMM #3 (Illegal UE): UE identity/SUCI rejected by network authentication/subscription.",
    6: "5GMM #6 (Illegal ME): Equipment identity check failed.",
    7: "5GMM #7 (5GS services not allowed): UE not permitted 5GS access in PLMN.",
    9: "5GMM #9 (UE identity cannot be derived): Network cannot resolve 5G-GUTI; retry with SUCI.",
    10: "5GMM #10 (Implicitly de-registered): UE context cleared; re-initiate Initial Registration.",
    11: "5GMM #11 (PLMN not allowed): Selected PLMN/TAC rejected.",
    20: "5GMM #20 (MAC failure): AUTN MAC verification failed during AKA.",
    21: "5GMM #21 (Synch failure): SQN out of range; include valid AUTS.",
    22: "5GMM #22 (Congestion): Backoff timer applies.",
    23: "5GMM #23 (UE security capabilities mismatch): Replayed capabilities differ from stored.",
    24: "5GMM #24 (Security mode rejected, unspecified): SMC failed integrity/policy check.",
    26: "5GMM #26 (Non-5G authentication unacceptable): AKA parameters invalid for 5G.",
    95: "5GMM #95 (Semantically incorrect message): Mandatory IE value out of valid semantic range.",
    96: "5GMM #96 (Invalid mandatory information): Missing or malformed mandatory IE.",
    97: "5GMM #97 (Message type non-existent or not implemented): Unknown 5GMM message type.",
    98: "5GMM #98 (Message type not compatible with protocol state): Message sent in wrong MM stage.",
    99: "5GMM #99 (IE non-existent or not implemented): Unknown IEI encountered.",
    100: "5GMM #100 (Conditional IE error): Conditional IE missing or unexpected.",
    101: "5GMM #101 (Message not compatible with protocol state): Out-of-order NAS message.",
    111: "5GMM #111 (Protocol error, unspecified): General NAS decoding/framing failure.",
}

DEFAULT_5GSM_CAUSE_SPECS: Dict[int, str] = {
    26: "5GSM #26 (Insufficient resources): SMF/UPF cannot allocate session resources.",
    27: "5GSM #27 (Missing or unknown DNN): Requested DNN not configured (e.g. use 'internet').",
    28: "5GSM #28 (Unknown PDU session type): Unsupported PDU session type.",
    29: "5GSM #29 (User authentication or authorization failed): Secondary auth/DN-AAA failed.",
    31: "5GSM #31 (Request rejected, unspecified): General 5GSM rejection.",
    32: "5GSM #32 (Service option not supported): Requested 5GSM feature unsupported.",
    33: "5GSM #33 (Requested service option not subscribed): Slice/DNN subscription mismatch.",
    38: "5GSM #38 (Network failure): Internal SMF/UPF failure.",
    43: "5GSM #43 (Invalid PDU session identity): PDU Session ID 0 or already in use.",
    67: "5GSM #67 (Insufficient resources for specific slice and DNN): S-NSSAI/DNN quota exceeded.",
    69: "5GSM #69 (Insufficient resources for specific slice): S-NSSAI quota exceeded.",
    95: "5GSM #95 (Semantically incorrect message): Invalid 5GSM IE semantics.",
    96: "5GSM #96 (Invalid mandatory information): Missing/malformed mandatory 5GSM IE.",
    97: "5GSM #97 (Message type non-existent or not implemented): Unknown 5GSM message type.",
    98: "5GSM #98 (Message type not compatible with protocol state): 5GSM message invalid in state.",
    99: "5GSM #99 (IE non-existent or not implemented): Unknown 5GSM IEI.",
    100: "5GSM #100 (Conditional IE error): Missing/unexpected conditional 5GSM IE.",
    101: "5GSM #101 (Message not compatible with protocol state): Out-of-order 5GSM message.",
    111: "5GSM #111 (Protocol error, unspecified): General 5GSM framing error.",
}


class SpecRAG:
    """
    Lightweight local 3GPP TS 24.501 specification lookup.

    Supports ablation via `use_rag=False` (returns an empty string so prompts
    omit spec guidance cleanly).
    """

    def __init__(
        self,
        use_rag: bool = True,
        kb_path: Optional[Path] = None,
    ) -> None:
        self.use_rag = use_rag
        self.stage_specs: Dict[str, str] = dict(DEFAULT_STAGE_SPECS)
        self.msg_specs: Dict[str, str] = dict(DEFAULT_MSG_SPECS)
        self.cause_5gmm_specs: Dict[int, str] = dict(DEFAULT_5GMM_CAUSE_SPECS)
        self.cause_5gsm_specs: Dict[int, str] = dict(DEFAULT_5GSM_CAUSE_SPECS)

        if kb_path is not None:
            self._load_external_kb(Path(kb_path))

    def _load_external_kb(self, kb_path: Path) -> None:
        """Merge optional external JSON knowledge base entries."""
        data: Dict[str, Any] = json.loads(kb_path.read_text(encoding="utf-8"))
        self.stage_specs.update(data.get("stages", {}))
        self.msg_specs.update(data.get("messages", {}))
        for k, v in data.get("causes_5gmm", {}).items():
            self.cause_5gmm_specs[int(k)] = str(v)
        for k, v in data.get("causes_5gsm", {}).items():
            self.cause_5gsm_specs[int(k)] = str(v)

    def lookup(
        self,
        mm_stage: str,
        cause_code: Optional[int] = None,
        msg_type: Optional[str] = None,
        protocol: Optional[str] = None,
    ) -> str:
        """
        Return concise 3GPP TS 24.501 snippets for `(mm_stage, msg_type, cause_code)`.

        When `self.use_rag` is False, returns `""` for the `w/o Spec-RAG` ablation.
        """
        if not self.use_rag:
            return ""

        snippets: List[str] = []

        if mm_stage in self.stage_specs:
            snippets.append(self.stage_specs[mm_stage])

        if msg_type and msg_type in self.msg_specs:
            snippets.append(self.msg_specs[msg_type])

        if cause_code is not None:
            if protocol == "5GSM" and cause_code in self.cause_5gsm_specs:
                snippets.append(self.cause_5gsm_specs[cause_code])
            elif protocol == "5GMM" and cause_code in self.cause_5gmm_specs:
                snippets.append(self.cause_5gmm_specs[cause_code])
            else:
                if cause_code in self.cause_5gmm_specs:
                    snippets.append(self.cause_5gmm_specs[cause_code])
                if cause_code in self.cause_5gsm_specs:
                    snippets.append(self.cause_5gsm_specs[cause_code])

        return "\n".join(snippets)

    def __call__(
        self,
        mm_stage: str,
        cause_code: Optional[int] = None,
        msg_type: Optional[str] = None,
        protocol: Optional[str] = None,
    ) -> str:
        """Allow `SpecRAG` instance to be passed directly as `rag_lookup`."""
        return self.lookup(
            mm_stage=mm_stage,
            cause_code=cause_code,
            msg_type=msg_type,
            protocol=protocol,
        )
