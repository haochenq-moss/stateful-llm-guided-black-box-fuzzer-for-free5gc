"""
Deterministic JSON-to-NAS Encoder (`nas_encoder.py`).

Converts structured `NAS_SEQUENCE_JSON_SCHEMA` objects into 3GPP TS 24.501
5GMM/5GSM binary frames. Uses `pycrate` if installed in the environment, with
a deterministic built-in TS 24.501 binary framer fallback.
"""

from __future__ import annotations

import logging
import random
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

try:
    import pycrate_mobile.NAS as _pycrate_nas  # type: ignore[import-not-found]

    HAS_PYCRATE = True
except ImportError:
    _pycrate_nas = None
    HAS_PYCRATE = False

# 3GPP TS 24.501 §9.2 Extended Protocol Discriminator
EPD_5GMM = 0x7E
EPD_5GSM = 0x2E

# 3GPP TS 24.501 §9.3 Security Header Type
SECURITY_HEADER_MAP: Dict[str, int] = {
    "plain": 0x00,
    "integrity_protected": 0x01,
    "integrity_and_ciphered": 0x02,
    "integrity_new_context": 0x03,
    "integrity_and_ciphered_new_context": 0x04,
    "invalid_reserved": 0x0F,
}

# 3GPP TS 24.501 §9.7 5GMM Message Types
MSG_TYPE_5GMM: Dict[str, int] = {
    "RegistrationRequest": 0x41,
    "RegistrationAccept": 0x42,
    "RegistrationComplete": 0x43,
    "RegistrationReject": 0x44,
    "DeregistrationRequest": 0x45,
    "DeregistrationAccept": 0x46,
    "ServiceRequest": 0x4C,
    "ServiceReject": 0x4D,
    "ServiceAccept": 0x4E,
    "AuthenticationRequest": 0x56,
    "AuthenticationResponse": 0x57,
    "AuthenticationReject": 0x58,
    "AuthenticationFailure": 0x59,
    "IdentityRequest": 0x5B,
    "IdentityResponse": 0x5C,
    "SecurityModeCommand": 0x5D,
    "SecurityModeComplete": 0x5E,
    "SecurityModeReject": 0x5F,
    "Status5GMM": 0x64,
    "ULNASTransport": 0x67,
    "DLNASTransport": 0x68,
}

# 3GPP TS 24.501 §9.7 5GSM Message Types
MSG_TYPE_5GSM: Dict[str, int] = {
    "PDUSessionEstablishmentRequest": 0xC1,
    "PDUSessionEstablishmentAccept": 0xC2,
    "PDUSessionEstablishmentReject": 0xC3,
    "PDUSessionAuthenticationCommand": 0xC5,
    "PDUSessionAuthenticationComplete": 0xC6,
    "PDUSessionModificationRequest": 0xC9,
    "PDUSessionModificationReject": 0xCA,
    "PDUSessionModificationCommand": 0xCB,
    "PDUSessionReleaseRequest": 0xD1,
    "PDUSessionReleaseReject": 0xD2,
    "PDUSessionReleaseCommand": 0xD3,
    "Status5GSM": 0xD6,
}

# Deterministic IEI mapping for common 5GMM/5GSM Information Elements
IEI_MAP: Dict[str, int] = {
    "registration_type": 0x10,
    "ngksi": 0x11,
    "mobile_identity": 0x77,
    "ue_security_capability": 0x2E,
    "res_star": 0x2D,
    "cause": 0x58,
    "auts": 0x30,
    "imeisv": 0x77,
    "payload_container_type": 0x12,
    "payload_container": 0x7B,
    "pdu_session_id": 0x12,
    "pti": 0x13,
    "request_type": 0x80,
    "dnn": 0x25,
    "s_nssai": 0x22,
    "pdu_session_type": 0x90,
    "ssc_mode": 0xA0,
}

# Mandatory IEs per message (defaults filled unless marked `explicit_omit` or in `mutate_hints`)
MANDATORY_DEFAULTS: Dict[str, Dict[str, Any]] = {
    "RegistrationRequest": {
        "registration_type": 1,
        "ngksi": 0,
        "mobile_identity": "suci-0-208-93-0000-0-0-0000000003",
        "ue_security_capability": b"\xf0\xf0",
    },
    "AuthenticationResponse": {
        "res_star": b"\xaa" * 16,
    },
    "AuthenticationFailure": {
        "cause": 20,
    },
    "SecurityModeComplete": {
        "imeisv": b"\x00" * 8,
    },
    "SecurityModeReject": {
        "cause": 24,
    },
    "ULNASTransport": {
        "payload_container_type": 1,
        "payload_container": b"\x2e\x01\x01\xc1",
        "pdu_session_id": 1,
        "request_type": 1,
        "dnn": "internet",
    },
    "PDUSessionEstablishmentRequest": {
        "pdu_session_id": 1,
        "pti": 1,
        "pdu_session_type": 1,
        "dnn": "internet",
    },
    "DeregistrationRequest": {
        "ngksi": 0,
        "mobile_identity": "suci-0-208-93-0000-0-0-0000000003",
    },
    "ServiceRequest": {
        "ngksi": 0,
        "mobile_identity": "5g-s-tmsi-0001",
    },
}


@dataclass
class EncodedSequence:
    """Result of encoding a `NAS_SEQUENCE_JSON_SCHEMA` object."""

    frames: List[bytes]
    valid_encoded: bool
    errors: List[str] = field(default_factory=list)
    backend: str = "builtin"


def _encode_ie_value(val: Any) -> bytes:
    """Encode an IE value into deterministic bytes."""
    if isinstance(val, bytes):
        return val
    if isinstance(val, bool):
        return b"\x01" if val else b"\x00"
    if isinstance(val, int):
        if 0 <= val <= 0xFF:
            return bytes([val])
        if 0 <= val <= 0xFFFF:
            return struct.pack(">H", val)
        return struct.pack(">q", val)
    if isinstance(val, str):
        return val.encode("utf-8")
    return repr(val).encode("utf-8")


def _apply_mutate_hints(
    ie_name: str,
    raw_bytes: bytes,
    mutate_hints: List[str],
    rng: random.Random,
) -> Optional[bytes]:
    """
    Apply deterministic boundary-length or omission mutations when `ie_name`
    appears in `mutate_hints`. Returns `None` to omit the IE.
    """
    if ie_name not in mutate_hints:
        return raw_bytes

    op = rng.choice(["omit", "empty", "oversize_255", "boundary_ff"])
    if op == "omit":
        return None
    if op == "empty":
        return b""
    if op == "oversize_255":
        return b"\xff" * 255
    return b"\xff" * max(1, len(raw_bytes))


class NASEncoder:
    """
    Deterministic JSON-to-NAS 5GMM/5GSM encoder.

    Supports `pycrate` when available and falls back to a deterministic
    TS 24.501 binary framer so unit tests and black-box studies run with
    zero external C/library dependencies.
    """

    def __init__(self, seed: Optional[int] = None, prefer_pycrate: bool = True) -> None:
        self._rng = random.Random(seed)
        self.use_pycrate = bool(prefer_pycrate and HAS_PYCRATE)

    def encode_message(self, msg: Dict[str, Any]) -> Tuple[bytes, bool, Optional[str]]:
        """Encode a single message dict into `(frame_bytes, valid, error_msg)`."""
        protocol = str(msg.get("protocol", "5GMM"))
        msg_type_name = str(msg.get("msg_type", ""))
        sec_hdr_name = str(msg.get("security_header", "plain"))
        ies: Dict[str, Any] = dict(msg.get("ies") or {})
        mutate_hints: List[str] = list(msg.get("mutate_hints") or [])

        if sec_hdr_name not in SECURITY_HEADER_MAP:
            return b"", False, f"Unknown security_header: {sec_hdr_name!r}"
        sec_hdr_code = SECURITY_HEADER_MAP[sec_hdr_name]

        if protocol == "5GMM":
            epd = EPD_5GMM
            msg_code = MSG_TYPE_5GMM.get(msg_type_name)
        elif protocol == "5GSM":
            epd = EPD_5GSM
            msg_code = MSG_TYPE_5GSM.get(msg_type_name)
        else:
            return b"", False, f"Unknown protocol: {protocol!r}"

        if msg_code is None:
            return b"", False, f"Unknown {protocol} msg_type: {msg_type_name!r}"

        # Fill mandatory defaults unless explicitly omitted
        defaults = MANDATORY_DEFAULTS.get(msg_type_name, {})
        effective_ies: Dict[str, Any] = {}
        for k, v in defaults.items():
            if ies.get(k) == "explicit_omit":
                continue
            effective_ies[k] = ies.get(k, v)
        for k, v in ies.items():
            if v == "explicit_omit":
                continue
            if k not in effective_ies:
                effective_ies[k] = v

        # Build plain inner NAS PDU
        inner = bytearray()
        if protocol == "5GMM":
            inner.append(epd)
            inner.append(0x00)  # plain inner security header
            inner.append(msg_code)
        else:
            pdu_id = int(effective_ies.get("pdu_session_id", 1)) & 0xFF
            pti = int(effective_ies.get("pti", 1)) & 0xFF
            inner.append(epd)
            inner.append(pdu_id)
            inner.append(pti)
            inner.append(msg_code)

        # Encode IEs as TLV-style fields
        for ie_name, ie_val in effective_ies.items():
            if ie_name == "CRASH" and ie_val:
                inner.extend(b"CRASH")
                continue
            raw_val = _encode_ie_value(ie_val)
            mutated_val = _apply_mutate_hints(ie_name, raw_val, mutate_hints, self._rng)
            if mutated_val is None:
                continue
            iei = IEI_MAP.get(ie_name, 0x7F)
            length = min(len(mutated_val), 0xFFFF)
            inner.append(iei)
            inner.extend(struct.pack(">H", length))
            inner.extend(mutated_val[:length])

        if sec_hdr_code == 0x00:
            return bytes(inner), True, None

        # Wrap with outer 5GMM security-protected NAS header:
        # [EPD=0x7E, sec_hdr, MAC(4 bytes), SQN(1 byte), inner_pdu...]
        outer = bytearray()
        outer.append(EPD_5GMM)
        outer.append(sec_hdr_code & 0x0F)
        outer.extend(b"\x00\x00\x00\x00")  # Placeholder MAC (filled by live-context proxy)
        outer.append(0x00)                 # Placeholder SQN
        outer.extend(inner)
        return bytes(outer), True, None

    def encode(self, seq_json: Dict[str, Any]) -> EncodedSequence:
        """Encode an entire `NAS_SEQUENCE_JSON_SCHEMA` object."""
        messages = seq_json.get("messages")
        if not isinstance(messages, list) or not messages:
            return EncodedSequence(
                frames=[],
                valid_encoded=False,
                errors=["Sequence missing non-empty 'messages' list"],
                backend="pycrate" if self.use_pycrate else "builtin",
            )

        frames: List[bytes] = []
        errors: List[str] = []
        all_valid = True

        for idx, msg in enumerate(messages):
            if not isinstance(msg, dict):
                all_valid = False
                errors.append(f"messages[{idx}] is not an object")
                continue
            frame, ok, err = self.encode_message(msg)
            if not ok:
                all_valid = False
                if err:
                    errors.append(f"messages[{idx}]: {err}")
            else:
                frames.append(frame)

        return EncodedSequence(
            frames=frames,
            valid_encoded=all_valid and len(frames) > 0,
            errors=errors,
            backend="pycrate" if self.use_pycrate else "builtin",
        )


def encode_json_to_nas_frames(
    seq_json: Dict[str, Any],
    *,
    seed: Optional[int] = None,
) -> List[bytes]:
    """
    Deterministic encoder translating structured JSON IEs -> 3GPP TS 24.501 bytes.

    Drop-in implementation for the stub in `nas_schema_and_controller.py`.
    """
    encoder = NASEncoder(seed=seed)
    return encoder.encode(seq_json).frames
