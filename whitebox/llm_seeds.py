"""Ask an LLM for NAS seeds for one trace target and validate every proposal.

The model only proposes. A seed is used after it passes, in order: JSON
schema, hex and length, the pinned NAS decoder, message type, trace format,
state context, duplicate check and one execution through the real harness.
Every rejection is recorded with its stage and reason.
"""

import hashlib
import json
import re
import struct
from pathlib import Path

import graphmap
import llm
import seeds

PROMPT_VERSION = "amf-trace-seed-v1"
MAX_STEPS = 8
MAX_MESSAGE_BYTES = 4096
SOURCE_LIMIT = 7000
FIELDS = (
    "target",
    "message_type",
    "session_family",
    "seed_hex",
    "reasoning_summary",
    "expected_context",
    "generation_id",
)
# TS 24.501 table 9.7.1, uplink 5GMM messages under their library type names.
MESSAGE_CODES = {
    "RegReq": 0x41,
    "RegComplete": 0x43,
    "DeregReqUEOrig": 0x45,
    "DeregAcceptUETerm": 0x48,
    "SvcReq": 0x4C,
    "CfgUpdateComplete": 0x55,
    "AuthRsp": 0x57,
    "AuthFailure": 0x59,
    "IdRsp": 0x5C,
    "SecModeComplete": 0x5E,
    "SecModeRej": 0x5F,
    "Status5GMM": 0x64,
    "NotifRsp": 0x66,
    "ULNASTransport": 0x67,
}


def encode_trace(messages):
    """The trace format of amf/trace_test.go."""
    return b"".join(struct.pack(">H", len(m)) + m for m in messages)


def decode_trace(data):
    messages = []
    while len(data) >= 2:
        length = min(struct.unpack(">H", data[:2])[0], len(data) - 2)
        if length:
            messages.append(data[2 : 2 + length])
        data = data[2 + length :]
    return messages


def source_of(node, roots, limit=60):
    """The declaration of a graph node, cut after limit lines."""
    for prefix, root in roots.items():
        if node["file"].startswith(prefix):
            path = root / node["file"][len(prefix) :]
            lines = path.read_text(encoding="utf-8").splitlines()[node["line"] - 1 :]
            for end, line in enumerate(lines[:limit]):
                if line == "}":
                    return "\n".join(lines[: end + 1])
            return "\n".join(lines[:limit]) + "\n\t// ... truncated"
    return ""


def struct_of(node, roots, name):
    """The IE struct of a NAS message, from the file that declares its decoder."""
    for prefix, root in roots.items():
        if node["file"].startswith(prefix):
            text = (root / node["file"][len(prefix) :]).read_text(encoding="utf-8")
            found = re.search(r"type %s struct \{.*?\n\}" % name, text, re.DOTALL)
            return found.group(0) if found else ""
    return ""


def context_pack(model, roots, state):
    """Handler signatures, source excerpts and IE structs for one start state."""
    handled = [message for s, message in model.units if s == state]
    handlers = []
    for case in model.cases.get((state, graphmap.MESSAGE_EVENT), ()):
        for call in case["calls"] or ():
            node = model.nodes.get(call)
            if case["message"] and node and "/gmm" in node["pkg"] and call not in handlers:
                handlers.append(call)
    structs, excerpts, used = [], [], 0
    for message in handled:
        node = model.nodes.get(graphmap.decoder(message))
        if node:
            structs.append(struct_of(node, roots, message))
    for name in handlers:
        excerpt = source_of(model.nodes[name], roots)
        if used + len(excerpt) > SOURCE_LIMIT:
            excerpt = excerpt.split("\n", 1)[0]
        excerpts.append(excerpt)
        used += len(excerpt)
    return {
        "state": state,
        "handled": handled,
        "handlers": [graphmap.short(h) for h in handlers],
        "structs": structs,
        "source": excerpts,
    }


def build_prompt(target, pack, prefix, existing, count, generation_id, feedback, uncovered):
    codes = ", ".join(
        "{}=0x{:02x}".format(m, MESSAGE_CODES[m])
        for m in pack["handled"]
        if m in MESSAGE_CODES
    )
    parts = [
        "You propose test inputs for a locally run, in-process fuzzer of the open-source "
        "free5GC AMF, used for authorized robustness research.",
        "Target: {}. The harness first sends these fixed NAS messages in one UE context "
        "(do not repeat them): {}. The UE is then in GMM state {}. Your messages follow, "
        "in order, in the same UE context.".format(target, prefix or "none", pack["state"]),
        "Rules: every message is a complete PLAIN 5GMM message (first byte 7e, second 00); "
        "the harness adds NAS security itself. A 5GSM message goes inside UL NAS "
        "TRANSPORT. At most {} messages per seed. The first message of a seed must be one "
        "of the types handled in state {}: {}.".format(MAX_STEPS, pack["state"], codes),
        "Information elements of those messages in the pinned free5gc/nas library:\n"
        + "\n".join(pack["structs"]),
        "AMF handler source (pinned):\n" + "\n\n".join(pack["source"]),
        "Existing seeds, as lists of message hex (do not repeat them):\n"
        + json.dumps(existing),
    ]
    if feedback:
        parts.append(
            "Earlier proposals that were rejected, with the observed reason:\n"
            + json.dumps(feedback, indent=1)
        )
    if uncovered:
        parts.append(
            "AMF functions reachable from this state that have not run yet:\n"
            + "\n".join(uncovered)
        )
    parts.append(
        'Return only a JSON object {{"seeds": [...]}} with exactly {} items. Each item has '
        'exactly these keys: "target" ("{}"), "message_type" (type name of the first '
        'message, from the list above), "session_family" ("single" for one message, '
        '"trace" for several), "seed_hex" (list of hex strings, one per message), '
        '"reasoning_summary" (one sentence), "expected_context" (one sentence), '
        '"generation_id" ("{}"). Prefer inputs that reach different branches: optional '
        "IEs, boundary lengths and values, and meaningful message orders.".format(
            count, target, generation_id
        )
    )
    return "\n\n".join(parts)


def schema_error(item, target, generation_id):
    if not isinstance(item, dict):
        return "not an object"
    missing = [k for k in FIELDS if k not in item]
    unknown = sorted(set(item) - set(FIELDS))
    if missing or unknown:
        return "missing {} / unknown {}".format(missing, unknown)
    for key in FIELDS:
        if key != "seed_hex" and not isinstance(item[key], str):
            return "{} must be a string".format(key)
    if not isinstance(item["seed_hex"], list) or not all(
        isinstance(h, str) for h in item["seed_hex"]
    ):
        return "seed_hex must be a list of strings"
    if item["target"] != target or item["generation_id"] != generation_id:
        return "target or generation_id does not match the request"
    if item["session_family"] not in ("single", "trace"):
        return "session_family must be single or trace"
    return None


def parse_messages(item):
    """The proposed messages, or (None, reason)."""
    if not 1 <= len(item["seed_hex"]) <= MAX_STEPS:
        return None, "a seed has 1..{} messages".format(MAX_STEPS)
    messages = []
    for value in item["seed_hex"]:
        try:
            data = bytes.fromhex(value)
        except ValueError:
            return None, "not hexadecimal"
        if not 3 <= len(data) <= MAX_MESSAGE_BYTES:
            return None, "a message has 3..{} bytes".format(MAX_MESSAGE_BYTES)
        messages.append(data)
    return messages, None


def validate(
    items, target, generation_id, handled, uplink, seen, execute, run_tool=seeds.nastool
):
    """One record per proposal. seen holds hex traces and gains accepted ones.

    execute(target, data) runs a trace in the harness and returns at least
    {"failure": signature or None, "steps": n, "handled_steps": n}.
    """
    records = []
    for index, item in enumerate(items):
        record = {
            "index": index,
            "proposal": item,
            "input_mode": "llm-trace",
            "status": "rejected",
            "schema_ok": False,
            "decoder_ok": False,
        }
        records.append(record)

        def reject(stage, reason, record=record):
            record.update(stage=stage, error=str(reason)[:300])

        error = schema_error(item, target, generation_id)
        if error:
            reject("schema", error)
            continue
        record["schema_ok"] = True
        messages, error = parse_messages(item)
        if error:
            reject("hex", error)
            continue
        outcomes = run_tool([{"op": "parse", "hex": m.hex()} for m in messages])
        bad = [
            "message {}: {}".format(i, o.get("error", "not a plain 5GMM message"))
            for i, (m, o) in enumerate(zip(messages, outcomes))
            if not o["ok"] or m[0] != 0x7E or m[1] != 0
        ]
        if bad:
            reject("decoder", "; ".join(bad))
            continue
        record["decoder_ok"] = True
        types = [o["parsed_type"] for o in outcomes]
        record["message_types"] = types
        if types[0] != item["message_type"]:
            reject("message_type", "declared {}, decoded {}".format(item["message_type"], types[0]))
            continue
        data = encode_trace(messages)
        expected = "single" if len(messages) == 1 else "trace"
        if item["session_family"] != expected or decode_trace(data) != messages:
            reject("trace_format", "session_family must be {} for {} message(s)".format(expected, len(messages)))
            continue
        if types[0] not in handled or any(t not in uplink for t in types):
            reject("context", "first message must be one of {}; all must be uplink 5GMM".format(handled))
            continue
        record.update(hex=data.hex(), sha256=hashlib.sha256(data).hexdigest())
        if data.hex() in seen:
            record.update(status="duplicate", stage="duplicate", error="already a seed")
            continue
        seen.add(data.hex())
        outcome = execute(target, data)
        record["execution"] = outcome
        if outcome.get("failure"):
            # Not an invalid seed: keep it for triage, outside the fuzz corpus.
            record.update(status="candidate-failure", stage="execution", error=outcome["failure"])
            continue
        if not outcome.get("steps"):
            reject("execution", "the harness sent none of the messages")
            continue
        record["status"] = "accepted"
    return records


def generate(
    client,
    directory,
    target,
    pack,
    prefix,
    existing,
    execute,
    count=8,
    context=None,
    feedback=(),
    uncovered=(),
    run_tool=seeds.nastool,
):
    """One request and its validation, saved in directory; reused if present.

    existing holds the target's seeds as hex traces.
    """
    info_path = Path(directory) / "generation.json"
    if info_path.is_file():
        return json.loads(info_path.read_text(encoding="utf-8"))
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    generation_id = hashlib.sha256(
        json.dumps([target, context], sort_keys=True).encode("utf-8")
    ).hexdigest()[:12]
    prompt = build_prompt(
        target,
        pack,
        [m.hex() for m in prefix],
        [[m.hex() for m in decode_trace(bytes.fromhex(h))] for h in existing],
        count,
        generation_id,
        list(feedback),
        list(uncovered),
    )
    llm.write_atomic(directory / "prompt.txt", prompt)
    info = {
        "schema_version": 1,
        "kind": "refine" if feedback or uncovered else "explore",
        "target": target,
        "generation_id": generation_id,
        "prompt_version": PROMPT_VERSION,
    }
    items, records = [], []
    try:
        text, call = client.complete(
            prompt, PROMPT_VERSION, context=dict(context or {}, target=target)
        )
    except llm.LLMError as error:
        info.update(status="llm_error", error=str(error)[:300], call=error.record)
    else:
        llm.write_atomic(directory / "response.txt", text)
        info.update(status="completed", call=call)
        try:
            items = json.loads(text)["seeds"]
            if not isinstance(items, list):
                raise TypeError("seeds is not a list")
        except (ValueError, KeyError, TypeError) as error:
            info.update(status="invalid_response", error=str(error)[:300])
            items = []
        records = validate(
            items,
            target,
            generation_id,
            pack["handled"],
            set(MESSAGE_CODES),
            set(existing),
            execute,
            run_tool,
        )
    info["counts"] = {
        "proposed": len(records),
        "schema_valid": sum(r["schema_ok"] for r in records),
        "decoder_valid": sum(r["decoder_ok"] for r in records),
        "accepted": sum(r["status"] == "accepted" for r in records),
        "duplicate": sum(r["status"] == "duplicate" for r in records),
        "candidate_failure": sum(r["status"] == "candidate-failure" for r in records),
    }
    llm.write_atomic(
        directory / "records.jsonl",
        "".join(json.dumps(r, sort_keys=True) + "\n" for r in records),
    )
    llm.write_atomic(info_path, json.dumps(info, indent=2) + "\n")
    return info
