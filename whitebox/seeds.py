#!/usr/bin/env python3
"""Turn LLM proposals into a provenance-tracked Go fuzz seed corpus.

`encode` proposals are structured 5GMM messages encoded by the pinned
free5gc/nas library. `mutate` proposals are byte edits applied to existing
seeds; their output is deliberately malformed-capable and never claimed valid.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "src"))

from stateful_llm_guided_black_box_fuzzer_for_free5gc import llm_client  # noqa: E402
from stateful_llm_guided_black_box_fuzzer_for_free5gc.spec_rag import (  # noqa: E402
    SpecRAG,
)

import campaign  # noqa: E402

VERIFIED_SEEDS = {
    # free5gc/nas v1.3.0 message tests (also validSeeds in decoder_test.go).
    "reg_complete": "7e0043",
    "pdu_est_req": "2e0501c1ffff91a1",
    "gsm_status": "2e0101d632",
    "pdu_rel_req": "2e01bfd15924",
    # nastool encoding of the identity in the AMF's internal/nas/fuzz_test.go.
    "identity_rsp": "7e005c000c0102f839f0ff000000000010",
}
DEFAULT_MODELS = {"deepseek": "deepseek-flash", "ollama": "qwen3:14b"}
MAX_INPUT_BYTES = 4096
MAX_OPS = 4

IDENTITY = {"mcc": "3 digits", "mnc": "2-3 digits", "msin": "1-10 digits"}
MESSAGES = {
    "RegistrationRequest": {
        "registration_type": "integer 1-7",
        "follow_on_request": "boolean",
        "ngksi": "integer 0-7",
        "identity": IDENTITY,
        "ea": "list of integers 0-3 (ciphering algorithms)",
        "ia": "list of integers 0-3 (integrity algorithms)",
    },
    "IdentityResponse": {"identity": IDENTITY},
    "AuthenticationResponse": {"res_hex": "hex string, 4-16 bytes"},
    "AuthenticationFailure": {
        "cause": "integer 0-255",
        "auts_hex": "optional hex string, exactly 14 bytes",
    },
    "Status5GMM": {"cause": "integer 0-255"},
    "DeregistrationRequest": {
        "switch_off": "boolean",
        "access_type": "integer 1-3",
        "ngksi": "integer 0-7",
        "identity": IDENTITY,
    },
}
OP_EXAMPLES = (
    {"op": "set", "offset": 2, "hex": "41"},
    {"op": "insert", "offset": 3, "hex": "ffff"},
    {"op": "append", "hex": "00"},
    {"op": "delete", "offset": 3, "length": 1},
    {"op": "truncate", "length": 3},
    {"op": "flip", "offset": 0, "bit": 7},
)
OPS = {
    example["op"]: tuple(key for key in example if key != "op")
    for example in OP_EXAMPLES
}


def response_schema(mode):
    keys = ("message", "fields") if mode == "encode" else ("source_seed", "ops")
    item = {
        "type": "object",
        "properties": {
            keys[0]: {"type": "string"},
            keys[1]: {"type": "object" if mode == "encode" else "array"},
            "rationale": {"type": "string"},
        },
        "required": list(keys),
        "additionalProperties": False,
    }
    return {
        "type": "object",
        "properties": {"proposals": {"type": "array", "items": item}},
        "required": ["proposals"],
        "additionalProperties": False,
    }


def interface_text(mode, sources):
    if mode == "encode":
        return (
            'JSON shape: {"proposals":[{"message":NAME,"fields":{...},'
            '"rationale":"short"}]}\nUse only these message names and fields. All '
            "fields are required unless marked optional:\n" + json.dumps(MESSAGES)
        )
    return (
        'JSON shape: {"proposals":[{"source_seed":ID,"ops":[...],'
        '"rationale":"short"}]}\nEach proposal edits one source seed with 1-4 ops '
        "applied in order. Each op is a JSON object, never a string. Forms:\n"
        + "\n".join(json.dumps(example) for example in OP_EXAMPLES)
        + "\nOffsets are zero-based bytes and bit is 0-7. Byte 0 is the protocol "
        "discriminator.\nSource seeds:\n" + json.dumps(sources)
    )


def parse_response(text):
    """Return the proposal list, or raise ValueError for a bad top-level shape."""
    payload = json.loads(text)
    if not isinstance(payload, dict) or set(payload) != {"proposals"}:
        raise ValueError("response must be an object with only a 'proposals' key")
    if not isinstance(payload["proposals"], list) or not payload["proposals"]:
        raise ValueError("'proposals' must be a non-empty list")
    return payload["proposals"]


def proposal_error(proposal, mode, sources):
    if not isinstance(proposal, dict):
        return "proposal is not an object"
    keys = ("message", "fields") if mode == "encode" else ("source_seed", "ops")
    missing = [key for key in keys if key not in proposal]
    unknown = sorted(set(proposal) - set(keys) - {"rationale"})
    if missing or unknown:
        return "missing keys {} / unknown keys {}".format(missing, unknown)
    if not isinstance(proposal.get("rationale", ""), str):
        return "rationale must be a string"
    if mode == "encode":
        name = proposal["message"]
        if not isinstance(name, str) or name not in MESSAGES:
            return "unsupported message {!r}".format(name)
        if not isinstance(proposal["fields"], dict):
            return "fields must be an object"
        spec = MESSAGES[name]
        unknown = sorted(set(proposal["fields"]) - set(spec))
        missing = sorted(
            key
            for key, kind in spec.items()
            if key not in proposal["fields"] and not str(kind).startswith("optional")
        )
        if missing or unknown:
            return "missing fields {} / unknown fields {}".format(missing, unknown)
        return None
    if (
        not isinstance(proposal["source_seed"], str)
        or proposal["source_seed"] not in sources
    ):
        return "unknown source_seed {!r}".format(proposal["source_seed"])
    ops = proposal["ops"]
    if not isinstance(ops, list) or not 1 <= len(ops) <= MAX_OPS:
        return "ops must be a list of 1..{} items".format(MAX_OPS)
    for op in ops:
        if not isinstance(op, dict) or op.get("op") not in OPS:
            return "unknown op in {!r}".format(op)
        if set(op) != {"op", *OPS[op["op"]]}:
            return "op {} requires exactly {}".format(op["op"], OPS[op["op"]])
        for key in ("offset", "length", "bit"):
            if key in op and (type(op[key]) is not int or op[key] < 0):
                return "{} must be a non-negative integer".format(key)
        if "hex" in op:
            try:
                if not bytes.fromhex(op["hex"]):
                    return "hex must not be empty"
            except (TypeError, ValueError):
                return "hex is not a valid hex string"
    return None


def apply_ops(data, ops):
    """Deterministically apply validated ops; out-of-range edits are errors."""
    out = bytearray(data)
    for op in ops:
        name = op["op"]
        offset = op.get("offset", 0)
        if name == "set":
            value = bytes.fromhex(op["hex"])
            if offset + len(value) > len(out):
                raise ValueError("set is out of range")
            out[offset : offset + len(value)] = value
        elif name == "insert":
            if offset > len(out):
                raise ValueError("insert is out of range")
            out[offset:offset] = bytes.fromhex(op["hex"])
        elif name == "append":
            out += bytes.fromhex(op["hex"])
        elif name == "delete":
            if op["length"] < 1 or offset + op["length"] > len(out):
                raise ValueError("delete is out of range")
            del out[offset : offset + op["length"]]
        elif name == "truncate":
            if op["length"] >= len(out):
                raise ValueError("truncate must shorten the input")
            del out[op["length"] :]
        else:
            if offset >= len(out) or op["bit"] > 7:
                raise ValueError("flip is out of range")
            out[offset] ^= 1 << op["bit"]
        if len(out) > MAX_INPUT_BYTES:
            raise ValueError("output exceeds {} bytes".format(MAX_INPUT_BYTES))
    return bytes(out)


def nastool(requests):
    if not requests:
        return []
    completed = subprocess.run(
        ["go", "run", "./nastool"],
        cwd=str(ROOT),
        env=campaign.go_env(),
        input=json.dumps(requests),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError("nastool failed: {}".format(completed.stderr[-2000:]))
    return json.loads(completed.stdout)


def go_corpus_entry(data):
    literal = "".join("\\x{:02x}".format(byte) for byte in data)
    return 'go test fuzz v1\n[]byte("{}")\n'.format(literal)


def build_records(proposals, mode, sources, seen_hashes, run_tool=nastool):
    """Validate, convert, and deduplicate proposals; nothing is dropped."""
    records, requests, pending = [], [], []
    for index, proposal in enumerate(proposals):
        record = {
            "index": index,
            "proposal": proposal,
            "input_mode": "encoded" if mode == "encode" else "mutated-malformed",
            "status": "rejected",
        }
        records.append(record)
        error = proposal_error(proposal, mode, sources)
        if error:
            record.update(stage="schema", error=error)
            continue
        if mode == "encode":
            requests.append(
                {
                    "op": "encode",
                    "message": proposal["message"],
                    "fields": proposal["fields"],
                }
            )
        else:
            source = sources[proposal["source_seed"]]
            record.update(source_seed=proposal["source_seed"], source_hex=source)
            try:
                data = apply_ops(bytes.fromhex(source), proposal["ops"])
            except ValueError as error:
                record.update(stage="mutate", error=str(error))
                continue
            requests.append({"op": "parse", "hex": data.hex()})
        pending.append(record)

    for record, outcome in zip(pending, run_tool(requests)):
        data = bytes.fromhex(outcome.get("hex", ""))
        record.update(
            decoder_ok=outcome["ok"],
            parsed_type=outcome.get("parsed_type"),
            roundtrip_equal=outcome["roundtrip_equal"],
            recovered_panic=outcome["recovered_panic"],
            hex=data.hex(),
            sha256=hashlib.sha256(data).hexdigest(),
        )
        if outcome.get("error"):
            record["decoder_error" if mode == "mutate" else "error"] = outcome["error"]
        # Malformed-mode inputs are kept whether or not the decoder accepts them.
        if mode == "encode" and not outcome["ok"]:
            record["stage"] = outcome.get("stage")
            continue
        if record["sha256"] in seen_hashes:
            record.update(status="duplicate", stage="dedup")
            continue
        seen_hashes.add(record["sha256"])
        record["status"] = "accepted"
    return records


def read_records(generation_dir):
    path = Path(generation_dir) / "records.jsonl"
    with path.open(encoding="utf-8") as source:
        return [json.loads(line) for line in source if line.strip()]


def load_api_key(env_file):
    key = os.environ.get("DEEPSEEK_API_KEY")
    if not key and env_file.is_file():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            name, separator, value = line.partition("=")
            if separator and name.strip() == "DEEPSEEK_API_KEY":
                key = value.strip().strip("\"'")
    if not key:
        raise SystemExit("DEEPSEEK_API_KEY is not set (environment or --env-file)")
    return key


def call_model(args, prompt, mode):
    if args.response_file:
        return args.response_file.read_text(encoding="utf-8"), {}
    if args.provider == "ollama":
        return llm_client.ollama_generate(
            prompt,
            model=args.model,
            temperature=args.temperature,
            seed=args.seed,
            schema=response_schema(mode),
        )
    return llm_client.deepseek_generate(
        prompt,
        model=args.model,
        temperature=args.temperature,
        api_key=load_api_key(args.env_file),
    )


def spec_text(use_rag, mode):
    rag = SpecRAG(use_rag=use_rag)
    if not use_rag:
        return ""
    names = list(MESSAGES)
    if mode == "mutate":
        names += ["PDUSessionEstablishmentRequest", "PDUSessionReleaseRequest"]
    return "\n".join(rag.msg_specs[name] for name in names if name in rag.msg_specs)


def generate(args):
    sources = dict(VERIFIED_SEEDS)
    seen = {hashlib.sha256(bytes.fromhex(h)).hexdigest() for h in sources.values()}
    refine = args.command == "refine"
    parent, failures, uncovered, coverage = None, [], [], None

    if refine:
        parent = args.generation_dir.resolve()
        parent_info = json.loads(
            (parent / "generation.json").read_text(encoding="utf-8")
        )
        mode, use_rag = parent_info["mode"], parent_info["rag_enabled"]
        sources.update(parent_info["sources"])
        for record in read_records(parent):
            if record["status"] == "accepted":
                seen.add(record["sha256"])
            unparsed = record.get("decoder_ok") is False
            if record["status"] == "rejected" or (mode == "mutate" and unparsed):
                failures.append(
                    {
                        "proposal": record["proposal"],
                        "error": (
                            record.get("error") or record.get("decoder_error") or ""
                        ).split("\n")[0][:300],
                    }
                )
        failures = failures[: args.count]
        if not failures:
            print("No rejected or unparsed proposals to refine.")
            return 0
    else:
        mode, use_rag = args.mode, not args.no_rag
        for source_dir in args.source_run:
            for record in read_records(source_dir):
                if record["status"] == "accepted":
                    sources["gen_" + record["sha256"][:8]] = record["hex"]
                    seen.add(record["sha256"])
        if args.campaign_run:
            files = sorted(args.campaign_run.resolve().glob("corpus/*/*"))
            outcomes = nastool([{"op": "corpus", "path": str(p)} for p in files])
            for outcome in outcomes[: args.campaign_limit]:
                data = bytes.fromhex(outcome.get("hex", ""))
                digest = hashlib.sha256(data).hexdigest()
                if data and len(data) <= 64:
                    sources["corpus_" + digest[:8]] = data.hex()
                    seen.add(digest)
        if args.coverage_summary:
            coverage = json.loads(args.coverage_summary.read_text(encoding="utf-8"))
            uncovered = coverage["uncovered_functions"][:40]

    interface = interface_text(mode, sources)
    if refine:
        prompt = llm_client.build_seed_refine_prompt(
            interface=interface,
            spec_snippet=spec_text(use_rag, mode),
            failures=failures,
        )
    else:
        prompt = llm_client.build_seed_explore_prompt(
            count=args.count,
            interface=interface,
            spec_snippet=spec_text(use_rag, mode),
            existing_inputs=sorted(set(sources.values())),
            uncovered_functions=uncovered,
        )

    if args.temperature is None:
        args.temperature = (
            llm_client.REFINE_TEMPERATURE
            if refine
            else llm_client.EXPLORE_TEMPERATURE
        )
    args.model = args.model or DEFAULT_MODELS[args.provider]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = args.output_dir.resolve() / "{}_{}_{}".format(
        stamp, args.command, os.getpid()
    )
    (run_dir / "corpus").mkdir(parents=True)
    (run_dir / "prompt.txt").write_text(prompt, encoding="utf-8")
    replay = bool(args.response_file)
    info = {
        "schema_version": 1,
        "kind": args.command,
        "mode": mode,
        "status": "llm_error",
        "provider": "response-file" if replay else args.provider,
        "model": None if replay else args.model,
        "temperature": None if replay else args.temperature,
        "seed_requested": args.seed,
        "prompt_version": llm_client.SEED_PROMPT_VERSION,
        "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
        "rag_enabled": use_rag,
        "coverage_feedback": (
            {"path": str(args.coverage_summary), "functions_sent": uncovered}
            if coverage
            else None
        ),
        "parent_generation": str(parent) if parent else None,
        "sources": sources,
        "nas_version": campaign.NAS_VERSION,
        "free5gc_commit": campaign.git_revision(campaign.FREE5GC_ROOT),
        "amf_commit": campaign.git_revision(campaign.FREE5GC_ROOT / "NFs" / "amf"),
        "go_version": campaign.go_version(),
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
    }

    def save():
        (run_dir / "generation.json").write_text(
            json.dumps(info, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    try:
        text, metadata = call_model(args, prompt, mode)
    except (OSError, ValueError, KeyError, IndexError) as error:
        info["error"] = "{}: {}".format(type(error).__name__, error)[:600]
        save()
        print("LLM call failed; see {}".format(run_dir / "generation.json"))
        return 2
    info.update(metadata)
    (run_dir / "response.txt").write_text(text, encoding="utf-8")

    try:
        proposals = parse_response(text)
    except ValueError as error:
        info["status"] = "invalid_response"
        records = [
            {"index": 0, "status": "rejected", "stage": "schema", "error": str(error)}
        ]
    else:
        info["status"] = "completed"
        records = build_records(proposals, mode, sources, seen)

    with (run_dir / "records.jsonl").open("w", encoding="utf-8") as output:
        for record in records:
            output.write(json.dumps(record, sort_keys=True) + "\n")
            if record["status"] == "accepted":
                (run_dir / "corpus" / record["sha256"][:16]).write_text(
                    go_corpus_entry(bytes.fromhex(record["hex"])), encoding="utf-8"
                )
    info["counts"] = {
        status: sum(r["status"] == status for r in records)
        for status in ("accepted", "rejected", "duplicate")
    }
    info["counts"]["proposed"] = len(records)
    save()
    print(
        json.dumps(
            {
                "generation_dir": str(run_dir),
                "status": info["status"],
                "counts": info["counts"],
                "latency_sec": info.get("latency_sec"),
            }
        )
    )
    return 0 if info["counts"]["accepted"] else 1


def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--provider", choices=sorted(DEFAULT_MODELS), default="deepseek")
    common.add_argument("--model")
    common.add_argument("--count", type=int, default=12)
    common.add_argument("--temperature", type=float)
    common.add_argument("--seed", type=int, help="used by Ollama only")
    common.add_argument("--env-file", type=Path, default=ROOT.parent / ".env")
    common.add_argument(
        "--response-file",
        type=Path,
        help="reprocess a saved model response instead of calling a model",
    )
    common.add_argument("--output-dir", type=Path, default=ROOT / "results" / "seeds")

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    subparsers = parser.add_subparsers(dest="command", required=True)
    explore = subparsers.add_parser("explore", parents=[common])
    explore.add_argument("--mode", choices=("encode", "mutate"), default="encode")
    explore.add_argument("--no-rag", action="store_true")
    explore.add_argument("--source-run", type=Path, action="append", default=[])
    explore.add_argument(
        "--campaign-run",
        type=Path,
        help="add a fuzz run's saved corpus as context and mutation sources",
    )
    explore.add_argument("--campaign-limit", type=int, default=20)
    explore.add_argument(
        "--coverage-summary", type=Path, help="coverage.json from campaign.py coverage"
    )
    refine = subparsers.add_parser("refine", parents=[common])
    refine.add_argument("generation_dir", type=Path)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.count < 1:
        raise SystemExit("--count must be at least 1")
    return generate(args)


if __name__ == "__main__":
    sys.exit(main())
