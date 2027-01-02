import json
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "whitebox"))

import llm  # noqa: E402
import llm_seeds  # noqa: E402

KEY = "sk-test-secret-value"
REPLY = json.dumps(
    {
        "choices": [{"message": {"content": '{"seeds": []}'}, "finish_reason": "stop"}],
        "model": "m-1",
        "usage": {"prompt_tokens": 1000, "completion_tokens": 500},
    }
).encode()


def config(**extra):
    values = {"LLM_PROVIDER": "deepseek", "LLM_API_KEY": KEY}
    values.update(extra)
    return llm.Config(values)


def http_error(status):
    return urllib.error.HTTPError("u", status, "echo " + KEY, {}, None)


class Transport:
    def __init__(self, *outcomes):
        self.outcomes, self.calls = list(outcomes), 0

    def __call__(self, url, body, headers, timeout):
        self.calls += 1
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class ClientTests(unittest.TestCase):
    def test_missing_key_fails_and_env_file_supplies_the_deepseek_key(self):
        with self.assertRaisesRegex(llm.LLMError, "LLM_API_KEY is not set"):
            llm.load_config(env={"LLM_PROVIDER": "deepseek"}, env_file=None)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / ".env"
            path.write_text("DEEPSEEK_API_KEY='{}'\n".format(KEY), encoding="utf-8")
            loaded = llm.load_config(env={}, env_file=path)
        self.assertEqual((loaded.provider, loaded.api_key), ("deepseek", KEY))
        self.assertNotIn(KEY, json.dumps(loaded.public()))

    def test_retries_caches_and_never_records_the_key(self):
        transport = Transport(http_error(503), REPLY)
        with tempfile.TemporaryDirectory() as temp:
            client = llm.Client(
                config(LLM_PRICE_INPUT="1", LLM_PRICE_OUTPUT="2"),
                temp,
                transport,
                sleep=lambda _: None,
            )
            text, record = client.complete("p", "v1", context={"rep": 1})
            again, cached = client.complete("p", "v1", context={"rep": 1})
            stored = "".join(p.read_text() for p in Path(temp).iterdir())
            offline = llm.Client(
                llm.Config({"LLM_PROVIDER": "offline", "LLM_MODEL": "deepseek-flash"}),
                temp,
                transport,
            )
            _, replayed = offline.complete("p", "v1", context={"rep": 1})
            with self.assertRaisesRegex(llm.LLMError, "no cached answer"):
                offline.complete("other", "v1")
        self.assertEqual((transport.calls, record["attempts"]), (2, 2))
        self.assertEqual(record["cost"], (1000 * 1 + 500 * 2) / 1e6)
        self.assertEqual((again, cached["cache_hit"]), (text, True))
        self.assertEqual(replayed["mode"], "offline-cache")
        self.assertNotIn(KEY, stored)

    def test_a_truncated_reply_is_not_paid_for_again(self):
        cut = json.dumps(
            {
                "choices": [{"message": {"content": ""}, "finish_reason": "length"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 8000},
            }
        ).encode()
        transport = Transport(cut, REPLY)
        with tempfile.TemporaryDirectory() as temp:
            client = llm.Client(config(), temp, transport, sleep=lambda _: None)
            with self.assertRaises(llm.LLMError) as raised:
                client.complete("p", "v1")
            self.assertEqual(list(Path(temp).iterdir()), [])
        self.assertEqual(transport.calls, 1)
        self.assertEqual(raised.exception.record["output_tokens"], 8000)

    def test_another_context_is_a_new_request_and_401_is_not_retried(self):
        transport = Transport(REPLY, http_error(401))
        with tempfile.TemporaryDirectory() as temp:
            client = llm.Client(config(), temp, transport, sleep=lambda _: None)
            client.complete("p", "v1", context={"rep": 1})
            with self.assertRaises(llm.LLMError) as raised:
                client.complete("p", "v1", context={"rep": 2})
        self.assertEqual(transport.calls, 2)
        self.assertNotIn(KEY, str(raised.exception))
        self.assertNotIn(KEY, json.dumps(raised.exception.record))


def proposal(*messages, **changes):
    item = {
        "target": "T",
        "message_type": "AuthRsp",
        "session_family": "single" if len(messages) == 1 else "trace",
        "seed_hex": list(messages),
        "reasoning_summary": "r",
        "expected_context": "c",
        "generation_id": "g",
    }
    item.update(changes)
    return item


def fake_nastool(requests):
    names = {0x57: "AuthRsp", 0x43: "RegComplete"}
    results = []
    for request in requests:
        data = bytes.fromhex(request["hex"])
        if data[2] in names:
            results.append({"ok": True, "parsed_type": names[data[2]]})
        else:
            results.append({"ok": False, "error": "unknown message"})
    return results


class ValidationTests(unittest.TestCase):
    def test_each_stage_rejects_with_its_reason(self):
        items = [
            {"target": "T"},
            proposal("zz"),
            proposal("7e0099"),
            proposal("7e0043", message_type="AuthRsp"),
            proposal("7e0057", "7e0043", session_family="single"),
            proposal("7e0043", message_type="RegComplete"),
            proposal("7e0057"),
            proposal("7e005701"),
            proposal("7e005702"),
            proposal("7e005703", "7e0043"),
            proposal("7e0057aa", generation_id="other"),
        ]

        def execute(target, data):
            failure = "panic: boom" if data.endswith(b"\x57\x02") else None
            return {"failure": failure, "steps": 1, "handled_steps": 1}

        records = llm_seeds.validate(
            items,
            "T",
            "g",
            ["AuthRsp"],
            {"AuthRsp", "RegComplete"},
            {llm_seeds.encode_trace([bytes.fromhex("7e0057")]).hex()},
            execute,
            fake_nastool,
        )
        self.assertEqual(
            [r.get("stage", r["status"]) for r in records],
            [
                "schema",
                "hex",
                "decoder",
                "message_type",
                "trace_format",
                "context",
                "duplicate",
                "accepted",
                "execution",
                "accepted",
                "schema",
            ],
        )
        self.assertEqual(records[8]["status"], "candidate-failure")
        self.assertEqual(
            llm_seeds.decode_trace(bytes.fromhex(records[9]["hex"])),
            [bytes.fromhex("7e005703"), bytes.fromhex("7e0043")],
        )


if __name__ == "__main__":
    unittest.main()
