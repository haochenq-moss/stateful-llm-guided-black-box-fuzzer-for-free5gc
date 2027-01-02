"""Provider-independent client for OpenAI-compatible chat completion APIs.

Configuration comes from the environment (or an env file): LLM_PROVIDER,
LLM_API_KEY, LLM_BASE_URL, LLM_MODEL, LLM_TIMEOUT, LLM_MAX_RETRIES and,
optionally, LLM_MAX_TOKENS, LLM_THINKING (enabled or disabled; DeepSeek only,
disabled by default because its reasoning counts against max_tokens), and
LLM_PRICE_INPUT / LLM_PRICE_OUTPUT (currency per million tokens).
DEEPSEEK_API_KEY is accepted for the deepseek provider. The key is never
written to a record, a cache entry or an error message.

LLM_PROVIDER=offline answers only from the cache and labels every record so;
without a key any other provider fails.
"""

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEFAULT_ENV_FILE = ROOT.parent / ".env"
DEFAULT_CACHE = ROOT / "results" / "llm-cache"
# provider: (base URL, default model)
PROVIDERS = {
    "deepseek": ("https://api.deepseek.com", "deepseek-flash"),
    "openai": ("https://api.openai.com/v1", None),
    "openai-compatible": (None, None),
    "offline": (None, None),
}
SETTINGS = (
    "LLM_PROVIDER",
    "LLM_API_KEY",
    "LLM_BASE_URL",
    "LLM_MODEL",
    "LLM_TIMEOUT",
    "LLM_MAX_RETRIES",
    "LLM_MAX_TOKENS",
    "LLM_THINKING",
    "LLM_PRICE_INPUT",
    "LLM_PRICE_OUTPUT",
    "DEEPSEEK_API_KEY",
)
RETRY_STATUS = (408, 409, 429, 500, 502, 503, 504)


class LLMError(RuntimeError):
    """A configuration problem or a call that failed after its retries."""

    def __init__(self, message, record=None):
        super().__init__(message)
        self.record = record


def read_settings(env=None, env_file=DEFAULT_ENV_FILE):
    """The LLM settings; the environment overrides the file."""
    values = {}
    if env_file and Path(env_file).is_file():
        for line in Path(env_file).read_text(encoding="utf-8").splitlines():
            name, separator, value = line.strip().partition("=")
            name = name.replace("export ", "").strip()
            if separator and name in SETTINGS:
                values[name] = value.strip().strip("\"'")
    source = os.environ if env is None else env
    values.update({k: source[k] for k in SETTINGS if source.get(k)})
    return values


class Config:
    def __init__(self, values):
        provider = values.get("LLM_PROVIDER")
        if not provider and values.get("DEEPSEEK_API_KEY"):
            provider = "deepseek"
        if provider not in PROVIDERS:
            raise LLMError(
                "LLM_PROVIDER must be one of {}; it is {!r}".format(
                    ", ".join(PROVIDERS), provider
                )
            )
        base_url, model = PROVIDERS[provider]
        self.provider = provider
        self.base_url = (values.get("LLM_BASE_URL") or base_url or "").rstrip("/")
        self.model = values.get("LLM_MODEL") or model
        self.api_key = values.get("LLM_API_KEY")
        if not self.api_key and provider == "deepseek":
            self.api_key = values.get("DEEPSEEK_API_KEY")
        self.timeout = float(values.get("LLM_TIMEOUT") or 180)
        self.max_retries = int(values.get("LLM_MAX_RETRIES") or 3)
        self.max_tokens = int(values.get("LLM_MAX_TOKENS") or 8000)
        self.thinking = values.get("LLM_THINKING") or (
            "disabled" if provider == "deepseek" else None
        )
        if self.thinking not in (None, "enabled", "disabled"):
            raise LLMError("LLM_THINKING must be enabled or disabled")
        self.prices = tuple(
            float(values[name]) if values.get(name) else None
            for name in ("LLM_PRICE_INPUT", "LLM_PRICE_OUTPUT")
        )
        if not self.model:
            raise LLMError("LLM_MODEL is not set and {} has no default".format(provider))
        if provider != "offline":
            if not self.api_key:
                raise LLMError(
                    "LLM_API_KEY is not set (environment or env file). Use "
                    "LLM_PROVIDER=offline to replay cached answers explicitly."
                )
            if not self.base_url:
                raise LLMError("LLM_BASE_URL is required for {}".format(provider))

    def public(self):
        return {
            "provider": self.provider,
            "model": self.model,
            "base_url": self.base_url,
            "timeout_sec": self.timeout,
            "max_retries": self.max_retries,
            "max_tokens": self.max_tokens,
            "thinking": self.thinking,
        }


def load_config(env=None, env_file=DEFAULT_ENV_FILE):
    return Config(read_settings(env, env_file))


def http_post(url, body, headers, timeout):
    request = urllib.request.Request(url=url, data=body, headers=headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def now():
    return datetime.now(timezone.utc).isoformat()


def write_atomic(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    os.replace(str(temporary), str(path))


class Client:
    def __init__(
        self, config, cache_dir=DEFAULT_CACHE, transport=http_post, sleep=time.sleep
    ):
        self.config = config
        self.cache_dir = Path(cache_dir)
        self.transport = transport
        self.sleep = sleep

    def cache_key(self, prompt, prompt_version, temperature, context):
        identity = {
            "model": self.config.model,
            "prompt_version": prompt_version,
            "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
            "temperature": temperature,
            "context": context,
        }
        return hashlib.sha256(
            json.dumps(identity, sort_keys=True).encode("utf-8")
        ).hexdigest()

    def complete(self, prompt, prompt_version, temperature=0.7, context=None):
        """One JSON-mode completion; returns (text, accounting record).

        context (for example target and repetition) is part of the cache key. A
        cached answer keeps the original latency and usage, marked cache_hit.
        Token counts include every reply received, also the unusable ones.
        """
        context = context or {}
        key = self.cache_key(prompt, prompt_version, temperature, context)
        path = self.cache_dir / (key + ".json")
        if path.is_file():
            entry = json.loads(path.read_text(encoding="utf-8"))
            record = dict(entry["record"], cache_hit=True, replayed_at=now())
            if self.config.provider == "offline":
                record["mode"] = "offline-cache"
            return entry["text"], record
        record = dict(
            self.config.public(),
            mode="live",
            prompt_version=prompt_version,
            prompt_sha256=hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
            temperature=temperature,
            context=context,
            cache_key=key,
            cache_hit=False,
            requested_at=now(),
            errors=[],
            attempts=0,
            input_tokens=None,
            output_tokens=None,
            cost=None,
            cost_note="no price configured; the API reports none",
        )
        if self.config.provider == "offline":
            raise LLMError("offline mode and no cached answer for this request", record)
        request = {
            "model": self.config.model,
            "messages": [{"role": "user", "content": prompt}],
            "response_format": {"type": "json_object"},
            "temperature": temperature,
            "max_tokens": self.config.max_tokens,
            "stream": False,
        }
        if self.config.thinking:
            request["thinking"] = {"type": self.config.thinking}
        body = json.dumps(request).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": "Bearer " + self.config.api_key,
        }
        started = time.monotonic()
        while True:
            record["attempts"] += 1
            truncated = False
            try:
                envelope = json.loads(
                    self.transport(
                        self.config.base_url + "/chat/completions",
                        body,
                        headers,
                        self.config.timeout,
                    )
                )
                self._count(record, envelope.get("usage") or {})
                choice = envelope["choices"][0]
                text = choice["message"].get("content") or ""
                # The same request would be cut off again, and be paid again.
                truncated = choice.get("finish_reason") == "length"
                if truncated or not text.strip():
                    raise ValueError(
                        "unusable reply, finish_reason {}".format(
                            choice.get("finish_reason")
                        )
                    )
                break
            except (OSError, ValueError, KeyError, IndexError, TypeError) as error:
                status = getattr(error, "code", None)
                message = "{}: {}".format(type(error).__name__, error)
                record["errors"].append(
                    {
                        "at": now(),
                        "status": status,
                        "error": message.replace(self.config.api_key, "***")[:300],
                    }
                )
                retriable = not truncated and (
                    not isinstance(error, urllib.error.HTTPError)
                    or status in RETRY_STATUS
                )
                if not retriable or record["attempts"] > self.config.max_retries:
                    record["latency_sec"] = round(time.monotonic() - started, 3)
                    record["responded_at"] = now()
                    raise LLMError(
                        "LLM call failed after {} attempt(s): {}".format(
                            record["attempts"], record["errors"][-1]["error"]
                        ),
                        record,
                    )
                self.sleep(min(2 ** record["attempts"], 60))
        record.update(
            responded_at=now(),
            latency_sec=round(time.monotonic() - started, 3),
            response_model=envelope.get("model"),
            finish_reason=choice.get("finish_reason"),
        )
        write_atomic(path, json.dumps({"text": text, "record": record}, indent=2) + "\n")
        return text, record

    def _count(self, record, usage):
        for name, field in (
            ("input_tokens", "prompt_tokens"),
            ("output_tokens", "completion_tokens"),
        ):
            if usage.get(field) is not None:
                record[name] = (record[name] or 0) + usage[field]
        tokens = (record["input_tokens"], record["output_tokens"])
        if None not in tokens and None not in self.config.prices:
            record["cost"] = sum(t * p for t, p in zip(tokens, self.config.prices)) / 1e6
            record["cost_note"] = None
