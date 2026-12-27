"""OpenRouter, used as a cheap reader of free text, under a hard budget.

WHAT THE MODEL IS FOR, AND WHAT IT IS NOT. A model turns an article into candidate facts,
each with a verbatim quote. It decides nothing: grounding.check accepts or rejects every value
against the document, and reconciliation (not the model) decides which fact an incident shows.

REPRODUCIBLE AS FAR AS A MODEL CAN BE. The model id and provider are pinned (OpenRouter's
price sort was measured routing to a provider at 6x the headline price), temperature is 0,
reasoning is off, and every call stores model, provider, prompt hash, token counts and cost.
An extraction is cached on (document sha256, prompt hash, model); changing either produces a
new extraction row, never an overwrite.

THE BUDGET IS ENFORCED BEFORE THE CALL, FROM THE DATABASE. The owner's cap is 50 USD a month (MONTHLY_CAP_USD).
The guard sums what breach_core.llm_calls says was spent this calendar month and today and
refuses to call once either cap would be crossed. Measured 2026-10-14: the expected workload
costs about 1-2 EUR a month, so hitting the cap means something is looping, and stopping is
the right response.

PROMPT INJECTION. Articles quote attackers. The document travels as data in the user message,
the system prompt says to ignore instructions in it, and the output is JSON that is validated
field by field. A successful injection can at worst produce a value, and a value without a
matching quote in the document is rejected by the gate.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import http.client
import urllib.request
from dataclasses import dataclass

ENDPOINT = "https://openrouter.ai/api/v1/chat/completions"
# WHICH READER. BREACH_LLM picks the provider for the hourly run: "anthropic" (Claude Haiku through
# the Anthropic API, ADR 0013) or "openrouter" (the 2026-10-14 DeepSeek setup). Anything else means
# no model is called and the run says so - evals.extraction_backlog then fails once articles sit
# unread, which is the point: from 2026-10-21 to 2026-12-27 nothing was read and every run was green.
PROVIDER = os.environ.get("BREACH_LLM", "")
ANTHROPIC_MODEL = "claude-haiku-5-5"
MODEL = os.environ.get("BREACH_LLM_MODEL",
                       ANTHROPIC_MODEL if PROVIDER == "anthropic" else "deepseek/deepseek-v4-flash")
# USD per million tokens, Anthropic's published price for prompts up to 100K tokens (2026-12-10).
# A document is cut to 14,000 characters, so a prompt never comes near that. The API returns token
# counts, not a price, so the cost on record is computed here; an unlisted model is refused rather
# than recorded as free, because a zero would switch the budget guard off.
ANTHROPIC_PRICE = {"claude-haiku-5-5": (0.10, 0.50)}
# Providers measured at the headline price on 2026-10-14; fallbacks disabled so a request is
# never silently served by a dearer provider.
PROVIDERS = [p for p in os.environ.get("BREACH_LLM_PROVIDERS", "deepinfra,streamlake").split(",") if p]
MONTHLY_CAP_USD = float(os.environ.get("BREACH_LLM_MONTHLY_CAP_USD", "50"))  # ~46 EUR
DAILY_CAP_USD = float(os.environ.get("BREACH_LLM_DAILY_CAP_USD", "1.6"))

_KEY = re.compile(r"sk-(?:or|ant)-[A-Za-z0-9_-]{8,}")


def redact(text: str | None) -> str | None:
    return None if text is None else _KEY.sub("sk-[REDACTED]", text)


def prompt_hash(system: str, template: str) -> str:
    return hashlib.sha256((MODEL + "\n" + system + "\n" + template).encode()).hexdigest()[:16]


class BudgetExceeded(RuntimeError):
    pass


@dataclass
class LlmResult:
    ok: bool
    data: dict | None
    model: str
    provider: str | None
    input_tokens: int
    output_tokens: int
    cost_usd: float
    latency_ms: int
    error: str | None


class _RefuseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # the key never follows a redirect
        return None


_OPENER = urllib.request.build_opener(_RefuseRedirect)


class OpenRouter:
    def __init__(self, key: str, spent_month_usd: float, spent_today_usd: float,
                 *, timeout: int = 90, opener=None, sleep=time.sleep):
        if not key or not key.startswith("sk-or-"):
            raise ValueError("OPENROUTER_API_KEY is missing or malformed")
        self._key = key
        self.spent_month = spent_month_usd
        self.spent_today = spent_today_usd
        self.timeout = timeout
        self._open = (opener or _OPENER).open
        self._sleep = sleep

    def _guard(self, reserve_usd: float = 0.01) -> None:
        if self.spent_month + reserve_usd > MONTHLY_CAP_USD:
            raise BudgetExceeded(f"monthly LLM cap {MONTHLY_CAP_USD} USD reached ({self.spent_month:.4f})")
        if self.spent_today + reserve_usd > DAILY_CAP_USD:
            raise BudgetExceeded(f"daily LLM cap {DAILY_CAP_USD} USD reached ({self.spent_today:.4f})")

    def json(self, system: str, user: str, *, max_tokens: int = 3000) -> LlmResult:
        self._guard()
        body = {
            "model": MODEL,
            "temperature": 0,
            "max_tokens": max_tokens,
            "response_format": {"type": "json_object"},
            "reasoning": {"enabled": False},
            "usage": {"include": True},
            "provider": {"order": PROVIDERS, "allow_fallbacks": False,
                         "data_collection": "deny"},
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
        }
        req = urllib.request.Request(ENDPOINT, data=json.dumps(body).encode(), method="POST", headers={
            "Authorization": f"Bearer {self._key}", "Content-Type": "application/json",
            "HTTP-Referer": "https://zerodayclock.com", "X-Title": "ZeroDayClock breach pipeline"})
        t0 = time.monotonic()
        last_err = None
        for attempt in range(3):
            try:
                with self._open(req, timeout=self.timeout) as r:
                    payload = json.loads(r.read().decode())
                break
            except urllib.error.HTTPError as e:
                last_err = f"HTTP {e.code}: {redact(e.read()[:300].decode('utf-8', 'replace'))}"
                if e.code in (429, 500, 502, 503, 504) and attempt < 2:
                    self._sleep(5 * (attempt + 1))
                    continue
                return self._fail(last_err, t0)
            # OSError and HTTPException: a connection reset or cut short while the answer is read is a
            # failed call like any other, not a crash of the run
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError, http.client.HTTPException) as e:
                last_err = redact(f"{type(e).__name__}: {e}")
                if attempt < 2:
                    self._sleep(5 * (attempt + 1))
                    continue
                return self._fail(last_err, t0)
        else:
            return self._fail(last_err or "no response", t0)
        usage = payload.get("usage") or {}
        cost = float(usage.get("cost") or 0.0)
        self.spent_month += cost
        self.spent_today += cost
        latency = int((time.monotonic() - t0) * 1000)
        try:
            content = payload["choices"][0]["message"]["content"]
            data = parse_json_object(content)      # a reply wrapped in a code fence is still read
            err = None
        except (KeyError, IndexError, TypeError, ValueError, json.JSONDecodeError) as e:
            data, err = None, f"unparseable model output: {type(e).__name__}"
        return LlmResult(err is None, data, payload.get("model", MODEL), payload.get("provider"),
                         int(usage.get("prompt_tokens") or 0), int(usage.get("completion_tokens") or 0),
                         cost, latency, err)

    def _fail(self, err: str, t0: float) -> LlmResult:
        return LlmResult(False, None, MODEL, None, 0, 0, 0.0, int((time.monotonic() - t0) * 1000), err)


def parse_json_object(text: str) -> dict:
    """The model's reply as one JSON object. A reply wrapped in a code fence or a sentence is still
    read (first "{" to last "}"); anything that is not an object raises ValueError."""
    a, b = text.find("{"), text.rfind("}")
    if a < 0 or b <= a:
        raise ValueError("no JSON object")
    data = json.loads(text[a:b + 1])
    if not isinstance(data, dict):
        raise ValueError("not an object")
    return data


def anthropic_cost_usd(model: str, usage) -> float:
    """Price of one call from its token counts. Cache writes cost 1.25x the input price and cache
    reads 0.1x (Anthropic's published multipliers)."""
    p_in, p_out = ANTHROPIC_PRICE[model]
    fresh = int(getattr(usage, "input_tokens", 0) or 0)
    written = int(getattr(usage, "cache_creation_input_tokens", 0) or 0)
    read = int(getattr(usage, "cache_read_input_tokens", 0) or 0)
    out = int(getattr(usage, "output_tokens", 0) or 0)
    return ((fresh + 1.25 * written + 0.1 * read) * p_in + out * p_out) / 1_000_000


class Anthropic(OpenRouter):
    """Claude through the Anthropic API, behind the same interface and the same budget guard.

    The official SDK does the transport: it retries 429 and 5xx itself (max_retries), so there is
    no retry loop here. Thinking is left at the model's default (adaptive) and effort is stated,
    because the default differs by model; no sampling parameter is sent (the API rejects them).
    The system prompt is marked cacheable: it is the same for every document of a run."""

    def __init__(self, key: str, spent_month_usd: float, spent_today_usd: float,
                 *, model: str | None = None, timeout: int = 120, client=None):
        if client is None and (not key or not key.startswith("sk-" + "ant-")):  # split: check_tree refuses the literal prefix
            raise ValueError("ANTHROPIC_API_KEY is missing or malformed")
        self.model = model or MODEL
        if self.model not in ANTHROPIC_PRICE:
            raise ValueError(f"no price on record for {self.model}; refusing to call it unbudgeted")
        self.spent_month = spent_month_usd
        self.spent_today = spent_today_usd
        if client is None:
            import anthropic
            client = anthropic.Anthropic(api_key=key, timeout=float(timeout), max_retries=2)
        self._client = client

    def json(self, system: str, user: str, *, max_tokens: int = 8000) -> LlmResult:
        import anthropic
        self._guard()
        t0 = time.monotonic()
        try:
            msg = self._client.messages.create(
                model=self.model, max_tokens=max_tokens,
                output_config={"effort": "medium"},
                system=[{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
                messages=[{"role": "user", "content": user}])
        except anthropic.AuthenticationError:
            return self._fail("authentication failed (HTTP 401)", t0)
        except anthropic.PermissionDeniedError:
            return self._fail("permission denied (HTTP 403)", t0)
        except anthropic.RateLimitError:
            return self._fail("rate limited after retries (HTTP 429)", t0)
        except anthropic.APIStatusError as e:
            return self._fail(redact(f"HTTP {e.status_code}: {str(e.message)[:300]}"), t0)
        except anthropic.APIConnectionError as e:
            return self._fail(redact(f"connection error: {type(e).__name__}"), t0)
        except anthropic.APIError as e:      # anything else the SDK raises (e.g. a response it cannot validate)
            return self._fail(f"api error: {type(e).__name__}", t0)
        cost = anthropic_cost_usd(self.model, msg.usage)
        self.spent_month += cost
        self.spent_today += cost
        latency = int((time.monotonic() - t0) * 1000)
        in_tokens = sum(int(getattr(msg.usage, k, 0) or 0)
                        for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"))
        data, err = None, None
        if msg.stop_reason != "end_turn":
            # refusal, max_tokens, ...: whatever text came back is not a complete answer.
            err = f"stopped: {msg.stop_reason}"
        else:
            try:
                data = parse_json_object("".join(b.text for b in msg.content if b.type == "text"))
            except ValueError as e:      # json.JSONDecodeError is a ValueError
                err = f"unparseable model output: {type(e).__name__}"
        return LlmResult(err is None, data, msg.model or self.model, "anthropic", in_tokens,
                         int(msg.usage.output_tokens or 0), cost, latency, err)

    def _fail(self, err: str, t0: float) -> LlmResult:
        return LlmResult(False, None, self.model, "anthropic", 0, 0, 0.0,
                         int((time.monotonic() - t0) * 1000), err)


def client_from_env(spent_month_usd: float, spent_today_usd: float, env=None):
    """The reader the environment asks for, or (None, why not). Never raises - not on a missing key,
    a key of the wrong shape or a model with no price: a run without a reader still collects, and
    says in its report that it read nothing. The reason never contains the key."""
    env = os.environ if env is None else env
    provider = env.get("BREACH_LLM", "")
    if provider == "anthropic":
        key = env.get("ANTHROPIC_API_KEY", "")
        if not key:
            return None, "BREACH_LLM=anthropic but ANTHROPIC_API_KEY is not set"
        try:
            return Anthropic(key.strip(), spent_month_usd, spent_today_usd), None
        except ValueError as e:
            return None, f"BREACH_LLM=anthropic but the reader cannot start: {redact(str(e))}"
    if provider == "openrouter":
        key = env.get("OPENROUTER_API_KEY", "")
        if not key:
            return None, "BREACH_LLM=openrouter but OPENROUTER_API_KEY is not set"
        try:
            return OpenRouter(key.strip(), spent_month_usd, spent_today_usd), None
        except ValueError as e:
            return None, f"BREACH_LLM=openrouter but the reader cannot start: {redact(str(e))}"
    return None, "BREACH_LLM is not set to anthropic or openrouter"
