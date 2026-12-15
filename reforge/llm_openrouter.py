"""OpenRouter specifics: prices for the spend ceiling, usage with its cost, data handling.

OpenRouter (https://openrouter.ai) is one OpenAI-compatible API in front of many models and
providers. `llm.OpenRouterLLM` speaks to it with the OpenAI SDK; this module holds what differs:

* **Prices.** A spend ceiling is checked BEFORE a call (`llm_cost.projected_call_usd`), so the
  call needs a price before it is sent. ReTrace's own table only knows Claude's first-party prices,
  and an OpenRouter model id is free-form. The price comes from OpenRouter's endpoint list for the
  model, `GET /api/v1/models/{author}/{slug}/endpoints`, whose `pricing` fields are strings in USD
  per token (per request for `request`)
  (https://openrouter.ai/docs/api/api-reference/endpoints/list-all-endpoints-for-a-model.md).
  The model's own `pricing` in `GET /api/v1/models` is "from the top provider for this model"
  (https://openrouter.ai/docs/guides/overview/models.md), and a request restricted to providers
  that keep no data may be routed elsewhere, so the bound takes the HIGHEST price over every
  endpoint and every conditional price (`overrides`), and, with a ceiling set, the request carries
  `provider.max_price` at that price (USD per million tokens), so OpenRouter will not route it to
  a dearer endpoint that appeared after the lookup
  (https://openrouter.ai/docs/guides/routing/provider-selection.md). Fetched only when a ceiling
  is set, cached per model (`PRICE_TTL_S`), and sent through the egress gateway like a model call:
  it is refused where the profile refuses OpenRouter (`local_only`), recorded in the ledger, and
  carries no client data (the configured model id and the API key only). No price, no call while
  a ceiling is set: `model_gateway.check_budget` refuses an unpriced call.
* **Cost.** Every chat-completions response carries `usage.cost`, the amount charged, in credits
  whose base currency is the US dollar; `usage: {include: true}` is deprecated and has no effect
  (https://openrouter.ai/docs/cookbook/administration/usage-accounting.md,
  https://openrouter.ai/docs/faq.md). The meter records that figure (`llm_cost.usage_entry`).
* **Data handling.** `provider.data_collection: "deny"` routes only to providers that do not
  collect user data; `provider.zdr: true` only to Zero Data Retention endpoints
  (https://openrouter.ai/docs/guides/routing/provider-selection.md,
  https://openrouter.ai/docs/guides/features/zdr.md). The default (`openrouter_data_policy=zdr`)
  sends both, the strictest documented option; the owner can relax it.
"""
from __future__ import annotations

import logging
import math
import re
import time
from typing import Any

log = logging.getLogger("reforge.llm_openrouter")

BASE_URL = "https://openrouter.ai/api/v1"

#: How long a fetched price is used before it is fetched again, and how long a failed lookup is
#: remembered (so a ceiling with an unpriced model does not fetch on every step).
PRICE_TTL_S = 3600.0
MISS_TTL_S = 300.0
#: Largest endpoint-list body read; a model has a handful of endpoints.
MAX_BODY_BYTES = 2 << 20

DATA_POLICIES = ("zdr", "deny_data_collection", "account_default")

#: `author/slug`, as OpenRouter names models; the slug may carry a variant (`:free`). Checked
#: before the id is put in a URL path.
_MODEL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}/[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")

_PRICES: dict[str, tuple[float, dict[str, float] | None]] = {}
#: model id -> the smallest context length its endpoints serve (from the same listing).
_CONTEXT: dict[str, int] = {}


def reset() -> None:
    _PRICES.clear()
    _CONTEXT.clear()


# --------------------------------------------------------------------------- request body
def data_preferences(policy: str) -> dict[str, Any]:
    """The `provider` routing preferences for a data policy (`openrouter_data_policy`).

    `zdr` (default): providers that do not collect data, on Zero Data Retention endpoints only.
    `deny_data_collection`: providers that do not collect data. `account_default`: nothing sent;
    the account's own privacy settings decide. An unknown value is read as the strictest."""
    policy = str(policy or "").strip().lower()
    if policy == "account_default":
        return {}
    if policy == "deny_data_collection":
        return {"data_collection": "deny"}
    return {"data_collection": "deny", "zdr": True}


def _ceiling_set(cfg) -> bool:
    try:
        ceiling = float(getattr(cfg, "PROJECT_BUDGET_USD", 0.0) or 0.0)
    except (TypeError, ValueError):
        return True
    return bool(getattr(cfg, "PROJECT_BUDGET_UNREADABLE", "")) or not ceiling <= 0


def request_extras(model: str, cfg) -> dict[str, Any]:
    """What `OpenRouterLLM` adds to the request body (`extra_body`): the `provider` preferences
    for the configured data policy and, with a ceiling set and a known price, `max_price`."""
    prefs = data_preferences(getattr(cfg, "OPENROUTER_DATA_POLICY", "zdr"))
    price = cached_price(model) if _ceiling_set(cfg) else None
    if price:
        cap = {"prompt": price["prompt_max"], "completion": price["completion_max"]}
        if price.get("request"):
            cap["request"] = price["request"]
        prefs["max_price"] = cap
    return {"provider": prefs} if prefs else {}


# --------------------------------------------------------------------------- usage
def _finite(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        v = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return v if math.isfinite(v) and v >= 0 else None


def normalise_usage(raw: dict[str, Any]) -> dict[str, Any]:
    """OpenRouter's `usage` in the shape ReTrace's meter reads: `input_tokens` and
    `output_tokens` (from `prompt_tokens`, `completion_tokens`) and `reported_cost_usd` (from
    `cost`). The prompt count already includes cached tokens, so they are not added again."""
    raw = dict(raw or {})
    out: dict[str, Any] = {}
    if raw.get("prompt_tokens") is not None:
        out["input_tokens"] = raw.get("prompt_tokens")
    if raw.get("completion_tokens") is not None:
        out["output_tokens"] = raw.get("completion_tokens")
    if raw.get("total_tokens") is not None:
        out["total_tokens"] = raw.get("total_tokens")
    cost = _finite(raw.get("cost"))
    if cost is not None:
        out["reported_cost_usd"] = cost
    return out


def reported_cost(usage: dict[str, Any]) -> float | None:
    """The cost OpenRouter reported for a call, when it did (`normalise_usage`)."""
    return _finite((usage or {}).get("reported_cost_usd"))


# --------------------------------------------------------------------------- prices
def _per_token(pricing: dict[str, Any], *keys: str) -> float | None:
    """The highest of these per-token prices; None when one present is not a finite, non-negative
    number (OpenRouter's "-1" for a router's variable price included)."""
    best = 0.0
    for key in keys:
        if key not in pricing or pricing[key] in (None, ""):
            continue
        v = _finite(pricing[key])
        if v is None:
            return None
        best = max(best, v)
    return best


def price_row(listing: Any) -> dict[str, float] | None:
    """The price row the bound uses, from an endpoint list, or None when it cannot be trusted.

    `input` and `output` are USD per million tokens: the highest over every endpoint and every
    conditional price, input counting cache writes and output counting reasoning tokens.
    `prompt_max` and `completion_max` are the plain prompt and completion prices (what
    `max_price` caps); `request` the highest per-request price, in USD."""
    try:
        endpoints = listing["data"]["endpoints"]
    except (KeyError, TypeError):
        return None
    if not isinstance(endpoints, list) or not endpoints:
        return None
    rows = {"input": 0.0, "output": 0.0, "prompt_max": 0.0, "completion_max": 0.0, "request": 0.0}
    for ep in endpoints:
        pricing = ep.get("pricing") if isinstance(ep, dict) else None
        if not isinstance(pricing, dict) or "prompt" not in pricing or "completion" not in pricing:
            return None
        variants = [pricing]
        for override in pricing.get("overrides") or []:
            if isinstance(override, dict):
                variants.append({**pricing, **override})
        for p in variants:
            values = (_per_token(p, "prompt", "input_cache_write", "input_cache_write_1h"),
                      _per_token(p, "completion", "internal_reasoning"),
                      _per_token(p, "prompt"), _per_token(p, "completion"),
                      _per_token(p, "request"))
            if any(v is None for v in values):
                return None
            inp, out, prompt, completion, request = values
            rows["input"] = max(rows["input"], inp * 1e6)
            rows["output"] = max(rows["output"], out * 1e6)
            rows["prompt_max"] = max(rows["prompt_max"], prompt * 1e6)
            rows["completion_max"] = max(rows["completion_max"], completion * 1e6)
            rows["request"] = max(rows["request"], request)
    return rows


def cached_price(model: str) -> dict[str, float] | None:
    """The price row last fetched for `model`, while it is fresh; None otherwise."""
    entry = _PRICES.get(str(model or ""))
    if not entry:
        return None
    at, row = entry
    ttl = PRICE_TTL_S if row is not None else MISS_TTL_S
    if time.monotonic() - at > ttl:
        return None
    return row


def _fresh(model: str) -> bool:
    entry = _PRICES.get(str(model or ""))
    if not entry:
        return False
    at, row = entry
    return time.monotonic() - at <= (PRICE_TTL_S if row is not None else MISS_TTL_S)


async def ensure_price(provider) -> dict[str, float] | None:
    """Fetch the price row for the provider's model unless a fresh one is cached. Never raises.

    The lookup is a request to OpenRouter of its own: it passes `model_gateway.guard` (declared
    METADATA, purpose `price_lookup`) and its send-time checks, so the profile decides whether it
    may go and the ledger records it. It carries the model id and the API key, nothing else."""
    from . import config, model_gateway

    model = str(getattr(provider, "_model", "") or "")
    if _fresh(model):
        return cached_price(model)
    row: dict[str, float] | None = None
    try:
        row = await _fetch(provider, model, config, model_gateway)
    except model_gateway.EgressDenied as exc:
        log.info("OpenRouter price lookup not sent: %s", exc)
    except Exception as exc:  # noqa: BLE001 - an unknown price is refused under a ceiling
        log.warning("OpenRouter price lookup failed (%s)", type(exc).__name__)
    _PRICES[model] = (time.monotonic(), row)
    return row


async def _fetch(provider, model: str, config, model_gateway) -> dict[str, float] | None:
    import json

    if not _MODEL_ID.fullmatch(model):
        log.info("OpenRouter price lookup skipped: the model id is not author/slug")
        return None
    base = str(getattr(provider, "_base_url", "") or BASE_URL).rstrip("/")
    url = f"{base}/models/{model}/endpoints"
    model_gateway.guard("", provider="openrouter", model=model, purpose="price_lookup",
                        cfg=config, declared=model_gateway.DataClass.METADATA,
                        endpoint=model_gateway.classify_endpoint(base, provider="openrouter"))
    client = getattr(provider, "_http", None)
    if client is None:
        model_gateway.end_send()
        return None
    key = str(getattr(config, "OPENROUTER_API_KEY", "") or "")
    body = bytearray()
    try:
        with model_gateway.unmetered():
            async with client.stream("GET", url, headers={"Authorization": f"Bearer {key}",
                                                          "Accept": "application/json"}) as resp:
                if resp.status_code != 200:
                    log.info("OpenRouter price lookup: HTTP %s", resp.status_code)
                    return None
                # Read as a stream and stopped at the limit: a body is never held whole first.
                async for chunk in resp.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > MAX_BODY_BYTES:
                        log.info("OpenRouter price lookup: the reply is over %d bytes",
                                 MAX_BODY_BYTES)
                        return None
    finally:
        model_gateway.end_send()
    listing = json.loads(bytes(body).decode("utf-8", "replace"))
    _CONTEXT[model] = context_tokens(listing)
    return price_row(listing)


def context_tokens(listing: Any) -> int:
    """The smallest context length any endpoint of the model serves (OpenRouter may route to any
    of them), or 0 when the listing gives none."""
    try:
        endpoints = listing["data"]["endpoints"]
    except (KeyError, TypeError):
        return 0
    sizes = []
    for ep in endpoints if isinstance(endpoints, list) else []:
        value = ep.get("context_length") if isinstance(ep, dict) else None
        if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0 \
                and math.isfinite(value):
            sizes.append(int(value))
    return min(sizes) if sizes else 0


def served_context(model: str) -> int:
    """The context length the model's endpoint list gave, while its price row is fresh; else 0
    (the configured `openrouter_context_tokens` stands)."""
    model = str(model or "")
    return int(_CONTEXT.get(model) or 0) if _fresh(model) else 0
