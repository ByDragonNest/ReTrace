"""Lightweight Claude API token-cost estimation.

The Anthropic API returns token usage, not a final invoice line. This module converts the usage
object into an operator-facing estimate using a small local price table. Keep the table updated when
Anthropic changes prices or when you use a negotiated/marketplace plan.
"""
from __future__ import annotations

import time
from typing import Any, Dict, Optional

MTOK = 1_000_000

# USD per million tokens. Mirrors the public first-party Claude API table at the time this build was
# made. Cache prices are included because the API can return cache_* token counters.
_MODEL_PRICES = {
    "fable-5": {"input": 10.00, "cache_write_5m": 12.50, "cache_write_1h": 20.00, "cache_read": 1.00, "output": 50.00},
    "mythos-5": {"input": 10.00, "cache_write_5m": 12.50, "cache_write_1h": 20.00, "cache_read": 1.00, "output": 50.00},
    "opus-4.8": {"input": 5.00, "cache_write_5m": 6.25, "cache_write_1h": 10.00, "cache_read": 0.50, "output": 25.00},
    "opus-4.7": {"input": 5.00, "cache_write_5m": 6.25, "cache_write_1h": 10.00, "cache_read": 0.50, "output": 25.00},
    "opus-4.6": {"input": 5.00, "cache_write_5m": 6.25, "cache_write_1h": 10.00, "cache_read": 0.50, "output": 25.00},
    "opus-4.5": {"input": 5.00, "cache_write_5m": 6.25, "cache_write_1h": 10.00, "cache_read": 0.50, "output": 25.00},
    "opus-4.1": {"input": 15.00, "cache_write_5m": 18.75, "cache_write_1h": 30.00, "cache_read": 1.50, "output": 75.00},
    "opus-4": {"input": 15.00, "cache_write_5m": 18.75, "cache_write_1h": 30.00, "cache_read": 1.50, "output": 75.00},
    "sonnet-4.6": {"input": 3.00, "cache_write_5m": 3.75, "cache_write_1h": 6.00, "cache_read": 0.30, "output": 15.00},
    "sonnet-4.5": {"input": 3.00, "cache_write_5m": 3.75, "cache_write_1h": 6.00, "cache_read": 0.30, "output": 15.00},
    "sonnet-4": {"input": 3.00, "cache_write_5m": 3.75, "cache_write_1h": 6.00, "cache_read": 0.30, "output": 15.00},
    "haiku-4.5": {"input": 1.00, "cache_write_5m": 1.25, "cache_write_1h": 2.00, "cache_read": 0.10, "output": 5.00},
    "haiku-3.5": {"input": 0.80, "cache_write_5m": 1.00, "cache_write_1h": 1.60, "cache_read": 0.08, "output": 4.00},
}


def _num(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def price_for_model(model: str) -> Optional[Dict[str, float]]:
    """Return the closest first-party Claude API price row for a model id."""
    m = (model or "").lower().replace("_", "-")
    # Prefer the most specific keys first, e.g. opus-4.8 before opus-4.
    for key in sorted(_MODEL_PRICES, key=len, reverse=True):
        if key in m:
            return _MODEL_PRICES[key]
    return None


def estimate_usd(model: str, usage: Dict[str, Any]) -> Optional[float]:
    """Estimate first-party Claude API token cost in USD, or None for unknown models."""
    price = price_for_model(model)
    if not price:
        return None
    input_tokens = _num(usage.get("input_tokens"))
    output_tokens = _num(usage.get("output_tokens"))
    cache_write = _num(usage.get("cache_creation_input_tokens"))
    cache_read = _num(usage.get("cache_read_input_tokens"))
    total = (
        input_tokens * price["input"]
        + output_tokens * price["output"]
        + cache_write * price["cache_write_5m"]
        + cache_read * price["cache_read"]
    ) / MTOK
    return round(total, 8)


def egress_at_call(provider: str) -> Dict[str, str]:
    """Where a request to `provider` goes, judged NOW, from the configuration in force when the
    call is made: {"egress": "cloud" | "loopback" | "declared" | "network" | "unknown",
    "endpoint_host", "profile"}. A local provider's endpoint is classified by the gateway's own
    rule (`model_gateway.configured_local_endpoint`: a literal loopback address or `localhost`,
    a host listed in `local_model_hosts`, or remote), so the report and the egress ledger agree.
    The report's scope section reads these from each usage row, so a later change of the
    endpoint or of the profile does not rewrite what happened (W1-10 review C1/S6, C7)."""
    from . import config, model_gateway
    profile = model_gateway.active_profile(config).value
    if model_gateway.is_remote(provider):
        return {"egress": "cloud", "endpoint_host": "", "profile": profile}
    if str(provider or "") == "local":
        ep = (model_gateway.configured_local_endpoint(config)
              or model_gateway.classify_endpoint("", []))
        egress = "loopback" if ep.loopback else "declared" if ep.declared else "network"
        return {"egress": egress, "endpoint_host": ep.destination, "profile": profile}
    return {"egress": "unknown", "endpoint_host": "", "profile": profile}


# `cost_note` values. A model run on the analyst's own compute (a `local` provider whose endpoint is
# loopback or a host declared in `local_model_hosts`) costs nothing per token: it is noted as such,
# not as a missing price. Its `estimated_cost_usd` stays None, because the UI reads a non-null
# figure as a Claude API charge; `totals` counts these calls apart (`local_calls`), so a cost total
# is never silently partial (`unpriced_calls`).
COST_FIRST_PARTY = "first_party_token_estimate"
COST_LOCAL_COMPUTE = "local_compute"
COST_UNPRICED = "no_price_table_match"

# Pessimistic characters per token, used only to bound the cost of a request before it is sent
# (`projected_call_usd`). The display estimate elsewhere uses ~4; for a ceiling an underestimate is
# the failure that matters, so the bound assumes denser text.
_BOUND_CHARS_PER_TOKEN = 3


def usage_entry(provider: str, model: str, usage: Dict[str, Any], step: int | None = None, *,
                duration_ms: float | None = None, role: str | None = None,
                phase: str | None = None) -> Dict[str, Any]:
    """Build a persistable usage row for the current model call, with where it went
    (`egress_at_call`).

    `duration_ms` is the wall time of the model call itself, `role` who made it (a team role,
    `lead` or `single`), `phase` the workflow phase key when it was made. They are added only when
    given, so rows written by other callers keep their shape. The agent loop later adds `tool_ms`
    and `step_ms` to its own rows (`agent._loop`)."""
    usage = dict(usage or {})
    where = egress_at_call(provider)
    cost = estimate_usd(model, usage) if provider == "anthropic" else None
    if cost is not None:
        note = COST_FIRST_PARTY
    elif str(provider or "") == "local" and where.get("egress") in ("loopback", "declared"):
        note = COST_LOCAL_COMPUTE
    else:
        note = COST_UNPRICED
    row: Dict[str, Any] = {
        "ts": time.time(),
        "provider": provider,
        "model": model,
        "step": step,
        "usage": usage,
        "estimated_cost_usd": cost,
        "cost_note": note,
        **where,
    }
    if duration_ms is not None:
        row["duration_ms"] = _ms(duration_ms)
    if role:
        row["role"] = str(role)
    if phase:
        row["phase"] = str(phase)
    return row


def spent_usd(entries: list[Dict[str, Any]]) -> float:
    """Estimated spend recorded in these usage rows (local and unpriced rows count as 0)."""
    total = 0.0
    for e in entries or []:
        try:
            total += float(e.get("estimated_cost_usd") or 0.0)
        except (TypeError, ValueError, AttributeError):
            continue
    return round(total, 8)


def projected_call_usd(provider: str, model: str, *, request_chars: int,
                       max_output_tokens: int) -> Optional[float]:
    """Upper bound, in USD, on what one model request may cost, judged BEFORE it is sent.

    The input is priced from the size of the request (`request_chars`, at a pessimistic
    characters-per-token ratio) and the output at the full `max_output_tokens` allowance, so a
    call allowed under a ceiling cannot take the project past it on the estimate's own terms.

    0.0 for a `local` provider: local compute costs nothing per token, and a missing price must
    never block a local run. None for a cloud model with no row in the price table: its cost
    cannot be bounded, and the caller decides what that means for a ceiling."""
    if str(provider or "") == "local":
        return 0.0
    if provider != "anthropic":
        return None
    price = price_for_model(model)
    if not price:
        return None
    chars = max(0, _num(request_chars))
    input_tokens = -(-chars // _BOUND_CHARS_PER_TOKEN)          # ceiling division
    output_tokens = max(0, _num(max_output_tokens))
    return round((input_tokens * price["input"] + output_tokens * price["output"]) / MTOK, 8)


def _ms(value: Any) -> int:
    try:
        return max(0, int(round(float(value or 0))))
    except (TypeError, ValueError):
        return 0


def totals(entries: list[Dict[str, Any]]) -> Dict[str, Any]:
    """Token, cost and time totals over usage rows.

    `estimated_cost_usd` is None when no row carries a price. `local_calls` ran on local compute
    (no per-token cost); `unpriced_calls` went somewhere ReTrace cannot price, so a non-zero count
    means the cost total is partial. `model_ms` is time spent waiting for the model, `tool_ms` time
    spent running the tools it asked for, `wall_ms` the agent steps end to end (a lead's step
    excludes the steps of the role it delegated to, so nothing is counted twice). `timed_calls`
    says how many rows carry a duration: rows written before timing existed, or outside the agent
    loop, do not."""
    entries = entries or []
    input_tokens = output_tokens = cache_write = cache_read = 0
    cost = 0.0
    has_cost = False
    local_calls = unpriced_calls = timed_calls = 0
    model_ms = tool_ms = wall_ms = 0
    for e in entries:
        if e.get("estimated_cost_usd") is None:
            if e.get("cost_note") == COST_LOCAL_COMPUTE:
                local_calls += 1
            else:
                unpriced_calls += 1
        if e.get("duration_ms") is not None:
            timed_calls += 1
        model_ms += _ms(e.get("duration_ms"))
        tool_ms += _ms(e.get("tool_ms"))
        wall_ms += _ms(e.get("step_ms"))
        u = e.get("usage") or {}
        input_tokens += _num(u.get("input_tokens"))
        output_tokens += _num(u.get("output_tokens"))
        cache_write += _num(u.get("cache_creation_input_tokens"))
        cache_read += _num(u.get("cache_read_input_tokens"))
        c = e.get("estimated_cost_usd")
        if c is not None:
            has_cost = True
            try:
                cost += float(c)
            except (TypeError, ValueError):
                pass
    return {
        "calls": len(entries),
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cache_creation_input_tokens": cache_write,
        "cache_read_input_tokens": cache_read,
        "estimated_cost_usd": round(cost, 6) if has_cost else None,
        "local_calls": local_calls,
        "unpriced_calls": unpriced_calls,
        "timed_calls": timed_calls,
        "model_ms": model_ms,
        "tool_ms": tool_ms,
        "wall_ms": wall_ms,
    }


def _grouped(entries: list[Dict[str, Any]], label) -> Dict[str, Dict[str, Any]]:
    groups: Dict[str, list] = {}
    for e in entries:
        groups.setdefault(label(e), []).append(e)
    return {name: totals(rows) for name, rows in groups.items()}


def summarize(entries: list[Dict[str, Any]]) -> Dict[str, Any]:
    """Aggregate usage rows: the totals (`totals`), then the same totals by who made the call
    (`by_role`: a team role, `lead`, `single`, or the row's `purpose` for a call made outside the
    agent loop) and by workflow phase key (`by_phase`)."""
    entries = entries or []
    out = totals(entries)
    out["by_role"] = _grouped(entries, lambda e: str(e.get("role") or e.get("purpose") or "other"))
    out["by_phase"] = _grouped(entries, lambda e: str(e.get("phase") or "unknown"))
    return out
