"""Model-call cost: estimation, the pre-call bound, and the metered call.

The Anthropic API returns token usage, not a final invoice line. This module converts the usage
object into an operator-facing estimate using a small local price table. Keep the table updated when
Anthropic changes prices or when you use a negotiated/marketplace plan.

OpenRouter reports the exact cost of each call in its usage (`usage.cost`), which is recorded as
it is (`COST_PROVIDER_REPORTED`); its pre-call bound uses the model's prices fetched from
OpenRouter and cached (`llm_openrouter`).
"""
from __future__ import annotations

import json
import logging
import math
import re
import time
import uuid
from typing import Any

log = logging.getLogger("reforge.llm_cost")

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
    except (TypeError, ValueError, OverflowError):
        return 0


_FAMILIES = ("opus", "sonnet", "haiku", "fable", "mythos")
# A version right after the family name: `opus-4-5`, `opus-4.5`, `opus-4`, `opus-4-5-20251101`,
# `opus-4-20250514`. One or two digits each, so an 8-digit date suffix is never read as a version.
_VERSION_AFTER = re.compile(r"^[-.]?(\d{1,2})(?!\d)(?:[-.](\d{1,2})(?!\d))?")
# The older naming puts the version first: `claude-3-5-haiku-20241022`.
_VERSION_BEFORE = re.compile(r"(?:^|[-.])(\d{1,2})(?:[-.](\d{1,2}))?[-.]?$")


def _price_key(model: str) -> str | None:
    """The price-table key for a model id, or None.

    Reads the family and its version, whatever the separators: `claude-haiku-4-5`,
    `claude-haiku-4.5` and `claude-haiku-4-5-20251001` all read `haiku-4.5`;
    `claude-opus-4-20250514` reads `opus-4`; `claude-3-5-haiku-20241022` reads `haiku-3.5`.
    A version the table does not list gives None, never a neighbour's price: `opus-4.5` costs a
    third of `opus-4`, so falling back to the major version misprices in either direction."""
    m = (model or "").lower().replace("_", "-")
    fam = next(((f, m.find(f)) for f in _FAMILIES if f in m), None)
    if fam is None:
        return None
    name, at = fam
    after = _VERSION_AFTER.match(m[at + len(name):])
    found = after or _VERSION_BEFORE.search(m[:at])
    if not found:
        return None
    major, minor = found.group(1), found.group(2)
    key = f"{name}-{int(major)}" + (f".{int(minor)}" if minor is not None else "")
    return key if key in _MODEL_PRICES else None


def price_for_model(model: str) -> dict[str, float] | None:
    """Return the first-party Claude API price row for a model id (`_price_key`), or None."""
    key = _price_key(model)
    return _MODEL_PRICES[key] if key else None


def estimate_usd(model: str, usage: dict[str, Any]) -> float | None:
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


def egress_at_call(provider: str) -> dict[str, str]:
    """Where a request to `provider` goes, judged NOW, from the configuration in force when the
    call is made: {"egress": "cloud" | "loopback" | "declared" | "network" | "unknown",
    "endpoint_host", "profile"}. A local provider's endpoint is classified by the gateway's own
    rule (`model_gateway.configured_local_endpoint`: a literal loopback address or `localhost`,
    a host listed in `local_model_hosts`, or remote), so the report and the egress ledger agree.
    The report's scope section reads these from each usage row, so a later change of the
    endpoint or of the profile does not rewrite what happened (W1-10 review C1/S6, C7)."""
    from . import config, model_gateway
    profile = model_gateway.active_profile(config).value
    if str(provider or "") == "openrouter":
        from .llm_openrouter import BASE_URL
        host = model_gateway.classify_endpoint(BASE_URL, provider="openrouter").destination
        return {"egress": "cloud", "endpoint_host": host, "profile": profile}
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
# The provider said what the call cost (OpenRouter's `usage.cost`).
COST_PROVIDER_REPORTED = "provider_reported"
# Estimated from the provider's own published per-token prices (OpenRouter's endpoint list), when
# a response carried tokens but no cost.
COST_PROVIDER_PRICES = "provider_price_estimate"
COST_LOCAL_COMPUTE = "local_compute"
COST_UNPRICED = "no_price_table_match"
# A row written BEFORE the call was sent, priced at its bound (`MeteredCall`). It is replaced by the
# real figure when the call returns, and kept, `provisional: true`, when the call fails or is
# cancelled: the provider may have billed a request that never came back.
COST_PROVISIONAL = "provisional_bound"
# The real row could not be built (`usage_entry` failed, or the provider's counters were not
# finite, non-negative numbers): the call is recorded at its bound instead of being lost.
COST_FALLBACK = "fallback_bound"

# Tokens added to every bound for what the provider wraps around the payload ReTrace holds (role
# markers, tool-use framing). An allowance, not a guarantee: see `projected_call_usd`.
_FRAMING_TOKENS = 1024


def usage_entry(provider: str, model: str, usage: dict[str, Any], step: int | None = None, *,
                duration_ms: float | None = None, role: str | None = None,
                phase: str | None = None, own_compute: bool | None = None) -> dict[str, Any]:
    """Build a persistable usage row for the current model call, with where it went
    (`egress_at_call`).

    `duration_ms` is the wall time of the model call itself, `role` who made it (a team role,
    `lead` or `single`), `phase` the workflow phase key when it was made. They are added only when
    given, so rows written by other callers keep their shape. The agent loop later adds `tool_ms`
    and `step_ms` to its own rows (`agent._loop`). `own_compute` is the caller's decision from the
    endpoint actually called (`model_gateway.is_own_compute`); without it, the configured local
    endpoint decides."""
    usage = dict(usage or {})
    where = egress_at_call(provider)
    cost = estimate_usd(model, usage) if provider == "anthropic" else None
    cost_note = COST_FIRST_PARTY
    if provider == "openrouter":
        cost, cost_note = _openrouter_cost(model, usage)
    if own_compute is None:
        own_compute = (str(provider or "") == "local"
                       and where.get("egress") in ("loopback", "declared"))
    if cost is not None:
        note = cost_note
    elif own_compute:
        note = COST_LOCAL_COMPUTE
    else:
        note = COST_UNPRICED
    row: dict[str, Any] = {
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


def _openrouter_cost(model: str, usage: dict[str, Any]) -> tuple:
    """(cost, note) of an OpenRouter call: what it reported, else its tokens at the model's
    cached prices, else (None, "")."""
    from . import llm_openrouter
    reported = llm_openrouter.reported_cost(usage)
    if reported is not None:
        return round(reported, 8), COST_PROVIDER_REPORTED
    price = llm_openrouter.cached_price(model)
    if not price or not any(usage.get(k) is not None for k in ("input_tokens", "output_tokens")):
        return None, ""
    total = ((_num(usage.get("input_tokens")) * price["input"]
              + _num(usage.get("output_tokens")) * price["output"]) / MTOK
             + float(price.get("request") or 0.0))
    return round(total, 8), COST_PROVIDER_PRICES


def _cost(value: Any) -> float | None:
    """A recorded cost as a finite, non-negative float, or None (absent, NaN, infinite, negative,
    not a number)."""
    if value is None or isinstance(value, bool):
        return None
    try:
        v = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return v if math.isfinite(v) and v >= 0 else None


def spent_usd(entries: list[dict[str, Any]]) -> float:
    """Estimated spend recorded in these usage rows. Local and unpriced rows count as 0; a value
    that is not a finite, non-negative number is skipped (a negative figure must not lower the
    spend). The total can still overflow to infinity, which `check_budget` refuses."""
    total = 0.0
    for e in entries or []:
        try:
            c = _cost(e.get("estimated_cost_usd"))
        except AttributeError:
            continue
        if c is not None:
            total += c
    return round(total, 8) if math.isfinite(total) else total


def request_bytes(payload: Any) -> int:
    """UTF-8 size of a request payload as ReTrace holds it, serialised with `ensure_ascii=False`
    (so non-ASCII text is counted at its real byte length, not as six-byte `\\uXXXX` escapes)."""
    try:
        text = json.dumps(payload, ensure_ascii=False, default=str)
    except (TypeError, ValueError, OverflowError, RecursionError):
        text = str(payload)
    return len(text.encode("utf-8", errors="surrogatepass"))


def projected_call_usd(provider: str, model: str, *, request_bytes: int, max_output_tokens: int,
                       own_compute: bool = False) -> float | None:
    """Upper bound, in USD, on what one model request may cost, judged BEFORE it is sent.

    What is guaranteed: for a tokenizer that is byte-level BPE (every token covers at least one
    byte), a payload of N UTF-8 bytes is at most N input tokens. The bound prices
    `request_bytes` + `_FRAMING_TOKENS` input tokens at the input rate and the whole
    `max_output_tokens` allowance at the output rate, so it is at least the real cost of a call
    whose provider-side additions (role markers, tool-use framing) fit in the framing allowance,
    and whose payload is not lengthened after sizing (redaction placeholders are). It is not a
    guarantee against a provider that prices differently from the table (`_MODEL_PRICES`).

    0.0 when `own_compute`: a model on the analyst's own compute (loopback, or a host declared in
    `local_model_hosts`, decided from the endpoint called: `model_gateway.is_own_compute`) costs
    nothing per token. None for anything else that has no price row: a cloud model missing from
    the table, or a `local` provider pointed at a host nobody declared (a paid service). Its cost
    cannot be bounded, and a set ceiling refuses it (`model_gateway.check_budget`)."""
    if own_compute:
        return 0.0
    per_request = 0.0
    if provider == "anthropic":
        price = price_for_model(model)
    elif provider == "openrouter":
        # Fetched before the call (`MeteredCall.prepare`): the highest price over the model's
        # endpoints, which the request also sends as `max_price` (`llm_openrouter`).
        from . import llm_openrouter
        price = llm_openrouter.cached_price(model)
        per_request = float((price or {}).get("request") or 0.0)
    else:
        return None
    if not price:
        return None
    input_tokens = max(0, _num(request_bytes)) + _FRAMING_TOKENS
    output_tokens = max(0, _num(max_output_tokens))
    return round((input_tokens * price["input"] + output_tokens * price["output"]) / MTOK
                 + per_request, 8)


def _ms(value: Any) -> int:
    try:
        return max(0, int(round(float(value or 0))))
    except (TypeError, ValueError, OverflowError):
        return 0


_COUNTERS = ("input_tokens", "output_tokens", "cache_creation_input_tokens",
             "cache_read_input_tokens")


def _usage_is_sane(usage: dict[str, Any]) -> bool:
    """Whether every token counter the provider reported is a finite, non-negative number."""
    for key in _COUNTERS:
        if key not in usage or usage[key] is None:
            continue
        v = usage[key]
        if isinstance(v, bool):
            return False
        try:
            f = float(v)
        except (TypeError, ValueError, OverflowError):
            return False
        if not math.isfinite(f) or f < 0:
            return False
    return True


# --------------------------------------------------------------------------- journal rows
# What a usage row read back from the journal may hold (`Session._replay_usage_journal`). The
# journal is a trust input to the ceiling: a row with any other key, or a value outside these
# shapes, is rejected whole.
_JOURNAL_ID = re.compile(r"^[0-9a-f]{32}$")
_JOURNAL_MODEL = re.compile(r"^[A-Za-z0-9._:/@+-]{1,128}$")
_JOURNAL_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_JOURNAL_PHASE = re.compile(r"^[a-z_]{1,32}$")
_JOURNAL_HOST = re.compile(r"^[A-Za-z0-9._:\[\]()-]{0,262}$")
_JOURNAL_PROFILE = re.compile(r"^[a-z_]{0,32}$")
_JOURNAL_EXC = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_JOURNAL_PROVIDERS = frozenset({"anthropic", "local", "openrouter"})
_JOURNAL_PURPOSES = frozenset({"report enrichment", "local assist", "strings reclassify"})
_JOURNAL_EGRESS = frozenset({"cloud", "loopback", "declared", "network", "unknown"})
_JOURNAL_INTS = ("step", "duration_ms", "step_ms", "tool_ms", "attempts", "billed_attempts")


def _journal_int(value: Any) -> bool:
    return (isinstance(value, int) and not isinstance(value, bool)
            and 0 <= value <= 10 ** 9)


#: Why the call a fallback answered failed (`agent.failure_reason`): an HTTP status, or a class
#: name reduced to ASCII letters, digits and `_` (any such name, so no row is ever dropped for
#: it). The report reads it with the same pattern.
FALLBACK_REASON = re.compile(r"\A(?:HTTP [1-5][0-9]{2}|[A-Za-z0-9_]{1,64})\Z")


def _journal_fallback(raw: Any) -> bool:
    """A row's `fallback_from`: {provider, model} and, since batch 28, `reason`."""
    return (isinstance(raw, dict)
            and set(raw) in ({"provider", "model"}, {"provider", "model", "reason"})
            and raw["provider"] in _JOURNAL_PROVIDERS
            and isinstance(raw["model"], str) and bool(_JOURNAL_MODEL.match(raw["model"]))
            and ("reason" not in raw
                 or (isinstance(raw["reason"], str) and bool(FALLBACK_REASON.match(raw["reason"])))))


def journal_row(raw: Any) -> dict[str, Any] | None:
    """A usage row from the journal, checked, or None. Fixed keys only; the id, provider, model,
    role, phase and purpose drawn from known shapes or values; the cost through `_cost`; the
    token counters finite and non-negative. Anything else rejects the row."""
    if not isinstance(raw, dict):
        return None
    allowed = {"call_id", "ts", "provider", "model", "step", "usage", "estimated_cost_usd",
               "cost_note", "egress", "endpoint_host", "profile", "role", "phase", "purpose",
               "provisional", "ended_by", "usage_error", "transport", "dropped",
               "fallback_from", *_JOURNAL_INTS}
    if set(raw) - allowed:
        return None
    checks = (
        isinstance(raw.get("call_id"), str) and bool(_JOURNAL_ID.match(raw["call_id"])),
        raw.get("provider") in _JOURNAL_PROVIDERS,
        isinstance(raw.get("model"), str) and bool(_JOURNAL_MODEL.match(raw["model"])),
        raw.get("cost_note") in {COST_FIRST_PARTY, COST_LOCAL_COMPUTE, COST_UNPRICED,
                                 COST_PROVISIONAL, COST_FALLBACK, COST_PROVIDER_REPORTED,
                                 COST_PROVIDER_PRICES},
        raw.get("estimated_cost_usd") is None
        or (isinstance(raw["estimated_cost_usd"], (int, float))
            and not isinstance(raw["estimated_cost_usd"], bool)
            and _cost(raw["estimated_cost_usd"]) is not None),
        isinstance(raw.get("ts"), (int, float)) and not isinstance(raw.get("ts"), bool)
        and math.isfinite(raw["ts"]) and raw["ts"] >= 0,
        raw.get("egress", "unknown") in _JOURNAL_EGRESS,
        isinstance(raw.get("endpoint_host", ""), str)
        and bool(_JOURNAL_HOST.match(raw.get("endpoint_host", ""))),
        isinstance(raw.get("profile", ""), str)
        and bool(_JOURNAL_PROFILE.match(raw.get("profile", ""))),
        "role" not in raw or (isinstance(raw["role"], str)
                              and bool(_JOURNAL_NAME.match(raw["role"]))),
        "phase" not in raw or (isinstance(raw["phase"], str)
                               and bool(_JOURNAL_PHASE.match(raw["phase"]))),
        "purpose" not in raw or raw["purpose"] in _JOURNAL_PURPOSES,
        "provisional" not in raw or isinstance(raw["provisional"], bool),
        all(k not in raw or (isinstance(raw[k], str) and bool(_JOURNAL_EXC.match(raw[k])))
            for k in ("ended_by", "usage_error")),
        "transport" not in raw or raw["transport"] == "unobserved",
        "dropped" not in raw or (isinstance(raw["dropped"], str) and len(raw["dropped"]) <= 128),
        "fallback_from" not in raw or _journal_fallback(raw["fallback_from"]),
        all(k not in raw or _journal_int(raw[k]) or (k == "step" and raw[k] is None)
            for k in _JOURNAL_INTS),
        isinstance(raw.get("usage", {}), dict),
    )
    if not all(checks):
        return None
    # The token counters only (a provider's other usage fields are not kept from the journal).
    usage = {k: v for k, v in (raw.get("usage") or {}).items() if k in _COUNTERS and v is not None}
    if not _usage_is_sane(usage) or not all(
            isinstance(v, (int, float)) and not isinstance(v, bool) and _journal_int(int(v))
            for v in usage.values()):
        return None
    row = dict(raw)
    row["usage"] = {k: int(v) for k, v in usage.items()}
    if row.get("estimated_cost_usd") is not None:
        row["estimated_cost_usd"] = _cost(row["estimated_cost_usd"])
    return row


def _billed(record_: dict[str, int] | None) -> int | None:
    from . import model_gateway as _mg
    return _mg.billed_attempts(record_)


class MeteredCall:
    """One model call, accounted from before it is sent until it ends. The single place where a
    call meets the spend ceiling: the agent loop, `/api/local-assist`, the strings reclassify and
    the report enrichment all go through it (directly, or through `MeteredLLM`).

    `open()` (or entering the `with` block) decides from the endpoint actually called whether
    the call runs on the analyst's own compute (`model_gateway.is_own_compute`). If it does not,
    it bounds the call (`projected_call_usd`), checks the ceiling against the live spend of
    `session.llm_usage` (raising `model_gateway.BudgetExceeded`, nothing sent), and records a
    provisional row priced at the bound. `settle(usage)` replaces that row, in place, with the
    real figure. A call that raises, `CancelledError` included, is accounted by what reached the
    provider (`_account_failure`): a stream dropped after the provider generated tokens is still
    counted, a request the gateway refused before sending is not. A call on own compute writes
    its row only when it returns. Every row is also journalled as it changes
    (`Session.journal_usage`), so a crash mid-turn does not lose it."""

    def __init__(self, session, *, llm, provider: str, model: str, payload: Any,
                 step: int | None = None, role: str | None = None,
                 phase: str | None = None, purpose: str | None = None, cfg=None,
                 fallback_from: dict[str, str] | None = None):
        self.session = session
        # {provider, model} of the model this call stands in for (`role_models` failover, D4):
        # the row names the model that answered, and this one.
        self.fallback_from = fallback_from
        self.llm = llm
        self.provider = provider
        self.model = model
        self.payload = payload
        self.step, self.role, self.phase, self.purpose = step, role, phase, purpose
        self.cfg = cfg
        # Priced by the model the client actually sends to (`AnthropicLLM._model`,
        # `LocalLLM._model`) when it says, not by the configured name the caller passed.
        sent_model = getattr(llm, "_model", None)
        if isinstance(sent_model, str) and sent_model:
            self.model = sent_model
        self.call_id = uuid.uuid4().hex
        self.own_compute = False
        self.bound: float | None = 0.0
        self.row: dict[str, Any] | None = None
        self._opened = False
        self._settled = False
        self._t0 = 0.0
        self._transport: dict[str, int] | None = None
        self._transport_token = None
        # The operating profile that governed this call (the project's, when it overrides the
        # install's), decided in `open`; every row this call writes is stamped with it.
        self.profile: str | None = None
        self._scope_token = None

    def _config(self):
        if self.cfg is None:
            from . import config
            self.cfg = config
        return self.cfg

    def _elapsed_ms(self) -> int:
        """Time spent waiting for the model: since `open`, less the time the client spent on
        requests that are not the call (`model_gateway.unmetered`, W2-15's server probes)."""
        if not self._t0:
            return 0
        aside = 0.0
        try:
            aside = max(0.0, float((self._transport or {}).get("unmetered_s", 0.0) or 0.0))
        except (TypeError, ValueError):
            aside = 0.0
        return _ms(max(0.0, time.perf_counter() - self._t0 - aside) * 1000)

    def _stamp(self, row: dict[str, Any]) -> dict[str, Any]:
        row["call_id"] = self.call_id
        if self.role:
            row["role"] = str(self.role)
        if self.phase:
            row["phase"] = str(self.phase)
        if self.purpose:
            row["purpose"] = self.purpose
        if self.profile:
            row["profile"] = self.profile
        if isinstance(self.fallback_from, dict):
            row["fallback_from"] = {"provider": str(self.fallback_from.get("provider") or ""),
                                    "model": str(self.fallback_from.get("model") or ""),
                                    "reason": str(self.fallback_from["reason"])}
        return row

    def _bound_row(self, note: str, *, duration_ms: int | None = None) -> dict[str, Any]:
        """A row priced at the bound, built without anything that can fail."""
        try:
            where = egress_at_call(self.provider)
        except Exception:  # noqa: BLE001
            where = {"egress": "unknown", "endpoint_host": "", "profile": ""}
        row: dict[str, Any] = {
            "ts": time.time(), "provider": self.provider, "model": self.model,
            "step": self.step, "usage": {},
            "estimated_cost_usd": None if self.own_compute else self.bound,
            "cost_note": (COST_LOCAL_COMPUTE if self.own_compute
                          else COST_UNPRICED if self.bound is None else note),
            **where,
        }
        if duration_ms is not None:
            row["duration_ms"] = duration_ms
        return self._stamp(row)

    async def prepare(self) -> None:
        """What `open` needs that only the network can say, fetched before it: the model's price,
        for a provider that publishes it (`OpenRouterLLM.ensure_price`). Only when a ceiling is
        set (nothing else needs a bound before the call). Never raises: an unknown price is
        refused by the ceiling in `open`."""
        from . import llm_openrouter
        if self._opened or not llm_openrouter._ceiling_set(self._config()):
            return
        fetch = getattr(self.llm, "ensure_price", None)
        if not callable(fetch):
            return
        try:
            await fetch()
        except Exception as exc:  # noqa: BLE001
            log.warning("price lookup failed (%s); the call is unpriced", type(exc).__name__)

    def open(self) -> MeteredCall:
        if self._opened:
            return self
        from . import model_gateway as _mg

        cfg = self._config()
        if _mg.bound_session() is None and self.session is not None:
            # A tripwire: every caller binds its session (`agent.run_turn`, `MeteredLLM`), so the
            # gateway decides under the project's profile. One that forgot is bound here, to this
            # call's project, until the call ends (`__exit__`).
            log.warning("a model call reached metering with no project bound (%s); bound to "
                        "its project", self.purpose or self.role or "agent")
            self._scope_token = _mg.bind_session(self.session)
        try:
            self._open(cfg)
        except BaseException:
            self._unbind()
            raise
        return self

    def _unbind(self) -> None:
        if self._scope_token is not None:
            from . import model_gateway as _mg
            _mg.unbind_session(self._scope_token)
            self._scope_token = None

    def _open(self, cfg) -> None:
        from . import model_gateway as _mg

        self.profile = _mg.active_profile(cfg).value
        self.own_compute = _mg.is_own_compute(self.llm, self.provider, cfg)
        if not self.own_compute:
            self.bound = projected_call_usd(
                self.provider, self.model, request_bytes=request_bytes(self.payload),
                max_output_tokens=getattr(cfg, "MAX_TOKENS", 4096))
            _mg.check_budget(getattr(self.session, "id", ""), cfg,
                             spent=spent_usd(getattr(self.session, "llm_usage", []) or []),
                             next_call_usd=self.bound, model=self.model)
            self.row = self._bound_row(COST_PROVISIONAL)
            self.row["provisional"] = True
            self.session.add_llm_usage(self.row)
            self._journal("open")
        self._transport_token, self._transport = _mg.begin_transport_record()
        self._opened = True
        self._t0 = time.perf_counter()

    def __enter__(self) -> MeteredCall:
        return self.open()

    def _journal(self, op: str) -> None:
        write = getattr(self.session, "journal_usage", None)
        if callable(write) and self.row is not None:
            write(op, self.row)

    def _drop(self, reason: str) -> None:
        """The call cost nothing: it never went out, or every response refused it."""
        usage = getattr(self.session, "llm_usage", None)
        if isinstance(usage, list):
            for i, r in enumerate(usage):
                if r is self.row:
                    del usage[i]
                    break
        if self.row is not None:
            self.row["dropped"] = reason
            self._journal("drop")
        self.row = None

    def _end_transport(self) -> None:
        if self._transport_token is not None:
            from . import model_gateway as _mg
            _mg.end_transport_record(self._transport_token)
            self._transport_token = None

    def settle(self, usage: dict[str, Any] | None) -> dict[str, Any]:
        """Record the call's real figure; returns its row (the same dict the provisional row was)."""
        ms = self._elapsed_ms()
        usage = dict(usage or {}) if isinstance(usage, dict) or usage is None else {}
        try:
            if not _usage_is_sane(usage):
                raise ValueError("token counters are not finite non-negative numbers")
            if (not self.own_compute and self.bound is not None
                    and not any(usage.get(k) is not None for k in ("input_tokens",
                                                                    "output_tokens"))):
                # A priced provider answered without saying what it used: not $0.
                raise LookupError("the provider reported no token counters")
            real = self._stamp(usage_entry(self.provider, self.model, usage, self.step,
                                           duration_ms=ms, role=self.role, phase=self.phase,
                                           own_compute=self.own_compute))
        except Exception as exc:  # noqa: BLE001 - a call that happened is never left unrecorded
            log.warning("usage row could not be built (%s); the call is recorded at its bound",
                        type(exc).__name__)
            real = self._bound_row(COST_FALLBACK, duration_ms=ms)
            real["usage_error"] = type(exc).__name__
        # Attempts before the one that answered may have been billed too (a read timeout, then a
        # retry that succeeded): each is counted at the bound, on top of the real figure.
        billed = _billed(self._transport)
        if billed is not None:
            real["attempts"] = int((self._transport or {}).get("attempts", 0))
            real["billed_attempts"] = max(billed, 1)
            extra = max(0, billed - 1)
            if extra and self.bound is not None and real.get("estimated_cost_usd") is not None:
                real["estimated_cost_usd"] = round(real["estimated_cost_usd"]
                                                   + extra * self.bound, 8)
        if self.row is not None:
            self.row.clear()
            self.row.update(real)
        else:
            self.row = real
            self.session.add_llm_usage(real)
        self._settled = True
        self._journal("settle")
        return self.row

    def __exit__(self, exc_type, exc, tb) -> bool:
        try:
            if exc_type is not None and not self._settled and self.row is not None:
                self._account_failure(exc_type, exc)
        finally:
            self._end_transport()
            self._unbind()
        return False

    def _account_failure(self, exc_type, exc) -> None:
        """A call that raised. What it cost depends on what reached the provider:

        - refused by the gateway (`EgressDenied`, `EgressMismatch`) before a byte went out: nothing;
        - requests went out (`attempt_hook` saw them): one bound per attempt the provider may
          bill (`model_gateway.billed_attempts`): every 2xx, and every attempt that connected and
          got no response (a read timeout, a cancellation in flight: it may have been generated).
          A connection refused, a DNS failure, a 4xx, a 429 or a 5xx is not; if no attempt is,
          the row is dropped;
        - the client does not report its transport (no `attempt_hook`): the bound, as before."""
        from . import model_gateway as _mg

        if issubclass(exc_type, _mg.EgressDenied):
            self._drop("refused before sending")
            return
        rec = self._transport or {}
        attempts = int(rec.get("attempts", 0))
        self.row["duration_ms"] = self._elapsed_ms()
        self.row["ended_by"] = exc_type.__name__
        if attempts > 0:
            billed = _billed(rec) or 0
            if billed == 0:
                self._drop("not billed: no request was answered with a 2xx")
                return
            self.row["attempts"] = attempts
            self.row["billed_attempts"] = billed
            if self.bound is not None:
                self.row["estimated_cost_usd"] = round(self.bound * billed, 8)
        else:
            self.row["transport"] = "unobserved"
        self._journal("settle")


class MeteredLLM:
    """A model client whose `complete` and `complete_json` go through `MeteredCall`, for call sites
    outside the agent loop. Everything else is the wrapped client's. `last_row` is the usage row of
    the last call."""

    def __init__(self, llm, session, *, provider: str, model: str, purpose: str, cfg=None):
        self._llm = llm
        self._session = session
        self._provider = provider
        self._model = model
        self._purpose = purpose
        self._cfg = cfg
        self.last_row: dict[str, Any] | None = None

    def _meter(self, payload: Any) -> MeteredCall:
        return MeteredCall(self._session, llm=self._llm, provider=self._provider,
                           model=self._model, payload=payload, purpose=self._purpose,
                           cfg=self._cfg)

    async def complete(self, system: str, history, extra_user: str) -> str:
        from . import model_gateway as _mg
        # The project's session is bound for the whole call, the price lookup included: the
        # gateway decides it under the project's operating profile (ADR 0009, D3).
        with _mg.session_scope(self._session):
            meter = self._meter([system, history, extra_user])
            await meter.prepare()
            with meter:
                text = await self._llm.complete(system, history, extra_user)
                self.last_row = meter.settle(getattr(self._llm, "last_usage", None) or {})
        return text

    async def complete_json(self, system: str, extra_user: str) -> dict[str, Any]:
        from . import model_gateway as _mg
        with _mg.session_scope(self._session):
            meter = self._meter([system, extra_user])
            await meter.prepare()
            with meter:
                out = await self._llm.complete_json(system, extra_user)
                self.last_row = meter.settle(getattr(self._llm, "last_usage", None) or {})
        return out

    def __getattr__(self, name: str) -> Any:
        # A model call through the wrapped client would be neither metered nor bound to the
        # project: only `complete` and `complete_json` are offered.
        if name == "run" or name.startswith("complete"):
            raise AttributeError(f"MeteredLLM does not offer {name}: only complete and "
                                 "complete_json, which are metered")
        return getattr(self._llm, name)


def totals(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Token, cost and time totals over usage rows.

    `estimated_cost_usd` is None when no row carries a price. `local_calls` ran on local compute
    (no per-token cost); `unpriced_calls` went somewhere ReTrace cannot price, so a non-zero count
    means the cost total is partial (a cost that is not a finite, non-negative number counts as
    unpriced). `provisional_calls` were counted at their bound because they failed, were
    cancelled or are still running (`MeteredCall`). `model_ms` is time spent waiting for the
    model, `tool_ms` time spent running the tools it asked for, `wall_ms` the agent steps end to
    end (a lead's step
    excludes the steps of the role it delegated to, so nothing is counted twice). `timed_calls`
    says how many rows carry a duration: rows written before timing existed, or outside the agent
    loop, do not. `models` names who answered: each provider and model the rows record, with its
    calls, in the order first seen (`model_label` says them in words)."""
    entries = entries or []
    input_tokens = output_tokens = cache_write = cache_read = 0
    cost = 0.0
    has_cost = False
    local_calls = unpriced_calls = timed_calls = provisional_calls = 0
    model_ms = tool_ms = wall_ms = 0
    models: dict[tuple[str, str], int] = {}
    for e in entries:
        who = (_name(e.get("provider")), _name(e.get("model")))
        models[who] = models.get(who, 0) + 1
        c = _cost(e.get("estimated_cost_usd"))
        if c is None:
            if e.get("cost_note") == COST_LOCAL_COMPUTE:
                local_calls += 1
            else:
                unpriced_calls += 1
        else:
            has_cost = True
            cost += c
        if e.get("provisional"):
            provisional_calls += 1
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
    return {
        "calls": len(entries),
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cache_creation_input_tokens": cache_write,
        "cache_read_input_tokens": cache_read,
        "estimated_cost_usd": round(cost, 6) if has_cost else None,
        "local_calls": local_calls,
        "unpriced_calls": unpriced_calls,
        "provisional_calls": provisional_calls,
        "timed_calls": timed_calls,
        "model_ms": model_ms,
        "tool_ms": tool_ms,
        "wall_ms": wall_ms,
        "models": [{"provider": p, "model": m, "calls": n} for (p, m), n in models.items()],
    }


#: A provider or model id as a usage row may carry it: printable, one line, bounded. These are
#: configuration values (never target text), but a row read back from disk is not trusted.
_NAME_DROP = re.compile(r"[^A-Za-z0-9_.:/@+-]")


def _name(value: Any) -> str:
    return _NAME_DROP.sub("", str(value or ""))[:120]


#: How a provider is named wherever ReTrace says who answered (report, export; the SPA has the
#: same table). Only these: an unknown provider is said to be one, never another's name.
PROVIDER_LABELS = {"anthropic": "Anthropic", "openrouter": "OpenRouter", "local": "local",
                   "none": "none"}


def model_label(provider: Any, model: Any) -> str:
    """"OpenRouter · anthropic/claude-sonnet-4.5", "local · qwen2.5-coder:14b", "none": the
    provider a usage row recorded, then its model. Nothing recorded reads "not recorded"."""
    p, m = _name(provider), _name(model)
    if p == "none":
        return "none"
    label = PROVIDER_LABELS.get(p, f"unknown provider {p}" if p else "provider not recorded")
    return f"{label} · {m}" if m else label


def models_text(models: list[dict[str, Any]] | None) -> str:
    """The `models` of a `totals` in words: one model alone, else each with its calls."""
    models = [m for m in models or [] if isinstance(m, dict)]
    if not models:
        return "not recorded"
    if len(models) == 1:
        return model_label(models[0].get("provider"), models[0].get("model"))
    return "; ".join(f"{model_label(m.get('provider'), m.get('model'))} "
                     f"({_num(m.get('calls'))} call{'' if _num(m.get('calls')) == 1 else 's'})"
                     for m in models)


def cost_text(t: dict[str, Any]) -> str:
    """A `totals` cost in words. A call with no price is counted and said, never added as 0: "USD
    0.0123 (estimated; 2 calls with no recorded price not included)", "not priced (3 calls on
    the analyst's own compute)"."""
    cost = _cost(t.get("estimated_cost_usd"))
    unpriced = []
    if _num(t.get("local_calls")):
        n = _num(t["local_calls"])
        unpriced.append(f"{n} call{'' if n == 1 else 's'} on the analyst's own compute")
    if _num(t.get("unpriced_calls")):
        n = _num(t["unpriced_calls"])
        unpriced.append(f"{n} call{'' if n == 1 else 's'} with no recorded price")
    if cost is None:
        return "not priced" + (f" ({'; '.join(unpriced)})" if unpriced else "")
    return (f"USD {cost:.4f} (estimated"
            + (f"; {'; '.join(unpriced)} not included" if unpriced else "") + ")")


def _grouped(entries: list[dict[str, Any]], label) -> dict[str, dict[str, Any]]:
    groups: dict[str, list] = {}
    for e in entries:
        groups.setdefault(label(e), []).append(e)
    return {name: totals(rows) for name, rows in groups.items()}


def summarize(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate usage rows: the totals (`totals`), then the same totals by who made the call
    (`by_role`: a team role, `lead`, `single`, or the row's `purpose` for a call made outside the
    agent loop) and by workflow phase key (`by_phase`). `latest` is the provider and model of the
    newest row (the SPA's cost badge names it), None when there is no row."""
    entries = entries or []
    out = totals(entries)
    last = entries[-1] if entries and isinstance(entries[-1], dict) else None
    out["latest"] = ({"provider": _name(last.get("provider")), "model": _name(last.get("model"))}
                     if last else None)
    out["by_role"] = _grouped(entries, lambda e: str(e.get("role") or e.get("purpose") or "other"))
    out["by_phase"] = _grouped(entries, lambda e: str(e.get("phase") or "unknown"))
    return out
