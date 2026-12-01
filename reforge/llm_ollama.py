"""Ollama's native chat API for the local provider, and the check that its context is the one set.

**Why this exists (W2-15).** `local_num_ctx` used to travel as `extra_body.options.num_ctx` on
Ollama's OpenAI-compatible `/v1/chat/completions`. That endpoint builds its options from the
OpenAI fields only (temperature, top_p, max_tokens, ...) and drops `options`, so the model ran at
the server's default context: 4,096 tokens on a 16 GB Mac (Ollama picks it from VRAM), while a
local step averages ~4,500 tokens. Ollama's log showed every request at `n_ctx_slot = 4096` and
`truncated = 1`. A preload through `/api/generate` with `num_ctx` does not help either: the next
`/v1` request carries the default context, the scheduler sees different runner options and reloads
the model at the default.

So when the local endpoint is Ollama, LocalLLM talks to `/api/chat`, which takes `options.num_ctx`
per request and is what `/v1` is translated into inside Ollama anyway (same tools, same thinking
default, same token counts). Other OpenAI-compatible servers (llama.cpp, LM Studio, vLLM) keep the
`/v1` path unchanged.

**Detection** is one `GET <root>/api/version` per provider instance (`<root>` is `local_base_url`
without its `/v1`). **Verification**: after the first call per model, `GET <root>/api/ps` gives the
context Ollama actually serves; when it is lower than `local_num_ctx` the analyst is told, once in
the log and for as long as it holds in `/api/status` (the existing banner), with the remedy.

Every request here, probes included, passes the model gateway like a chat call: classified by the
endpoint (loopback / declared lab host / remote), recorded in the egress ledger, refused where the
profile refuses the endpoint, and sent by `model_gateway.http_client` (no proxy, no redirect,
`attempt_hook` on every attempt). A probe carries no project data: it is declared metadata.
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from . import config

log = logging.getLogger("reforge.llm")

OLLAMA = "ollama"
OPENAI = "openai"

#: Purpose recorded in the egress ledger for the requests that carry no project data.
PROBE_PURPOSE = "server_probe"

#: How long a probe may take. They are cheap on a server that is up; a slow one is not Ollama
#: answering, and the chat call that follows has its own (long) ceiling.
_PROBE_TIMEOUT_S = 10.0
#: First backoff of the chat call's own retries (doubled each time, capped at 8 s, as the OpenAI
#: SDK does on `/v1`).
_RETRY_BASE_S = 0.5
#: While the served context is unknown or too small, look again at most this often: the analyst
#: may restart Ollama with the remedy, and the warning should go away without restarting ReTrace.
_RECHECK_S = 120.0
_RETRY_STATUS = frozenset({408, 409, 429})


class OllamaError(RuntimeError):
    """A non-2xx answer from Ollama's native API, with the server's own error text."""

    def __init__(self, status: int, message: str):
        super().__init__(f"HTTP {status}: {message}" if status else message)
        self.status = status


class NotFoundError(OllamaError):
    """404 from `/api/chat`: the model is not pulled. Named as the OpenAI SDK names it, so
    `llm.explain_error` gives the same advice on both paths."""


# --------------------------------------------------------------------------- where and how
def native_root(base_url: str) -> str:
    """`http://127.0.0.1:11434/v1` -> `http://127.0.0.1:11434`. A URL without `/v1` is used as is
    (Ollama behind a reverse proxy at a prefix keeps the prefix)."""
    url = str(base_url or "").rstrip("/")
    return url[:-3] if url.endswith("/v1") else url


def _base_url(provider) -> str:
    return getattr(provider, "_base_url", None) or config.LOCAL_BASE_URL


def _headers() -> Dict[str, str]:
    key = getattr(config, "LOCAL_API_KEY", "") or ""
    return {"Authorization": f"Bearer {key}"} if key else {}


def _client(timeout: float):
    """A fresh client per request: it is bound to the running event loop, and a request to a
    loopback server costs a connect. Built by the gateway: no proxy, no redirect, attempt_hook."""
    from . import model_gateway
    return model_gateway.http_client(timeout=timeout, trust_env=False)


def _may_probe(provider) -> bool:
    """Whether the gateway would let a probe go to this endpoint, decided without recording it.

    A probe the profile refuses is not attempted and not recorded: the chat call right after it
    meets the same refusal and records it, once, with the payload it was about.
    """
    from . import model_gateway
    decision = model_gateway.evaluate("", provider="local", model=getattr(provider, "_model", ""),
                                      purpose=PROBE_PURPOSE, cfg=config,
                                      declared=model_gateway.DataClass.METADATA,
                                      endpoint=provider._endpoint())
    return decision.allowed


async def _probe(provider, method: str, path: str,
                 body: Optional[Dict[str, Any]] = None) -> Tuple[int, Any]:
    """One gated request without project data. Returns (status, parsed JSON or None).

    Raises on transport failure (the caller decides what that means) and EgressDenied when the
    gateway refuses at send time. Never retried: a probe is advisory.
    """
    from . import model_gateway

    model_gateway.guard("", provider="local", model=getattr(provider, "_model", ""),
                        purpose=PROBE_PURPOSE, cfg=config,
                        declared=model_gateway.DataClass.METADATA,
                        endpoint=provider._endpoint())
    url = native_root(_base_url(provider)) + path
    timeout = min(float(getattr(config, "LOCAL_TIMEOUT_S", 600) or 600), _PROBE_TIMEOUT_S)
    try:
        async with _client(timeout) as client:
            resp = await client.request(method, url, json=body, headers=_headers())
            try:
                data = resp.json() if resp.content else None
            except ValueError:
                data = None
            return resp.status_code, data
    finally:
        model_gateway.end_send()


async def server_kind(provider) -> str:
    """OLLAMA or OPENAI for this provider instance, detected once.

    An instance that was not built by `LocalLLM.__init__` (no `_server` attribute) is OPENAI:
    detection is armed by the constructor, together with the client it would use.
    A server that cannot be reached is not decided: the call goes to `/v1` this time, fails there
    with the usual "not reachable" advice, and the next call asks again.
    """
    kind = getattr(provider, "_server", OPENAI)
    if kind in (OLLAMA, OPENAI):
        return kind
    if not _may_probe(provider):
        return OPENAI
    from .model_gateway import EgressDenied
    try:
        status, data = await _probe(provider, "GET", "/api/version")
    except EgressDenied:
        return OPENAI
    except Exception as exc:  # noqa: BLE001 - transport failure: undecided, not "not Ollama"
        log.debug("local server detection failed: %s", exc)
        return OPENAI
    version = data.get("version") if isinstance(data, dict) else None
    kind = OLLAMA if status == 200 and isinstance(version, str) and version else OPENAI
    provider._server = kind
    provider._server_version = version if kind == OLLAMA else ""
    if kind == OLLAMA:
        log.info("local model server is Ollama %s: using its native chat API so local_num_ctx "
                 "applies", version)
    return kind


# --------------------------------------------------------------------------- the request
def _text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, dict):
                parts.append(str(block.get("text") or block.get("content") or ""))
            else:
                parts.append(str(block))
        return "\n".join(p for p in parts if p)
    return "" if content is None else str(content)


def to_native_messages(msgs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """OpenAI-shaped messages (as `LocalLLM._to_messages` builds them, after the gateway) in
    `/api/chat`'s shape: arguments as objects, a tool reply naming its tool, as Ollama's own `/v1`
    translation does (`nameFromToolCallID`)."""
    names: Dict[str, str] = {}
    out: List[Dict[str, Any]] = []
    for m in msgs or []:
        role = m.get("role")
        if role == "assistant":
            msg: Dict[str, Any] = {"role": "assistant", "content": _text(m.get("content"))}
            calls = []
            for tc in m.get("tool_calls") or []:
                fn = (tc or {}).get("function") or {}
                raw = fn.get("arguments")
                try:
                    args = json.loads(raw) if isinstance(raw, str) else (raw or {})
                except ValueError:
                    args = {}
                if not isinstance(args, dict):
                    args = {}
                name = str(fn.get("name") or "")
                if tc.get("id"):
                    names[str(tc["id"])] = name
                call: Dict[str, Any] = {"function": {"name": name, "arguments": args}}
                if tc.get("id"):
                    call["id"] = tc["id"]
                calls.append(call)
            if calls:
                msg["tool_calls"] = calls
            out.append(msg)
        elif role == "tool":
            call_id = str(m.get("tool_call_id") or "")
            msg = {"role": "tool", "content": _text(m.get("content"))}
            if call_id:
                msg["tool_call_id"] = call_id
                if names.get(call_id):
                    msg["tool_name"] = names[call_id]
            out.append(msg)
        else:
            out.append({"role": role, "content": _text(m.get("content"))})
    return out


def request_body(model: str, msgs: List[Dict[str, Any]], tools: Optional[List[Dict]] = None,
                 *, stream: bool = False, json_format: bool = False) -> Dict[str, Any]:
    """The `/api/chat` body: the same settings `/v1` was given, with the context Ollama honours."""
    options: Dict[str, Any] = {}
    ctx = int(getattr(config, "LOCAL_NUM_CTX", 0) or 0)
    if ctx:
        options["num_ctx"] = ctx
    t = getattr(config, "LOCAL_TEMPERATURE", None)
    if t is not None:
        options["temperature"] = t
    body: Dict[str, Any] = {"model": model, "messages": to_native_messages(msgs),
                            "stream": bool(stream)}
    if tools:
        body["tools"] = tools
    if options:
        body["options"] = options
    ka = getattr(config, "LOCAL_KEEP_ALIVE", None)
    if ka:
        body["keep_alive"] = ka
    if json_format:
        body["format"] = "json"
    return body


def _usage(data: Dict[str, Any]) -> Dict[str, Any]:
    """Ollama's counts under the names `/v1` reports them (Ollama's own translation)."""
    prompt, completion = data.get("prompt_eval_count"), data.get("eval_count")
    if not isinstance(prompt, int) and not isinstance(completion, int):
        return {}
    prompt = prompt if isinstance(prompt, int) else 0
    completion = completion if isinstance(completion, int) else 0
    return {"prompt_tokens": prompt, "completion_tokens": completion,
            "total_tokens": prompt + completion}


def _calls(raw_calls: Any) -> List[Tuple[str, str, Dict[str, Any]]]:
    out = []
    for tc in raw_calls or []:
        fn = (tc or {}).get("function") or {}
        args = fn.get("arguments")
        if isinstance(args, str):
            try:
                args = json.loads(args or "{}")
            except ValueError:
                args = {}
        if not isinstance(args, dict):
            args = {}
        out.append((str(tc.get("id") or ("call_" + uuid.uuid4().hex[:8])),
                    str(fn.get("name") or ""), args))
    return out


def _error_of(status: int, body: bytes) -> OllamaError:
    try:
        message = str((json.loads(body.decode("utf-8", "replace")) or {}).get("error") or "")
    except (ValueError, AttributeError):
        message = ""
    message = message or body.decode("utf-8", "replace")[:300] or "no detail"
    return (NotFoundError if status == 404 else OllamaError)(status, message)


async def _send(client, url: str, body: Dict[str, Any], stream: bool):
    """POST with the retries the OpenAI SDK makes on `/v1` (`llm_max_retries`): connection
    errors, timeouts, 408/409/429 and 5xx. Each attempt passes `attempt_hook`, which records it.
    Returns an open response (the caller closes it)."""
    import httpx

    retries = max(0, int(getattr(config, "LLM_MAX_RETRIES", 2) or 0))
    attempt = 0
    while True:
        try:
            request = client.build_request("POST", url, json=body, headers=_headers())
            resp = await client.send(request, stream=stream)
        except (httpx.TransportError,) as exc:
            if attempt >= retries:
                raise
            log.debug("local model request failed (%s); retrying", type(exc).__name__)
        else:
            if resp.status_code < 400:
                return resp
            if attempt >= retries or not (resp.status_code in _RETRY_STATUS
                                          or resp.status_code >= 500):
                content = await resp.aread()
                await resp.aclose()
                raise _error_of(resp.status_code, content)
            await resp.aclose()
        await asyncio.sleep(min(_RETRY_BASE_S * (2 ** attempt), 8.0))
        attempt += 1


async def chat(provider, msgs: List[Dict[str, Any]], tools: Optional[List[Dict]] = None, *,
               stream: bool = False, json_format: bool = False, on_delta=None
               ) -> Tuple[str, List[Tuple[str, str, Dict[str, Any]]], Dict[str, Any]]:
    """One `/api/chat` call on messages that already passed the gateway (`LocalLLM._guarded`).

    Returns (text, [(id, name, arguments)], usage). Streaming emits each content delta through
    `on_delta`; Ollama sends each tool call whole, in one chunk.
    """
    url = native_root(_base_url(provider)) + "/api/chat"
    body = request_body(getattr(provider, "_model", ""), msgs, tools, stream=stream,
                        json_format=json_format)
    timeout = float(getattr(config, "LOCAL_TIMEOUT_S", 600) or 600)
    async with _client(timeout) as client:
        resp = await _send(client, url, body, stream)
        try:
            if not stream:
                data = json.loads((await resp.aread()).decode("utf-8", "replace") or "{}")
                if isinstance(data, dict) and data.get("error"):
                    raise OllamaError(resp.status_code, str(data["error"]))
                msg = (data or {}).get("message") or {}
                return _text(msg.get("content")), _calls(msg.get("tool_calls")), _usage(data)
            parts: List[str] = []
            raw_calls: List[Dict[str, Any]] = []
            usage: Dict[str, Any] = {}
            async for line in resp.aiter_lines():
                if not line.strip():
                    continue
                try:
                    chunk = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(chunk, dict):
                    continue
                if chunk.get("error"):
                    raise OllamaError(resp.status_code, str(chunk["error"]))
                msg = chunk.get("message") or {}
                piece = msg.get("content")
                if isinstance(piece, str) and piece:
                    parts.append(piece)
                    if on_delta is not None:
                        await on_delta(piece)
                raw_calls.extend(msg.get("tool_calls") or [])
                if chunk.get("done"):
                    usage = _usage(chunk)
            return "".join(parts), _calls(raw_calls), usage
        finally:
            await resp.aclose()


# --------------------------------------------------------------------------- the served context
#: (base_url, model, configured num_ctx) -> what the last check found. Module-level so the status
#: endpoint can read it; keyed by the configured value, so changing `local_num_ctx` or the model
#: starts from a clean slate.
_CHECKS: Dict[Tuple[str, str, int], Dict[str, Any]] = {}
_WARNED: set = set()


def _key(base_url: str, model: str, configured: int) -> Tuple[str, str, int]:
    return (str(base_url or ""), str(model or ""), int(configured or 0))


def _served_context(ps: Any, model: str) -> Optional[int]:
    """`context_length` of `model` in an `/api/ps` answer; None when absent (not loaded, or an
    Ollama too old to report it)."""
    if not isinstance(ps, dict):
        return None
    wanted = {model} | ({model + ":latest"} if ":" not in model else set())
    for entry in ps.get("models") or []:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("name") or "") in wanted or str(entry.get("model") or "") in wanted:
            value = entry.get("context_length")
            return int(value) if isinstance(value, int) and value > 0 else None
    return None


def _trained_context(show: Any) -> Optional[int]:
    """The model's own maximum, `<arch>.context_length` in `/api/show`'s model_info."""
    info = show.get("model_info") if isinstance(show, dict) else None
    if not isinstance(info, dict):
        return None
    for name, value in info.items():
        if str(name).endswith(".context_length") and isinstance(value, int) and value > 0:
            return value
    return None


def shortfall_message(model: str, served: int, configured: int,
                      trained: Optional[int] = None) -> str:
    """What the analyst reads when Ollama serves less context than `local_num_ctx`."""
    if trained and served >= trained:
        return (f"Ollama serves {model} with a {served}-token context, below local_num_ctx "
                f"({configured}), because {served} is the most this model supports. Set "
                f"local_num_ctx to {served} or choose a model with a longer context.")
    return (f"Ollama serves {model} with a {served}-token context, but local_num_ctx is "
            f"{configured}: longer prompts are truncated and the model loses the start of the "
            f"investigation. Restart Ollama with OLLAMA_CONTEXT_LENGTH={configured} "
            f"(`OLLAMA_CONTEXT_LENGTH={configured} ollama serve`; for the macOS app, "
            f"`launchctl setenv OLLAMA_CONTEXT_LENGTH {configured}` and quit and reopen Ollama), "
            f"or lower local_num_ctx to {served}.")


def openai_only_message(configured: int) -> str:
    """Ollama answering on `/v1` while its native API is out of reach (a proxy exposing `/v1`
    only): `local_num_ctx` cannot be applied from here and the served context cannot be read."""
    return (f"The local server is Ollama reached through its OpenAI-compatible endpoint only, "
            f"which ignores local_num_ctx ({configured}): the model runs at the server's default "
            f"context (4096 tokens on most laptops) and longer prompts are truncated. Start Ollama "
            f"with OLLAMA_CONTEXT_LENGTH={configured} (`OLLAMA_CONTEXT_LENGTH={configured} ollama "
            f"serve`), or make its /api endpoints reachable at the same address.")


def _warn(key, message: str) -> None:
    """Log once per (setting, message): every call of a run would otherwise repeat it."""
    if (key, message) not in _WARNED:
        _WARNED.add((key, message))
        log.warning("local model context: %s", message)


async def verify_context(provider) -> None:
    """After a native call: compare the context Ollama serves with `local_num_ctx`. Never raises.

    Checked on the first call per model; looked at again (at most every `_RECHECK_S`) only while
    the answer is unknown or short, so a fixed server clears the warning.
    """
    try:
        configured = int(getattr(config, "LOCAL_NUM_CTX", 0) or 0)
        model = str(getattr(provider, "_model", "") or "")
        if not configured or not model:
            return
        key = _key(_base_url(provider), model, configured)
        state = _CHECKS.get(key)
        now = time.monotonic()
        # A "/v1 only" note from an earlier call does not hold now that the native API answered.
        if state and state.get("server") == OLLAMA and (
                state.get("final") or now - float(state.get("at", 0.0)) < _RECHECK_S):
            return
        if not _may_probe(provider):
            return
        status, ps = await _probe(provider, "GET", "/api/ps")
        state = {"at": now, "configured": configured, "served": None, "message": "",
                 "final": False, "server": OLLAMA,
                 "version": getattr(provider, "_server_version", "")}
        if status == 200 and isinstance(ps, dict) and ps.get("models") and not any(
                isinstance(e, dict) and "context_length" in e for e in ps["models"]):
            state["final"] = True        # an Ollama that does not report it: nothing to compare
            log.info("local model context: this Ollama does not report context_length in /api/ps;"
                     " the served context cannot be verified")
        served = _served_context(ps, model) if status == 200 else None
        if served is not None:
            state["served"] = served
            if served >= configured:
                state["final"] = True
            else:
                trained = None
                try:
                    s_status, show = await _probe(provider, "POST", "/api/show", {"model": model})
                    trained = _trained_context(show) if s_status == 200 else None
                except Exception as exc:  # noqa: BLE001 - the remedy falls back to the generic one
                    log.debug("model details unavailable: %s", exc)
                state["message"] = shortfall_message(model, served, configured, trained)
                _warn(key, state["message"])
        _CHECKS[key] = state
    except Exception as exc:  # noqa: BLE001 - a check must never take a turn down
        log.debug("local model context check failed: %s", exc)


def note_openai_endpoint(provider, response: Any) -> None:
    """On the `/v1` path: Ollama marks its answers `system_fingerprint: "fp_ollama"`. Seeing it
    there means the native API was not reachable, so `local_num_ctx` did not apply."""
    try:
        if getattr(response, "system_fingerprint", None) != "fp_ollama":
            return
        if getattr(provider, "_server", OPENAI) != OPENAI:
            return                       # not decided yet: the next call asks the native API
        configured = int(getattr(config, "LOCAL_NUM_CTX", 0) or 0)
        model = str(getattr(provider, "_model", "") or "")
        if not configured:
            return
        key = _key(_base_url(provider), model, configured)
        if _CHECKS.get(key, {}).get("server") == OPENAI:
            return
        message = openai_only_message(configured)
        _CHECKS[key] = {"at": time.monotonic(), "configured": configured, "served": None,
                        "message": message, "final": True, "server": OPENAI, "version": ""}
        _warn(key, message)
    except Exception as exc:  # noqa: BLE001
        log.debug("could not note the endpoint: %s", exc)


def context_status() -> Dict[str, Any]:
    """For `/api/status`: the configured context, what Ollama serves (when known) and the warning
    to show, for the provider as configured now. Empty when it does not apply."""
    if getattr(config, "LLM_PROVIDER", "") != "local":
        return {}
    configured = int(getattr(config, "LOCAL_NUM_CTX", 0) or 0)
    state = _CHECKS.get(_key(config.LOCAL_BASE_URL, config.LOCAL_MODEL, configured))
    if not state:
        return {"configured": configured, "served": None, "verified": False, "warning": ""}
    return {"configured": configured, "served": state.get("served"),
            "verified": state.get("served") is not None,
            "server": state.get("server", ""), "warning": state.get("message", "")}


def context_warning() -> str:
    """The sentence the banner shows, or ""."""
    return context_status().get("warning", "") or ""


def reset() -> None:
    _CHECKS.clear()
    _WARNED.clear()
