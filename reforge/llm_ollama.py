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
`attempt_hook` on every attempt). A probe carries no project data: it is declared metadata, and
it is not part of the metered model call around it (`model_gateway.unmetered`).

**The server is not trusted.** Whatever answers on the configured port may be something else, or
hostile: every answer is read with a size cap, parsed defensively (deep nesting, wrong shapes) and
checked for type before use; a probe has a total deadline; nothing it says reaches a log unquoted.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import time
import uuid
from typing import Any, AsyncIterator, Dict, List, Optional, Tuple

from . import config

log = logging.getLogger("reforge.llm")

OLLAMA = "ollama"
OPENAI = "openai"

#: Purpose recorded in the egress ledger for the requests that carry no project data.
PROBE_PURPOSE = "server_probe"

#: Total deadline of the detection probe. Cheap on a server that is up; a server slower than this
#: is not answering like Ollama, and the chat call that follows has its own (long) ceiling.
_PROBE_TIMEOUT_S = 10.0
#: Total deadline of the context check after a call. It runs after the reply is complete, so it
#: must not hold the turn: on loopback `/api/ps` answers in milliseconds.
_VERIFY_DEADLINE_S = 2.0
#: A server whose detection was not conclusive (down, 5xx, timeout) is asked again after this.
_UNDECIDED_RETRY_S = 60.0
#: First backoff of the chat call's own retries (doubled each time, capped at 8 s, as the OpenAI
#: SDK does on `/v1`).
_RETRY_BASE_S = 0.5
#: While the served context is unknown or too small, look again at most this often: the analyst
#: may restart Ollama with the remedy, and the warning should go away without restarting ReTrace.
_RECHECK_S = 120.0
_RETRY_STATUS = frozenset({408, 409, 429})

#: Size caps on what the server sends back.
_PROBE_MAX_BYTES = 64 * 1024
_LINE_MAX_BYTES = 1024 * 1024
_MAX_RESPONSE_BYTES = 16 * 1024 * 1024
_ERROR_TEXT_MAX = 300
#: A token counter above this is not a count.
_MAX_TOKEN_COUNT = 100_000_000
_VERSION_RE = re.compile(r"^[0-9A-Za-z.+-]{1,32}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ]+")


class OllamaError(RuntimeError):
    """A failed answer from Ollama's native API, with the server's own error text (cleaned and
    capped). `status` is the HTTP status of a non-2xx answer, 0 for an error inside a 2xx one."""

    def __init__(self, status: int, message: str):
        message = _clean(message)
        super().__init__(f"HTTP {status}: {message}" if status else message)
        self.status = status


class NotFoundError(OllamaError):
    """404 from `/api/chat`: the model is not pulled. Named as the OpenAI SDK names it, so
    `llm.explain_error` gives the same advice on both paths."""


def _clean(text: Any, limit: int = _ERROR_TEXT_MAX) -> str:
    """Server-supplied text as it may appear in an error or a log: one line, capped."""
    return _CONTROL.sub(" ", str(text or ""))[:limit].strip()


# --------------------------------------------------------------------------- where and how
def native_root(base_url: str) -> str:
    """`http://127.0.0.1:11434/v1` -> `http://127.0.0.1:11434`. A URL without `/v1` is used as is
    (Ollama behind a reverse proxy at a prefix keeps the prefix)."""
    url = str(base_url or "").rstrip("/")
    return url[:-3] if url.endswith("/v1") else url


def _base_url(provider) -> str:
    return getattr(provider, "_base_url", None) or config.LOCAL_BASE_URL


def _headers() -> Dict[str, str]:
    """The `local_api_key` bearer, as the OpenAI SDK sends it on `/v1` - probes included, so it
    goes to the configured host only (no redirect is followed)."""
    key = getattr(config, "LOCAL_API_KEY", "") or ""
    return {"Authorization": f"Bearer {key}"} if key else {}


def _client(timeout: float):
    """A fresh client per request: it is bound to the running event loop, and a request to a
    loopback server costs a connect. Built by the gateway: no proxy, no redirect, attempt_hook."""
    from . import model_gateway
    return model_gateway.http_client(timeout=timeout, trust_env=False)


def _loads(raw: bytes) -> Tuple[bool, Any]:
    """(parsed, value). A body that is not JSON, or nests deeper than the parser can follow, is
    (False, None)."""
    try:
        return True, json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, RecursionError):
        return False, None


async def _read_capped(resp, cap: int, what: str) -> bytes:
    buf = bytearray()
    async for chunk in resp.aiter_bytes():
        buf += chunk
        if len(buf) > cap:
            raise OllamaError(0, f"{what} is larger than {cap} bytes")
    return bytes(buf)


async def _lines(resp) -> AsyncIterator[bytes]:
    """The NDJSON lines of a streamed reply: at most `_LINE_MAX_BYTES` each (a line that never
    ends is refused when it passes the cap, not buffered), `_MAX_RESPONSE_BYTES` in all."""
    buf = bytearray()
    total = 0
    async for chunk in resp.aiter_bytes():
        total += len(chunk)
        if total > _MAX_RESPONSE_BYTES:
            raise OllamaError(0, f"the streamed reply is larger than {_MAX_RESPONSE_BYTES} bytes")
        start = len(buf)
        buf += chunk
        while True:
            i = buf.find(b"\n", start)
            if i < 0:
                break
            line = bytes(buf[:i])
            del buf[:i + 1]
            start = 0
            if len(line) > _LINE_MAX_BYTES:
                raise OllamaError(0, f"a streamed line is longer than {_LINE_MAX_BYTES} bytes")
            yield line
        if len(buf) > _LINE_MAX_BYTES:
            raise OllamaError(0, f"a streamed line is longer than {_LINE_MAX_BYTES} bytes")
    if buf:
        yield bytes(buf)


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


async def _probe_once(provider, method: str, path: str,
                      body: Optional[Dict[str, Any]]) -> Tuple[int, Any]:
    from . import model_gateway

    model_gateway.guard("", provider="local", model=getattr(provider, "_model", ""),
                        purpose=PROBE_PURPOSE, cfg=config,
                        declared=model_gateway.DataClass.METADATA,
                        endpoint=provider._endpoint())
    url = native_root(_base_url(provider)) + path
    timeout = min(float(getattr(config, "LOCAL_TIMEOUT_S", 600) or 600), _PROBE_TIMEOUT_S)
    try:
        async with _client(timeout) as client:
            async with client.stream(method, url, json=body, headers=_headers()) as resp:
                raw = await _read_capped(resp, _PROBE_MAX_BYTES, "the probe answer")
                return resp.status_code, (_loads(raw)[1] if raw else None)
    finally:
        model_gateway.end_send()


async def _probe(provider, method: str, path: str, body: Optional[Dict[str, Any]] = None, *,
                 deadline: Optional[float] = None) -> Tuple[int, Any]:
    """One gated request without project data. Returns (status, parsed JSON or None).

    `deadline` bounds the whole request (connect, every read), not each read. Outside the metered
    call around it. Raises on transport failure, on an oversized answer and at the deadline (the
    caller decides what that means), and EgressDenied when the gateway refuses at send time.
    Never retried: a probe is advisory.
    """
    from . import model_gateway
    with model_gateway.unmetered():
        return await asyncio.wait_for(_probe_once(provider, method, path, body),
                                      _PROBE_TIMEOUT_S if deadline is None else deadline)


def _detected(status: int, data: Any) -> Tuple[Optional[str], str]:
    """(kind, version) from an `/api/version` answer; kind None when the answer is not conclusive.

    Ollama: a 2xx whose `version` is a plain version string. Not Ollama: 404 or 405 (no such
    route), or a 2xx with no `version` string. Anything else (a redirect, 401/403, 408, 409, 429,
    5xx, or a `version` that is not a version) decides nothing.
    """
    if 200 <= status < 300:
        version = data.get("version") if isinstance(data, dict) else None
        if not isinstance(version, str):
            return OPENAI, ""
        if _VERSION_RE.match(version):
            return OLLAMA, version
        log.info("local model server answered /api/version with %r; not treated as Ollama",
                 version[:40])
        return None, ""
    if status in (404, 405):
        return OPENAI, ""
    return None, ""


async def server_kind(provider) -> str:
    """OLLAMA or OPENAI for this provider instance, detected once.

    An instance that was not built by `LocalLLM.__init__` (no `_server` attribute) is OPENAI:
    detection is armed by the constructor, together with the client it would use.
    A server that gives no conclusive answer (down, timing out, 5xx) is not decided: the call goes
    to `/v1` this time (and fails there with the usual advice if the server is down), and the
    server is asked again after `_UNDECIDED_RETRY_S`.
    """
    kind = getattr(provider, "_server", OPENAI)
    if kind in (OLLAMA, OPENAI):
        return kind
    now = time.monotonic()
    if now < float(getattr(provider, "_server_retry_at", 0.0) or 0.0):
        return OPENAI
    if not _may_probe(provider):
        return OPENAI
    try:
        status, data = await _probe(provider, "GET", "/api/version")
        kind, version = _detected(status, data)
    except Exception as exc:  # noqa: BLE001 - transport, deadline, refusal: undecided
        log.debug("local server detection failed: %s", type(exc).__name__)
        kind, version = None, ""
    if kind is None:
        provider._server_retry_at = now + _UNDECIDED_RETRY_S
        return OPENAI
    provider._server = kind
    provider._server_version = version
    if kind == OLLAMA:
        log.info("local model server is Ollama %r: using its native chat API so local_num_ctx "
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
                except (ValueError, RecursionError):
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


def _count(value: Any) -> Optional[int]:
    """A token counter: a non-negative int (not a bool) below `_MAX_TOKEN_COUNT`, else None."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 0 <= value <= _MAX_TOKEN_COUNT else None


def _usage(data: Any) -> Dict[str, Any]:
    """Ollama's counts under the names `/v1` reports them (Ollama's own translation). Counters
    that are not counts are left out; with neither, no usage."""
    if not isinstance(data, dict):
        return {}
    prompt, completion = _count(data.get("prompt_eval_count")), _count(data.get("eval_count"))
    if prompt is None and completion is None:
        return {}
    prompt, completion = prompt or 0, completion or 0
    return {"prompt_tokens": prompt, "completion_tokens": completion,
            "total_tokens": prompt + completion}


def _calls(raw_calls: Any) -> List[Tuple[str, str, Dict[str, Any]]]:
    """Tool calls from a reply, each checked for shape; a call without a name is dropped."""
    out = []
    if not isinstance(raw_calls, list):
        return out
    for tc in raw_calls:
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function")
        if not isinstance(fn, dict) or not isinstance(fn.get("name"), str) or not fn["name"]:
            continue
        args = fn.get("arguments")
        if isinstance(args, str):
            try:
                args = json.loads(args or "{}")
            except (ValueError, RecursionError):
                args = {}
        if not isinstance(args, dict):
            args = {}
        call_id = tc.get("id")
        call_id = call_id if isinstance(call_id, str) and call_id else (
            "call_" + uuid.uuid4().hex[:8])
        out.append((call_id[:128], fn["name"], args))
    return out


def _error_of(status: int, body: bytes) -> OllamaError:
    ok, data = _loads(body)
    message = data.get("error") if ok and isinstance(data, dict) else None
    if not isinstance(message, str) or not message:
        message = body.decode("utf-8", "replace") or "no detail"
    return (NotFoundError if status == 404 else OllamaError)(status, message)


async def _send(client, url: str, body: Dict[str, Any]):
    """POST with the retries the OpenAI SDK makes on `/v1` (`llm_max_retries`): transport errors,
    timeouts, 408/409/429 and 5xx. Each attempt passes `attempt_hook`, which records it.
    Returns an open, streamed 2xx response (the caller closes it); anything else raises: a 3xx is
    not followed and not a reply."""
    import httpx

    retries = max(0, int(getattr(config, "LLM_MAX_RETRIES", 2) or 0))
    attempt = 0
    while True:
        try:
            request = client.build_request("POST", url, json=body, headers=_headers())
            resp = await client.send(request, stream=True)
        except httpx.TransportError as exc:
            if attempt >= retries:
                raise
            log.debug("local model request failed (%s); retrying", type(exc).__name__)
        else:
            if 200 <= resp.status_code < 300:
                return resp
            retry = resp.status_code in _RETRY_STATUS or resp.status_code >= 500
            if attempt >= retries or not retry:
                try:
                    content = await _read_capped(resp, _PROBE_MAX_BYTES, "the error answer")
                except OllamaError:
                    content = b""
                finally:
                    await resp.aclose()
                raise _error_of(resp.status_code, content)
            await resp.aclose()
        await asyncio.sleep(min(_RETRY_BASE_S * (2 ** attempt), 8.0))
        attempt += 1


def _message_of(data: Any) -> Dict[str, Any]:
    """The `message` of a non-streamed reply. A reply that is not an object, carries an `error`,
    or has no message object is an error, not an empty turn."""
    if not isinstance(data, dict):
        raise OllamaError(0, "the reply is not a JSON object")
    if data.get("error"):
        raise OllamaError(0, str(data["error"]))
    msg = data.get("message")
    if not isinstance(msg, dict):
        raise OllamaError(0, "the reply has no message")
    return msg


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
        resp = await _send(client, url, body)
        try:
            if not stream:
                ok, data = _loads(await _read_capped(resp, _MAX_RESPONSE_BYTES, "the reply"))
                if not ok:
                    raise OllamaError(0, "the reply is not JSON")
                msg = _message_of(data)
                return _text(msg.get("content")), _calls(msg.get("tool_calls")), _usage(data)
            parts: List[str] = []
            raw_calls: List[Dict[str, Any]] = []
            usage: Dict[str, Any] = {}
            async for line in _lines(resp):
                if not line.strip():
                    continue
                ok, chunk = _loads(line)
                if not ok or not isinstance(chunk, dict):
                    log.debug("skipped a streamed line that is not a JSON object (%d bytes)",
                              len(line))
                    continue
                if chunk.get("error"):
                    raise OllamaError(0, str(chunk["error"]))
                msg = chunk.get("message")
                if isinstance(msg, dict):
                    piece = msg.get("content")
                    if isinstance(piece, str) and piece:
                        parts.append(piece)
                        if on_delta is not None:
                            await on_delta(piece)
                    calls = msg.get("tool_calls")
                    if isinstance(calls, list):
                        raw_calls.extend(c for c in calls if isinstance(c, dict))
                if chunk.get("done") is True:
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
    if not isinstance(ps, dict) or not isinstance(ps.get("models"), list):
        return None
    wanted = {model} | ({model + ":latest"} if ":" not in model else set())
    for entry in ps["models"]:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("name") or "") in wanted or str(entry.get("model") or "") in wanted:
            return _count(entry.get("context_length")) or None
    return None


def _trained_context(show: Any) -> Optional[int]:
    """The model's own maximum, `<arch>.context_length` in `/api/show`'s model_info."""
    info = show.get("model_info") if isinstance(show, dict) else None
    if not isinstance(info, dict):
        return None
    for name, value in info.items():
        if str(name).endswith(".context_length") and _count(value):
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
            f"investigation. ReTrace asks for {configured} on every request, so this usually "
            f"means another client (the Ollama app, another tool) loaded the model at Ollama's "
            f"default. Restart Ollama with OLLAMA_CONTEXT_LENGTH={configured} so every client "
            f"gets it (`OLLAMA_CONTEXT_LENGTH={configured} ollama serve`; for the macOS app, "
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


async def _check(provider, key, configured: int, model: str, now: float) -> Dict[str, Any]:
    status, ps = await _probe(provider, "GET", "/api/ps", deadline=_VERIFY_DEADLINE_S)
    state = {"at": now, "configured": configured, "served": None, "message": "",
             "final": False, "server": OLLAMA,
             "version": getattr(provider, "_server_version", "")}
    models = ps.get("models") if status == 200 and isinstance(ps, dict) else None
    if isinstance(models, list) and models and not any(
            isinstance(e, dict) and "context_length" in e for e in models):
        state["final"] = True        # an Ollama that does not report it: nothing to compare
        log.info("local model context: this Ollama does not report context_length in /api/ps;"
                 " the served context cannot be verified")
    served = _served_context(ps, model) if status == 200 else None
    if served is None:
        return state
    state["served"] = served
    if served >= configured:
        state["final"] = True
        return state
    trained = None
    try:
        s_status, show = await _probe(provider, "POST", "/api/show", {"model": model},
                                      deadline=_VERIFY_DEADLINE_S)
        trained = _trained_context(show) if s_status == 200 else None
    except Exception as exc:  # noqa: BLE001 - the remedy falls back to the generic one
        log.debug("model details unavailable: %s", type(exc).__name__)
    state["message"] = shortfall_message(model, served, configured, trained)
    _warn(key, state["message"])
    return state


async def verify_context(provider) -> None:
    """After a native call: compare the context Ollama serves with `local_num_ctx`. Never raises.

    Checked on the first call per model; looked at again (at most every `_RECHECK_S`) only while
    the answer is unknown or short, so a fixed server clears the warning. Bounded by
    `_VERIFY_DEADLINE_S` in all and outside the metered call: it never holds a finished turn for
    long and is never counted as the model's work.
    """
    from . import model_gateway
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
        try:
            with model_gateway.unmetered():
                _CHECKS[key] = await asyncio.wait_for(
                    _check(provider, key, configured, model, now), _VERIFY_DEADLINE_S)
        except Exception as exc:  # noqa: BLE001 - transport, deadline: try again later
            log.debug("local model context check failed: %s", type(exc).__name__)
            previous = state if state and state.get("server") == OLLAMA else {}
            _CHECKS[key] = {"at": now, "configured": configured,
                            "served": previous.get("served"),
                            "message": previous.get("message", ""), "final": False,
                            "server": OLLAMA, "version": getattr(provider, "_server_version", "")}
    except Exception as exc:  # noqa: BLE001 - a check must never take a turn down
        log.debug("local model context check failed: %s", type(exc).__name__)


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
        log.debug("could not note the endpoint: %s", type(exc).__name__)


def _status_of(state: Optional[Dict[str, Any]], configured: int) -> Dict[str, Any]:
    if not state:
        return {"configured": configured, "served": None, "verified": False, "server": "",
                "warning": ""}
    return {"configured": configured, "served": state.get("served"),
            "verified": state.get("served") is not None,
            "server": state.get("server", ""), "warning": state.get("message", "")}


def provider_context(provider) -> Dict[str, Any]:
    """The context of one provider instance: configured, served (when known), whether verified,
    the server kind and the warning. For `LocalLLM.served_context()` (the W2-2 harness)."""
    configured = int(getattr(config, "LOCAL_NUM_CTX", 0) or 0)
    model = str(getattr(provider, "_model", "") or "")
    return _status_of(_CHECKS.get(_key(_base_url(provider), model, configured)), configured)


def context_status() -> Dict[str, Any]:
    """For `/api/status`: the same, for the provider as configured now. Empty when it does not
    apply."""
    if getattr(config, "LLM_PROVIDER", "") != "local":
        return {}
    configured = int(getattr(config, "LOCAL_NUM_CTX", 0) or 0)
    return _status_of(_CHECKS.get(_key(config.LOCAL_BASE_URL, config.LOCAL_MODEL, configured)),
                      configured)


def context_warning() -> str:
    """The sentence the banner shows, or ""."""
    return context_status().get("warning", "") or ""


def reset() -> None:
    _CHECKS.clear()
    _WARNED.clear()
