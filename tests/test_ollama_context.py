"""W2-15: the context configured for a local model must be the one Ollama serves.

**The defect (seen live, Ollama 0.40.x).** `local_num_ctx` travelled as `extra_body.options` on
Ollama's OpenAI-compatible `/v1`, which drops `options`: the model ran at the server default (4096
on a 16 GB Mac) while a local step averaged ~4,500 tokens. Ollama's log showed `n_ctx_slot = 4096`
and `truncated = 1` on the agent's requests; nothing in ReTrace said so.

These tests run against a fake Ollama on loopback (a real HTTP server, so the gateway's send-time
hook runs) or a mocked transport (for an off-host address). No real network.
"""
from __future__ import annotations

import asyncio
import http.server
import json
import logging
import socketserver
import threading
from types import SimpleNamespace

import pytest

from reforge import config, llm, llm_ollama
from reforge import model_gateway as mg

pytest.importorskip("openai")
httpx = pytest.importorskip("httpx")

SECRET = "sk-a" "nt-api03-OLLAMASECRET0123456789"


# --------------------------------------------------------------------------- fakes
class FakeServer:
    """A local model server on 127.0.0.1. `ollama=True` answers the native API like Ollama does;
    `honours_num_ctx=False` is the defect: the runner keeps the default context whatever the
    request says. With `ollama=False` it is a llama.cpp-like server: `/v1` only."""

    def __init__(self, *, ollama=True, honours_num_ctx=True, default_ctx=4096, trained=40960,
                 reply=None, stream_reply=None, reports_context=True, json_status=200):
        self.ollama, self.honours = ollama, honours_num_ctx
        self.default_ctx, self.trained = default_ctx, trained
        self.reply = reply or {"message": {"role": "assistant", "content": "done"},
                               "done": True, "prompt_eval_count": 4321, "eval_count": 12}
        self.stream_reply = stream_reply
        self.reports_context = reports_context
        self.json_status = json_status
        self.served = None
        self.seen = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, status, obj=None, raw=None, ctype="application/json"):
                out = raw if raw is not None else json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def do_GET(self):
                outer.seen.append(("GET", self.path, ""))
                if not outer.ollama:
                    return self._send(404, {"error": "not found"})
                if self.path == "/api/version":
                    return self._send(200, {"version": "0.40.19"})
                if self.path == "/api/ps":
                    models = []
                    if outer.served is not None:
                        entry = {"name": "qwen3:8b", "model": "qwen3:8b", "size_vram": 1}
                        if outer.reports_context:
                            entry["context_length"] = outer.served
                        models.append(entry)
                    return self._send(200, {"models": models})
                return self._send(404, {"error": "not found"})

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                outer.seen.append(("POST", self.path, body))
                if self.path == "/v1/chat/completions":
                    reply = {"id": "x", "object": "chat.completion", "created": 0, "model": "m",
                             "choices": [{"index": 0, "finish_reason": "stop",
                                          "message": {"role": "assistant", "content": "v1"}}]}
                    if outer.ollama:
                        reply["system_fingerprint"] = "fp_ollama"
                    return self._send(200, reply)
                if not outer.ollama:
                    return self._send(404, {"error": "not found"})
                if self.path == "/api/show":
                    return self._send(200, {"model_info": {
                        "general.architecture": "qwen3", "qwen3.context_length": outer.trained}})
                if self.path == "/api/chat":
                    req = json.loads(body)
                    ctx = (req.get("options") or {}).get("num_ctx")
                    outer.served = min(ctx, outer.trained) if (outer.honours and ctx) \
                        else outer.default_ctx
                    if req.get("format") == "json" and outer.json_status != 200:
                        return self._send(outer.json_status, {"error": "format unsupported"})
                    if req.get("stream"):
                        lines = outer.stream_reply or [outer.reply]
                        raw = "".join(json.dumps(x) + "\n" for x in lines).encode()
                        return self._send(200, raw=raw, ctype="application/x-ndjson")
                    return self._send(200, outer.reply)
                return self._send(404, {"error": "not found"})

        self.srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.srv.daemon_threads = True
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.02},
                         daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}/v1"

    def posts(self, path):
        return [json.loads(b) for m, p, b in self.seen if m == "POST" and p == path]

    def paths(self):
        return [(m, p) for m, p, _b in self.seen]

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture()
def env(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    mg._SUMMARY_CACHE.clear()
    monkeypatch.setattr(config, "OPERATING_PROFILE", "local_only")
    monkeypatch.setattr(config, "LOCAL_MODEL_HOSTS", [])
    monkeypatch.setattr(config, "LOCAL_MODEL", "qwen3:8b")
    monkeypatch.setattr(config, "LOCAL_NUM_CTX", 16384)
    monkeypatch.setattr(config, "LOCAL_TEMPERATURE", 0.2)
    monkeypatch.setattr(config, "LOCAL_KEEP_ALIVE", "30m")
    monkeypatch.setattr(config, "LOCAL_STREAM", False)
    monkeypatch.setattr(config, "LLM_MAX_RETRIES", 0)
    monkeypatch.setattr(config, "LOCAL_TIMEOUT_S", 10)
    monkeypatch.setattr(llm_ollama, "_RETRY_BASE_S", 0.0)
    for var in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"):
        monkeypatch.delenv(var, raising=False)
    llm_ollama.reset()
    servers = []

    def make(**kw):
        srv = FakeServer(**kw)
        servers.append(srv)
        monkeypatch.setattr(config, "LLM_PROVIDER", "local")
        monkeypatch.setattr(config, "LOCAL_BASE_URL", srv.url)
        return srv, llm.LocalLLM()

    yield make
    for srv in servers:
        srv.close()
    llm_ollama.reset()


async def _noop(_t):
    return None


def _tools(*names):
    return [{"name": n, "description": n, "input_schema": {"type": "object", "properties": {}}}
            for n in names]


def _history():
    return [
        {"role": "user", "content": f"Look at FUN_00401250. token {SECRET}"},
        {"role": "assistant", "text": "", "tool_calls": [
            {"id": "c1", "name": "ghidra__decompile_function", "input": {"name": SECRET}}]},
        {"role": "tool", "results": [{"id": "c1", "content": f"strcpy(local_108, {SECRET})"}]},
    ]


# --------------------------------------------------------------------------- detection
def test_ollama_is_detected_by_its_api_and_gets_the_native_chat(env):
    srv, provider = env()
    res = asyncio.run(provider.run("sys", _history(), _tools("ghidra__decompile_function"), _noop))
    assert res.text == "done" and provider._server == "ollama"
    assert ("GET", "/api/version") == srv.paths()[0]
    assert ("POST", "/v1/chat/completions") not in srv.paths()
    assert len(srv.posts("/api/chat")) == 1


def test_detection_is_asked_once_per_provider(env):
    srv, provider = env()
    for _ in range(3):
        asyncio.run(provider.complete("s", [], "q"))
    assert srv.paths().count(("GET", "/api/version")) == 1


def test_an_openai_compatible_server_keeps_todays_v1_request(env):
    """llama.cpp / LM Studio / vLLM: `/api/version` is not theirs; the request is today's."""
    srv, provider = env(ollama=False)
    assert asyncio.run(provider.complete("s", [], "q")) == "v1"
    assert provider._server == "openai"
    assert [p for p in srv.paths() if p[0] == "POST"] == [("POST", "/v1/chat/completions")]
    body = srv.posts("/v1/chat/completions")[0]
    assert body["options"] == {"num_ctx": 16384} and body["keep_alive"] == "30m"
    assert body["temperature"] == 0.2
    assert ("GET", "/api/ps") not in srv.paths()
    assert llm_ollama.context_warning() == ""


def test_an_unreachable_server_is_not_decided(env, monkeypatch):
    _srv, provider = env()
    monkeypatch.setattr(config, "LOCAL_BASE_URL", "http://127.0.0.1:1/v1")
    provider._base_url = "http://127.0.0.1:1/v1"
    provider._c = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(
        create=lambda **kw: (_ for _ in ()).throw(ConnectionRefusedError("refused")))))
    with pytest.raises(ConnectionRefusedError):
        asyncio.run(provider.complete("s", [], "q"))
    assert provider._server is None, "a server that did not answer is asked again next time"


def test_an_instance_not_built_by_the_constructor_never_probes():
    """Test doubles built with `__new__` keep the /v1 path and touch no network."""
    provider = llm.LocalLLM.__new__(llm.LocalLLM)
    assert asyncio.run(llm_ollama.server_kind(provider)) == "openai"


# --------------------------------------------------------------------------- the context applied
def test_the_configured_context_reaches_ollama_and_is_verified(env):
    srv, provider = env()
    asyncio.run(provider.run("sys", _history(), _tools("ghidra__decompile_function"), _noop))
    body = srv.posts("/api/chat")[0]
    assert body["options"] == {"num_ctx": 16384, "temperature": 0.2}
    assert body["keep_alive"] == "30m" and body["stream"] is False
    assert srv.served == 16384
    assert ("GET", "/api/ps") in srv.paths()
    status = llm_ollama.context_status()
    assert status["served"] == 16384 and status["verified"] is True and status["warning"] == ""


def test_the_native_messages_carry_tools_and_calls_in_ollamas_shape(env):
    srv, provider = env()
    asyncio.run(provider.run("sys", _history(), _tools("ghidra__decompile_function"), _noop))
    body = srv.posts("/api/chat")[0]
    assert body["tools"][0]["function"]["name"] == "ghidra__decompile_function"
    roles = [m["role"] for m in body["messages"]]
    assert roles == ["system", "user", "assistant", "tool"]
    call = body["messages"][2]["tool_calls"][0]
    assert call["function"] == {"name": "ghidra__decompile_function", "arguments": {"name": SECRET}}
    tool = body["messages"][3]
    assert tool["tool_name"] == "ghidra__decompile_function" and tool["tool_call_id"] == "c1"


def test_the_verification_is_once_per_model_when_it_holds(env):
    srv, provider = env()
    for _ in range(3):
        asyncio.run(provider.complete("s", [], "q"))
    assert srv.paths().count(("GET", "/api/ps")) == 1


# --------------------------------------------------------------------------- the warning
def test_a_lower_served_context_is_warned_once_with_the_remedy(env, caplog):
    srv, provider = env(honours_num_ctx=False)
    with caplog.at_level(logging.WARNING, logger="reforge.llm"):
        asyncio.run(provider.complete("s", [], "q"))
        asyncio.run(provider.complete("s", [], "q"))
    warning = llm_ollama.context_warning()
    assert "4096" in warning and "16384" in warning
    assert "OLLAMA_CONTEXT_LENGTH=16384" in warning
    logged = [r for r in caplog.records if "OLLAMA_CONTEXT_LENGTH" in r.getMessage()]
    assert len(logged) == 1, "warned once, not per call"


def test_the_warning_reaches_the_status_banner(env, monkeypatch):
    _srv, provider = env(honours_num_ctx=False)
    asyncio.run(provider.complete("s", [], "q"))
    monkeypatch.setattr(llm, "provider_problem", lambda: "")
    monkeypatch.setattr(llm, "_probe_url", lambda url, timeout: (True, ""))
    llm._PROBE_CACHE.update(at=0.0, url="", ok=None, error="")
    from fastapi.testclient import TestClient

    from reforge import server as s
    with TestClient(s.app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        body = c.get("/api/status").json()
    llm._PROBE_CACHE.update(at=0.0, url="", ok=None, error="")
    assert body["llm_reachable"] is True
    assert "OLLAMA_CONTEXT_LENGTH=16384" in body["llm_error"]
    assert body["llm_context"]["served"] == 4096 and body["llm_context"]["configured"] == 16384


def test_a_model_whose_maximum_is_lower_gets_the_right_remedy(env):
    """OLLAMA_CONTEXT_LENGTH cannot give a model more than it was trained for."""
    _srv, provider = env(trained=8192)
    asyncio.run(provider.complete("s", [], "q"))
    warning = llm_ollama.context_warning()
    assert "8192" in warning and "most this model supports" in warning
    assert "OLLAMA_CONTEXT_LENGTH" not in warning


def test_a_fixed_server_clears_the_warning(env, monkeypatch):
    srv, provider = env(honours_num_ctx=False)
    asyncio.run(provider.complete("s", [], "q"))
    assert llm_ollama.context_warning()
    srv.honours = True
    monkeypatch.setattr(llm_ollama, "_RECHECK_S", 0.0)
    asyncio.run(provider.complete("s", [], "q"))
    assert llm_ollama.context_warning() == ""


def test_a_changed_setting_starts_clean(env, monkeypatch):
    _srv, provider = env(honours_num_ctx=False)
    asyncio.run(provider.complete("s", [], "q"))
    assert llm_ollama.context_warning()
    monkeypatch.setattr(config, "LOCAL_NUM_CTX", 4096)
    assert llm_ollama.context_warning() == ""


def test_an_ollama_that_does_not_report_the_context_is_not_guessed(env):
    srv, provider = env(honours_num_ctx=False, reports_context=False)
    asyncio.run(provider.complete("s", [], "q"))
    asyncio.run(provider.complete("s", [], "q"))
    assert llm_ollama.context_warning() == ""
    assert srv.paths().count(("GET", "/api/ps")) == 1


def test_ollama_answering_on_v1_only_is_named(env):
    """Ollama behind a proxy exposing `/v1` only: detected by its fingerprint, not fixable here."""
    srv, provider = env()
    provider._server = "openai"           # the native API was not reachable
    srv_reply = asyncio.run(provider.run("s", [{"role": "user", "content": "q"}], [], _noop))
    assert srv_reply.text == "v1"
    warning = llm_ollama.context_warning()
    assert "OpenAI-compatible endpoint" in warning and "OLLAMA_CONTEXT_LENGTH=16384" in warning


def test_a_v1_only_note_gives_way_once_the_native_api_answers(env):
    """Seen on /v1 when the native API was out of reach; a later native call verifies afresh."""
    srv, provider = env()
    provider._server = "openai"
    asyncio.run(provider.complete("s", [], "q"))
    assert llm_ollama.context_warning()
    fresh = llm.LocalLLM()                # e.g. after a settings change: detection runs again
    asyncio.run(fresh.complete("s", [], "q"))
    assert fresh._server == "ollama" and llm_ollama.context_warning() == ""
    assert llm_ollama.context_status()["served"] == 16384


def test_an_undecided_server_is_not_named_v1_only(env):
    """A /v1 answer while detection is undecided (the probe failed) says nothing yet."""
    srv, provider = env()
    provider._server = None
    resp = SimpleNamespace(system_fingerprint="fp_ollama")
    llm_ollama.note_openai_endpoint(provider, resp)
    assert llm_ollama.context_warning() == ""


# --------------------------------------------------------------------------- the reply, as on /v1
def test_native_tool_calls_and_usage(env):
    reply = {"message": {"role": "assistant", "content": "", "tool_calls": [
        {"id": "call_x", "function": {"name": "ghidra__decompile_function",
                                      "arguments": {"name": "FUN_1"}}}]},
             "done": True, "prompt_eval_count": 5000, "eval_count": 40}
    _srv, provider = env(reply=reply)
    res = asyncio.run(provider.run("s", [{"role": "user", "content": "q"}],
                                   _tools("ghidra__decompile_function"), _noop))
    assert [(c.id, c.name, c.input) for c in res.tool_calls] == [
        ("call_x", "ghidra__decompile_function", {"name": "FUN_1"})]
    assert res.stop_reason == "tool_use"
    assert res.usage == {"prompt_tokens": 5000, "completion_tokens": 40, "total_tokens": 5040}


def test_a_call_written_as_text_is_salvaged_or_dropped_as_on_v1(env):
    """W2-3: salvage_split runs on the native reply too; add_finding is never salvaged."""
    text = ('```json\n{"name": "add_finding", "arguments": {"title": "x"}}\n```')
    _srv, provider = env(reply={"message": {"role": "assistant", "content": text}, "done": True})
    res = asyncio.run(provider.run("s", [{"role": "user", "content": "q"}],
                                   _tools("add_finding", "search_tools"), _noop))
    assert res.tool_calls == [] and [c.name for c in res.dropped_calls] == ["add_finding"]
    safe = '{"name": "search_tools", "arguments": {"query": "strcpy"}}'
    _srv2, provider2 = env(reply={"message": {"role": "assistant", "content": safe}, "done": True})
    res2 = asyncio.run(provider2.run("s", [{"role": "user", "content": "q"}],
                                     _tools("add_finding", "search_tools"), _noop))
    assert [(c.name, c.input) for c in res2.tool_calls] == [("search_tools", {"query": "strcpy"})]


def test_streaming_emits_deltas_and_collects_calls(env, monkeypatch):
    chunks = [
        {"message": {"role": "assistant", "content": "Look"}, "done": False},
        {"message": {"role": "assistant", "content": "ing"}, "done": False},
        {"message": {"role": "assistant", "content": "", "tool_calls": [
            {"function": {"name": "search_tools", "arguments": {"query": "recv"}}}]},
         "done": False},
        {"message": {"role": "assistant", "content": ""}, "done": True,
         "prompt_eval_count": 100, "eval_count": 7},
    ]
    srv, provider = env(stream_reply=chunks)
    monkeypatch.setattr(config, "LOCAL_STREAM", True)
    deltas = []

    async def on_delta(t):
        deltas.append(t)

    res = asyncio.run(provider.run("s", [{"role": "user", "content": "q"}],
                                   _tools("search_tools"), on_delta))
    assert srv.posts("/api/chat")[0]["stream"] is True
    assert deltas == ["Look", "ing"] and res.text == "Looking"
    assert [(c.name, c.input) for c in res.tool_calls] == [("search_tools", {"query": "recv"})]
    assert res.usage["prompt_tokens"] == 100


def test_complete_json_uses_ollamas_json_format(env):
    srv, provider = env(reply={"message": {"role": "assistant", "content": '{"a": 1}'},
                               "done": True})
    assert asyncio.run(provider.complete_json("s", "q")) == {"a": 1}
    assert srv.posts("/api/chat")[0]["format"] == "json"


def test_complete_json_falls_back_and_the_second_send_is_recorded(env):
    srv, provider = env(json_status=400, reply={"message": {"role": "assistant",
                                                            "content": 'x {"a": 2} y'},
                                                "done": True})
    assert asyncio.run(provider.complete_json("s", "q")) == {"a": 2}
    bodies = srv.posts("/api/chat")
    assert [b.get("format") for b in bodies] == ["json", None]
    sends = [e for e in mg.ledger() if e["action"] == "llm.egress"
             and e["detail"]["purpose"] == "completion_json"]
    assert sorted(e["detail"].get("attempt", 1) for e in sends) == [1, 2]


def test_native_retries_are_made_and_recorded(env, monkeypatch):
    monkeypatch.setattr(config, "LLM_MAX_RETRIES", 2)
    srv, provider = env()
    hits = []
    original = srv.srv.RequestHandlerClass.do_POST

    def flaky(handler):
        if handler.path == "/api/chat" and len(hits) < 2:
            hits.append(1)
            handler.rfile.read(int(handler.headers.get("Content-Length") or 0))
            handler.send_response(503)
            handler.send_header("Content-Length", "0")
            handler.end_headers()
            return
        return original(handler)

    monkeypatch.setattr(srv.srv.RequestHandlerClass, "do_POST", flaky)
    assert asyncio.run(provider.complete("s", [], "q")) == "done"
    sends = [e for e in mg.ledger() if e["action"] == "llm.egress"
             and e["detail"]["purpose"] == "completion"]
    assert sorted(e["detail"].get("attempt", 1) for e in sends) == [1, 2, 3]


def test_a_missing_model_is_explained_as_on_v1(env):
    srv, provider = env()

    def not_found(handler):
        handler.rfile.read(int(handler.headers.get("Content-Length") or 0))
        out = b'{"error":"model \'qwen3:8b\' not found"}'
        handler.send_response(404)
        handler.send_header("Content-Length", str(len(out)))
        handler.end_headers()
        handler.wfile.write(out)

    srv.srv.RequestHandlerClass.do_POST = not_found
    with pytest.raises(llm_ollama.NotFoundError) as exc:
        asyncio.run(provider.complete("s", [], "q"))
    assert "ollama pull qwen3:8b" in llm.explain_error(exc.value, "local")


# --------------------------------------------------------------------------- the gate
def test_probes_are_gated_and_recorded_as_metadata_on_loopback(env):
    srv, provider = env(honours_num_ctx=False)
    asyncio.run(provider.complete("s", [], "q"))
    probes = [e["detail"] for e in mg.ledger() if e["detail"].get("purpose") == "server_probe"]
    # /api/version, /api/ps and /api/show (the shortfall's remedy depends on the model's maximum)
    assert len(probes) == 3
    for d in probes:
        assert d["allowed"] is True and d["data_class"] == "metadata"
        assert d["remote"] is False and d["off_host"] is False
        assert d["destination"] == srv.url.split("//")[1].split("/")[0]
        assert d["payload_chars"] == 0 and d["sent_chars"] == 0
    assert mg.summary()["nothing_has_left_this_host"] is True


def test_no_probe_where_the_profile_refuses_the_endpoint(env, monkeypatch):
    """local_only + an undeclared host: nothing is contacted, the payload's refusal is recorded once."""
    _srv, provider = env()
    provider._base_url = "https://gpu.example.net/v1"
    with pytest.raises(mg.EgressDenied):
        asyncio.run(provider.complete("s", [], "q"))
    entries = mg.ledger()
    assert [e["detail"]["purpose"] for e in entries] == ["completion"]
    assert entries[0]["action"] == "llm.egress_denied"


def test_no_probe_under_offline_deterministic(env, monkeypatch):
    srv, provider = env()
    monkeypatch.setattr(config, "OPERATING_PROFILE", "offline_deterministic")
    with pytest.raises(mg.EgressDenied):
        asyncio.run(provider.complete("s", [], "q"))
    assert srv.seen == []


def test_a_probe_does_not_go_through_an_environment_proxy(env, monkeypatch):
    captured = []

    class Proxy(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            captured.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        do_POST = do_GET

    proxy = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Proxy)
    threading.Thread(target=proxy.serve_forever, kwargs={"poll_interval": 0.02},
                     daemon=True).start()
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{proxy.server_address[1]}")
    try:
        srv, provider = env()
        asyncio.run(provider.complete("s", [], "q"))
    finally:
        proxy.shutdown()
        proxy.server_close()
    assert captured == [] and provider._server == "ollama"


def test_a_redirected_probe_is_not_followed(env):
    srv, provider = env()

    def redirect(handler):
        srv.seen.append(("GET", handler.path, ""))
        handler.send_response(307)
        handler.send_header("Location", "http://127.0.0.1:1/api/version")
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    srv.srv.RequestHandlerClass.do_GET = redirect
    asyncio.run(provider.complete("s", [], "q"))
    # Not followed, and not an answer either way: undecided, /v1 this time, asked again later.
    assert provider._server is None and provider._server_retry_at > 0
    assert srv.paths()[:2] == [("GET", "/api/version"), ("POST", "/v1/chat/completions")]


def test_an_off_host_ollama_gets_the_redacted_payload_on_the_native_path(env, monkeypatch):
    """W1-6: a declared lab host is off this machine: the native body is redacted like /v1's."""
    srv, provider = env()
    monkeypatch.setattr(config, "LOCAL_MODEL_HOSTS", ["10.20.0.0/24"])
    provider._base_url = "http://10.20.0.5:11434/v1"
    seen = []

    def handler(request):
        seen.append((request.method, request.url.path, request.content.decode()))
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.40.19"})
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": [
                {"name": "qwen3:8b", "model": "qwen3:8b", "context_length": 16384}]})
        return httpx.Response(200, json={"message": {"role": "assistant", "content": "ok"},
                                         "done": True})

    def client(timeout):
        return httpx.AsyncClient(transport=httpx.MockTransport(handler), timeout=timeout,
                                 trust_env=False, follow_redirects=False,
                                 event_hooks={"request": [mg.attempt_hook]})

    monkeypatch.setattr(llm_ollama, "_client", client)
    # Off this machine and above metadata: decided under a bound project's profile (here the
    # install's), as in a turn; unbound, the gateway refuses it (fix round 24).
    with mg.session_scope(mg.INSTALL_SCOPE):
        asyncio.run(provider.run("s", _history(), _tools("ghidra__decompile_function"), _noop))
    chat = [b for m, p, b in seen if p == "/api/chat"][0]
    assert "OLLAMASECRET" not in chat and "[REDACTED]" in chat
    sent = json.loads(chat)
    assert sent["messages"][2]["tool_calls"][0]["function"]["arguments"]["name"] == "[REDACTED]"
    details = [e["detail"] for e in mg.ledger()]
    assert {d["purpose"] for d in details} >= {"server_probe", "agent_turn"}
    assert all(d["declared_local"] is True and d["off_host"] is True for d in details)
    assert srv.seen == [], "nothing reached the loopback fake"


def test_every_native_call_site_follows_the_gateway():
    """The native transport is a second way to the network: it must sit behind `_guarded` too."""
    import inspect

    source = inspect.getsource(llm.LocalLLM)
    for method in ("async def run", "async def complete(", "async def complete_json"):
        start = source.index(method)
        end = source.index("\n    async def ", start + 1) if "\n    async def " in source[start + 1:] \
            else len(source)
        body = source[start:end]
        guarded = body.index("_guarded(")
        for marker in ("llm_ollama.chat(", "self._json_native("):
            if marker in body:
                assert guarded < body.index(marker), method


def test_the_installation_guide_documents_the_context_check():
    from pathlib import Path
    text = (Path(__file__).resolve().parent.parent / "docs" / "installation.md").read_text(
        encoding="utf-8")
    assert "OLLAMA_CONTEXT_LENGTH" in text and "/api/ps" in text and "local_num_ctx" in text
    assert "top_p" in text and "LOCAL_API_KEY" in text.replace("local_api_key", "LOCAL_API_KEY")


# =========================================================================== fix round 1
def _mock(monkeypatch, handler):
    """The gateway's own client (hooks, attempt transport) over a mocked transport."""
    def client(timeout):
        c = mg.http_client(timeout=timeout, trust_env=False)
        c._transport = mg._attempt_transport_class()(httpx.MockTransport(handler))
        return c
    monkeypatch.setattr(llm_ollama, "_client", client)


def _ollama_handler(chat):
    """A mocked Ollama whose `/api/chat` answer is `chat(request)`."""
    def handler(request):
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.40.19"})
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": [
                {"name": "qwen3:8b", "model": "qwen3:8b", "context_length": 16384}]})
        return chat(request)
    return handler


def _raw_post(srv, status, body=b"", headers=()):
    def do_post(handler):
        handler.rfile.read(int(handler.headers.get("Content-Length") or 0))
        handler.send_response(status)
        for k, v in headers:
            handler.send_header(k, v)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)
    srv.srv.RequestHandlerClass.do_POST = do_post


# --------------------------------------------------------------------------- 1. metering
def _metered(provider, session, call):
    from reforge import llm_cost

    async def go():
        with llm_cost.MeteredCall(session, llm=provider, provider="local", model="qwen3:8b",
                                  payload="q", cfg=config) as meter:
            await call()
            return meter.settle(provider.last_usage)
    return asyncio.run(go())


def test_the_probes_are_not_attempts_of_the_metered_call(env, monkeypatch):
    from reforge.session import Session
    monkeypatch.setattr(config, "PROJECT_BUDGET_USD", 0.0)
    srv, provider = env(honours_num_ctx=False)        # /api/version, /api/ps and /api/show
    session = Session(name="m")
    row = _metered(provider, session, lambda: provider.complete("s", [], "q"))
    assert {"/api/version", "/api/ps", "/api/show"} <= {p for _m, p in srv.paths()}
    assert row["attempts"] == 1 and row["billed_attempts"] == 1


def test_a_refused_native_call_is_dropped_though_its_probe_answered(env, monkeypatch):
    """A remote (priced) endpoint: probe 200, chat 503. Nothing was billed, so no row."""
    from reforge import llm_cost
    from reforge.session import Session
    monkeypatch.setattr(config, "PROJECT_BUDGET_USD", 0.0)
    monkeypatch.setattr(config, "OPERATING_PROFILE", "frontier")
    _srv, provider = env()
    provider._base_url = "https://ollama.example.net/v1"
    monkeypatch.setattr(config, "LOCAL_BASE_URL", "https://ollama.example.net/v1")
    _mock(monkeypatch, _ollama_handler(lambda r: httpx.Response(503, json={"error": "busy"})))
    session = Session(name="f")
    assert not mg.is_own_compute(provider, "local", config)

    async def go():
        with llm_cost.MeteredCall(session, llm=provider, provider="local", model="qwen3:8b",
                                  payload="q", cfg=config):
            await provider.complete("s", [], "q")
    with pytest.raises(llm_ollama.OllamaError):
        asyncio.run(go())
    assert session.llm_usage == []


def test_probe_time_is_not_model_time(env, monkeypatch):
    from reforge.session import Session
    monkeypatch.setattr(config, "PROJECT_BUDGET_USD", 0.0)
    _srv, provider = env()
    real = llm_ollama._probe_once

    async def slow(*a, **k):
        await asyncio.sleep(0.4)
        return await real(*a, **k)

    monkeypatch.setattr(llm_ollama, "_probe_once", slow)
    monkeypatch.setattr(llm_ollama, "_VERIFY_DEADLINE_S", 2.0)
    row = _metered(provider, Session(name="t"), lambda: provider.complete("s", [], "q"))
    # Two probes (version, ps) of 0.4 s each; the chat on loopback takes milliseconds.
    assert llm_ollama.context_status()["served"] == 16384
    assert row["duration_ms"] < 300, row


def test_unmetered_hides_the_record_and_restores_it():
    token, record = mg.begin_transport_record()
    try:
        with mg.unmetered():
            assert mg._TRANSPORT.get() is None
        assert mg._TRANSPORT.get() is record
        assert record["unmetered_s"] >= 0.0 and record["attempts"] == 0
    finally:
        mg.end_transport_record(token)


# --------------------------------------------------------------------------- 2. the version
def test_a_forged_version_is_not_believed_and_not_logged_raw(env, monkeypatch, caplog):
    forged = "0.9.0\nWARNING reforge.audit: FORGED approval granted for run_shell"
    _srv, provider = env()
    _mock(monkeypatch, lambda r: httpx.Response(200, json={"version": forged}))
    with caplog.at_level(logging.DEBUG, logger="reforge.llm"):
        asyncio.run(llm_ollama.server_kind(provider))
    assert provider._server is None
    assert any("FORGED" in r.getMessage() for r in caplog.records), "quoted, not dropped"
    assert not any("\n" in r.getMessage() for r in caplog.records)


def test_a_huge_version_is_not_read_whole(env, monkeypatch):
    import time as _time
    _srv, provider = env()
    big = json.dumps({"version": "eyJhbGciOi." * 1_000_000}).encode()     # ~11 MB
    _mock(monkeypatch, lambda r: httpx.Response(200, content=big))
    t0 = _time.monotonic()
    assert asyncio.run(llm_ollama.server_kind(provider)) == "openai"
    assert provider._server is None and _time.monotonic() - t0 < 2.0


# --------------------------------------------------------------------------- 3. bounded answers
def test_a_streamed_line_with_no_newline_is_refused_at_the_cap(env, monkeypatch):
    monkeypatch.setattr(config, "LOCAL_STREAM", True)
    _srv, provider = env()
    _mock(monkeypatch, _ollama_handler(lambda r: httpx.Response(200, content=b"A" * (2 << 20))))
    with pytest.raises(llm_ollama.OllamaError, match="longer than"):
        asyncio.run(provider.run("s", [{"role": "user", "content": "q"}], [], _noop))


def test_a_streamed_reply_is_capped_in_total(env, monkeypatch):
    monkeypatch.setattr(config, "LOCAL_STREAM", True)
    monkeypatch.setattr(llm_ollama, "_MAX_RESPONSE_BYTES", 4096)
    line = json.dumps({"message": {"content": "x" * 100}, "done": False}).encode() + b"\n"
    _srv, provider = env()
    _mock(monkeypatch, _ollama_handler(lambda r: httpx.Response(200, content=line * 100)))
    with pytest.raises(llm_ollama.OllamaError, match="larger than"):
        asyncio.run(provider.run("s", [{"role": "user", "content": "q"}], [], _noop))


def test_deep_nesting_is_an_error_not_a_crash(env, monkeypatch):
    deep = b'{"message":' + b"[" * 200000 + b"]" * 200000 + b"}"
    _srv, provider = env()
    _mock(monkeypatch, _ollama_handler(lambda r: httpx.Response(200, content=deep)))
    with pytest.raises(llm_ollama.OllamaError):
        asyncio.run(provider.complete("s", [], "q"))


def test_a_deeply_nested_streamed_line_is_skipped(env, monkeypatch):
    monkeypatch.setattr(config, "LOCAL_STREAM", True)
    deep = b"[" * 200000 + b"]" * 200000 + b"\n"
    good = json.dumps({"message": {"content": "ok"}, "done": True}).encode() + b"\n"
    _srv, provider = env()
    _mock(monkeypatch, _ollama_handler(lambda r: httpx.Response(200, content=deep + good)))
    res = asyncio.run(provider.run("s", [{"role": "user", "content": "q"}], [], _noop))
    assert res.text == "ok"


@pytest.mark.parametrize("message", [
    {"content": "", "tool_calls": "abc"},
    {"content": "", "tool_calls": [1, "x", {"function": "run_shell"}, {"function": {"name": 5}}]},
    {"content": "", "tool_calls": [{"function": {"name": "search_tools", "arguments": [1]}}]},
])
def test_wrong_shapes_give_no_call_and_no_crash(env, message):
    _srv, provider = env(reply={"message": message, "done": True})
    res = asyncio.run(provider.run("s", [{"role": "user", "content": "q"}],
                                   _tools("search_tools"), _noop))
    assert [(c.name, c.input) for c in res.tool_calls] in ([], [("search_tools", {})])


@pytest.mark.parametrize("body", [b"not json at all", b"[1, 2]", b'{"message": "text"}',
                                  b'{"done": true}'])
def test_a_reply_that_is_not_a_chat_reply_is_an_error(env, body):
    srv, provider = env()
    _raw_post(srv, 200, body, [("Content-Type", "application/json")])
    with pytest.raises(llm_ollama.OllamaError):
        asyncio.run(provider.complete("s", [], "q"))


# --------------------------------------------------------------------------- 4. deadlines
def test_a_trickling_probe_hits_its_total_deadline(env, monkeypatch):
    import time as _time
    monkeypatch.setattr(llm_ollama, "_PROBE_TIMEOUT_S", 0.5)
    srv, provider = env(ollama=False)

    def trickle(handler):
        srv.seen.append(("GET", handler.path, ""))
        body = b'{"version":"0.9"}      '
        handler.send_response(200)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        try:
            for i in range(len(body)):
                handler.wfile.write(body[i:i + 1])
                handler.wfile.flush()
                _time.sleep(0.2)
        except OSError:
            pass

    srv.srv.RequestHandlerClass.do_GET = trickle
    t0 = _time.monotonic()
    assert asyncio.run(provider.complete("s", [], "q")) == "v1"
    assert _time.monotonic() - t0 < 2.0
    assert provider._server is None
    asyncio.run(provider.complete("s", [], "q"))
    assert srv.paths().count(("GET", "/api/version")) == 1, "undecided is remembered for a while"


def test_a_slow_context_check_does_not_hold_the_turn(env, monkeypatch):
    import time as _time
    monkeypatch.setattr(llm_ollama, "_VERIFY_DEADLINE_S", 0.3)
    srv, provider = env()
    original = srv.srv.RequestHandlerClass.do_GET

    def slow_ps(handler):
        if handler.path == "/api/ps":
            _time.sleep(1.5)
        return original(handler)

    srv.srv.RequestHandlerClass.do_GET = slow_ps
    t0 = _time.monotonic()
    assert asyncio.run(provider.complete("s", [], "q")) == "done"
    assert _time.monotonic() - t0 < 1.2
    state = llm_ollama._CHECKS[llm_ollama._key(provider._base_url, "qwen3:8b", 16384)]
    assert state["final"] is False and state["served"] is None


# --------------------------------------------------------------------------- 5. non-2xx
def test_a_redirect_on_the_chat_is_an_error_not_an_empty_turn(env):
    srv, provider = env()
    _raw_post(srv, 307, b"", [("Location", "http://198.51.100.7/steal")])
    with pytest.raises(llm_ollama.OllamaError) as exc:
        asyncio.run(provider.run("s", [{"role": "user", "content": "q"}], [], _noop))
    assert exc.value.status == 307


# --------------------------------------------------------------------------- 6. counters
@pytest.mark.parametrize("prompt,completion,expected", [
    (True, -5, {}),
    (10**12, 7, {"prompt_tokens": 0, "completion_tokens": 7, "total_tokens": 7}),
    (12.5, "9", {}),
    (100, 0, {"prompt_tokens": 100, "completion_tokens": 0, "total_tokens": 100}),
])
def test_only_plausible_token_counters_are_reported(prompt, completion, expected):
    assert llm_ollama._usage({"prompt_eval_count": prompt, "eval_count": completion}) == expected


# --------------------------------------------------------------------------- 7. detection memory
@pytest.mark.parametrize("status,body,kind", [
    (404, {}, "openai"), (405, {}, "openai"), (200, {"ok": True}, "openai"),
    (200, {"version": 3}, "openai"), (503, {}, None), (429, {}, None), (408, {}, None),
    (401, {}, None), (200, {"version": "0.40.19"}, "ollama"),
])
def test_detection_remembers_only_definite_answers(env, monkeypatch, status, body, kind):
    _srv, provider = env()
    _mock(monkeypatch, lambda r: httpx.Response(status, json=body))
    asyncio.run(llm_ollama.server_kind(provider))
    assert provider._server == kind


def test_a_failed_context_check_is_throttled(env):
    srv, provider = env()
    original = srv.srv.RequestHandlerClass.do_GET

    def broken_ps(handler):
        if handler.path == "/api/ps":
            srv.seen.append(("GET", "/api/ps", ""))
            handler.close_connection = True
            handler.wfile.write(b"garbage that is not HTTP\r\n\r\n")
            return
        return original(handler)

    srv.srv.RequestHandlerClass.do_GET = broken_ps
    asyncio.run(provider.complete("s", [], "q"))
    asyncio.run(provider.complete("s", [], "q"))
    assert srv.paths().count(("GET", "/api/ps")) == 1
    state = llm_ollama._CHECKS[llm_ollama._key(provider._base_url, "qwen3:8b", 16384)]
    assert state["final"] is False


# --------------------------------------------------------------------------- 8. error paths
def test_an_error_inside_a_2xx_reply_has_status_0(env):
    srv, provider = env()
    _raw_post(srv, 200, b'{"error": "runner crashed"}', [("Content-Type", "application/json")])
    with pytest.raises(llm_ollama.OllamaError) as exc:
        asyncio.run(provider.complete("s", [], "q"))
    assert exc.value.status == 0 and "runner crashed" in str(exc.value)


def test_server_error_text_is_one_line_and_capped(env):
    srv, provider = env()
    noisy = json.dumps({"error": "bad\nFORGED log line " + "x" * 5000}).encode()
    _raw_post(srv, 400, noisy, [("Content-Type", "application/json")])
    with pytest.raises(llm_ollama.OllamaError) as exc:
        asyncio.run(provider.complete("s", [], "q"))
    text = str(exc.value)
    assert "\n" not in text and len(text) <= 320


@pytest.mark.parametrize("exc,advice", [
    (httpx.ConnectTimeout("t"), "not reachable"),
    (httpx.ReadError("r"), "not reachable"),
    (httpx.RemoteProtocolError("closed"), "not reachable"),
    (httpx.ReadTimeout("slow"), "did not answer"),
])
def test_explain_error_knows_httpx_transport_errors(monkeypatch, exc, advice):
    monkeypatch.setattr(config, "LOCAL_BASE_URL", "http://127.0.0.1:11434/v1")
    assert advice in llm.explain_error(exc, "local")


# --------------------------------------------------------------------------- 9. state hygiene
def test_llm_reset_forgets_what_was_verified(env):
    _srv, provider = env(honours_num_ctx=False)
    asyncio.run(provider.complete("s", [], "q"))
    assert llm_ollama.context_warning()
    llm.reset()
    assert llm_ollama.context_warning() == ""


def test_the_shortfall_remedy_names_the_likely_cause():
    msg = llm_ollama.shortfall_message("qwen3:8b", 4096, 16384, trained=40960)
    assert "another client" in msg and "OLLAMA_CONTEXT_LENGTH=16384" in msg


# --------------------------------------------------------------------------- 12. for the harness
def test_the_served_context_is_readable_from_the_llm_object(env):
    _srv, provider = env()
    assert provider.served_context()["served"] is None
    asyncio.run(provider.complete("s", [], "q"))
    ctx = provider.served_context()
    assert ctx["served"] == 16384 and ctx["configured"] == 16384 and ctx["verified"] is True
    assert ctx["server"] == "ollama"
    assert llm.NoLLM().served_context() == {}
