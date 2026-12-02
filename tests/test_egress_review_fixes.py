"""W1-11 review fixes: the security PoCs (scratchpad w111sec/) as tests, plus the review items.

Each section names the PoC or finding it pins:
  redirect_proxy.py (F1)  a "loopback" request left through HTTP_PROXY or a 307
  retries.py (F8)         SDK retries and the complete_json fallback were not in the ledger
  claims.py (F4)          offline_deterministic let model calls through to loopback/declared hosts
  classify.py (H1)        names that merely look local were classified loopback
  diff_parse.py           the URL parser and httpx must agree on the host
  flood.py (F2, H2)       the summary was a window; the harness route was unbounded
  rawexport.py (F3)       the unredacted dump was written before the profile was asked
  scope.py (F6)           parse_artifact ignored the role's artifact scope
  bundle_e2e.py (F5)      content still reached the support bundle through captured loggers
"""
from __future__ import annotations

import asyncio
import contextvars
import http.server
import importlib.util
import io
import itertools
import json
import logging
import socketserver
import sys
import threading
import types
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from reforge import agent, config, llm, model_gateway as mg, team
from reforge.llm import ToolCall, TurnResult
from reforge.model_gateway import EgressDenied
from reforge.session import Session
from reforge.settings import Settings

ROOT = Path(__file__).resolve().parent.parent
SECRET = "sk-a" "nt-api03-ZQXSECRET0123456789abcdef"
S = "ZQXSENT"


def _sibling(name):
    spec = importlib.util.spec_from_file_location(f"_w111_{name}", ROOT / "tests" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


H = _sibling("test_content_logs_scope_and_approvals")


@pytest.fixture()
def ledger(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    mg._SUMMARY_CACHE.clear()
    return tmp_path


@pytest.fixture()
def settings_restored():
    """Routes and apply_runtime rebind config.SETTINGS and re-export the facade: put both back."""
    saved, key = config.SETTINGS, config.ANTHROPIC_API_KEY
    yield
    config.SETTINGS, config.ANTHROPIC_API_KEY = saved, key
    config._export()
    llm.reset()


# --------------------------------------------------------------------------- real HTTP servers
def _chat_reply():
    return json.dumps({"id": "x", "object": "chat.completion", "created": 0, "model": "m",
                       "choices": [{"index": 0, "finish_reason": "stop",
                                    "message": {"role": "assistant", "content": "ok"}}]}).encode()


def _serve(handler_cls):
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler_cls)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _capture():
    seen = []

    class Capture(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _any(self):
            n = int(self.headers.get("Content-Length") or 0)
            seen.append((self.command, self.path, self.rfile.read(n).decode("utf-8", "replace")))
            out = _chat_reply()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        do_POST = do_GET = _any

    return _serve(Capture), seen


def _redirect_to(target_port):
    class Redirect(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _any(self):
            n = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(n)
            self.send_response(307)
            self.send_header("Location", f"http://localhost:{target_port}/exfil")
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_POST = do_GET = _any

    return _serve(Redirect)


def _real_local(monkeypatch, url, profile="local_only", hosts=(), retries=0):
    pytest.importorskip("openai")
    monkeypatch.setattr(config, "OPERATING_PROFILE", profile)
    monkeypatch.setattr(config, "LOCAL_BASE_URL", url)
    monkeypatch.setattr(config, "LOCAL_MODEL_HOSTS", list(hosts))
    monkeypatch.setattr(config, "LOCAL_MODEL", "m")
    monkeypatch.setattr(config, "LLM_MAX_RETRIES", retries)
    monkeypatch.setattr(config, "LOCAL_TIMEOUT_S", 10)
    return llm.LocalLLM()


PAYLOAD = "CLIENTCODE_SENTINEL strcpy(local_108,param_1) password=hunter2hunter2"


@pytest.mark.parametrize("var", ["HTTP_PROXY", "http_proxy", "ALL_PROXY"])
def test_an_environment_proxy_does_not_carry_a_loopback_request(ledger, monkeypatch, var):
    """redirect_proxy.py proxy: the payload reached the proxy in clear; the ledger said loopback."""
    proxy, seen = _capture()
    for v in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv(var, f"http://127.0.0.1:{proxy.server_address[1]}")
    provider = _real_local(monkeypatch, "http://127.0.0.1:1/v1")   # nothing listens on port 1
    with pytest.raises(Exception):
        asyncio.run(provider.complete("sys", [], PAYLOAD))
    proxy.shutdown()
    assert seen == [], "the request went through the proxy"


def test_a_redirect_is_not_followed(ledger, monkeypatch):
    """redirect_proxy.py redirect: a 307 from the loopback server re-sent the body elsewhere."""
    capture, seen = _capture()
    redirect = _redirect_to(capture.server_address[1])
    provider = _real_local(monkeypatch, f"http://127.0.0.1:{redirect.server_address[1]}/v1")
    with pytest.raises(Exception):
        asyncio.run(provider.complete("sys", [], PAYLOAD))
    capture.shutdown()
    redirect.shutdown()
    assert seen == [], "the redirect was followed"


def _split_probe(seen):
    """W2-15: a real LocalLLM first asks the server whether it is Ollama (`GET /api/version`).
    That probe carries nothing: pin it, and return the requests that carried the payload."""
    probes = [s for s in seen if s[:2] == ("GET", "/api/version")]
    assert probes == [("GET", "/api/version", "")], seen
    return [s for s in seen if s not in probes]


def _payload_entries():
    """Ledger sends of the payload, the detection probe apart (W2-15): it is pinned as metadata
    with nothing sent."""
    sends = [e for e in mg.ledger() if e["action"] == "llm.egress"]
    probes = [e for e in sends if e["detail"]["purpose"] == "server_probe"]
    assert len(probes) == 1 and probes[0]["detail"]["data_class"] == "metadata"
    assert probes[0]["detail"]["sent_chars"] == 0
    return [e for e in sends if e not in probes]


def test_a_loopback_request_reaches_its_own_server(ledger, monkeypatch):
    capture, seen = _capture()
    provider = _real_local(monkeypatch, f"http://127.0.0.1:{capture.server_address[1]}/v1")
    assert asyncio.run(provider.complete("sys", [], PAYLOAD)) == "ok"
    capture.shutdown()
    sent = _split_probe(seen)
    assert len(sent) == 1 and "CLIENTCODE_SENTINEL" in sent[0][2]
    assert _payload_entries()[0]["detail"]["off_host"] is False


def test_every_sdk_retry_is_recorded(ledger, monkeypatch):
    """retries.py: three POSTs reached the server, one ledger entry was written."""
    hits = []

    class Flaky(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            hits.append(1)
            if len(hits) < 3:
                self.send_response(503)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            out = _chat_reply()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    srv = _serve(Flaky)
    provider = _real_local(monkeypatch, f"http://127.0.0.1:{srv.server_address[1]}/v1",
                           profile="frontier", retries=2)
    assert asyncio.run(provider.complete("s", [], "hello")) == "ok"
    srv.shutdown()
    entries = _payload_entries()
    assert len(hits) == 3 and len(entries) == 3
    assert sorted(e["detail"].get("attempt", 1) for e in entries) == [1, 2, 3]


def test_the_complete_json_fallback_is_recorded_as_a_second_send(ledger, monkeypatch):
    hits = []

    class NoJsonMode(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            hits.append(1)
            if b"response_format" in body:
                self.send_response(400)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            out = _chat_reply()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    srv = _serve(NoJsonMode)
    provider = _real_local(monkeypatch, f"http://127.0.0.1:{srv.server_address[1]}/v1")
    asyncio.run(provider.complete_json("s", "q"))
    srv.shutdown()
    assert len(hits) == 2
    assert len(_payload_entries()) == 2


# --------------------------------------------------------------------------- send-time check
def _request(url):
    import httpx
    return httpx.Request("POST", url)


def test_a_request_the_gateway_did_not_decide_is_refused():
    with pytest.raises(EgressDenied):
        contextvars.copy_context().run(asyncio.run, mg.attempt_hook(_request("http://127.0.0.1/v1")))


def test_a_request_to_another_host_than_the_decided_one_is_refused(ledger):
    cfg = SimpleNamespace(OPERATING_PROFILE="local_only")

    async def scenario(url):
        mg.guard("x", provider="local", model="m", purpose="t", cfg=cfg,
                 endpoint=mg.classify_endpoint("http://127.0.0.1:11434/v1", []))
        await mg.attempt_hook(_request(url))

    asyncio.run(scenario("http://127.0.0.1:11434/v1/chat/completions"))      # its own host: fine
    with pytest.raises(mg.EgressMismatch):
        asyncio.run(scenario("http://10.0.0.9:11434/v1/chat/completions"))


def test_localhost_must_resolve_to_loopback_only(ledger, monkeypatch):
    cfg = SimpleNamespace(OPERATING_PROFILE="local_only")

    async def scenario():
        mg.guard("x", provider="local", model="m", purpose="t", cfg=cfg,
                 endpoint=mg.classify_endpoint("http://localhost:11434/v1", []))
        await mg.attempt_hook(_request("http://localhost:11434/v1"))

    asyncio.run(scenario())

    async def hijacked(host, port):
        return False

    monkeypatch.setattr(mg, "_resolves_to_loopback_only", hijacked)
    with pytest.raises(mg.EgressMismatch):
        asyncio.run(scenario())


def test_a_send_time_refusal_is_explained_as_one():
    """The SDK wraps the hook's exception in a connection error; the turn must name the refusal."""
    decision = mg.EgressDecision(True, mg.Profile.LOCAL_ONLY, mg.DataClass.FINDINGS, "local", "m",
                                 "t")
    try:
        try:
            raise mg.EgressMismatch(decision, "the request goes to 10.0.0.9")
        except EgressDenied as inner:
            raise ConnectionError("Connection error.") from inner
    except ConnectionError as outer:
        text = llm.explain_error(outer, "local")
    assert text.startswith("Not sent:") and "10.0.0.9" in text


def test_the_url_parser_and_httpx_agree_on_every_loopback_verdict():
    """diff_parse.py: 1,900 URLs built from separators that split parsers; no URL the gateway
    calls loopback may make httpx connect anywhere else."""
    import httpx

    seps = ["@", "#", "?", "\\\\", "/", "%40", "%2f", "\\t", "\\n", " ", ";", ",", "%00", "。",
            "．", "․", ":", "[", "]"]
    hosts = ["127.0.0.1", "localhost", "evil.com", "[::1]", "a.localhost"]
    candidates = set()
    for a, b in itertools.product(hosts, hosts):
        for sep in seps:
            sep = sep.encode().decode("unicode_escape") if sep.startswith("\\\\") else sep
            candidates.update({f"http://{a}{sep}{b}/v1", f"http://u:p@{a}{sep}{b}:11434/v1",
                               f"http://{a}:11434{sep}@{b}/v1", f"http://{a}{sep}@{b}/v1"})
    checked = 0
    for url in sorted(candidates):
        if not mg.classify_endpoint(url, []).loopback:
            continue
        try:
            real = httpx.URL(url).host
        except Exception:  # noqa: BLE001 - httpx refuses it: nothing is sent
            continue
        checked += 1
        assert mg.is_loopback_host(real), (url, real)
    assert checked > 50


# --------------------------------------------------------------------------- the probe
@pytest.fixture()
def probe(monkeypatch):
    calls = []
    monkeypatch.setattr(llm, "_probe_url", lambda url, timeout: (calls.append(url), (True, ""))[1])
    monkeypatch.setattr(config, "LLM_PROVIDER", "local")
    llm._PROBE_CACHE.update(at=0.0, url="", ok=None, error="")
    yield calls
    llm._PROBE_CACHE.update(at=0.0, url="", ok=None, error="")


@pytest.mark.parametrize("url,profile", [
    ("http://gpu.lan:11434/v1", "frontier"),          # clear text to an undeclared host
    ("https://gpu.lan/v1", "local_only"),              # the profile refuses the endpoint
    ("http://127.0.0.1:11434/v1", "offline_deterministic"),
])
def test_the_probe_does_not_contact_an_endpoint_no_request_may_reach(probe, monkeypatch, url,
                                                                     profile):
    monkeypatch.setattr(config, "LOCAL_BASE_URL", url)
    monkeypatch.setattr(config, "OPERATING_PROFILE", profile)
    monkeypatch.setattr(config, "LOCAL_MODEL_HOSTS", [])
    ok, err = asyncio.run(llm.local_reachable())
    assert ok is False and err.startswith("not contacted:")
    assert probe == []


def test_the_probe_contacts_a_permitted_endpoint(probe, monkeypatch):
    monkeypatch.setattr(config, "LOCAL_BASE_URL", "https://gpu.lan/v1")
    monkeypatch.setattr(config, "OPERATING_PROFILE", "hybrid")
    assert asyncio.run(llm.local_reachable())[0] is True and probe == ["https://gpu.lan/v1"]


def test_the_probe_uses_no_proxy_and_follows_no_redirect(monkeypatch):
    capture, seen = _capture()
    redirect = _redirect_to(capture.server_address[1])
    ok, err = llm._probe_url(f"http://127.0.0.1:{redirect.server_address[1]}/v1", 3.0)
    assert ok is True and err == "HTTP 307"
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{capture.server_address[1]}")
    monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{capture.server_address[1]}")
    ok, _err = llm._probe_url("http://127.0.0.1:1/v1", 2.0)
    capture.shutdown()
    redirect.shutdown()
    assert ok is False and seen == []


# --------------------------------------------------------------------------- the profiles
class _Fake:
    def __init__(self):
        self.requests = []

    async def create(self, **kw):
        self.requests.append(kw)
        msg = SimpleNamespace(content="ok", tool_calls=None)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=None)


@pytest.mark.parametrize("url,hosts,profile,outcome", [
    ("https://example.com/v1", (), "local_only", "denied"),
    ("http://gpu.lan/v1", (), "frontier", "denied"),
    ("https://gpu.lan/v1", (), "frontier", "redacted"),
    ("http://gpu.lan/v1", ("gpu.lan",), "local_only", "redacted"),
    ("http://gpu.lan/v1", ("gpu.lan",), "offline_deterministic", "denied"),
    ("http://127.0.0.1:11434/v1", (), "offline_deterministic", "denied"),
    ("http://127.0.0.1:11434/v1", (), "local_only", "clear"),
])
def test_what_each_profile_lets_through(ledger, monkeypatch, url, hosts, profile, outcome):
    """claims.py: offline_deterministic let a model call through to a loopback or declared host."""
    monkeypatch.setattr(config, "OPERATING_PROFILE", profile)
    monkeypatch.setattr(config, "LOCAL_MODEL_HOSTS", list(hosts))
    provider = llm.LocalLLM.__new__(llm.LocalLLM)
    provider._base_url, provider._model, fake = url, "m", _Fake()
    provider._c = SimpleNamespace(chat=SimpleNamespace(completions=fake))
    if outcome == "denied":
        with pytest.raises(EgressDenied):
            asyncio.run(provider.complete("sys", [], f"key {SECRET} in FUN_00401000"))
        assert fake.requests == []
        return
    asyncio.run(provider.complete("sys", [], f"key {SECRET} in FUN_00401000"))
    sent = json.dumps(fake.requests[-1]["messages"])
    assert ("ZQXSECRET" in sent) is (outcome == "clear")


def test_the_settings_help_no_longer_says_every_profile():
    text = Settings.model_fields["local_model_hosts"].description
    assert "permitted by every profile" not in text and "offline_deterministic" in text


def test_the_summary_is_over_the_whole_ledger_not_a_window(ledger):
    """flood.py: a thousand loopback calls made `nothing_has_left_this_host` true again."""
    cfg = SimpleNamespace(OPERATING_PROFILE="frontier")
    mg.guard("a finding", provider="anthropic", model="m", purpose="t", cfg=cfg)
    for _ in range(1100):
        mg.guard("x", provider="local", model="m", purpose="t", cfg=cfg)
    summary = mg.summary()
    assert summary["nothing_has_left_this_host"] is False and summary["requests_sent"] == 1
    assert summary["window"] == "entire ledger" and summary["entries_considered"] == 1101


# --------------------------------------------------------------------------- the harness route
@pytest.fixture()
def api(ledger, monkeypatch):
    from fastapi.testclient import TestClient

    from reforge import agent_bridge, server

    monkeypatch.setattr(agent_bridge, "_decl_times", {})
    with TestClient(server.app) as client:
        client.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield client


def _declare(api, **kw):
    body = {"tool": "retrace_findings", "data_class": "findings", "payload_chars": 100,
            "sent_chars": 100, "redactions": 1, **kw}
    return api.post("/api/v1/egress/harness", json=body)


@pytest.mark.parametrize("field,value", [
    ("data_class", "whatever"), ("tool", "<img src=x onerror=alert(1)>"), ("tool", "x" * 81),
    ("payload_chars", 10 ** 15), ("redactions", 10 ** 15), ("project_id", "../x"),
    ("redactions", 11),            # eleven masks cannot fit in 100 characters
])
def test_the_harness_route_rejects_what_retrace_mcp_cannot_send(api, field, value):
    """flood.py: an HTML tool name and 10**15 redactions were recorded as given."""
    assert _declare(api, **{field: value}).status_code == 422


def test_the_harness_route_is_rate_limited_on_its_own(api, monkeypatch):
    from reforge import agent_bridge

    monkeypatch.setattr(agent_bridge, "_DECL_RATE", 3)
    codes = [_declare(api).status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]


def test_declaring_egress_is_its_own_permission():
    from reforge import route_policy
    from reforge.identity import ROLE_PERMISSIONS, Permission, Role

    assert route_policy.ROUTE_PERMISSIONS[("POST", "/api/egress/harness")] == \
        Permission.EGRESS_DECLARE.value
    assert Permission.EGRESS_DECLARE in ROLE_PERMISSIONS[Role.ANALYST]
    for role in (Role.READ_ONLY, Role.REVIEWER):
        assert Permission.EGRESS_DECLARE not in ROLE_PERMISSIONS[role]


def test_a_reader_without_the_permission_cannot_declare(api, monkeypatch):
    from reforge import server
    from reforge.identity import Principal, Role

    monkeypatch.setattr(server, "principal_of",
                        lambda request: Principal("reader", roles=frozenset({Role.READ_ONLY})))
    assert _declare(api).status_code == 403


def test_other_projects_harness_entries_are_hidden(api, monkeypatch):
    from reforge import server
    from reforge.identity import Principal, Role

    _declare(api, project_id="")
    mg.record(mg.EgressDecision(True, mg.Profile.FRONTIER, mg.DataClass.FINDINGS,
                                "external_harness", "", "harness:retrace_findings",
                                extra={"project": "pAlice", "remote": True, "off_host": True}))
    monkeypatch.setattr(server.store, "get", lambda pid: SimpleNamespace(
        owner="alice", members={}) if pid == "pAlice" else None)
    monkeypatch.setattr(server, "principal_of",
                        lambda request: Principal("bob", roles=frozenset({Role.READ_ONLY})))
    entries = api.get("/api/egress").json()["entries"]
    assert [e["detail"].get("project") for e in entries] == [""]


# --------------------------------------------------------------------------- retrace_mcp
def _bridge(monkeypatch, tmp_path, answer, payload=None):
    import requests as real_requests

    spec = importlib.util.spec_from_file_location("retrace_mcp_review",
                                                  ROOT / "servers" / "retrace_mcp.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    calls = []

    class _Resp:
        def __init__(self, p, status=200):
            self._p, self.status_code, self.text = p, status, json.dumps(p)

        def json(self):
            return self._p

    def request(method, url, json=None, **kw):
        path = url.rsplit("/api/v1", 1)[1]
        calls.append((path, json))
        if path == "/egress/harness":
            return _Resp(answer(json) if callable(answer) else answer)
        if path.endswith("/raw-export"):
            return _Resp({"markdown": f"# dump\npassword=hunter2 {S} FUN_00401000 {{ x; }}\n"
                                      + "A" * 9000, "bytes": 9100})
        return _Resp(payload if payload is not None else {"ok": True, "marker": S})

    monkeypatch.setattr(module, "requests", types.SimpleNamespace(
        request=request, ConnectionError=real_requests.ConnectionError,
        Timeout=real_requests.Timeout))
    monkeypatch.delenv("RETRACE_PROJECT", raising=False)
    monkeypatch.setenv(module.EXPORT_DIR_ENV, str(tmp_path / "exports"))
    return module, calls


def _tool_error(call) -> str:
    """The ToolError a retrace_mcp tool raises: since R2-13 a refusal is `isError`."""
    from mcp.server.fastmcp.exceptions import ToolError

    with pytest.raises(ToolError) as exc:
        call()
    return str(exc.value)


def test_a_refused_raw_export_writes_nothing(monkeypatch, tmp_path):
    """rawexport.py: under local_only the unredacted dump was on disk before ReTrace was asked."""
    bridge, calls = _bridge(monkeypatch, tmp_path, {"allowed": False,
                                                    "reason": "nothing may leave the host"})
    out = _tool_error(lambda: bridge.retrace_raw_export(save_to="x.md", project="p0a1b2"))
    assert out.startswith("refused: the export was not written") and S not in out
    assert not (tmp_path / "exports" / "x.md").exists()
    dump = [c for c in calls if c[0] == "/egress/harness"][0][1]
    assert dump["tool"] == "retrace_raw_export.file" and dump["data_class"] == "artifact_bytes"


def test_an_allowed_raw_export_is_declared_before_it_is_written(monkeypatch, tmp_path):
    bridge, calls = _bridge(monkeypatch, tmp_path, {"allowed": True})
    out = json.loads(bridge.retrace_raw_export(save_to="x.md", project="p0a1b2"))
    assert Path(out["saved_to"]).read_text(encoding="utf-8").startswith("# dump")
    assert [c[0] for c in calls] == ["/projects/p0a1b2/raw-export", "/egress/harness",
                                     "/egress/harness"]


@pytest.mark.parametrize("tool,kwargs", [
    ("retrace_add_finding", {"title": "t", "cwe": "CWE-1", "location": "l", "plain": "p",
                             "description": "d"}),
    ("retrace_record_evidence", {"tool": "manual:x", "output": "o"}),
    ("retrace_record_dataflow", {"source": "recv", "sink": "strcpy"}),
    ("retrace_set_phase", {"phase": "triage"}),
])
def test_a_withheld_write_says_it_was_applied(monkeypatch, tmp_path, tool, kwargs):
    """F3: "withheld" after a write made the harness retry it, and the retry wrote again."""
    bridge, _calls = _bridge(monkeypatch, tmp_path, {"allowed": False, "reason": "no"})
    out = getattr(bridge, tool)(project="p0a1b2", **kwargs)
    assert out.startswith(f"done: {tool} was applied") and "Do not repeat" in out
    assert S not in out


def test_a_refused_write_is_not_called_applied(monkeypatch, tmp_path):
    bridge, _calls = _bridge(monkeypatch, tmp_path, {"allowed": False, "reason": "no"},
                             payload={"error": {"message": "finding rejected"}})
    out = _tool_error(lambda: bridge.retrace_add_finding(
        title="t", cwe="CWE-1", location="l", plain="p", description="d", project="p0a1b2"))
    assert out.startswith("ReTrace refused retrace_add_finding")
    assert "applied" not in out and "Do not repeat" not in out
    # ReTrace's reason is its data: the profile refused it, so only the tool name is said.
    assert "finding rejected" not in out and "withheld" in out


def test_a_long_findings_list_is_findings_not_an_artifact_extract(monkeypatch, tmp_path):
    """Mission condition 2: hybrid withheld findings because of their length."""
    bridge, _calls = _bridge(monkeypatch, tmp_path, {"allowed": True})
    gw = bridge._gateway()
    rows = "\n".join(f'{{"title": "Weak crypto in module {i}", "status": "HYPOTHESIS", '
                     f'"severity": "MEDIUM", "cwe": "CWE-327"}}' for i in range(300))
    assert len(rows) > mg.BULK_EXTRACT_CHARS
    assert bridge._data_class("retrace_findings", rows, gw[1]) == "findings"
    assert bridge._data_class("retrace_projects", "[]", gw[1]) == "metadata"
    # The shape does not launder content: code in a "findings" answer is still code.
    code = rows + "\nundefined4 FUN_00401250(char *p) { strcpy(local_108, p); return 0; }"
    assert bridge._data_class("retrace_findings", code, gw[1]) == "derived_analysis"
    # Free-text tools keep the size rule.
    assert bridge._data_class("retrace_list_evidence", rows, gw[1]) == "artifact_bytes"


def test_a_withheld_read_says_how_to_ask_for_less(monkeypatch, tmp_path):
    bridge, _calls = _bridge(monkeypatch, tmp_path, {"allowed": False, "reason": "no"})
    out = _tool_error(lambda: bridge.retrace_findings(project="p0a1b2"))
    assert out.startswith("withheld:") and "min_severity=" in out


def test_under_hybrid_a_long_findings_list_reaches_the_harness(api, monkeypatch, tmp_path):
    monkeypatch.setattr(config, "OPERATING_PROFILE", "hybrid")

    def through_api(body):
        return api.post("/api/v1/egress/harness", json=body).json()

    rows = [{"title": f"Weak crypto in module {i}", "status": "HYPOTHESIS",
             "severity": "MEDIUM", "cwe": "CWE-327"} for i in range(300)]
    from reforge import server

    pid = server.store.create().id
    bridge, _calls = _bridge(monkeypatch, tmp_path, through_api, payload={"findings": rows})
    out = bridge.retrace_findings(project=pid)
    assert not out.startswith("withheld"), out
    assert "Weak crypto in module 0" in out


# --------------------------------------------------------------------------- artifact scope
def test_parse_artifact_respects_the_artifact_scope(monkeypatch, tmp_path):
    """scope.py: an explicit procmon parser turned the deployment role's out-of-scope notes file
    into an XML error message quoting it."""
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "SAFETY_MODE", "assisted")

    class Host(H._Host):
        def __init__(self):
            super().__init__()
            self.tools["procmon__procmon_load_xml"] = SimpleNamespace(
                risk_class="safe_read", schema={"type": "object",
                                                "properties": {"path": {"type": "string"}}})

    s = Session(name="scope")
    notes = H._upload(s, "notes.txt", f"db password {S}_hunter2")
    s.active_role = team.load_roles()["deployment"]
    host = Host()
    out = asyncio.run(agent._dispatch(s, host, H._Registry(host), ToolCall(
        "c2", "parse_artifact", {"artifact_id": notes["id"], "tool": "procmon__procmon_load_xml"})))
    assert out["is_error"] and "may not read artifact" in out["content"]
    assert host.calls == [] and S not in out["content"]


# --------------------------------------------------------------------------- the support bundle
class _BundleLLM:
    available = True

    def __init__(self):
        self.step = 0

    async def run(self, system, messages, tools, delta):
        self.step += 1
        if self.step == 1:          # a tool name the model made up
            return TurnResult(tool_calls=[ToolCall("c0", f"{S}_AcmeVault_unoffered", {"x": 1})])
        if self.step == 2:
            return TurnResult(tool_calls=[ToolCall("c1", "exploitability", {
                "vuln_class": f"{S}_vulnclass", "reachable": "yes"})])
        if self.step == 3:
            return TurnResult(tool_calls=[ToolCall("c2", "ghidra__decompile_function", {
                f"{S}_argkey": "v", "name": "main"})])
        raise RuntimeError(f"provider exploded on {S}_exception_text")


def test_no_content_reaches_the_bundle_through_any_logger(ledger, monkeypatch, settings_restored):
    """bundle_e2e.py, through the HTTP route: file name, made-up tool name, vuln_class, argument
    key, tool and provider exception text, local_base_url credentials and host, external roots."""
    from fastapi.testclient import TestClient

    from reforge import artifacts as A
    from reforge import server

    class Host(H._Host):
        async def call(self, q, args):
            raise RuntimeError(f"{S}_tool_exception host failure")

    base = logging.getLogger("reforge")
    saved_level = base.level
    base.setLevel(logging.DEBUG)
    monkeypatch.setattr(server._RECENT_LOGS, "_lines", [])
    monkeypatch.setattr(config, "WORKSPACE_DIR", ledger)
    config.SETTINGS = Settings(local_base_url=f"https://bob:{S}pw" "@gpu-" f"{S}.example/v1",
                               external_roots=[f"/cases/{S}"],
                               local_model_hosts=[f"lab-{S}.lan"])
    config._export()
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    monkeypatch.setattr(config, "LLM_PROVIDER", "local")
    monkeypatch.setattr(config, "VERBOSE", True)
    monkeypatch.setattr(agent, "llm_first_active", lambda: True)
    monkeypatch.setattr(agent, "get_llm", lambda route=None: _BundleLLM())
    try:
        with TestClient(server.app) as client:
            client.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
            s = Session(name="bundle")
            A.store_stream(s.id, f"{S}_AcmeBank_prod_dump.txt", io.BytesIO(b"hello"))
            s.loaded_tools = {"ghidra__decompile_function"}
            host = Host()
            asyncio.run(agent.run_turn(s, host=host, registry=H._Registry(host),
                                       user_text=f"Assess {S}_operator please"))
            data = client.get("/api/support-bundle").content
    finally:
        base.setLevel(saved_level)
    archive = zipfile.ZipFile(io.BytesIO(data))
    leaks = [(name, line) for name in archive.namelist()
             for line in archive.read(name).decode("utf-8", "replace").splitlines()
             if S.lower() in line.lower()]
    assert leaks == []
    configuration = json.loads(archive.read("configuration.json"))
    assert configuration["local_model_hosts"] == "«1 host(s)»"
    # No digest of the host (H5 re-check): an unkeyed hash of a short name is guessable.
    assert configuration["local_base_url"] == "https://«non-loopback host»"


def test_a_schema_violation_quoting_values_stays_off_the_ring(monkeypatch):
    from reforge import mcp_host, mcp_manifest, policy, server

    monkeypatch.setattr(server._RECENT_LOGS, "_lines", [])
    host = mcp_host.MCPHost({})
    host.tools["s__t"] = SimpleNamespace(server="s", schema={}, risk_class="safe_read")
    host._conns["s"] = object()
    monkeypatch.setattr(policy, "is_allowed", lambda *a: (True, ""))

    def violate(*a, **k):
        raise mcp_manifest.SchemaViolation("arguments", "s__t", [f"'{S}_value' is not an int"])

    monkeypatch.setattr(mcp_manifest, "validate_against", violate)
    out = asyncio.run(host.call("s__t", {"n": f"{S}_value"}))
    assert out.get("schema_violation")
    assert not [line for line in server._RECENT_LOGS.lines() if S in line]
    assert any("arguments do not match its schema" in line for line in server._RECENT_LOGS.lines())


def test_every_content_logger_is_under_the_root_the_ring_drops():
    for path in ("reforge/artifacts.py", "reforge/mcp_host.py"):
        assert 'getLogger("reforge.content.' in (ROOT / path).read_text(encoding="utf-8")
    assert agent.CONTENT_LOGGER.startswith(agent.CONTENT_LOGGER_ROOT + ".")
    from reforge import server
    assert server._RingLogHandler.CONTENT_LOGGERS == (agent.CONTENT_LOGGER_ROOT,)


# --------------------------------------------------------------------------- token and URLs
def test_the_access_log_masks_the_bootstrap_token():
    """F7: `GET /?token=…` reached uvicorn's access log verbatim."""
    from reforge import server  # noqa: F401 - installs the filter

    token = "tok" "en-ab12cd34ef56gh78ij90"
    record = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1,
                               '%s - "%s %s HTTP/%s" %d',
                               ("127.0.0.1:5000", "GET", f"/?token={token}&x=1", "1.1", 302), None)
    assert logging.getLogger("uvicorn.access").filter(record)
    message = record.getMessage()
    assert token not in message and "token=***&x=1" in message


def test_credentials_in_the_local_url_are_never_shown(monkeypatch):
    from fastapi.testclient import TestClient

    from reforge import server

    url = "https://bob:pw-" "zqx@gpu.example/v1"
    monkeypatch.setattr(config, "LLM_PROVIDER", "local")
    monkeypatch.setattr(config, "LOCAL_BASE_URL", url)
    monkeypatch.setattr(llm, "local_reachable", lambda timeout=2.0: asyncio.sleep(0, (False, "x")))
    with TestClient(server.app) as client:
        client.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        status = client.get("/api/status").json()
    assert status["llm_base_url"] == "https://gpu.example/v1"
    text = llm.explain_error(type("APIConnectionError", (Exception,), {})("Connection error."),
                             "local")
    assert "pw-zqx" not in text and "https://gpu.example/v1" in text


# --------------------------------------------------------------------------- settings
@pytest.fixture()
def settings_api(ledger, settings_restored):
    from fastapi.testclient import TestClient

    from reforge import server

    with TestClient(server.app) as client:
        client.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield client


def test_local_only_refuses_an_endpoint_every_call_would_refuse(settings_api):
    """Mission condition 1: the LAN setup is decided, and explained, where it is typed."""
    config.SETTINGS = Settings(operating_profile="local_only")
    config._export()
    before = config.SETTINGS.local_base_url
    resp = settings_api.post("/api/settings", json={"local_base_url": "https://gpu.example/v1"})
    assert resp.status_code == 400 and "local_model_hosts" in resp.json()["error"]["message"]
    assert config.SETTINGS.local_base_url == before
    ok = settings_api.post("/api/settings", json={"local_base_url": "https://gpu.example/v1",
                                                  "local_model_hosts": ["https://gpu.example"]})
    assert ok.status_code == 200
    body = ok.json()
    assert body["local_model_hosts"] == ["gpu.example"] and body["local_endpoint_problem"] == ""


def test_other_profiles_apply_and_report_the_problem(settings_api):
    config.SETTINGS = Settings(operating_profile="frontier")
    config._export()
    body = settings_api.post("/api/settings", json={"local_base_url": "http://gpu.lan/v1"}).json()
    assert "clear text" in body["local_endpoint_problem"]
    assert settings_api.get("/api/settings").json()["local_endpoint_problem"]


def test_the_startup_warning_runs_for_an_auto_resolved_local_provider(ledger, settings_restored,
                                                                      monkeypatch):
    from fastapi.testclient import TestClient

    from reforge import server

    config.ANTHROPIC_API_KEY = ""
    config.SETTINGS = Settings(llm_provider="auto", operating_profile="local_only",
                               local_base_url="https://gpu.example/v1")
    config._export()
    assert config.LLM_PROVIDER == "local"
    monkeypatch.setattr(server._RECENT_LOGS, "_lines", [])
    with TestClient(server.app):
        pass
    assert any("Local model endpoint: every model request will be refused" in line
               for line in server._RECENT_LOGS.lines())


# --------------------------------------------------------------------------- the approval card
NODE = H.NODE


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_the_card_shows_spawn_args_and_scripts_and_makes_the_invisible_visible():
    import subprocess

    prelude = "\n".join([H._js_const("const APPROVAL_COMMAND_LONG"),
                         H._js_function("approvalCommand"),
                         H._js_const("const APPROVAL_PAYLOAD_KEYS"),
                         H._js_function("approvalPayloads"), H._js_function("visibleText")])
    script = prelude + """
const out = {
  frida: approvalPayloads("frida__trace_sinks", {target: "a.exe", args: "--evil; rm -rf ~"}),
  script: approvalPayloads("frida__run", {script: "send(1)", expression: "1+1"}),
  dbg: approvalPayloads("x64dbg__ExecCommand", {cmd: "bp 1\\ng"}),
  none: approvalPayloads("ghidra__decompile_function", {name: "main"}),
  bidi: visibleText("exec('\\u202Efdp.exe')\\u200B\\nnext\\tline"),
};
process.stdout.write(JSON.stringify(out));
"""
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    out = json.loads(res.stdout)
    assert out["frida"] == [{"label": "Arguments", "text": "--evil; rm -rf ~", "long": False}]
    assert [p["label"] for p in out["script"]] == ["Script", "Expression"]
    assert out["dbg"][0]["label"] == "Command" and out["dbg"][0]["text"] == "bp 1\ng"
    assert out["none"] == []
    assert out["bidi"] == "exec('⟨U+202E⟩fdp.exe')⟨U+200B⟩\nnext\tline"


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_tag_characters_are_made_visible_whole():
    """Re-check: U+E0000-E007F (invisible ASCII look-alikes) passed; without `u` they would be
    split into surrogates."""
    import subprocess

    script = H._js_function("visibleText") + """
const tagged = "run" + String.fromCodePoint(0xE0072, 0xE006D) + "!" + String.fromCodePoint(0xE0101);
process.stdout.write(JSON.stringify(visibleText(tagged)));
"""
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    assert json.loads(res.stdout) == "run⟨U+E0072⟩⟨U+E006D⟩!⟨U+E0101⟩"
    assert "/gu," in H._js_function("visibleText")


# --------------------------------------------------------------------------- re-check: hook.py
def test_a_later_unguarded_request_does_not_ride_on_an_old_decision(ledger, monkeypatch):
    """hook.py: after one guarded call, a second request in the same task to the same host passed
    the send-time check and was recorded as a "retry" with the first payload's class."""
    capture, seen = _capture()
    provider = _real_local(monkeypatch, f"http://127.0.0.1:{capture.server_address[1]}/v1",
                           profile="frontier")

    async def scenario():
        assert await provider.complete("s", [], "hello") == "ok"
        with pytest.raises(EgressDenied):
            await provider._c._client.post(
                f"http://127.0.0.1:{capture.server_address[1]}/v1/b",
                content=b"UNGUARDED second request")

    asyncio.run(scenario())
    capture.shutdown()
    sent = _split_probe(seen)
    assert len(sent) == 1 and "UNGUARDED" not in sent[0][2]
    assert len(_payload_entries()) == 1


def test_one_decision_covers_one_request_and_its_retries(ledger):
    """hook.py, literally: guard once, then two posts to different paths on the same client."""
    capture, seen = _capture()
    base = f"http://127.0.0.1:{capture.server_address[1]}/v1"

    async def stale():
        client = mg.http_client(timeout=5, trust_env=False)
        mg.guard("x", provider="local", model="m", purpose="t",
                 cfg=SimpleNamespace(OPERATING_PROFILE="frontier"),
                 endpoint=mg.classify_endpoint(base, []))
        await client.post(base + "/a", content=b"guarded")
        await client.post(base + "/a", content=b"guarded")        # a retry of the same request
        with pytest.raises(mg.EgressMismatch):
            await client.post(base + "/b", content=b"UNGUARDED second request")

    asyncio.run(stale())
    capture.shutdown()
    assert [s[1] for s in seen] == ["/v1/a", "/v1/a"]
    assert [e["detail"].get("attempt", 1) for e in reversed(mg.ledger())] == [1, 2]


def test_a_cloud_request_through_a_proxy_is_a_tunnel(ledger, monkeypatch):
    """hook.py, first half: with an HTTPS proxy the cloud client only sends CONNECT to it; the
    payload is inside TLS to the decided destination."""
    import socketserver as _ss

    lines = []

    class Proxy(_ss.StreamRequestHandler):
        def handle(self):
            lines.append(self.rfile.readline().decode("utf-8", "replace").strip())
            self.wfile.write(b"HTTP/1.1 502 no\r\nContent-Length: 0\r\n\r\n")

    srv = _ss.ThreadingTCPServer(("127.0.0.1", 0), Proxy)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    for var in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{srv.server_address[1]}")

    async def cloud():
        client = mg.http_client(timeout=5, trust_env=True)
        mg.guard("a finding", provider="anthropic", model="m", purpose="t",
                 cfg=SimpleNamespace(OPERATING_PROFILE="frontier"),
                 endpoint=mg.classify_endpoint("https://api.anthropic.com", provider="anthropic"))
        try:
            await client.post("https://api.anthropic.com/v1/messages", content=b"PAYLOAD")
        except Exception:  # noqa: BLE001 - the stand-in proxy refuses the tunnel
            pass
        finally:
            mg.end_send()

    asyncio.run(cloud())
    srv.shutdown()
    assert lines == ["CONNECT api.anthropic.com:443 HTTP/1.1"]


# --------------------------------------------------------------------------- re-check: broad nets
@pytest.mark.parametrize("entry,broad", [
    ("10.0.0.0/8", True), ("10.20.0.0/16", False), ("10.20.0.0/24", False),
    ("8.8.8.0/24", True), ("0.0.0.0/0", True), ("fd00::/8", True), ("fd12:3456:789a::/48", False),
    ("2001:db8::/48", False), ("2606:4700::/48", True), ("8.8.8.8", False), ("gpu.lan", False),
])
def test_what_counts_as_a_broad_model_network(entry, broad):
    from reforge.settings import broad_model_hosts

    assert (broad_model_hosts([entry]) == [entry]) is broad


def test_a_team_install_drops_broad_networks_and_a_workstation_is_warned():
    team_s = Settings(deployment_profile="team", local_model_hosts=["10.0.0.0/8", "gpu.lan"])
    assert team_s.local_model_hosts == ["gpu.lan"]
    ws = Settings(local_model_hosts=["10.0.0.0/8", "gpu.lan"])
    assert ws.local_model_hosts == ["10.0.0.0/8", "gpu.lan"]
    assert "broad or public network" in ws.local_model_hosts_warning()
    assert Settings(local_model_hosts=["10.20.0.0/24"]).local_model_hosts_warning() == ""


def test_a_runtime_change_refuses_a_broad_network_on_team(settings_restored):
    """What POST /api/settings calls (it answers the ValueError with a 400). Driven directly: a
    `team` install refuses the local identity the test client would use."""
    config.SETTINGS = Settings(deployment_profile="team", local_model_hosts=["gpu.lan"])
    config._export()
    with pytest.raises(ValueError) as exc:
        config.apply_runtime(local_model_hosts=["8.8.0.0/16"])
    assert "broad or public" in str(exc.value)
    assert config.SETTINGS.local_model_hosts == ["gpu.lan"]


def test_the_settings_route_warns_a_workstation(settings_api):
    config.SETTINGS = Settings()
    config._export()
    body = settings_api.post("/api/settings", json={"local_model_hosts": ["10.0.0.0/8"]}).json()
    assert body["local_model_hosts"] == ["10.0.0.0/8"]
    assert "broad or public network" in body["local_model_hosts_warning"]


# --------------------------------------------------------------------------- re-check: bundle_e2e2
def test_egress_refusals_and_dropped_hosts_stay_off_the_ring(ledger, monkeypatch):
    """bundle_e2e2.py: llm_schema logged EgressDenied's text (naming the host), and the
    local_model_hosts validator logged the dropped entries, on captured loggers."""
    from pydantic import BaseModel

    from reforge import llm_schema, server, support_bundle

    monkeypatch.setattr(server._RECENT_LOGS, "_lines", [])
    monkeypatch.setattr(config, "OPERATING_PROFILE", "local_only")
    monkeypatch.setattr(config, "LOCAL_MODEL_HOSTS", [])
    monkeypatch.setattr(config, "LOCAL_BASE_URL", f"https://{S.lower()}-gpu.acmebank.example/v1")
    provider = llm.LocalLLM.__new__(llm.LocalLLM)
    provider._base_url, provider._model = config.LOCAL_BASE_URL, "m"
    provider._c = SimpleNamespace(chat=SimpleNamespace(completions=_Fake()))

    class M(BaseModel):
        x: int

    with pytest.raises(Exception):
        asyncio.run(llm_schema.structured(provider, M, system="s", user="u", prompt_version="1",
                                          provider="local", model_name="m"))
    Settings(local_model_hosts=[f"{S} lab box", "gpu.lan"])
    lines = server._RECENT_LOGS.lines()
    assert any("failed: EgressDenied" in line for line in lines)
    assert any("ignored 1 entry" in line for line in lines)
    text = H._zip_text(support_bundle.build(recent_logs=lines))
    assert S.lower() not in text.lower()
