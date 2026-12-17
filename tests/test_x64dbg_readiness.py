"""P2-1: the x64dbg bridge's plugin readiness, probed like the Ghidra plugin's.

The bridge connects whether or not x64dbg runs, so "connected" said nothing about the plugin:
the dynamic role spent turns on "Request failed" and the report's scope limits called the
debugger available. The host now asks the plugin itself (one bounded, cached GET of the endpoint
the bridge reads), on this machine only; a plugin on another machine is "connected" with a
reason that says nobody checked. A fake HTTP server stands in for the plugin: no x64dbg runs.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from reforge import mcp_host, report_pt, team

ROOT = Path(__file__).resolve().parent.parent


class _Conn:
    connected, error, missing = True, None, ""


class _Plugin:
    """A fake x64dbg HTTP plugin on 127.0.0.1: answers `body` with `status`, counts requests."""

    def __init__(self, body: bytes = b'{"isRunning": false}', status: int = 200):
        self.body, self.status, self.paths = body, status, []
        plugin = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802 - the http.server API
                plugin.paths.append(self.path)
                self.send_response(plugin.status)
                self.send_header("Content-Length", str(len(plugin.body)))
                self.end_headers()
                self.wfile.write(plugin.body)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


def _closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _host(url=None, name="x64dbg", args=None, allow=False):
    spec = {"command": "python", "args": args or ["servers/x64dbg.py"]}
    if url:
        spec["env"] = {"X64DBG_URL": url}
    if allow:
        spec.setdefault("env", {})["X64DBG_ALLOW_REMOTE"] = "1"
    host = mcp_host.MCPHost({name: spec})
    host._conns = {name: _Conn()}
    return host


@pytest.fixture(autouse=True)
def no_probe_cache(monkeypatch):
    monkeypatch.setattr(mcp_host, "_X64DBG_PROBES", {})
    monkeypatch.setattr(mcp_host, "_PROBES", {})


# --------------------------------------------------------------------------- the probe
def test_a_bridge_whose_plugin_answers_is_connected():
    with _Plugin() as plugin:
        assert _host(plugin.url).server_state("x64dbg") == ("connected", "")
        assert plugin.paths == ["/IsDebugActive"], "the bridge's own cheap read, once"


def test_a_plugin_that_answers_in_text_is_up():
    with _Plugin(body=b"false") as plugin:
        assert _host(plugin.url).server_state("x64dbg") == ("connected", "")


def test_a_bridge_whose_plugin_is_down_is_degraded():
    state = _host(f"http://127.0.0.1:{_closed_port()}/").server_state("x64dbg")
    assert state == ("degraded", mcp_host.X64DBG_PLUGIN_DOWN)
    assert state[1] == ("the x64dbg plugin is not answering; open the target in x64dbg with the "
                        "HTTP plugin loaded")


@pytest.mark.parametrize("status,body", [
    (404, b"<html>404: Not Found</html>"),          # Jupyter's default port is 8888 too
    (200, b'{"version": "6.0"}'),                   # another program's JSON
    (302, b""),
])
def test_another_program_on_the_port_is_not_the_plugin(status, body):
    with _Plugin(body=body, status=status) as plugin:
        assert _host(plugin.url).server_state("x64dbg") == (
            "degraded", mcp_host.X64DBG_PLUGIN_FOREIGN)


def test_a_port_that_accepts_and_says_nothing_is_bounded():
    with socket.socket() as listener:                      # accepts (backlog), never answers
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        url = f"http://127.0.0.1:{listener.getsockname()[1]}/"
        started = time.monotonic()
        assert mcp_host.x64dbg_plugin_probe(url) == "down"
        assert time.monotonic() - started < mcp_host.X64DBG_PROBE_TIMEOUT + 1.5
    assert mcp_host.X64DBG_PROBE_TIMEOUT <= 1.0


def test_the_probe_uses_the_base_url_path_and_no_proxy(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{_closed_port()}/")
    monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{_closed_port()}/")
    with _Plugin() as plugin:
        assert mcp_host.x64dbg_plugin_probe(plugin.url + "x64/") == "up"
        assert plugin.paths == ["/x64/IsDebugActive"]


def test_the_plugin_is_asked_again_once_the_cache_expires(monkeypatch):
    """x64dbg may start after the bridge: a later report sees it; within the TTL it is not
    asked again (the Servers panel and every role report ask)."""
    clock = [1000.0]
    monkeypatch.setattr(mcp_host.time, "monotonic", lambda: clock[0])
    with _Plugin(body=b"<html>not yet</html>", status=404) as plugin:
        host = _host(plugin.url)
        assert host.server_state("x64dbg")[0] == "degraded"
        plugin.status, plugin.body = 200, b'{"isRunning": true}'
        clock[0] += mcp_host.PLUGIN_PROBE_TTL / 2
        assert host.server_state("x64dbg")[0] == "degraded"          # cached
        assert len(plugin.paths) == 1
        clock[0] += mcp_host.PLUGIN_PROBE_TTL
        assert host.server_state("x64dbg") == ("connected", "")      # asked again
        assert len(plugin.paths) == 2


def test_a_remote_plugin_is_never_probed_and_refused_unless_remote_use_is_on(monkeypatch):
    """The bridge refuses a plugin on another machine (plain HTTP) without X64DBG_ALLOW_REMOTE;
    with it, the server is connected and its readiness unknown."""
    monkeypatch.setattr(mcp_host, "x64dbg_plugin_probe",
                        lambda url: pytest.fail("a remote plugin must never be probed"))
    assert _host("http://10.0.0.5:8888/").server_state("x64dbg") == (
        "degraded", mcp_host.X64DBG_REMOTE_REFUSED)
    assert _host("http://10.0.0.5:8888/", allow=True).server_state("x64dbg") == (
        "connected", mcp_host.X64DBG_PLUGIN_UNKNOWN)
    assert "not checked" in mcp_host.X64DBG_PLUGIN_UNKNOWN
    assert "X64DBG_ALLOW_REMOTE to 1" in mcp_host.X64DBG_REMOTE_REFUSED
    # The client deliverable keeps the fact, not the advice.
    assert report_pt._client_reasons([mcp_host.X64DBG_REMOTE_REFUSED]) == [
        "the x64dbg plugin is on another machine and remote use is not turned on, so the bridge "
        "refuses every call"]


@pytest.mark.parametrize("args,env,allowed", [
    (["servers/x64dbg.py"], {}, False),
    (["servers/x64dbg.py"], {"X64DBG_ALLOW_REMOTE": "1"}, True),
    (["servers/x64dbg.py"], {"X64DBG_ALLOW_REMOTE": " Yes "}, True),
    (["servers/x64dbg.py"], {"X64DBG_ALLOW_REMOTE": "0"}, False),
    (["servers/x64dbg.py", "--allow-remote-x64dbg"], {}, True),
    (["servers/x64dbg.py", "http://10.0.0.5:8888/", "--allow-remote-x64dbg"], {}, True),
    # Not a serving command line: the bridge runs its CLI and reads neither.
    (["servers/x64dbg.py", "RegisterGet", "--allow-remote-x64dbg"], {}, False),
])
def test_remote_use_is_read_as_the_bridge_reads_it(args, env, allowed):
    assert mcp_host._x64dbg_bridge("x64dbg", {"args": args, "env": env})[1] is allowed


def test_entry_env_names_are_matched_as_the_platform_does(monkeypatch):
    """Windows reads environment names without regard to case; POSIX does not, and neither does
    the bridge there, so a lower-case name is not read on POSIX."""
    spec = {"args": ["servers/x64dbg.py"],
            "env": {"x64dbg_url": "http://127.0.0.1:9/", "X64dbg_Allow_Remote": "1"}}
    monkeypatch.setattr(mcp_host.os, "name", "nt")
    assert mcp_host._x64dbg_bridge("x64dbg", spec) == ("http://127.0.0.1:9/", True)
    monkeypatch.setattr(mcp_host.os, "name", "posix")
    assert mcp_host._x64dbg_bridge("x64dbg", spec) == ("http://127.0.0.1:8888/", False)


class _Drip:
    """A listener on 127.0.0.1 that answers one byte every `pause` seconds: `mode` is "status"
    (the status line itself), "headers" (endless headers) or "body" (a body that never ends)."""

    def __init__(self, mode, pause=0.1):
        self.mode, self.pause = mode, pause
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.url = f"http://127.0.0.1:{self.sock.getsockname()[1]}/"
        self.stop = threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        try:
            conn, _ = self.sock.accept()
        except OSError:
            return
        with conn:
            conn.recv(4096)
            stream = {"status": b"HTTP/1.1 200 OK" * 100,
                      "headers": b"HTTP/1.1 200 OK\r\n" + b"X: y\r\n" * 2000,
                      "body": b"HTTP/1.1 200 OK\r\nContent-Length: 4000\r\n\r\n"
                              + b"a" * 4000}[self.mode]
            for i in range(len(stream)):
                if self.stop.is_set():
                    return
                try:
                    conn.send(stream[i:i + 1])
                except OSError:
                    return
                time.sleep(self.pause)

    def close(self):
        self.stop.set()
        self.sock.close()


@pytest.mark.parametrize("mode", ["status", "headers", "body"])
def test_an_answer_dripped_a_byte_at_a_time_cannot_stretch_the_probe(mode):
    """Review PoC (drip.py): `http.client`'s timeout is per socket operation, so a listener that
    sent a byte every 0.4 s kept the probe, and the API's event loop, for hours."""
    drip = _Drip(mode)
    try:
        started = time.monotonic()
        assert mcp_host.x64dbg_plugin_probe(drip.url) == "down"
        assert time.monotonic() - started < mcp_host.X64DBG_PROBE_TIMEOUT + 0.5
        assert mcp_host._X64DBG_PROBES[drip.url][1] == "down", "the overrun is cached"
    finally:
        drip.close()


def test_a_reply_without_a_length_is_read_to_the_close():
    """An HTTP/1.0 answer with no Content-Length ends when the peer closes."""
    assert mcp_host._x64dbg_reply(b"HTTP/1.0 200 OK\r\n\r\n{\"isRunning\": false}",
                                  final=False) is None
    assert mcp_host._x64dbg_reply(b"HTTP/1.0 200 OK\r\n\r\n{\"isRunning\": false}",
                                  final=True) == "up"
    assert mcp_host._x64dbg_reply(b"SSH-2.0-OpenSSH_9.6\r\n", final=True) == "foreign"
    assert mcp_host._x64dbg_reply(b"", final=True) == "down"


# --------------------------------------------------------------------------- where the URL comes from
@pytest.mark.parametrize("name,spec,expected", [
    ("x64dbg", {"args": ["servers/x64dbg.py"]}, "http://127.0.0.1:8888/"),
    ("x64dbg", {"args": ["servers/x64dbg.py"], "env": {"X64DBG_URL": "http://127.0.0.1:9000"}},
     "http://127.0.0.1:9000/"),
    ("dbg", {"args": ["-u", "/opt/x/x64dbg.py", "http://localhost:7777/"]},
     "http://localhost:7777/"),
    # The bridge reads X64DBG_URL before its first argument.
    ("x64dbg", {"args": ["servers/x64dbg.py", "http://127.0.0.1:1/"],
                "env": {"X64DBG_URL": "http://127.0.0.1:2/"}}, "http://127.0.0.1:2/"),
    # Not a URL: the bridge's default (the bridge ignores it the same way).
    ("x64dbg", {"args": ["servers/x64dbg.py", "--serve"], "env": {"X64DBG_URL": "127.0.0.1:3"}},
     "http://127.0.0.1:8888/"),
    ("reach", {"args": ["servers/reach_mcp.py"]}, None),
    ("ghidra", {"args": ["servers/bridge_mcp_ghidra.py"]}, None),
])
def test_the_plugin_url_is_read_as_the_bridge_reads_it(name, spec, expected):
    assert mcp_host.x64dbg_plugin_url(name, spec) == expected


def test_the_bridge_reads_the_same_url(monkeypatch):
    """servers/x64dbg.py: X64DBG_URL first, then a first argument; a missing `/` is added, so
    `http://127.0.0.1:8888` no longer asks `http://127.0.0.1:8888IsDebugActive`."""
    import importlib.util

    pytest.importorskip("mcp.server.fastmcp")

    def load(tag):
        spec = importlib.util.spec_from_file_location(tag, str(ROOT / "servers" / "x64dbg.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    monkeypatch.setenv("X64DBG_URL", "http://127.0.0.1:9000")
    assert load("p21_x64_env").x64dbg_server_url == "http://127.0.0.1:9000/"
    monkeypatch.delenv("X64DBG_URL")
    monkeypatch.setattr(sys, "argv", ["x64dbg.py", "http://localhost:7777"])
    module = load("p21_x64_arg")
    assert module.x64dbg_server_url == "http://localhost:7777/"
    module.set_x64dbg_server_url("http://127.0.0.1:5")
    assert module.x64dbg_server_url == "http://127.0.0.1:5/"


def test_a_url_as_the_first_argument_serves_instead_of_running_the_cli():
    """It used to go to the operator CLI, which answered "Unknown tool: http://..." and exited:
    the URL form `_resolve_server_url_from_args_env` reads could never serve."""
    pytest.importorskip("mcp.server.fastmcp")
    done = subprocess.run([sys.executable, "-s", str(ROOT / "servers" / "x64dbg.py"),
                           f"http://127.0.0.1:{_closed_port()}/"],
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
                          env=dict(os.environ, X64DBG_URL=""))
    assert "Unknown tool" not in done.stdout + done.stderr


# --------------------------------------------------------------------------- where readiness goes
def test_a_degraded_x64dbg_reads_so_in_the_role_report_and_blinds_the_role(monkeypatch):
    host = _host(f"http://127.0.0.1:{_closed_port()}/")
    registry = types.SimpleNamespace(all_qualified=lambda: ["x64dbg__x64dbg_state"])
    rows = team.server_report({"host": host, "registry": registry}, {"servers": ["x64dbg"]})
    assert team.format_server_report(rows) == (
        "x64dbg degraded (the x64dbg plugin is not answering; open the target in x64dbg with the "
        "HTTP plugin loaded)")
    assert team._runs_blind({"servers": ["x64dbg"]}, rows)


def test_a_remote_x64dbg_stays_usable_and_says_it_was_not_checked():
    host = _host("http://10.0.0.5:8888/", allow=True)
    registry = types.SimpleNamespace(all_qualified=lambda: ["x64dbg__x64dbg_state",
                                                            "x64dbg__MemoryRead"])
    rows = team.server_report({"host": host, "registry": registry}, {"servers": ["x64dbg"]})
    assert rows[0]["state"] == "connected"
    assert team.format_server_report(rows) == (
        "x64dbg connected (2 tools; the x64dbg plugin is on another machine, so whether it "
        "answers is not checked)")
    assert not team._runs_blind({"servers": ["x64dbg"]}, rows)


def test_the_report_lists_a_degraded_x64dbg_without_operator_advice():
    """A single-agent run record with a degraded x64dbg is a scope limit; a connected remote
    one is not; the client deliverable keeps the fact and drops the advice."""
    session = types.SimpleNamespace(
        role_reports=[], agent_mode="single", llm_usage=[], investigation_log=[],
        agent_runs=[{"ts": 1.0, "servers": [
            {"server": "x64dbg", "state": "degraded", "tools": 3,
             "reason": mcp_host.X64DBG_PLUGIN_DOWN}]},
            {"ts": 2.0, "servers": [
                {"server": "x64dbg", "state": "connected", "tools": 3,
                 "reason": mcp_host.X64DBG_PLUGIN_UNKNOWN}]}])
    cov = report_pt.analysis_coverage(session)
    rows = cov["single_servers_not_connected"]
    assert [(r["server"], r["not_connected"], r["runs"]) for r in rows] == [("x64dbg", 1, 2)]
    assert report_pt._client_reasons([mcp_host.X64DBG_PLUGIN_DOWN]) == [
        "the x64dbg plugin is not answering"]
    assert report_pt._client_reasons([mcp_host.X64DBG_PLUGIN_FOREIGN]) == [
        "another program answers on the x64dbg plugin's port"]


def test_the_servers_panel_gets_the_state_and_shows_a_connected_server_s_reason():
    host = _host("http://10.0.0.5:8888/", allow=True)
    row = host.server_status({"x64dbg": host._servers["x64dbg"]}, {"x64dbg"})[0]
    assert (row["state"], row["state_reason"]) == ("connected", mcp_host.X64DBG_PLUGIN_UNKNOWN)
    app = (ROOT / "reforge" / "web" / "app.js").read_text(encoding="utf-8")
    body = app[app.index("async function loadServers()"):app.index("async function toggleServer(")]
    assert "(s.state && s.state_reason" in body and 's.state!=="connected"' not in body


def test_a_disabled_x64dbg_is_never_probed(monkeypatch):
    """Not started (the default on macOS and Linux): nothing to ask, and no request is sent."""
    monkeypatch.setattr(mcp_host, "x64dbg_plugin_probe",
                        lambda url: pytest.fail("a disabled bridge's plugin was probed"))
    host = mcp_host.MCPHost({"x64dbg": {"args": ["servers/x64dbg.py"]}})
    assert host.server_state("x64dbg")[0] == "disabled"


def test_the_probe_answer_shapes():
    ok = mcp_host._x64dbg_answer_is_plugin
    assert ok(200, b'{"isRunning": true}') and ok(200, b"true") and ok(200, b" false\n")
    assert not ok(200, b'{"isRunning": "yes"}') and not ok(500, b'{"isRunning": true}')
    assert not ok(200, json.dumps({"isDebugging": True}).encode())


# --------------------------------------------------------------------------- the bridge's HTTP calls
def _bridge_module(monkeypatch, tag, url=None, allow=None, argv=None):
    import importlib.util

    pytest.importorskip("mcp.server.fastmcp")
    for key, value in (("X64DBG_URL", url), ("X64DBG_ALLOW_REMOTE", allow)):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    monkeypatch.setattr(sys, "argv", argv or ["x64dbg.py"])
    spec = importlib.util.spec_from_file_location(tag, str(ROOT / "servers" / "x64dbg.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_bridge_never_follows_a_redirect(monkeypatch):
    """Review PoC (redir.py): requests followed a 302 from the plugin's port to another loopback
    service (ReTrace's own API, trusted from localhost) and returned its data as the debugger's."""
    with _Plugin(body=b'{"secret": "other-client-project"}') as victim:
        class Redirect(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                self.send_response(302)
                self.send_header("Location", victim.url + "api/projects")
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_POST = do_GET  # noqa: N815

            def log_message(self, *args):
                pass

        plugin = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
        threading.Thread(target=plugin.serve_forever, daemon=True).start()
        try:
            x64 = _bridge_module(monkeypatch, "p21_redirect",
                                 url=f"http://127.0.0.1:{plugin.server_address[1]}")
            got = x64.safe_get("IsDebugActive")
            posted = x64.safe_post("ExecCommand", "x")
        finally:
            plugin.shutdown()
            plugin.server_close()
        assert victim.paths == [], "the redirect was followed"
        for answer in (got, posted):
            assert isinstance(answer, str) and answer.startswith("Error 302: ")
            assert "secret" not in answer and x64._bridge_failure(answer)


def test_the_bridge_reads_a_bounded_reply(monkeypatch):
    with _Plugin(body=b"a" * 5000) as plugin:
        x64 = _bridge_module(monkeypatch, "p21_cap", url=plugin.url)
        monkeypatch.setattr(x64, "MAX_REPLY_BYTES", 1000)
        answer = x64.safe_get("Memory/Read", {"addr": "0", "size": "5000"})
    assert answer.startswith("Request failed: ") and "larger than" in answer
    assert x64.MAX_REPLY_BYTES == 1000 and x64._bridge_failure(answer)


def test_the_bridge_keeps_its_answers_and_ignores_proxy_settings(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{_closed_port()}/")
    monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{_closed_port()}/")
    with _Plugin(body=b'{"isRunning": true}') as plugin:
        x64 = _bridge_module(monkeypatch, "p21_ok", url=plugin.url)
        assert x64.safe_get("IsDebugActive") == {"isRunning": True}
        assert x64.IsDebugActive() is True
    with _Plugin(body=b"  0x401000 \n") as plugin:
        x64 = _bridge_module(monkeypatch, "p21_text", url=plugin.url)
        assert x64.safe_get("Register/Get", {"register": "rip"}) == "0x401000"
    with _Plugin(body=b"no such endpoint", status=404) as plugin:
        x64 = _bridge_module(monkeypatch, "p21_404", url=plugin.url)
        assert x64.safe_get("Nope") == "Error 404: no such endpoint"
    x64 = _bridge_module(monkeypatch, "p21_closed", url=f"http://127.0.0.1:{_closed_port()}/")
    assert x64.safe_get("IsDebugActive").startswith("Request failed: ")


def test_a_remote_plugin_is_refused_without_the_opt_in(monkeypatch):
    import asyncio

    from mcp.server.fastmcp.exceptions import ToolError

    x64 = _bridge_module(monkeypatch, "p21_remote", url="http://192.0.2.10:8888/")
    assert x64.allow_remote is False
    sent = []
    for kind in ("HTTPConnection", "HTTPSConnection"):
        monkeypatch.setattr(x64.http.client, kind, lambda *a, **k: sent.append(1))
    answer = x64.safe_get("IsDebugActive")
    assert sent == [], "a request left for the remote plugin"
    tls = _bridge_module(monkeypatch, "p21_remote_tls", url="https://192.0.2.10:8888/")
    assert tls.safe_get("IsDebugActive").startswith("Request failed: refused by the bridge: ")
    assert sent == [], "a request left for the remote plugin over TLS"
    assert answer.startswith("Request failed: refused by the bridge: ")
    assert "X64DBG_ALLOW_REMOTE to 1" in answer and "unauthenticated" in answer
    # A client sees the refusal alone, not the "is x64dbg running" hint of a plugin failure.
    with pytest.raises(ToolError) as exc:
        asyncio.run(x64.mcp.call_tool("RegisterGet", {"register": "rip"}))
    text = str(exc.value)
    assert "X64DBG_ALLOW_REMOTE to 1" in text and "did not complete the call" not in text
    # Opted in, by env or by argument: not refused.
    assert _bridge_module(monkeypatch, "p21_remote_env", url="http://192.0.2.10:8888/",
                          allow="1")._remote_refusal() == ""
    by_arg = _bridge_module(monkeypatch, "p21_remote_arg", argv=[
        "x64dbg.py", "--allow-remote-x64dbg", "http://192.0.2.10:8888"])
    assert by_arg.allow_remote is True and by_arg.x64dbg_server_url == "http://192.0.2.10:8888/"
    assert by_arg._remote_refusal() == ""
    assert by_arg._serving(["x64dbg.py", "--allow-remote-x64dbg", "http://h/"])
    assert not by_arg._serving(["x64dbg.py", "RegisterGet", "rip"])


# --------------------------------------------------------------------------- off the event loop
def _off_the_loop(answer):
    """A stand-in that fails when called on a running event loop (a worker thread has none)."""
    import asyncio

    def call(*args, **kwargs):
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return answer
        pytest.fail("a plugin probe ran on the event loop")
    return call


def test_the_servers_endpoint_probes_in_a_worker_thread(monkeypatch):
    import asyncio

    from reforge import server

    fake = types.SimpleNamespace(server_status=_off_the_loop([{"name": "x64dbg"}]))
    monkeypatch.setattr(server, "host", fake)
    monkeypatch.setattr(server.config, "load_server_config", lambda: {})
    assert asyncio.run(server.list_servers()) == [{"name": "x64dbg"}]


def test_a_delegation_asks_for_its_servers_in_a_worker_thread(monkeypatch):
    import asyncio

    rows = [{"server": "x64dbg", "state": "degraded", "tools": 0, "reason": "r"}]
    monkeypatch.setattr(team, "server_report", _off_the_loop(rows))
    monkeypatch.setattr(team, "load_roles", lambda: {"dynamic": {"servers": ["x64dbg"]}})
    session = types.SimpleNamespace(id="p", active_role=None)
    text = asyncio.run(team.run_role(session, {}, "dynamic", "check", False))
    assert "NOT RUN" in text                     # refused: none of its servers is connected


def test_project_status_runs_in_a_worker_thread():
    """agent's `project_status` meta tool calls the plugins through team.project_status."""
    import inspect

    from reforge import agent

    src = inspect.getsource(agent)
    assert "await asyncio.to_thread(_team.project_status, session)" in src
    assert "_team.project_status(session)," not in src
