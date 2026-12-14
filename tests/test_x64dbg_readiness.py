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


def _host(url=None, name="x64dbg", args=None):
    spec = {"command": "python", "args": args or ["servers/x64dbg.py"]}
    if url:
        spec["env"] = {"X64DBG_URL": url}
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


def test_a_remote_plugin_is_never_probed_and_reads_unknown(monkeypatch):
    monkeypatch.setattr(mcp_host, "x64dbg_plugin_probe",
                        lambda url: pytest.fail("a remote plugin must never be probed"))
    host = _host("http://10.0.0.5:8888/")
    assert host.server_state("x64dbg") == ("connected", mcp_host.X64DBG_PLUGIN_UNKNOWN)
    assert "not checked" in mcp_host.X64DBG_PLUGIN_UNKNOWN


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
    pytest.importorskip("requests")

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
    pytest.importorskip("requests")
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
    host = _host("http://10.0.0.5:8888/")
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
    host = _host("http://10.0.0.5:8888/")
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
