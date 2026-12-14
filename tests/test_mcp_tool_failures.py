"""Tool failures fail cleanly (W2-5).

* One slow call does not disable its server: requests run concurrently, the host cancels the one
  it gave up on (and tells the server), and the breaker counts that call once.
* Stopping or losing a server mid-call answers the caller; it never cancels the caller's turn.
* Timeouts are per tool, from the manifest (capped by the operator's catalogue), and every
  server's own limit sits below the host's.
* A tool that could not do the job says so in one recognisable way (`ToolError` -> `isError` ->
  `code: tool_error`), and an error never receives an evidence id.
* Abandoned worker threads cannot pile up; reach builds are bounded and keyed by file identity.
* Procmon traces are addressed by an id that includes the load options; a DTD anywhere in the
  prolog is refused.
* `search_tools` filters and lists on the class the gateway enforces, not the catalogue hint.

Nothing here executes an untrusted binary: the stub MCP server is a script written by the test,
and every "target" is a file that does not exist or a synthetic fixture that is never run.
Timing assertions use CPU time and a linearity ratio, or generous wall-clock bounds against
sleeps an order of magnitude longer.
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import shutil
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("mcp.server.fastmcp")

from mcp import types as mcp_types  # noqa: E402
from mcp.server.fastmcp.exceptions import ToolError  # noqa: E402
from mcp.shared.memory import create_connected_server_and_client_session  # noqa: E402

from reforge import agent, config, evidence, mcp_manifest, policy, safe_xml  # noqa: E402
from reforge.mcp_host import MCPHost, ToolInfo  # noqa: E402
from reforge.session import Session  # noqa: E402
from reforge.tool_registry import ToolRegistry  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SERVERS = ROOT / "servers"


def _load(filename: str, name: str):
    spec = importlib.util.spec_from_file_location(name, str(SERVERS / filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _closed_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _cpu_seconds(fn) -> float:
    t0 = time.process_time()
    fn()
    return time.process_time() - t0


_LINEAR_RATIO, _RATIO_FLOOR_S, _CEILING_S = 8.0, 0.05, 3.0


def _assert_linear(run, make, label: str) -> None:
    """`run(make(n))` costs about four times `run(make(n // 4))`, never the square of it."""
    quarter_input, full_input = make(250_000), make(1_000_000)
    quarter = _cpu_seconds(lambda: run(quarter_input))
    full = _cpu_seconds(lambda: run(full_input))
    assert full < _CEILING_S, f"{label}: {full:.2f}s CPU"
    assert full < _LINEAR_RATIO * max(quarter, _RATIO_FLOOR_S), (
        f"{label}: {quarter:.3f}s on 1/4 of the input but {full:.3f}s on all of it")


async def _call_in_memory(module, tool: str, args: dict) -> mcp_types.CallToolResult:
    """A real MCP round trip, in process: what any client, ReTrace's host included, receives."""
    async with create_connected_server_and_client_session(module.mcp._mcp_server) as client:
        return await client.call_tool(tool, args)


# =========================================================================== the host, for real
STUB = '''
import asyncio, os, sys, time
sys.path.insert(0, {servers!r})
from mcp.server.fastmcp import FastMCP
from _contract import ToolError, offload

mcp = FastMCP("stub")
LOG = os.environ["STUB_LOG"]


def _log(line):
    with open(LOG, "a") as fh:
        fh.write(line + "\\n")


@mcp.tool()
async def slow(tag: str = "slow", seconds: int = 60) -> str:
    try:
        await asyncio.sleep(seconds)
    except asyncio.CancelledError:
        _log("cancelled " + tag)
        raise
    _log("done " + tag)
    return "slow done " + tag


@mcp.tool()
async def slow_ok(tag: str = "ok", seconds: int = 2) -> str:
    try:
        await asyncio.sleep(seconds)
    except asyncio.CancelledError:
        _log("cancelled " + tag)
        raise
    _log("done " + tag)
    return "slow_ok done " + tag


@mcp.tool()
@offload
def slow_sync(seconds: int = 8) -> str:
    time.sleep(seconds)
    return "slow_sync done"


@mcp.tool()
def fast() -> str:
    return "fast done"


@mcp.tool()
async def die() -> str:
    await asyncio.sleep(0.2)
    os._exit(1)


@mcp.tool()
def broken(path: str) -> str:
    raise ToolError(f"file not found: {{path}}. Pass the absolute path.")


mcp.run()
'''


@pytest.fixture()
def stub_host(tmp_path, monkeypatch):
    """An MCPHost connected to a real stdio server, with a manifest that gives `slow` and
    `slow_sync` a 1 s timeout, `slow_ok` 10 s, and leaves the rest on the default."""
    script = tmp_path / "stub_server.py"
    script.write_text(STUB.format(servers=str(SERVERS)), encoding="utf-8")
    manifests = tmp_path / "manifests"
    manifests.mkdir()
    (manifests / "stub.json").write_text(json.dumps({
        "server": "stub", "version": "1.0.0", "default_risk_class": "safe_read",
        "tools": [{"name": "slow", "risk_class": "safe_read", "timeout_seconds": 1},
                  {"name": "slow_ok", "risk_class": "safe_read", "timeout_seconds": 10},
                  {"name": "slow_sync", "risk_class": "safe_read", "timeout_seconds": 1},
                  {"name": "fast", "risk_class": "safe_read"},
                  {"name": "die", "risk_class": "safe_read"},
                  {"name": "broken", "risk_class": "safe_read",
                   "output_schema": {"type": "object", "required": ["ok"]}}]}),
        encoding="utf-8")
    monkeypatch.setattr(mcp_manifest, "_registry", mcp_manifest.ManifestRegistry(manifests))
    log = tmp_path / "stub.log"
    log.write_text("", encoding="utf-8")
    servers = {"stub": {"command": sys.executable, "args": [str(script)],
                        "env": {"STUB_LOG": str(log)}}}
    return MCPHost(servers), log


async def _wait_for_line(log: Path, line: str, seconds: float = 5.0) -> None:
    for _ in range(int(seconds * 10)):
        if line in log.read_text(encoding="utf-8").splitlines():
            return
        await asyncio.sleep(0.1)


def test_a_timed_out_call_does_not_block_the_next_one_and_is_cancelled_on_the_server(stub_host):
    host, log = stub_host

    async def scenario():
        await host.connect_all()
        assert "stub__slow" in host.tools, host.errors
        try:
            slow = await host.call("stub__slow", {"tag": "A", "seconds": 60})
            assert slow["is_error"] and slow["code"] == "tool_timeout", slow
            assert slow["timeout_seconds"] == 1, "the manifest's per-tool timeout applies"
            assert host.health()["stub"]["consecutive_failures"] == 1
            started = time.monotonic()
            fast = await host.call("stub__fast", {})
            waited = time.monotonic() - started
            assert not fast["is_error"] and "fast done" in fast["text"], fast
            # Before W2-5 this call queued behind the abandoned 60 s one and timed out as well.
            assert waited < 5, f"the call after a timeout waited {waited:.1f}s"
            assert host.health()["stub"]["consecutive_failures"] == 0
            await _wait_for_line(log, "cancelled A")
            assert "cancelled A" in log.read_text(encoding="utf-8").splitlines()
        finally:
            await host.aclose()

    asyncio.run(scenario())


def test_only_the_timed_out_call_of_two_overlapping_ones_is_cancelled(stub_host):
    """Guards the request id the cancellation names (read from the SDK's private counter): with
    two calls in flight, a wrong id would cancel the call that is still wanted."""
    host, log = stub_host

    async def scenario():
        await host.connect_all()
        try:
            keep = asyncio.ensure_future(host.call("stub__slow_ok", {"tag": "KEEP", "seconds": 2}))
            await asyncio.sleep(0.2)                        # KEEP is sent first, then DROP
            drop = await host.call("stub__slow", {"tag": "DROP", "seconds": 30})
            kept = await keep
            assert drop["code"] == "tool_timeout", drop
            assert not kept["is_error"] and "slow_ok done KEEP" in kept["text"], kept
            await _wait_for_line(log, "cancelled DROP")
            lines = log.read_text(encoding="utf-8").splitlines()
            assert "cancelled DROP" in lines and "done KEEP" in lines, lines
            assert "cancelled KEEP" not in lines
        finally:
            await host.aclose()

    asyncio.run(scenario())


def test_an_offloaded_slow_tool_leaves_its_server_responsive(stub_host):
    """A plain `def` tool would hold the server's event loop for its whole run; `offload` moves
    it to a worker thread, so the server reads the next request at once."""
    host, _log = stub_host

    async def scenario():
        await host.connect_all()
        try:
            slow = await host.call("stub__slow_sync", {"seconds": 8})
            assert slow["code"] == "tool_timeout", slow
            started = time.monotonic()
            fast = await host.call("stub__fast", {})
            waited = time.monotonic() - started
            assert "fast done" in fast["text"], fast
            assert waited < 5, f"the server was blocked for {waited:.1f}s by the offloaded tool"
        finally:
            await host.aclose()

    asyncio.run(scenario())


def test_a_tool_error_is_marked_and_does_not_trip_the_breaker(stub_host):
    host, _log = stub_host

    async def scenario():
        await host.connect_all()
        try:
            res = await host.call("stub__broken", {"path": "/nonexistent/x.bin"})
            assert res["is_error"] and res["code"] == "tool_error", res
            assert "file not found" in res["text"]
            # The declared output schema describes success; an error reply is not checked
            # against it (it would otherwise come back as `bad_tool_result` and count).
            assert host.health()["stub"]["recent_failures"] == 0
        finally:
            await host.aclose()

    asyncio.run(scenario())


def test_stopping_a_server_mid_call_answers_the_caller(stub_host):
    """Before the fix the pending call was cancelled, and the agent ended the analyst's whole
    turn as 'interrupted by the operator'. Stopping a server is not a failure of it either."""
    host, _log = stub_host

    async def scenario():
        await host.connect_all()

        async def stop_later():
            await asyncio.sleep(0.3)
            await host.disconnect_one("stub")

        stopper = asyncio.ensure_future(stop_later())
        res = await host.call("stub__slow_ok", {"tag": "S", "seconds": 30})
        await stopper
        assert isinstance(res, dict) and res["is_error"] and res["code"] == "server_stopped", res
        assert "stopped while the call was running" in res["text"]
        assert host.health()["stub"]["recent_failures"] == 0

    asyncio.run(scenario())


def test_a_server_that_dies_is_reported_and_stops_looking_connected(stub_host):
    host, _log = stub_host

    async def scenario():
        await host.connect_all()
        try:
            died = await host.call("stub__die", {})
            assert died["code"] == "tool_call_failed" and died["text"].split(":")[1].strip(), died
            after = await host.call("stub__fast", {})
            assert after["code"] == "server_not_connected", after
            assert "exited or closed" in after["text"]
            status = host.server_status({"stub": {}}, {"stub"})[0]
            assert status["connected"] is False and status["error"]
        finally:
            await host.aclose()

    asyncio.run(scenario())


# =========================================================================== host units
class _Conn:
    def __init__(self, result):
        self.result = result

    async def call(self, name, args):
        if isinstance(self.result, BaseException):
            raise self.result
        if callable(self.result):
            return await self.result()
        return self.result


def _result(text: str, is_error: bool = False):
    return mcp_types.CallToolResult(content=[mcp_types.TextContent(type="text", text=text)],
                                    isError=is_error)


def _host_returning(result, server="stub", tool="t", servers=None):
    host = MCPHost(servers or {server: {}})
    host.tools[f"{server}__{tool}"] = ToolInfo(server, tool, "", {})
    host._conns[server] = _Conn(result)
    return host


_TRANSPORT_TEXTS = [
    "Request failed: HTTPConnectionPool(host='127.0.0.1', port=8080): Read timed out.",
    "Error 503: Service Unavailable",
    "  Request failed: Connection refused\n",
]


@pytest.mark.parametrize("text", _TRANSPORT_TEXTS)
def test_a_legacy_bridge_failure_reported_as_text_is_an_error(text):
    """ghidra and x64dbg (`legacy_error_text` in their shipped manifests) still answer 'could
    not reach the plugin' as ordinary text, the upstream GhidraMCP bridge included."""
    res = asyncio.run(_host_returning(_result(text), server="ghidra",
                                      tool="list_functions").call("ghidra__list_functions", {}))
    assert res["is_error"] and res["code"] == "tool_error"


@pytest.mark.parametrize("text", _TRANSPORT_TEXTS)
def test_the_same_text_from_any_other_server_is_a_result(text):
    """A server that is not a flagged bridge reports failures with isError: its one-line
    success that happens to start with 'Error 500:' is never downgraded."""
    res = asyncio.run(_host_returning(_result(text)).call("stub__t", {}))
    assert not res["is_error"] and "code" not in res


#: Real Ghidra results that open with the word "error" (fix round 2): each was flagged a failure
#: by a broad "starts with Error" test, and lost its evidence id. A target can name its symbols
#: this way on purpose; ordinary binaries do it anyway (glibc's `error` is often first).
_GHIDRA_RESULTS_THAT_SAY_ERROR = {
    "list_functions": "error at 00401000\nmain at 00401100\nparse_request at 00401200",
    "search_functions_by_name": "error @ 00401000\nerror_at_line @ 00401050",
    "list_imports": "error -> EXTERNAL:00000010\nstrcpy -> EXTERNAL:00000011",
    "list_methods": "Error\nmain\nhandle_packet",
    "decompile_function": "\nError FUN_00401000(char *param_1)\n{\n  strcpy(local_48,param_1);\n}",
}


@pytest.mark.parametrize("tool", sorted(_GHIDRA_RESULTS_THAT_SAY_ERROR))
def test_a_ghidra_result_that_opens_with_error_keeps_its_evidence_id(agent_env, tool):
    session = Session(name="w25-r2")
    host = _host_returning(_result(_GHIDRA_RESULTS_THAT_SAY_ERROR[tool]), server="ghidra",
                           tool=tool)
    out = asyncio.run(agent._gated_mcp_call(session, host, None, f"ghidra__{tool}", {}))
    assert not out["is_error"] and out["evidence_id"], out
    assert [e["id"] for e in session.evidence] == [out["evidence_id"]]


@pytest.mark.parametrize("text", [
    "Error 500: <html>\n<body>Internal error</body>\n</html>",   # not one line
    "error 500: lower case is not what the bridges print",
    "Error 50: two digits",
    "Error \u0665\u0660\u0660: not ASCII digits",
    "Request failed without the colon",
    "ERROR",
])
def test_only_the_exact_bridge_shapes_are_failures(text):
    assert not evidence.is_transport_failure(text)


@pytest.mark.parametrize("text", [
    "void f(void) {\n  log(\"Request failed: %s\", e);\n}",
    "Decompilation of main\nRequest failed: is a string in this binary",
    "0x401000: \"Error 404: not found\"",
])
def test_bridge_output_mentioning_an_error_is_not_an_error(text):
    res = asyncio.run(_host_returning(_result(text), server="ghidra",
                                      tool="list_functions").call("ghidra__list_functions", {}))
    assert not res["is_error"]


def test_the_legacy_flag_comes_only_from_shipped_manifests():
    flagged = {s for s in mcp_manifest.registry().servers()
               if mcp_manifest.registry().get(s).legacy_error_text}
    assert flagged == {"ghidra", "x64dbg"}
    # The catalogue cannot switch it on: an operator entry is not read at all.
    host = _host_returning(_result("Error 500: boom"), servers={
        "stub": {"legacy_error_text": True}})
    assert not asyncio.run(host.call("stub__t", {}))["is_error"]


def test_the_failure_test_is_linear():
    """M1: `\\A\\s*(...)[^\\n]*\\s*\\Z` took 11.5 s on 60 000 spaces, on the host's event loop."""
    _assert_linear(evidence.is_transport_failure,
                   lambda n: "Error 500: " + " " * n + "\nX", "is_transport_failure")
    _assert_linear(evidence.is_transport_failure, lambda n: " " * n + "Error 500: x",
                   "is_transport_failure, leading space")

    def through_the_host(text):
        host = _host_returning(_result(text), server="ghidra", tool="list_functions")
        asyncio.run(host.call("ghidra__list_functions", {}))

    _assert_linear(through_the_host, lambda n: "Error 500: " + " " * n + "\nX", "MCPHost.call")


def test_every_host_refusal_carries_a_code():
    host = MCPHost({"stub": {}})
    assert asyncio.run(host.call("stub__nope", {}))["code"] == "unknown_tool"
    host.tools["stub__t"] = ToolInfo("stub", "t", "", {})
    assert asyncio.run(host.call("stub__t", {}))["code"] == "server_not_connected"
    host.tools["x64dbg__NotDeclaredAnywhere"] = ToolInfo("x64dbg", "NotDeclaredAnywhere", "", {})
    host._conns["x64dbg"] = _Conn(_result("ok"))
    assert asyncio.run(host.call("x64dbg__NotDeclaredAnywhere", {}))["code"] == "gateway_refused"


def test_timeouts_come_from_the_manifest_capped_by_the_operator():
    host = MCPHost({"reach": {}, "sbom": {}, "custom": {"timeout": 77}})
    assert host.timeout_for("reach__build_cfg") == 900
    assert host.timeout_for("sbom__generate_sbom") == 660
    assert host.timeout_for("reach__paths_to_sink") == config.TOOL_CALL_TIMEOUT
    assert host.timeout_for("custom__anything") == 77
    # The operator's catalogue caps a manifest value; it never lifts one.
    assert MCPHost({"reach": {"timeout": 300}}).timeout_for("reach__build_cfg") == 300
    assert MCPHost({"reach": {"timeout": 5000}}).timeout_for("reach__build_cfg") == 900
    assert MCPHost({"reach": {"timeout": 300}}).timeout_for("reach__paths_to_sink") == 300


def test_a_cheap_success_between_failures_does_not_keep_the_breaker_closed(monkeypatch):
    """L3: one success reset a consecutive count, so timeout, success, timeout, ... never opened."""
    monkeypatch.setattr(config, "TOOL_BREAKER_THRESHOLD", 4)
    outcomes = iter([RuntimeError("boom"), _result("ok")] * 10)

    class Alternating:
        async def call(self, name, args):
            nxt = next(outcomes)
            if isinstance(nxt, BaseException):
                raise nxt
            return nxt

    host = MCPHost({"stub": {}})
    host.tools["stub__t"] = ToolInfo("stub", "t", "", {})
    host._conns["stub"] = Alternating()
    codes = [asyncio.run(host.call("stub__t", {})).get("code") for _ in range(12)]
    assert "server_breaker_open" in codes, codes


def test_non_conforming_replies_reach_the_breaker(tmp_path, monkeypatch):
    """A reply that fails the declared output schema used to be followed by a reset."""
    manifests = tmp_path / "m"
    manifests.mkdir()
    (manifests / "stub.json").write_text(json.dumps({
        "server": "stub", "version": "1", "default_risk_class": "safe_read",
        "tools": [{"name": "t", "risk_class": "safe_read",
                   "output_schema": {"type": "object", "required": ["ok"]}}]}), encoding="utf-8")
    monkeypatch.setattr(mcp_manifest, "_registry", mcp_manifest.ManifestRegistry(manifests))
    monkeypatch.setattr(config, "TOOL_BREAKER_THRESHOLD", 3)
    host = _host_returning(_result('{"nope": 1}'))
    codes = [asyncio.run(host.call("stub__t", {}))["code"] for _ in range(4)]
    assert codes == ["bad_tool_result"] * 3 + ["server_breaker_open"], codes


@pytest.mark.parametrize("reply", ['{"ok": 1', '[1, 2', '{not json}', '  [oops'])
def test_a_reply_that_opens_like_json_but_does_not_parse_fails_the_schema(tmp_path, monkeypatch,
                                                                          reply):
    """Security review: a reply starting with `{` or `[` that did not parse skipped the output
    schema check (`except ValueError: pass`) and flowed on as a success. It is a non-conforming
    reply: refused with `bad_tool_result` and counted against the server."""
    manifests = tmp_path / "m"
    manifests.mkdir()
    (manifests / "stub.json").write_text(json.dumps({
        "server": "stub", "version": "1", "default_risk_class": "safe_read",
        "tools": [{"name": "t", "risk_class": "safe_read",
                   "output_schema": {"type": "object", "required": ["ok"]}}]}), encoding="utf-8")
    monkeypatch.setattr(mcp_manifest, "_registry", mcp_manifest.ManifestRegistry(manifests))
    monkeypatch.setattr(config, "TOOL_BREAKER_THRESHOLD", 3)
    host = _host_returning(_result(reply))
    out = asyncio.run(host.call("stub__t", {}))
    assert out["is_error"] is True and out.get("schema_violation") is True, out
    assert out["code"] == "bad_tool_result"
    assert "not valid JSON" in out["text"]
    codes = [asyncio.run(host.call("stub__t", {}))["code"] for _ in range(3)]
    assert codes == ["bad_tool_result"] * 2 + ["server_breaker_open"], codes


def test_a_well_formed_conforming_reply_still_passes(tmp_path, monkeypatch):
    """The control for the test above: valid JSON that matches the schema is a success."""
    manifests = tmp_path / "m"
    manifests.mkdir()
    (manifests / "stub.json").write_text(json.dumps({
        "server": "stub", "version": "1", "default_risk_class": "safe_read",
        "tools": [{"name": "t", "risk_class": "safe_read",
                   "output_schema": {"type": "object", "required": ["ok"]}}]}), encoding="utf-8")
    monkeypatch.setattr(mcp_manifest, "_registry", mcp_manifest.ManifestRegistry(manifests))
    out = asyncio.run(_host_returning(_result('{"ok": true}')).call("stub__t", {}))
    assert out["is_error"] is False and "code" not in out, out


def test_a_call_left_without_time_after_waiting_for_a_slot_is_not_sent(monkeypatch):
    """Fix round 2: a call that waited for a slot and had ~0 s left timed out at once and was
    counted against the server. It now comes back as server_busy, uncounted, unsent."""
    monkeypatch.setattr(config, "TOOL_CALL_TIMEOUT", 1.5)
    sent = []

    class Conn:
        async def call(self, name, args):
            sent.append(name)
            return _result("ok")

    async def scenario():
        host = MCPHost({"stub": {}})
        host.tools["stub__t"] = ToolInfo("stub", "t", "", {})
        host._conns["stub"] = Conn()
        slots = host._conns["stub"].slots = asyncio.Semaphore(1)
        await slots.acquire()                       # another call holds the only slot...

        async def free_late():
            await asyncio.sleep(1.0)                # ...and frees it with 0.5 s of 1.5 s left
            slots.release()

        freer = asyncio.ensure_future(free_late())
        res = await host.call("stub__t", {})
        await freer
        return host, res, slots

    host, res, slots = asyncio.run(scenario())
    assert res["code"] == "server_busy", res
    assert sent == [], "a call with no time left was sent"
    assert host.health()["stub"]["recent_failures"] == 0
    assert not slots.locked(), "the slot was given back"


def test_calls_in_flight_per_server_are_bounded(monkeypatch):
    monkeypatch.setattr(config, "TOOL_CALL_TIMEOUT", 0.3)

    async def scenario():
        host = _host_returning(_result("ok"))
        slots = host._conns["stub"].slots = asyncio.Semaphore(1)
        await slots.acquire()                       # another call holds the only slot
        busy = await host.call("stub__t", {})
        slots.release()
        free = await host.call("stub__t", {})
        return host, busy, free

    host, second, free = asyncio.run(scenario())
    assert second["code"] == "server_busy", second
    assert not free["is_error"], "the slot is released after each call"
    assert host.health()["stub"]["recent_failures"] == 0, "waiting for a slot is not a failure"


# =========================================================================== failures are not evidence
@pytest.fixture()
def agent_env(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    monkeypatch.setattr(config, "ALLOW_UNISOLATED_EXECUTION", True)
    return tmp_path


@pytest.mark.parametrize("server,result", [
    ("stub", _result("Error executing tool t: file not found: C:\\x.exe. Pass the path.", True)),
    ("ghidra", _result("Request failed: HTTPConnectionPool(host='127.0.0.1'): Read timed out.")),
], ids=["tool-error", "bridge-text"])
def test_a_failed_call_gets_no_evidence_id(agent_env, server, result):
    session = Session(name="w25")
    tool = "t" if server == "stub" else "list_functions"
    host = _host_returning(result, server=server, tool=tool)
    out = asyncio.run(agent._gated_mcp_call(session, host, None, f"{server}__{tool}", {}))
    assert out["executed"] and out["is_error"]
    assert out["evidence_id"] is None
    assert session.evidence == []
    assert "evidence E-" not in out["content"]


def test_a_successful_call_still_gets_one(agent_env):
    session = Session(name="w25")
    host = _host_returning(_result("strcpy is reachable from main"))
    out = asyncio.run(agent._gated_mcp_call(session, host, None, "stub__t", {}))
    assert not out["is_error"] and out["evidence_id"]
    assert [e["id"] for e in session.evidence] == [out["evidence_id"]]


# =========================================================================== the bundled servers
#: Parameters that name a file or folder the tool reads.
_PATHY = {"path", "path_a", "path_b", "binary", "pcap", "exe_path", "directory", "corpus_dir",
          "crashes_dir", "crash_file", "target"}
#: Tools whose path argument is an optional hint, documented as such: a missing file is not a
#: failure of the job they do (report which tooling is installed).
_PATH_IS_A_HINT = {("fuzz_mcp", "check_fuzzing_setup")}
_SERVER_FILES = ["attack_surface_mcp", "bindiff_mcp", "crypto_mcp", "driver_mcp", "frida_mcp",
                 "fuzz_mcp", "hardening_mcp", "procmon_mcp", "reach_mcp", "sbom_mcp",
                 "tshark_mcp", "winsec_mcp"]


def _args_for(schema: dict, missing: str) -> dict:
    args = {}
    props = schema.get("properties") or {}
    for name, spec in props.items():
        if name in _PATHY:
            args[name] = missing
        elif name in (schema.get("required") or []):
            args[name] = {"integer": 1, "boolean": False}.get(spec.get("type"), "x")
    return args


def test_every_bundled_tool_reports_a_missing_file_as_an_error(tmp_path, monkeypatch):
    """Called with a path that does not exist, every tool that reads a file answers `isError`,
    through a real MCP round trip. Before W2-5 most of them returned "file not found: ..." as an
    ordinary result, which ReTrace recorded as citable evidence."""
    monkeypatch.delenv("REFORGE_TARGET_ROOTS", raising=False)
    missing = str(tmp_path / "does-not-exist.bin")
    exercised, wrong = [], []
    for filename in _SERVER_FILES:
        module = _load(f"{filename}.py", f"w25_{filename}")
        tools = asyncio.run(module.mcp.list_tools())
        for tool in tools:
            props = (tool.inputSchema or {}).get("properties") or {}
            if not (_PATHY & set(props)) or (filename, tool.name) in _PATH_IS_A_HINT:
                continue
            res = asyncio.run(_call_in_memory(module, tool.name,
                                              _args_for(tool.inputSchema, missing)))
            exercised.append(f"{filename}.{tool.name}")
            if not res.isError:
                wrong.append(f"{filename}.{tool.name}: {res.content[0].text[:120]!r}")
    assert not wrong, "returned a missing file as a result:\n" + "\n".join(wrong)
    assert len(exercised) >= 30, exercised


def test_the_ghidra_bridge_raises_when_ghidra_is_unreachable(monkeypatch):
    bridge = _load("bridge_mcp_ghidra.py", "w25_ghidra")
    monkeypatch.setattr(bridge, "ghidra_server_url", f"http://127.0.0.1:{_closed_port()}/")
    for tool, args in (("list_functions", {}), ("decompile_function", {"name": "main"}),
                       ("find_dangerous_imports", {}), ("decompile_callers", {"name": "strcpy"})):
        res = asyncio.run(_call_in_memory(bridge, tool, args))
        assert res.isError, tool
        text = res.content[0].text
        assert "Request failed" not in text and "Start Ghidra" in text, text


def test_the_ghidra_bridge_uses_a_longer_timeout_to_decompile(monkeypatch):
    bridge = _load("bridge_mcp_ghidra.py", "w25_ghidra_t")
    seen = {}

    class Response:
        def __init__(self, status, body):
            self.status_code, self.body = status, body

        def iter_content(self, size):
            yield self.body

        def close(self):
            pass

    def call(url, *a, timeout=None, **k):
        endpoint = url.rsplit("/", 1)[-1]
        seen[endpoint] = timeout
        # A 1.x plugin: no /health (W2-10: the bridge asks which plugin API it talks to).
        return Response(404, b"") if endpoint == "health" else Response(200, b"int main() {}")

    class Session:
        get = post = staticmethod(call)

    monkeypatch.setattr(bridge, "_SESSION", Session())
    bridge.decompile_function("main")
    bridge.list_methods()
    assert seen["decompile"] == bridge.SLOW_TIMEOUT > seen["methods"] == bridge.TIMEOUT


def test_the_ghidra_bridge_raises_on_an_http_error(monkeypatch):
    bridge = _load("bridge_mcp_ghidra.py", "w25_ghidra_h")

    class Response:
        status_code = 404

        def iter_content(self, size):
            yield b"Not Found"

        def close(self):
            pass

    class Session:
        get = staticmethod(lambda *a, **k: Response())

    monkeypatch.setattr(bridge, "_SESSION", Session())
    with pytest.raises(ToolError, match="HTTP 404"):
        bridge.list_functions()


def test_x64dbg_tools_raise_when_the_plugin_is_unreachable(monkeypatch):
    x64 = _load("x64dbg.py", "w25_x64dbg")
    monkeypatch.setattr(x64, "x64dbg_server_url", f"http://127.0.0.1:{_closed_port()}/")
    res = asyncio.run(_call_in_memory(x64, "MemoryRead", {"addr": "0x1000", "size": "16"}))
    assert res.isError and "x64dbg is running with the HTTP plugin" in res.content[0].text
    # The module-level function stays the plain one, for the CLI and the state probes.
    assert x64.MemoryRead("0x1000", "16").startswith("Request failed")


def test_x64dbg_error_shapes():
    x64 = _load("x64dbg.py", "w25_x64dbg_shapes")
    assert x64._bridge_failure("Error 500: boom")
    assert x64._bridge_failure({"error": "Failed to parse response", "raw": "Request failed"})
    assert x64._bridge_failure([{"error": "Unexpected response format"}])
    assert not x64._bridge_failure({"error": "", "raw": "x"})
    assert not x64._bridge_failure({"count": 2, "modules": [], "error": None})
    assert not x64._bridge_failure("0x401000 mov eax, 1")


# =========================================================================== offload slots
def test_abandoned_offload_threads_cannot_pile_up():
    """M2: anyio frees its limiter when an abandoned wait is cancelled, but the thread runs on;
    12 timeouts left 12 live threads. A tool's slot is held until its thread really ends."""
    contract = _load("_contract.py", "w25_contract")
    release = threading.Event()

    @contract.offload(slots=1, busy="busy: wait for it")
    def blocking() -> str:
        release.wait(5)
        return "done"

    async def scenario():
        first = asyncio.ensure_future(blocking())
        await asyncio.sleep(0.2)
        first.cancel()                                  # the host gave up on it
        with pytest.raises(ToolError, match="busy: wait for it"):
            await blocking()                            # its thread still holds the slot
        release.set()
        for _ in range(50):
            await asyncio.sleep(0.05)
            if blocking.slots.acquire(blocking=False):
                blocking.slots.release()
                break
        assert await blocking() == "done"

    asyncio.run(scenario())


# =========================================================================== limits below the host
#: Module-level budgets that bound a tool's total running time, per (manifest server, tool).
_BUDGETS = {
    ("reach", "build_cfg"): ("reach_mcp.py", lambda m: m.BUILD_BUDGET),
    ("procmon", "procmon_load_xml"): ("procmon_mcp.py", lambda m: m.LOAD_BUDGET),
    ("procmon", "procmon_load_artifact"): ("procmon_mcp.py", lambda m: m.LOAD_BUDGET),
    ("sbom", "generate_sbom"): ("sbom_mcp.py", lambda m: m.MAX_TIMEOUT),
    ("sbom", "scan_vulnerabilities"): ("sbom_mcp.py", lambda m: m.MAX_TIMEOUT),
    # `syft version` 30 s + `grype version` 30 s + `grype db status` 60 s, in check_sbom_setup.
    ("sbom", "check_sbom_setup"): ("sbom_mcp.py", lambda m: 30 + 30 + 60),
    ("fuzz", "triage_crash"): ("fuzz_mcp.py", lambda m: m.MAX_RUN_TIMEOUT),
    ("fuzz", "dedup_crashes"): ("fuzz_mcp.py", lambda m: m.DEDUP_BUDGET),
    # One tshark run, or two sharing one deadline (a second only when an older tshark refuses
    # a field name at startup).
    ("tshark", "transport_security_audit"): ("tshark_mcp.py", lambda m: m.MAX_TIMEOUT),
    ("winsec", "install_dir_audit"): ("winsec_mcp.py", lambda m: m.INSTALL_DIR_BUDGET),
    ("winsec", "service_audit"): ("winsec_mcp.py", lambda m: m.SERVICE_BUDGET),
    # signature (PowerShell, 90 s) + ACL of the binary (icacls, 60 s) + the two walks.
    ("winsec", "full_deployment_audit"):
        ("winsec_mcp.py", lambda m: 90 + 60 + m.INSTALL_DIR_BUDGET + m.SERVICE_BUDGET),
    # the first listing call, then plugin calls started only while they fit the budget.
    ("ghidra", "decompile_callers"):
        ("bridge_mcp_ghidra.py", lambda m: m.TIMEOUT + m.COMPOSITE_BUDGET),
    ("ghidra", "string_uses"): ("bridge_mcp_ghidra.py", lambda m: m.TIMEOUT + m.COMPOSITE_BUDGET),
}
_FILES = {"attack_surface": "attack_surface_mcp.py", "bindiff": "bindiff_mcp.py",
          "crypto": "crypto_mcp.py", "driver": "driver_mcp.py", "frida": "frida_mcp.py",
          "fuzz": "fuzz_mcp.py", "ghidra": "bridge_mcp_ghidra.py", "hardening": "hardening_mcp.py",
          "procmon": "procmon_mcp.py", "reach": "reach_mcp.py", "sbom": "sbom_mcp.py",
          "tshark": "tshark_mcp.py", "winsec": "winsec_mcp.py", "x64dbg": "x64dbg.py"}


@pytest.mark.parametrize("server", sorted(_FILES))
def test_a_tool_s_own_time_limit_sits_below_the_host_s(server):
    """A tool whose own limit is longer than the host's loses its message: the host abandons it
    first and the model reads 'did not respond' instead of 'raise timeout' or 'stopped after'."""
    module = _load(_FILES[server], f"w25_limits_{server}")
    manifest = mcp_manifest.ManifestRegistry().get(server)
    for tool in asyncio.run(module.mcp.list_tools()):
        declared = manifest.tool(tool.name) if manifest else None
        host = (declared.timeout_seconds if declared and declared.timeout_seconds
                else config.TOOL_CALL_TIMEOUT)
        for name in ("timeout", "duration"):
            spec = ((tool.inputSchema or {}).get("properties") or {}).get(name)
            if spec is None:
                continue
            assert "maximum" in spec, f"{server}.{tool.name}.{name} has no upper bound"
            assert spec.get("default", 0) < host and spec["maximum"] < host, \
                f"{server}.{tool.name}.{name}: default {spec.get('default')}, max " \
                f"{spec['maximum']}, host timeout {host}"
        if (server, tool.name) in _BUDGETS:
            _filename, budget = _BUDGETS[(server, tool.name)]
            assert budget(module) < host, f"{server}.{tool.name}: budget {budget(module)} >= {host}"


def test_every_declared_timeout_names_a_budget():
    """A manifest timeout is a claim that the tool is slow on purpose AND bounded below it: every
    one names the module budget that bounds it, checked above."""
    registry = mcp_manifest.ManifestRegistry()
    for server in registry.servers():
        for tool in registry.get(server).tools:
            if tool.timeout_seconds is None:
                continue
            assert tool.timeout_seconds > config.TOOL_CALL_TIMEOUT, (server, tool.name)
            assert (server, tool.name) in _BUDGETS, \
                f"{server}.{tool.name} declares a timeout with no bound under it"


# =========================================================================== reach
@pytest.fixture()
def reach(monkeypatch):
    """The reach server with its build's child process replaced by an in-process stand-in that
    waits on `gate` (the slot, cache and identity rules are the parent's). The child itself is
    tested with a fake angr in tests/test_reach_child.py."""
    module = _load("reach_mcp.py", "w25_reach")
    builds = []
    gate = threading.Event()

    def run_child(real, budget, memory_mb):
        builds.append(1)
        gate.wait(2)
        return {"arch": "AMD64", "entry": 0x1000, "exports": [], "synthetic": [],
                "functions": {}, "edges": [], "nodes": 0}

    monkeypatch.setattr(module, "_angr", lambda: None)
    monkeypatch.setattr(module, "_run_child", run_child)
    module.builds, module.gate = builds, gate
    return module


def _target(tmp_path, name="t.bin"):
    target = tmp_path / name
    target.write_bytes(b"\x7fELF synthetic")
    return target


def test_reach_analysis_says_to_build_the_cfg_first(reach, tmp_path):
    target = _target(tmp_path)
    with pytest.raises(ToolError, match="build_cfg tool") as exc:
        reach.reachable_sinks(str(target))
    assert "build_cfg(path=" not in str(exc.value), "names a call the model cannot make"
    key, _real = reach._identity(str(target))
    reach._BUILDING[key] = time.monotonic()
    try:
        with pytest.raises(ToolError, match="still being built"):
            reach.paths_to_sink(str(target), "strcpy")
    finally:
        reach._BUILDING.pop(key)
    assert reach.builds == [], "an analysis tool started a CFG build of its own"


def test_one_reach_build_at_a_time_and_a_second_name_is_the_same_file(reach, tmp_path):
    target = _target(tmp_path)
    link = tmp_path / "other-name.bin"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    copy = _target(tmp_path, "copy.bin")
    got, refused = [], []

    def build(path):
        try:
            got.append(reach._load(str(path)))
        except ToolError as e:
            refused.append(str(e))

    first = threading.Thread(target=build, args=(target,))
    first.start()
    time.sleep(0.2)
    build(copy)                                   # another file while a build runs: refused
    reach.gate.set()
    first.join()
    assert refused and "only one runs at a time" in refused[0]
    build(link)                                   # the same inode under another name: cached
    assert len(reach.builds) == 1 and got[0] is got[1]


def test_a_file_rewritten_in_place_does_not_get_the_old_cfg(reach, tmp_path):
    """Fix round 2: the key was (device, inode) only, so a binary replaced in place - or another
    project's file on a reused inode - answered from the CFG of what used to be there."""
    reach.gate.set()
    target = _target(tmp_path)
    reach._load(str(target))
    reach._cached(str(target))                              # cached for this version
    with open(target, "r+b") as fh:                         # same inode, new content
        fh.seek(0, 2)
        fh.write(b"\x90" * 64)
    os.utime(target, ns=(time.time_ns(), time.time_ns() + 1_000_000_000))
    with pytest.raises(ToolError, match="No CFG"):
        reach._cached(str(target))


def test_reach_keeps_a_bounded_number_of_cfgs(reach, tmp_path):
    reach.gate.set()
    for i in range(reach.MAX_CFGS + 2):
        reach._load(str(_target(tmp_path, f"b{i}.bin")))
    assert len(reach._CACHE) == reach.MAX_CFGS


def test_a_failed_reach_build_releases_its_slot_and_caches_nothing(reach, tmp_path,
                                                                    monkeypatch):
    """Whatever the child's failure (the deadline, a crash: tests/test_reach_child.py runs them
    for real), the slot is free again and nothing is cached."""
    def deadline(real, budget, memory_mb):
        raise ToolError(f"angr did not finish the CFG within {budget}s and the build was stopped")

    monkeypatch.setattr(reach, "_run_child", deadline)
    with pytest.raises(ToolError, match="did not finish the CFG"):
        reach._load(str(_target(tmp_path)))
    assert reach._CACHE == {} and reach._BUILDING == {}
    assert reach._BUILD_SLOT.acquire(blocking=False), "the build slot was not released"
    reach._BUILD_SLOT.release()


# =========================================================================== procmon
def _procmon_xml(process: str, operation: str, events: int = 1, prolog: str = "") -> str:
    one = (f"<event><Process_Name>{process}</Process_Name><PID>1</PID>"
           f"<Operation>{operation}</Operation><Path>C:\\x</Path><Result>SUCCESS</Result>"
           f"<Detail></Detail></event>")
    return (f'<?xml version="1.0" encoding="UTF-8"?>{prolog}<procmon><eventlist>'
            + one * events + "</eventlist></procmon>")


def _load_trace(procmon, path, **kw) -> dict:
    return json.loads(procmon.procmon_load_xml.fn(str(path), **kw).split("\nNo events")[0])


def test_procmon_traces_are_addressed_by_id(tmp_path):
    procmon = _load("procmon_mcp.py", "w25_procmon")
    a, b = tmp_path / "a.xml", tmp_path / "b.xml"
    a.write_text(_procmon_xml("alpha.exe", "RegOpenKey"), encoding="utf-8")
    b.write_text(_procmon_xml("beta.exe", "CreateFile"), encoding="utf-8")
    id_a = _load_trace(procmon, a)["trace_id"]
    id_b = _load_trace(procmon, b)["trace_id"]
    assert id_a != id_b
    # The trace loaded first is still the one its id names, after another load.
    events = json.loads(procmon.procmon_query_events(id_a))["events"]
    assert [e["Process_Name"] for e in events] == ["alpha.exe"]
    events = json.loads(procmon.procmon_query_events(trace_id=id_b))["events"]
    assert [e["Process_Name"] for e in events] == ["beta.exe"]
    with pytest.raises(ToolError, match="No loaded Procmon trace"):
        procmon.procmon_summary(str(a))                      # a path is not an id
    with pytest.raises(ToolError, match="Pass trace_id"):
        procmon.procmon_va_summary()
    with pytest.raises(ToolError, match="No loaded Procmon trace"):
        procmon.procmon_summary("pm-000000000000")
    assert _load_trace(procmon, a)["trace_id"] == id_a, "stable id"


def test_a_reload_with_other_options_never_changes_an_existing_id(tmp_path):
    procmon = _load("procmon_mcp.py", "w25_procmon_opts")
    p = tmp_path / "x.xml"
    p.write_text(_procmon_xml("alpha.exe", "ReadFile", 3), encoding="utf-8")
    full = _load_trace(procmon, p)["trace_id"]
    filtered = _load_trace(procmon, p, process_name="nomatch.exe")["trace_id"]
    capped = _load_trace(procmon, p, max_events=1)["trace_id"]
    assert len({full, filtered, capped}) == 3
    assert json.loads(procmon.procmon_query_events(full))["count"] == 3


def test_procmon_caps_each_field(tmp_path):
    procmon = _load("procmon_mcp.py", "w25_procmon_cap")
    p = tmp_path / "long.xml"
    p.write_text(_procmon_xml("x" * 50_000, "ReadFile"), encoding="utf-8")
    tid = _load_trace(procmon, p)["trace_id"]
    ev = json.loads(procmon.procmon_query_events(tid))["events"][0]
    assert len(ev["Process_Name"]) <= procmon.MAX_FIELD_CHARS + 1


def test_a_procmon_load_stops_at_its_budget(tmp_path, monkeypatch):
    procmon = _load("procmon_mcp.py", "w25_procmon_budget")
    monkeypatch.setattr(procmon, "LOAD_BUDGET", -1)
    p = tmp_path / "big.xml"
    p.write_text(_procmon_xml("a.exe", "ReadFile", 2500), encoding="utf-8")
    summary = _load_trace(procmon, p)
    assert summary["scan_complete"] is False and "Stopped after" in summary["note"]
    assert summary["total_events_seen"] < 2500


def test_procmon_keeps_a_bounded_number_of_traces(tmp_path):
    procmon = _load("procmon_mcp.py", "w25_procmon_lru")
    ids = []
    for i in range(procmon.MAX_TRACES + 1):
        p = tmp_path / f"t{i}.xml"
        p.write_text(_procmon_xml(f"p{i}.exe", "ReadFile"), encoding="utf-8")
        ids.append(_load_trace(procmon, p)["trace_id"])
    assert len(procmon._TRACES) == procmon.MAX_TRACES
    with pytest.raises(ToolError, match="load the export again"):
        procmon.procmon_summary(ids[0])
    procmon.procmon_summary(ids[-1])


_ENTITIES = '<!DOCTYPE r [<!ENTITY a "AAAAAAAAAA"><!ENTITY b "&a;&a;&a;&a;&a;">]>'


@pytest.mark.parametrize("padding", [0, 70_000], ids=["at-the-start", "after-a-70KB-comment"])
def test_a_dtd_anywhere_in_the_prolog_is_refused(tmp_path, padding):
    """P1: the guard read only the first 64 KB, so a long comment walked a DTD past it."""
    prolog = ("<!--" + "x" * padding + "-->\n" if padding else "") + _ENTITIES
    p = tmp_path / "bomb.xml"
    p.write_text(_procmon_xml("&b;", "CreateFile", prolog=prolog), encoding="utf-8")
    procmon = _load("procmon_mcp.py", f"w25_procmon_dtd_{padding}")
    with pytest.raises(ToolError, match="DOCTYPE"):
        procmon.procmon_load_xml.fn(str(p))
    with pytest.raises(safe_xml.UnsafeXMLError, match="DOCTYPE"):
        list(safe_xml.iterparse(p))


def test_a_clean_export_with_a_long_prolog_still_loads(tmp_path):
    p = tmp_path / "ok.xml"
    p.write_text(_procmon_xml("ok.exe", "ReadFile", prolog="<!--" + "x" * 70_000 + "-->"),
                 encoding="utf-8")
    procmon = _load("procmon_mcp.py", "w25_procmon_clean")
    assert _load_trace(procmon, p)["events_loaded"] == 1
    assert sum(1 for _ in safe_xml.iterparse(p)) > 0


# =========================================================================== search_tools
def _registry_with(*tools):
    host = MCPHost({"x64dbg": {"risk_class": "safe_read"}})
    for name, desc in tools:
        # The catalogue hint says safe_read for the whole server: the bug was trusting it.
        host.tools[f"x64dbg__{name}"] = ToolInfo("x64dbg", name, desc, {},
                                                 server_meta={"risk_class": "safe_read"})
    return ToolRegistry(host)


def test_search_tools_filters_on_the_class_the_gateway_enforces():
    registry = _registry_with(("MemoryWrite", "Write memory in the debuggee"),
                              ("MemoryRead", "Read memory in the debuggee"),
                              ("NotDeclaredAnywhere", "memory memory memory"))
    write_class = policy.risk_class("x64dbg__MemoryWrite", "safe_read")
    assert write_class != "safe_read"
    safe = registry.search("memory", 8, risk_classes=["safe_read"])
    assert "x64dbg__MemoryWrite" not in safe
    assert "x64dbg__MemoryWrite" in registry.search("memory", 8, risk_classes=[write_class])
    listing = registry.describe(["x64dbg__MemoryWrite"])
    assert f"[{write_class}/" in listing and "[safe_read/" not in listing
    meta = {m["qualified"]: m for m in registry.metadata_summary()}
    assert meta["x64dbg__MemoryWrite"]["risk_class"] == write_class
    assert meta["x64dbg__MemoryWrite"]["catalogue_hint"] == "safe_read"


def test_search_tools_does_not_offer_a_tool_the_gateway_refuses():
    registry = _registry_with(("NotDeclaredAnywhere", "memory memory memory"))
    assert policy.is_allowed("x64dbg__NotDeclaredAnywhere")[0] is False
    assert registry.search("memory") == []
    assert registry.search("NotDeclaredAnywhere") == []
    assert registry.filter_by_risk(["safe_read", "write_or_patch"]) == []
