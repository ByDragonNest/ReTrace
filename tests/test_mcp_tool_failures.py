"""Tool failures fail cleanly (W2-5).

* One slow call does not disable its server: requests run concurrently, the host cancels the one
  it gave up on (and tells the server), and the breaker counts that call once.
* Timeouts are per tool, from the manifest, and every server's own limit sits below the host's.
* A tool that could not do the job says so in one recognisable way (`ToolError` -> `isError` ->
  `code: tool_error`), and an error never receives an evidence id.
* Procmon traces are addressed by id, not "the last one loaded".
* `search_tools` filters and lists on the class the gateway enforces, not the catalogue hint.

Nothing here executes an untrusted binary: the stub MCP server is a script written by the test,
and every "target" is a file that does not exist or a synthetic fixture that is never run.
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("mcp.server.fastmcp")

from mcp import types as mcp_types  # noqa: E402
from mcp.server.fastmcp.exceptions import ToolError  # noqa: E402
from mcp.shared.memory import create_connected_server_and_client_session  # noqa: E402

from reforge import agent, config, mcp_manifest, policy  # noqa: E402
from reforge.mcp_host import MCPHost, ToolInfo, _LEGACY_ERROR  # noqa: E402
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
MARK = os.environ["STUB_MARK"]


@mcp.tool()
async def slow(seconds: int = 60) -> str:
    try:
        await asyncio.sleep(seconds)
    except asyncio.CancelledError:
        with open(MARK, "w") as fh:
            fh.write("cancelled")
        raise
    return "slow done"


@mcp.tool()
@offload
def slow_sync(seconds: int = 8) -> str:
    time.sleep(seconds)
    return "slow_sync done"


@mcp.tool()
def fast() -> str:
    return "fast done"


@mcp.tool()
def broken(path: str) -> str:
    raise ToolError(f"file not found: {{path}}. Pass the absolute path.")


mcp.run()
'''


@pytest.fixture()
def stub_host(tmp_path, monkeypatch):
    """An MCPHost connected to a real stdio server, with a manifest that gives `slow` and
    `slow_sync` a 1 s timeout and leaves the rest on the default."""
    script = tmp_path / "stub_server.py"
    script.write_text(STUB.format(servers=str(SERVERS)), encoding="utf-8")
    manifests = tmp_path / "manifests"
    manifests.mkdir()
    (manifests / "stub.json").write_text(json.dumps({
        "server": "stub", "version": "1.0.0", "default_risk_class": "safe_read",
        "tools": [{"name": "slow", "risk_class": "safe_read", "timeout_seconds": 1},
                  {"name": "slow_sync", "risk_class": "safe_read", "timeout_seconds": 1},
                  {"name": "fast", "risk_class": "safe_read"},
                  {"name": "broken", "risk_class": "safe_read",
                   "output_schema": {"type": "object", "required": ["ok"]}}]}),
        encoding="utf-8")
    monkeypatch.setattr(mcp_manifest, "_registry", mcp_manifest.ManifestRegistry(manifests))
    mark = tmp_path / "cancelled.mark"
    servers = {"stub": {"command": sys.executable, "args": [str(script)],
                        "env": {"STUB_MARK": str(mark)}}}
    return MCPHost(servers), mark


def test_a_timed_out_call_does_not_block_the_next_one_and_is_cancelled_on_the_server(stub_host):
    host, mark = stub_host

    async def scenario():
        await host.connect_all()
        assert "stub__slow" in host.tools, host.errors
        try:
            slow = await host.call("stub__slow", {"seconds": 60})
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
            for _ in range(50):                     # the cancellation notice reached the server
                if mark.exists():
                    break
                await asyncio.sleep(0.1)
            assert mark.read_text() == "cancelled"
        finally:
            await host.aclose()

    asyncio.run(scenario())


def test_an_offloaded_slow_tool_leaves_its_server_responsive(stub_host):
    """A plain `def` tool would hold the server's event loop for its whole run; `offload` moves
    it to a worker thread, so the server reads the next request at once."""
    host, _mark = stub_host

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
    host, _mark = stub_host

    async def scenario():
        await host.connect_all()
        try:
            res = await host.call("stub__broken", {"path": "/nonexistent/x.bin"})
            assert res["is_error"] and res["code"] == "tool_error", res
            assert "file not found" in res["text"]
            # The declared output schema describes success; an error reply is not checked
            # against it (it would otherwise come back as `bad_tool_result` and count).
            assert host.health()["stub"]["consecutive_failures"] == 0
        finally:
            await host.aclose()

    asyncio.run(scenario())


# =========================================================================== host units
class _Conn:
    def __init__(self, result):
        self.result = result

    async def call(self, name, args):
        return self.result


def _result(text: str, is_error: bool = False):
    return mcp_types.CallToolResult(content=[mcp_types.TextContent(type="text", text=text)],
                                    isError=is_error)


def _host_returning(result, server="stub", tool="t"):
    host = MCPHost({server: {}})
    host.tools[f"{server}__{tool}"] = ToolInfo(server, tool, "", {})
    host._conns[server] = _Conn(result)
    return host


@pytest.mark.parametrize("text", [
    "Request failed: HTTPConnectionPool(host='127.0.0.1', port=8080): Read timed out.",
    "Error 503: Service Unavailable",
    "  Request failed: Connection refused\n",
])
def test_a_bridge_transport_failure_reported_as_text_is_an_error(text):
    """The upstream GhidraMCP bridge (the one the catalogue points at until W2-10 bundles ours)
    still answers 'could not reach Ghidra' as ordinary text."""
    res = asyncio.run(_host_returning(_result(text)).call("stub__t", {}))
    assert res["is_error"] and res["code"] == "tool_error"


@pytest.mark.parametrize("text", [
    "void f(void) {\n  log(\"Request failed: %s\", e);\n}",
    "Error 404: x\nError 405: y",
    "Decompilation of main\nRequest failed: is a string in this binary",
])
def test_ordinary_output_mentioning_an_error_is_not_an_error(text):
    res = asyncio.run(_host_returning(_result(text)).call("stub__t", {}))
    assert not res["is_error"] and "code" not in res
    assert not _LEGACY_ERROR.match(text)


def test_every_host_refusal_carries_a_code():
    host = MCPHost({"stub": {}})
    assert asyncio.run(host.call("stub__nope", {}))["code"] == "unknown_tool"
    host.tools["stub__t"] = ToolInfo("stub", "t", "", {})
    assert asyncio.run(host.call("stub__t", {}))["code"] == "server_not_connected"
    host.tools["x64dbg__NotDeclaredAnywhere"] = ToolInfo("x64dbg", "NotDeclaredAnywhere", "", {})
    host._conns["x64dbg"] = _Conn(_result("ok"))
    assert asyncio.run(host.call("x64dbg__NotDeclaredAnywhere", {}))["code"] == "gateway_refused"


def test_timeouts_come_from_the_manifest_then_the_catalogue_then_the_default():
    host = MCPHost({"reach": {}, "sbom": {}, "custom": {"timeout": 77}})
    assert host.timeout_for("reach__build_cfg") == 900
    assert host.timeout_for("sbom__generate_sbom") == 660
    assert host.timeout_for("reach__paths_to_sink") == config.TOOL_CALL_TIMEOUT
    assert host.timeout_for("custom__anything") == 77


# =========================================================================== failures are not evidence
@pytest.fixture()
def agent_env(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    monkeypatch.setattr(config, "ALLOW_UNISOLATED_EXECUTION", True)
    return tmp_path


@pytest.mark.parametrize("result", [
    _result("Error executing tool t: file not found: C:\\x.exe. Pass the absolute path.", True),
    _result("Request failed: HTTPConnectionPool(host='127.0.0.1'): Read timed out."),
], ids=["tool-error", "bridge-text"])
def test_a_failed_call_gets_no_evidence_id(agent_env, result):
    session = Session(name="w25")
    host = _host_returning(result)
    out = asyncio.run(agent._gated_mcp_call(session, host, None, "stub__t", {}))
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
                       ("find_dangerous_imports", {})):
        res = asyncio.run(_call_in_memory(bridge, tool, args))
        assert res.isError, tool
        text = res.content[0].text
        assert "Request failed" not in text and "Start Ghidra" in text, text


def test_the_ghidra_bridge_uses_a_longer_timeout_to_decompile(monkeypatch):
    bridge = _load("bridge_mcp_ghidra.py", "w25_ghidra_t")
    seen = {}

    class Response:
        ok, status_code, text, encoding = True, 200, "int main() {}", "utf-8"

    def fake(method):
        def call(url, *a, timeout=None, **k):
            seen[url.rsplit("/", 1)[-1]] = timeout
            return Response()
        return call

    monkeypatch.setattr(bridge.requests, "get", fake("get"))
    monkeypatch.setattr(bridge.requests, "post", fake("post"))
    bridge.decompile_function("main")
    bridge.list_methods()
    assert seen["decompile"] == bridge.SLOW_TIMEOUT > seen["methods"] == bridge.TIMEOUT


def test_the_ghidra_bridge_raises_on_an_http_error(monkeypatch):
    bridge = _load("bridge_mcp_ghidra.py", "w25_ghidra_h")

    class Response:
        ok, status_code, text, encoding = False, 404, "Not Found", "utf-8"

    monkeypatch.setattr(bridge.requests, "get", lambda *a, **k: Response())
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


# =========================================================================== limits below the host
#: Module-level budgets that bound a tool's total running time, per (manifest server, tool).
_BUDGETS = {
    ("sbom", "generate_sbom"): ("sbom_mcp.py", lambda m: m.MAX_TIMEOUT),
    ("sbom", "scan_vulnerabilities"): ("sbom_mcp.py", lambda m: m.MAX_TIMEOUT),
    # `syft version` 30 s + `grype version` 30 s + `grype db status` 60 s, in check_sbom_setup.
    ("sbom", "check_sbom_setup"): ("sbom_mcp.py", lambda m: 30 + 30 + 60),
    ("fuzz", "triage_crash"): ("fuzz_mcp.py", lambda m: m.MAX_RUN_TIMEOUT),
    ("fuzz", "dedup_crashes"): ("fuzz_mcp.py", lambda m: m.DEDUP_BUDGET),
    ("tshark", "tshark_protocols"): ("tshark_mcp.py", lambda m: m.MAX_TIMEOUT),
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
            filename, budget = _BUDGETS[(server, tool.name)]
            assert budget(module) < host, f"{server}.{tool.name}: budget {budget(module)} >= {host}"


def test_every_declared_timeout_names_a_budget_or_a_bounded_parameter():
    """A manifest timeout is a claim that the tool is slow on purpose and bounded below it."""
    registry = mcp_manifest.ManifestRegistry()
    for server in registry.servers():
        for tool in registry.get(server).tools:
            if tool.timeout_seconds is None:
                continue
            assert tool.timeout_seconds > config.TOOL_CALL_TIMEOUT, (server, tool.name)
            bounded = (server, tool.name) in _BUDGETS or server == "tshark" \
                or (server, tool.name) in {("reach", "build_cfg"), ("procmon", "procmon_load_xml"),
                                           ("procmon", "procmon_load_artifact")}
            assert bounded, f"{server}.{tool.name} declares a timeout with no bound under it"


# =========================================================================== reach
@pytest.fixture()
def reach(monkeypatch):
    module = _load("reach_mcp.py", "w25_reach")
    builds = []

    class Project:
        def __init__(self, path, auto_load_libs=False):
            self.analyses = SimpleNamespace(CFGFast=self._cfg)

        def _cfg(self, **kwargs):
            builds.append(1)
            time.sleep(0.2)
            return SimpleNamespace(functions={})

    monkeypatch.setattr(module, "_angr", lambda: SimpleNamespace(Project=Project))
    module.builds = builds
    return module


def test_reach_analysis_says_to_build_the_cfg_first(reach, tmp_path):
    target = tmp_path / "t.bin"
    target.write_bytes(b"\x7fELF synthetic")
    with pytest.raises(ToolError, match="build_cfg"):
        reach.reachable_sinks(str(target))
    lock = reach._build_lock(os.path.abspath(target))
    with lock:
        with pytest.raises(ToolError, match="still being built"):
            reach.paths_to_sink(str(target), "strcpy")
    assert reach.builds == [], "an analysis tool started a CFG build of its own"


def test_two_builds_of_the_same_binary_run_angr_once(reach, tmp_path):
    target = tmp_path / "t.bin"
    target.write_bytes(b"\x7fELF synthetic")
    got = []
    threads = [threading.Thread(target=lambda: got.append(reach._load(str(target))))
               for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(reach.builds) == 1 and got[0] is got[1]


# =========================================================================== procmon
def _procmon_xml(process: str, operation: str) -> str:
    return (f'<?xml version="1.0" encoding="UTF-8"?><procmon><eventlist><event>'
            f"<Process_Name>{process}</Process_Name><PID>1</PID>"
            f"<Operation>{operation}</Operation><Path>C:\\x</Path><Result>SUCCESS</Result>"
            f"<Detail></Detail></event></eventlist></procmon>")


def test_procmon_traces_are_addressed_by_id(tmp_path):
    procmon = _load("procmon_mcp.py", "w25_procmon")
    a, b = tmp_path / "a.xml", tmp_path / "b.xml"
    a.write_text(_procmon_xml("alpha.exe", "RegOpenKey"), encoding="utf-8")
    b.write_text(_procmon_xml("beta.exe", "CreateFile"), encoding="utf-8")
    id_a = json.loads(procmon.procmon_load_xml(str(a)))["trace_id"]
    id_b = json.loads(procmon.procmon_load_xml(str(b)))["trace_id"]
    assert id_a != id_b
    # The trace loaded first is still the one its id names, after another load.
    events = json.loads(procmon.procmon_query_events(id_a))["events"]
    assert [e["Process_Name"] for e in events] == ["alpha.exe"]
    events = json.loads(procmon.procmon_query_events(trace_id=id_b))["events"]
    assert [e["Process_Name"] for e in events] == ["beta.exe"]
    assert json.loads(procmon.procmon_summary(str(a)))["trace_id"] == id_a   # by path too
    with pytest.raises(ToolError, match="Pass trace_id"):
        procmon.procmon_va_summary()
    with pytest.raises(ToolError, match="No loaded Procmon trace"):
        procmon.procmon_summary("pm-000000000000")
    assert json.loads(procmon.procmon_load_xml(str(a)))["trace_id"] == id_a, "stable id"


def test_procmon_keeps_a_bounded_number_of_traces(tmp_path):
    procmon = _load("procmon_mcp.py", "w25_procmon_lru")
    ids = []
    for i in range(procmon.MAX_TRACES + 1):
        p = tmp_path / f"t{i}.xml"
        p.write_text(_procmon_xml(f"p{i}.exe", "ReadFile"), encoding="utf-8")
        ids.append(json.loads(procmon.procmon_load_xml(str(p)))["trace_id"])
    assert len(procmon._TRACES) == procmon.MAX_TRACES
    with pytest.raises(ToolError, match="load the export again"):
        procmon.procmon_summary(ids[0])
    procmon.procmon_summary(ids[-1])


def test_procmon_refuses_a_dtd_as_a_tool_error(tmp_path):
    procmon = _load("procmon_mcp.py", "w25_procmon_dtd")
    p = tmp_path / "bomb.xml"
    p.write_text('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "a">]><procmon/>',
                 encoding="utf-8")
    with pytest.raises(ToolError, match="DOCTYPE"):
        procmon.procmon_load_xml(str(p))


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
