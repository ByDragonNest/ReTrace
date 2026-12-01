"""W2-10: the default server catalogue matches the mission and the team roles.

* reach, attack_surface, sbom, driver, winsec, frida and fuzz are in the shipped catalogue, and
  Ghidra is the bundled bridge, not a placeholder;
* every server a role names exists, has a manifest, and each manifest lists exactly its
  server's tools, with the right risk class for the ones that execute;
* enabling them changes nothing about what needs approval;
* a local model never holds a reach tool without `reach__build_cfg` (W2-5's mission condition);
* reach without angr degrades to a ToolError, holds no build slot and caches nothing;
* the lead is told which servers each role has, and a role with none is not run blind.

Tests read the SHIPPED catalogue (`reforge/mcp.servers.default.json`): an operator's own
`mcp.servers.json` is git-ignored and may differ.
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
import threading
from pathlib import Path

import pytest

from reforge import agent, config, mcp_host, mcp_manifest, policy, team
from reforge.llm import ToolCall
from reforge.session import Session
from reforge.tool_registry import ToolRegistry

from test_local_tool_exposure import _Host, _Model, _no_static, _run, local  # noqa: F401

ROOT = Path(__file__).resolve().parent.parent
SHIPPED = Path(agent.__file__).resolve().parent / "mcp.servers.default.json"
CATALOGUE = json.loads(SHIPPED.read_text(encoding="utf-8"))["mcpServers"]
#: Catalogue server -> its script under servers/.
SCRIPTS = {name: Path(spec["args"][0]).name for name, spec in CATALOGUE.items()}


def _module(server: str, tag: str = ""):
    spec = importlib.util.spec_from_file_location(f"w210_{server}{tag}",
                                                  str(ROOT / "servers" / SCRIPTS[server]))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --------------------------------------------------------------------------- the catalogue
def test_the_vulnerability_research_servers_are_on_by_default():
    for server in ("reach", "attack_surface", "sbom", "driver", "winsec", "frida", "fuzz",
                   "ghidra", "hardening", "crypto"):
        assert server in CATALOGUE, server
    ghidra = CATALOGUE["ghidra"]["args"]
    assert ghidra[0] == "servers/bridge_mcp_ghidra.py" and "PATH/TO" not in " ".join(ghidra)


def test_procmon_and_frida_are_described_for_privesc_and_sink_arguments():
    """The mission guardian's condition: not general tracing or behaviour profiling."""
    procmon, frida = CATALOGUE["procmon"], CATALOGUE["frida"]
    assert "privilege escalation" in procmon["comment"] and "privesc" in procmon["tags"]
    assert "reaches a sink" in frida["comment"] and "arguments" in frida["tags"]
    for spec in (procmon, frida):
        assert "Not for general" in spec["comment"]
        assert not {"monitor", "trace", "behavior", "behaviour"} & set(spec["tags"])


def test_every_role_server_is_in_the_catalogue_and_has_a_manifest():
    manifested = set(mcp_manifest.registry().servers())
    for name, role in team.load_roles().items():
        for server in role["servers"]:
            assert server in CATALOGUE, f"role {name} names {server}, which is not shipped"
            assert server in manifested, f"role {name}: {server} has no manifest"


def test_the_search_tool_offers_every_catalogue_server():
    enum = agent.SEARCH_TOOL["input_schema"]["properties"]["server"]["enum"]
    assert set(enum) == set(CATALOGUE)


@pytest.mark.parametrize("server", sorted(CATALOGUE))
def test_each_manifest_lists_exactly_its_servers_tools(server):
    """An allow-list that disagrees with its server refuses real tools or allows imagined ones."""
    module = _module(server)
    actual = {t.name for t in asyncio.run(module.mcp.list_tools())}
    manifest = mcp_manifest.registry().get(server)
    declared = {t.name for t in manifest.tools}
    assert actual == declared, (f"only in the server: {sorted(actual - declared)}; "
                                f"only in the manifest: {sorted(declared - actual)}")
    assert manifest.allow_undeclared_tools is False
    assert manifest.version not in ("", "unknown", "0.0.0")


# --------------------------------------------------------------------------- the gate
#: Tools of the newly enabled servers that run the target or open a live device.
EXECUTES = {"frida__trace_sinks", "frida__trace_custom_apis", "fuzz__triage_crash",
            "fuzz__dedup_crashes", "driver__device_access_check"}


@pytest.mark.parametrize("server", sorted(CATALOGUE))
def test_enabling_a_server_does_not_change_what_asks(server):
    """Every tool resolves from its manifest, and its approval in every safety mode is the same
    whatever the catalogue says about the server: the catalogue hint cannot widen or narrow it."""
    hint = CATALOGUE[server].get("risk_class", "")
    for tool in mcp_manifest.registry().get(server).tools:
        q = f"{server}__{tool.name}"
        decision = policy.resolve_risk(q, hint)
        assert decision["source"] in ("manifest", "manifest+heuristic"), q
        for mode in ("autonomous", "assisted", "safe"):
            assert policy.requires_approval(q, mode, hint) == \
                policy.requires_approval(q, mode, "safe_read"), (q, mode)


def test_tools_that_execute_are_dynamic_execution_and_gated_outside_autonomous():
    from reforge.execution import REQUIRED_ISOLATION, Isolation

    for q in sorted(EXECUTES):
        assert policy.risk_class(q) == "dynamic_execution", q
        assert REQUIRED_ISOLATION[policy.risk_class(q)] is Isolation.VM
        assert policy.requires_approval(q, "assisted")[0] is True, q
        assert policy.requires_approval(q, "safe")[0] is True, q
    assert policy.risk_class("fuzz__corpus_minimize") == "write_or_patch"


# --------------------------------------------------------------------------- paths
def test_the_shipped_catalogue_resolves_from_any_working_directory(monkeypatch, tmp_path):
    """Measured before W2-10: 0 of 9 resolved from another directory."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(mcp_host.shutil, "which", lambda c: None)
    for name, spec in CATALOGUE.items():
        command, args = mcp_host.resolve_stdio_command(spec)
        assert command == sys.executable, name
        assert Path(args[0]).is_absolute() and Path(args[0]).is_file(), (name, args[0])
        assert Path(args[0]).parent == ROOT / "servers"


# --------------------------------------------------------------------------- reach and build_cfg
def _reach_session(reg, extra=()):
    s = Session(name="t")
    s.mode = "static"
    s.note_tools(list(extra))
    return s


@pytest.mark.parametrize("cap", [2, 3, 4, 6, 8])
def test_a_local_list_never_holds_a_reach_tool_without_build_cfg(local, monkeypatch, cap):
    host, reg = local
    monkeypatch.setattr(config, "LOCAL_MAX_TOOLS", cap)
    reach = [q for q in reg.all_qualified() if q.startswith("reach__") and q != "reach__build_cfg"]
    others = [q for q in reg.all_qualified() if q.startswith(("ghidra__", "x64dbg__"))][:20]
    for i, q in enumerate(reach):
        s = _reach_session(reg, others + [q] + others[i:i + 3])
        s.mode_tools = agent.resolve_mode_tools(reg, "static", session=s)
        sent = [t["name"] for t in agent.build_tools(s, reg, provider="local")]
        qualified = [reg.qualified_for(n) for n in sent]
        assert "reach__build_cfg" in s.loaded_tools
        if q in qualified:
            assert "reach__build_cfg" in qualified, (cap, q, qualified)
        assert sum(1 for n in qualified if "__" in n) <= cap


def test_a_search_for_a_reach_tool_brings_build_cfg_and_says_so(local, monkeypatch):
    host, reg = local
    script = [ToolCall("c1", "search_tools", {"query": "reach__paths_to_sink"})]
    s, model = _run(monkeypatch, host, reg, mode="static", script=script)
    assert "reach__paths_to_sink" in model.requests[1]
    assert "reach__build_cfg" in model.requests[1]
    reply = next(r["content"] for m in s.messages for r in m.get("results", []) or [])
    assert "Also in your tool list: reach__build_cfg" in reply


def test_build_cfg_alone_needs_no_companion(local):
    _host, reg = local
    s = _reach_session(reg, ["reach__build_cfg"])
    assert agent.load_companions(s, reg) == []
    assert agent.companion_of("reach__build_cfg") is None
    assert agent.companion_of("ghidra__decompile_function") is None


def test_a_role_without_reach_is_not_given_build_cfg(local):
    _host, reg = local
    s = _reach_session(reg, ["reach__paths_to_sink"])
    s.active_role = {"name": "dynamic", "servers": ["x64dbg", "ghidra"]}
    assert agent.load_companions(s, reg) == []


def test_a_cap_of_one_holds_no_pair_and_the_search_still_works(local, monkeypatch):
    host, reg = local
    monkeypatch.setattr(config, "LOCAL_MAX_TOOLS", 1)
    script = [ToolCall("c1", "search_tools", {"query": "reach__paths_to_sink"})]
    _s, model = _run(monkeypatch, host, reg, mode="static", script=script)
    assert sum(1 for n in model.requests[1] if "__" in n) <= 1


# --------------------------------------------------------------------------- reach without angr
@pytest.fixture()
def reach_without_angr(monkeypatch):
    monkeypatch.setitem(sys.modules, "angr", None)       # `import angr` raises ImportError
    return _module("reach", "_noangr")


def test_reach_without_angr_answers_every_tool_with_the_install_hint(reach_without_angr, tmp_path):
    reach = reach_without_angr
    target = tmp_path / "t.bin"
    target.write_bytes(b"\x7fELF")
    args = {"path": str(target), "sink_name": "strcpy", "target_address": "0x401000",
            "function_name": "main", "source_name": "recv"}
    tools = asyncio.run(reach.mcp.list_tools())
    for tool in tools:
        if tool.name == "clear_cache":
            continue
        props = set((tool.inputSchema or {}).get("properties") or {})
        call = {k: v for k, v in args.items() if k in props}
        res = asyncio.run(_round_trip(reach, tool.name, call))
        assert res.isError, tool.name
        assert "angr is not installed" in res.content[0].text, tool.name
    # Nothing was built, cached or left holding the one build slot.
    assert reach._CACHE == {} and reach._BUILDING == {}
    assert reach._BUILD_SLOT.acquire(blocking=False)
    reach._BUILD_SLOT.release()
    assert not asyncio.run(_round_trip(reach, "clear_cache", {})).isError


def test_reach_without_angr_never_reports_busy(reach_without_angr, tmp_path):
    """Two concurrent build_cfg calls both get the install hint, never the busy refusal."""
    from mcp.server.fastmcp.exceptions import ToolError

    reach = reach_without_angr
    target = tmp_path / "t.bin"
    target.write_bytes(b"\x7fELF")
    errors = []

    def build():
        try:
            reach._load(str(target))
        except ToolError as exc:
            errors.append(str(exc))

    threads = [threading.Thread(target=build) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(5)
    assert len(errors) == 4 and all("angr is not installed" in e for e in errors)


async def _round_trip(module, tool, args):
    from mcp.shared.memory import create_connected_server_and_client_session

    async with create_connected_server_and_client_session(module.mcp._mcp_server) as client:
        return await client.call_tool(tool, args)


# --------------------------------------------------------------------------- role server report
class _StateHost(_Host):
    """The test host plus `server_state`, for servers listed as offline."""

    def __init__(self, offline=None, drop=()):
        super().__init__()
        self.offline = offline or {}
        self._infos = [i for i in self._infos if i.server not in drop]
        self.tools = {i.qualified: i for i in self._infos}

    def server_state(self, name):
        if name in self.offline:
            return "offline", self.offline[name]
        if any(i.server == name for i in self._infos):
            return "connected", ""
        return "not_configured", "not in the server catalogue"


def _ctx(host, model):
    return {"host": host, "registry": ToolRegistry(host), "llm": model, "provider_name": "local",
            "model_name": "m", "delta": _no_static, "max_steps": 1}


def test_a_delegation_result_starts_with_the_roles_servers(local):
    host = _StateHost(offline={"reach": "its script is missing"}, drop=("reach",))
    text = asyncio.run(team.run_role(Session(name="t"), _ctx(host, _Model()), "static",
                                     "Look at main"))
    assert ("[static servers: ghidra connected (30 tools), reach offline (its script is "
            "missing), attack_surface connected (4 tools)]") in text.splitlines()[1]


def test_a_role_with_none_of_its_servers_is_not_run(local):
    host = _StateHost(drop=("ghidra", "reach", "attack_surface"))
    model = _Model()
    s = Session(name="t")
    before = (list(s.messages), set(s.loaded_tools), list(s.role_reports))
    text = asyncio.run(team.run_role(s, _ctx(host, model), "static", "Look at main"))
    assert text.startswith("[static NOT RUN: none of its servers is connected]")
    assert "ghidra not configured (not in the server catalogue)" in text
    assert model.requests == [], "the role ran without any of its tools"
    assert (list(s.messages), set(s.loaded_tools), list(s.role_reports)) == before


def test_a_role_that_reads_artifacts_still_runs_without_its_servers(local):
    """The artifacts role reads uploaded captures with read_artifact; it is not blind."""
    host = _StateHost()                                   # no procmon, no tshark
    model = _Model()
    asyncio.run(team.run_role(Session(name="t"), _ctx(host, model), "artifacts", "Summarise"))
    assert model.requests


def test_the_lead_sees_every_roles_servers_in_project_status(local):
    host = _StateHost(offline={"reach": "its script is missing"}, drop=("reach",))
    s = Session(name="t")
    s._turn_ctx = _ctx(host, _Model())
    status = team.project_status(s)
    assert "Role servers:" in status
    assert "- static: ghidra connected (30 tools), reach offline (its script is missing)" in status


def test_the_host_names_each_servers_state_without_its_error_text():
    host = mcp_host.MCPHost({"a": {}, "b": {}, "c": {}})

    class Conn:
        def __init__(self, connected, error=None):
            self.connected, self.error = connected, error

    host._conns = {"a": Conn(True), "b": Conn(False, "ServerSpecError: script not found: "
                                                     "/Users/x/secret/servers/b.py")}
    host.errors["b"] = host._conns["b"].error
    assert host.server_state("a") == ("connected", "")
    assert host.server_state("b") == ("offline", "its script is missing")
    assert host.server_state("c") == ("disabled", "not enabled in the Servers panel")
    assert host.server_state("d") == ("not_configured", "not in the server catalogue")
