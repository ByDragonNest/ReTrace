"""W4-4: tool contracts a small local model can act on, for the vulnerability-path tools only.

The guardian's condition: only the ~25 tools on the source-to-sink, IOCTL, deployment and
confirmation path get this work (`CONTRACTS` below); nothing here asks it of any other tool.

* Every parameter is described; every limit, timeout, duration, count and `max_*` has a maximum;
  a known closed set is in the schema (a `pattern` over the set for a comma-separated list).
* The analysed file is `path`. The run file of a tool that runs the target keeps the name the
  approval card reads (`run_file_arg`); winsec's earlier `exe_path` still works, unadvertised.
* Each description says when to use the tool, what it returns (`Returns:`) and what to call next
  (`Next:`).
* Every list-shaped tool takes `offset`; every truncation ends with the one shared marker
  (`servers/_out.py`) that says what was shown out of how much and how to get the rest.
* Each manifest entry carries the server's advertised `input_schema` (equal, checked here) and a
  `max_output_chars` no lower than the server's own cap, so the host never cuts the marker off;
  the x64dbg composites carry an `output_schema` the host validates replies against.
* The host fills a missing required `path` with the project's target only for a tool a shipped
  manifest opts in (`path_is_target`) at a read class, and says so to the model without naming
  the file.

After changing a contracted tool's signature, refresh the manifests with
    python3 tests/test_tool_contracts.py --write
and review the diff.
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("mcp.server.fastmcp")

ROOT = Path(__file__).resolve().parent.parent
SERVERS = ROOT / "servers"
MANIFESTS = ROOT / "reforge" / "manifests"

#: server -> (file, the vulnerability-path tools that carry a contract). The proposal's list.
CONTRACTS = {
    "ghidra": ("bridge_mcp_ghidra.py", (
        "decompile_function", "decompile_function_by_address", "decompile_callers",
        "get_xrefs_to", "get_xrefs_from", "string_uses", "list_imports", "list_functions")),
    "reach": ("reach_mcp.py", (
        "build_cfg", "reachable_sinks", "paths_to_sink", "paths_to_address", "function_callers",
        "find_input_to_sink_flow", "clear_cache")),
    "attack_surface": ("attack_surface_mcp.py", (
        "attack_surface_summary", "input_vectors", "list_exports", "find_sink_imports")),
    "driver": ("driver_mcp.py", ("list_ioctls", "driver_attack_surface", "driver_imports_audit",
                                 "find_device_names")),
    "winsec": ("winsec_mcp.py", ("full_deployment_audit", "dll_hijack_candidates",
                                 "signature_check")),
    # Batch 31: every tool that reads the target file opts in to `path_is_target`, which only a
    # contracted tool may (test_the_opted_in_tools_get_the_target_and_are_reads_with_a_required_path).
    "hardening": ("hardening_mcp.py", ("hardening_audit",)),
    "crypto": ("crypto_mcp.py", ("crypto_secrets_scan",)),
    "sbom": ("sbom_mcp.py", ("detect_components", "cve_lookup")),
    "frida": ("frida_mcp.py", ("trace_sinks",)),
    "x64dbg": ("x64dbg.py", ("BreakAndInspect", "ReadCallArguments", "x64dbg_state",
                             "SetDebuggeeCommandLine")),
    "fuzz": ("fuzz_mcp.py", ("triage_crash",)),
}
#: Tools that return a list a model may need to page through.
LIST_SHAPED = {("ghidra", "list_functions"), ("ghidra", "list_imports"),
               ("ghidra", "get_xrefs_to"), ("ghidra", "get_xrefs_from"),
               ("ghidra", "decompile_callers"), ("ghidra", "string_uses"),
               ("reach", "function_callers"), ("attack_surface", "list_exports"),
               ("driver", "list_ioctls"), ("sbom", "cve_lookup")}
#: Integer parameters that cost time or output: each must have a maximum.
BOUNDED = re.compile(r"^(limit|timeout|timeout_seconds|duration|count|arg_count|max_\w+)$")
#: Names other releases gave the analysed file.
OLD_FILE_NAMES = {"target", "binary", "exe_path", "file", "file_path", "filepath", "pcap",
                  "binary_path", "executable"}
#: The run file of a tool that runs the target: the manifest's run_file_arg, read by the approval
#: card (M3), so it keeps its name and gets no alias that could be a decoy.
RUN_FILES = {("frida", "trace_sinks"): "target", ("fuzz", "triage_crash"): "binary"}
#: Tools whose `path` is optional or absent on purpose.
NO_PATH = {("reach", "clear_cache"), ("frida", "trace_sinks"), ("fuzz", "triage_crash")} | {
    ("ghidra", t) for t in CONTRACTS["ghidra"][1]} | {
    ("x64dbg", t) for t in CONTRACTS["x64dbg"][1]} | {("sbom", "cve_lookup")}
#: The most a contracted tool's description may run to: a local model sees six tools a step.
MAX_DESCRIPTION = 1100
#: The longest `max_output_chars` a contracted tool may declare.
MAX_OUTPUT_CEILING = 40000
#: Contracted tools with no per-tool ceiling: x64dbg_state has no cap of its own (its module list
#: is the operator's choice), and a ceiling would cut its JSON mid-object.
NO_CEILING = {("x64dbg", "x64dbg_state")}

_MODULES: dict = {}


def _module(server: str):
    if server not in _MODULES:
        filename = CONTRACTS[server][0]
        sys.path.insert(0, str(SERVERS))
        spec = importlib.util.spec_from_file_location(f"w44_{server}", str(SERVERS / filename))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _MODULES[server] = module
    return _MODULES[server]


def _advertised(server: str) -> dict:
    return {t.name: t for t in asyncio.run(_module(server).mcp.list_tools())}


def _manifest(server: str) -> dict:
    return json.loads((MANIFESTS / f"{server}.json").read_text(encoding="utf-8"))


def _declared(server: str) -> dict:
    return {t["name"]: t for t in _manifest(server)["tools"]}


def _contracted():
    for server, (_file, tools) in CONTRACTS.items():
        for tool in tools:
            yield server, tool


def _server_cap(server: str) -> int:
    module = _module(server)
    return int(getattr(module, "OUTPUT_CAP", None) or getattr(module, "CAP", 0) or 0)


# --------------------------------------------------------------------------- manifests
def sync_manifests(write: bool) -> list:
    """The manifests whose contracted entries' `input_schema` differ from what the servers
    advertise; rewritten when `write`."""
    stale = []
    for server, (_file, tools) in CONTRACTS.items():
        advertised = _advertised(server)
        manifest = _manifest(server)
        changed = False
        for entry in manifest["tools"]:
            if entry["name"] in tools:
                schema = advertised[entry["name"]].inputSchema
                if entry.get("input_schema") != schema:
                    entry["input_schema"] = schema
                    changed = True
        if changed:
            stale.append(server)
            if write:
                (MANIFESTS / f"{server}.json").write_text(
                    json.dumps(manifest, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    return stale


def test_every_contracted_tool_is_registered_and_declared():
    for server, tool in _contracted():
        assert tool in _advertised(server), (server, tool)
        assert tool in _declared(server), (server, tool)


def test_the_manifest_input_schema_equals_what_the_server_advertises():
    stale = sync_manifests(write=False)
    assert not stale, (f"manifests out of date with their servers: {stale}. Run "
                       "`python3 tests/test_tool_contracts.py --write` and review the diff.")


def test_only_the_contracted_tools_carry_an_input_schema():
    """The guardian's condition: no schema work on tools outside the vulnerability path."""
    for path in sorted(MANIFESTS.glob("*.json")):
        manifest = json.loads(path.read_text(encoding="utf-8"))
        allowed = set(CONTRACTS.get(manifest["server"], ("", ()))[1])
        for entry in manifest.get("tools", []):
            if "input_schema" in entry or "max_output_chars" in entry:
                assert entry["name"] in allowed, (manifest["server"], entry["name"])


@pytest.mark.parametrize("server,tool", sorted(_contracted()))
def test_max_output_chars_keeps_the_server_s_own_marker(server, tool):
    """At least the server's own cap (the host's per-tool cut also bounds what the evidence
    stores, so it must not cut the server's marker or what read_evidence pages through, W2-8),
    and at most MAX_OUTPUT_CEILING."""
    declared = _declared(server)[tool].get("max_output_chars")
    if (server, tool) in NO_CEILING:
        assert declared is None
        return
    assert declared, (server, tool)
    assert _server_cap(server) <= declared <= MAX_OUTPUT_CEILING, (server, tool, declared)


# --------------------------------------------------------------------------- parameters
@pytest.mark.parametrize("server,tool", sorted(_contracted()))
def test_every_parameter_is_described_and_bounded(server, tool):
    schema = _advertised(server)[tool].inputSchema
    for name, spec in (schema.get("properties") or {}).items():
        assert len(spec.get("description", "")) >= 10, f"{server}.{tool}.{name}: no description"
        if spec.get("type") == "integer":
            assert "minimum" in spec, f"{server}.{tool}.{name}: no minimum"
            if BOUNDED.match(name):
                assert "maximum" in spec, f"{server}.{tool}.{name}: no maximum"
        if spec.get("type") == "string":
            assert "maxLength" in spec or "pattern" in spec, f"{server}.{tool}.{name}: unbounded"


@pytest.mark.parametrize("server,tool", sorted(LIST_SHAPED))
def test_every_list_shaped_tool_takes_an_offset(server, tool):
    props = _advertised(server)[tool].inputSchema["properties"]
    assert props["offset"]["type"] == "integer" and props["offset"]["minimum"] == 0
    assert "maximum" in props["limit"]


@pytest.mark.parametrize("server,tool", sorted(_contracted()))
def test_the_analysed_file_is_named_path(server, tool):
    schema = _advertised(server)[tool].inputSchema
    props = set(schema.get("properties") or {})
    old = props & OLD_FILE_NAMES
    if (server, tool) in RUN_FILES:
        assert old == {RUN_FILES[(server, tool)]}
        assert _declared(server)[tool]["run_file_arg"] == RUN_FILES[(server, tool)]
        assert "path" not in props            # one name for the file that runs, never two
        return
    assert not old, f"{server}.{tool}: {old}"
    if (server, tool) not in NO_PATH:
        assert "path" in schema.get("required", []), f"{server}.{tool}"


def test_winsec_still_accepts_exe_path_without_advertising_it(tmp_path):
    winsec = _module("winsec")
    assert "exe_path" not in _advertised("winsec")["full_deployment_audit"].inputSchema["properties"]
    missing = str(tmp_path / "gone.exe")
    for args in ({"path": missing}, {"exe_path": missing}):
        with pytest.raises(Exception, match="file not found"):
            asyncio.run(winsec.mcp.call_tool("full_deployment_audit", args))


@pytest.mark.parametrize("server,tool,param,names", [
    ("frida", "trace_sinks", "categories", lambda m: m.TRACE_CATEGORY_NAMES),
    ("attack_surface", "find_sink_imports", "category", lambda m: m.CATEGORY_NAMES),
])
def test_a_closed_set_is_in_the_schema(server, tool, param, names):
    spec = _advertised(server)[tool].inputSchema["properties"][param]
    legal = names(_module(server))
    pattern = re.compile(spec["pattern"])
    assert len(legal) >= 8
    for name in legal:
        assert pattern.search(name) and pattern.search(f"{name}, {legal[0]}"), name
        assert name in spec["description"] or name in json.dumps(spec)
    assert pattern.search("")
    for bad in ("nope", "exec;rm", "exec,,load", "EXEC", "exec load"):
        assert not pattern.search(bad), bad


def test_the_closed_set_is_refused_before_the_tool_runs():
    from mcp.server.fastmcp.exceptions import ToolError

    with pytest.raises(ToolError, match="pattern"):
        asyncio.run(_module("attack_surface").mcp.call_tool(
            "find_sink_imports", {"path": "/x", "category": "not_a_class"}))


# --------------------------------------------------------------------------- descriptions
@pytest.mark.parametrize("server,tool", sorted(_contracted()))
def test_each_description_says_when_what_and_next(server, tool):
    text = _advertised(server)[tool].description or ""
    first = text.strip().split("\n")[0]
    assert len(first) >= 30, (server, tool)
    assert "Returns:" in text and "Next:" in text, (server, tool)
    assert text.index("Returns:") < text.index("Next:"), (server, tool)
    assert len(text) <= MAX_DESCRIPTION, (server, tool, len(text))
    assert "Args:" not in text, (server, tool)       # the arguments are in the schema


def test_frida_keeps_its_hypothesis_first_line():
    assert _advertised("frida")["trace_sinks"].description.startswith(
        "Confirm or refute a sink hypothesis: record the arguments that reach")


# --------------------------------------------------------------------------- the marker
def _out():
    return _module("reach")._out


def test_the_shared_marker_names_the_total_and_the_next_offset():
    out = _out()
    assert out.more(0, 40, 312, "functions") == (
        "…(truncated: showing 1-40 of 312 functions; call again with offset=40)")
    assert out.more(40, 40, None, "references") == (
        "…(truncated: showing 41-80 references; there may be more; call again with offset=80)")
    lines = out.page([f"f{i}" for i in range(10)], 4, 3, "functions")
    assert lines == ["f4", "f5", "f6",
                     "…(truncated: showing 5-7 of 10 functions; call again with offset=7)"]
    assert out.page(["a", "b"], 0, 5) == ["a", "b"]
    assert out.page(["a", "b"], 9, 5)[0].startswith("(offset 9 is past the end: there are 2")


@pytest.mark.parametrize("limit", [200, 1000, 14000])
def test_cap_never_exceeds_its_limit_and_says_how_much(limit):
    out = _out()
    text = "\n".join(f"line {i} " + "x" * 50 for i in range(2000))
    capped = out.cap(text, limit, "lower max_depth")
    assert len(capped) <= limit
    assert capped.endswith("characters; lower max_depth)")
    assert f"of {len(text)} characters" in capped and out.MARKER in capped
    assert out.cap("short", limit, "x") == "short"


@pytest.mark.parametrize("server", ["reach", "attack_surface"])
def test_the_report_servers_end_a_cut_answer_with_the_shared_marker(server):
    module = _module(server)
    capped = module._cap("y" * (module.CAP * 2))
    assert len(capped) <= module.CAP and module._out.MARKER in capped
    source = (SERVERS / CONTRACTS[server][0]).read_text(encoding="utf-8")
    assert '"\\n…(truncated)"' not in source


class _Plugin:
    """A 1.x or 2.x GhidraMCP plugin answering from a table; unknown paths 404."""

    def __init__(self, version, routes):
        self.version, self.routes, self.calls = version, routes, []

    def _answer(self, method, url, params):
        from urllib.parse import urlparse

        path = urlparse(url).path.strip("/")
        self.calls.append((method, path, dict(params or {})))
        body = self.routes.get((method, path))
        if body is None and self.version == "v2" and path == "health":
            body = json.dumps({"success": True, "data": {"status": "ok", "version": "2.0",
                                                          "ghidra_version": "12.1.4"}})
        status = 200 if body is not None else 404
        body = body if isinstance(body, str) else json.dumps(body) if body is not None else ""
        return SimpleNamespace(status_code=status, iter_content=lambda size: iter([body.encode()]),
                               close=lambda: None)

    def get(self, url, params=None, **_):
        return self._answer("GET", url, params)

    def post(self, url, data=None, **_):
        return self._answer("POST", url, data if isinstance(data, dict) else {"_body": data})


def _ghidra(monkeypatch, plugin):
    bridge = _module("ghidra")
    monkeypatch.setattr(bridge, "_SESSION", plugin)
    bridge._API.clear()
    return bridge


def test_a_1x_function_list_is_paged_here_with_the_total(monkeypatch):
    names = "\n".join(f"FUN_{i:08x} at {i:08x}" for i in range(250))
    bridge = _ghidra(monkeypatch, _Plugin("v1", {("GET", "list_functions"): names}))
    first = bridge.list_functions()
    assert len(first) == 101 and first[0] == "FUN_00000000 at 00000000"
    assert first[-1] == ("…(truncated: showing 1-100 of 250 functions; call again with "
                         "offset=100)")
    last = bridge.list_functions(offset=200, limit=100)
    assert len(last) == 50 and last[-1] == "FUN_000000f9 at 000000f9"


def test_a_2x_page_note_becomes_the_shared_marker(monkeypatch):
    page = {"success": True, "data": {
        "items": [{"name": f"f{i}", "address": f"{i:08x}"} for i in range(100)],
        "offset": 0, "limit": 100, "total": 312, "has_more": True}}
    plugin = _Plugin("v2", {("GET", "functions"): page})
    bridge = _ghidra(monkeypatch, plugin)
    lines = bridge.list_functions()
    assert lines[-1] == ("…(truncated: showing 1-100 of 312 functions; call again with "
                         "offset=100)")
    assert ("GET", "functions", {"offset": 0, "limit": 100}) in plugin.calls


def test_a_full_1x_xref_page_says_there_may_be_more(monkeypatch):
    refs = "\n".join(f"From {i:08x} in f{i} [UNCONDITIONAL_CALL]" for i in range(5))
    bridge = _ghidra(monkeypatch, _Plugin("v1", {("GET", "xrefs_to"): refs}))
    lines = bridge.get_xrefs_to("0x401000", limit=5)
    assert lines[-1] == ("…(truncated: showing 1-5 references; there may be more; call again "
                         "with offset=5)")
    assert bridge.get_xrefs_to("0x401000", limit=10)[-1].startswith("From 00000004")


def test_a_huge_decompilation_is_cut_with_the_marker(monkeypatch):
    code = "int big(void)\n{\n" + "  x = y;\n" * 20000 + "}"
    bridge = _ghidra(monkeypatch, _Plugin("v1", {("POST", "decompile"): code}))
    out = bridge.decompile_function("big")
    assert len(out) <= bridge.OUTPUT_CAP and "disassemble_function" in out.splitlines()[-1]
    assert out.splitlines()[-1].startswith(bridge._out.MARKER)


def test_decompile_callers_pages_its_callers(monkeypatch):
    refs = "\n".join(f"From {0x401000 + i:08x} in caller{i} [UNCONDITIONAL_CALL]"
                     for i in range(5))
    bridge = _ghidra(monkeypatch, _Plugin("v1", {("GET", "function_xrefs"): refs,
                                                  ("GET", "decompile_function"): "void f(){}"}))
    out = bridge.decompile_callers.fn(name="strcpy", limit=2, offset=2)
    assert out.startswith("# Callers of 'strcpy': caller2 @ 00401002, caller3 @ 00401003")
    assert ("…(truncated: showing 3-4 of 5 calling functions; call again with offset=4)"
            in out)


# --------------------------------------------------------------------------- reply schemas
_STATE = {"state": "paused", "is_alive": True, "pid": 4242, "confidence": 0.9,
          "evidence": ["two probes agree"], "cip": "0x401000", "csp": "0x14fe00",
          "cip_module": "target.exe",
          "image": {"path": "C:\\work\\target.exe", "exists": None, "sha256": None,
                    "size": None, "base": "0x400000", "verified": "unverified"}}
_ARGS = {"arch": "x64", "csp": "0x14fe00", "layout": "call_site",
         "arguments": [{"index": 1, "value": "0x1000", "as_string": "cmd.exe /c x"},
                       {"index": 2, "value": None}]}


@pytest.mark.parametrize("tool,good,bad", [
    ("x64dbg_state", _STATE, {"is_alive": True}),
    ("x64dbg_state", {"state": "no_debuggee", "is_alive": False, "pid": None, "image": None,
                      "confidence": 0.95, "evidence": []}, {"state": 3, "is_alive": "yes"}),
    # Batch 21: the retired word, and an answer without the image, are not the contract.
    ("x64dbg_state", {**_STATE, "image": None},
     {"state": "terminated_confirmed", "is_alive": False, "pid": None, "image": None}),
    ("x64dbg_state", {"state": "unknown", "is_alive": None, "pid": None, "image": None},
     {k: v for k, v in _STATE.items() if k != "image"}),
    # Batch 21 fix round: a safe_read answers no register file (GetRegisterDump gates it).
    ("x64dbg_state", _STATE, {**_STATE, "registers": {"rcx": "0x1000"}}),
    ("ReadCallArguments", _ARGS, {"arch": "x64", "csp": "0x1"}),
    ("ReadCallArguments", _ARGS, {k: v for k, v in _ARGS.items() if k != "layout"}),
    ("BreakAndInspect", {"breakpoint": "0x401000", "hit": "unverified", "stopped_at": None,
                         "note": "cip unreadable"}, {"breakpoint": "0x401000", "hit": "maybe"}),
    ("BreakAndInspect", {"breakpoint": "0x401000", "hit": True, "stopped_at": "0x401000",
                         **_ARGS}, {"breakpoint": "0x401000"}),
    ("BreakAndInspect", {"breakpoint": "0x401000", "hit": False, "paused": False,
                         "state": "terminated", "note": "exited"}, {"hit": "no"}),
])
def test_the_x64dbg_composites_replies_are_validated(tool, good, bad):
    from reforge import mcp_manifest

    schema = _declared("x64dbg")[tool]["output_schema"]
    mcp_manifest.validate_against(schema, good, direction="result", tool=tool)
    with pytest.raises(mcp_manifest.SchemaViolation):
        mcp_manifest.validate_against(schema, bad, direction="result", tool=tool)


# --------------------------------------------------------------------------- the host's path
def test_remap_maps_path_aliases_and_never_fills_a_path():
    from reforge import agent

    schema = {"properties": {"path": {}, "max_depth": {}}, "required": ["path"]}
    assert agent._remap_args({"binary": "/t"}, schema) == {"path": "/t"}
    assert agent._remap_args({"file_path": "/t", "max_depth": 3}, schema) == \
        {"max_depth": 3, "path": "/t"}
    # An optional argument alone is not a guessed path; nothing is filled here.
    assert agent._remap_args({"max_depth": 3}, schema) == {"max_depth": 3}
    assert agent._remap_args({}, schema) == {}
    run = {"properties": {"target": {}, "spawn": {}}, "required": ["target"]}
    assert agent._remap_args({"target": "/x"}, run) == {"target": "/x"}


def test_the_default_path_goes_in_only_for_a_required_missing_path():
    from reforge import agent

    schema = {"properties": {"path": {}, "max_depth": {}}, "required": ["path"]}
    fill = agent._fill_default_path
    assert fill({"max_depth": 3}, schema, "/proj/t.exe") == \
        ({"max_depth": 3, "path": "/proj/t.exe"}, True)
    assert fill({"path": "/a"}, schema, "/proj/t.exe") == ({"path": "/a"}, False)
    assert fill({}, schema, "") == ({}, False)
    assert fill({}, {"properties": {"path": {}}}, "/t") == ({}, False)
    assert fill({}, {"properties": {"name": {}}, "required": ["name"]}, "/t") == ({}, False)


@pytest.mark.parametrize("qualified,why", [
    ("procmon__procmon_load_xml", "a parser: its path is an uploaded artifact"),
    ("ghidra__rename_function", "write_or_patch"),
    ("sbom__generate_sbom", "not opted in"),
    ("sbom__cve_lookup", "network"),
    ("fuzz__triage_crash", "dynamic_execution"),
    ("thirdparty__scan_file", "unmanifested"),
    ("reach__no_such_tool", "undeclared, refused"),
])
def test_no_default_path_outside_the_opted_in_read_tools(qualified, why):
    from reforge import agent

    s = SimpleNamespace(target_path="/proj/target.exe")
    assert agent._default_path_for(s, qualified) == "", why


def test_the_opted_in_tools_get_the_target_and_are_reads_with_a_required_path():
    from reforge import agent

    s = SimpleNamespace(target_path="/proj/target.exe")
    assert agent._default_path_for(s, "reach__reachable_sinks") == "/proj/target.exe"
    assert agent._default_path_for(SimpleNamespace(target_path=""), "reach__build_cfg") == ""
    opted = 0
    for path in sorted(MANIFESTS.glob("*.json")):
        manifest = json.loads(path.read_text(encoding="utf-8"))
        for entry in manifest.get("tools", []):
            if not entry.get("path_is_target"):
                continue
            opted += 1
            server, tool = manifest["server"], entry["name"]
            assert tool in CONTRACTS.get(server, ("", ()))[1], (server, tool)
            assert entry["risk_class"] in ("safe_read", "sensitive_read"), (server, tool)
            assert not entry.get("parser") and not entry.get("run_file_arg"), (server, tool)
            assert "path" in _advertised(server)[tool].inputSchema["required"], (server, tool)
    assert opted == 20


def test_the_model_is_told_when_the_path_was_filled_in(monkeypatch, tmp_path, caplog):
    from reforge import agent, config
    from reforge.llm import ToolCall
    from reforge.session import Session

    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(config, "WORKSPACE_DIR", ws)
    monkeypatch.setattr(config, "ALLOW_OUTSIDE_WORKSPACE", False)
    monkeypatch.setattr(config, "EXTERNAL_ROOTS", [])
    monkeypatch.setattr(config, "SAFETY_MODE", "assisted")
    s = Session("aaaa11112222", "w44")
    own = ws / s.id
    own.mkdir()
    (own / "target.exe").write_bytes(b"MZ this project's binary")
    s.target_path = str(own / "target.exe")
    tool = "attack_surface__input_vectors"
    calls = []

    class Host:
        tools = {tool: SimpleNamespace(risk_class="", schema={
            "type": "object", "properties": {"path": {"type": "string"}},
            "required": ["path"]})}

        async def call(self, qualified, args):
            calls.append((qualified, dict(args)))
            return {"is_error": False, "text": "# Input vectors: target.exe"}

    class Registry:
        def qualified_for(self, name):
            return name

        def spec(self, q):
            return {"name": q, "description": q, "input_schema": Host.tools[q].schema}

    out = asyncio.run(agent._dispatch(s, Host(), Registry(), ToolCall("c1", tool, {}),
                                      offered={tool}))
    assert calls == [(tool, {"path": s.target_path})]
    assert out["content"].startswith("(No `path` was given: ReTrace used the project's target "
                                     "file.")
    # The note sits outside the untrusted frame: it names no file.
    assert "target.exe" not in out["content"].split("\n")[0]
    for i, args in enumerate(({"path": s.target_path}, {"binary_file": s.target_path},
                              {"pth": s.target_path})):
        calls.clear()
        caplog.clear()
        with caplog.at_level("INFO"):
            out = asyncio.run(agent._dispatch(s, Host(), Registry(),
                                              ToolCall(f"c{i + 2}", tool, args), offered={tool}))
        assert calls == [(tool, {"path": s.target_path})], args
        assert "No `path`" not in out["content"], args
        assert "path defaulted" not in caplog.text, args


# --------------------------------------------------------------------------- fix round
def test_a_zero_item_marker_never_loops():
    out = _out()
    assert out.more(5, 0, 5, "functions").startswith("(offset 5 is past the end")
    marker = out.more(5, 0, None, "strings")
    assert marker.startswith(out.MARKER) and "offset=5 and a lower limit" in marker
    assert out.more(0, 3, 9, "IOCTLs", call="call list_ioctls").endswith(
        "call list_ioctls with offset=3)")


def test_a_page_stops_before_its_character_budget():
    out = _out()
    items = [f"  {'x' * 90} {i}" for i in range(500)]
    lines = out.page(items, 0, 500, "exports", max_chars=2000)
    assert sum(len(x) + 1 for x in lines[:-1]) <= 2000
    nxt = len(lines) - 1
    assert lines[-1].endswith(f"call again with offset={nxt})") and "of 500 exports" in lines[-1]
    assert out.page(["y" * 5000], 0, 10, max_chars=100) == ["y" * 5000]   # one item at least


@pytest.mark.parametrize("server,names", [
    ("frida", lambda m: m.TRACE_CATEGORY_NAMES),
    ("attack_surface", lambda m: m.CATEGORY_NAMES),
])
def test_catalogue_names_are_plain_identifiers(server, names):
    """The pattern escapes them anyway; a name outside [a-z0-9_] would still be a surprise in a
    schema a model reads."""
    for name in names(_module(server)):
        assert re.fullmatch(r"[a-z0-9_]+", name), name


def test_a_long_1x_line_is_shown_cut_never_skipped(monkeypatch):
    bridge = _ghidra(monkeypatch, _Plugin("v1", {("GET", "imports"): "x" * 50000 + " -> 0"}))
    lines = bridge.list_imports(limit=1)
    assert len(lines[0]) < bridge.OUTPUT_CAP and lines[0].startswith("xxx")


def test_string_uses_counts_what_it_resolved_before_the_budget(monkeypatch):
    strings = "\n".join(f'0040{i:04x}: "cmd {i}"' for i in range(5))
    bridge = _ghidra(monkeypatch, _Plugin("v1", {("GET", "strings"): strings,
                                                  ("GET", "xrefs_to"): "From 00401234 in f [DATA]"}))
    ticks = iter([0, 0, 0, 10 ** 6, 10 ** 6, 10 ** 6])
    monkeypatch.setattr(bridge, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    out = bridge.string_uses.fn(substring="cmd", limit=5)
    assert "stopped at the" in out and "after 2 strings" in out
    assert out.splitlines()[-1] == ("…(truncated: showing 1-2 of 5 matching strings; call again "
                                    "with offset=2)")


def test_decompile_callers_numbers_callers_the_same_on_every_page(monkeypatch):
    refs = "\n".join(f"From {0x401000 + i:08x} in caller{i} [UNCONDITIONAL_CALL]"
                     for i in range(30))
    plugin = _Plugin("v1", {("GET", "function_xrefs"): refs,
                            ("GET", "decompile_function"): "void f(){}"})
    bridge = _ghidra(monkeypatch, plugin)
    out = bridge.decompile_callers.fn(name="strcpy", limit=3, offset=24)
    assert out.startswith("# Callers of 'strcpy': caller24 @")
    assert "showing 25-27 of 30 calling functions; call again with offset=27" in out
    fetched = [p["limit"] for m, path, p in plugin.calls if path == "function_xrefs"]
    assert fetched == [bridge.CALLER_REFS_CAP]


def test_the_driver_composite_points_its_marker_at_list_ioctls(monkeypatch, tmp_path):
    driver = _module("driver")
    sys_file = tmp_path / "d.sys"
    sys_file.write_bytes(b"MZ")
    codes = [{"hex": f"0x{0x222000 + 4 * i:08X}", "method": 3, "access": 0, "confidence": 0.9,
              "custom_device_type": True, "device_type_hex": "0x0022", "function": 0x800 + i,
              "reasons": ["compared in a dispatch switch"]} for i in range(200)]
    monkeypatch.setattr(driver, "extract_ioctls", lambda path, strict=True: {
        "ioctls": [dict(c) for c in codes], "device_types": [(0x22, 200)]})
    monkeypatch.setattr(driver, "driver_imports_audit", lambda path: "imports")
    monkeypatch.setattr(driver, "find_device_names", lambda path, limit=15: "devices")
    report = driver.driver_attack_surface(str(sys_file))
    marker = [x for x in report.splitlines() if x.startswith(driver._out.MARKER)]
    assert len(marker) == 1 and "call again" not in report, marker
    assert re.search(r"of 200 IOCTLs; call list_ioctls with offset=\d+\)$", marker[0])
    assert "## 4. Mandatory next step" in report      # the IOCTL list left the rest room
    page = driver.list_ioctls(str(sys_file), limit=100)
    assert len(page) <= driver.CAP
    marker = [x for x in page.splitlines() if x.startswith(driver._out.MARKER)]
    assert marker and "of 200 IOCTLs; call again with offset=" in marker[0]


def test_every_ioctl_page_keeps_the_compare_rva_and_the_coverage_gaps(monkeypatch, tmp_path):
    """W4-4 paging over the engine's scan (W4-5): each page shows where a code is compared, and
    what a scan bound left unread is said on every page, past the end and in the composite."""
    driver = _module("driver")
    sys_file = tmp_path / "d.sys"
    sys_file.write_bytes(b"MZ")
    gap = "IOCTL scan: 4096 bytes of code past the first 8388608 were not read."
    codes = [{"hex": f"0x{0x222003 + 4 * i:08X}", "method": 3, "access": 0, "confidence": 10,
              "custom_device_type": False, "device_type_hex": "0x0022", "function": 0x800 + i,
              "reasons": ["followed by a conditional jump (dispatch pattern)"],
              "dispatch": i % 2 == 0, "rva": 0x1000 + 0x10 * i, "section": ".text"}
             for i in range(200)]
    monkeypatch.setattr(driver, "extract_ioctls", lambda path, strict=True: {
        "ioctls": [dict(c) for c in codes], "device_types": [(0x22, 200)],
        "coverage_gaps": [gap]})
    first = driver.list_ioctls(str(sys_file), limit=100)
    assert len(first) <= driver.CAP
    assert "dispatch compare (cmp + branch) at RVA 0x1000 in .text" in first
    assert "compare (no branch) at RVA 0x1010 in .text" in first
    marker = [x for x in first.splitlines() if x.startswith(driver._out.MARKER)]
    assert len(marker) == 1 and "of 200 IOCTLs; call again with offset=" in marker[0]
    assert first.count(f"Coverage gap: {gap}") == 1
    nxt = int(re.search(r"offset=(\d+)\)$", marker[0]).group(1))
    second = driver.list_ioctls(str(sys_file), limit=100, offset=nxt)
    assert f"**{codes[nxt]['hex']}**" in second and f"Coverage gap: {gap}" in second
    past = driver.list_ioctls(str(sys_file), offset=500)
    assert "past the end" in past and f"Coverage gap: {gap}" in past
    monkeypatch.setattr(driver, "driver_imports_audit", lambda path: "imports")
    monkeypatch.setattr(driver, "find_device_names", lambda path, limit=15: "devices")
    report = driver.driver_attack_surface(str(sys_file))
    assert f"Coverage gap: {gap}" in report and "## 4. Mandatory next step" in report


def _x64(monkeypatch, text):
    x64 = _module("x64dbg")
    dump = {"rcx": "0x1000", "rdx": "0x2000", "r8": "0x3000", "r9": "0x4000", "rsp": "0x14fe00"}
    monkeypatch.setattr(x64, "GetRegisterDump", lambda: dump)
    monkeypatch.setattr(x64, "_vr_read_ptr", lambda addr, size: 0x5000)
    # Batch 21: the strings are read by `_read_string` (ReadStringSmart adds the debuggee
    # header), and ReadCallArguments reads only a paused debuggee, at its instruction.
    monkeypatch.setattr(x64, "_read_string", lambda addr, max_len=256: {"string": text})
    monkeypatch.setattr(x64, "_classify_process_state", lambda confirm_exit=True: {
        "state": "paused", "is_alive": True, "pid": 4242, "cip": 0x401000})
    monkeypatch.setattr(x64, "_vr_instruction", lambda addr: "call rax")
    return x64


def test_read_call_arguments_caps_each_string_and_stays_valid_json(monkeypatch):
    from reforge import mcp_manifest

    x64 = _x64(monkeypatch, "C:\\" + "A" * 5000)
    reply = x64.ReadCallArguments(count=16)
    text = json.dumps(reply, indent=2)
    assert len(text) < _declared("x64dbg")["ReadCallArguments"]["max_output_chars"]
    assert all(len(a["as_string"]) == x64.AS_STRING_CAP and a["as_string_truncated"]
               for a in reply["arguments"])
    mcp_manifest.validate_against(_declared("x64dbg")["ReadCallArguments"]["output_schema"],
                                  json.loads(text), direction="result", tool="ReadCallArguments")
    short = _x64(monkeypatch, "cmd.exe").ReadCallArguments(count=2)
    assert short["arguments"][0]["as_string"] == "cmd.exe"
    assert "as_string_truncated" not in short["arguments"][0]


@pytest.mark.parametrize("env,ceiling", [(None, 90), ("120", 90), ("60", 40), ("15", 1),
                                         ("junk", 90)])
def test_break_and_inspect_waits_less_than_the_host(monkeypatch, env, ceiling):
    x64 = _module("x64dbg")
    if env is None:
        monkeypatch.delenv("RETRACE_TOOL_TIMEOUT", raising=False)
    else:
        monkeypatch.setenv("RETRACE_TOOL_TIMEOUT", env)
    assert x64.break_wait_ceiling() == ceiling


def test_the_host_tells_each_server_its_call_timeout(monkeypatch):
    from reforge import config, mcp_host

    monkeypatch.setattr(config, "TOOL_CALL_TIMEOUT", 75)
    # A spec that is not a bundled script is also told "no root" (fail closed, L1).
    assert mcp_host.server_env({}) == {"RETRACE_TOOL_TIMEOUT": "75", "RETRACE_ALLOWED_ROOTS": ""}
    assert mcp_host.server_env({"env": {"A": 1}, "timeout": 300}) == \
        {"A": "1", "RETRACE_TOOL_TIMEOUT": "300", "RETRACE_ALLOWED_ROOTS": ""}


if __name__ == "__main__":
    changed = sync_manifests(write="--write" in sys.argv)
    print("manifests " + ("rewritten" if "--write" in sys.argv else "out of date") + ": "
          + (", ".join(changed) if changed else "none"))
