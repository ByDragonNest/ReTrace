"""W2-10: the bundled Ghidra bridge is ReTrace's default `ghidra` server.

What these pin:

* the bridge talks to both GhidraMCP plugin APIs - 1.x (plain text) and 2.x (a JSON envelope at
  partly different paths, the release for Ghidra 12) - and returns one text shape;
* its xref tools emit the 1.x plugin's own reference line, `From <addr> in <func> [<TYPE>]`
  (`String.format("From %s%s [%s]", ...)` in GhidraMCPPlugin.java 1.4), type included, and
  `reforge.xref_enrich` parses the bridge's own output through a real MCP round trip;
* every failure is a ToolError, including the 1.x plugin's in-band failures sent with HTTP 200;
* `decompile_callers` and `string_uses` read those real formats. Both searched the plugin's lines
  for `0x...`, which the plugin never prints, so against a real Ghidra they found nothing.

The plugin replies below are written from the plugin sources (1.4: GhidraMCPPlugin.java; 2.0:
GhidraAnalysisService.java, Model.java, Json.java), not from memory. A live-Ghidra recording is
the W2-7 follow-up.
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
from pathlib import Path
from urllib.parse import urlparse

import pytest

pytest.importorskip("mcp")

from mcp.server.fastmcp.exceptions import ToolError  # noqa: E402
from mcp.shared.memory import create_connected_server_and_client_session  # noqa: E402

from reforge import mcp_manifest, xref_enrich as xe  # noqa: E402
from reforge.mcp_host import MCPHost  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
_COUNT = [0]


def _bridge():
    _COUNT[0] += 1
    spec = importlib.util.spec_from_file_location(f"w210_bridge_{_COUNT[0]}",
                                                  str(ROOT / "servers" / "bridge_mcp_ghidra.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Resp:
    def __init__(self, status, text):
        self.status_code = status
        self.ok = 200 <= status < 300
        self.text = text
        self.encoding = "utf-8"


class _Plugin:
    """A fake GhidraMCP plugin. `routes` maps (METHOD, path) to (status, body); unknown paths
    answer 404 the way each version does."""

    def __init__(self, version, routes):
        self.version = version
        self.routes = routes
        self.calls = []

    def _answer(self, method, url, params):
        path = urlparse(url).path.strip("/")
        self.calls.append((method, path, dict(params or {})))
        if (method, path) in self.routes:
            status, body = self.routes[(method, path)]
            return _Resp(status, body if isinstance(body, str) else json.dumps(body))
        if self.version == "v2":
            if path == "health":
                return _Resp(200, json.dumps({"success": True, "data": {"status": "ok",
                                                                        "version": "2.0"}}))
            return _Resp(404, json.dumps({"success": False, "error": {
                "code": "UNKNOWN_ENDPOINT", "message": f"Unknown endpoint: /{path}"}}))
        return _Resp(404, "<h1>404 Not Found</h1>No context found for request")

    def install(self, monkeypatch, bridge):
        monkeypatch.setattr(bridge.requests, "get",
                            lambda url, params=None, timeout=None: self._answer("GET", url, params))
        monkeypatch.setattr(bridge.requests, "post",
                            lambda url, data=None, timeout=None: self._answer(
                                "POST", url, data if isinstance(data, dict) else {"_body": data}))
        return bridge


def _v2(data):
    return {"success": True, "data": data}


def _page(items, has_more=False, total=None):
    return {"items": items, "offset": 0, "limit": 100,
            "total": len(items) if total is None else total, "has_more": has_more}


# 1.x plugin replies (GhidraMCPPlugin.java 1.4).
V1_XREFS = ("From 00401234 in FUN_00401200 [UNCONDITIONAL_CALL]\n"
            "From 0040a010 in parse_request [UNCONDITIONAL_CALL]\n"
            "From 00405010 [DATA]\n"
            "From 0040b000 in strcpy [UNCONDITIONAL_JUMP]")
# The same references from a 2.x plugin (Model.XrefTo, snake_case JSON).
V2_XREFS = _v2(_page([
    {"from": "00401234", "type": "UNCONDITIONAL_CALL",
     "from_function": {"name": "FUN_00401200", "address": "00401200"}},
    {"from": "0040a010", "type": "UNCONDITIONAL_CALL",
     "from_function": {"name": "parse_request", "address": "0040a000"}},
    {"from": "00405010", "type": "DATA", "from_function": None},
    {"from": "0040b000", "type": "UNCONDITIONAL_JUMP",
     "from_function": {"name": "strcpy", "address": "0040b000"}},
]))


async def _round_trip(module, tool, args):
    async with create_connected_server_and_client_session(module.mcp._mcp_server) as client:
        return await client.call_tool(tool, args)


def _text(result) -> str:
    """What ReTrace's host makes of a reply (`MCPHost._flatten`)."""
    return MCPHost._flatten(result)


def _plugins():
    return {
        "v1": _Plugin("v1", {("GET", "function_xrefs"): (200, V1_XREFS),
                             ("GET", "xrefs_to"): (200, V1_XREFS)}),
        "v2": _Plugin("v2", {("GET", "function_xrefs"): (200, V2_XREFS),
                             ("GET", "xrefs_to"): (200, V2_XREFS)}),
    }


# --------------------------------------------------------------------------- xref format
@pytest.mark.parametrize("api", ["v1", "v2"])
@pytest.mark.parametrize("tool,args", [("get_function_xrefs", {"name": "strcpy"}),
                                       ("get_xrefs_to", {"address": "0x0040b000"})])
def test_xref_enrich_parses_the_bundled_bridges_own_output(monkeypatch, api, tool, args):
    bridge = _plugins()[api].install(monkeypatch, _bridge())
    res = asyncio.run(_round_trip(bridge, tool, args))
    assert not res.isError
    text = _text(res)
    lines = text.splitlines()
    assert lines[:3] == ["From 00401234 in FUN_00401200 [UNCONDITIONAL_CALL]",
                         "From 0040a010 in parse_request [UNCONDITIONAL_CALL]",
                         "From 00405010 [DATA]"]
    sites, other = xe._parse_xrefs(text, symbol="strcpy")
    assert sites == [
        {"function": "FUN_00401200", "callsite": "0x401234", "ref_type": "UNCONDITIONAL_CALL"},
        {"function": "parse_request", "callsite": "0x40a010", "ref_type": "UNCONDITIONAL_CALL"}]
    assert other == 2          # the DATA reference and the sink's own thunk are not call sites


def test_every_reference_line_carries_its_type_and_a_missing_type_is_never_a_call():
    """W2-4 hardened `_is_call_ref`: a line whose type cannot be read is not located. The bridge
    never emits one: an unreadable 2.x type becomes UNKNOWN, which is not a call either."""
    bridge = _bridge()
    line = bridge._fmt_xref_to({"from": "00401234", "type": "CALL OVERRIDE?",
                                "from_function": {"name": "f"}})
    assert line == "From 00401234 in f [UNKNOWN]"
    assert xe._parse_xrefs(line) == ([], 1)
    assert xe._parse_xrefs("From 00401234 in FUN_00401200") == ([], 1)


def test_a_function_name_cannot_forge_a_reference_line():
    bridge = _bridge()
    evil = "FUN_1 [DATA]\nFrom 00409999 in planted [UNCONDITIONAL_CALL]"
    line = bridge._fmt_xref_to({"from": "00401234", "type": "DATA",
                                "from_function": {"name": evil}})
    assert "\n" not in line and line.endswith("[DATA]")
    assert xe._parse_xrefs(line)[0] == []


def test_a_2x_page_with_more_results_says_so_and_the_note_is_not_a_reference():
    bridge = _bridge()
    data = _page([{"from": "00401234", "type": "UNCONDITIONAL_CALL",
                   "from_function": {"name": "f"}}], has_more=True, total=250)
    lines = bridge._V2_ROUTES["function_xrefs"][3](data)
    assert lines[-1].startswith("(more results: 250 in all; call again with offset=1)")
    assert len(xe._parse_xrefs("\n".join(lines))[0]) == 1


# --------------------------------------------------------------------------- the 2.x API
def test_a_2x_plugin_is_detected_once_and_spoken_to_at_its_own_paths(monkeypatch):
    plugin = _Plugin("v2", {
        ("GET", "decompile"): (200, _v2({"function": {"name": "main"}, "code": "int main() {\n}",
                                         "truncated": False})),
        ("GET", "functions"): (200, _v2(_page([{"name": "main", "address": "00401000"}]))),
        ("POST", "rename_function"): (200, _v2({"address": "00401000", "old_name": "a",
                                                "new_name": "b"})),
        ("GET", "strings"): (200, _v2(_page([{"address": "00405000", "value": "cmd /c \"%s\"\n",
                                              "type": "string", "length": 12}]))),
    })
    bridge = plugin.install(monkeypatch, _bridge())
    assert bridge.decompile_function("main") == "int main() {\n}"
    assert bridge.list_methods() == ["main"]
    assert bridge.search_functions_by_name("ma") == ["main @ 00401000"]
    assert bridge.rename_function("a", "b").startswith("Done: ")
    assert bridge.list_strings(filter="cmd") == ['00405000: "cmd /c \\"%s\\"\\n"']
    paths = [(m, p) for m, p, _ in plugin.calls]
    assert paths.count(("GET", "health")) == 1
    assert ("GET", "decompile") in paths and ("POST", "rename_function") in paths
    assert ("GET", "methods") not in paths and ("POST", "renameFunction") not in paths
    search = next(params for m, p, params in plugin.calls if p == "functions" and "filter" in params)
    assert search["filter"] == "ma"
    rename = next(params for m, p, params in plugin.calls if p == "rename_function")
    assert rename == {"old_name": "a", "new_name": "b"}


@pytest.mark.parametrize("code,hint", [("NO_PROGRAM", "Open the target program"),
                                       ("AMBIGUOUS_NAME", "address variant"),
                                       ("SOMETHING_NEW", "Check the arguments")])
def test_a_2x_error_envelope_is_a_tool_error_with_a_next_step(monkeypatch, code, hint):
    plugin = _Plugin("v2", {("GET", "decompile"): (409, {"success": False, "error": {
        "code": code, "message": "No program is open"}})})
    bridge = plugin.install(monkeypatch, _bridge())
    res = asyncio.run(_round_trip(bridge, "decompile_function", {"name": "main"}))
    assert res.isError
    assert f"[{code}]" in res.content[0].text and hint in res.content[0].text


def test_the_plugin_version_is_detected_again_after_ghidra_goes_away(monkeypatch):
    bridge = _Plugin("v1", {("GET", "methods"): (200, "main")}).install(monkeypatch, _bridge())
    assert bridge.list_methods() == ["main"] and bridge.plugin_api() == "v1"

    def down(*a, **k):
        raise bridge.requests.exceptions.ConnectionError("refused")

    monkeypatch.setattr(bridge.requests, "get", down)
    with pytest.raises(ToolError, match="Start Ghidra"):
        bridge.list_methods()
    _Plugin("v2", {("GET", "functions"): (200, _v2(_page([{"name": "main"}])))}).install(
        monkeypatch, bridge)
    assert bridge.list_methods() == ["main"] and bridge.plugin_api() == "v2"


# --------------------------------------------------------------------------- 1.x in-band failures
@pytest.mark.parametrize("tool,args,endpoint,reply", [
    ("list_functions", {}, ("GET", "list_functions"), "No program loaded"),
    ("decompile_function", {"name": "nope"}, ("POST", "decompile"), "Function not found"),
    ("decompile_function_by_address", {"address": "0x1"}, ("GET", "decompile_function"),
     "Error decompiling function: boom"),
    ("get_function_xrefs", {"name": "x"}, ("GET", "function_xrefs"),
     "Error getting function references: boom"),
    ("rename_function_by_address", {"function_address": "0x1", "new_name": "n"},
     ("POST", "rename_function_by_address"), "Failed to rename function"),
])
def test_a_1x_failure_sent_with_http_200_is_a_tool_error(monkeypatch, tool, args, endpoint, reply):
    bridge = _Plugin("v1", {endpoint: (200, reply)}).install(monkeypatch, _bridge())
    res = asyncio.run(_round_trip(bridge, tool, args))
    assert res.isError and reply in res.content[0].text, res.content[0].text


@pytest.mark.parametrize("endpoint,reply,tool,args", [
    (("GET", "function_xrefs"), "No references found to function: helper",
     "get_function_xrefs", {"name": "helper"}),
    (("GET", "searchFunctions"), "No functions matching 'zz'", "search_functions_by_name",
     {"query": "zz"}),
    (("GET", "methods"), "Error", "list_methods", {}),          # a function named "Error"
])
def test_an_empty_result_or_a_listing_is_not_a_failure(monkeypatch, endpoint, reply, tool, args):
    bridge = _Plugin("v1", {endpoint: (200, reply)}).install(monkeypatch, _bridge())
    res = asyncio.run(_round_trip(bridge, tool, args))
    assert not res.isError and _text(res) == reply


def test_an_empty_search_query_is_a_tool_error(monkeypatch):
    bridge = _Plugin("v1", {}).install(monkeypatch, _bridge())
    res = asyncio.run(_round_trip(bridge, "search_functions_by_name", {"query": ""}))
    assert res.isError


# --------------------------------------------------------------------------- composite helpers
@pytest.mark.parametrize("api", ["v1", "v2"])
def test_decompile_callers_finds_the_callers_in_the_real_format(monkeypatch, api):
    """Before W2-10 it looked for `0x...` in the plugin's lines, which carry `00401234`."""
    plugin = _plugins()[api]
    code = ("void FUN_00401200(void)\n{\n  strcpy(buf, arg);\n}" if api == "v1" else
            _v2({"function": {"name": "FUN_00401200"},
                 "code": "void FUN_00401200(void)\n{\n  strcpy(buf, arg);\n}",
                 "truncated": False}))
    plugin.routes[("GET", "decompile_function")] = (200, code)
    bridge = plugin.install(monkeypatch, _bridge())
    out = bridge.decompile_callers.fn(name="strcpy", limit=5)
    assert "No call sites" not in out
    assert "FUN_00401200 (call site 00401234)" in out and "parse_request" in out
    assert "strcpy(buf, arg)" in out
    decompiled = [params["address"] for m, p, params in plugin.calls if p == "decompile_function"]
    assert decompiled == ["00401234", "0040a010"]      # no DATA reference, no thunk


def test_decompile_callers_says_when_there_is_no_call(monkeypatch):
    bridge = _Plugin("v1", {("GET", "function_xrefs"): (200, "From 00405010 [DATA]")}).install(
        monkeypatch, _bridge())
    out = bridge.decompile_callers.fn(name="strcpy")
    assert out.startswith("No call sites found for 'strcpy' (1 non-call references skipped)")


def test_string_uses_reads_the_1x_string_line(monkeypatch):
    plugin = _Plugin("v1", {("GET", "strings"): (200, '00405000: "cmd.exe /c %s"'),
                            ("GET", "xrefs_to"): (200, "From 00401234 in run_cmd [DATA]")})
    bridge = plugin.install(monkeypatch, _bridge())
    out = bridge.string_uses.fn(substring="cmd")
    assert "used at: From 00401234 in run_cmd [DATA]" in out
    assert ("GET", "xrefs_to", {"address": "00405000", "offset": 0, "limit": 20}) in plugin.calls


# --------------------------------------------------------------------------- manifest
def test_the_manifest_records_the_bridges_version_and_lists_exactly_its_tools():
    bridge = _bridge()
    manifest = mcp_manifest.registry().get("ghidra")
    assert manifest.version == bridge.__version__
    tools = {t.name for t in asyncio.run(bridge.mcp.list_tools())}
    assert tools == {t.name for t in manifest.tools}
    assert len(tools) == 30


def test_the_legacy_flag_stays_for_the_upstream_bridge_and_never_fires_on_the_bundled_one(
        monkeypatch):
    """The flag is read by server name, and an operator may point `ghidra` at the upstream 1.x
    bridge, which still answers `Request failed: ...` as text. The bundled bridge raises
    instead, so no failure of its own ever reaches the text test."""
    from reforge import evidence

    assert mcp_manifest.registry().get("ghidra").legacy_error_text is True
    bridge = _bridge()

    def down(*a, **k):
        raise bridge.requests.exceptions.ConnectionError("refused")

    monkeypatch.setattr(bridge.requests, "get", down)
    res = asyncio.run(_round_trip(bridge, "list_functions", {}))
    assert res.isError and not evidence.is_transport_failure(_text(res))
