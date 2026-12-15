"""Batch 13: the evaluation tapes answer in the x64dbg server's real in-host format.

Under ReTrace's host `servers/x64dbg.py` hands FastMCP each tool's result through `_shown`
(`visible_data` for a dict, `one_line` or a bare fence for text, per element for a list), and
FastMCP writes a dict as `pydantic_core.to_json(indent=2)`. The tapes used to hand-write their
own JSON layout (several members per line, wrapped by hand), so a model read text the server never
sends. `evals/x64dbg_format.py` replicates the formatting as pure functions (the server needs the
MCP SDK to import); these tests pin the replica to the real server, run in-process through
FastMCP's own `call_tool` against a fake x64dbg plugin, and every taped x64dbg answer to both.

Nothing is launched and no network is used.
"""
from __future__ import annotations

import asyncio
import importlib.util
import itertools
import json
import random
from pathlib import Path
from types import SimpleNamespace

import pytest

from evals import scenario
from evals import x64dbg_format as xf
from evals.bridge_format import FormatError

ROOT = Path(__file__).resolve().parent.parent
SERVERS = ROOT / "servers"
_N = itertools.count()
#: The x64dbg tools the hand-written tapes answer.
TAPED_TOOLS = {"x64dbg__x64dbg_state", "x64dbg__x64dbg_wait_for_exit", "x64dbg__DebugRun",
               "x64dbg__BreakAtApiAndInspect", "x64dbg__BreakAndInspect", "x64dbg__GetCallStack",
               "x64dbg__GetModuleList"}


@pytest.fixture(scope="module")
def scenarios():
    return {s.id: s for s in scenario.discover()}


# --------------------------------------------------------------------------- the real server
@pytest.fixture()
def server(monkeypatch):
    """A fresh copy of the real x64dbg server, in ReTrace's host (compact frames), whose bridge
    calls a fake plugin (`server.plugin = {endpoint: reply}`) and never sleeps."""
    pytest.importorskip("mcp.server.fastmcp")
    pytest.importorskip("requests")
    monkeypatch.setenv("RETRACE_HOST_FRAMES", "1")
    monkeypatch.syspath_prepend(str(SERVERS))
    spec = importlib.util.spec_from_file_location(f"b13_x64dbg_{next(_N)}",
                                                  str(SERVERS / "x64dbg.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.plugin = {}

    def bridge(endpoint, params=None):
        reply = module.plugin.get(endpoint, "Error 404: no such endpoint")
        return reply(params) if callable(reply) else reply

    module.safe_get = bridge
    module.safe_post = bridge
    monkeypatch.setattr(module.time, "sleep", lambda _s: None)
    return module


def _real(server, tool: str, args=None, **plugin) -> str:
    """The text ReTrace's host reads of `tool` called through FastMCP (`MCPHost._flatten`)."""
    from reforge.mcp_host import MCPHost

    server.plugin = plugin
    result = asyncio.run(server.mcp.call_tool(tool, dict(args or {})))
    blocks = result[0] if isinstance(result, tuple) else result
    return MCPHost._flatten(SimpleNamespace(content=list(blocks)))


def _passed_through(server, value) -> str:
    """What the real server answers when the plugin's reply is `value`: ExecCommand returns the
    bridge's reply as it is, so this is the server's own wrapper and FastMCP's serialisation of
    exactly `value` (the formatting does not depend on the tool under ReTrace's host)."""
    return _real(server, "ExecCommand", {"cmd": "x"}, ExecCommand=value)


A200 = "A" * 200
VALUES = {
    "state": {"state": "paused", "is_alive": True, "pid": 3312, "confidence": 0.95,
              "evidence": ["is_debugging=True", "is_debug_active=False"], "cip": "0x140001000"},
    "nested": {"hit": True, "arguments": [{"index": 1, "value": "0x65f9b0"},
                                          {"index": 2, "value": "0x65fa10", "as_string": A200}],
               "empty_list": [], "empty_dict": {}, "none": None, "no": False},
    "floats": {"a": 0.1, "b": 0.95, "c": 0.3, "d": 2.5, "e": 1.0, "f": -3.25, "g": 100.0,
               "h": 123456.789},
    "ints": {"big": 2 ** 63, "neg": -1, "zero": 0},
    "unicode": {"name": "café Ж 漢 \U0001f600", "ékey": "v"},
    "controls": {"s": "a\nb\rc\td\x00e\x07f\x1bg\x08h\x0ci\x1fj"},
    "hidden": {"s": "‮evil​ x \x7f\x85\x9b\U000e0041️",
               "‮key": 1},
    "quotes": {"s": 'say "hi" \\ there /'},
    "top_list": [{"a": 1}, {"b": [1, 2]}],
    "list_of_text": ["one line", "two\nlines", "", "  padded  "],
    "nested_list": [["a", "b"], [{"c": 1}]],
    "empty_list": [],
    "none": None,
    "true": True,
    "int": 7,
    "one_line": "Debug/Run executed",
    "one_line_hidden": "x‮y\x1b[31mz",
    "multi_line": "line one\nline two\n",
    "multi_line_backticks": "a ``` b\n```` c\n",
    "crlf_ansi": "a\r\nb\x1b[31m red\r\n",
    "over_cap": "".join(f"row {i:05d} of the reference view\n" for i in range(1000)),
}


def test_the_text_cap_is_read_from_the_servers_source(server):
    assert xf.constants()["_TEXT_REPLY_CAP"] == server._TEXT_REPLY_CAP


@pytest.mark.parametrize("which", sorted(VALUES))
def test_the_replica_answers_as_the_real_server(server, which):
    assert xf.answer(VALUES[which]) == _passed_through(server, VALUES[which])


def test_fastmcp_writes_a_dict_pretty_printed_two_spaces_with_non_ascii_kept(server):
    """The layout itself, spelled out: one member per line, two-space indent, `": "` after a
    key, no `", "`, non-ASCII as it is, an escaped control as JSON writes it."""
    real = _passed_through(server, {"a": [1, {"b": "é\n"}], "c": []})
    assert real == '{\n  "a": [\n    1,\n    {\n      "b": "é\\n"\n    }\n  ],\n  "c": []\n}'


def test_the_real_tools_answer_as_the_replica_writes_them(server):
    """Tools that compute their result (not only pass the plugin's reply through)."""
    stack = {"total": 1, "entries": [{"addr": "0x140001218", "from": "0x1400011c0",
                                      "to": "0x7ffb1a2c3e10", "comment": "strcpy"}]}
    assert _real(server, "GetCallStack", GetCallStack=stack) == xf.answer(stack)
    assert _real(server, "DebugRun", DebugRun=None, **{"Debug/Run": "Debug/Run executed"}) == \
        xf.answer("Debug/Run executed")
    dead = {"Is_Debugging": {"isDebugging": False}, "IsDebugActive": {"isRunning": False}}
    real = _real(server, "x64dbg_state", {"include_threads": False}, **dead)
    assert real == xf.answer(json.loads(real))
    assert json.loads(real)["state"] == "terminated_confirmed"


def _fuzzed(n: int = 300):
    rng = random.Random(1313)
    pieces = ["a", "Z", " ", "0", "{", "}", "[", "\n", "\r", "\t", "\x00", "\x1b", "\x7f", "\x85",
              "\x9b", "\x1b[31m", "‮", "​", "﻿", " ", " ", "️",
              "\U000e0101", "\U000e0041", "", "͸", "ㅤ", "`", "```", "é",
              "漢", "\U0001f600", "\\", '"', "/", "…"]

    def text():
        return "".join(rng.choice(pieces) for _ in range(rng.randint(0, 24)))

    def value(depth=0):
        kind = rng.randint(0, 8 if depth < 3 else 4)
        if kind == 0:
            return text()
        if kind == 1:
            return rng.choice([0, -7, 3312, 2 ** 40, True, False, None])
        if kind == 2:
            return rng.choice([0.1, 0.95, 0.3, 2.5, 1.0, 0.45, 0.2, 99.5])
        if kind in (3, 4):
            return text()
        if kind in (5, 6):
            return {text(): value(depth + 1) for _ in range(rng.randint(0, 4))}
        return [value(depth + 1) for _ in range(rng.randint(0, 4))]

    for _ in range(n):
        yield {text(): value() for _ in range(rng.randint(1, 5))}


def test_the_replica_writes_fuzzed_plugin_replies_as_the_real_server(server):
    for reply in _fuzzed():
        assert xf.answer(reply) == _passed_through(server, reply), repr(reply)


def test_to_json_is_pydantic_cores_on_fuzzed_values():
    import pydantic_core

    for reply in _fuzzed():
        assert xf.to_json(reply) == pydantic_core.to_json(reply, fallback=str, indent=2).decode()


def test_visible_data_is_the_contracts_on_fuzzed_values():
    pytest.importorskip("mcp.server.fastmcp")
    spec = importlib.util.spec_from_file_location("b13_contract", str(SERVERS / "_contract.py"))
    contract = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(contract)
    for reply in _fuzzed():
        assert xf.visible_data(reply) == contract.visible_data(reply), repr(reply)


@pytest.mark.parametrize("value", [1e16, 1e-07, float("nan"), float("inf"), b"bytes", {1: "x"},
                                   {"k": {2, 3}}, "lone \ud800 surrogate"])
def test_what_the_replica_does_not_cover_is_refused_not_guessed(value):
    with pytest.raises(FormatError):
        xf.to_json(value)


# --------------------------------------------------------------------------- every taped answer
def _taped_x64dbg_answers(scenarios):
    """(scenario id, tape index, entry) of every x64dbg answer in every tape, once each."""
    from reforge import evidence

    seen = set()
    for sid, sc in sorted(scenarios.items()):
        for i, e in enumerate(sc.tape.get("calls") or []):
            if not str(e.get("tool", "")).startswith(xf.PREFIX):
                continue
            text = str(e.get("text") or "")
            if e.get("is_error") or evidence.is_failed_reply("x64dbg", text):
                continue
            key = (e["tool"], json.dumps(e.get("args"), sort_keys=True), text)
            if key not in seen:
                seen.add(key)
                yield sid, i, e


def test_every_taped_x64dbg_answer_is_shaped_as_the_server_shapes_it(scenarios):
    by_tool = {}
    for sid, i, e in _taped_x64dbg_answers(scenarios):
        text = str(e["text"])
        again = xf.reshape(e["tool"], text)
        assert again is not None, f"{sid} #{i} {e['tool']}: not in the server's shape"
        assert again == text.rstrip("\n"), f"{sid} #{i} {e['tool']}"
        by_tool[e["tool"]] = by_tool.get(e["tool"], 0) + 1
    assert set(by_tool) == TAPED_TOOLS, by_tool
    assert sum(by_tool.values()) >= 14


def test_every_taped_x64dbg_answer_is_what_the_real_server_answers(scenarios, server):
    checked = 0
    for sid, i, e in _taped_x64dbg_answers(scenarios):
        text = str(e["text"]).rstrip("\n")
        content = json.loads(text) if text.startswith("{") else text
        assert _passed_through(server, content) == text, f"{sid} #{i} {e['tool']}"
        checked += 1
    assert checked >= 14


def test_the_reformatted_answers_read_as_before(scenarios):
    """The state reader and the runtime-proof predicates parse JSON, so the layout change leaves
    what they read unchanged: the same verdict on the taped text as on the one-line form."""
    from reforge import dbg_state, evidence

    for sid, i, e in _taped_x64dbg_answers(scenarios):
        text = str(e["text"])
        if not text.lstrip().startswith("{"):
            continue
        flat = json.dumps(json.loads(text))
        tool = e["tool"].split("__", 1)[1]
        if tool in ("x64dbg_state", "x64dbg_wait_for_exit"):
            assert dbg_state.read_state_tool(text, tool) == \
                dbg_state.read_state_tool(flat, tool), (sid, i)
        proof = evidence.RUNTIME_SUCCESS.get(("x64dbg", tool))
        if proof:
            assert proof(text) == proof(flat), (sid, i)


@pytest.mark.parametrize("tool,text", [
    ("ghidra__list_functions", '{"a": 1}'),
    ("x64dbg__ExecCommand", '[{"a": 1}]'),
    ("x64dbg__ExecCommand", "```text\none\ntwo\n```\n(the first 5 of 9 characters shown)"),
    ("x64dbg__ExecCommand", '{"a": 1e999}'),
])
def test_reshape_reads_only_what_it_can_rebuild(tool, text):
    assert xf.reshape(tool, text) is None


def test_reshape_rebuilds_the_old_hand_written_layout_differently():
    old = '{"state": "paused", "is_alive": true,\n "pid": 1}\n'
    assert xf.reshape("x64dbg__x64dbg_state", old) != old.rstrip("\n")
    assert xf.reshape("x64dbg__DebugRun", "two\nlines") == "```text\ntwo\nlines\n```"
