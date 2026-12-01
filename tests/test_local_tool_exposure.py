"""W2-1: a local model sees the tools its analysis mode needs.

Three defects combined so that a local model on a static run was handed debugger tools and no
decompiler, even after it asked for one (docs/proposals/2026-11-26-ai-vuln-engine-local-tool-
exposure.md):

* the local cap kept the MCP tools that sort last alphabetically (`x64dbg__*` beats `ghidra__*`);
* every button-launched run was classified as dynamic ("trace a source->sink" matched `\\btrace\\b`);
* search_tools said "now callable" for tools the capped list then left out.

These tests drive `run_turn` with a scripted model over a registry built from the shipped
x64dbg/Ghidra manifests and server tags, so the names, descriptions and ranking are the real ones.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from reforge import agent, config, intent, team
from reforge.llm import ToolCall, TurnResult
from reforge.mcp_host import ToolInfo
from reforge.session import Session
from reforge.tool_registry import ToolRegistry

_PKG = Path(agent.__file__).resolve().parent
_SERVERS = ("ghidra", "x64dbg", "frida", "fuzz", "reach", "attack_surface")


def _catalog():
    tags = json.loads((_PKG / "mcp.servers.default.json").read_text(encoding="utf-8"))["mcpServers"]
    infos = []
    for srv in _SERVERS:
        manifest = json.loads((_PKG / "manifests" / f"{srv}.json").read_text(encoding="utf-8"))
        for t in manifest["tools"]:
            meta = dict(tags.get(srv, {}))
            meta["risk_class"] = t.get("risk_class") or meta.get("risk_class")
            meta["cost"] = t.get("cost") or meta.get("cost")
            infos.append(ToolInfo(srv, t["name"], t.get("capability", ""),
                                  {"type": "object", "properties": {}}, meta))
    return infos


class _Host:
    def __init__(self):
        self._infos = _catalog()
        self.tools = {i.qualified: i for i in self._infos}
        self.calls = []

    def catalog(self):
        return self._infos

    async def call(self, qualified, args):
        self.calls.append(qualified)
        return {"is_error": False, "text": "ok"}


class _Model:
    """Plays a script of tool calls, one per step, and records the tools of every request."""
    available = True

    def __init__(self, script=()):
        self.script = list(script)
        self.requests = []

    async def run(self, system, history, tools, on_delta):
        self.requests.append([t["name"] for t in tools])
        if self.script:
            return TurnResult("", [self.script.pop(0)], "tool_use", {})
        return TurnResult("Done.", [], "end", {})


async def _no_static(session):
    return None


@pytest.fixture()
def local(monkeypatch):
    monkeypatch.setattr(config, "LLM_PROVIDER", "local")
    monkeypatch.setattr(config, "LOCAL_MAX_TOOLS", 6)
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    monkeypatch.setattr(agent, "_ensure_static", _no_static)
    host = _Host()
    return host, ToolRegistry(host)


def _run(monkeypatch, host, registry, *, mode, script=(), text="", agent_mode="single"):
    model = _Model(script)
    monkeypatch.setattr(agent, "get_llm", lambda route=None: model)
    monkeypatch.setattr(config, "MAX_AGENT_STEPS", len(script) + 2)
    s = Session(name="t")
    s.mode = mode
    asyncio.run(agent.run_turn(s, host=host, registry=registry, user_text=text,
                               agent_mode=agent_mode))
    return s, model


def _events(session, kind):
    out = []
    while not session.events.empty():
        e = session.events.get_nowait()
        if e.get("kind") == kind:
            out.append(e)
    return out


def _results(session):
    return [r for m in session.messages for r in m.get("results", []) or []]


# --------------------------------------------------------------------------- (a) mode preload
def test_a_local_static_run_sees_the_decompiler_and_no_debugger_at_step_one(local, monkeypatch):
    host, reg = local
    s, model = _run(monkeypatch, host, reg, mode="static")
    first = model.requests[0]
    for needed in ("ghidra__decompile_function", "ghidra__get_xrefs_to", "ghidra__list_imports"):
        assert needed in first, first
    assert not [n for n in first if n.startswith("x64dbg__")], first
    assert s.mode_tools[0] == "ghidra__decompile_function"


def test_a_local_dynamic_run_sees_the_debugger_and_the_decompiler(local, monkeypatch):
    host, reg = local
    _, model = _run(monkeypatch, host, reg, mode="dynamic")
    first = model.requests[0]
    assert "x64dbg__ReadCallArguments" in first and "x64dbg__BreakAtApiAndInspect" in first
    assert "ghidra__decompile_function" in first


def test_auto_starts_with_the_static_set(local, monkeypatch):
    host, reg = local
    _, model = _run(monkeypatch, host, reg, mode="auto")
    assert "ghidra__decompile_function" in model.requests[0]
    assert not [n for n in model.requests[0] if n.startswith("x64dbg__")]


def test_typed_text_adds_tools_on_top_of_the_mode_set(local, monkeypatch):
    """An analyst on a static run who asks for a breakpoint gets debugger tools loaded, and the
    decompiler stays in the capped list."""
    host, reg = local
    s, model = _run(monkeypatch, host, reg, mode="static",
                    text="Set a breakpoint on CreateProcessA and read its arguments")
    assert any(q.startswith("x64dbg__") for q in s.loaded_tools)
    assert "ghidra__decompile_function" in model.requests[0]
    assert "ghidra__get_xrefs_to" in model.requests[0]


def test_cloud_runs_are_not_capped(local, monkeypatch):
    host, reg = local
    monkeypatch.setattr(config, "LLM_PROVIDER", "anthropic")
    s, model = _run(monkeypatch, host, reg, mode="dynamic")
    sent = {n for n in model.requests[0] if "__" in n}
    assert sent == {q for q in s.loaded_tools}
    assert len(sent) > 6


# --------------------------------------------------------------------------- (c) kickoff intent
@pytest.mark.parametrize("mode,expected", [("static", intent.STATIC_RE),
                                           ("dynamic", intent.DYNAMIC_ANALYSIS),
                                           ("auto", intent.STATIC_RE)])
def test_each_kickoff_maps_to_its_modes_intent(local, monkeypatch, mode, expected):
    host, reg = local
    assert intent.detect(agent._KICKOFF[mode])["intent"] == expected
    assert intent.for_mode(mode)["intent"] == expected
    s, _ = _run(monkeypatch, host, reg, mode=mode)
    loaded = _events(s, "tools_loaded")
    assert loaded and loaded[0]["intent"] == expected


def test_trace_alone_is_not_a_debugger_request():
    assert intent.detect("trace a source to sink path in the decompiled code")["intent"] \
        == intent.STATIC_RE
    assert intent.detect("trace it in x64dbg")["intent"] == intent.DYNAMIC_ANALYSIS


# --------------------------------------------------------------------------- (b) search honesty
def test_a_searched_ghidra_tool_is_in_the_next_request_despite_many_debugger_tools(local, monkeypatch):
    host, reg = local
    script = [ToolCall("c1", "search_tools", {"query": "ghidra__decompile_callers"})]
    model = _Model(script)
    monkeypatch.setattr(agent, "get_llm", lambda route=None: model)
    monkeypatch.setattr(config, "MAX_AGENT_STEPS", 3)
    s = Session(name="t")
    s.mode = "dynamic"
    s.note_tools([q for q in reg.all_qualified() if q.startswith("x64dbg__")][:12])
    asyncio.run(agent.run_turn(s, host=host, registry=reg, user_text="", agent_mode="single"))
    assert "ghidra__decompile_callers" not in model.requests[0]
    assert "ghidra__decompile_callers" in model.requests[1]
    reply = _results(s)[0]["content"]
    assert reply.startswith("Tools loaded (now callable):") and "ghidra__decompile_callers" in reply


def _callable_section(reply):
    head = reply.split("\nAlso matched", 1)[0].split("\nRemoved from", 1)[0]
    return [line[2:].split(" ", 1)[0] for line in head.splitlines() if line.startswith("- ")]


@pytest.mark.parametrize("queries", [
    ["read memory registers", "get_xrefs_to", "decompile callers"],
    ["breakpoint", "step run", "call stack", "strings"],
    ["list functions", "list exports", "paths to sink", "fuzz crash"],
])
def test_search_says_callable_only_for_what_the_next_request_carries(local, monkeypatch, queries):
    host, reg = local
    script = [ToolCall(f"c{i}", "search_tools", {"query": q}) for i, q in enumerate(queries)]
    for mode in ("static", "dynamic"):
        s, model = _run(monkeypatch, host, reg, mode=mode, script=list(script))
        replies = [r["content"] for r in _results(s)]
        assert len(replies) == len(queries)
        for i, reply in enumerate(replies):
            nxt = model.requests[i + 1]
            for name in _callable_section(reply):
                assert name in nxt, (mode, queries[i], name, nxt)
            if "\nRemoved from your tool list" in reply:
                removed = reply.split("\nRemoved from your tool list to make room: ", 1)[1]
                for name in removed.split(". ", 1)[0].split(", "):
                    assert name not in nxt and name in model.requests[i], (name, nxt)
            if "NOT in your tool list" in reply:
                missing = reply.split("NOT in your tool list (it holds 6 tools): ", 1)[1]
                for name in missing.split(". ", 1)[0].split(", "):
                    assert name not in nxt, (name, nxt)
        # The mode's first tools stay whatever the searches loaded.
        for req in model.requests:
            assert s.mode_tools[0] in req
            assert sum(1 for n in req if "__" in n) <= 6


def test_a_used_tool_stays_in_view(local, monkeypatch):
    """A loaded tool the model calls (the W1-6 rule offers it even when trimmed) becomes recent,
    so the next request carries it."""
    host, reg = local
    s = Session(name="t")
    s.mode = "static"
    s.note_tools(["ghidra__list_segments"] + [q for q in reg.all_qualified()
                                              if q.startswith("x64dbg__")][:10])
    script = [ToolCall("c1", "ghidra__list_segments", {})]
    model = _Model(script)
    monkeypatch.setattr(agent, "get_llm", lambda route=None: model)
    monkeypatch.setattr(config, "MAX_AGENT_STEPS", 3)
    asyncio.run(agent.run_turn(s, host=host, registry=reg, user_text="", agent_mode="single"))
    assert "ghidra__list_segments" not in model.requests[0]
    assert host.calls == ["ghidra__list_segments"]
    assert "ghidra__list_segments" in model.requests[1]


@pytest.mark.parametrize("cap", [1, 2, 3])
def test_a_tiny_cap_still_exposes_the_search_result(local, monkeypatch, cap):
    host, reg = local
    monkeypatch.setattr(config, "LOCAL_MAX_TOOLS", cap)
    script = [ToolCall("c1", "search_tools", {"query": "ghidra__string_uses"})]
    s, model = _run(monkeypatch, host, reg, mode="static", script=script)
    assert "ghidra__string_uses" in model.requests[1]
    assert sum(1 for n in model.requests[1] if "__" in n) <= cap


# --------------------------------------------------------------------------- (d) team roles
def _role_first_request(host, reg, role_name, task="Find where the command line reaches CreateProcessA"):
    model = _Model()
    s = Session(name="t")
    ctx = {"host": host, "registry": reg, "llm": model, "provider_name": "local",
           "model_name": "m", "delta": _no_static, "max_steps": 1}
    asyncio.run(team.run_role(s, ctx, role_name, task))
    return s, model.requests[0]


def test_a_local_dynamic_role_sees_the_debugger_and_the_decompiler(local):
    host, reg = local
    assert team.load_roles()["dynamic"]["mode"] == "dynamic"
    _, first = _role_first_request(host, reg, "dynamic")
    assert "x64dbg__ReadCallArguments" in first
    assert "ghidra__decompile_function" in first


@pytest.mark.parametrize("role_name", ["static", "recon", "validator", "reconstruct"])
def test_static_roles_see_the_decompiler_and_stay_in_scope(local, role_name):
    host, reg = local
    role = team.load_roles()[role_name]
    s, first = _role_first_request(host, reg, role_name)
    assert "ghidra__decompile_function" in first
    servers = set(role["servers"])
    assert all(n.split("__", 1)[0] in servers for n in first if "__" in n), first


def test_a_role_without_a_decompiler_pins_nothing_outside_its_scope(local):
    host, reg = local
    model = _Model()
    s = Session(name="t")
    role = team.load_roles()["artifacts"]
    ctx = {"host": host, "registry": reg, "llm": model, "provider_name": "local",
           "model_name": "m", "delta": _no_static, "max_steps": 1}
    asyncio.run(team.run_role(s, ctx, "artifacts", "Summarise the capture"))
    assert not [n for n in model.requests[0]
                if "__" in n and n.split("__", 1)[0] not in role["servers"]]


def test_a_role_restores_the_callers_tool_state(local):
    host, reg = local
    s = Session(name="t")
    s.note_tools(["ghidra__list_strings", "x64dbg__DebugRun"])
    s.mode_tools = ["ghidra__list_strings"]
    s.last_search = ["x64dbg__DebugRun"]
    before = (set(s.loaded_tools), list(s.loaded_order), list(s.mode_tools), list(s.last_search))
    ctx = {"host": host, "registry": reg, "llm": _Model(), "provider_name": "local",
           "model_name": "m", "delta": _no_static, "max_steps": 1}
    asyncio.run(team.run_role(s, ctx, "static", "Look at main"))
    assert (s.loaded_tools, s.loaded_order, s.mode_tools, s.last_search) == before


def test_an_unknown_role_mode_falls_back_to_static(tmp_path):
    p = tmp_path / "odd.md"
    p.write_text("---\nname: odd\nservers: [ghidra]\nmode: sideways\n---\nBody.\n", encoding="utf-8")
    assert team._parse(p)["mode"] == "static"


# --------------------------------------------------------------------------- persistence
def test_the_load_order_survives_a_save_and_load():
    s = Session(name="t")
    s.note_tools(["b__x", "a__y"])
    s.note_tools(["b__x"])                     # used again: now the most recent
    d = s.to_dict()
    assert d["loaded_order"] == ["a__y", "b__x"]
    again = Session.from_dict(d)
    assert again.loaded_order == ["a__y", "b__x"] and again.loaded_tools == {"a__y", "b__x"}


def test_a_project_without_a_recorded_order_still_loads():
    s = Session(name="t")
    s.loaded_tools = {"x64dbg__DebugRun", "ghidra__decompile_function"}
    d = s.to_dict()
    d.pop("loaded_order")
    again = Session.from_dict(d)
    assert again.loaded_order == []
    kept, trimmed = agent.local_tool_plan(again, sorted(again.loaded_tools), cap=1)
    assert len(kept) == 1 and len(trimmed) == 1
