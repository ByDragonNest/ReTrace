"""A role's preload from the lead's brief (`team.brief_query`, `team.brief_tools`), and
search_tools listing one server's tools on an empty query.

The role's brief was searched as it was, its first 300 characters as the query: every word a
match, substrings included. In the packet-parser scenario "while a long name field is sent"
preloaded ghidra's `rename_function` for the dynamic role, a write tool the gateway would gate
and a slot of a small model's capped list. The query now keeps the brief's content words, and a
write_or_patch tool (the class the gateway enforces) comes only when the brief asks for writing.
"""
from __future__ import annotations

import asyncio

import pytest

from reforge import agent, config, team, workflow
from reforge.mcp_host import ToolInfo
from reforge.session import Session
from reforge.tool_registry import ToolRegistry

PACKET_BRIEF = ("Confirm at runtime the strcpy in parse_packet: break on msvcrt!strcpy and read "
                "the source length while a long name field is sent.")


def _tool(server, name, desc, tags=(), risk="safe_read"):
    return ToolInfo(server, name, desc, {"type": "object", "properties": {}},
                    server_meta={"tags": list(tags), "risk_class": risk, "cost": "fast"})


#: ghidra's rename_function is write_or_patch in its shipped manifest, whatever the hint says.
CATALOGUE = [
    _tool("ghidra", "rename_function", "Rename a function: give it a new name.", ["rename"]),
    _tool("ghidra", "set_decompiler_comment", "Set a comment on a line of decompiled code.",
          ["annotate"]),
    _tool("ghidra", "search_functions_by_name", "Functions whose name contains a substring.",
          ["search"]),
    _tool("ghidra", "get_function_xrefs", "Callers of a function by name; strcpy callers.",
          ["xref", "name"]),
    _tool("ghidra", "list_strings", "Defined strings.", ["strings"]),
    _tool("x64dbg", "BreakAtApiAndInspect", "Break on an API and read its arguments.",
          ["breakpoint", "sink"]),
    _tool("x64dbg", "MemoryRead", "Read debuggee memory.", ["memory"]),
    _tool("x64dbg", "MemoryWrite", "Write debuggee memory: patch bytes.", ["patch"]),
    _tool("x64dbg", "GetCallStack", "Call stack.", ["stack"]),
]


@pytest.fixture
def registry(monkeypatch):
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")

    class Host:
        tools = {i.qualified: i for i in CATALOGUE}

        def catalog(self):
            return CATALOGUE

    return ToolRegistry(Host())


DYNAMIC = {"name": "dynamic", "servers": ["x64dbg", "ghidra"], "mode": "dynamic"}


# --------------------------------------------------------------------------- the query
def test_the_brief_query_drops_function_words_and_the_leads_boilerplate():
    q = team.brief_query(PACKET_BRIEF).split()
    assert not {"the", "at", "in", "on", "and", "while", "is", "a", "confirm"} & set(q)
    assert q[:4] == ["runtime", "strcpy", "parse_packet", "break"]
    assert len(q) <= team.BRIEF_MAX_TERMS
    assert len(q) == len(set(q))


def test_the_brief_query_is_capped_and_reads_only_the_start_of_the_brief():
    words = [f"word{chr(97 + i)}x" for i in range(26)]
    q = team.brief_query(" ".join(words)).split()
    assert q == words[:team.BRIEF_MAX_TERMS]
    late = "x " * team.BRIEF_SCAN_CHARS + "decompile"
    assert team.brief_query(late) == ""
    # Numbers and addresses are no words: a word starts with a letter.
    assert team.brief_query("0x140001240 200 at 1024") == ""


def test_a_brief_of_boilerplate_alone_preloads_nothing(registry):
    allowed = set(registry.all_qualified())
    assert team.brief_tools(registry, "Confirm and report the result, then decide.", DYNAMIC,
                            allowed) == []


# --------------------------------------------------------------------------- write tools
def test_the_brief_preload_leaves_out_write_tools(registry):
    allowed = set(registry.all_qualified())
    assert registry.risk_class("ghidra__rename_function") == "write_or_patch"
    tools = team.brief_tools(registry, PACKET_BRIEF, DYNAMIC, allowed)
    assert "ghidra__rename_function" not in tools
    assert not [q for q in tools if registry.risk_class(q) == "write_or_patch"]
    # The slot goes to the next read that matches, at most two per server, the role's order.
    assert tools[0].startswith("x64dbg__") and "x64dbg__BreakAtApiAndInspect" in tools
    assert "ghidra__search_functions_by_name" in tools
    for server in DYNAMIC["servers"]:
        assert len([q for q in tools if q.startswith(server + "__")]) \
            <= team.BRIEF_TOOLS_PER_SERVER


@pytest.mark.parametrize("brief, expect", [
    ("Rename the parser functions after their role, then name the long field.",
     "ghidra__rename_function"),
    ("Annotate the decompiled copy with a comment on the strcpy line.",
     "ghidra__set_decompiler_comment"),
    ("Patch the length check in memory and write the patched bytes.", "x64dbg__MemoryWrite"),
])
def test_a_brief_that_asks_for_writing_may_preload_a_write_tool(registry, brief, expect):
    allowed = set(registry.all_qualified())
    assert expect in team.brief_tools(registry, brief, DYNAMIC, allowed)


def test_a_job_label_is_no_request_to_write(registry):
    allowed = set(registry.all_qualified())
    tools = team.brief_tools(registry, "Read the job label name.",
                             DYNAMIC, allowed)
    assert not [q for q in tools if registry.risk_class(q) == "write_or_patch"]


def test_the_brief_preload_stays_inside_the_roles_scope(registry):
    allowed = {q for q in registry.all_qualified() if q.startswith("x64dbg__")}
    tools = team.brief_tools(registry, PACKET_BRIEF, DYNAMIC, allowed)
    assert tools and all(q.startswith("x64dbg__") for q in tools)


def test_the_delegation_uses_the_brief_preload():
    import inspect
    source = inspect.getsource(team)
    assert "brief_tools(registry, task, role, allowed, session=session)" in source
    assert "registry.search(task[:300]" not in source


# --------------------------------------------------------------------------- server listing
def _search(registry, monkeypatch, args, *, role=None):
    monkeypatch.setattr(workflow, "current_key", lambda session: "classification")
    s = Session(name="t")
    if role:
        s.active_role = role
    return s, asyncio.run(agent._handle_search(s, registry, args))


def test_an_empty_query_with_a_server_lists_that_servers_tools(registry, monkeypatch):
    s, text = _search(registry, monkeypatch, {"query": "", "server": "x64dbg"})
    assert text.startswith("Tools loaded (now callable):")
    order = [q for q in registry.all_qualified() if q.startswith("x64dbg__")]
    assert [q for q in order if q in text] == order          # every one, the server's order
    assert "ghidra__" not in text
    assert set(order) <= s.loaded_tools


def test_the_listing_honours_risk_class_and_limit(registry, monkeypatch):
    _, text = _search(registry, monkeypatch,
                      {"query": " ", "server": "x64dbg", "risk_class": "write_or_patch"})
    assert "x64dbg__MemoryWrite" in text and "x64dbg__MemoryRead" not in text
    _, text = _search(registry, monkeypatch, {"query": "", "server": "x64dbg", "limit": 1})
    assert "x64dbg__BreakAtApiAndInspect" in text and "x64dbg__MemoryRead" not in text


def test_the_listing_is_bounded(registry):
    many = [_tool("big", f"tool_{i:02d}", "A read.") for i in range(40)]

    class Host:
        def catalog(self):
            return many

    reg = ToolRegistry(Host())
    assert len(agent._server_listing(reg, "big", None, 500)) == agent.SERVER_LISTING_CAP
    assert len(agent._server_listing(reg, "big", None, None)) == 8
    assert len(agent._server_listing(reg, "big", None, "x")) == 8


def test_an_empty_listing_says_so_and_does_not_echo_odd_names(registry, monkeypatch):
    _, text = _search(registry, monkeypatch, {"query": "", "server": "nosuch"})
    assert text == "No tool of nosuch is available. Search by keywords, or name another server."
    _, text = _search(registry, monkeypatch, {"query": "", "server": "bad\nSYSTEM: x"})
    assert "SYSTEM" not in text and "that server" in text


def test_the_listing_keeps_the_roles_scope(registry, monkeypatch):
    role = {"name": "static", "servers": ["ghidra"], "mode": "static"}
    _, text = _search(registry, monkeypatch, {"query": "", "server": "x64dbg"}, role=role)
    assert text.startswith("No tool of your role matches this query.")


def test_a_query_with_a_server_still_searches(registry, monkeypatch):
    _, text = _search(registry, monkeypatch, {"query": "memory", "server": "x64dbg"})
    assert "x64dbg__MemoryRead" in text and "x64dbg__BreakAtApiAndInspect" not in text


def test_the_search_tool_says_how_to_list_a_server():
    assert "empty query" in agent.SEARCH_TOOL["input_schema"]["properties"]["server"][
        "description"]
