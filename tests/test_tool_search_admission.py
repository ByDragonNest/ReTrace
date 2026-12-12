"""`ToolRegistry.search` admits a tool on a query word only.

The phase boost (+2 per phase hint in the tool's name or tags) and the cost penalty used to be
added to a keyword score of 0 and admit a tool on their own: a dynamic role resumed with "The
operator has acted. Continue." in the classification phase got ghidra's string tools, because
their names hold that phase's hint "strings", and a debugger query in the same phase got them
too. Each such tool is noise in a search_tools reply and a slot in a small local model's capped
tool list. Now the boosts only reorder the tools a query word matched. A function word admits
nothing: matched as a substring it was a boost of its own ("is" in every `list_*` name, "on" in
every "function"). It adds the name weight only as a whole segment of a tool's name ("to" in
`get_xrefs_to`). A query with no other word returns nothing, and search_tools says so and offers
the phase's tools under that label.
"""
from __future__ import annotations

import asyncio

import pytest

from reforge import agent, config, workflow
from reforge.mcp_host import ToolInfo
from reforge.session import Session
from reforge.tool_registry import _PHASE_HINTS, ToolRegistry


def _tool(server, name, desc, tags=(), cost="fast"):
    return ToolInfo(server, name, desc, {"type": "object", "properties": {}},
                    server_meta={"tags": list(tags), "risk_class": "safe_read", "cost": cost})


#: A small debugger catalogue next to ghidra's string tools, as in the taped eval catalogue.
CATALOGUE = [
    _tool("x64dbg", "MemoryRead", "Read bytes of debuggee memory at an address.",
          ["memory", "read"]),
    _tool("x64dbg", "GetRegisterDump", "All registers of the current thread.",
          ["registers", "context"]),
    _tool("x64dbg", "GetCallStack", "Call stack of the paused thread, one line per frames entry.",
          ["stack"]),
    _tool("x64dbg", "DisasmGetInstructionRange", "Instructions around an address, frames marked.",
          ["disassembly"]),
    _tool("ghidra", "list_strings", "Lists the defined strings of the program.", ["strings"]),
    _tool("ghidra", "string_uses", "Functions that reference a given string.",
          ["strings", "xref"]),
    _tool("ghidra", "decompile_callers", "Decompile every caller of a function.",
          ["decompile", "callers"], cost="slow"),
    _tool("ghidra", "get_function_xrefs", "Callers and callees of a function.", ["xref"]),
    _tool("ghidra", "list_data_items", "Defined data items; slow on large programs, callers "
          "not resolved.", ["data"], cost="slow"),
]


@pytest.fixture
def registry():
    class Host:
        tools = {i.qualified: i for i in CATALOGUE}

        def catalog(self):
            return CATALOGUE

    return ToolRegistry(Host())


def test_a_phase_boost_alone_does_not_admit_a_tool(registry):
    assert "strings" in _PHASE_HINTS["classification"]
    hits = registry.search("registers memory", 8, phase="classification")
    assert hits == ["x64dbg__MemoryRead", "x64dbg__GetRegisterDump"]


def test_the_phase_boost_still_reorders_the_matching_tools(registry):
    # "frames" matches both tools' descriptions once: a tie, broken by name, without a phase.
    assert registry.search("frames", 8, phase="") == [
        "x64dbg__DisasmGetInstructionRange", "x64dbg__GetCallStack"]
    # In exploitability, "stack" is a hint and in GetCallStack's name and tags: it ranks first.
    assert "stack" in _PHASE_HINTS["exploitability"]
    assert registry.search("frames", 8, phase="exploitability") == [
        "x64dbg__GetCallStack", "x64dbg__DisasmGetInstructionRange"]


@pytest.mark.parametrize("query", ["", "   ", "a", "?", "the", "what is the", "is it on"])
@pytest.mark.parametrize("phase", ["", "classification", "exploitability", "vuln_hunting"])
def test_a_query_without_a_query_word_returns_nothing(registry, query, phase):
    assert registry.search(query, 8, phase=phase) == []


def test_the_phase_suggestions_still_come_from_the_phases_own_hints(registry):
    """`search_by_phase` (search_tools' fallback) searches with the hints as the query words."""
    assert registry.search_by_phase("classification", 4) == [
        "ghidra__list_strings", "ghidra__string_uses"]


def test_a_function_word_neither_scores_nor_admits(registry):
    assert registry.search("list of the strings", 8, phase="") == \
        registry.search("list strings", 8, phase="")
    # Inside a name segment but not one: "in" in "strings", "is" in "list" add nothing.
    assert registry.search("strings in is", 8, phase="") == registry.search("strings", 8, phase="")
    # "is" is inside "list_strings" and "list_data_items", "on" inside every "function".
    assert registry.search("is on", 8, phase="") == []


def test_the_slow_penalty_is_unchanged(registry):
    # decompile_callers: name +4, tags +2, desc +1 = 7, slow -2 = 5; get_function_xrefs: desc 1.
    # list_data_items: desc 1, slow -2: matched, but still not returned.
    assert registry.search("callers", 8, phase="") == [
        "ghidra__decompile_callers", "ghidra__get_function_xrefs"]
    # Asking for a slow tool lifts the penalty: list_data_items matches "callers" and "slow".
    assert "ghidra__list_data_items" in registry.search("callers slow", 8, phase="")


def test_an_exact_name_still_wins(registry):
    assert registry.search("list_strings", 8, phase="exploitability") == ["ghidra__list_strings"]


def test_search_tools_says_no_tool_matched_and_offers_the_phase_tools(registry, monkeypatch):
    """End to end through the meta tool: a query no tool matches is answered as such, and the
    phase's tools come under their own label, not as matches of the query."""
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    monkeypatch.setattr(workflow, "current_key", lambda session: "classification")
    s = Session(name="t")
    text = asyncio.run(agent._handle_search(s, registry, {"query": "heap overflow"}))
    assert text.startswith("No tool found for this query.")
    assert "Suggested tools for the current phase" in text
    assert "ghidra__list_strings" in text


def test_a_function_word_that_is_a_whole_name_segment_adds_the_name_weight():
    tools = [_tool("ghidra", "get_xrefs_to", "References to an address.", ["xref"]),
             _tool("ghidra", "get_xrefs_from", "References from an address.", ["xref"])]

    class Host:
        def catalog(self):
            return tools

    reg = ToolRegistry(Host())
    assert reg.search("xrefs", 2, phase="") == ["ghidra__get_xrefs_from", "ghidra__get_xrefs_to"]
    assert reg.search("xrefs to", 2, phase="") == ["ghidra__get_xrefs_to", "ghidra__get_xrefs_from"]
    # It still admits nothing on its own.
    assert reg.search("to", 2, phase="") == []
