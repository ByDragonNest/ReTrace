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


# --------------------------------------------------------------------------- whole words
def _reg(tools):
    class Host:
        def catalog(self):
            return tools

    return ToolRegistry(Host())


@pytest.mark.parametrize("word, forms_meet", [
    ("strings", "string"), ("imports", "import"), ("registers", "register"),
    ("decompiled", "decompile"), ("decompiling", "decompile"), ("decompiles", "decompile"),
    ("debugging", "debug"), ("entries", "entry"), ("processes", "process"), ("called", "call"),
    ("cookies", "cookie"), ("used", "use"), ("added", "add"), ("stepped", "step"),
])
def test_the_forms_of_a_word_meet(word, forms_meet):
    from reforge.tool_registry import word_forms
    assert word_forms(word) & word_forms(forms_meet)


@pytest.mark.parametrize("word, other", [
    ("callers", "call"), ("state", "stats"), ("import", "important"), ("run", "truncated"),
    ("string", "str"), ("name", "rename"),
])
def test_words_that_only_share_letters_do_not(word, other):
    from reforge.tool_registry import word_forms
    assert not word_forms(word) & word_forms(other)


@pytest.mark.parametrize("word, never", [
    ("added", "ad"), ("alias", "alia"), ("bias", "bia"), ("canvas", "canva"),
])
def test_a_form_is_never_a_cut_too_far(word, never):
    from reforge.tool_registry import word_forms
    assert never not in word_forms(word)
    assert word in word_forms(word)


def test_a_word_inside_a_name_segment_is_no_name_match():
    """As a substring, "name" was a name match (+4) of every rename tool: a brief about "a long
    name field" preloaded ghidra's rename_function, a write tool. A whole segment still is."""
    tools = [_tool("ghidra", "rename_function", "Give a function another label.", ["annotate"]),
             _tool("ghidra", "search_functions_by_name", "Functions whose label matches.",
                   ["search"])]
    reg = _reg(tools)
    assert reg.search("name", 8, phase="") == ["ghidra__search_functions_by_name"]
    # Four letters begin no segment: "name" is not `list_namespaces`, "call" not `*_callers`.
    reg = _reg([_tool("ghidra", "list_namespaces", "Namespaces of the program.", ["symbols"]),
                _tool("ghidra", "decompile_callers", "Decompile each caller.", ["xref"])])
    assert reg.search("name", 8, phase="") == []
    assert reg.search("call", 8, phase="") == []
    # A form of the word is a whole segment: "strings" is `ReadStringSmart`'s "string",
    # "breakpoints" `SetHardwareBreakpoint`'s, "functions" `decompile_function`'s.
    reg = _reg([_tool("x64dbg", "ReadStringSmart", "Read text at an address.", ["memory"]),
                _tool("x64dbg", "SetHardwareBreakpoint", "Arm a debug register.", ["debug"]),
                _tool("ghidra", "decompile_function", "C pseudocode.", ["decompile"])])
    assert reg.search("strings", 8, phase="") == ["x64dbg__ReadStringSmart"]
    assert reg.search("breakpoints", 8, phase="") == ["x64dbg__SetHardwareBreakpoint"]
    assert reg.search("functions", 8, phase="") == ["ghidra__decompile_function"]


def test_a_word_of_six_letters_or_more_names_the_start_of_a_segment():
    reg = _reg(CATALOGUE)
    assert reg.search("decompil", 8, phase="") == ["ghidra__decompile_callers"]
    # Shorter words begin no segment: "calle" is not the "callers" of decompile_callers.
    assert reg.search("calle", 8, phase="") == []
    # The start of the whole name counts from four letters (a phase hint, "get_function").
    assert reg.search("get_function", 8, phase="") == ["ghidra__get_function_xrefs"]
    assert reg.search("list_dat", 8, phase="") == ["ghidra__list_data_items"]


def test_descriptions_and_tags_match_whole_words_in_any_form():
    tools = [_tool("t", "alpha", "Lists every import of the module.", ["sink"]),
             _tool("t", "beta", "Truncated output; reruns are cheap.", ["dll_hijack"]),
             _tool("t", "gamma", "Process stats.", ["sinks"])]
    reg = _reg(tools)
    assert reg.search("imports", 8, phase="") == ["t__alpha"]       # desc "import", plural off
    assert reg.search("run", 8, phase="") == []                     # not inside "truncated"
    assert reg.search("hijack", 8, phase="") == ["t__beta"]         # a whole word of a tag
    assert reg.search("state", 8, phase="") == []                   # "stats" is another word
    assert reg.search("sink", 8, phase="") == ["t__alpha", "t__gamma"]   # tag "sinks"


def test_equal_scores_go_to_the_name_the_query_names_most_completely():
    tools = [_tool("procmon", "procmon_export_graph_events", "Graph of a trace, per event.",
                   ["event"]),
             _tool("procmon", "procmon_query_events", "Query the events of a trace.", ["event"])]
    reg = _reg(tools)
    # Both: "procmon" name 4, "events" name 4 + tag 2 + desc 1 = 11. By name alone the export
    # tool would come first; two of three segments named beat two of four.
    assert reg.search("procmon events", 2, phase="") == [
        "procmon__procmon_query_events", "procmon__procmon_export_graph_events"]
