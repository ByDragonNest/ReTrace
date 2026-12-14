"""Batch 16: tool search residuals.

1. A write_or_patch tool earns the phase boost only when the query asks for writing
   (`tool_registry.WRITE_QUERY`). In vuln_hunting "decompiler main" ranked ghidra's
   `set_decompiler_comment` second: the "decompile" hint begins its "decompiler" segment. A
   query that asks for the write ("add a comment in the decompiler", "patch the jump", "rename
   the function") still ranks the write tool first, with its boost.
2. A request verb (GENERIC_VERBS: "find", "search") counts nothing toward the brief preload's
   floor in a tool's name or description, as it already did inside a compound tag: "Find the
   code that parses the license file." preloaded every `find_*` tool on "find" alone. It still
   ranks a model's own search.
3. The agent-noun rule ("decompiler" names `decompile`) holds for the tie-break as well, so
   "decompiler main" no longer ranks the write tool first on coverage. No other "-er" form was
   added: the decisions are pinned below and written at `_Words.AGENT_NOUN_MIN`.

The ranking pins run on the catalogue the live host builds (tests/test_tool_tags.py).
"""
from __future__ import annotations

import pytest
import test_tool_tags

from reforge import config, team
from reforge.mcp_host import ToolInfo
from reforge.tool_registry import _PHASE_HINTS, GENERIC_VERBS, WRITE_QUERY, WRITE_REQUEST, ToolRegistry

live_registry = test_tool_tags.live_registry

PHASES = ["", *sorted(_PHASE_HINTS)]


# =========================================================================== 1. write tools
@pytest.mark.parametrize("text", [
    "add a comment in the decompiler", "rename the function", "patch the jump",
    "set the function prototype", "retype the local", "annotate main", "set a breakpoint",
    "write memory", "delete the breakpoint", "remove the hardware breakpoint", "edit the bytes",
    "modify the register", "Re-name it", "overwrite the length field",
])
def test_a_query_that_asks_for_writing(text):
    assert WRITE_QUERY.search(text), text


@pytest.mark.parametrize("text", [
    "decompiler main", "use the decompiler on main", "the job label", "a state change",
    "the added length check", "the settings directory is writable", "address of the buffer",
    "decompile callers", "memory", "breakpoint", "find dangerous imports",
    "the overwritten return address", "fill the buffer with A",
])
def test_a_query_that_does_not(text):
    assert not WRITE_QUERY.search(text), text


def test_the_brief_and_the_search_share_the_write_words():
    """`team._BRIEF_ASKS_WRITE` is `WRITE_REQUEST`; every brief that asks for writing asks a
    search too, and the search's extra verbs ("set", "add", "write") stay out of the brief,
    where "write up" and "add to the finding" are about the report."""
    assert team._BRIEF_ASKS_WRITE is WRITE_REQUEST
    for word in ("rename", "renamed", "annotate", "comment", "relabel", "retype", "patch",
                 "prototype"):
        assert WRITE_REQUEST.search(word) and WRITE_QUERY.search(word), word
    for word in ("set", "add", "write", "delete", "remove", "edit", "modify"):
        assert WRITE_QUERY.search(word) and not WRITE_REQUEST.search(word), word
    assert not WRITE_REQUEST.search("label") and not WRITE_QUERY.search("label")


@pytest.mark.parametrize("phase", PHASES)
def test_a_read_of_the_decompiler_ranks_no_write_tool_first(live_registry, phase):
    """"decompiler main" is a read. In vuln_hunting `set_decompiler_comment` was second (the
    "decompile" hint lifted it); with no phase or another one it was first (its "decompiler"
    segment won the coverage tie-break over the decompile tools' "decompile")."""
    assert live_registry.risk_class("ghidra__set_decompiler_comment") == "write_or_patch"
    for query in ("decompiler main", "decompiler"):
        hits = live_registry.search(query, 4, phase=phase, server="ghidra")
        assert hits[:2] == ["ghidra__decompile_callers", "ghidra__decompile_function"], hits
        if "ghidra__set_decompiler_comment" in hits:
            assert hits.index("ghidra__set_decompiler_comment") >= 2, hits
        # Across every server, as search_tools asks without one: in classification the
        # "component" hint lifts sbom's cve_lookup ("main" in its description) over them.
        hits = live_registry.search(query, 8, phase=phase)
        assert hits.index("ghidra__decompile_function") < hits.index(
            "ghidra__set_decompiler_comment"), hits
    assert "ghidra__set_decompiler_comment" not in live_registry.search(
        "decompiler main", 3, phase="vuln_hunting")


@pytest.mark.parametrize("phase", PHASES)
@pytest.mark.parametrize("query, first", [
    ("add a comment in the decompiler", "ghidra__set_decompiler_comment"),
    ("rename the function", "ghidra__rename_function"),
    ("set the function prototype", "ghidra__set_function_prototype"),
    ("write memory", "x64dbg__MemoryWrite"),
    ("delete the breakpoint", "x64dbg__DebugDeleteBreakpoint"),
    ("set breakpoint", "x64dbg__DebugSetBreakpoint"),
])
def test_a_query_that_asks_for_the_write_ranks_the_write_tool_first(live_registry, query,
                                                                    first, phase):
    assert live_registry.search(query, 4, phase=phase)[0] == first


@pytest.mark.parametrize("phase", PHASES)
def test_patch_the_jump_keeps_the_write_tools_boost(live_registry, phase):
    """In exploitability, where the debugger works, `MemoryWrite` (tag "patch": 2) ranks over
    bindiff's `binary_diff` (tag and description "patch": 3) only with the "memory" hint's
    boost, which "patch" keeps for it. Elsewhere no hint names it and the patch-diffing tool
    ranks first on its own words (a residual of its tags, not of the boost); the write tool is
    second."""
    hits = live_registry.search("patch the jump", 3, phase=phase)
    if phase == "exploitability":
        assert hits[0] == "x64dbg__MemoryWrite", hits
    else:          # in classification the "component" hint puts sbom's detect_components first
        assert hits.index("bindiff__binary_diff") + 1 == hits.index("x64dbg__MemoryWrite"), hits


def test_breakpoint_in_the_debugger_phase_still_ranks_the_breakpoint_setter_first(live_registry):
    """`DebugSetBreakpoint` no longer gets the "breakpoint" hint's boost on a bare "breakpoint",
    and still ranks first on its own words (name, tags, description: 7)."""
    assert live_registry.search("breakpoint", 1, phase="exploitability") == [
        "x64dbg__DebugSetBreakpoint"]


def test_a_read_query_no_longer_lifts_the_write_tool_in_the_debugger_phase(live_registry):
    """"memory" in exploitability: `MemoryWrite` matches it, as before, but the "memory" hint
    lifts only the reads; with "write" it is first again."""
    reads = live_registry.search("memory", 4, phase="exploitability")
    assert "x64dbg__MemoryWrite" not in reads, reads
    assert "x64dbg__MemoryWrite" in live_registry.search("memory", 8, phase="exploitability")
    assert live_registry.search("write memory", 1, phase="exploitability") == [
        "x64dbg__MemoryWrite"]


@pytest.mark.parametrize("brief", ["Read handle_job in the decompiler.",
                                   "Open main in the decompiler and look at the copy loop."])
def test_a_decompiler_brief_preloads_the_decompile_tools_not_the_comment_tool(live_registry,
                                                                            brief):
    """The brief preload keeps a write tool a query word names ("decompiler" is a segment of
    `set_decompiler_comment`), so its rank decides: it took one of ghidra's two slots."""
    role = {"name": "reconstruct", "servers": ["ghidra"]}
    tools = team.brief_tools(live_registry, brief, role, set(live_registry.all_qualified()))
    assert "ghidra__set_decompiler_comment" not in tools, tools
    assert "ghidra__decompile_function" in tools, tools


def test_a_brief_that_asks_for_a_comment_still_preloads_the_comment_tool(live_registry):
    role = {"name": "reconstruct", "servers": ["ghidra"]}
    tools = team.brief_tools(live_registry, "Add a comment on the strcpy line in the decompiler.",
                             role, set(live_registry.all_qualified()))
    assert tools[0] == "ghidra__set_decompiler_comment", tools


#: `roles/dynamic.md`'s servers.
DYNAMIC_ROLE = {"name": "dynamic", "servers": ["x64dbg", "frida", "fuzz", "ghidra"]}
COMMENT_TOOLS = {"ghidra__set_decompiler_comment", "ghidra__set_disassembly_comment"}


@pytest.mark.parametrize("brief, gone", [
    ("Set a breakpoint on recv and read the buffer.", COMMENT_TOOLS),
    ("Set a hardware breakpoint on the length field.", COMMENT_TOOLS),
    ("Set a breakpoint on CreateProcessA and read the command line argument.", COMMENT_TOOLS),
    ("Write a proof of concept input that overflows the buffer.", {"x64dbg__MemoryWrite"}),
    ("Add the crash to the finding and write up the root cause.", {"x64dbg__MemoryWrite"}),
])
def test_an_edit_verb_alone_names_no_write_tool_for_the_brief(live_registry, brief, gone):
    """`team._brief_keeps` keeps a write tool a brief word names, but not by a word of an edit
    (WRITE_QUERY): "set" is a segment of ghidra's comment setters, "write" of `MemoryWrite`."""
    tools = team.brief_tools(live_registry, brief, DYNAMIC_ROLE,
                             set(live_registry.all_qualified()))
    assert not gone & set(tools), tools


@pytest.mark.parametrize("brief, kept", [
    ("Write memory at the length field to 0xFFFF and resume.", "x64dbg__MemoryWrite"),
    ("Delete the breakpoint on strcpy and continue.", "x64dbg__DebugDeleteBreakpoint"),
    ("Set a hardware breakpoint on the length field.", "x64dbg__SetHardwareBreakpoint"),
    ("Set a breakpoint on recv and read the buffer.", "x64dbg__DebugSetBreakpoint"),
    ("Set the register EAX to zero and step.", "x64dbg__RegisterSet"),
])
def test_a_brief_that_names_the_written_object_keeps_the_write_tool(live_registry, brief, kept):
    tools = team.brief_tools(live_registry, brief, DYNAMIC_ROLE,
                             set(live_registry.all_qualified()))
    assert kept in tools, tools


# =========================================================================== 2. request verbs
FIND_TOOLS = ["ghidra__find_dangerous_imports", "attack_surface__find_sink_imports",
              "reach__find_input_to_sink_flow", "driver__find_device_names",
              "driver__find_installed_drivers", "x64dbg__PatternFindMem"]
EVERY_FIND_SERVER = {"name": "r", "servers": ["ghidra", "attack_surface", "reach", "driver",
                                              "x64dbg"]}
LICENSE_BRIEF = "Find the code that parses the license file."


def test_find_alone_preloads_no_find_tool(live_registry):
    allowed = set(live_registry.all_qualified())
    assert "find" in team.brief_query(LICENSE_BRIEF).split()
    tools = team.brief_tools(live_registry, LICENSE_BRIEF, EVERY_FIND_SERVER, allowed)
    assert not set(FIND_TOOLS) & set(tools), tools
    # Nor a tool whose description says "Find" and one other word of the brief ("code").
    assert "ghidra__decompile_callers" not in tools, tools
    # The tools still match the query: a model's own search ranks them.
    query = team.brief_query(LICENSE_BRIEF)
    for q in ("ghidra__find_dangerous_imports", "attack_surface__find_sink_imports"):
        server = q.partition("__")[0]
        assert q in live_registry.search(query, 20, server=server), q
        assert q not in live_registry.search(query, 20, server=server,
                                             min_score=team.BRIEF_MIN_SCORE), q


@pytest.mark.parametrize("phase", PHASES)
def test_find_still_ranks_a_models_own_search(live_registry, phase):
    assert live_registry.search("find dangerous imports", 1, phase=phase) == [
        "ghidra__find_dangerous_imports"]
    assert set(live_registry.search("find", 8, phase=phase)) & set(FIND_TOOLS)
    assert live_registry.search("find sink imports", 1, server="attack_surface",
                                phase=phase) == ["attack_surface__find_sink_imports"]


@pytest.mark.parametrize("brief, first", [
    ("Find dangerous imports and their callers.", "ghidra__find_dangerous_imports"),
    ("Find where the input reaches strcpy.", "ghidra__find_dangerous_imports"),
    ("Search for the function that validates the licence key.",
     "ghidra__search_functions_by_name"),
])
def test_a_brief_that_names_the_tools_topic_still_preloads_it(live_registry, brief, first):
    role = {"name": "reconstruct", "servers": ["ghidra"]}
    tools = team.brief_tools(live_registry, brief, role, set(live_registry.all_qualified()))
    assert tools and tools[0] == first, tools


@pytest.mark.parametrize("brief, gone", [
    ("Search the memory of the debuggee for the license key.",
     "ghidra__search_functions_by_name"),
    ("Find the DLL search order issues of the updater service.",
     "ghidra__search_functions_by_name"),
    ("Find the IOCTL handlers of the driver.", "x64dbg__PatternFindMem"),
    ("Finds the parser of the config file.", "ghidra__find_dangerous_imports"),
])
def test_a_request_verb_in_a_name_carries_no_brief(live_registry, brief, gone):
    tools = team.brief_tools(live_registry, brief, EVERY_FIND_SERVER,
                             set(live_registry.all_qualified()))
    assert gone not in tools, tools


STATIC_ROLE = {"name": "static", "servers": ["ghidra", "reach", "attack_surface"]}


@pytest.mark.parametrize("brief, expect", [
    ("Find where recv data reaches strcpy in parse_packet.",
     ["reach__find_input_to_sink_flow"]),
    ("Find where the command line reaches CreateProcessA",
     ["reach__find_input_to_sink_flow", "attack_surface__find_sink_imports"]),
])
def test_a_source_to_sink_brief_preloads_the_flow_tools(live_registry, brief, expect):
    """Before batch 16 these tools reached the floor on "find" (name) and "reaches"
    (description); "find" no longer counts there. Their own tags carry them: `reach` (any form:
    "reaches") on find_input_to_sink_flow, `command_exec` (the server's own class name) on
    find_sink_imports. The static role has no reach tool among its mode pins, so for a local
    model this preload is how the flow tool is offered at all."""
    tools = team.brief_tools(live_registry, brief, STATIC_ROLE,
                             set(live_registry.all_qualified()))
    for q in expect:
        assert q in tools, (q, tools)


def test_the_flow_tags_are_the_tools_own():
    from reforge.mcp_host import tool_meta
    shipped = test_tool_tags.SHIPPED
    meta = tool_meta("reach", "find_input_to_sink_flow", shipped["reach"])
    assert meta["tags"] == list(shipped["reach"]["tags"]) + ["reach"]
    meta = tool_meta("attack_surface", "find_sink_imports", shipped["attack_surface"])
    assert meta["tags"] == list(shipped["attack_surface"]["tags"]) + ["command_exec"]
    # The other tools of both servers keep the server's list.
    assert tool_meta("reach", "paths_to_sink", shipped["reach"])["tags"] == \
        shipped["reach"]["tags"]


def _reg(tools):
    class Host:
        def catalog(self):
            return tools

    return ToolRegistry(Host())


def _tool(name, desc, tags=()):
    return ToolInfo("t", name, desc, {"type": "object", "properties": {}},
                    server_meta={"tags": list(tags), "risk_class": "safe_read", "cost": "fast"})


def test_the_floor_without_the_request_verbs():
    """Unit form of the rule: the verb's name and description hits count nothing toward
    `min_score`, in any form, unless the verb is the tool's whole name; a tag of a compound
    already did not (`_Words.specific_words`)."""
    reg = _reg([_tool("find_secrets", "Finds secrets in the file."),
                _tool("search_strings", "Search the strings."),
                _tool("find", "Find anything by name."),
                _tool("key_scan", "Find each key.", ["find_keys"])])
    assert sorted(GENERIC_VERBS) == ["find", "search"]
    for query in ("find", "finds", "search", "searching"):
        assert reg.search(query, 8, min_score=2) in ([], ["t__find"]), query
        assert len(reg.search(query, 8)) >= 1, query
    assert reg.search("find", 8, min_score=2) == ["t__find"]        # the whole name counts
    # A content word still counts: "secrets" (name 4, description 1); `find` is the whole name.
    assert reg.search("find secrets", 8, min_score=2) == ["t__find_secrets", "t__find"]
    # Its ranking is unchanged: name x4 and description x1 ("find" alone is t__find's exact
    # name, layer 1, so its plural is asked).
    assert reg.search("finds", 2) == ["t__find", "t__find_secrets"]


# =========================================================================== 3. agent nouns
@pytest.mark.parametrize("phase", PHASES)
def test_the_disassembler_names_the_disassemble_tool(live_registry, phase):
    assert live_registry.search("disassembler", 1, phase=phase) == [
        "ghidra__disassemble_function"]


def test_the_agent_noun_names_the_segment_for_the_tie_break_too(live_registry):
    w = live_registry._words["ghidra__decompile_function"]
    assert w.coverage(["decompiler"]) == w.coverage(["decompile"]) == 0.5
    assert live_registry._words["ghidra__set_decompiler_comment"].coverage(["decompiler"]) == \
        pytest.approx(1 / 3)


@pytest.mark.parametrize("word, tool", [
    ("debugger", "x64dbg__DebugRun"),                 # names the server, not each Debug* tool
    ("debugger", "x64dbg__DebugSetBreakpoint"),
    ("parser", "x64dbg__MiscParseExpression"),        # a write_or_patch tool; a target noun
    ("writer", "x64dbg__MemoryWrite"),
    ("tracer", "frida__trace_sinks"),                 # six letters: under AGENT_NOUN_MIN
    ("fuzzer", "fuzz__check_fuzzing_setup"),          # found by its description, not its name
    ("caller", "x64dbg__GetCallStack"),
])
def test_the_other_agent_nouns_stay_apart(live_registry, word, tool):
    assert not live_registry._words[tool].in_name(word), (word, tool)


def test_the_other_forms_still_meet(live_registry):
    """"debugging" is a form of "debug" (`word_forms`), "fuzzing" names check_fuzzing_setup."""
    assert live_registry._words["x64dbg__DebugRun"].in_name("debugging")
    assert live_registry._words["fuzz__check_fuzzing_setup"].in_name("fuzzing")
    assert live_registry.search("fuzzer", 1, phase="") == ["fuzz__check_fuzzing_setup"]


def test_a_parser_brief_preloads_no_expression_tool(live_registry):
    """A brief about the target's parser must not reach x64dbg's MiscParseExpression through
    "parser": the brief preload keeps a write tool a query word names."""
    role = {"name": "dynamic", "servers": ["x64dbg"]}
    tools = team.brief_tools(live_registry, "Break in the config parser and read the length.",
                             role, set(live_registry.all_qualified()))
    assert "x64dbg__MiscParseExpression" not in tools, tools


@pytest.fixture(autouse=True)
def _autonomous(monkeypatch):
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
