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


#: write_or_patch tools that are no edit of the program: in their shipped manifests, breakpoints
#: and registers write debuggee state, generate_sbom and corpus_minimize write files.
STATE_WRITERS = [
    _tool("x64dbg", "SetHardwareBreakpoint", "Arm a hardware breakpoint on an address.",
          ["breakpoint"]),
    _tool("x64dbg", "DebugSetBreakpoint", "Set a software breakpoint on an address.",
          ["breakpoint"]),
    _tool("x64dbg", "MemoryRead", "Read debuggee memory at an address.", ["memory"]),
    _tool("sbom", "generate_sbom", "Generate an SBOM (CycloneDX) of the components found.",
          ["sbom", "component"]),
    _tool("sbom", "detect_components", "Third-party components and versions; feeds the SBOM.",
          ["component", "sbom"]),
    _tool("fuzz", "corpus_minimize", "Minimize a fuzzing corpus to the inputs that add coverage.",
          ["fuzz", "corpus"]),
    _tool("fuzz", "triage_crash", "Triage a crash input from the corpus.", ["crash", "corpus"]),
    _tool("ghidra", "rename_function", "Rename a function: give it a new name.", ["rename"]),
    _tool("ghidra", "search_functions_by_name", "Functions whose name contains a substring.",
          ["search"]),
]


@pytest.fixture
def writers(monkeypatch):
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")

    class Host:
        def catalog(self):
            return STATE_WRITERS

    reg = ToolRegistry(Host())
    for q in ("x64dbg__SetHardwareBreakpoint", "x64dbg__DebugSetBreakpoint",
              "sbom__generate_sbom", "fuzz__corpus_minimize", "ghidra__rename_function"):
        assert reg.risk_class(q) == "write_or_patch", q
    return reg


@pytest.mark.parametrize("brief, servers, expect", [
    ("Set a hardware breakpoint on the length check at 0x401200 and read the counter.",
     ["x64dbg"], ["x64dbg__SetHardwareBreakpoint", "x64dbg__DebugSetBreakpoint"]),
    ("Generate an SBOM of the bundled libraries so their versions can be matched to CVEs.",
     ["sbom"], ["sbom__generate_sbom"]),
    ("Minimize the corpus before triage of the crashes.", ["fuzz"], ["fuzz__corpus_minimize"]),
])
def test_a_brief_that_names_a_state_writing_tool_preloads_it(writers, brief, servers, expect):
    """The write filter keeps a write_or_patch tool a query word names: a breakpoint, an SBOM,
    a minimized corpus are what these briefs ask for, not edits of the program."""
    role = {"name": "r", "servers": servers}
    tools = team.brief_tools(writers, brief, role, set(writers.all_qualified()))
    for q in expect:
        assert q in tools, (q, tools)


def test_packet_parser_still_does_not_preload_rename_function(writers):
    """"name" is only in rename_function's description, never a word of its name: no write."""
    tools = team.brief_tools(writers, PACKET_BRIEF, DYNAMIC, set(writers.all_qualified()))
    assert "ghidra__rename_function" not in tools
    assert "ghidra__search_functions_by_name" in tools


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
    s = Session(name="t")
    assert len(agent._server_listing(s, reg, "big", None, 500)[0]) == agent.SERVER_LISTING_CAP
    assert len(agent._server_listing(s, reg, "big", None, None)[0]) == 8
    assert len(agent._server_listing(s, reg, "big", None, "x")[0]) == 8


def test_an_empty_listing_says_so_and_does_not_echo_odd_names(registry, monkeypatch):
    _, text = _search(registry, monkeypatch, {"query": "", "server": "nosuch"})
    assert text == "No tool of nosuch is available. Search by keywords, or name another server."
    _, text = _search(registry, monkeypatch, {"query": "", "server": "bad\nSYSTEM: x"})
    assert "SYSTEM" not in text and "that server" in text


def test_the_listing_keeps_the_roles_scope(registry, monkeypatch):
    role = {"name": "static", "servers": ["ghidra"], "mode": "static"}
    _, text = _search(registry, monkeypatch, {"query": "", "server": "x64dbg"}, role=role)
    assert text.startswith("No tool of your role matches this query.")


def test_the_cap_counts_only_tools_the_role_and_the_mode_let_through(monkeypatch):
    """Filtered before the cap: a server whose first tools a static project refuses still lists
    up to `limit` tools the model can get, not `limit` minus the refused ones."""
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    tools = ([_tool("dbg", f"run_{i}", "Run the debuggee.", risk="dynamic_execution")
              for i in range(3)]
             + [_tool("dbg", f"read_{i}", "Read debuggee state.") for i in range(3)])

    class Host:
        def catalog(self):
            return tools

    reg = ToolRegistry(Host())
    s = Session(name="t")
    refused = {"dbg__run_0", "dbg__run_1", "dbg__run_2"}
    monkeypatch.setattr(agent, "_refused_by_mode", lambda session, registry, q: q in refused)
    got, why = agent._server_listing(s, reg, "dbg", None, 2)
    assert got == ["dbg__read_0", "dbg__read_1"] and why == ""
    monkeypatch.setattr(agent, "_refused_by_mode", lambda session, registry, q: True)
    assert agent._server_listing(s, reg, "dbg", None, 2) == ([], "mode")
    _, text = _search(reg, monkeypatch, {"query": "", "server": "dbg"})
    assert text.startswith("Not loaded in this static project: the tools of dbg.")
    assert agent.STATIC_SEARCH_NOTE in text


def test_a_query_with_a_server_still_searches(registry, monkeypatch):
    _, text = _search(registry, monkeypatch, {"query": "memory", "server": "x64dbg"})
    assert "x64dbg__MemoryRead" in text and "x64dbg__BreakAtApiAndInspect" not in text


def test_the_search_tool_says_how_to_list_a_server():
    assert "empty query" in agent.SEARCH_TOOL["input_schema"]["properties"]["server"][
        "description"]


# --------------------------------------------------------------------------- resume words
#: A debugger whose run tool says "continue": what a resumed role's brief must not preload.
RESUMABLE = [
    _tool("x64dbg", "DebugRun", "Continue execution of the debuggee until a breakpoint or exit.",
          ["run"], risk="dynamic_execution"),
    _tool("x64dbg", "x64dbg_state", "Whether the debuggee is running, paused or terminated.",
          ["state"]),
    _tool("ghidra", "decompile_function", "Decompile a function by name.", ["decompile"]),
]


@pytest.fixture
def resumable(monkeypatch):
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")

    class Host:
        def catalog(self):
            return RESUMABLE

    return ToolRegistry(Host())


@pytest.mark.parametrize("task", [
    "The operator has acted. Continue.",            # what the lead writes (debugger-pause)
    team.RESUME_HEAD,
    "Continue, then proceed as before.",
    "Continuing the task: proceed.",
])
def test_a_resume_brief_preloads_no_run_tool(resumable, task):
    """A resumed role's preload is the state tool (`run_role` puts it first); the lead's
    "continue" names no tool. It is a word of DebugRun's description, so a query of it would
    preload a run tool for a role the operator just resumed."""
    assert "x64dbg__DebugRun" in resumable.search("continue", 4)
    assert team.brief_query(task) == ""
    assert team.brief_tools(resumable, task, DYNAMIC, set(resumable.all_qualified())) == []


def test_resume_is_still_a_request_to_run(resumable):
    """"resume the debuggee" asks for the run tool: only the words of the resume note go."""
    assert "resume" not in team._BRIEF_BOILERPLATE
    assert "debuggee" in team.brief_query("Resume the debuggee until the breakpoint.").split()


# --------------------------------------------------------------------------- the preload's floor
#: Each tool matched by the briefs below in one way: a name word, one description word, two.
FLOOR = [
    _tool("ghidra", "decompile_function_by_address",
          "Decompile the function at an address; a character buffer shows as char[].",
          ["decompile"]),
    _tool("ghidra", "list_strings", "Defined strings with their address and length.",
          ["strings"]),
    _tool("x64dbg", "BreakAtApiAndInspect", "Break on an API and read its arguments.",
          ["breakpoint", "sink"]),
    _tool("x64dbg", "GetCallStack", "Call stack of the current thread.", ["stack"]),
]


@pytest.fixture
def floor(monkeypatch):
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")

    class Host:
        def catalog(self):
            return FLOOR

    return ToolRegistry(Host())


def test_one_description_word_is_no_reason_to_preload(floor):
    """debugger-pause: "a 200-character label" preloaded `decompile_function_by_address` on
    "character", a word of its description and nothing else. A model's own search still finds
    it: the floor is the preload's only."""
    brief = "Break on msvcrt!strcpy while a job with a 200-character label is sent."
    query = team.brief_query(brief)
    assert "ghidra__decompile_function_by_address" in floor.search(query, 6, server="ghidra")
    assert floor.search(query, 6, server="ghidra", min_score=team.BRIEF_MIN_SCORE) == []
    tools = team.brief_tools(floor, brief, DYNAMIC, set(floor.all_qualified()))
    assert tools == ["x64dbg__BreakAtApiAndInspect"]          # "break": a word of its name


def test_two_description_words_or_a_tag_still_preload(floor):
    tools = team.brief_tools(floor, "Read the length of the defined label.", DYNAMIC,
                             set(floor.all_qualified()))
    assert "ghidra__list_strings" in tools                    # "defined" and "length": 2
    assert "x64dbg__BreakAtApiAndInspect" not in tools        # "read" alone: 1
    tools = team.brief_tools(floor, "Look at the stack when the sink is reached.", DYNAMIC,
                             set(floor.all_qualified()))
    assert sorted(tools) == ["x64dbg__BreakAtApiAndInspect", "x64dbg__GetCallStack"]  # tag, name


def test_the_floor_counts_keyword_hits_not_the_phase_boost(floor):
    """The phase boost and a function word that is a name segment reorder admitted tools; they
    never lift a one-word description match over the floor."""
    query = "character"
    for phase in ("", "vuln_hunting", "validation"):
        assert floor.search(query, 6, phase=phase,
                            min_score=team.BRIEF_MIN_SCORE) == [], phase
    assert floor.search("at character", 6, min_score=team.BRIEF_MIN_SCORE) == []
    # Unset, the model's search keeps every whole-word match.
    assert floor.search(query, 6) == ["ghidra__decompile_function_by_address"]


# --------------------------------------------------------------------------- search_tools' limit
@pytest.mark.parametrize("limit, want", [
    (None, 8), ("", 8), ("x", 8), (True, 8), (0, 8), (-3, 8), ("3.5", 8), (3.7, 8),
    (float("inf"), 8), (float("nan"), 8), (-2.0, 8), ([5], 8),
    (1, 1), ("5", 5), (5.0, 5), (20, 20), (21, 20), (500, 20), (1e9, 20),
])
def test_search_limit(limit, want):
    assert agent.search_limit(limit) == want


def test_the_schema_bounds_are_the_clamp():
    """Batch 19 (P3-01, owner-approved): the model is told the range search_limit enforces.
    Every whole number inside the bounds is taken as given, the edges included; just outside,
    the clamp moves it (above: the cap; below: the default)."""
    limit = agent.SEARCH_TOOL["input_schema"]["properties"]["limit"]
    assert limit["type"] == "integer"
    assert limit["default"] == agent.SEARCH_DEFAULT_LIMIT
    assert (limit["minimum"], limit["maximum"]) == (1, agent.SERVER_LISTING_CAP)
    lo, hi = limit["minimum"], limit["maximum"]
    assert [agent.search_limit(n) for n in range(lo, hi + 1)] == list(range(lo, hi + 1))
    assert agent.search_limit(hi + 1) == hi and agent.search_limit(lo - 1) != lo - 1
    assert lo <= limit["default"] <= hi


def test_a_keyword_search_is_capped_like_the_listing(monkeypatch):
    """A keyword search took `int(limit)` as given: "x" failed the call, 500 loaded every match."""
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    many = [_tool("big", f"tool_{i:02d}", "A read of debuggee memory.") for i in range(40)]

    class Host:
        def catalog(self):
            return many

    reg = ToolRegistry(Host())
    asked = []
    search = reg.search

    def spy(query, limit=8, **kw):
        hits = search(query, limit, **kw)
        asked.append((limit, len(hits)))
        return hits

    monkeypatch.setattr(reg, "search", spy)
    for limit, want in ((500, agent.SERVER_LISTING_CAP), ("x", 8), (-1, 8), (None, 8), (3, 3)):
        asked.clear()
        _, text = _search(reg, monkeypatch, {"query": "memory", "limit": limit})
        assert text.startswith("Tools loaded (now callable):"), (limit, text)
        assert asked == [(want, want)], (limit, asked)
