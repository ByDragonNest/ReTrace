"""Per-tool search tags and cost from the manifests (`mcp_host.tool_meta`).

The host used to give every tool of a server its server's catalogue `tags` and `cost`
(reforge/mcp.servers.default.json). Search ranks a tag hit x2, so with ghidra's whole topic list
(`imports`, `decompile`, `xref`, ...) on every ghidra tool, the triage preload query "list imports"
ranked `list_functions` (an always-on tool, 9) above `find_dangerous_imports` (8), and a small
local model with a two-tool budget per query lost the sink-classified import list. A manifest
may now declare `tags` and `cost` per tool; the host uses them where declared and the server's
values otherwise, and the eval catalogues are rendered through the same merge.

The ranking tests below build the catalogue the live host builds: every bundled server's own
advertised tools (FastMCP `list_tools()`, nothing started, nothing run), the shipped catalogue
entry as `server_meta`, through `tool_meta`, and ask the queries the agent itself preloads with
(`intent._INTENT_QUERIES`, the mode entries' fallback queries) under the phase a run starts in.
"""
from __future__ import annotations

import asyncio
import importlib.util
import inspect
import json
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from reforge import config, intent, mcp_host, mcp_manifest
from reforge.mcp_host import ToolInfo, tool_meta
from reforge.tool_registry import _FUNCTION_WORDS, _PHASE_HINTS, ALWAYS_ON_RE, ToolRegistry

ROOT = Path(__file__).resolve().parent.parent
SHIPPED = json.loads((ROOT / "reforge" / "mcp.servers.default.json")
                     .read_text(encoding="utf-8"))["mcpServers"]
MANIFESTS = ROOT / "reforge" / "manifests"
#: The servers whose vulnerability-path tools carry their own tags (every tool of each, so no
#: tool of theirs falls back to the server's whole topic list and outranks a tagged one).
TAGGED = ("ghidra", "x64dbg", "fuzz", "winsec", "driver", "frida")


# --------------------------------------------------------------------------- the manifest field
def _decl(**kw):
    return mcp_manifest.ToolDeclaration(name="t", risk_class="safe_read", **kw)


def test_per_tool_cost_is_optional_and_a_known_value():
    assert _decl().cost is None                         # omitted: the server's cost stands
    assert _decl(cost="slow").cost == "slow"
    with pytest.raises(ValidationError, match="cost must be one of"):
        _decl(cost="cheap")


@pytest.mark.parametrize("tags, why", [
    (["Sink"], "short lowercase"),
    (["a sentence with spaces"], "short lowercase"),
    (["x" * 33], "short lowercase"),
    ([f"t{i}" for i in range(mcp_manifest.MAX_TOOL_TAGS + 1)], "at most"),
    (["sink", "sink"], "duplicate"),
])
def test_per_tool_tags_are_short_topics(tags, why):
    with pytest.raises(ValidationError, match=why):
        _decl(tags=tags)
    assert _decl(tags=["sink", "dll_hijack", "process-state"]).tags == [
        "sink", "dll_hijack", "process-state"]


def test_every_shipped_manifest_still_loads():
    """An invalid manifest leaves its server unmanifested (the stricter path), silently for the
    model: the new fields must not cost any shipped server its manifest."""
    registry = mcp_manifest.ManifestRegistry(MANIFESTS)
    assert registry.errors == {}
    assert set(registry.servers()) == {p.stem for p in MANIFESTS.glob("*.json")}


def test_the_tagged_servers_tag_every_tool():
    registry = mcp_manifest.ManifestRegistry(MANIFESTS)
    for server in TAGGED:
        untagged = [t.name for t in registry.get(server).tools if not t.tags]
        assert untagged == [], f"{server}: {untagged} would inherit the server's whole tag list"


def test_no_per_tool_cost_contradicts_its_server_unreviewed():
    """Only reviewed per-tool costs are declared (ghidra's: fast reads, 240 s walkers medium; the
    in-process builtin and retrace). Every other server's per-tool "medium" was a default nobody
    chose, and honoured it would have taken `slow` off reach's 900 s CFG build."""
    for path in sorted(MANIFESTS.glob("*.json")):
        manifest = json.loads(path.read_text(encoding="utf-8"))
        if manifest["server"] in ("ghidra", "builtin", "retrace"):
            continue
        declared = [t["name"] for t in manifest["tools"] if "cost" in t]
        assert declared == [], f"{path.name}: {declared}"


# --------------------------------------------------------------------------- the host merge
def test_declared_tags_and_cost_replace_the_servers_and_the_hint_stays_the_servers():
    meta = tool_meta("ghidra", "find_dangerous_imports", SHIPPED["ghidra"])
    info = ToolInfo("ghidra", "find_dangerous_imports", "", {}, server_meta=meta)
    assert info.tags[:2] == ["imports", "sink"]
    assert info.cost == "fast"                                   # ghidra's reviewed value
    assert info.server_tags == SHIPPED["ghidra"]["tags"]         # what kind of server it is
    assert info.risk_class == SHIPPED["ghidra"]["risk_class"]    # the catalogue hint, unchanged
    # list_functions no longer carries "imports" just because its server does.
    lf = ToolInfo("ghidra", "list_functions", "", {},
                  server_meta=tool_meta("ghidra", "list_functions", SHIPPED["ghidra"]))
    assert "imports" not in lf.tags


def test_an_undeclared_tag_or_cost_falls_back_to_the_server():
    # reach declares no per-tool tags or cost: its tools keep the server's (`slow` included).
    info = ToolInfo("reach", "build_cfg", "", {},
                    server_meta=tool_meta("reach", "build_cfg", SHIPPED["reach"]))
    assert (info.tags, info.cost) == (SHIPPED["reach"]["tags"], "slow")
    # x64dbg tags every tool but declares no cost: the server's `high`.
    x = ToolInfo("x64dbg", "MemoryRead", "", {},
                 server_meta=tool_meta("x64dbg", "MemoryRead", SHIPPED["x64dbg"]))
    assert x.cost == SHIPPED["x64dbg"]["cost"] and x.tags[0] == "memory"
    # A tool the manifest does not declare, and a server with no manifest: the server's values.
    for server, tool in (("ghidra", "not_a_tool"), ("operator_server", "anything")):
        spec = {"tags": ["mine"], "cost": "fast", "risk_class": "network"}
        info = ToolInfo(server, tool, "", {}, server_meta=tool_meta(server, tool, spec))
        assert (info.tags, info.cost, info.risk_class) == (["mine"], "fast", "network")


def test_an_unreadable_manifest_registry_declares_nothing(monkeypatch):
    def boom():
        raise RuntimeError("unreadable")
    monkeypatch.setattr(mcp_manifest, "registry", boom)
    meta = tool_meta("ghidra", "list_functions", SHIPPED["ghidra"])
    assert meta["tags"] == SHIPPED["ghidra"]["tags"] and meta["cost"] == SHIPPED["ghidra"]["cost"]


def test_operator_added_tags_are_kept_after_the_tools_own():
    """An operator's catalogue that adds a topic to a shipped server (`huge_binary`, a client's
    product name) still finds every tool by it; the shipped topics stay replaced."""
    spec = dict(SHIPPED["ghidra"], tags=list(SHIPPED["ghidra"]["tags"]) + ["clientx", "sink"])
    meta = tool_meta("ghidra", "find_dangerous_imports", spec)
    declared = mcp_manifest.registry().get("ghidra").tool("find_dangerous_imports").tags
    assert meta["tags"] == list(declared) + ["clientx"]          # `sink` is declared already
    assert meta["server_tags"] == spec["tags"]
    # The shipped entry adds nothing.
    assert tool_meta("ghidra", "find_dangerous_imports", SHIPPED["ghidra"])["tags"] == list(declared)


@pytest.mark.parametrize("operator_cost, want", [
    (None, "fast"),          # the shipped cost: the manifest's reviewed value
    ("slow", "slow"),        # a huge binary: the operator's slower cost wins on every tool
    ("high", "high"),
    ("fast", "fast"),        # an override faster than the manifest never makes a tool faster
])
def test_an_operators_slower_server_cost_wins_over_the_manifests(operator_cost, want):
    spec = dict(SHIPPED["ghidra"])
    if operator_cost:
        spec["cost"] = operator_cost
    info = ToolInfo("ghidra", "decompile_function", "", {},
                    server_meta=tool_meta("ghidra", "decompile_function", spec))
    assert info.cost == want
    # decompile_callers declares `medium`: an operator's `fast` leaves it medium.
    if operator_cost == "fast":
        assert tool_meta("ghidra", "decompile_callers", spec)["cost"] == "medium"


def test_the_live_host_builds_every_tool_through_the_merge():
    """The connection that lists a server's tools is the one place a live ToolInfo is made."""
    source = inspect.getsource(mcp_host._Connection._run)
    assert "server_meta=tool_meta(self.name, t.name, self.spec)" in source


def test_the_metadata_reports_the_server_tags_the_mode_preload_matches():
    """`agent.resolve_mode_tools` lands a fallback only on a server carrying the entry's tag (a
    decompiler entry on a decompiler server): that is the server's tag, not the tool's topic."""
    from reforge import agent

    infos = [ToolInfo("ghidra", n, "", {}, server_meta=tool_meta("ghidra", n, SHIPPED["ghidra"]))
             for n in ("list_imports", "list_strings")]

    class Host:
        tools = {i.qualified: i for i in infos}

        def catalog(self):
            return infos

    rows = {r["qualified"]: r for r in ToolRegistry(Host()).metadata_summary()}
    row = rows["ghidra__list_strings"]
    assert row["server_tags"] == SHIPPED["ghidra"]["tags"] and row["tags"] != row["server_tags"]
    assert agent._server_tags(row) == SHIPPED["ghidra"]["tags"]
    assert agent._server_tags({"tags": ["x"]}) == ["x"]          # a registry without the split


# --------------------------------------------------------------------------- the ranking
def _advertised(server: str):
    path = ROOT / SHIPPED[server]["args"][0]
    if str(path.parent) not in sys.path:
        sys.path.insert(0, str(path.parent))                     # the servers import siblings
    spec = importlib.util.spec_from_file_location(f"_retrace_tags_{server}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return asyncio.run(module.mcp.list_tools())


@pytest.fixture(scope="module")
def live_registry():
    pytest.importorskip("mcp.server.fastmcp")
    infos, skipped = [], []
    for server, entry in SHIPPED.items():
        try:
            tools = _advertised(server)
        except ImportError:                       # an optional dependency (angr, frida)
            skipped.append(server)
            continue
        for t in tools:
            infos.append(ToolInfo(server, t.name, t.description or "", dict(t.inputSchema or {}),
                                  server_meta=tool_meta(server, t.name, entry)))
    assert not {"ghidra", "x64dbg", "procmon", "tshark", "winsec", "driver"} & set(skipped)

    class Host:
        tools = {i.qualified: i for i in infos}

        def catalog(self):
            return infos

    return ToolRegistry(Host())


#: The preload queries the agent asks (`intent._INTENT_QUERIES`, and each mode entry's fallback
#: query in `intent._MODE_TOOLS`), with the tool each must rank first.
FIRST = {
    "list imports": "ghidra__list_imports",
    "list functions": "ghidra__list_functions",
    "decompile function": "ghidra__decompile_function",
    "cross references xref": "ghidra__get_xrefs_to",
    "disassemble": "ghidra__disassemble_function",
    "strings": "ghidra__list_strings",
    "string references xref": "ghidra__string_uses",
    "references to address xref": "ghidra__get_xrefs_to",
    "list strings": "ghidra__list_strings",
    "breakpoint": "x64dbg__DebugSetBreakpoint",
    "registers memory": "x64dbg__MemoryRead",      # a tie: see test_registers_memory_is_a_tie
    "call arguments": "x64dbg__ReadCallArguments",
    "read call arguments": "x64dbg__ReadCallArguments",
    "debuggee state": "x64dbg__x64dbg_state",
    "breakpoint api inspect": "x64dbg__BreakAtApiAndInspect",
    "breakpoint address inspect": "x64dbg__BreakAndInspect",
    "run continue debuggee": "x64dbg__DebugRun",
    "wait for breakpoint hit": "x64dbg__WaitForBreak",
    "procmon load xml": "procmon__procmon_load_xml",
    "procmon events": "procmon__procmon_query_events",
    "procmon behavior": "procmon__procmon_behavior_summary",
    "pcap traffic": "tshark__transport_security_audit",
    "transport security audit": "tshark__transport_security_audit",
    "cleartext tls": "tshark__transport_security_audit",
}


def test_every_preload_query_is_covered():
    asked = {q for qs in intent._INTENT_QUERIES.values() for q in qs}
    asked |= {query for entries in intent._MODE_TOOLS.values() for _exact, query, _tag in entries}
    asked.discard("step run")             # three step tools tie by design; any of them is right
    assert asked <= set(FIRST), sorted(asked - set(FIRST))


@pytest.mark.parametrize("phase", ["", "triage"])
@pytest.mark.parametrize("query, first", sorted(FIRST.items()))
def test_each_preload_query_ranks_the_intended_tool_first(live_registry, query, first, phase):
    assert live_registry.search(query, 4, phase=phase)[0] == first


def test_step_run_ranks_a_step_tool_first(live_registry):
    assert live_registry.search("step run", 4, phase="triage")[0].startswith("x64dbg__DebugStep")


def test_list_imports_preloads_the_sink_classified_import_list(live_registry):
    """The measured regression: a run starts in triage, the intent preload takes the top
    INTENT_TOOL_BUDGET (2) per query, and `list_functions` is always on anyway. The second slot
    of "list imports" must be `find_dangerous_imports`, not `list_functions` again."""
    budget = config.INTENT_TOOL_BUDGET
    assert budget == 2
    top = live_registry.search("list imports", budget, phase="triage")
    assert top == ["ghidra__list_imports", "ghidra__find_dangerous_imports"]
    # Intent queries whose second slot used to go to an always-on tool on the server's tags
    # alone, searched as the agent searches them (a static intent limited to reads of the file).
    # ("disassemble" has no second static tool to offer: its slot on an always-on tool adds
    # nothing and costs nothing. "list strings" is only a mode entry's fallback.)
    for query, key in (("list imports", intent.STATIC_RE), ("strings", intent.STRINGS_TRIAGE),
                       ("debuggee state", intent.DYNAMIC_ANALYSIS)):
        assert query in intent._INTENT_QUERIES[key]
        hits = live_registry.search(query, budget, phase="triage",
                                    risk_classes=intent.risk_classes_for(key))
        wasted = [q for q in hits
                  if ALWAYS_ON_RE.match(q.partition("__")[2]) and q.partition("__")[2]
                  not in query.replace(" ", "_")]
        assert wasted == [], (query, wasted)


@pytest.mark.parametrize("phase", sorted(_PHASE_HINTS))
def test_no_preload_query_returns_a_tool_on_the_phase_boost_alone(live_registry, phase):
    """Every tool a preload query returns, in any phase, matches one of the query's words in its
    name, tags or description (tests/test_tool_search_admission.py): the phase boost reorders,
    it does not fill a small model's capped list with the phase's tools. A function word ("to")
    admits nothing, so it does not count here either. Words match whole and in their singular
    form ("functions" matches a description saying "function"), so the check allows that too."""
    by_name = {i.qualified: i for i in live_registry.host.catalog()}
    for query in sorted(set(FIRST) | {"step run"}):
        words = [w for w in query.split() if w not in _FUNCTION_WORDS]
        assert words, query
        forms = {w for word in words for w in (word, word[:-1] if word.endswith("s") else word)}
        for q in live_registry.search(query, 20, phase=phase):
            i = by_name[q]
            text = " ".join([i.name, " ".join(i.tags), i.description]).lower()
            assert any(w in text for w in forms), (phase, query, q)


@pytest.mark.parametrize("phase", ["", "triage", "exploitability"])
@pytest.mark.parametrize("query, first", [
    ("xrefs to", "ghidra__get_xrefs_to"),
    ("xrefs from", "ghidra__get_xrefs_from"),
    ("step over", "x64dbg__DebugStepOver"),
    ("step out", "x64dbg__DebugStepOut"),
    ("step in", "x64dbg__DebugStepIn"),
    ("paths to sink", "reach__paths_to_sink"),
])
def test_a_function_word_that_is_a_name_segment_still_tells_siblings_apart(live_registry, query,
                                                                            first, phase):
    """A function word admits no tool, but as a whole segment of a tool's name ("to" in
    `get_xrefs_to`, "over" in `DebugStepOver`) it adds the name weight: the sibling it names
    ranks first. Never as a substring: "in" is inside "BreakAndInspect" and adds nothing there."""
    hits = live_registry.search(query, 2, phase=phase)
    assert hits[0] == first, hits
    if query == "paths to sink" and phase != "exploitability":
        # In exploitability the phase boost puts frida's trace_sinks (a "sink" match) second,
        # as it does on main: a boost may reorder matching tools.
        assert hits == ["reach__paths_to_sink", "reach__paths_to_address"]
    if query == "xrefs to":
        assert hits == ["ghidra__get_xrefs_to", "ghidra__get_xrefs_from"]


@pytest.mark.parametrize("server, expect", [
    ("tshark", ["tshark__transport_security_audit"]),
    ("winsec", ["winsec__acl_audit", "winsec__install_dir_audit", "winsec__service_audit",
                "winsec__dll_hijack_candidates", "winsec__signature_check",
                "winsec__full_deployment_audit"]),
])
def test_the_parse_artifact_follow_up_loads_the_servers_own_tools(live_registry, server, expect):
    """After parse_artifact hands a server a file, its tools are loaded. Searched by the server's
    name alone, "winsec" matched a procmon tool and "tshark" nothing; now the search stays inside
    the server and, with no keyword hit, falls back to the server's own tools, bounded."""
    from reforge import agent
    assert live_registry.search(server, 6, server=server, phase="") == []
    assert agent.follow_up_tools(live_registry, server) == expect
    assert agent.follow_up_tools(live_registry, server, limit=1) == expect[:1]


def test_the_procmon_follow_up_still_comes_from_its_name_match(live_registry):
    from reforge import agent
    hits = agent.follow_up_tools(live_registry, "procmon")
    assert len(hits) == 6 and all(q.startswith("procmon__") for q in hits)
    assert "procmon__procmon_load_xml" in hits


@pytest.mark.parametrize("query, first", [
    ("deployment audit", "winsec__full_deployment_audit"),
    ("service privesc", "winsec__service_audit"),
    ("ioctl", "driver__list_ioctls"),
    ("driver attack surface", "driver__driver_attack_surface"),
    ("crash triage", "fuzz__triage_crash"),
    ("decompile callers sink", "ghidra__decompile_callers"),
])
def test_vulnerability_path_queries_rank_the_vulnerability_tool_first(live_registry, query, first):
    assert live_registry.search(query, 4, phase="")[0] == first


@pytest.mark.parametrize("phase", ["vuln_hunting", "", "triage", "exploitability"])
def test_race_condition_finds_the_toctou_view(live_registry, phase):
    """"race condition" is how an analyst names CWE-367; the tool's name says "toctou" and its
    description "time-of-check/time-of-use", so before its own tags the query found only
    `GetBreakpointList` (whose description says "breakCondition"). Its tag "race" ranks it
    first wherever no phase boost applies; in exploitability the "breakpoint" hint lifts
    GetBreakpointList over it, and it stays in the top two."""
    hits = live_registry.search("race condition", 2, phase=phase)
    assert "procmon__procmon_toctou_candidates" in hits, hits
    if phase != "exploitability":
        assert hits[0] == "procmon__procmon_toctou_candidates"
    assert live_registry.search("toctou", 1, phase=phase) == ["procmon__procmon_toctou_candidates"]
    assert live_registry.search("race", 1, phase=phase) == ["procmon__procmon_toctou_candidates"]


def test_the_toctou_view_keeps_its_servers_relevant_topics():
    """Per-tool tags replace the server's for that tool (`tool_meta`): the procmon topics that
    describe it are repeated, the ones that do not (dll_hijack, registry) are dropped, and the
    other procmon tools keep the server's list. "race", not "race_condition": a tag's words
    match one by one, and "condition" alone ("breakpoint condition") is no TOCTOU query. No
    "cwe" either: under the brief preload's floor a tag hit alone admits a tool, and every brief
    that names a CWE would preload this one (below)."""
    meta = tool_meta("procmon", "procmon_toctou_candidates", SHIPPED["procmon"])
    assert {"toctou", "privesc", "filesystem"} <= set(meta["tags"]) <= (
        set(SHIPPED["procmon"]["tags"]) | {"race", "symlink"})
    assert "dll_hijack" not in meta["tags"] and "condition" not in " ".join(meta["tags"])
    assert "cwe" not in meta["tags"]
    assert meta["server_tags"] == SHIPPED["procmon"]["tags"]
    other = tool_meta("procmon", "procmon_query_events", SHIPPED["procmon"])
    assert other["tags"] == SHIPPED["procmon"]["tags"]


ARTIFACTS = {"name": "artifacts", "servers": ["procmon", "tshark"]}


def _shipped_tags():
    """{tag: [where]} of every tag the product ships: each manifest's per-tool tags and each
    catalogue entry's server tags."""
    found = {}
    for path in sorted(MANIFESTS.glob("*.json")):
        manifest = json.loads(path.read_text(encoding="utf-8"))
        for tool in manifest["tools"]:
            for tag in tool.get("tags") or ():
                found.setdefault(tag, []).append(f"{manifest['server']}.{tool['name']}")
    for server, entry in SHIPPED.items():
        for tag in entry.get("tags") or ():
            found.setdefault(tag, []).append(server)
    return found


#: Words a lead's brief uses whatever the task: a stage or mode of the work, the classification
#: every finding gets, a verb of any request. A shipped tag that is one of them must be generic.
WORK_WORDS = {"cwe", "triage", "exploitability", "exploit", "runtime", "dynamic", "static",
              "find", "search", "locate", "identify", "show", "assess", "review", "evidence",
              "vulnerability", "vuln", "bug", "security", "finding", "issue", "weakness"}


def test_every_shipped_tag_that_any_brief_may_say_is_generic():
    """The census behind GENERIC_TAGS: of every tag the manifests and the catalogue ship, the
    ones that are words any brief may use (WORK_WORDS) are generic, so they never carry a brief
    over the floor alone. Every GENERIC_TAGS entry is a tag something ships, and none is a word
    the brief's query drops anyway (BOILERPLATE_WORDS, function words)."""
    from reforge.tool_registry import BOILERPLATE_WORDS, GENERIC_TAGS
    tags = _shipped_tags()
    work = {t for t in tags if t in WORK_WORDS}
    assert work <= GENERIC_TAGS, sorted(work - GENERIC_TAGS)
    assert GENERIC_TAGS <= set(tags), sorted(GENERIC_TAGS - set(tags))
    assert not GENERIC_TAGS & (BOILERPLATE_WORDS | _FUNCTION_WORDS)


@pytest.mark.parametrize("brief, role, gone", [
    ("Classify the crash and give its CWE.", {"name": "reconstruct", "servers": ["ghidra"]},
     "ghidra__find_dangerous_imports"),
    ("Triage the crashes and map each to a CWE.", {"name": "reconstruct", "servers": ["ghidra"]},
     "ghidra__find_dangerous_imports"),
    ("Rate each sink by its CWE.", {"name": "fuzz", "servers": ["fuzz"]}, "fuzz__triage_crash"),
    ("Classify the crash and give its CWE.", {"name": "surface", "servers": ["attack_surface"]},
     "attack_surface__find_sink_imports"),
    ("Find race conditions in the installer temp files.",
     {"name": "reconstruct", "servers": ["ghidra"]}, "ghidra__search_functions_by_name"),
    ("Confirm at runtime the strcpy in handle_job.", {"name": "dynamic", "servers": ["x64dbg"]},
     "x64dbg__DisasmGetInstructionRange"),
])
def test_a_generic_tag_alone_does_not_carry_a_brief_over_the_floor(live_registry, brief, role,
                                                                  gone):
    """The brief names a CWE, a stage ("triage", "at runtime") or a request verb ("Find"); the
    tool's only match is that generic tag (`cwe`, `triage`, `runtime`, `find`), which does not
    count toward BRIEF_MIN_SCORE. The tag still ranks a model's own search."""
    from reforge import team
    from reforge.tool_registry import GENERIC_TAGS
    allowed = set(live_registry.all_qualified())
    assert gone not in team.brief_tools(live_registry, brief, role, allowed)
    generic = set(live_registry._info[gone].tags) & GENERIC_TAGS
    assert generic and any(live_registry._words[gone].in_tags(t)
                           for t in team.brief_query(brief).split())
    assert gone in live_registry.search(team.brief_query(brief), 20, server=role["servers"][0])


@pytest.mark.parametrize("phase", ["", "vuln_hunting"])
def test_the_decompiler_names_the_decompile_tools(live_registry, phase):
    """"decompiler" is the agent noun of `decompile` (`_Words.AGENT_NOUN_MIN`): it names
    decompile_function, which used to rank below the write tool `set_decompiler_comment` and
    out of the top eight in vuln_hunting."""
    hits = live_registry.search("use the decompiler on main", 8, phase=phase)
    assert "ghidra__decompile_function" in hits, hits
    if "ghidra__set_decompiler_comment" in hits:
        assert hits.index("ghidra__decompile_function") < hits.index(
            "ghidra__set_decompiler_comment"), hits
    w = live_registry._words["ghidra__decompile_function"]
    assert w.in_name("decompiler") and not w.in_name("decompilers_")
    # Short words stay apart: "caller" is not "call", "user" not "use".
    assert not live_registry._words["x64dbg__GetCallStack"].in_name("caller")
    assert not live_registry._words["ghidra__string_uses"].in_name("user")


def test_reading_a_function_in_the_decompiler_preloads_decompile_function(live_registry):
    from reforge import team
    role = {"name": "reconstruct", "servers": ["ghidra"]}
    tools = team.brief_tools(live_registry, "Read handle_job in the decompiler.", role,
                             set(live_registry.all_qualified()))
    assert "ghidra__decompile_function" in tools, tools


def test_the_cwe_tag_still_ranks_a_models_own_search(live_registry):
    hits = live_registry.search("cwe", 4, phase="")
    assert {"ghidra__find_dangerous_imports", "fuzz__triage_crash"} <= set(hits), hits
    # A brief that names the tool's topic as well as the CWE still preloads it.
    from reforge import team
    role = {"name": "reconstruct", "servers": ["ghidra"]}
    assert "ghidra__find_dangerous_imports" in team.brief_tools(
        live_registry, "Map each dangerous import to its CWE.", role,
        set(live_registry.all_qualified()))


def test_a_brief_that_names_a_cwe_does_not_preload_the_toctou_view(live_registry):
    """With "cwe" among its tags, "Rate each sink by its CWE" left procmon_toctou_candidates as
    the artifacts role's only preload."""
    from reforge import team
    allowed = set(live_registry.all_qualified())
    assert team.brief_tools(live_registry, "Rate each sink by its CWE.", ARTIFACTS,
                            allowed) == []
    tools = team.brief_tools(live_registry, "Find race conditions in the installer temp files.",
                             ARTIFACTS, allowed)
    assert "procmon__procmon_toctou_candidates" in tools


DEBUGGER_PAUSE_BRIEF = ("Confirm at runtime the strcpy in handle_job: break on msvcrt!strcpy "
                        "while a job with a 200-character label is sent to the pipe, and read "
                        "the source length.")


def test_a_job_label_preloads_no_data_listing(live_registry):
    """debugger-pause on the live catalogue: "label" (the job's) gave ghidra's
    `list_data_items` a slot through its `labels` tag. A label in a brief is data the brief
    talks about, as `_BRIEF_ASKS_WRITE` already treats it."""
    from reforge import team
    assert "label" not in team.brief_query(DEBUGGER_PAUSE_BRIEF).split()
    role = {"name": "dynamic", "servers": ["x64dbg", "ghidra"], "mode": "dynamic"}
    tools = team.brief_tools(live_registry, DEBUGGER_PAUSE_BRIEF, role,
                             set(live_registry.all_qualified()))
    assert "ghidra__list_data_items" not in tools
    assert "x64dbg__BreakAndInspect" in tools


#: `roles/dynamic.md`'s servers.
DYNAMIC_ROLE = {"name": "dynamic", "servers": ["x64dbg", "frida", "fuzz", "ghidra"]}


@pytest.mark.parametrize("brief", ["Confirm at runtime the strcpy in handle_job.",
                                   DEBUGGER_PAUSE_BRIEF])
def test_a_runtime_confirmation_brief_preloads_trace_sinks(live_registry, brief):
    """`roles/dynamic.md` prescribes frida's trace_sinks to confirm what reaches a sink at
    runtime. Its tools had no tags of their own, so they took frida's server tags, whose
    "runtime" is generic: the brief lost them. Their own compound tag `runtime_confirmation` is
    a topic, so "at runtime" counts there, while x64dbg's bare `runtime` tag still does not."""
    from reforge import team
    tools = team.brief_tools(live_registry, brief, DYNAMIC_ROLE,
                             set(live_registry.all_qualified()))
    assert "frida__trace_sinks" in tools, tools
    assert "x64dbg__DisasmGetInstructionRange" not in tools


def test_frida_tools_carry_their_own_topics():
    meta = tool_meta("frida", "trace_sinks", SHIPPED["frida"])
    assert {"sink", "arguments", "hook", "runtime_confirmation"} <= set(meta["tags"])
    assert not {"runtime", "dynamic"} & set(meta["tags"])
    assert meta["server_tags"] == SHIPPED["frida"]["tags"]


@pytest.mark.parametrize("query", ["use after free", "use-after-free", "free", "uaf",
                                   "double free"])
@pytest.mark.parametrize("phase", ["", "triage", "attack_surface", "vuln_hunting"])
def test_use_after_free_finds_the_sink_classified_imports(live_registry, query, phase):
    """`find_dangerous_imports` lists the catalogue's free class (free, HeapFree: CWE-415/416)
    with the sinks; its description says "free" once, which the brief preload's floor does not
    count. Its tags `use_after_free` and `uaf` find it. In vuln_hunting the phase hints
    ("string_uses", "get_function", "xref") used to lift string_uses and get_function_xrefs,
    which match only "use" (a name segment "uses", a description word), above it to third on
    "use after free"; "use" is request boilerplate (`BOILERPLATE_WORDS`), and a tool only it
    matches earns no phase boost. Pinned in the top two in vuln_hunting (it is first today),
    first everywhere else."""
    hits = live_registry.search(query, 3, phase=phase)
    assert "ghidra__find_dangerous_imports" in hits[:2], hits
    if phase != "vuln_hunting" or query in ("free", "uaf", "double free"):
        assert hits[0] == "ghidra__find_dangerous_imports", hits


@pytest.mark.parametrize("phase", sorted(_PHASE_HINTS))
def test_a_tool_only_boilerplate_matches_earns_no_phase_boost(live_registry, phase):
    """"use" still admits `string_uses` (the model's own search keeps every whole-word match),
    but the vuln_hunting hints that name it lift it only when another word is about it."""
    assert "ghidra__string_uses" in live_registry.search("use", 4, phase=phase)
    assert live_registry.search("use after free", 1, phase=phase) == [
        "ghidra__find_dangerous_imports"]
    assert live_registry.search("string uses", 1, phase=phase) == ["ghidra__string_uses"]


def test_the_phase_boost_still_lifts_a_tool_a_content_word_matches(live_registry):
    """The same query with and without the boost: "callers" is no boilerplate, so the
    vuln_hunting hints ("callers", "xref") still lift the tools it matches."""
    from reforge.tool_registry import BOILERPLATE_WORDS
    assert "callers" not in BOILERPLATE_WORDS and "use" in BOILERPLATE_WORDS
    plain = live_registry.search("use callers", 3, phase="")
    hunting = live_registry.search("use callers", 3, phase="vuln_hunting")
    assert hunting[0] in ("ghidra__decompile_callers", "ghidra__get_function_xrefs",
                          "ghidra__get_xrefs_to"), hunting
    assert set(plain) & set(hunting)


@pytest.mark.parametrize("brief", ["Look for a use after free on the error path of handle_job.",
                                   "Check the use-after-free in the cleanup path."])
def test_a_use_after_free_brief_preloads_the_sink_classified_imports(live_registry, brief):
    """"use" is brief boilerplate, so "use-after-free" leaves "free" alone in the query ("after"
    is a function word): the tag carries it over the floor."""
    from reforge import team
    assert "free" in team.brief_query(brief).split()
    assert "use" not in team.brief_query(brief).split()
    role = {"name": "reconstruct", "servers": ["ghidra"]}
    tools = team.brief_tools(live_registry, brief, role, set(live_registry.all_qualified()))
    assert tools[0] == "ghidra__find_dangerous_imports", tools


def test_ioctl_finds_the_input_vectors(live_registry):
    """`input_vectors` reports IOCTLs among the ways input arrives; its description says
    "IOCTLs" once, below the brief floor. The tag `ioctl` carries it; its own tags keep the
    attack_surface server's topics that describe it (not `sink` or `cwe`, find_sink_imports's)."""
    from reforge import team
    meta = tool_meta("attack_surface", "input_vectors", SHIPPED["attack_surface"])
    assert {"attack_surface", "input", "source", "entry_point", "ioctl"} <= set(meta["tags"])
    assert not {"sink", "cwe"} & set(meta["tags"])
    for phase in ("", "attack_surface", "triage"):
        assert live_registry.search("ioctl", 1, server="attack_surface", phase=phase) == [
            "attack_surface__input_vectors"]
        assert "attack_surface__input_vectors" in live_registry.search("ioctl", 3, phase=phase)
    role = {"name": "reconstruct", "servers": ["attack_surface"]}
    tools = team.brief_tools(live_registry, "Enumerate the IOCTL handlers and their input "
                             "buffers.", role, set(live_registry.all_qualified()))
    assert tools[0] == "attack_surface__input_vectors", tools


@pytest.mark.parametrize("phase", ["", "triage", "exploitability"])
def test_registers_memory_is_a_tie(live_registry, phase):
    """The "registers memory" pin (FIRST) rests on the last tie-break, the name. `MemoryRead`
    and `RegisterGet` each match one query word in name, tags and description (7), and each
    name has two segments, one of them named (coverage 1/2); `GetRegisterDump` names one of
    three. The exploitability hints ("memory", "registers", "inspect") add 4 to all three.
    No principled change splits them: no tool reads both, a name hit on two query words does not
    occur here, and a tag of the other word on either tool would be false (x64dbg's manifest is
    not this change's to edit either). What the dynamic intent's preload needs is its two slots
    (INTENT_TOOL_BUDGET) holding one memory reader and one register reader, which the tie gives
    whichever comes first; this test fails if the scores stop tying, so the pin is looked at
    again rather than silently kept by the alphabet."""
    words = ["registers", "memory"]

    def keyword(q):
        w = live_registry._words[q]
        return sum((4 if w.in_name(t) else 0) + (2 if w.in_tags(t) else 0)
                   + (1 if w.in_description(t) else 0) for t in words)

    mem, reg = "x64dbg__MemoryRead", "x64dbg__RegisterGet"
    assert keyword(mem) == keyword(reg) == 7
    assert live_registry._words[mem].coverage(words) == live_registry._words[reg].coverage(words)
    assert live_registry.search("registers memory", config.INTENT_TOOL_BUDGET,
                                phase=phase) == [mem, reg]


def test_describe_shows_the_tools_own_topics(live_registry):
    line = live_registry.describe(["ghidra__find_dangerous_imports"])
    assert "[safe_read/fast] [imports, sink, dangerous_api, cwe]" in line


# --------------------------------------------------------------------------- static intents
STATIC_INTENTS = (intent.STATIC_RE, intent.STRINGS_TRIAGE)


@pytest.mark.parametrize("phase", ["", "triage"])
def test_a_static_intent_never_preloads_a_debugger_tool(live_registry, phase):
    """The intent preload's top INTENT_TOOL_BUDGET per query, limited as the agent limits it
    (`intent.risk_classes_for`): no x64dbg tool in a static intent, whatever its name or
    description matches ("disassemble" is in `DisasmGetInstructionRange`'s), and the strings
    preload keeps `string_uses`."""
    budget = config.INTENT_TOOL_BUDGET
    loaded = {}
    for key in STATIC_INTENTS:
        risks = intent.risk_classes_for(key)
        assert risks == ("safe_read",)
        loaded[key] = [q for query in intent._INTENT_QUERIES[key]
                       for q in live_registry.search(query, budget, risk_classes=risks,
                                                     phase=phase)]
        debugger = [q for q in loaded[key] if q.startswith("x64dbg__")]
        assert debugger == [], (key, debugger)
    assert "ghidra__string_uses" in loaded[intent.STRINGS_TRIAGE]
    assert "ghidra__find_dangerous_imports" in loaded[intent.STATIC_RE]
    # Without the limit, a debugger tool takes the second "disassemble" slot (its description
    # says "disassemble").
    assert "disassemble" in intent._INTENT_QUERIES[intent.STATIC_RE]
    assert "x64dbg__DisasmGetInstructionRange" in live_registry.search("disassemble", budget,
                                                                        phase=phase)
    # "strings" no longer names `ReadStringSmart`: it is inside "readstringsmart" as letters,
    # not a segment of the name (string, smart) nor the start of one.
    assert "x64dbg__ReadStringSmart" not in live_registry.search("strings", budget, phase=phase)
    # A dynamic intent is not limited.
    assert intent.risk_classes_for(intent.DYNAMIC_ANALYSIS) is None


@pytest.mark.parametrize("text, expect", [
    ("show me the hardcoded strings", "ghidra__string_uses"),
    ("disassemble the parser and decompile its callers", "ghidra__find_dangerous_imports"),
])
def test_the_agent_preload_of_a_static_intent_holds_no_debugger_tool(live_registry, monkeypatch,
                                                                     text, expect):
    """End to end through `agent.run_turn`: typed text with a static intent, an auto run (the
    static mode set), a cloud model (no cap): the only x64dbg tools loaded are the always-on
    ones, and the intended static tool is loaded."""
    from reforge import agent
    from reforge.llm import TurnResult
    from reforge.session import Session

    class Model:
        available = True

        async def run(self, system, history, tools, on_delta):
            return TurnResult("Done.", [], "end", {})

    async def no_static(session):
        return None

    monkeypatch.setattr(config, "LLM_PROVIDER", "anthropic")
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    monkeypatch.setattr(config, "MAX_AGENT_STEPS", 2)
    monkeypatch.setattr(agent, "_ensure_static", no_static)
    monkeypatch.setattr(agent, "get_llm", lambda route=None: Model())
    s = Session(name="t")
    s.mode = "auto"
    asyncio.run(agent.run_turn(s, host=live_registry.host, registry=live_registry,
                               user_text=text))
    always_on = set(live_registry.always_on())
    debugger = sorted(q for q in s.loaded_tools if q.startswith("x64dbg__") and q not in always_on)
    assert debugger == []
    assert expect in s.loaded_tools
