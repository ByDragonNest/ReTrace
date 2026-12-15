"""Hybrid tool retrieval (Phase 2.1).

Three layers, in decreasing precision:
  1. Exact match on qualified name or sanitized name.
  2. Keyword search: terms scored on name (×4), tags (×2), description (×1).
  3. Structural filters: risk_class whitelist, phase-aware tag boost, cost penalty.

Only layer 2 admits a tool: the phase boost and the cost penalty reorder the tools that match at
least one of the query's words, they never add one that matches none. A boost on its own used to
admit tools: a dynamic role resumed with "The operator has acted. Continue." in the
classification phase got ghidra's string tools, whose names hold that phase's hint "strings".
Each such tool is a slot of a small local model's capped tool list and tokens in every
search_tools reply. A function word ("the", "is", "on") admits nothing: matched as a substring
it was a boost of its own (+4 for "is" in every `list_*` name, "on" in every "function"). It still
tells sibling tools apart when it is a whole segment of the tool's name: "to" in `get_xrefs_to`,
"over" in `DebugStepOver` add the name weight (+4) to a tool another query word admitted, never
as a substring and never from the description or tags. A query with no other word (empty, or
"what is the") returns nothing; search_tools then says that no tool matched and offers the
phase's tools under that label (`search_by_phase`, whose query is the phase's hints).

Tags and cost flow from mcp.servers.json and the manifests -> `mcp_host.tool_meta` -> ToolInfo ->
here: a tool's own manifest `tags` and `cost` where declared, its server's otherwise. Per-tool
tags matter for ranking: with the server's whole topic list on every tool, a tag hit (x2) cannot
tell `list_functions` from `find_dangerous_imports`. The risk class does NOT: the catalogue's
`risk_class` is one hint for a whole server, and filtering or listing on it told the model that
`x64dbg__MemoryWrite` or `sbom__cve_lookup` was whatever the server's hint said. The filter and
the listing use the class the gateway enforces (`policy.resolve_risk`: the manifest, raised by
the name heuristic), and a tool the gateway refuses is not offered at all.

Layer 2 matches query words to whole words, never to substrings. A word matches a tool's name
when it, in any of its forms (`word_forms`: a plural, `-ed` or `-ing` ending), is one of the
name's segments (`name_segments`: `_`, `.`, `-` and camelCase), one of its `_`-parts or the
whole name; or when it begins the whole name (four characters or more: "get_function" ->
`get_function_xrefs`) or a segment (six or more: "decompil" -> `decompile_function`). A tag
matches as a whole tag or a whole word of one ("hijack" in `dll_hijack`), a description as a
whole word, both in any form, never by prefix. The phase hints match the same way. As
substrings, "name" admitted ghidra's `rename_function` (a write tool) on a brief about "a long
name field", "run" every description saying "truncated", "strings" the debugger's
`ReadStringSmart`. Equal scores go to the tool whose name the query names the most completely
(`_Words.coverage`), then by name.

Phase-aware ranking uses the workflow module: recommended tools for the current phase get a score
bonus so the agent naturally picks the right tools at the right time without being told explicitly.
The bonus goes only to a tool a query word other than request boilerplate (`BOILERPLATE_WORDS`:
"use", "check", "confirm") matches, and to a write_or_patch tool only when the query asks for
writing (`WRITE_QUERY`: "rename", "comment", "patch", "set", "write", ...): "decompiler main" is
a read, and the "decompile" hint no longer lifts `set_decompiler_comment` there. A tag that
names the kind of work rather than a tool's topic (`GENERIC_TAGS`: "cwe", "runtime", "find")
ranks, but does not count toward `min_score`, the brief preload's floor; nor does a request verb
(`GENERIC_VERBS`: "find", "search") in a tool's name or description.
"""
import logging
import re
import unicodedata
from collections.abc import Sequence

from . import policy
from .mcp_host import MCPHost

log = logging.getLogger("reforge")

_NAME_RE = re.compile(r"[^a-zA-Z0-9_-]")
#: What a server-reported tool (or server) name may be. Names reach the model verbatim, outside any
#: untrusted-data frame (search_tools replies, the tool list), so a name carrying a newline and a
#: forged "[END UNTRUSTED DATA]" or "SYSTEM:" line must never get into the catalogue.
VALID_TOOL_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


def clean_description(text: str) -> str:
    """A server-written description on one line: control and format characters (newlines,
    carriage returns, bidi overrides, zero-width marks) become spaces; runs of space collapse."""
    out = []
    for ch in str(text or ""):
        out.append(" " if unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp") else ch)
    return re.sub(r"\s+", " ", "".join(out)).strip()

#: The debugger's one "is the debuggee alive, running or paused" tool (`servers/x64dbg.py`
#: `x64dbg_state`, a read in the x64dbg manifest). `wait_for_reload` asks it before trusting a
#: model's "the process has terminated" (W2-12). The agent finds the tool through this name only
#: (`state_tool_in`), and tests/test_pause_resume.py pins it, and every other tool name the agent
#: loop relies on, against the shipped manifests: a rename fails a test instead of silently
#: turning the check off, which is what happened to the IsDebugging probe.
DEBUGGER_STATE_TOOL = "x64dbg_state"
#: The same server's "wait until the process exits" tool. It answers in the state tool's own
#: fields (`state`, `is_alive`; `no_debuggee` or `terminated` only when the process is gone,
#: `terminated_confirmed` from servers before batch 21), so the model's call of either one counts
#: as a reading of the debuggee (`agent.probe_debuggee`). Both are safe_read since batch 21.
DEBUGGER_EXIT_WAIT_TOOL = "x64dbg_wait_for_exit"
#: The server that ships the state tool. Another server's tool of that name counts only when its
#: manifest declares it as a read (W2-12 S-L2): a name alone is any server's to claim.
DEBUGGER_SERVER = "x64dbg"

#: Loaded on every run when their server is up. Registered tools only (W2-12): the earlier list
#: named six tools no shipped server registers. The debugger state tool is not one of them: an
#: always-on tool does not count as "the model loaded a debugger tool", which is what brings
#: wait_for_reload to a local model in auto mode (`agent._debugger_loaded`).
ALWAYS_ON_RE = re.compile(
    r"^(getmemorymap|getmodulelist|list_functions|list_imports)$", re.I)


def _declared_read(server: str, tool: str) -> bool:
    """`server`'s manifest declares `tool` as a read."""
    from . import mcp_manifest
    try:
        manifest = mcp_manifest.registry().get(server)
        declared = manifest.tool(tool) if manifest is not None else None
    except Exception:  # noqa: BLE001 - an unreadable manifest declares nothing
        return False
    return declared is not None and \
        mcp_manifest.normalise_class(declared.risk_class) in ("safe_read", "sensitive_read")


def state_tool_in(qualified_names) -> str | None:
    """The qualified name of the debugger state tool among `qualified_names`, or None: the x64dbg
    server's own, else a tool of that name whose server's manifest declares it as a read."""
    names = sorted(str(q) for q in (qualified_names or ()))
    hits = [q for q in names if q.partition("__")[2] == DEBUGGER_STATE_TOOL]
    own = f"{DEBUGGER_SERVER}__{DEBUGGER_STATE_TOOL}"
    if own in hits:
        return own
    for q in hits:
        if _declared_read(q.partition("__")[0], DEBUGGER_STATE_TOOL):
            return q
    return None


def debugger_reading_tools(state_tool: str | None) -> tuple:
    """The calls whose answer is a reading of the debuggee: the state tool and its server's
    exit-wait tool."""
    if not state_tool:
        return ()
    server = state_tool.partition("__")[0]
    return (state_tool, f"{server}__{DEBUGGER_EXIT_WAIT_TOOL}")


_PHASE_HINTS = {
    "triage":         ["list_imports","list_functions","get_metadata","get_loaded_file_summary","list_sections"],
    "classification": ["component","sbom","entropy","strings","classify"],
    "imports":        ["list_imports","find_dangerous_imports","get_metadata","import"],
    "attack_surface": ["find_dangerous_imports","sink","attack","decompile","xref"],
    "vuln_hunting":   ["decompile","xref","callers","string_uses","disassemble","get_function","strings"],
    "exploitability": ["breakpoint","inspect","readmem","stack","registers","step","run","args","memory"],
    "reporting":      [],
    "validation":     ["decompile","callers","inspect","xref"],
}


#: Function words: they admit no tool and count only as a whole name segment (module docstring);
#: words of one character are no term at all. No verb here: "list", "find", "get", "read", "show"
#: and "run" are in tool names.
_FUNCTION_WORDS = frozenset("""
    about after again all also am an and any are as at be been before being both but by can
    could did do does each few for from had has have he her his how if in into is it its just
    may me might more most must my no not of off on only onto or other our out over own per
    please same she should so some such than that the their them then there these they this
    those to under until up us very via was we were what when where whether which while who
    why will with would you your
""".split())


#: Words of a request that say what to do with the result, not what to look at: no tool and no
#: bug class is named by them ("use", "check", "confirm", "report", "target"). The role's brief
#: preload drops them from its query (`team.brief_query`, whose `_BRIEF_BOILERPLATE` this is). In
#: a search they still admit a tool, but a tool only they match earns no phase boost
#: (`ToolRegistry.search`): "use after free" in vuln_hunting put `string_uses` ("uses") and
#: `get_function_xrefs` (a description saying "use") above `find_dangerous_imports`, which the
#: query is about, because the phase's hints name them. The words of a resume ("The operator has
#: acted. Continue.", `team.RESUME_HEAD`) are among them: a resumed role's preload is the state
#: tool, and "continue" would match a debugger's "continue execution" and preload a run tool
#: nobody asked for. Not "resume": "resume the debuggee" asks for one. "label" too: a job label
#: or a field label is the data a brief talks about, and as a query word it gave ghidra's
#: `list_data_items` (tag `labels`) a slot in debugger-pause ("a job with a 200-character label").
BOILERPLATE_WORDS = frozenset("""
    able analyse analysis analyst analyze binary check confirm confirmed decide determine each
    every finding findings first investigate lead look make need needs next operator please
    program record report result results role summarise summary summarize sure target task
    then use using verify want
    acted continue continued continues continuing proceed label labels
""".split())

#: Tags that name the kind of work, its stage or a classification every finding has, or a verb
#: of any request, not what a tool reads or finds: words a brief uses whatever the task ("find",
#: "search for", "give its CWE", "confirm at runtime", "triage the crashes", "assess the
#: exploitability", "the static evidence"). A hit on one still ranks (x2) in a search, but it
#: does not count toward a search's `min_score`, the floor the role's brief preload asks for
#: (`team.BRIEF_MIN_SCORE`): with "cwe" among `find_dangerous_imports`'s tags, every brief naming
#: a CWE preloaded it on that tag alone, as it did `procmon_toctou_candidates` before that tag was
#: dropped there, and every brief starting "Find ..." preloaded `search_functions_by_name` (tag
#: "find"). The tags stay: they are true, and a model's own "cwe" or "find function" search still
#: ranks by them. No BOILERPLATE_WORDS here ("confirm" is a tag too): the brief's query drops
#: those before it searches. `tests/test_tool_tags.py` checks the shipped tags against this list.
#: A compound tag is a topic, and its own words count (`_Words.specific_words`), except the
#: request verbs among them (GENERIC_VERBS): winsec's `search_order` (the DLL search order)
#: carried every "Search for ..." brief over the floor through "search". The whole compound
#: still counts. A classifier word in a compound ("runtime", "dynamic", "static") is the
#: compound's topic and keeps counting: frida's `runtime_confirmation` carries "Confirm at
#: runtime the strcpy..." (through "runtime"; the brief's "confirm" is boilerplate) and "Needs
#: dynamic confirmation of ..." (through "confirmation", the phrase prompts/static_analysis.md
#: tells the model to write) to trace_sinks, which `roles/dynamic.md` prescribes for both.
GENERIC_TAGS = frozenset({"cwe", "triage", "exploitability", "runtime", "dynamic", "static",
                          "find", "search"})
#: The GENERIC_TAGS that are verbs of a request ("Find ...", "Search for ..."): a brief says them
#: whatever it asks, so inside a compound tag they name nothing. The other generic tags classify
#: the work (its stage, its mode), which a compound can be about.
GENERIC_VERBS = frozenset({"find", "search"})
#: Outside tags too, a query word that is a GENERIC_VERBS word in any form ("find", "finds",
#: "searching") counts nothing toward a search's `min_score` (the brief floor), unless it is the
#: tool's whole name: as a name segment ("find" of `find_dangerous_imports`, `find_sink_imports`,
#: `PatternFindMem`, `find_device_names`; "search" of `search_functions_by_name`) it names the
#: request, not the tool's topic, as it does inside a compound tag, and so it does as a word of a
#: description ("Find ..." opens many). "Find the code that parses the license file." preloaded
#: `find_dangerous_imports`, `find_sink_imports` and four more `find_*` tools on "find" alone,
#: and `decompile_callers` on "find" and "code" in its description. The word still ranks (name
#: x4, description x1): a model's own "find dangerous imports" or "find" search is unchanged.
#: "find" stays off the function words on purpose, for that ranking. Accepted trade-off: "Search
#: for the IOCTL dispatch routine and check the input buffer length." no longer preloads
#: `search_functions_by_name` (it matched on "search" alone); a brief that names what it looks
#: for ("Search for the function that ...") still does. The source-to-sink tools a "Find where X
#: reaches Y" brief needs carry their topic as a tag instead (`reach` on reach's
#: `find_input_to_sink_flow`, `command_exec` on attack_surface's `find_sink_imports`).


#: A request to write to the program database or the debuggee: ghidra's renames, comments,
#: types and prototypes, a patch. The role's brief preload keeps a write_or_patch tool its words
#: match only when the brief says one of these (`team._BRIEF_ASKS_WRITE` is this pattern). Not
#: "label" alone: a job label or a field label is what a brief about a copy talks about.
_WRITE_WORDS = (r"re-?name\w*|annotat\w*|comment\w*|re-?label\w*|re-?type\w*|patch\w*|"
                r"prototype\w*")
WRITE_REQUEST = re.compile(rf"\b(?:{_WRITE_WORDS})\b", re.I)
#: A search query that asks for writing: WRITE_REQUEST, and the verbs of any edit a model's own
#: query says ("set a breakpoint", "write memory", "add a comment", "delete the breakpoint").
#: Present tense only, past forms describe a state ("the added check", "the overwritten return
#: address"); not "change" ("a state change"), "label" (data, above) or "fill" ("fill the buffer"
#: is the input a brief sends to the target, not a write ReTrace makes). The role's brief preload
#: does not count these words as naming a write tool (`team._brief_keeps`): "Set a breakpoint"
#: named ghidra's `set_*_comment` tools through their "set" segment, "write up the root cause"
#: x64dbg's `MemoryWrite`. Without one, a write_or_patch tool earns no phase boost
#: (`ToolRegistry.search`): in vuln_hunting "decompiler main" ranked `set_decompiler_comment`
#: second, lifted by the "decompile" hint that begins its "decompiler" segment.
WRITE_QUERY = re.compile(
    rf"\b(?:{_WRITE_WORDS}|write|writes|writing|set|sets|add|adds|adding|edit|edits|editing|"
    r"modify|modifies|modifying|delete|deletes|deleting|remove|removes|removing|"
    r"overwrite|overwrites|overwriting)\b", re.I)


_NAME_SEGMENT = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def ordered_name_segments(name: str) -> list[str]:
    """`name_segments` in the name's order: `MiscParseExpression` -> [misc, parse, expression]."""
    return [m.lower() for part in re.split(r"[_.\-]+", str(name or ""))
            for m in _NAME_SEGMENT.findall(part)]


def name_segments(name: str) -> set:
    """The words of a tool name, lowercase: split on `_`, `-`, `.` and camelCase.
    `get_xrefs_to` -> {get, xrefs, to}; `DebugStepOver` -> {debug, step, over}."""
    return set(ordered_name_segments(name))


_DOUBLED = re.compile(r"([b-df-hj-km-np-rtv-y])\1$")      # a doubled consonant, not l, s or z


def word_forms(word: str) -> frozenset:
    """`word`, lowercase, and what it is with one plural, `-ed` or `-ing` ending taken off (and an
    `e` put back after `-ed`/`-ing`): two words match when their forms meet. strings/string,
    imports/import, registers/register, cookies/cookie, entries/entry, used/use,
    decompiled/decompiles/decompiling/decompile, debugging/debug. A doubled consonant is undone
    only when three letters or more remain (stepped/step, added/add, never "ad"). Agent nouns
    stay apart ("callers" is not "call"), and so do words that only share letters ("state" is not
    "stats", "import" not "important"); alias, bias and canvas are no plurals."""
    w = str(word or "").lower()
    out = {w}

    def stem(base: str) -> None:
        undone = _DOUBLED.sub(r"\1", base)
        if len(undone) < 3:
            undone = base
        out.update((undone, undone + "e"))

    if len(w) > 4 and w.endswith("ies"):
        out.update((w[:-3] + "y", w[:-1]))
    elif len(w) > 4 and w.endswith(("sses", "shes", "ches", "xes")):
        out.add(w[:-2])
    elif len(w) > 3 and w.endswith("s") and not w.endswith(("ss", "us", "is", "ias", "vas")):
        out.add(w[:-1])
    elif len(w) > 6 and w.endswith("ing"):
        stem(w[:-3])
    elif len(w) > 3 and w.endswith("ed"):
        stem(w[:-2])
    return frozenset(out)


_WORD = re.compile(r"\w+")


def _text_words(text: str) -> set:
    """The whole words of `text`, lowercase: each `\\w+` run, its `_`-parts and its camelCase
    segments (`msvcrt!strcpy` -> msvcrt, strcpy; `BreakAtApiAndInspect` -> break, at, ...)."""
    out = set()
    for word in _WORD.findall(str(text or "")):
        out.add(word.lower())
        out.update(p.lower() for p in word.split("_") if p)
        out.update(name_segments(word))
    return out


#: Words that name a name segment in a brief though they share no form with it, per segment
#: (`_Words.names_one_of`, which `team._brief_keeps` reads): "Minimise the corpus" and "Shrink
#: the crash corpus" ask for fuzz's `corpus_minimize`. Only the brief's object test reads them;
#: search ranking does not.
SEGMENT_SYNONYMS = {"minimize": frozenset({"minimise", "shrink", "reduce"})}


class _Words:
    """A tool's searchable words, computed once per catalogue (`ToolRegistry.rebuild`)."""
    __slots__ = ("segments", "ordered", "name", "name_forms", "tag_forms", "specific_tag_forms",
                 "desc_forms")

    #: A query word this long or longer also names a segment it begins ("decompil", "string");
    #: shorter ones only begin the whole name ("get_function"). At four, "name" named
    #: `list_namespaces` and "call" every `*_callers`.
    SEGMENT_PREFIX_MIN = 6
    NAME_PREFIX_MIN = 4
    #: A query word this long or longer ending in "er" also names the segment it is the agent
    #: noun of, less the "r" ("decompiler" -> `decompile`, "disassembler" -> `disassemble`): "use
    #: the decompiler on main" found only `set_decompiler_comment`, a write tool, and no
    #: decompile tool. It names the segment for the tie-break too (`coverage`): "decompiler
    #: main" ranked that write tool first, its "decompiler" segment named and the decompile
    #: tools' "decompile" not. Not shorter, and no other agent-noun form; each was checked on
    #: the shipped catalogue (tests/test_tool_search_batch16.py pins them):
    #: - "caller" stays apart from "call" (`word_forms`), "user" from "use".
    #: - "parser" -> "parse" would name x64dbg's `MiscParseExpression` (write_or_patch): in a
    #:   brief "the config parser" is the target's function, and the brief preload keeps a write
    #:   tool a query word names. "writer" -> `MemoryWrite` the same way.
    #: - "debugger" (doubled consonant, "debug") would name all eight `Debug*` tools at once
    #:   (run, stop, step, set and delete a breakpoint): it names the x64dbg server, which a
    #:   search lists by `server`, and "in the debugger" in a brief would fill the server's
    #:   preload slots with them, ahead of the tool the brief is about.
    #: - "fuzzer" names the fuzz server the same way; "fuzzing" (`word_forms`) already names
    #:   `check_fuzzing_setup`, and "fuzzer" finds it by its description.
    #: - "tracer" (six letters) would name frida's `trace_*`, but lowering the minimum to six
    #:   lets "parser" and "writer" in; a model says "trace" for them.
    AGENT_NOUN_MIN = 8

    def __init__(self, name: str, tags, description: str):
        self.ordered = tuple(ordered_name_segments(name))
        self.segments = set(self.ordered)
        self.name = str(name or "").lower()
        parts = {p for p in re.split(r"[_.\-]+", self.name) if p}
        self.name_forms = frozenset().union(*(word_forms(t) for t in self.segments | parts))
        tag_words, specific = set(), set()
        for tag in tags or ():
            words = {str(tag).lower()} | _text_words(str(tag))
            tag_words |= words
            specific |= self.specific_words(tag)
        self.tag_forms = frozenset().union(*(word_forms(t) for t in tag_words))
        self.specific_tag_forms = frozenset().union(*(word_forms(t) for t in specific))
        self.desc_forms = frozenset().union(*(word_forms(t) for t in _text_words(description)))

    @staticmethod
    def specific_words(tag: str) -> set:
        """The words of `tag` that count toward a search's `min_score` (the brief floor): none
        for a GENERIC_TAGS tag; for any other, the whole tag and its words (`_text_words`) less
        the request verbs (GENERIC_VERBS: "search" of `search_order`). A classifier word keeps
        counting ("runtime" of `runtime_confirmation`)."""
        whole = str(tag).lower()
        if whole in GENERIC_TAGS:
            return set()
        return {whole} | (_text_words(str(tag)) - GENERIC_VERBS)

    def _agent_noun_of(self, word: str, segment: str) -> bool:
        """`word` is the agent noun of `segment` ("decompiler" of `decompile`)."""
        return (len(word) >= self.AGENT_NOUN_MIN and word.endswith("er")
                and word[:-1] == segment)

    def _names_segment(self, word: str, segment: str) -> bool:
        return (not word_forms(word).isdisjoint(word_forms(segment))
                or (len(word) >= self.SEGMENT_PREFIX_MIN and segment.startswith(word))
                or self._agent_noun_of(word, segment))

    def in_name(self, word: str) -> bool:
        """`word`, in any form (`word_forms`), is a whole segment or `_`-part of the name, or the
        whole name; or it begins the whole name (four characters or more: "get_function"), or
        a segment (six or more: "decompil", "string"). "breakpoints" names
        `SetHardwareBreakpoint`, "functions" `decompile_function`, "registers"
        `GetRegisterDump`; "name" does not name `rename_function` or `list_namespaces`. A word
        of eight or more ending in "er" names the segment it is the agent noun of
        (`AGENT_NOUN_MIN`: "decompiler" names `decompile_function`)."""
        if word == self.name or not self.name_forms.isdisjoint(word_forms(word)):
            return True
        if len(word) >= self.NAME_PREFIX_MIN and self.name.startswith(word):
            return True
        if any(self._agent_noun_of(word, s) for s in self.segments):
            return True                   # the agent noun: "decompiler" -> decompile
        return len(word) >= self.SEGMENT_PREFIX_MIN and any(
            s.startswith(word) for s in self.segments)

    def names_one_of(self, word: str, segments) -> bool:
        """`word` is the whole name, or names one of `segments` (`_names_segment`: in any form,
        its start at six characters or more, or its agent noun, or a SEGMENT_SYNONYMS word)."""
        if word == self.name:
            return True
        forms = word_forms(word)
        return any(self._names_segment(word, s)
                   or not forms.isdisjoint(SEGMENT_SYNONYMS.get(s, ())) for s in segments)

    def coverage(self, words) -> float:
        """The share of the name's segments that a query word names: the tie-break between
        tools of equal score, so "procmon events" ranks `procmon_query_events` (two of three)
        above `procmon_export_graph_events` (two of four)."""
        if not self.segments:
            return 0.0
        hit = sum(1 for s in self.segments if any(self._names_segment(w, s) for w in words))
        return hit / len(self.segments)

    def in_tags(self, word: str) -> bool:
        """A whole tag, or a whole word of one ("hijack" in `dll_hijack`), in any form."""
        return not self.tag_forms.isdisjoint(word_forms(word))

    def in_specific_tags(self, word: str) -> bool:
        """`in_tags`, leaving out the tags in GENERIC_TAGS ("cwe", "runtime")."""
        return not self.specific_tag_forms.isdisjoint(word_forms(word))

    def in_description(self, word: str) -> bool:
        """A whole word of the description, in any form (`word_forms`)."""
        return not self.desc_forms.isdisjoint(word_forms(word))


class ToolRegistry:
    def __init__(self, host: MCPHost):
        self.host = host
        self.rebuild()

    def rebuild(self) -> None:
        self._info = {}
        self._san  = {}
        self._rev  = {}
        self._desc = {}
        self._words = {}
        seen: set[str] = set()
        for info in self.host.catalog():
            if not (VALID_TOOL_NAME.fullmatch(str(info.name or ""))
                    and VALID_TOOL_NAME.fullmatch(str(info.server or ""))):
                log.warning("MCP tool skipped: server %r reported an invalid tool name %r",
                            str(info.server)[:64], str(info.name)[:64])
                continue
            self._info[info.qualified] = info
            self._desc[info.qualified] = clean_description(info.description)
            self._words[info.qualified] = _Words(info.name, info.tags, info.description or "")
            name = _NAME_RE.sub("_", info.qualified)[:64]
            while name in seen:
                name = (name[:60] + "_" + str(len(seen)))[:64]
            seen.add(name)
            self._san[info.qualified] = name
            self._rev[name] = info.qualified

    def _decision(self, qualified: str) -> dict:
        info = self._info.get(qualified)
        return policy.resolve_risk(qualified, getattr(info, "risk_class", "") or "")

    def names_tool(self, qualified: str, words, segments=None) -> bool:
        """Whether one of `words` names the tool (`_Words.in_name`: a whole segment, part or
        name in any form, or the start of one). With `segments` (some of `name_parts`), only by
        naming one of those (`_Words.names_one_of`) or the whole name."""
        w = self._words.get(qualified)
        if not w:
            return False
        if segments is None:
            return any(w.in_name(str(x).lower()) for x in words or ())
        segs = [str(s).lower() for s in segments]
        return any(w.names_one_of(str(x).lower(), segs) for x in words or ())

    def name_parts(self, qualified: str) -> list[str]:
        """The tool name's segments in order (`ordered_name_segments`), [] for an unknown tool."""
        w = self._words.get(qualified)
        return list(w.ordered) if w else []

    def risk_class(self, qualified: str) -> str:
        """The class the gateway enforces for this tool, not the catalogue hint."""
        return str(self._decision(qualified).get("risk_class") or "")

    def _offerable(self, qualified: str, risk_classes: Sequence[str] | None,
                   decision: dict | None = None) -> bool:
        decision = decision if decision is not None else self._decision(qualified)
        if not decision.get("allowed", True):
            return False                  # the gateway refuses it: listing it wastes a turn
        return not risk_classes or decision.get("risk_class") in risk_classes

    def qualified_for(self, sanitized: str) -> str:
        return self._rev.get(sanitized, sanitized)

    def spec(self, qualified: str) -> dict:
        info = self._info[qualified]
        return {"name": self._san[qualified],
                "description": f"[{info.server}] {self._desc.get(qualified, '')}",
                "input_schema": info.schema}

    def all_qualified(self) -> list[str]:
        """Every qualified tool name in the catalog (used to scope team-mode roles)."""
        return list(self._info)

    def always_on(self) -> list[str]:
        return [q for q, i in self._info.items() if ALWAYS_ON_RE.match(i.name)]

    def state_tool(self) -> str | None:
        """The registered debugger state tool (`DEBUGGER_STATE_TOOL`), or None."""
        return state_tool_in(self._info)

    def search(self, query: str, limit: int = 8, *,
               server: str | None = None,
               risk_classes: Sequence[str] | None = None,
               phase: str | None = None,
               session=None,
               min_score: int = 0) -> list[str]:
        """Hybrid search: exact -> keyword (name x4, tags x2, desc x1; whole words, module
        docstring) -> phase boost and cost penalty. A tool none of the query's words matches is
        not returned, whatever its boost.

        The phase boost goes only to a tool that a query word other than BOILERPLATE_WORDS
        matches: "use" admits `string_uses`, but on "use after free" the vuln_hunting hints do
        not lift it over `find_dangerous_imports`. A write_or_patch tool (the class the gateway
        enforces) gets it only when the query asks for writing (`WRITE_QUERY`).

        `min_score`: the keyword score (name, tags and description only: no function word, phase
        boost, cost penalty, GENERIC_TAGS hit, or GENERIC_VERBS word other than the whole name)
        a tool needs to be returned. The model's own
        searches leave it at 0, so any whole-word match admits a tool; the role's brief preload
        (`team.brief_tools`) asks for 2, so a tool matched by one word of its description alone
        ("character" in `decompile_function`'s), or by a generic tag alone ("cwe" in
        `find_dangerous_imports`'s), takes no slot of a capped tool list nobody asked for."""
        if phase is None and session is not None:
            try:
                from . import workflow as _wf
                phase = _wf.current_key(session)
            except Exception:
                pass

        words = [t for t in re.split(r"\W+", (query or "").lower()) if len(t) >= 2]
        terms = [t for t in words if t not in _FUNCTION_WORDS]
        function_words = [t for t in words if t in _FUNCTION_WORDS]
        phase_hints = [h.lower() for h in (_PHASE_HINTS.get(phase or "") or [])]

        # Layer 1: exact match
        q_lower = (query or "").lower()
        exact = []
        for q, i in self._info.items():
            if server and i.server != server:
                continue
            if not self._offerable(q, risk_classes):
                continue
            if q_lower in (q.lower(), self._san[q].lower(), i.name.lower()):
                exact.append(q)
        if exact:
            return exact[:limit]

        # Layer 2+3: keyword + tags, then the phase boost and the cost penalty, which only reorder
        # the tools a query word admitted (module docstring).
        if not terms:
            return []
        asks_write = bool(WRITE_QUERY.search(query or ""))
        verbs = {t for t in terms if not GENERIC_VERBS.isdisjoint(word_forms(t))}
        scored = []
        for q, i in self._info.items():
            if server and i.server != server:
                continue
            decision = self._decision(q)
            if not self._offerable(q, risk_classes, decision):
                continue
            w = self._words.get(q) or _Words(i.name, i.tags, i.description or "")

            hits = {t: (w.in_name(t), w.in_tags(t), w.in_description(t)) for t in terms}
            score = sum((4 if n else 0) + (2 if g else 0) + (1 if d else 0)
                        for n, g, d in hits.values())
            if not score:
                continue                  # no query word matches: no boost brings it in
            if min_score and sum((4 if n and (t not in verbs or t == w.name) else 0)
                                 + (2 if g and w.in_specific_tags(t) else 0)
                                 + (1 if d and t not in verbs else 0)
                                 for t, (n, g, d) in hits.items()) < min_score:
                continue                  # under the floor without its generic tags and verbs
            if function_words:
                score += sum(4 for t in function_words if t in w.segments)

            # The boost lifts a tool the query is about: one a word other than the request's
            # boilerplate matches (BOILERPLATE_WORDS: "use" alone does not make string_uses one),
            # and a write_or_patch tool only when the query asks for writing (WRITE_QUERY).
            if (phase_hints and any(any(hits[t]) for t in terms if t not in BOILERPLATE_WORDS)
                    and (asks_write or decision.get("risk_class") != "write_or_patch")):
                score += sum(2 for h in phase_hints if w.in_name(h) or w.in_tags(h))

            if i.cost == "slow" and not any(t in ("decoded", "slow") for t in terms):
                score -= 2

            if score > 0:
                scored.append((score, -w.coverage(words), q))

        scored.sort(key=lambda x: (-x[0], x[1], x[2]))
        return [q for *_, q in scored[:limit]]

    def search_by_phase(self, phase: str, limit: int = 6) -> list[str]:
        hints = _PHASE_HINTS.get(phase, [])
        return self.search(" ".join(hints), limit, phase=phase) if hints else []

    def server_tools(self, server: str, limit: int = 20) -> list[str]:
        """`server`'s tools the gateway would let run, in the server's own order."""
        return [q for q, i in self._info.items()
                if i.server == server and self._offerable(q, None)][:max(0, limit)]

    def filter_by_risk(self, risk_classes: Sequence[str], limit: int = 20) -> list[str]:
        if not risk_classes:
            return []
        return [q for q in self._info if self._offerable(q, risk_classes)][:limit]

    def describe(self, qualifieds: list[str]) -> str:
        out = []
        for q in qualifieds:
            i = self._info.get(q)
            if not i:
                continue
            first = [ln for ln in (i.description or "").strip().splitlines() if ln.strip()]
            tags = f" [{', '.join(i.tags[:4])}]" if i.tags else ""
            line = clean_description(first[0])[:80] if first else ""
            out.append(f"- {q} [{self.risk_class(q)}/{i.cost}]{tags} — {line}")
        return "\n".join(out)

    def metadata_summary(self) -> list[dict]:
        return [{"qualified": q, "server": i.server, "name": i.name,
                 "risk_class": self.risk_class(q), "catalogue_hint": i.risk_class,
                 "cost": i.cost, "tags": i.tags,
                 "server_tags": getattr(i, "server_tags", i.tags),
                 "description": self._desc.get(q, "")[:120]}
                for q, i in self._info.items()]
