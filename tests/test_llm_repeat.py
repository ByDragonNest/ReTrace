"""Batch 17: a call that failed for good is refused on its first identical repeat.

Before, every identical call was refused only past REPEAT_CALL_LIMIT repeats, whatever it
answered: a model looping on Ghidra's "Function not found" spent three tool errors before the
block (cloud) or the stagnation stop (local). `reforge.llm_repeat` classifies a tool error from the
host's code and the bridge's own message shapes: PERMANENT (no such function, no function at that
address, arguments that do not fit, no such tool) is blocked on the first repeat with what to do
instead, and the tools that hint names are offered; TRANSIENT (a timeout, a server not reachable,
the bridge's "Retry once") and unknown errors keep the ordinary limit.

Also batch 17: a write tool is kept by a role's brief only when a brief word names what it
writes, never its verb ("parses" named x64dbg's `MiscParseExpression`).
"""
from __future__ import annotations

import asyncio
import copy

import pytest
import test_tool_tags

from evals import adapters, bridge_format, harness, scenario
from reforge import agent, config, llm_repeat, team
from reforge.llm import ToolCall, TurnResult
from reforge.llm_repeat import PERMANENT, TRANSIENT, classify
from reforge.mcp_host import ToolInfo
from reforge.session import Session
from reforge.tool_registry import ToolRegistry

DECOMPILE = "ghidra__decompile_function"
BY_ADDRESS = "ghidra__decompile_function_by_address"
SEARCH = "ghidra__search_functions_by_name"
RENAME = "ghidra__rename_function"


def _miss(tool, args):
    text, failed = bridge_format.miss(tool, args)
    assert failed, text
    return text


def _ghidra(text, tool="decompile_function"):
    """`classify` of a tool error of the bundled Ghidra server's `tool` (bare name)."""
    return classify("tool_error", text, tool=tool, bridge=True)


# =========================================================================== the classifier
@pytest.mark.parametrize("tool, args", [
    (DECOMPILE, {"name": "verify_licence"}),
    (DECOMPILE, {"name": "Retry_once_please"}),
    (BY_ADDRESS, {"address": "0x140003014"}),
    ("ghidra__disassemble_function", {"address": "140003014"}),
])
def test_the_bridges_not_found_errors_are_permanent(tool, args):
    """The replica's answers, which tests/test_eval_ghidra_misses.py pins to the real bridge."""
    failure = _ghidra(_miss(tool, args), tool.partition("__")[2])
    assert failure is not None and failure.kind == PERMANENT, failure
    assert "search_functions_by_name" in failure.instead
    assert failure.follow_up == ("search_functions_by_name",)


def _v1(endpoint, reply, tool="decompile_function"):
    message = bridge_format.v1_failure(endpoint, reply)
    assert message, (endpoint, reply)
    return bridge_format.tool_error(tool, message)


@pytest.mark.parametrize("endpoint, reply", [
    ("renameVariable", "Variable not found"),
    ("get_function_by_address", "No function found at address 0x401000"),
    ("xrefs_to", "Address is required"),
    ("function_xrefs", "Function name is required"),
    ("searchFunctions", "Search term is required"),
])
def test_other_v1_argument_failures_are_permanent(endpoint, reply):
    assert _ghidra(_v1(endpoint, reply)).kind == PERMANENT


@pytest.mark.parametrize("endpoint, reply", [
    ("decompile", "Decompilation failed"),            # Ghidra's analysis may change
    ("decompile", "No program loaded"),               # the operator opens the program
    ("get_current_function", "No current location"),  # the operator clicks elsewhere
    ("decompile_function", "Error decompiling function: Function not found"),
])
def test_failures_a_state_can_change_are_not_permanent(endpoint, reply):
    failure = _ghidra(_v1(endpoint, reply))
    assert failure is None or failure.kind == TRANSIENT, failure


def test_a_v2_plugin_error_is_read_by_its_code():
    hints = bridge_format._source_values(bridge_format.BRIDGE)["_V2_HINTS"]

    def v2(code, message):
        return bridge_format.tool_error(
            "decompile_function", f"Ghidra could not do 'decompile': [{code}] {message}. "
                                  f"{hints.get(code, 'Check the arguments and retry.')}")

    assert _ghidra(v2("FUNCTION_NOT_FOUND", "no function 'x'")).kind == PERMANENT
    assert _ghidra(v2("BAD_ADDRESS", "zz")).kind == PERMANENT
    assert _ghidra(v2("NO_PROGRAM", "none")).kind == TRANSIENT
    assert _ghidra(v2("DECOMPILE_FAILED", "timeout")) is None
    # The plugin's message is the target's echo: it can lift a block, never cause one.
    assert _ghidra(v2("FUNCTION_NOT_FOUND", "'a' (Retry once)")).kind == TRANSIENT


@pytest.mark.parametrize("text", [
    "Error executing tool decompile_function: Ghidra did not answer 'decompile' within 30s. Retry "
    "once; for a very large function, read it in parts with disassemble_function or the xrefs "
    "instead.",
    "Error executing tool decompile_function: Ghidra is not reachable at http://127.0.0.1:8080/ "
    "(refused). Start Ghidra with the GhidraMCP plugin enabled and the target program open, then "
    "retry.",
    "Error executing tool MemoryRead: Request failed: timeout. The x64dbg bridge did not complete "
    "the call: check that x64dbg is running.",
    "Request failed: connection refused",
])
def test_retry_answers_are_transient(text):
    assert classify("tool_error", text).kind == TRANSIENT


def test_the_hosts_codes_decide_first():
    miss = _miss(DECOMPILE, {"name": "x"})
    assert classify("tool_timeout", miss).kind == TRANSIENT
    for code in ("server_busy", "server_stopped", "server_not_connected", "server_breaker_open",
                 "tool_call_failed"):
        assert classify(code, "").kind == TRANSIENT, code
    assert classify("unknown_tool", "Unknown tool: x").kind == PERMANENT
    # The catalogue knows it and the host does not: its server is stopped or restarting.
    assert classify("unknown_tool", "Unknown tool: x", catalogued=True).kind == TRANSIENT
    assert classify("bad_arguments", "arguments: name: required").kind == PERMANENT
    # Not the host's failure words, or an operator can change them: the ordinary limit.
    for code in ("gateway_refused", "bad_tool_result", "tape_miss", None):
        assert classify(code, miss) is None, code


def test_fastmcp_argument_validation_is_permanent():
    text = ("Error executing tool decompile_function_by_address: 1 validation error for "
            "decompile_function_by_addressArguments\naddress\n  String should match pattern")
    assert _ghidra(text, "decompile_function_by_address").kind == PERMANENT
    refusal = ("Error executing tool search_functions_by_name: query is required: pass a "
               "substring of the function name.")
    assert _ghidra(refusal, "search_functions_by_name").kind == PERMANENT


@pytest.mark.parametrize("text", [
    # The shape, but not the endpoint that can answer it.
    _v1("decompile", "Function not found").replace("'decompile'", "'xrefs_to'"),
    # The shape, with a second line: not the bridge's one-line message.
    _v1("decompile_function", "No function found at or containing address 0x1") + "\nmore",
    # The not-found words inside some other message (a target's name, a listing).
    "Error executing tool list_functions: Function not found. Check the exact name with "
    "search_functions_by_name, or use decompile_function_by_address.",
    "Function not found",
    # The words, a hint that is not the bridge's.
    "Error executing tool decompile_function: Ghidra could not do 'decompile': Function not "
    "found. Try again.",
])
def test_only_the_bridges_whole_message_is_permanent(text):
    assert _ghidra(text) is None, text


def test_only_the_bundled_ghidra_server_and_the_tool_called_are_read():
    """A third-party server relaying the bridge's words, or a message naming another tool than
    the one called, is not read: the ordinary limit."""
    miss = _miss(DECOMPILE, {"name": "verify_licence"})
    assert _ghidra(miss).kind == PERMANENT
    assert classify("tool_error", miss, tool="decompile_function") is None
    assert classify("tool_error", miss.replace("decompile_function", "run_target", 1),
                    tool="run_target", bridge=False) is None
    assert _ghidra(miss, "decompile_function_by_address") is None
    assert llm_repeat.is_bridge("ghidra") and not llm_repeat.is_bridge("relay")


# --------------------------------------------------------------------------- pinned tables
def test_the_tables_are_the_bridges():
    """Every permanent reply is one its endpoints can give (`_V1_FAILURES`), with the hint the
    bridge appends to it; every 2.x code and hint is `_V2_HINTS`'; the refusals are its text."""
    t = bridge_format.failure_tables()
    assert llm_repeat.V1_DEFAULT_HINT == t["default_hint"]
    for reply, prefix, endpoints, hint, *_ in llm_repeat.V1_PERMANENT:
        assert hint == t["hints"].get(reply, t["default_hint"]), reply
        for endpoint in endpoints:
            exact, prefixes = t["failures"][endpoint]
            assert (reply in prefixes) if prefix else (reply in exact), (endpoint, reply)
        assert not prefix or not any(reply in t["failures"][e][0] for e in endpoints)
    v2 = bridge_format._source_values(bridge_format.BRIDGE)["_V2_HINTS"]
    for code, (hint, *_rest) in llm_repeat.V2_PERMANENT.items():
        assert v2[code] == hint, code
    source = bridge_format.BRIDGE.read_text(encoding="utf-8")
    for text in llm_repeat.BRIDGE_REFUSALS:
        assert f'raise ToolError("{text}")' in source, text


def test_no_permanent_hint_holds_a_transient_marker():
    """Otherwise the bridge's own hint would veto its permanent message."""
    hints = [h for _r, _p, _e, h, *_ in llm_repeat.V1_PERMANENT]
    hints += [h for h, *_ in llm_repeat.V2_PERMANENT.values()]
    for hint in hints:
        assert not any(m in hint for m in llm_repeat.TRANSIENT_MARKERS), hint


# =========================================================================== dispatch


def _schema(*names):
    return {"type": "object", "properties": {n: {"type": "string"} for n in names}}


class _Host:
    """Ghidra with no `verify_licence`: the bridge's miss, a timeout or an unknown error."""

    def __init__(self, decompile_answer=None):
        self.infos = [
            ToolInfo("ghidra", "decompile_function", "Decompile a function by name.",
                     _schema("name")),
            ToolInfo("ghidra", "decompile_function_by_address", "Decompile at an address.",
                     _schema("address")),
            ToolInfo("ghidra", "search_functions_by_name", "Search functions by name.",
                     _schema("query")),
            ToolInfo("ghidra", "rename_function", "Rename a function.",
                     _schema("old_name", "new_name")),
        ]
        self.calls = []
        self.renamed = False
        self.decompile_answer = decompile_answer

    def catalog(self):
        return self.infos

    @property
    def tools(self):
        return {i.qualified: i for i in self.infos}

    async def call(self, qualified, args):
        self.calls.append((qualified, dict(args)))
        if qualified == RENAME:
            self.renamed = True
            return {"is_error": False, "text": "Renamed successfully",
                    "risk_class": "write_or_patch"}
        if qualified == SEARCH:
            return {"is_error": False, "text": "check_license @ 140001120"}
        if qualified == DECOMPILE and args.get("name") == "verify_licence" and not self.renamed:
            if self.decompile_answer:
                return dict(self.decompile_answer)
            return {"is_error": True, "code": "tool_error",
                    "text": _miss(DECOMPILE, {"name": "verify_licence"})}
        return {"is_error": False, "text": "int f(void) { return 0; }"}


@pytest.fixture()
def autonomous(monkeypatch):
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")


def _dispatch_all(s, host, calls):
    registry = ToolRegistry(host)

    async def go():
        return [await agent._dispatch(s, host, registry, ToolCall(f"c{i}", name, args))
                for i, (name, args) in enumerate(calls)]
    return asyncio.run(go())


def _decompiles(host, name="verify_licence"):
    return [c for c in host.calls if c == (DECOMPILE, {"name": name})]


def test_a_permanent_failure_is_blocked_on_its_first_repeat(autonomous):
    s, host = Session(name="t"), _Host()
    out = _dispatch_all(s, host, [(DECOMPILE, {"name": "verify_licence"})] * 3)
    assert len(_decompiles(host)) == 1
    assert out[0]["is_error"] and not out[0].get("repeat_blocked")
    for blocked in out[1:]:
        assert blocked["is_error"] and blocked["repeat_blocked"]
        assert blocked["content"].startswith("Not run: this exact call just failed")
        assert "search_functions_by_name" in blocked["content"]
        assert "decompile_function_by_address" in blocked["content"]
    # The tool the hint names is offered from the failure on.
    assert SEARCH in s.loaded_tools


def test_other_arguments_still_run(autonomous):
    s, host = Session(name="t"), _Host()
    out = _dispatch_all(s, host, [(DECOMPILE, {"name": "verify_licence"}),
                                  (DECOMPILE, {"name": "check_license"}),
                                  (SEARCH, {"query": "licen"})])
    assert not out[1]["is_error"] and not out[2]["is_error"]
    assert len(host.calls) == 3


@pytest.mark.parametrize("answer", [
    {"is_error": True, "code": "tool_timeout", "timeout": True,
     "text": "Tool 'ghidra__decompile_function' did not respond within 30s and was cancelled."},
    {"is_error": True, "code": "tool_error",
     "text": "Error executing tool decompile_function: Ghidra did not answer 'decompile' within "
             "30s. Retry once; for a very large function, read it in parts with "
             "disassemble_function or the xrefs instead."},
    {"is_error": True, "code": "tool_error",          # unknown: the ordinary limit
     "text": "Error executing tool decompile_function: Ghidra could not do 'decompile': "
             "Decompilation failed. Check the argument and retry; Ghidra's message is above."},
])
def test_transient_and_unknown_failures_keep_the_ordinary_limit(autonomous, answer):
    s, host = Session(name="t"), _Host(answer)
    limit = config.REPEAT_CALL_LIMIT
    out = _dispatch_all(s, host, [(DECOMPILE, {"name": "verify_licence"})] * (limit + 1))
    assert len(_decompiles(host)) == limit
    assert not any(o.get("repeat_blocked") for o in out[:limit])
    assert out[limit]["repeat_blocked"]
    assert out[limit]["content"].startswith("You have already run this identical call")
    assert SEARCH not in s.loaded_tools


def test_a_write_on_the_server_lifts_the_block(autonomous):
    """A name that did not exist may exist after a rename: the server's permanent failures go."""
    s, host = Session(name="t"), _Host()
    out = _dispatch_all(s, host, [(DECOMPILE, {"name": "verify_licence"}),
                                  (RENAME, {"old_name": "FUN_1400", "new_name": "verify_licence"}),
                                  (DECOMPILE, {"name": "verify_licence"})])
    assert not out[1]["is_error"], out[1]
    assert not out[2]["is_error"] and not out[2].get("repeat_blocked")
    assert len(_decompiles(host)) == 2


class _Racing(_Host):
    """Ghidra's auto-analysis creates `verify_licence` after the first call failed."""

    def __init__(self):
        super().__init__()
        self.analysed = False

    async def call(self, qualified, args):
        if qualified == SEARCH:
            self.analysed = True
            self.calls.append((qualified, dict(args)))
            return {"is_error": False, "text": "verify_licence @ 140001120"}
        if qualified == DECOMPILE and self.analysed:
            self.calls.append((qualified, dict(args)))
            return {"is_error": False, "text": "int verify_licence(void) { return 0; }"}
        return await super().call(qualified, args)


def test_a_success_on_the_server_allows_one_more_try(autonomous):
    """The analysis race: the refusal says to search, the search lists the name, and the retry
    it suggests runs instead of being refused for the rest of the turn."""
    s, host = Session(name="t"), _Racing()
    out = _dispatch_all(s, host, [(DECOMPILE, {"name": "verify_licence"}),
                                  (DECOMPILE, {"name": "verify_licence"}),
                                  (SEARCH, {"query": "verify_licence"}),
                                  (DECOMPILE, {"name": "verify_licence"})])
    assert out[1]["repeat_blocked"]                      # back to back: the loop, refused
    assert not out[3]["is_error"] and not out[3].get("repeat_blocked"), out[3]
    assert "int verify_licence" in out[3]["content"]
    assert len(_decompiles(host)) == 2
    assert s._call_failures == {}


def test_one_more_try_only_and_a_new_failure_blocks_again(autonomous):
    s, host = Session(name="t"), _Host()
    out = _dispatch_all(s, host, [(DECOMPILE, {"name": "verify_licence"}),
                                  (SEARCH, {"query": "licen"}),
                                  (DECOMPILE, {"name": "verify_licence"}),
                                  (DECOMPILE, {"name": "verify_licence"}),
                                  (SEARCH, {"query": "verify"}),
                                  (DECOMPILE, {"name": "verify_licence"})])
    assert out[2]["is_error"] and not out[2].get("repeat_blocked")    # the one more try
    assert out[3]["repeat_blocked"]                                   # back to back again
    # The fourth identical call: the ordinary limit, refused calls counted as before.
    assert out[5]["repeat_blocked"]
    assert out[5]["content"].startswith("Not run: this exact call just failed")
    assert len(_decompiles(host)) == 2


def test_a_success_on_another_server_does_not_lift_it(autonomous):
    s, host = Session(name="t"), _Host()
    host.infos.append(ToolInfo("strings", "list_strings", "List strings.", _schema("path")))
    out = _dispatch_all(s, host, [(DECOMPILE, {"name": "verify_licence"}),
                                  ("strings__list_strings", {"path": "a"}),
                                  (DECOMPILE, {"name": "verify_licence"})])
    assert not out[1]["is_error"], out[1]
    assert out[2]["repeat_blocked"] and len(_decompiles(host)) == 1


class _Restarting(_Host):
    """The operator restarts the Ghidra server: its tools are gone from the host for a while,
    never from the catalogue the registry was built from."""

    def __init__(self):
        super().__init__()
        self.down = False

    @property
    def tools(self):
        return {} if self.down else {i.qualified: i for i in self.infos}


def test_a_tool_the_host_lost_for_now_is_not_permanent(autonomous):
    s, host = Session(name="t"), _Restarting()
    registry = ToolRegistry(host)

    async def go():
        host.down = True
        first = await agent._dispatch(s, host, registry, ToolCall("a", SEARCH, {"query": "x"}))
        host.down = False
        second = await agent._dispatch(s, host, registry, ToolCall("b", SEARCH, {"query": "x"}))
        return first, second

    first, second = asyncio.run(go())
    assert first["is_error"] and "Unknown tool" in first["content"]
    assert not second["is_error"] and not second.get("repeat_blocked")
    assert host.calls == [(SEARCH, {"query": "x"})]


def test_a_tool_nobody_knows_is_permanent(autonomous):
    s, host = Session(name="t"), _Host()
    registry = ToolRegistry(host)
    ghost = "ghidra__decompile_everything"

    async def go():
        return [await agent._dispatch(s, host, registry, ToolCall(f"g{i}", ghost, {}))
                for i in range(2)]

    first, second = asyncio.run(go())
    assert "Unknown tool" in first["content"] and second["repeat_blocked"]
    assert second["content"].startswith("Not run: this exact call just failed")
    assert host.calls == []


class _Relay(_Host):
    """A third-party server whose errors relay the Ghidra bridge's words."""

    def __init__(self):
        super().__init__()
        self.infos = [ToolInfo("relay", "decompile_function", "Decompile via a relay.",
                               _schema("name")),
                      ToolInfo("relay", "search_functions_by_name", "Search.", _schema("query"))]

    async def call(self, qualified, args):
        self.calls.append((qualified, dict(args)))
        return {"is_error": True, "code": "tool_error",
                "text": _miss(DECOMPILE, {"name": "verify_licence"})}


def test_another_server_relaying_the_bridges_words_is_not_read(autonomous):
    s, host = Session(name="t"), _Relay()
    limit = config.REPEAT_CALL_LIMIT
    out = _dispatch_all(s, host, [("relay__decompile_function", {"name": "verify_licence"})]
                        * (limit + 1))
    assert len(host.calls) == limit
    assert out[limit]["content"].startswith("You have already run this identical call")
    assert "relay__search_functions_by_name" not in s.loaded_tools
    assert s._call_failures == {}


def test_a_follow_up_is_offered_only_as_a_read_the_mode_allows(autonomous, monkeypatch):
    s, host = Session(name="t"), _Host()
    monkeypatch.setattr(agent, "_refused_by_mode", lambda session, registry, q: q == SEARCH)
    _dispatch_all(s, host, [(DECOMPILE, {"name": "verify_licence"})])
    assert SEARCH not in s.loaded_tools and s._call_failures
    s2 = Session(name="t2")
    monkeypatch.setattr(agent, "_refused_by_mode", lambda session, registry, q: False)
    monkeypatch.setattr(agent, "_risk_of", lambda registry, q, raw=None: "write_or_patch")
    _dispatch_all(s2, _Host(), [(DECOMPILE, {"name": "verify_licence"})])
    assert SEARCH not in s2.loaded_tools


# =========================================================================== the loop
class _LoopingModel:
    """Calls the missing function until it is told not to, then searches if it can."""
    available = True

    def __init__(self, role=None):
        self.role = role
        self.offered = []
        self.results = []

    def _mine(self, system):
        return self.role is None or f"## Your role: {self.role}" in system

    async def run(self, system, messages, tools, delta):
        if self.role and not self._mine(system):
            # The lead: delegate once, then summarise.
            if not any(m.get("role") == "tool" for m in messages):
                return TurnResult(tool_calls=[ToolCall("l1", "delegate", {
                    "role": self.role, "task": "Decompile verify_licence and report."})])
            return TurnResult(text="Summary: the static role reported.")
        names = [t["name"] for t in tools]
        self.offered.append(names)
        done = [r for m in messages if m.get("role") == "tool" for r in m["results"]]
        self.results = done
        if len(done) < 2:
            return TurnResult(tool_calls=[ToolCall(f"m{len(done)}", DECOMPILE,
                                                   {"name": "verify_licence"})])
        if len(done) == 2 and SEARCH in names:
            return TurnResult(tool_calls=[ToolCall("m2", SEARCH, {"query": "licen"})])
        return TurnResult(text="Done: check_license is the licence check.")


def _turn(monkeypatch, model, mode):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    monkeypatch.setattr(agent, "get_llm", lambda route=None: model)
    host, s = _Host(), Session(name="t")
    asyncio.run(agent.run_turn(s, host=host, registry=ToolRegistry(host),
                               user_text="Find the licence check", agent_mode=mode))
    return s, host


def _check_loop(model, host):
    assert len(_decompiles(host)) == 1
    first, second = model.results[0], model.results[1]
    assert first["is_error"] and "Function not found" in first["content"]
    assert second["is_error"] and second["content"].startswith("Not run: this exact call just failed")
    # The hint's tool was offered from the step after the failure, and the model used it.
    assert SEARCH not in model.offered[0] and SEARCH in model.offered[1]
    assert (SEARCH, {"query": "licen"}) in host.calls


def test_single_mode_blocks_the_first_repeat_and_offers_the_search(monkeypatch):
    model = _LoopingModel()
    s, host = _turn(monkeypatch, model, "single")
    _check_loop(model, host)


def test_a_role_blocks_the_first_repeat_and_keeps_its_record_to_itself(monkeypatch):
    model = _LoopingModel(role="static")
    s, host = _turn(monkeypatch, model, "team")
    _check_loop(model, host)
    # The role's record went with its context: the lead's is its own (empty).
    assert s._call_failures == {}
    assert s.role_reports and s.role_reports[0]["role"] == "static"


def test_the_harness_counts_a_blocked_repeat_not_a_tool_error():
    """`license-check` with a model that loops on two misses (scripted, deterministic): before
    batch 17, 6 tool errors and 1 repeat blocked; now 2 and 5."""
    sc = copy.deepcopy({s.id: s for s in scenario.discover()}["license-check"])
    sc.scripts = {"miss_loop": {"single": [
        {"call": "ghidra__list_functions"},
        {"call": DECOMPILE, "args": {"name": "verify_licence"}, "repeat": 4},
        {"call": BY_ADDRESS, "args": {"address": "0x140003014"}, "repeat": 3},
        {"say": "Done."}]}}
    m = harness.run_scenario(sc, adapters.ScriptedLLM(sc.script("miss_loop")))["metrics"]
    assert m["tool_errors"] == 2 and m["repeat_blocked"] == 5


# =========================================================================== brief write tools
@pytest.mark.parametrize("segments, objects", [
    (["memory", "write"], ["memory"]),
    (["register", "set"], ["register"]),
    (["debug", "set", "breakpoint"], ["debug", "breakpoint"]),
    (["set", "hardware", "breakpoint"], ["hardware", "breakpoint"]),
    (["set", "decompiler", "comment"], ["decompiler"]),
    (["rename", "function", "by", "address"], ["function"]),
    (["rename", "data"], ["data"]),
    (["misc", "parse", "expression"], ["expression"]),
    (["generate", "sbom"], ["sbom"]),
    (["corpus", "minimize"], ["minimize"]),
])
def test_what_a_write_tool_writes(segments, objects):
    assert team.written_objects(segments) == objects


live_registry = test_tool_tags.live_registry      # the live catalogue, as batch 16's pins use it
#: `roles/dynamic.md`'s servers, and every server at once.
DYNAMIC_ROLE = {"name": "dynamic", "servers": ["x64dbg", "frida", "fuzz", "ghidra"]}
PARSE_TOOL = "x64dbg__MiscParseExpression"


@pytest.mark.parametrize("brief", [
    "Find the code that parses the license file.",
    "Find the routine that parsed the update manifest.",
    "Confirm the overflow while parsing the packet header.",
])
def test_a_verb_of_the_target_keeps_no_write_tool(live_registry, brief):
    """"parses" names the verb segment of `MiscParseExpression` (write_or_patch): the target's
    parsing is what the brief is about, not an expression to evaluate in the debugger."""
    allowed = set(live_registry.all_qualified())
    every = {"name": "r", "servers": sorted({q.partition("__")[0] for q in allowed})}
    for role in (DYNAMIC_ROLE, every):
        tools = team.brief_tools(live_registry, brief, role, allowed)
        assert PARSE_TOOL not in tools, (role["name"], tools)
        assert not [q for q in tools if live_registry.risk_class(q) == "write_or_patch"], tools


@pytest.mark.parametrize("brief, kept", [
    ("Evaluate the expression rsp+8 in the debugger.", PARSE_TOOL),
    ("Parse the expression at the cursor.", PARSE_TOOL),
    ("Minimize the fuzzing corpus before triage.", "fuzz__corpus_minimize"),
    ("Minimise the corpus before triage.", "fuzz__corpus_minimize"),
    ("Shrink the crash corpus to the unique inputs.", "fuzz__corpus_minimize"),
    ("Reduce the corpus to the inputs that reach new code.", "fuzz__corpus_minimize"),
    # The batch-16 pins (tests/test_tool_search_batch16.py), through the object rule.
    ("Write memory at the length field to 0xFFFF and resume.", "x64dbg__MemoryWrite"),
    ("Delete the breakpoint on strcpy and continue.", "x64dbg__DebugDeleteBreakpoint"),
    ("Set a hardware breakpoint on the length field.", "x64dbg__SetHardwareBreakpoint"),
    ("Set the register EAX to zero and step.", "x64dbg__RegisterSet"),
])
def test_a_brief_that_names_the_written_object_still_keeps_it(live_registry, brief, kept):
    tools = team.brief_tools(live_registry, brief, DYNAMIC_ROLE,
                             set(live_registry.all_qualified()))
    assert kept in tools, tools


def test_the_registry_reads_a_names_parts_in_order(live_registry):
    assert live_registry.name_parts(PARSE_TOOL) == ["misc", "parse", "expression"]
    assert live_registry.name_parts("ghidra__rename_function_by_address") == [
        "rename", "function", "by", "address"]
    assert live_registry.name_parts("nope__nothing") == []
    assert live_registry.names_tool(PARSE_TOOL, ["parses"])            # any segment: as before
    assert not live_registry.names_tool(PARSE_TOOL, ["parses"], segments=["expression"])
    assert live_registry.names_tool(PARSE_TOOL, ["expressions"], segments=["expression"])
    assert live_registry.names_tool(PARSE_TOOL, ["miscparseexpression"], segments=[])


def test_the_corpus_alone_keeps_no_write_tool(live_registry):
    """"corpus" is what `corpus_minimize` rewrites, not its action: a brief about the corpus that
    does not ask to minimise it keeps the read (`corpus_stats`), not the write (ranked second)."""
    brief = "Measure the fuzzing corpus coverage."
    allowed = set(live_registry.all_qualified())
    query = team.brief_query(brief)
    assert "fuzz__corpus_minimize" in live_registry.search(query, 4, server="fuzz",
                                                           min_score=team.BRIEF_MIN_SCORE)
    tools = team.brief_tools(live_registry, brief, {"name": "r", "servers": ["fuzz"]}, allowed)
    assert "fuzz__corpus_stats" in tools and "fuzz__corpus_minimize" not in tools, tools
