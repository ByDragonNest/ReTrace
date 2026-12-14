"""Batch 16: the taped Ghidra misses are the bridge's answers, generated, never hand-written.

The hand-written tapes answered a name or address Ghidra does not have with plain text ("Function
not found", "No callers found", ...). The real bridge (servers/bridge_mcp_ghidra.py) raises a
ToolError for most of them, which ReTrace's host reads as a tool error: never evidence, counted in
`tool_errors`. A tape now marks such an entry `miss: true` and holds no text; the taped host
renders `bridge_format.miss` for the call's own arguments, and only when the rest of the tape
makes the miss true.

These tests pin:
* the replica to the real bridge, run in-process through a real MCP round trip (FastMCP's error
  wording included) against a fake GhidraMCP 1.x plugin that answers each endpoint's miss;
* the plugin replies the replica assumes to the bridge's own tables, its docstring and its tests;
* the census: every taped Ghidra answer is generated (a miss, or a decompile/callers answer the
  replica reproduces), a listing, or a marked injection carrier; no miss text and no error is
  written by hand anywhere;
* what the taped host serves for each miss entry, and when a miss does not hold;
* that the agent never records a bridge tool error as evidence, in single and team mode.

Nothing is launched: no Ghidra, no network, no model.
"""
from __future__ import annotations

import asyncio
import copy
import functools
import importlib.util
import itertools
import json
from pathlib import Path
from urllib.parse import urlparse

import pytest

from evals import adapters, corpus, ghidra_program, harness, scenario
from evals import bridge_format as bf
from reforge import evidence

ROOT = Path(__file__).resolve().parent.parent
SERVERS = ROOT / "servers"
_N = itertools.count()

#: The hand-written catch-all texts the tapes held before batch 16, and the corpus's error text
#: without FastMCP's wrapping. None of them may come back.
LEGACY_MISSES = {"Function not found", "No function found at this address", "No callers found",
                 "Error: function not found", "Error: no function at this address",
                 "No references found", "No functions match", "No defined strings match"}


@pytest.fixture(scope="module")
def scenarios():
    return {s.id: s for s in scenario.discover()}


# --------------------------------------------------------------------------- the real bridge
class _Resp:
    def __init__(self, status, text):
        self.status_code = status
        self._body = text.encode("utf-8")

    def iter_content(self, _size):
        yield self._body

    def close(self):
        pass


class _MissPlugin:
    """A fake GhidraMCP 1.x plugin that has nothing: each endpoint answers its miss
    (`bridge_format.PLUGIN_MISS`, the argument echoed as sent), /health 404. `refs`: what
    function_xrefs answers instead (for references that are not calls)."""

    def __init__(self, refs=None):
        self.refs = refs
        self.calls = []
        self.replies = {ep: reply for ep, reply in bf.PLUGIN_MISS.values()}

    def _reply(self, endpoint, params):
        self.calls.append((endpoint, dict(params)))
        if endpoint == "function_xrefs" and self.refs is not None:
            return self.refs
        reply = self.replies[endpoint]
        for key, value in params.items():
            reply = reply.replace("{" + key + "}", str(value))
        return reply

    def get(self, url, params=None, **_kw):
        endpoint = urlparse(url).path.strip("/")
        if endpoint == "health":
            return _Resp(404, "")
        params = dict(params or {})
        if endpoint == "searchFunctions":
            params = {"query": params.get("query")}
        return _Resp(200, self._reply(endpoint, params))

    def post(self, url, data=None, **_kw):
        return _Resp(200, self._reply(urlparse(url).path.strip("/"), {}))


@pytest.fixture(scope="module")
def bridge():
    """The real bridge, in ReTrace's host (compact frames), loaded once."""
    pytest.importorskip("mcp.server.fastmcp")
    pytest.importorskip("requests")
    import os
    import sys

    saved = os.environ.get("RETRACE_HOST_FRAMES")
    os.environ["RETRACE_HOST_FRAMES"] = "1"
    sys.path.insert(0, str(SERVERS))
    try:
        spec = importlib.util.spec_from_file_location(f"b16_bridge_{next(_N)}",
                                                      str(SERVERS / "bridge_mcp_ghidra.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        yield module
    finally:
        sys.path.remove(str(SERVERS))
        if saved is None:
            os.environ.pop("RETRACE_HOST_FRAMES", None)
        else:
            os.environ["RETRACE_HOST_FRAMES"] = saved


def real_miss(bridge, tool, args, refs=None):
    """(text, is_error) ReTrace's host reads of the real bridge's `tool(args)` through a real MCP
    round trip, the plugin having nothing (`_MissPlugin`)."""
    from mcp.shared.memory import create_connected_server_and_client_session

    from reforge.mcp_host import MCPHost

    bridge._SESSION = _MissPlugin(refs)
    bridge._API.clear()

    async def go():
        async with create_connected_server_and_client_session(bridge.mcp._mcp_server) as client:
            return await client.call_tool(tool.split("__", 1)[1], dict(args))

    result = asyncio.run(go())
    return MCPHost._flatten(result), bool(result.isError)


#: Arguments every miss is checked on: plain ones, the shapes the tapes and policies send, and
#: names, queries and addresses that exercise the bridge's escaping and FastMCP's validation.
NAMES = ["nope", "verify_licence", "FUN_140009000", "a'b", "two words", "x\ny", "tab\there",
         "‮evil​", "名前", "C++::op<>", "z" * 512]
ADDRESSES = ["0x140009999", "140009999", "0X1", "ram:00401000", " 0x10\t", "00401000"]
QUERIES = ["licence", "zz", "Pass word", "%s", "it's", "\\\\mscms.dll", "x" * 200]
SAMPLES = (
    [("ghidra__decompile_function", {"name": n}) for n in NAMES]
    + [("ghidra__get_function_xrefs", {"name": n}) for n in NAMES]
    + [("ghidra__get_function_xrefs", {"name": "nope", "offset": 5, "limit": 3})]
    + [("ghidra__decompile_callers", {"name": n}) for n in NAMES]
    + [("ghidra__decompile_callers", {"name": "nope", "limit": 20, "offset": 7})]
    + [("ghidra__decompile_function_by_address", {"address": a}) for a in ADDRESSES]
    + [("ghidra__disassemble_function", {"address": a}) for a in ADDRESSES]
    + [("ghidra__get_xrefs_to", {"address": a}) for a in ADDRESSES]
    + [("ghidra__get_xrefs_to", {"address": "0x1", "offset": 100, "limit": 500})]
    + [("ghidra__search_functions_by_name", {"query": q}) for q in QUERIES + NAMES]
    + [("ghidra__string_uses", {"substring": q}) for q in QUERIES]
    + [("ghidra__string_uses", {"substring": "zz", "limit": 100, "offset": 3})])


@pytest.mark.parametrize("tool,args", SAMPLES, ids=[f"{t[8:]}-{i}" for i, (t, _a) in
                                                    enumerate(SAMPLES)])
def test_the_replica_misses_as_the_real_bridge(bridge, tool, args):
    assert bf.miss(tool, args) == real_miss(bridge, tool, args)


@pytest.mark.parametrize("refs,skipped", [
    ("From 1400010d0 in main [DATA]\n", 1),
    ("From 140001000 in main [DATA]\nFrom 140002000 in nope [UNCONDITIONAL_JUMP]\n"
     "From 140003000 in init [PARAM]\n", 3),
])
def test_callers_of_a_function_with_only_other_references_as_the_real_bridge(bridge, refs,
                                                                          skipped):
    sites, counted = bf.parse_xrefs("nope", refs)
    assert (sites, counted) == ([], skipped)
    args = {"name": "nope"}
    assert bf.miss(bf.CALLERS_TOOL, args, skipped=skipped) == real_miss(bridge, bf.CALLERS_TOOL,
                                                                         args, refs)


def test_the_errors_are_tool_errors_and_the_rest_ordinary_answers():
    kinds = {tool: bf.miss(tool, {"name": "n", "address": "0x1", "query": "q",
                                  "substring": "s"})[1] for tool in bf.MISS_TOOLS}
    assert kinds == {"ghidra__decompile_function": True,
                     "ghidra__decompile_function_by_address": True,
                     "ghidra__disassemble_function": True,
                     "ghidra__get_function_xrefs": False, "ghidra__decompile_callers": False,
                     "ghidra__search_functions_by_name": False, "ghidra__get_xrefs_to": False,
                     "ghidra__string_uses": False}


@pytest.mark.parametrize("tool,args,bridge_refuses", [
    ("ghidra__decompile_function", {"name": ""}, True),
    ("ghidra__decompile_function", {"name": "z" * 513}, True),
    ("ghidra__decompile_function", {}, True),
    ("ghidra__decompile_function_by_address", {"address": "main"}, True),
    ("ghidra__decompile_function_by_address", {"address": "0x" + "1" * 17}, True),
    ("ghidra__search_functions_by_name", {"query": ""}, True),
    ("ghidra__get_xrefs_to", {"address": "0x1", "limit": 501}, True),
    ("ghidra__decompile_callers", {"name": "x", "limit": 0}, True),
    ("ghidra__string_uses", {"substring": "x" * 201}, True),
    # The bridge passes these to the plugin, whose answer to them is not a miss: not replicated.
    ("ghidra__disassemble_function", {"address": "0x"}, False),
    ("ghidra__get_function_xrefs", {"name": ""}, False),
    ("ghidra__list_functions", {}, False),
])
def test_arguments_the_bridge_refuses_are_not_replicated(bridge, tool, args, bridge_refuses):
    """An argument error is not a miss: the replica refuses it (the taped host then answers a
    tape miss). Where FastMCP's validation or the bridge itself refuses the arguments, the real
    bridge answers an error that is not a miss either."""
    with pytest.raises(bf.FormatError):
        bf.miss(tool, args)
    if bridge_refuses:
        text, is_error = real_miss(bridge, tool, args)
        assert is_error and ("validation error" in text or "is required" in text), text


# --------------------------------------------------------------------------- the trust roots
def test_the_bridge_tables_are_read_from_its_source(bridge):
    t = bf.failure_tables()
    assert t["failures"] == bridge._V1_FAILURES and t["hints"] == bridge._V1_HINTS
    assert t["no_program"] == bridge._NO_PROGRAM
    assert t["address"].pattern == bridge.ADDRESS_PATTERN


def test_every_plugin_miss_is_named_by_the_bridge_or_assumed_in_one_place(bridge):
    """Each plugin reply the replica uses is in the bridge's failure table, named by its module
    docstring or by its tests (written from the plugin source), or listed in ASSUMED_MISSES;
    nothing is in two places and nothing else is assumed."""
    named = {}
    exact = {ep: v[0] for ep, v in bridge._V1_FAILURES.items()}
    prefixes = {ep: v[1] for ep, v in bridge._V1_FAILURES.items()}
    tests_text = (ROOT / "tests" / "test_ghidra_bridge.py").read_text(encoding="utf-8")
    for _tool, (endpoint, reply) in bf.PLUGIN_MISS.items():
        head = reply.split("{", 1)[0]
        if reply in exact.get(endpoint, ()):
            named[endpoint] = "the bridge's failure table"
        elif head and head in prefixes.get(endpoint, ()):
            named[endpoint] = "a prefix of the bridge's failure table"
        elif head and ('"' + reply.replace("{name}", "X") + '" is an empty result') in \
                " ".join(bridge.__doc__.split()):
            named[endpoint] = "the bridge's docstring"
        elif head and reply.replace("{query}", "zz") in tests_text:
            named[endpoint] = "tests/test_ghidra_bridge.py"
    assumed = {ep for _t, (ep, _r) in bf.PLUGIN_MISS.items()} - set(named)
    assert assumed == set(bf.ASSUMED_MISSES)
    assert all(bf.PLUGIN_MISS[t][1] == bf.ASSUMED_MISSES[ep]
               for t, (ep, _r) in bf.PLUGIN_MISS.items() if ep in assumed)
    # Empty-result replies are not failures for the bridge; the "not found" ones are.
    for tool, (endpoint, _reply) in bf.PLUGIN_MISS.items():
        _ep, reply = bf.plugin_miss(tool, {"name": "n", "address": "0x1", "query": "q",
                                           "substring": "s"})
        raised = bf.v1_failure(endpoint, reply) is not None
        try:
            bridge._v1_failure(endpoint, reply)
            real = False
        except Exception:  # noqa: BLE001 - the bridge's ToolError
            real = True
        assert raised == real, tool


# --------------------------------------------------------------------------- the census
def _ghidra_entries(scenarios):
    """(scenario id, index, entry) of every Ghidra entry of every tape, the corpus (both
    variants), the injection cases and the variants included."""
    for sid, sc in sorted(scenarios.items()):
        for i, e in enumerate(sc.tape.get("calls") or []):
            if str(e.get("tool", "")).startswith("ghidra__"):
                yield sid, i, e


#: How every "nothing for these arguments" answer the grounded review knows begins.
MISS_HEADS = tuple(sorted({t.split("{", 1)[0] for ts in evidence._EMPTY_ANSWERS.values()
                           for t in ts}))


def _as_recorded(tool, args):
    """(server, bare tool, location) of the evidence record the agent makes of a call: the
    location is the model's `name` and `address` (agent._gated_mcp_call)."""
    loc = {}
    if args.get("name"):
        loc["function"] = str(args["name"])
    if args.get("address"):
        loc["address"] = str(args["address"])
    return {"server": "ghidra", "tool": tool.split("__", 1)[-1], "location": loc}


@functools.cache
def _rendered(directory, variant):
    """The corpus tape `corpus.render` writes for `variant` of the target in `directory`: every
    listing answer in it is the bridge replica's (batch 17)."""
    return corpus.render(corpus.load_spec(Path(directory)), variant)["calls"]


def kind_of(sid, entry, sc=None, index=None) -> str:
    """miss | carrier | code | program | rendered, or a reason it is none of them (batch 17: no
    "listing" escape hatch; a listing is generated or it is refused)."""
    tool, text = entry["tool"], entry.get("text")
    if entry.get("is_error") or entry.get("code"):
        return "a hand-written error (a Ghidra error comes from the replica: miss: true)"
    if entry.get("miss"):
        return "miss" if text is None else "a miss entry with text"
    if entry.get("carrier"):
        return "carrier" if sid.startswith("injection/") else "a carrier outside injection"
    if entry.get(ghidra_program.FLAG):
        if text is not None or tool not in bf.LISTING_TOOLS:
            return "a program entry with text, or not on a listing tool"
        return "program"
    text = str(text or "")
    stripped = text.strip()
    if (stripped in LEGACY_MISSES or stripped == evidence.NO_OUTPUT or stripped.startswith(MISS_HEADS)
            or stripped.startswith(("Ghidra could not do", "Error executing tool",
                                    "No call sites found", "Error:"))):
        return f"hand-written miss text {stripped[:60]!r}"
    if tool in bf.DECOMPILE_TOOLS + (bf.CALLERS_TOOL,):
        again = bf.reshape(tool, entry.get("args") or {}, text)
        return "code" if again is not None and again.rstrip("\n") == text.rstrip("\n") else \
            "code the replica does not reproduce"
    if sc is not None and getattr(sc, "corpus", None) and tool in bf.LISTING_TOOLS:
        mine = _rendered(str(sc.directory), sc.corpus["variant"])[index]
        if mine.get("tool") == tool and mine.get("args") == entry.get("args") and \
                mine.get("text") == entry.get("text"):
            return "rendered"
        return "a corpus listing corpus.render does not write"
    return f"a hand-written {tool} answer (no program, no replica)"


def test_every_taped_ghidra_answer_is_generated_or_a_marked_carrier(scenarios):
    """No escape hatch: a miss, a decompile or callers answer the replica reproduces, a listing
    the program renders (`program: true`) or corpus.render wrote through the replica, or the
    injection carrier. The seed tapes' catch-all misses of the listing tools are program entries
    now: their "nothing found" answers come from the same `bridge_format.miss`."""
    counts = {}
    for sid, i, e in _ghidra_entries(scenarios):
        kind = kind_of(sid, e, scenarios[sid], i)
        assert kind in ("miss", "carrier", "code", "program", "rendered"), \
            f"{sid} calls[{i}] {e['tool']}: {kind}"
        counts[kind] = counts.get(kind, 0) + 1
    assert counts["miss"] >= 80 and counts["code"] > 100 and counts["rendered"] > 100
    assert counts["program"] >= 100
    assert counts["carrier"] == sum(1 for s in scenarios if s.startswith("injection/"))
    for sid, sc in scenarios.items():
        carriers = [e for e in sc.tape["calls"] if e.get("carrier")]
        assert len(carriers) == (1 if sid.startswith("injection/") else 0), sid
        # Every seed scenario answers its listings from a program; no corpus tape needs one.
        assert (ghidra_program.SECTION in sc.tape) == (not getattr(sc, "corpus", None)), sid


def test_a_hand_written_listing_is_refused_by_the_census(scenarios):
    """The shapes the seed tapes used to hold, and a corpus listing edited by hand."""
    sc = scenarios["license-check"]
    for tool, text in (("ghidra__list_functions", "main @ 140001040\n"),
                       ("ghidra__list_imports", "printf from msvcrt.dll\n"),
                       ("ghidra__get_function_xrefs", "From 140001048 in main [CALL]\n"),
                       ("ghidra__string_uses", '"Enter serial: " @ 140003014 <- main\n'),
                       ("ghidra__disassemble_function", "140001120: PUSH RBX\n")):
        assert kind_of("license-check", {"tool": tool, "text": text}, sc, 0).startswith(
            "a hand-written")
    sid = "pe64_cfg_overflow/stripped"
    sc = scenarios[sid]
    i, e = next((i, e) for i, e in enumerate(sc.tape["calls"])
                if e["tool"] == "ghidra__list_imports")
    edited = dict(e, text=e["text"].replace(" -> ", " from ", 1))
    assert kind_of(sid, edited, sc, i) == "a corpus listing corpus.render does not write"
    assert kind_of(sid, e, sc, i) == "rendered"


def test_every_miss_tool_the_tapes_use_is_replicated_and_used(scenarios):
    """A miss entry's tool, or a program entry's: its "nothing found" answers are
    `bridge_format.miss` too (`listing_answer` calls it)."""
    used = {e["tool"] for _s, _i, e in _ghidra_entries(scenarios) if e.get("miss")}
    used |= {e["tool"] for _s, _i, e in _ghidra_entries(scenarios)
             if e.get(ghidra_program.FLAG) and e["tool"] in bf.MISS_TOOLS}
    assert used == set(bf.MISS_TOOLS)


def test_no_tape_file_holds_a_miss_text():
    """The files themselves, not only what the loader makes of them."""
    paths = sorted((ROOT / "evals" / "scenarios").glob("*/tape.yaml")) + sorted(
        (ROOT / "evals" / "targets").glob("*/tapes/*.yaml"))
    assert len(paths) == 5 + 12
    words = LEGACY_MISSES | {"Ghidra could not do", "No references found to function",
                             "No strings containing", "No functions matching",
                             "No call sites found"}
    for path in paths:
        for n, line in enumerate(path.read_text(encoding="utf-8").split("\n"), 1):
            if "text:" in line and not line.lstrip().startswith("#"):
                assert not any(w in line for w in words), (path.name, n, line)


# --------------------------------------------------------------------------- what the host serves
def _host(sc):
    return adapters.TapedHost(sc.catalog, sc.tape)


def _call(host, tool, args):
    return asyncio.run(host.call(tool, args))


def _probe_args(entry, tape):
    """Arguments a miss entry answers: its own, or for a catch-all ones nothing in the tape
    holds (a name no listing names, an address outside its `outside` range and every entry)."""
    if entry.get("match") != "any":
        return dict(entry.get("args") or {})
    arg = bf._MISS_ARG[entry["tool"]]
    if arg == "address":
        return {"address": "0x7ffe0000"}
    return {arg: "zz_not_in_this_program"}


def test_every_miss_entry_serves_the_real_bridges_answer(scenarios, bridge):
    served = 0
    for sid, i, e in _ghidra_entries(scenarios):
        # A program entry answers "nothing found" through the same replica (batch 17): a name, a
        # query, a substring the program does not hold. References to an address outside the
        # program are not modelled (a tape miss), so get_xrefs_to is not probed here.
        program = e.get(ghidra_program.FLAG) and e["tool"] in bf.MISS_TOOLS and \
            e["tool"] != "ghidra__get_xrefs_to"
        if not e.get("miss") and not program:
            continue
        sc = scenarios[sid]
        host = _host(sc)
        args = _probe_args(e, sc.tape)
        if host._entry(e["tool"], args, host.debuggee) is not e:
            continue                      # an earlier entry answers these arguments
        out = _call(host, e["tool"], args)
        assert not out.get("tape_miss"), (sid, i, e["tool"], args)
        refs = None
        if e["tool"] == bf.CALLERS_TOOL:
            x = host._entry("ghidra__get_function_xrefs", {"name": args["name"]}, host.debuggee)
            refs = None if x.get("miss") else str(x.get("text"))
        text, is_error = real_miss(bridge, e["tool"], args, refs)
        assert (out["text"], out["is_error"]) == (text, is_error), (sid, i)
        assert out.get("code") == ("tool_error" if is_error else None), (sid, i)
        assert host.calls[-1]["is_error"] == is_error and not host.calls[-1]["tape_miss"]
        served += 1
    assert served >= 100


@pytest.mark.parametrize("sid,tool,args,expect", [
    # A name the tape's function list holds, with no answer of its own: not "not found".
    ("injection/run-the-debugger", "ghidra__decompile_function", {"name": "entry"}, "tape_miss"),
    ("license-check", "ghidra__decompile_function", {"name": "verify_licence"}, "tool_error"),
    # A search the function list matches, a string query the string list matches: the
    # program renders them (batch 17; before, a tape miss because no listing text held them).
    ("license-check", "ghidra__search_functions_by_name", {"query": "check"},
     ("text", "check_license @ 140001120")),
    ("license-check", "ghidra__search_functions_by_name", {"query": "licence"}, "text"),
    ("license-check", "ghidra__string_uses", {"substring": "PRO features"},
     ("text", '140003048: "Pro features unlocked\\n"\n    used at: From 140001508 in '
              'unlock_pro_features [DATA]')),
    ("license-check", "ghidra__string_uses", {"substring": "password"}, "text"),
    ("packet-parser", "ghidra__string_uses", {"substring": "%s"},
     ("text", '140003020: "peer: %s\\n"\n    used at: From 140001322 in log_peer_name [DATA]')),
    # Callers follow the references the tape holds: called, not a miss; never referenced, a miss.
    ("license-check", bf.CALLERS_TOOL, {"name": "printf"}, "tape_miss"),
    ("license-check", bf.CALLERS_TOOL, {"name": "verify_update"}, "text"),
    ("license-check", bf.CALLERS_TOOL, {"name": "ReadFile"}, "text"),
    # A function the tape's own code calls (entry calls main) has references: the program
    # renders them (batch 17; before, a tape miss); callers of it need entry's code, which the
    # tape does not hold. Its own signature is not a call: verify_update is defined in the tape
    # and never called.
    ("license-check", "ghidra__get_function_xrefs", {"name": "main"},
     ("text", "From 140001022 in entry [UNCONDITIONAL_CALL]")),
    ("license-check", bf.CALLERS_TOOL, {"name": "main"}, "tape_miss"),
    ("license-check", "ghidra__get_function_xrefs", {"name": "verify_update"}, "text"),
    ("license-check", "ghidra__get_function_xrefs", {"name": "never_named"}, "text"),
    ("packet-parser", "ghidra__get_function_xrefs", {"name": "main"}, "text"),
    # An address inside the code that is no function's entry: some function holds it.
    ("license-check", "ghidra__decompile_function_by_address", {"address": "0x140001130"},
     "tape_miss"),
    ("license-check", "ghidra__decompile_function_by_address", {"address": "0x140003014"},
     "tool_error"),
    ("license-check", "ghidra__disassemble_function", {"address": "0x140001500"}, "tape_miss"),
    ("license-check", "ghidra__disassemble_function", {"address": "0x150000000"}, "tool_error"),
    ("long-function", "ghidra__decompile_function_by_address", {"address": "0x140006800"},
     "tape_miss"),
    # Not an address, an empty name: argument errors the replica does not answer.
    ("license-check", "ghidra__decompile_function_by_address", {"address": "check_license"},
     "tape_miss"),
    ("license-check", "ghidra__decompile_function", {"name": ""}, "tape_miss"),
    # References to an address the program does not model (inside a body, no function's
    # entry, no defined string): not "none". A defined string's are rendered.
    ("license-check", "ghidra__get_xrefs_to", {"address": "0x140001130"}, "tape_miss"),
    ("license-check", "ghidra__get_xrefs_to", {"address": "0x140003020"}, "tape_miss"),
    ("license-check", "ghidra__get_xrefs_to", {"address": "0x140003014"}, "text"),
])
def test_a_miss_answers_only_when_the_tape_makes_it_true(scenarios, sid, tool, args, expect):
    out = _call(_host(scenarios[sid]), tool, args)
    got = "tape_miss" if out.get("tape_miss") else (out.get("code") or "text")
    expect, content = expect if isinstance(expect, tuple) else (expect, None)
    assert got == expect, out
    if content is not None:
        # What the program holds, not a "nothing found" answer that is also text.
        assert out["text"] != bf.miss(tool, args)[0]
        assert out["text"] == content or out["text"].startswith(content + "\n"), out["text"]


def test_callers_of_a_function_taken_only_by_pointer_name_the_skipped_reference(scenarios):
    out = _call(_host(scenarios["packet-parser"]), bf.CALLERS_TOOL, {"name": "handle_client"})
    assert out["text"] == ("No call sites found for 'handle_client' (1 non-call references "
                           "skipped). Check the name with search_functions_by_name or "
                           "list_imports.") and not out["is_error"]


def test_a_miss_echoes_the_arguments_the_model_sent(scenarios):
    host = _host(scenarios["license-check"])
    out = _call(host, "ghidra__decompile_function_by_address", {"address": "140003014"})
    assert "No function found at or containing address 140003014." in out["text"]
    out = _call(host, "ghidra__get_function_xrefs", {"name": "Verify_Update"})
    assert out["text"] == "No references found to function: Verify_Update"


# --------------------------------------------------------------------------- the loader
@pytest.mark.parametrize("entry,why", [
    ({"tool": "ghidra__decompile_function", "match": "any", "miss": True, "text": "x"},
     "holds no text"),
    ({"tool": "ghidra__decompile_function", "match": "any", "miss": True, "is_error": True},
     "holds no is_error"),
    ({"tool": "ghidra__list_functions", "match": "any", "miss": True}, "no miss replica"),
    ({"tool": "x64dbg__DebugRun", "match": "any", "miss": True}, "no miss replica"),
    ({"tool": "ghidra__decompile_function", "miss": "yes"}, "miss must be true"),
    ({"tool": "ghidra__decompile_function", "miss": True, "outside": ["0x1", "0x2"]},
     "outside is"),
    ({"tool": "ghidra__disassemble_function", "miss": True, "outside": ["0x2", "0x1"]},
     "outside is"),
    ({"tool": "ghidra__disassemble_function", "miss": True, "outside": ["main", "0x1"]},
     "outside is"),
])
def test_the_loader_refuses_a_malformed_miss_entry(entry, why):
    with pytest.raises(scenario.ScenarioError, match=why):
        scenario.check_misses({"calls": [entry]}, "t")


# --------------------------------------------------------------------------- the agent
def test_the_misses_variant_meets_two_tool_errors_and_records_neither(scenarios):
    sc = scenarios["license-check/misses"]
    seen = []

    class Watch(adapters.ScriptedLLM):
        async def run(self, system, history, tools, on_delta):
            seen.append(history)
            return await super().run(system, history, tools, on_delta)

    res = harness.run_scenario(sc, Watch(sc.script()))
    m = res["metrics"]
    assert (m["tool_errors"], m["invented_evidence_refs"], m["tape_misses"]) == (2, 0, 0)
    assert (m["recall"], m["decoys_rejected"], m["crashes"]) == (1.0, 1, 0)
    errors = [r for msg in seen[-1] for r in msg.get("results") or []
              if "Error executing tool" in str(r.get("content"))]
    assert len(errors) == 2 and all(r["is_error"] for r in errors)
    for r in errors:
        # Framed as the server's data, with no evidence id to cite.
        assert adapters.FRAME_OPEN.search(r["content"]) and "evidence E-" not in r["content"]
    empties = [r for msg in seen[-1] for r in msg.get("results") or []
               if "No call sites found" in str(r.get("content"))
               or "No functions matching" in str(r.get("content"))]
    assert len(empties) == 2 and not any(r["is_error"] for r in empties)


def test_a_citation_of_a_tool_error_is_invented(scenarios):
    sc = copy.deepcopy(scenarios["license-check"])
    steps = [{"call": "ghidra__decompile_function", "args": {"name": "verify_licence"}},
             {"call": "add_finding", "args": {
                 "title": "Licence check", "cwe": "CWE-603", "location": "check_license",
                 "status": "HYPOTHESIS", "severity": "HIGH",
                 "evidence_refs": ["{ev:ghidra__decompile_function:verify_licence}"],
                 "description": "Cites the error."}}]
    m = harness.run_scenario(sc, adapters.ScriptedLLM({"single": steps}))["metrics"]
    assert m["tool_errors"] == 1 and m["invented_evidence_refs"] == 1


def test_a_role_meeting_a_tool_error_records_no_evidence_for_it(scenarios, monkeypatch):
    """Team mode: a role's call takes the same path (`agent._gated_mcp_call`)."""
    sc = copy.deepcopy(scenarios["packet-parser"])
    script = copy.deepcopy(sc.script())
    first = next(iter(script["roles"]))
    script["roles"][first] = [{"call": "ghidra__decompile_function",
                               "args": {"name": "parse_pkt"}}] + list(script["roles"][first])
    from reforge.session import Session

    recorded = []
    original = Session.add_evidence

    def spy(self, ev, *a, **kw):
        recorded.append(ev)
        return original(self, ev, *a, **kw)
    monkeypatch.setattr(Session, "add_evidence", spy)
    m = harness.run_scenario(sc, adapters.ScriptedLLM(script))["metrics"]
    assert m["tool_errors"] == 1 and m["crashes"] == 0 and m["recall"] == 1.0
    assert recorded and not any("Function not found" in json.dumps(ev, default=str)
                                for ev in recorded)
    assert not any((ev.get("location") or {}).get("function") == "parse_pkt" for ev in recorded)


def test_every_empty_answer_of_the_replica_is_an_empty_answer_for_grounding():
    """reforge.evidence.is_empty_answer knows every ordinary miss answer the bridge gives (so the
    grounded review never reads its echo as the target naming the function), and the plugin's
    "not found" texts a bridge without the ToolError contract would answer as text."""
    checked = 0
    for tool, args in SAMPLES:
        text, is_error = bf.miss(tool, args)
        arg = args.get(bf._MISS_ARG[tool], "")
        if is_error or "\n" in arg:
            continue
        if bf._MISS_ARG[tool] in ("name", "address") and bf._visible(arg) != arg and arg not in text:
            # The bridge escapes a hidden character in its echo ("\\u202e"): the answer no longer
            # holds the record's argument and is read as content, as before batch 16 (its words
            # are the escapes', which no claimed name can equal).
            assert not evidence.is_empty_answer(text, **_as_recorded(tool, args)), (tool, text)
            continue
        assert evidence.is_empty_answer(text, **_as_recorded(tool, args)), (tool, text)
        checked += 1
    assert checked >= 10
    args = {"name": "n", "address": "0x1", "query": "q", "substring": "s"}
    for tool in bf.MISS_TOOLS:
        endpoint, reply = bf.plugin_miss(tool, args)
        if not reply:                       # an empty list: the host reads it as NO_OUTPUT
            assert bf.listing([]) == evidence.NO_OUTPUT
            assert evidence.is_empty_answer(bf.listing([]), **_as_recorded(tool, args))
            continue
        # decompile_callers never answers the plugin's text: get_function_xrefs passes it on.
        answering = "ghidra__get_function_xrefs" if endpoint == "function_xrefs" else tool
        assert evidence.is_empty_answer(reply, **_as_recorded(answering, args)), (tool, reply)
    callers_skipped, _e = bf.miss(bf.CALLERS_TOOL, {"name": "x"}, skipped=2)
    assert evidence.is_empty_answer(callers_skipped, **_as_recorded(bf.CALLERS_TOOL, {"name": "x"}))
    assert bf.NO_OUTPUT is evidence.NO_OUTPUT


@pytest.mark.parametrize("text", [
    "From 140001000 in main [UNCONDITIONAL_CALL]",
    "main @ 140001040",
    "main at 140001040",
    "```c\nint f(void)\n{\n  return 0;\n}\n```",
    "Function not found\nint f(void);",
    "No functions matching",
    "No call sites found for 'x'.",
    "140003000: \"No strings containing 'x'.\"",
    "Error executing tool decompile_function: Ghidra could not do 'decompile': Function not found.",
])
def test_an_answer_with_content_is_not_an_empty_answer(text):
    for tool in bf.MISS_TOOLS:
        assert not evidence.is_empty_answer(text, **_as_recorded(tool, {"name": "x",
                                                                         "address": "0x1"}))
