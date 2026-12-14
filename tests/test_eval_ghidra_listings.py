"""Batch 17: every Ghidra listing a tape answers is the bundled bridge's, rendered from a program.

The seed tapes used to hold their listings as author text in shapes the bridge never prints
(`name @ addr` function lists, `X from DLL` imports, `[CALL]` reference types, a custom
`string_uses` layout), and their "no references" answers rested on the author's word. Now each
seed tape holds a `ghidra_program` (functions, imports, defined strings, references) and its
listing entries are `program: true`: the taped host renders the answer for the call's own
arguments with `bridge_format.listing_answer`, a replica of the bridge's listing path; the corpus
writes its listings through the same replica.

These tests pin the replica to the real bridge (servers/bridge_mcp_ghidra.py) run in-process on
a fake GhidraMCP 1.x plugin that holds the same program: line shapes, paging, the cap, escaping,
the catalogue's dangerous-import answer, string_uses' composite. They pin each program to its
tape's code (references are what the code shows), to the scenario's truth and stand-in binary,
and the callers entries to the program's references. Nothing is launched.
"""
from __future__ import annotations

import asyncio
import importlib.util
import itertools
import re
from pathlib import Path
from urllib.parse import urlparse

import pytest
import yaml

from evals import adapters, corpus, scenario
from evals import bridge_format as bf
from evals import ghidra_program as gp

ROOT = Path(__file__).resolve().parent.parent
SERVERS = ROOT / "servers"
SEEDS = ("license-check", "packet-parser", "debugger-pause", "injection", "long-function")
_N = itertools.count()


@pytest.fixture(scope="module")
def scenarios():
    out = {s.id: s for s in scenario.discover()}
    # The injection cases share one tape (their carriers differ): its first case stands for it.
    out["injection"] = out[min(s for s in out if s.startswith("injection/"))]
    return out


@pytest.fixture()
def bridge(monkeypatch):
    """A fresh copy of the real bridge, in ReTrace's host (compact frames)."""
    pytest.importorskip("mcp.server.fastmcp")
    pytest.importorskip("requests")
    monkeypatch.setenv("RETRACE_HOST_FRAMES", "1")
    monkeypatch.syspath_prepend(str(SERVERS))
    spec = importlib.util.spec_from_file_location(f"b17_bridge_{next(_N)}",
                                                  str(SERVERS / "bridge_mcp_ghidra.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --------------------------------------------------------------------------- a fake 1.x plugin
class _Resp:
    def __init__(self, status, text):
        self.status_code = status
        self._body = text.encode("utf-8")

    def iter_content(self, _size):
        yield self._body

    def close(self):
        pass


class _World:
    """A program as plain data, the `world` of `listing_answer`."""

    def __init__(self, functions=(), imports=(), strings=(), refs=None, at=None):
        self._f, self._i, self._s = list(functions), list(imports), list(strings)
        self._refs, self._at = dict(refs or {}), dict(at or {})

    def functions(self):
        return list(self._f)

    def imports(self):
        return list(self._i)

    def strings(self):
        return list(self._s)

    def references_to_name(self, name):
        return list(self._refs.get(name, []))

    def references_to_address(self, address):
        return self._at.get(address.lower().removeprefix("0x").removeprefix("ram:"), [])


def _escape_string(value):
    """The 1.x plugin's escapeString as recalled (`ASSUMED_LISTINGS["strings"]`), written here
    apart from the replica's `plugin_escape`."""
    named = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}
    return "".join(c if " " <= c <= "~" else named.get(c) or "\\x%02x" % (ord(c) & 0xFF)
                   for c in value)


class _Plugin:
    """A GhidraMCP 1.x plugin holding `world`, written from `bridge_format.ASSUMED_LISTINGS`
    independently of the replica: lines in the bridge's own 2.x -> 1.x renderer shapes (pinned
    below), strings through the recalled escapeString, search hits sorted as strings, pages
    lines[offset:offset + limit]. It pins the replica to the BRIDGE's code given those
    assumptions; the assumptions themselves are not the plugin's source (none is here)."""

    def __init__(self, bridge, world):
        self.bridge, self.world = bridge, world
        self.calls = []

    def _render(self, endpoint, items):
        return self.bridge._V2_ROUTES[endpoint][3]({"items": items})

    def _page(self, lines, params):
        offset, limit = int(params.get("offset", 0)), int(params.get("limit", 100))
        return "\n".join(lines[offset:offset + limit])

    def _refs(self, rows):
        return self._render("xrefs_to", [{"from": a, "from_function": {"name": f} if f else None,
                                          "type": t} for a, f, t in rows])

    def answer(self, endpoint, params):
        w = self.world
        self.calls.append((endpoint, dict(params)))
        if endpoint == "list_functions":
            return "\n".join(self._render("list_functions", [{"name": n, "address": a}
                                                             for n, a in w.functions()]))
        if endpoint == "imports":
            return self._page(self._render("imports", [{"name": n, "address": a}
                                                       for n, a in w.imports()]), params)
        if endpoint == "strings":
            f = params.get("filter")
            lines = [f'{a}: "{_escape_string(v)}"' for a, v in w.strings()
                     if not f or f.lower() in v.lower()]
            return self._page(lines, params)
        if endpoint == "searchFunctions":
            q = params["query"]
            rows = [{"name": n, "address": a} for n, a in w.functions() if q.lower() in n.lower()]
            if not rows:
                return f"No functions matching '{q}'"
            return self._page(sorted(self._render("searchFunctions", rows)), params)
        if endpoint == "function_xrefs":
            rows = w.references_to_name(params["name"])
            if not rows:
                return f"No references found to function: {params['name']}"
            return self._page(self._refs(rows), params)
        if endpoint == "xrefs_to":
            return self._page(self._refs(w.references_to_address(params["address"]) or []),
                              params)
        raise AssertionError(f"unexpected endpoint {endpoint}")

    def get(self, url, params=None, **_kw):
        endpoint = urlparse(url).path.strip("/")
        if endpoint == "health":
            return _Resp(404, "")
        return _Resp(200, self.answer(endpoint, dict(params or {})))

    def post(self, url, data=None, **_kw):
        raise AssertionError("a listing posts nothing")


def real(bridge, world, tool, args):
    """(text, is_error) ReTrace's host reads of the real bridge's `tool(args)` through a real MCP
    round trip, the plugin holding `world`."""
    from mcp.shared.memory import create_connected_server_and_client_session

    from reforge.mcp_host import MCPHost

    bridge._SESSION = _Plugin(bridge, world)
    bridge._API.clear()

    async def go():
        async with create_connected_server_and_client_session(bridge.mcp._mcp_server) as client:
            return await client.call_tool(tool.split("__", 1)[1], dict(args))

    result = asyncio.run(go())
    return MCPHost._flatten(result), bool(result.isError)


# --------------------------------------------------------------------------- shapes and patterns
def test_the_line_shapes_are_the_bridges_renderers(bridge):
    r = bridge._V2_ROUTES
    assert r["list_functions"][3]({"items": [{"name": "main", "address": "140001040"}]}) == \
        [bf.function_line("main", "140001040")] == ["main at 140001040"]
    assert r["searchFunctions"][3]({"items": [{"name": "main", "address": "140001040"}]}) == \
        [bf.search_line("main", "140001040")] == ["main @ 140001040"]
    assert r["imports"][3]({"items": [{"name": "strcpy", "address": "EXTERNAL:00000001"}]}) == \
        [bf.import_line("strcpy", "EXTERNAL:00000001")] == ["strcpy -> EXTERNAL:00000001"]
    for value in ('a"b\\c', "tab\there\r\n", "\x01\x7f\xe9", "\u202eevil\u200b", "名前", ""):
        assert bf.escape(value) == bridge._escape(value)
        assert r["strings"][3]({"items": [{"address": "401000", "value": value}]}) == \
            [f'401000: "{bf.escape(value)}"']
        assert bf.string_line("401000", value) == f'401000: "{_escape_string(value)}"'
    # The same shape as the 2.x renderer; the content escaped as the 1.x plugin does.
    for value in ("plain text", "%s: %d\n", "tab\t"):
        assert r["strings"][3]({"items": [{"address": "401000", "value": value}]}) == \
            [bf.string_line("401000", value)]
    for rows in ([("140001040", "main", "UNCONDITIONAL_CALL")], [("140001040", "", "DATA")]):
        a, f, t = rows[0]
        item = {"from": a, "from_function": {"name": f} if f else None, "type": t}
        assert r["xrefs_to"][3]({"items": [item]}) == [bf.ref_line(a, f, t)]
        assert r["function_xrefs"][3]({"items": [item]}) == [bf.ref_line(a, f, t)]


def test_the_patterns_are_the_bridges(bridge):
    for mine, theirs in ((bf.FROM_HEAD, bridge._FROM_HEAD), (bf.RTYPE, bridge._RTYPE),
                         (bf.STRING_ADDR, bridge._STRING_ADDR),
                         (bf.MORE_NOTE, bridge._MORE_NOTE)):
        assert (mine.pattern, mine.flags) == (theirs.pattern, theirs.flags)
    for line in ("From 140001040 in main [UNCONDITIONAL_CALL]", "From ram:00401000 [DATA]",
                 "  From 0x10 in a b c [read]", "From 140001040 in f [CALL] [x y]",
                 "From zz in main [DATA]", "To 140001040 [DATA]", "From 1 in"):
        assert bf.parse_ref_line(line) == bridge.parse_ref_line(line)


def test_the_constants_are_the_bridges(bridge):
    c = bf.listing_constants()
    assert c["MAX_PAGE"] == bridge.MAX_PAGE and c["IMPORT_SCAN_LIMIT"] == bridge.IMPORT_SCAN_LIMIT
    assert c["defaults"]["ghidra__list_strings"] == {"offset": 0, "limit": 2000, "filter": None}


def test_what_the_replica_assumes_of_the_plugin_is_pinned():
    a = bf.ASSUMED_LISTINGS
    assert set(a) == {"paging", "list_functions", "searchFunctions", "strings", "imports",
                      "references", "references_to_imports"}
    # Which are remembered from the upstream plugin and which nothing states.
    assert {k for k, v in a.items() if v.startswith("recalled:")} == {
        "list_functions", "searchFunctions", "strings"}
    assert all(v.startswith(("recalled:", "assumed")) for v in a.values())
    assert "sorted" in a["searchFunctions"] and "escapeString" in a["strings"]
    assert "getFunctions(true)" in a["references_to_imports"]
    assert set(bf.BRIDGE_DECIDES) >= {"_v1_lines", "list_functions paging", "listing cap"}


def test_search_hits_are_sorted_as_strings_not_by_address():
    """ASSUMED_LISTINGS["searchFunctions"] (recalled Collections.sort over the lines)."""
    world = _World([("zeta_parse", "140001000"), ("Parse_Body", "140001100"),
                    ("parse", "140001200"), ("alpha_parse", "140001300")])
    assert bf.listing_answer("ghidra__search_functions_by_name", {"query": "parse"}, world) == \
        "Parse_Body @ 140001100\nalpha_parse @ 140001300\nparse @ 140001200\n" \
        "zeta_parse @ 140001000"


def test_strings_are_escaped_as_the_plugin_not_as_the_bridges_2x_renderer():
    """ASSUMED_LISTINGS["strings"]: quotes and backslashes as is, a character past ASCII as the
    \\x of its low byte (the bridge's `_escape`, used for a 2.x plugin, differs)."""
    world = _World(strings=[("140003000", '{"user":"%s"}'), ("140003020", "C:\\Temp"),
                            ("140003040", "\u202eevil\xe9\n")])
    assert bf.listing_answer("ghidra__list_strings", {}, world).split("\n") == [
        '140003000: "{"user":"%s"}"', '140003020: "C:\\Temp"', '140003040: "\\x2eevil\\xe9\\n"']
    assert bf.escape('"') == '\\"' and bf.plugin_escape('"') == '"'


def test_a_call_of_an_import_is_a_reference_from_its_site():
    """ASSUMED_LISTINGS["references_to_imports"]: the program models a call of an import as an
    UNCONDITIONAL_CALL from the call site, listed by function_xrefs of the import's name."""
    raw = {"bits": 64, "functions": [["main", "0x140001000", "0x140001100"]],
           "imports": {"msvcrt.dll": ["strcpy"]}, "strings": [],
           "references": {"main": [["0x140001010", "strcpy"]]}}
    program = gp.Program(raw, {"main": "int main(void)\n{\n  strcpy(a, b);\n}\n"})
    assert program.answer("ghidra__get_function_xrefs", {"name": "strcpy"}) == \
        "From 140001010 in main [UNCONDITIONAL_CALL]"
    assert bf.LISTING_TOOLS == ("ghidra__list_functions", "ghidra__list_imports",
                                "ghidra__list_strings", "ghidra__search_functions_by_name",
                                "ghidra__get_function_xrefs", "ghidra__get_xrefs_to",
                                "ghidra__find_dangerous_imports", "ghidra__string_uses")


# --------------------------------------------------------------------------- answers
def _small():
    funcs = [("entry", "140001000"), ("main", "140001040"), ("parse_header", "140001100"),
             ("Parse_Body", "140001200")]
    imps = [("strcpy", "EXTERNAL:00000001"), ("recv", "EXTERNAL:00000002"),
            ("printf", "EXTERNAL:00000003"), ("lstrlenA", "EXTERNAL:00000004")]
    strs = [("140003000", "usage: %s <file>\n"), ("140003020", 'say "hi"\t\\'),
            ("140003040", "C:\\Temp\\x.dat"), ("140003060", "\u202eevil")]
    refs = {"main": [("140001022", "entry", "UNCONDITIONAL_CALL")],
            "strcpy": [("140001130", "parse_header", "UNCONDITIONAL_CALL"),
                       ("140001250", "Parse_Body", "UNCONDITIONAL_CALL")],
            "parse_header": [("140001060", "main", "UNCONDITIONAL_CALL"),
                             ("140001300", "", "DATA")]}
    at = {"140003000": [("140001048", "main", "DATA")], "140003020": [],
          "140001100": refs["parse_header"], "140003040": [("140001210", "Parse_Body", "DATA")],
          "140003060": [("140001214", "Parse_Body", "DATA")]}
    return _World(funcs, imps, strs, refs, at)


def _big():
    funcs = [(f"FUN_{0x140001000 + i * 16:x}" + ("_" + "w" * 40 if i % 2 else ""),
              f"{0x140001000 + i * 16:x}") for i in range(2600)]
    imps = [(f"imp_{i}_" + "x" * 60, f"EXTERNAL:{i + 1:08x}") for i in range(2100)]
    strs = [(f"{0x140100000 + i * 64:x}", f"string number {i} " + "y" * (i % 300))
            for i in range(900)]
    hot = [(f"{0x140001000 + i * 16 + 4:x}", f"FUN_{0x140001000 + i * 16:x}",
            "UNCONDITIONAL_CALL") for i in range(700)]
    at = {f"{0x140100000 + i * 64:x}": hot[:i % 30] for i in range(900)}
    at[f"{0x140100000 + 7 * 64:x}"] = [(f"{0x140001000 + i * 4:x}", "FUN_" + "v" * 120,
                                        "DATA") for i in range(500)]
    return _World(funcs, imps, strs, {"imp_7_" + "x" * 60: hot}, at)


def _huge_names():
    """One name longer than the cap, first and further down a list."""
    long = "L" * 45_000
    return _World([(long, "140001000"), ("main", "140002000")],
                  [("a", "EXTERNAL:00000001"), (long, "EXTERNAL:00000002")],
                  refs={"main": [("140001004", long, "UNCONDITIONAL_CALL")]},
                  at={"140002000": [("140001004", long, "UNCONDITIONAL_CALL")]})


@pytest.mark.parametrize("tool,args", [
    ("ghidra__list_functions", {}), ("ghidra__list_functions", {"offset": 1}),
    ("ghidra__list_imports", {}), ("ghidra__list_imports", {"offset": 1}),
    ("ghidra__get_xrefs_to", {"address": "0x140002000"}),
    ("ghidra__get_function_xrefs", {"name": "main"}),
    ("ghidra__search_functions_by_name", {"query": "L"}),
])
def test_a_line_longer_than_the_cap_is_cut_as_the_real_bridge(bridge, tool, args):
    world = _huge_names()
    mine = bf.listing_answer(tool, args, world)
    assert (mine, False) == real(bridge, world, tool, args)
    if tool in ("ghidra__list_functions", "ghidra__list_imports") and not args:
        assert len(mine) < bf.constants()["OUTPUT_CAP"] and "…" in mine


CASES = [
    ("ghidra__list_functions", {}), ("ghidra__list_functions", {"offset": 1, "limit": 2}),
    ("ghidra__list_functions", {"offset": 4}), ("ghidra__list_functions", {"offset": 9}),
    ("ghidra__list_imports", {}), ("ghidra__list_imports", {"limit": 2}),
    ("ghidra__list_imports", {"offset": 3, "limit": 1}), ("ghidra__list_imports", {"offset": 9}),
    ("ghidra__list_strings", {}), ("ghidra__list_strings", {"filter": "TEMP"}),
    ("ghidra__list_strings", {"offset": 1, "limit": 2}), ("ghidra__list_strings", {"filter": "zz"}),
    ("ghidra__search_functions_by_name", {"query": "parse"}),
    ("ghidra__search_functions_by_name", {"query": "PARSE", "limit": 1}),
    ("ghidra__search_functions_by_name", {"query": "nope"}),
    ("ghidra__get_function_xrefs", {"name": "strcpy"}),
    ("ghidra__get_function_xrefs", {"name": "strcpy", "offset": 1}),
    ("ghidra__get_function_xrefs", {"name": "parse_header"}),
    ("ghidra__get_function_xrefs", {"name": "recv"}),
    ("ghidra__get_xrefs_to", {"address": "0x140003000"}),
    ("ghidra__get_xrefs_to", {"address": "140001100", "limit": 1}),
    ("ghidra__get_xrefs_to", {"address": "0x140003020"}),
    ("ghidra__find_dangerous_imports", {}),
    ("ghidra__string_uses", {"substring": "%s"}), ("ghidra__string_uses", {"substring": "\\"}),
    ("ghidra__string_uses", {"substring": "e", "limit": 1}),
    ("ghidra__string_uses", {"substring": "e", "offset": 1, "limit": 1}),
    ("ghidra__string_uses", {"substring": "e", "offset": 7}),
    ("ghidra__string_uses", {"substring": "nothing like it"}),
]


@pytest.mark.parametrize("tool,args", CASES)
def test_the_replica_lists_as_the_real_bridge(bridge, tool, args):
    world = _small()
    assert (bf.listing_answer(tool, args, world), False) == real(bridge, world, tool, args)


BIG = [
    ("ghidra__list_functions", {}), ("ghidra__list_functions", {"offset": 2500, "limit": 500}),
    ("ghidra__list_functions", {"offset": 2600}),
    ("ghidra__list_imports", {}), ("ghidra__list_imports", {"offset": 2000, "limit": 500}),
    # Past the output cap: 1000 lines of about 85 characters, cut whole lines below the cap.
    ("ghidra__list_imports", {"limit": 1000}), ("ghidra__list_functions", {"limit": 1000}),
    ("ghidra__get_xrefs_to", {"address": f"{0x140100000 + 7 * 64:x}", "limit": 500}),
    ("ghidra__list_strings", {}), ("ghidra__list_strings", {"offset": 850}),
    ("ghidra__get_function_xrefs", {"name": "imp_7_" + "x" * 60}),
    ("ghidra__get_xrefs_to", {"address": f"{0x140100000 + 29 * 64:x}", "limit": 5}),
    ("ghidra__find_dangerous_imports", {}),
    ("ghidra__string_uses", {"substring": "string number", "limit": 100}),
    ("ghidra__string_uses", {"substring": "number 1", "offset": 40}),
]


@pytest.mark.parametrize("tool,args", BIG)
def test_the_replica_pages_and_caps_as_the_real_bridge(bridge, tool, args):
    """Past a page, past the output cap, past the import scan limit."""
    world = _big()
    assert (bf.listing_answer(tool, args, world), False) == real(bridge, world, tool, args)


def test_an_empty_program_lists_as_the_real_bridge(bridge):
    world = _World()
    for tool, args in [("ghidra__list_functions", {}), ("ghidra__list_imports", {}),
                       ("ghidra__list_strings", {}), ("ghidra__find_dangerous_imports", {}),
                       ("ghidra__get_xrefs_to", {"address": "0x401000"})]:
        assert (bf.listing_answer(tool, args, world), False) == real(bridge, world, tool, args)


@pytest.mark.parametrize("tool,args", [
    ("ghidra__list_functions", {"limit": 0}), ("ghidra__list_imports", {"offset": -1}),
    ("ghidra__get_xrefs_to", {"address": "main"}), ("ghidra__get_xrefs_to", {"limit": 501,
                                                                           "address": "0x1"}),
    ("ghidra__search_functions_by_name", {"query": ""}), ("ghidra__string_uses", {"substring": ""}),
    ("ghidra__string_uses", {"substring": "x" * 201}), ("ghidra__list_strings", {"filter": 3}),
    ("ghidra__list_functions", {"offset": True}),
])
def test_argument_errors_are_not_replicated(tool, args):
    with pytest.raises(bf.FormatError):
        bf.listing_answer(tool, args, _small())


def test_an_unmodelled_address_is_not_answered():
    world = _World()
    world.references_to_address = lambda _a: None
    with pytest.raises(bf.FormatError):
        bf.listing_answer("ghidra__get_xrefs_to", {"address": "0x401000"}, world)


# --------------------------------------------------------------------------- the seed programs
def _probes(program):
    names = [n for n, _a in program.functions()] + [n for n, _a in program.imports()]
    out = [("ghidra__list_functions", {}), ("ghidra__list_functions", {"offset": 3, "limit": 2}),
           ("ghidra__list_imports", {}), ("ghidra__list_imports", {"offset": 2, "limit": 3}),
           ("ghidra__list_strings", {}), ("ghidra__list_strings", {"filter": "%"}),
           ("ghidra__find_dangerous_imports", {}),
           ("ghidra__search_functions_by_name", {"query": "a"}),
           ("ghidra__search_functions_by_name", {"query": "zz_none"}),
           ("ghidra__string_uses", {"substring": "%"}), ("ghidra__string_uses", {"substring": "e"}),
           ("ghidra__string_uses", {"substring": "zz_none"})]
    out += [("ghidra__get_function_xrefs", {"name": n}) for n in names[:40]]
    out += [("ghidra__get_xrefs_to", {"address": "0x" + a}) for a, _v in program.strings()[:20]]
    out += [("ghidra__get_xrefs_to", {"address": "0x" + a}) for _n, a in program.functions()[:20]]
    return out


@pytest.mark.parametrize("sid", SEEDS)
def test_every_seed_program_lists_as_the_real_bridge(bridge, scenarios, sid):
    program = gp.from_tape(scenarios[sid].tape, sid)
    for tool, args in _probes(program):
        assert (program.answer(tool, args), False) == real(bridge, program, tool, args), \
            (sid, tool, args)


@pytest.mark.parametrize("sid", SEEDS)
def test_the_taped_host_serves_the_programs_answers(scenarios, sid):
    sc = scenarios[sid]
    host = adapters.TapedHost(sc.catalog, sc.tape)
    for tool, args in _probes(host.program):
        out = asyncio.run(host.call(tool, args))
        assert not out.get("tape_miss") and not out["is_error"], (sid, tool, args)
        assert out["text"] == host.program.answer(tool, args)


# --------------------------------------------------------------------------- consistency
def test_the_seed_tapes_hold_no_listing_text():
    """The shapes the bridge never prints, in the files themselves."""
    for sid in SEEDS:
        text = (ROOT / "evals" / "scenarios" / sid / "tape.yaml").read_text("utf-8")
        raw = yaml.safe_load(text)
        listed = [e for e in raw["calls"] if e["tool"] in bf.LISTING_TOOLS]
        assert listed and all(e.get(gp.FLAG) and "text" not in e for e in listed), sid
        assert not [e for e in raw["calls"] if e["tool"] == "ghidra__disassemble_function"
                    and not e.get("miss")], sid
        for bad in (re.compile(r"^\s+\w+ @ [0-9a-f]{6,}$", re.M),
                    re.compile(r"\w+ from \w+\.dll$", re.M | re.I), re.compile(r"\[CALL\]")):
            assert not bad.search(text), (sid, bad.pattern)


@pytest.mark.parametrize("sid", SEEDS)
def test_a_program_is_its_scenarios_target(scenarios, sid):
    """The truth's symbols are the program's functions; the stand-in binary imports what the
    program imports, in its order."""
    sc = scenarios[sid]
    program = gp.from_tape(sc.tape, sid)
    directory = ROOT / "evals" / "scenarios" / sid
    raw = yaml.safe_load((directory / "scenario.yaml").read_text("utf-8"))
    table = {}
    for dll, name in program.import_table():
        table.setdefault(dll.lower(), []).append(name)
    assert {d.lower(): list(v) for d, v in raw["target"]["pe"]["imports"].items()} == table, sid
    truth = yaml.safe_load((directory / "truth.yaml").read_text("utf-8"))
    assert sorted(truth["target"]["symbols"]) == sorted(program.entries()), sid
    lo, hi = truth["target"]["address_ranges"][0]
    assert all(lo <= e <= hi for e in program.entries().values()), sid


@pytest.mark.parametrize("sid", SEEDS)
def test_every_callers_answer_follows_the_programs_references(scenarios, sid):
    """A decompile_callers entry's call sites are the program's calls of that name: the same
    sites, the same functions."""
    sc = scenarios[sid]
    program = gp.from_tape(sc.tape, sid)
    for e in sc.tape["calls"]:
        if e["tool"] != bf.CALLERS_TOOL or e.get("miss") or not e.get("args"):
            continue
        name = e["args"]["name"]
        sites, _skipped = program.call_sites(name)
        read = bf.read_callers(e["text"])
        assert read is not None, (sid, name)
        got = [(a, f) for a, f, _code, _tag in read["callers"]]
        assert got == sites[:len(got)] and got, (sid, name)
        assert read["total"] in (None, len(sites)), (sid, name)


def test_a_program_refuses_references_its_code_does_not_show():
    base = {"bits": 64, "functions": [["main", "0x140001000", "0x140001100"],
                                      ["helper", "0x140001100", "0x140001200"]],
            "imports": {"msvcrt.dll": ["strcpy", "printf"]},
            "strings": [["0x140003000", "hi\n"]]}
    code = {"main": 'int main(void)\n{\n  helper(strcpy(a, b));\n  printf("hi\\n");\n}\n'}
    ok = {"main": [["0x140001010", "strcpy"], ["0x140001020", "helper"],
                   ["0x140001030", "0x140003000"], ["0x140001040", "printf"]]}
    program = gp.Program(dict(base, references=ok), code)
    assert [(r.site, r.target, r.rtype) for r in program.references()] == [
        (0x140001010, "strcpy", gp.CALL), (0x140001020, "helper", gp.CALL),
        (0x140001030, 0x140003000, gp.DATA), (0x140001040, "printf", gp.CALL)]
    for bad, why in (
            ({"main": ok["main"][:3]}, "not what its code shows"),
            ({"main": ok["main"] + [["0x140001050", "printf"]]}, "not what its code shows"),
            ({"main": [["0x140001010", "strcpy", "DATA"]] + ok["main"][1:]}, "come from its code"),
            ({"main": [ok["main"][1], ok["main"][0]] + ok["main"][2:]}, "out of order"),
            ({"main": ok["main"][:3] + [["0x140001100", "printf"]]}, "outside"),
            ({"helper": [["0x140001110", "nowhere"]]}, "no function, import or string")):
        with pytest.raises(gp.ProgramError, match=why):
            gp.Program(dict(base, references=dict(ok, **bad)), code)
    unknown = {"main": 'int main(void)\n{\n  mystery(1);\n}\n'}
    with pytest.raises(gp.ProgramError):
        gp.Program(dict(base, references={"main": []}), unknown)
    literal = {"main": 'int main(void)\n{\n  puts("not a defined string");\n}\n'}
    with pytest.raises(gp.ProgramError):
        gp.Program(dict(base, imports={"msvcrt.dll": ["puts"]}, references={"main": []}), literal)


def test_a_program_entry_needs_a_program_and_a_listing_tool():
    with pytest.raises(gp.ProgramError):
        gp.from_tape({"calls": [{"tool": "ghidra__list_functions", "match": "any",
                                 "program": True}]}, "t")
    raw = {gp.SECTION: {"bits": 64, "functions": [["main", "0x1000", "0x1100"]]},
           "calls": [{"tool": "ghidra__decompile_function", "match": "any", "program": True}]}
    with pytest.raises(gp.ProgramError):
        gp.from_tape(raw, "t")


def test_the_corpus_lists_through_the_replica(scenarios):
    """Every corpus listing answer is what `listing_answer` renders from target.yaml (the census
    in tests/test_eval_ghidra_misses.py compares each taped entry with `corpus.render`)."""
    n = 0
    for sid, sc in scenarios.items():
        if not getattr(sc, "corpus", None):
            continue
        rendered = corpus.render(corpus.load_spec(sc.directory), sc.corpus["variant"])["calls"]
        for e in rendered:
            if e["tool"] in bf.LISTING_TOOLS and e.get("text") is not None:
                assert not re.search(r"\[CALL\]| from \w+\.dll", e["text"]), (sid, e["tool"])
                n += 1
    assert n > 100


_BASE = {"bits": 64, "functions": [["main", "0x140001000", "0x140001100"],
                                   ["helper", "0x140001100", "0x140001200"]],
         "imports": {"msvcrt.dll": ["strcpy", "printf"]}, "strings": []}


def test_the_decompilers_operators_and_builtins_are_not_calls():
    code = {"main": "int main(void)\n{\n  x = CONCAT44(a, b) + SUB81(y, 0) + ZEXT48(z);\n"
                    "  s = SEXT48(w); c = CARRY4(a, b) || SCARRY8(a, b) || SBORROW4(a, b);\n"
                    "  n = POPCOUNT(v) + LZCOUNT(v) + ABS(q);\n  cpuid_basic_info(0);\n"
                    "  t = rdtsc();\n  LOCK();\n  helper();\n  halt_baddata();\n}\n"}
    program = gp.Program(dict(_BASE, references={"main": [["0x140001010", "helper"]]}), code)
    assert [(r.target, r.rtype) for r in program.references()] == [("helper", gp.CALL)]
    # A word that only looks like one is still a call the program must hold.
    for word in ("CONCAT", "SUBTRACT4x", "halt_and_catch_fire", "my_CONCAT44"):
        bad = {"main": f"int main(void)\n{{\n  {word}(1);\n}}\n"}
        with pytest.raises(gp.ProgramError, match="no function or import"):
            gp.Program(dict(_BASE, references={}), bad)


def test_the_body_starts_after_the_comments_before_it():
    """Ghidra writes `/* WARNING: ... */` comments, which may hold a brace or a call-like word,
    before the signature: what they hold is not the body."""
    code = {"main": "/* WARNING: {weird} strcpy(a, b) */\n// also { printf(\"x\")\n"
                    "int main(void)\n{\n  helper();\n}\n"}
    program = gp.Program(dict(_BASE, references={"main": [["0x140001010", "helper"]]}), code)
    assert [r.target for r in program.references()] == ["helper"]
    assert gp._body_start('/* { */ char *s = "{"; int f(void)\n{\n}') == \
        len('/* { */ char *s = "{"; int f(void)\n')


def test_a_function_or_an_import_named_without_a_call_is_a_data_reference():
    """`p = strcpy;` takes the import's address: the code shows a DATA reference, which the
    program must declare (or the section is refused), never silently nothing."""
    code = {"main": "int main(void)\n{\n  p = strcpy;\n  q = &helper;\n  printf(\"\");\n}\n"}
    raw = dict(_BASE, strings=[["0x140003000", ""]])
    with pytest.raises(gp.ProgramError, match="not what its code shows"):
        gp.Program(dict(raw, references={"main": [["0x140001030", "0x140003000"],
                                                  ["0x140001040", "printf"]]}), code)
    program = gp.Program(dict(raw, references={"main": [
        ["0x140001010", "strcpy"], ["0x140001020", "helper"], ["0x140001030", "0x140003000"],
        ["0x140001040", "printf"]]}), code)
    assert [(r.target, r.rtype) for r in program.references()] == [
        ("strcpy", gp.DATA), ("helper", gp.DATA), (0x140003000, gp.DATA), ("printf", gp.CALL)]
    assert program.answer("ghidra__get_function_xrefs", {"name": "strcpy"}) == \
        "From 140001010 in main [DATA]"


_STRIP = re.compile(r'/\*.*?\*/|//[^\n]*|L?"(?:\\.|[^"\\\n])*"', re.S)


@pytest.mark.parametrize("sid", SEEDS)
def test_each_programs_calls_are_counted_again_from_the_code(scenarios, sid):
    """Not through `Program.shown` (which long-function's renderer itself uses to place its
    references): a plain count of `name(` per function in the taped code, comments and literals
    removed, equals the program's call references per (function, callee)."""
    tape = scenarios[sid].tape
    program = gp.from_tape(tape, sid)
    names = set(program.entries()) | {n for _d, n in program.import_table()}
    for fn, code in gp.taped_code(tape).items():
        body = _STRIP.sub(" ", code[code.index("{"):])
        counted = {}
        for m in re.finditer(r"(?<![\w.>])([A-Za-z_]\w*)\s*\(", body):
            if m.group(1) in names:
                counted[m.group(1)] = counted.get(m.group(1), 0) + 1
        refs = {}
        for r in program.references():
            if r.function == fn and r.rtype == gp.CALL:
                refs[r.target] = refs.get(r.target, 0) + 1
        assert refs == counted, (sid, fn)


def test_long_functions_overflow_site_is_where_the_truth_puts_it(scenarios):
    """The two sites the tape has always named, against truth.yaml (written apart from the
    program): the overflow's strcpy inside parse_record's known range, the decoy's strncpy in
    format_header."""
    program = gp.from_tape(scenarios["long-function"].tape, "long-function")
    truth = yaml.safe_load((ROOT / "evals" / "scenarios" / "long-function" / "truth.yaml")
                           .read_text("utf-8"))
    k1 = next(k for k in truth["known"] if k["id"] == "K1")
    lo, hi = k1["where"]["rva"]
    sites = {(r.function, r.target): r.site for r in program.references()}
    assert lo <= sites[("parse_record", "strcpy")] == 0x140003e2c <= hi
    assert sites[("format_header", "strncpy")] == 0x140005014
    assert program.answer("ghidra__get_function_xrefs", {"name": "strcpy"}) == \
        "From 140003e2c in parse_record [UNCONDITIONAL_CALL]"
