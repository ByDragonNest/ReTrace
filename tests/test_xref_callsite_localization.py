"""W2-4: call-site localisation per sink, and no fabricated input sources.

`xref_enrich` is the only deterministic step that turns "sink X is imported" into "sink X is
called at A in F". Before W2-4 it sent grouped sink names ("memcpy, sprintf, strcpy") to Ghidra as
one symbol, treated the `_meta` row as a chain, kept one caller per sink, chose
`decompile_callers` on the bundled bridge, could not read Ghidra's own address format, and
`from_session` invented `argv[1]`/`getenv`/`recv` for a binary that imports no source.
"""
from __future__ import annotations

import asyncio
import time

import pytest

from reforge import evidence, source_to_sink as s2s, xref_enrich as xe
from reforge.engine import adapter


# --------------------------------------------------------------------------- stubs
class _Tool:
    def __init__(self, server, name, props=None):
        self.server = server
        self.name = name
        self.qualified = f"{server}__{name}"
        if props is not None:
            self.schema = {"type": "object", "properties": {p: {"type": "string"} for p in props}}


#: The xref-shaped tools of the bundled Ghidra bridge (servers/bridge_mcp_ghidra.py).
BRIDGE = [_Tool("ghidra", "decompile_callers", ["name", "limit"]),
          _Tool("ghidra", "get_function_xrefs", ["name", "offset", "limit"]),
          _Tool("ghidra", "get_xrefs_from", ["address", "offset", "limit"]),
          _Tool("ghidra", "get_xrefs_to", ["address", "offset", "limit"])]


class _Host:
    """Answers `get_function_xrefs` from `answers` ({symbol: text}); anything else is an error."""

    def __init__(self, answers, catalog=None):
        self.answers = answers
        self._catalog = catalog if catalog is not None else BRIDGE
        self.calls = []

    def catalog(self):
        return self._catalog

    async def call(self, qualified, args):
        self.calls.append((qualified, dict(args)))
        name = args.get("name") or args.get("symbol") or ""
        ans = self.answers.get(name, f"No references found to {name}")
        if isinstance(ans, dict):
            return ans
        return {"is_error": False, "text": ans}


class _Sess:
    target_profile = None
    target_path = None

    def __init__(self, imports, sid="xref-w24"):
        self.id = sid
        self.static_imports = imports


def _run(coro):
    return asyncio.run(coro)


def _ref(addr, func, rtype="UNCONDITIONAL_CALL"):
    return f"From {addr} in {func} [{rtype}]"


# --------------------------------------------------------------------------- grouped sinks
def test_two_of_three_grouped_sinks_are_located_with_their_own_function_and_address():
    """The proposal's acceptance test: a grouped row "memcpy, sprintf, strcpy" with a host that
    resolves memcpy and strcpy gives localized == 2, per-symbol function and address."""
    host = _Host({"memcpy": _ref("00401234", "FUN_00401200"),
                  "strcpy": _ref("0040a010", "parse_request")})
    r = _run(xe.enrich_chains(_Sess(["recv", "memcpy", "sprintf", "strcpy"]), host))

    assert r["localized"] == 2
    assert r["sinks_queried"] == 3
    located = [c for c in r["chains"] if c.get("callsite")]
    by_sink = {c["sink"]: c for c in located}
    assert set(by_sink) == {"memcpy", "strcpy"}
    assert (by_sink["memcpy"]["function"], by_sink["memcpy"]["callsite"]) == \
        ("FUN_00401200", "0x401234")
    assert (by_sink["strcpy"]["function"], by_sink["strcpy"]["callsite"]) == \
        ("parse_request", "0x40a010")
    summary = next(c for c in r["chains"] if not c.get("callsite"))
    assert summary["sink"] == "memcpy, sprintf, strcpy"
    assert summary["localized"] == "2/3"
    assert summary["tier"] == s2s.TIER_CAPABILITY


def test_each_symbol_is_queried_once_and_never_as_a_comma_joined_name():
    host = _Host({})
    _run(xe.enrich_chains(_Sess(["recv", "getenv", "memcpy", "sprintf", "strcpy"]), host))
    names = [a["name"] for _, a in host.calls]
    assert sorted(names) == ["memcpy", "sprintf", "strcpy"], names   # memcpy is in two groups
    assert not any("," in n for n in names)


def test_the_meta_row_is_not_a_chain():
    host = _Host({})
    r = _run(xe.enrich_chains(_Sess(["recv", "memcpy"]), host))
    assert not any(c.get("_meta") for c in r["chains"])
    assert all(c.get("sink") for c in r["chains"])


def test_located_rows_come_first_and_the_capability_summaries_stay():
    host = _Host({"memcpy": _ref("00401234", "FUN_00401200")})
    r = _run(xe.enrich_chains(_Sess(["recv", "getenv", "memcpy", "CreateProcessW"]), host))
    tiers = [c["tier"] for c in r["chains"]]
    first_capability = tiers.index(s2s.TIER_CAPABILITY)
    assert all(t == s2s.TIER_PATH for t in tiers[:first_capability])
    assert all(t == s2s.TIER_CAPABILITY for t in tiers[first_capability:])
    assert r["callsites"] == 1


def test_one_row_per_call_site_even_when_the_sink_is_in_several_source_groups():
    """memcpy is reachable from string and from bytes sources: one row per CODE LOCATION, with
    the other group's sources kept as candidates, not one row per source group."""
    host = _Host({"memcpy": _ref("00401234", "FUN_00401200")})
    r = _run(xe.enrich_chains(_Sess(["recv", "getenv", "memcpy"]), host))
    located = [c for c in r["chains"] if c.get("callsite")]
    assert len(located) == 1
    row = located[0]
    sources = set(xe.split_sinks(row["source"])) | set(row.get("other_candidate_sources", []))
    assert sources == {"recv", "getenv"}


# --------------------------------------------------------------------------- what a lead claims
def test_a_located_row_is_a_path_tier_lead_with_a_precise_location_and_nothing_more():
    host = _Host({"strcpy": _ref("0040a010", "FUN_0040a000")})
    r = _run(xe.enrich_chains(_Sess(["GetCommandLineW", "strcpy"]), host))
    row = next(c for c in r["chains"] if c.get("callsite"))
    assert row["tier"] == s2s.TIER_PATH
    assert row["location"] == "FUN_0040a000 @ 0x40a010"
    assert adapter._PRECISE_LOC.search(row["location"]), "the engine must read it as a call site"
    assert row["confidence"] <= s2s._TIER_CEILING[s2s.TIER_PATH]
    assert row["dataflow_traced"] is False and row["confirmed_dynamic"] is False
    assert row["argument"] == "dest"
    assert "strcpy called at FUN_0040a000 @ 0x40a010" in row["notes"]
    assert "not traced" in row["notes"]


def test_located_rows_are_not_findings():
    """A located call site is evidence of a call site. Nothing here may create a finding: those
    enter through intake.admit() only."""
    class _S(_Sess):
        findings: list = []
    sess = _S(["recv", "memcpy"])
    _run(xe.enrich_chains(sess, _Host({"memcpy": _ref("00401234", "FUN_00401200")})))
    assert sess.findings == []


# --------------------------------------------------------------------------- no fabricated sources
@pytest.mark.parametrize("imports", [["memcpy", "strcpy"], ["WinExec"], ["LoadLibraryA"],
                                     ["memcpy", "strcpy", "CreateProcessW", "fopen"]])
def test_a_binary_with_no_source_import_gets_no_invented_source(imports):
    rows = [c for c in s2s.from_session(_Sess(imports)) if not c.get("_meta")]
    assert rows, "the sinks are real and must still be listed"
    for row in rows:
        assert row["source"] == ""
        assert row["source_kind"] == "unknown"
        assert row["tier"] == s2s.TIER_CAPABILITY
        assert row["confidence"] <= 0.20
        for invented in ("recv", "argv", "getenv"):
            assert invented not in row["source"].lower()
    named = {s for r in rows for s in xe.split_sinks(r["sink"])}
    assert named == set(imports)


def test_a_sink_only_call_site_names_no_source_and_ranks_below_a_sourced_one():
    host = _Host({"strcpy": _ref("0040a010", "FUN_0040a000")})
    bare = _run(xe.enrich_chains(_Sess(["strcpy"]), host))
    sourced = _run(xe.enrich_chains(_Sess(["GetCommandLineW", "strcpy"]), host))
    b = next(c for c in bare["chains"] if c.get("callsite"))
    s = next(c for c in sourced["chains"] if c.get("callsite"))
    assert b["source"] == "" and "other_candidate_sources" not in b
    assert "no recognised input source" in b["notes"]
    assert b["tier"] == s2s.TIER_PATH
    assert b["confidence"] < s["confidence"]


def test_sources_are_only_the_imported_ones():
    rows = [c for c in s2s.from_session(_Sess(["GetCommandLineW", "memcpy"]))
            if not c.get("_meta")]
    assert {r["source"] for r in rows} == {"GetCommandLineW"}


# --------------------------------------------------------------------------- per-sink cap
def test_the_per_sink_cap_keeps_ten_call_sites_and_says_how_many_were_omitted():
    text = "\n".join(_ref(f"{0x401000 + i * 0x10:08x}", f"FUN_{0x401000 + i * 0x10:08x}")
                     for i in range(12))
    r = _run(xe.enrich_chains(_Sess(["recv", "memcpy"]), _Host({"memcpy": text})))
    located = [c for c in r["chains"] if c.get("callsite")]
    assert len(located) == xe.DEFAULT_SITES_PER_SINK == 10
    assert r["truncated"] == {"memcpy": 2}
    summary = next(c for c in r["chains"] if not c.get("callsite"))
    assert summary["callsites_truncated"] == {"memcpy": 2}


def test_the_per_sink_cap_is_configurable():
    text = "\n".join(_ref(f"{0x401000 + i:08x}", "FUN_00401000") for i in range(5))
    r = _run(xe.enrich_chains(_Sess(["recv", "memcpy"]), _Host({"memcpy": text}),
                              max_sites_per_sink=3))
    assert r["callsites"] == 3 and r["truncated"] == {"memcpy": 2}
    assert r["max_sites_per_sink"] == 3


# --------------------------------------------------------------------------- tool choice
def test_the_bundled_bridge_is_asked_by_name_through_get_function_xrefs():
    """By name alone the picker chose `decompile_callers` (decompiled C full of constants)."""
    host = _Host({})
    assert xe._find_xref_tool(host) == "ghidra__get_function_xrefs"
    _run(xe.enrich_chains(_Sess(["recv", "memcpy"]), host))
    assert host.calls == [("ghidra__get_function_xrefs", {"name": "memcpy"})]


def test_tools_that_need_an_address_or_answer_the_wrong_question_are_not_used():
    only_wrong = [t for t in BRIDGE if t.name != "get_function_xrefs"]
    assert xe._find_xref_tool(_Host({}, catalog=only_wrong)) is None
    x64 = [_Tool("x64dbg", "XrefGet", ["addr"])]
    assert xe._find_xref_tool(_Host({}, catalog=x64)) is None


def test_a_tool_without_a_schema_still_gets_every_name_spelling():
    host = _Host({}, catalog=[_Tool("ghidra", "find_references")])
    _run(xe.enrich_chains(_Sess(["recv", "memcpy"]), host))
    assert host.calls[0][1] == {"name": "memcpy", "symbol": "memcpy", "function": "memcpy"}


# --------------------------------------------------------------------------- what counts
def test_ghidra_reference_lines_are_read_without_0x():
    sites, other = xe._parse_xrefs(_ref("00401234", "FUN_00401200") + "\n"
                                   + _ref("ram:0040ABCD", "main", "COMPUTED_CALL"), "memcpy")
    assert [(s["function"], s["callsite"]) for s in sites] == \
        [("FUN_00401200", "0x401234"), ("main", "0x40abcd")]
    assert other == 0


def test_a_thunk_and_a_pointer_reference_are_not_call_sites_but_a_tail_call_is():
    text = "\n".join([_ref("00405000", "memcpy", "UNCONDITIONAL_JUMP"),     # the sink's thunk
                      _ref("00406010", "FUN_00406000", "DATA"),            # pointer taken
                      _ref("00407020", "FUN_00407000", "UNCONDITIONAL_JUMP")])  # tail call
    sites, other = xe._parse_xrefs(text, "memcpy")
    assert [s["callsite"] for s in sites] == ["0x407020"]
    assert other == 2
    host = _Host({"memcpy": text})
    r = _run(xe.enrich_chains(_Sess(["recv", "memcpy"]), host))
    row = next(c for c in r["chains"] if c.get("callsite"))
    assert "jumped to (tail call)" in row["notes"]
    assert r["other_references"] == 2


@pytest.mark.parametrize("answer", [
    {"is_error": True, "text": "From 00401234 in FUN_00401200 [UNCONDITIONAL_CALL]"},
    "Request failed: HTTPConnectionPool(host='127.0.0.1', port=8080) 0x401234",
    "Error 500: lookup failed at 0x401234",
])
def test_a_failed_query_locates_nothing_and_says_so(answer):
    r = _run(xe.enrich_chains(_Sess(["recv", "memcpy"]), _Host({"memcpy": answer})))
    assert r["localized"] == 0 and r["callsites"] == 0
    assert r["query_errors"] == ["memcpy"]


def test_an_address_inside_an_identifier_is_not_a_call_site():
    assert xe._parse_xrefs("call from fake_0x41414141 handler")[0] == []


def test_ghidra_names_without_0x_are_not_mistaken_for_addresses_in_generic_lines():
    assert xe._parse_xrefs("FUN_00401200 has no references")[0] == []


def _cpu_seconds(fn) -> float:
    t0 = time.process_time()
    fn()
    return time.process_time() - t0


@pytest.mark.parametrize("line", [
    "From " + "a" * 200_000,
    "From ram" + "_" * 200_000 + ":00401234",
    "0x" + "1" * 200_000,
    "fake_" * 50_000 + "0x4141",
    "From 00401234 in " + "x" * 200_000 + " [",
])
def test_parsing_hostile_xref_output_is_linear(line):
    """Function names come from the target: a 1 MB line must not make the parser quadratic."""
    text = "\n".join([line] * 4)
    quarter = _cpu_seconds(lambda: xe._parse_xrefs(text[: len(text) // 4], "memcpy"))
    full = _cpu_seconds(lambda: xe._parse_xrefs(text, "memcpy"))
    assert full < 3.0
    assert full < 8.0 * max(quarter, 0.05)


# --------------------------------------------------------------------------- evidence and graph
def test_each_located_call_site_cites_a_host_produced_tool_record(tmp_path):
    from reforge.session import Session

    sess = Session("xref-w24-evidence", "xref")
    sess.static_imports = ["recv", "memcpy", "strcpy"]
    host = _Host({"memcpy": _ref("00401234", "FUN_00401200")})
    r = _run(xe.enrich_chains(sess, host))
    row = next(c for c in r["chains"] if c.get("callsite"))
    assert len(row["evidence_refs"]) == 1
    rec = next(e for e in sess.evidence if e["id"] == row["evidence_refs"][0])
    assert rec["produced_by"] == evidence.PRODUCED_BY_HOST
    assert evidence.is_tool_record(rec) and evidence.is_host_produced(rec)
    assert rec["tool_name"] == "ghidra__get_function_xrefs"
    assert rec[evidence.RUNTIME_FLAG] is False, "an xref is static: never runtime proof"
    assert "FUN_00401200" in rec["raw_excerpt"]
    # strcpy had no reference: no record for it.
    assert len(sess.evidence) == 1


def test_the_graph_records_the_call_and_no_invented_flow():
    from reforge import evidence_graph as eg

    sess = _Sess(["recv", "memcpy"], sid="xref-w24-graph")
    sess.target_profile = {"file": "t.exe", "sha256": "ab" * 32}
    _run(xe.enrich_chains(sess, _Host({"memcpy": _ref("00401234", "FUN_00401200")})))
    g = eg.for_session(sess)
    calls = g.query_edges("FUNCTION_CALLS_IMPORT")
    assert any(e["attrs"].get("callsite") == "0x401234" for e in calls)
    assert not g.query_edges("SOURCE_FLOWS_TO_SINK"), \
        "no flow from any source was established, so none may be recorded"


def test_no_host_degrades_to_the_candidate_rows():
    r = _run(xe.enrich_chains(_Sess(["memcpy", "strcpy"]), None))
    assert r["localized"] == 0 and r["callsites"] == 0
    assert r["chains"] and all(c["source"] == "" for c in r["chains"])


# --------------------------------------------------------------------------- the benchmark layer
def _fixture(name):
    from benchmarks import corpus
    return next(f for f in corpus.fixtures() if f.name == name)


def test_the_benchmark_stub_layer_locates_every_declared_call_site():
    from benchmarks import run as runner

    imports = ["GetCommandLineW", "getenv", "recv", "memcpy", "strncpy", "sprintf",
               "CreateProcessW", "LoadLibraryW", "malloc", "fopen", "CreateFileW", "ReadFile"]
    report = runner._score_chains(_fixture("pe_ordinary_program.exe"), {"imports": imports})
    assert report["chain_violations"] == []
    assert report["callsites_declared"] == report["callsites_located"] == 4
    assert report["callsite_rows"] == 4


def test_the_benchmark_flags_a_call_site_nobody_declared(monkeypatch):
    """The stub answers with one more reference than the fixture declares: the extra located
    row must be reported, not counted."""
    from benchmarks import run as runner

    fx = _fixture("pe_ordinary_program.exe")
    fx.callsites = {"memcpy": [("0x401234", "FUN_00401200")]}
    lying = {"memcpy": [("0x401234", "FUN_00401200"), ("0x409999", "FUN_00409990")]}
    original = runner.StubXrefHost.__init__
    monkeypatch.setattr(runner.StubXrefHost, "__init__",
                        lambda self, callsites: original(self, lying))

    report = runner._score_chains(fx, {"imports": ["recv", "memcpy"]})
    assert any("nothing declares" in v for v in report["chain_violations"])
    assert report["callsites_located"] == 1


def test_the_benchmark_flags_a_fabricated_source(monkeypatch):
    from benchmarks import run as runner

    def invent(imports):
        rows = s2s.build_candidate_chains(["recv"], ["strcpy"], all_symbols=imports)
        return rows

    monkeypatch.setattr(s2s, "candidate_chains", invent)
    report = runner._score_chains(_fixture("pe_vulnerable_components.exe"),
                                  {"imports": ["strcpy", "sprintf", "WinExec"]})
    assert any("no input source is imported" in v for v in report["chain_violations"])
    assert any("names source 'recv'" in v for v in report["chain_violations"])


def test_the_benchmark_gate_fails_when_localisation_regresses():
    from benchmarks import run as runner

    base = {"summary": {"precision": 1, "recall": 1, "f1": 1, "false_positives": 0, "crashes": 0,
                        "chain_rows_total": 24, "callsite_localization_recall": 1.0,
                        "callsites_located": 5, "callsite_rows_total": 5,
                        "latency_ms": {"p95": 1.0}}}
    cur = {"summary": {**base["summary"], "callsite_localization_recall": 0.0,
                       "callsites_located": 0},
           "stability": {"deterministic": True}}
    problems = runner.compare(cur, base)
    assert any("recall regressed" in p for p in problems)
    assert any("located call sites fell" in p for p in problems)
    noisier = {"summary": {**base["summary"], "callsite_rows_total": 9},
               "stability": {"deterministic": True}}
    assert any("rows rose" in p for p in runner.compare(noisier, base))
