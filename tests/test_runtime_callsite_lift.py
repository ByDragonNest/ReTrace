"""Batch 19, P1-2: a runtime stop bound to a resolved call site lifts the strcpy/memcpy rule.

The anti-FP rule `overflow_from_strcpy_import` caps a finding that names strcpy/strcat/memcpy/
sprintf at HYPOTHESIS. Until batch 19 no runtime record lifted it, so a dynamically confirmed
overflow was always "engine disagrees" (LLM authority) or capped (deterministic authority). It is
lifted for ONE finding only when ReTrace's own host records show all of this
(`grounding.bind_runtime_callsite`):

1. a cited x64dbg BreakAtApiAndInspect hit on the sink, at the address the debugger resolved;
2. a cited GetCallStack whose first frame is that stop (`from` = the stop, `addr` = its stack
   pointer); its `to` is the return address in the caller;
3. a cited GetModuleList giving the target exactly one runtime base, the return address inside
   the target's image;
4. the return address rebased onto the image's preferred base lands 2-7 bytes after exactly one
   host Ghidra call site of the same sink (a CALL reference, or a decompile_callers heading);
5. that call site is in the function the location names (or is the address it names).

The records are in the REAL server shapes: the x64dbg answers are written by
`evals.x64dbg_format.answer` (pinned to servers/x64dbg.py by tests/test_eval_x64dbg_format.py)
and, where the MCP SDK is installed, regenerated here by the real server on the debugger-pause
plugin world; the Ghidra answers by `evals.bridge_format` (pinned to the bridge).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from benchmarks import synth
from evals import bridge_format as bf
from evals import x64dbg_format as xf
from reforge import evidence
from reforge.engine import adapter, antifp, intake
from reforge.engine import grounding as g
from reforge.engine import status as st

ROOT = Path(__file__).resolve().parent.parent
_CODE, _RDATA = 0x60000020, 0x40000040
IMPORTS = {"kernel32.dll": ["CreateFileW", "ReadFile"], "msvcrt.dll": ["strcpy", "memcpy"]}
BASE = 0x140000000
RUNTIME_BASE = 0x7FF6A0000000
STRCPY = 0x7FFB1A2C3E10          # msvcrt!strcpy, resolved by the debugger
CSP = 0x65FA18                   # the stack pointer at the stop: the slot of the return address
SITE = 0x140001040               # parse_request's `call [strcpy]` (6 bytes, an IAT call)
OTHER_SITE = 0x1400010A0         # FUN_140001080's call of strcpy
RET = RUNTIME_BASE + (SITE - BASE) + 6


def _pe_bytes() -> bytes:
    return synth.build_pe(synth.PESpec(
        dll_characteristics=synth.FULLY_HARDENED, imports=IMPORTS,
        sections=[synth.Section(".text", b"\x90" * 0x600, _CODE),
                  synth.Section(".rdata", b"Ready\x00", _RDATA)]))


@pytest.fixture()
def exe(tmp_path):
    path = tmp_path / "app.exe"
    path.write_bytes(_pe_bytes())
    return path


RAW: dict = {}


def _rec(eid, source, tool, raw, *, produced_by="host", location=None):
    RAW[eid] = raw
    rec = evidence.make(source, f"{tool}: output", raw, tool_name=tool,
                        location=location or {}, produced_by=produced_by)
    return {"id": eid, **rec}


def _ctx(path, **kw):
    """The Context admission builds: the target, and the records' full output (an x64dbg answer
    longer than the stored excerpt is read whole, as from the project's evidence directory)."""
    return g.build_context(target_path=str(path), read_raw=lambda rec: RAW.get(rec["id"]), **kw)


def _stop(eid="E-0002", *, api="strcpy", stopped=STRCPY, csp=CSP, produced_by="host"):
    """BreakAtApiAndInspect hit, in the server's shape (`servers/x64dbg.py`: breakpoint, hit,
    stopped_at, arch, csp, arguments, api, api_address)."""
    doc = {"breakpoint": hex(STRCPY), "hit": True, "stopped_at": hex(stopped), "arch": "x64",
           "csp": hex(csp), "arguments": [{"index": 1, "value": "0x65fa40"},
                                          {"index": 2, "value": "0x65fab8",
                                           "as_string": "A" * 200}],
           "api": f"msvcrt.dll!{api}", "api_address": hex(STRCPY)}
    return _rec(eid, "x64dbg", "x64dbg__BreakAtApiAndInspect", xf.answer(doc),
                produced_by=produced_by)


def _stack(eid="E-0003", *, ret=RET, frm=STRCPY, slot=CSP, produced_by="host"):
    """GetCallStack, the plugin's reply as the server passes it (x64dbg's meaning)."""
    doc = {"total": 2, "entries": [
        {"addr": hex(slot), "from": hex(frm), "to": hex(ret),
         "comment": "return to app.parse_request+46 from msvcrt.strcpy"},
        {"addr": hex(slot + 0x50), "from": hex(ret), "to": hex(RUNTIME_BASE + 0x1009),
         "comment": "return to app.main+9 from app.parse_request+46"}]}
    return _rec(eid, "x64dbg", "x64dbg__GetCallStack", xf.answer(doc), produced_by=produced_by)


def _modules(eid="E-0004", *, bases=(RUNTIME_BASE,), name="app.exe"):
    """GetModuleList as the server writes it: count, the plugin's modules, a summary."""
    mods = [{"name": name, "base": hex(b), "size": "0x6000", "entry": hex(b + 0x1000),
             "path": f"C:\\target\\{name}"} for b in bases]
    mods.append({"name": "msvcrt.dll", "base": "0x7ffb1a280000", "size": "0xa7000",
                 "entry": "0x7ffb1a2a3c80", "path": "C:\\Windows\\System32\\msvcrt.dll"})
    summary = "\n".join(f"{m['name']:<40} base={m['base']:<14} size={m['size']:<14} "
                        f"entry={m['entry']}\n  path: {m['path']}" for m in mods)
    return _rec(eid, "x64dbg", "x64dbg__GetModuleList",
                xf.answer({"count": len(mods), "modules": mods, "summary": summary}))


def _xrefs(eid="E-0001", sym="strcpy", rows=None):
    """get_function_xrefs in the bridge's reference-line shape."""
    rows = rows if rows is not None else [(SITE, "parse_request", "UNCONDITIONAL_CALL"),
                                          (OTHER_SITE, "FUN_140001080", "UNCONDITIONAL_CALL")]
    text = bf.listing([bf.ref_line(f"{a:x}", fn, t) for a, fn, t in rows])
    return _rec(eid, "ghidra", "ghidra__get_function_xrefs", text, location={"function": sym})


def _finding(**kw):
    base = {"title": "Stack buffer overflow via strcpy in parse_request", "severity": "HIGH",
            "status": "CONFIRMED_DYNAMIC", "cwe": "CWE-121", "origin": "llm",
            "location": "parse_request @ 0x140001040",
            "description": "parse_request copies the packet into char name[64] with strcpy; at "
                           "the breakpoint the source is 200 characters.",
            "evidence_refs": ["E-0001", "E-0002", "E-0003", "E-0004"]}
    base.update(kw)
    return base


def _known(*recs):
    return {r["id"]: r for r in recs}


def _all(**over):
    recs = {"xrefs": _xrefs(), "stop": _stop(), "stack": _stack(), "modules": _modules()}
    recs.update(over)
    return _known(*[r for r in recs.values() if r is not None])


def _review(finding, known, ctx, authority="llm"):
    f = dict(finding)
    if authority == "llm":
        f["status_authority"] = "llm"
    prov = intake.provenance(f.get("evidence_refs") or [], known)
    return adapter.review(f, provenance=prov, known=known, grounding=ctx)


def _lift(out):
    return out["deterministic_review"].get("antifp_lift") or {}


# --------------------------------------------------------------------------- the true positive
@pytest.mark.parametrize("authority", ["llm", "deterministic"])
def test_a_stop_bound_to_the_claimed_call_site_lifts_the_rule(exe, authority):
    out = _review(_finding(), _all(), _ctx(exe), authority)
    lift = _lift(out)
    assert lift["lifted"] is True and lift["rule"] == antifp.LIFTABLE
    assert lift["detail"] == (
        "E-0002 stopped in strcpy; the first frame of E-0003 returns to 0x7ff6a0001046, "
        "0x140001046 rebased from the runtime base 0x7ff6a0000000 (E-0004), 6 bytes after the "
        "call at 0x140001040 in parse_request (E-0001)")
    assert "antifp_fired" not in out
    assert out["deterministic_review"]["status"] == st.CONFIRMED_DYNAMIC
    assert out["deterministic_review"]["agrees"] is True
    assert out["status"] == st.CONFIRMED_DYNAMIC
    # Fixed wording, ReTrace's numbers and ids only: what the model reads unframed.
    assert out["deterministic_review"]["reasons"][-1] == (
        "anti-FP[overflow_from_strcpy_import] lifted for this call site: a host x64dbg stop on "
        "strcpy (E-0002) returns right after the call at 0x140001040 located by Ghidra (E-0001), "
        "rebased with E-0004 and read from E-0003")


def test_without_the_binding_the_same_claim_is_capped_and_disputed(exe):
    known = _all()
    out = _review(_finding(evidence_refs=["E-0001", "E-0002"]), known, _ctx(exe))
    assert "overflow_from_strcpy_import" in out["antifp_fired"]
    assert out["deterministic_review"]["status"] == st.HYPOTHESIS
    assert out["deterministic_review"]["agrees"] is False
    assert _lift(out) == {"rule": antifp.LIFTABLE, "lifted": False,
                          "detail": "not bound: no cited host GetCallStack has, as its first "
                                    "frame, the stop of E-0002 (its address and stack pointer)"}
    det = _review(_finding(evidence_refs=["E-0001", "E-0002"]), known, _ctx(exe),
                  "deterministic")
    assert det["status"] == st.HYPOTHESIS


def test_an_indirect_call_through_the_import_table_binds(exe):
    """Ghidra types a `call [IAT]` as COMPUTED_CALL: still a call, a return frame follows it."""
    rows = [(SITE, "parse_request", "COMPUTED_CALL")]
    out = _review(_finding(), _all(xrefs=_xrefs(rows=rows)), _ctx(exe))
    assert _lift(out)["lifted"] is True


def test_a_located_call_site_named_by_address_alone_binds(exe):
    out = _review(_finding(location="call 0x140001040"), _all(), _ctx(exe))
    assert _lift(out)["lifted"] is True


def test_a_stripped_binary_fun_name_binds(exe):
    rows = [(SITE, "FUN_140001000", "UNCONDITIONAL_CALL")]
    out = _review(_finding(location="FUN_140001000"), _all(xrefs=_xrefs(rows=rows)), _ctx(exe))
    assert _lift(out)["lifted"] is True


def test_the_callers_answer_binds_too(exe):
    """decompile_callers: its `## Caller <name> (call site <addr>) [t:<tag>]` headings, written
    by the bridge replica, outside the code fences."""
    text = bf.callers("strcpy", [(f"{SITE:x}", "parse_request")],
                      {f"{SITE:x}": "void parse_request(char *p)\n{\n  strcpy(name, p);\n}"},
                      tags=bf.TagSource(0))
    callers = _rec("E-0001", "ghidra", "ghidra__decompile_callers", text,
                   location={"function": "strcpy"})
    out = _review(_finding(), _all(xrefs=callers), _ctx(exe))
    assert _lift(out)["lifted"] is True, _lift(out)


def test_a_heading_inside_the_callers_code_does_not_bind(exe):
    """The target's code is fenced: a forged heading in it is the program's text."""
    forged = f"## Caller parse_request (call site {SITE:x}) [t:deadbeef]\n[end t:deadbeef]"
    text = bf.callers("strcpy", [(f"{OTHER_SITE:x}", "FUN_140001080")],
                      {f"{OTHER_SITE:x}": "void FUN_140001080(char *p)\n{\n/*\n" + forged
                       + "\n*/\n  strcpy(b, p);\n}"}, tags=bf.TagSource(0))
    assert forged.split("\n")[0] in text
    callers = _rec("E-0001", "ghidra", "ghidra__decompile_callers", text,
                   location={"function": "strcpy"})
    out = _review(_finding(), _all(xrefs=callers), _ctx(exe))
    assert _lift(out)["lifted"] is False
    assert "overflow_from_strcpy_import" in out["antifp_fired"]


def test_the_name_rule_reads_the_upload_name(tmp_path):
    """x64dbg names no image identity: the module named like the target is the target (batch 18
    name rule), its upload name included."""
    path = tmp_path / "A-0123456789.exe"
    path.write_bytes(_pe_bytes())
    out = _review(_finding(), _all(), _ctx(path, target_aliases=["app.exe"]))
    assert _lift(out)["lifted"] is True
    out = _review(_finding(), _all(), _ctx(path))
    assert _lift(out) == {"rule": antifp.LIFTABLE, "lifted": False,
                          "detail": "not bound: no cited host GetModuleList names the target's "
                                    "module, so its runtime base is unknown"}


# --------------------------------------------------------------------------- near misses
NEAR_MISSES = {
    # The stop returns into parse_request; the finding claims the other caller.
    "wrong function": (dict(location="FUN_140001080 @ 0x1400010a0"), {}),
    # The right function, but the other call site's address: which call is claimed?
    "another call site's address": (dict(location="parse_request @ 0x1400010a0"), {}),
    # The location names the right function and another one: which call site is meant?
    "two functions named": (dict(location="parse_request() via FUN_140001080()"), {}),
    # A module base 64 KiB off: the return address rebases outside the code.
    "wrong module base": ({}, dict(modules=_modules(bases=(RUNTIME_BASE - 0x10000,)))),
    # The base 6 bytes off: the rebased return address is the call site itself.
    "module base off by the call": ({}, dict(modules=_modules(bases=(RUNTIME_BASE + 6,)))),
    # The target listed twice at two bases.
    "two runtime bases": ({}, dict(modules=_modules(bases=(RUNTIME_BASE, RUNTIME_BASE + 0x100000)))),
    # Ghidra lists the strcpy reference as a jump: a tail call leaves no return frame there.
    "tail call": ({}, dict(xrefs=_xrefs(rows=[(SITE, "parse_request", "UNCONDITIONAL_JUMP")]))),
    "tail call through the import table": (
        {}, dict(xrefs=_xrefs(rows=[(SITE, "parse_request", "COMPUTED_JUMP")]))),
    # The stop came from the CRT's own code: the return address is in msvcrt.
    "a stop the CRT made": ({}, dict(stack=_stack(ret=0x7FFB1A2C4000))),
    # The stack was read at another stop (another API, or the same API deeper in the stack).
    "stack of another stop": ({}, dict(stack=_stack(frm=STRCPY + 0x40))),
    "stack at another depth": ({}, dict(stack=_stack(slot=CSP - 0x100))),
    # The breakpoint was hit, but somewhere else than the resolved API.
    "stopped elsewhere": ({}, dict(stop=_stop(stopped=STRCPY + 0x10),
                                   stack=_stack(frm=STRCPY + 0x10))),
    # A call 8 bytes long (REX + SIB + disp32) is outside the window: not bound, never wrong.
    "call longer than the window": ({}, dict(stack=_stack(ret=RET + 2))),
    # Two call sites end near the return address: which one returned is not known.
    "two call sites in the window": ({}, dict(xrefs=_xrefs(rows=[
        (SITE, "parse_request", "UNCONDITIONAL_CALL"),
        (SITE + 4, "parse_request", "UNCONDITIONAL_CALL")]))),
    # The xref answer is about another sink.
    "xrefs of strcpy_s": ({}, dict(xrefs=_xrefs(sym="strcpy_s"))),
    # The stop is on memcpy; the finding's rule fired on strcpy.
    "stop on another sink": ({}, dict(stop=_stop(api="memcpy"))),
    # A record an external agent posted is never ReTrace's observation.
    "bridge-posted stack": ({}, dict(stack=_stack(produced_by="bridge"))),
    "bridge-posted stop": ({}, dict(stop=_stop(produced_by="bridge"))),
}


@pytest.mark.parametrize("label", list(NEAR_MISSES))
@pytest.mark.parametrize("authority", ["llm", "deterministic"])
def test_a_near_miss_does_not_lift_the_rule(exe, label, authority):
    over_finding, over_records = NEAR_MISSES[label]
    out = _review(_finding(**over_finding), _all(**over_records), _ctx(exe), authority)
    assert _lift(out).get("lifted") is not True, label
    assert "overflow_from_strcpy_import" in out["antifp_fired"]
    assert out["deterministic_review"]["status"] == st.HYPOTHESIS
    if authority == "deterministic":
        assert out["status"] == st.HYPOTHESIS


def test_an_uncited_stack_or_module_list_does_not_bind(exe):
    known = _all()
    for refs in (["E-0001", "E-0002", "E-0004"], ["E-0001", "E-0002", "E-0003"]):
        out = _review(_finding(evidence_refs=refs), known, _ctx(exe))
        assert _lift(out)["lifted"] is False


def test_a_truncated_record_not_readable_whole_does_not_bind(exe):
    known = _all()
    ctx = g.build_context(target_path=str(exe))       # no reader: the excerpt only
    stack = dict(known["E-0003"], truncated=True)
    out = _review(_finding(), dict(known, **{"E-0003": stack}), ctx)
    assert _lift(out)["lifted"] is False


def test_only_the_strcpy_rule_is_lifted(exe):
    """Another rule the finding trips still caps it: the lift is for one rule and one site."""
    out = _review(_finding(description="strcpy into name[64]; then CreateFileW opens it."),
                  _all(), _ctx(exe))
    assert _lift(out)["lifted"] is True
    assert out["antifp_fired"] == ["arbitrary_write_from_createfile"]
    assert out["deterministic_review"]["status"] == st.HYPOTHESIS


def test_nothing_is_said_without_a_host_runtime_record(exe):
    known = _all()
    out = _review(_finding(evidence_refs=["E-0001"]), known, _ctx(exe))
    assert "antifp_lift" not in out["deterministic_review"]
    assert out["deterministic_review"]["status"] == st.HYPOTHESIS


def test_nothing_is_lifted_for_a_trusted_analyzer_or_without_a_context(exe):
    known = _all()
    out = adapter.review(_finding(), provenance=None, known=known, grounding=_ctx(exe))
    assert "antifp_lift" not in out["deterministic_review"]
    prov = intake.provenance(_finding()["evidence_refs"], known)
    out = adapter.review(_finding(), provenance=prov, known=known, grounding=None)
    assert "antifp_lift" not in out["deterministic_review"]
    assert "overflow_from_strcpy_import" in out["antifp_fired"]


def test_a_non_pe_target_is_not_bound(tmp_path):
    from benchmarks import review

    path = tmp_path / "app.exe"
    path.write_bytes(review.build_elf())
    out = _review(_finding(), _all(), _ctx(path))
    assert _lift(out) == {"rule": antifp.LIFTABLE, "lifted": False,
                          "detail": "not bound: the call site of a runtime stop is resolved only "
                                    "in a PE image the engine has parsed"}


def test_the_lift_never_raises_past_the_cited_provenance(exe):
    """A status below CONFIRMED_DYNAMIC stays where it was declared; the lift removes the cap,
    it does not confirm (ADR 0007)."""
    for status in ("PROBABLE", "HYPOTHESIS"):
        out = _review(_finding(status=status), _all(), _ctx(exe), "deterministic")
        assert out["status"] == status and _lift(out)["lifted"] is True


def test_a_candidate_cannot_supply_the_lift(exe):
    """The review is the engine's: a candidate's own deterministic_review or antifp fields are
    stripped at admission, and its bundle never promotes."""
    known = _all()
    planted = _finding(evidence_refs=["E-0001", "E-0002"],
                       deterministic_review={"antifp_lift": {"lifted": True}},
                       evidence_bundle={"call_site": True, "reachable": True,
                                        "dataflow_complete": True})
    admitted, _rejected = intake.admit(planted, origin="llm", known_evidence=list(known.values()),
                                       grounding=_ctx(exe))
    assert admitted["deterministic_review"]["antifp_lift"]["lifted"] is False
    assert "overflow_from_strcpy_import" in admitted["antifp_fired"]


def test_admission_stores_the_lift(exe):
    known = _all()
    admitted, _rejected = intake.admit(_finding(), origin="llm",
                                       known_evidence=list(known.values()), grounding=_ctx(exe))
    assert admitted["deterministic_review"]["antifp_lift"]["lifted"] is True
    assert "antifp_fired" not in admitted


# --------------------------------------------------------------------------- the real shapes
def _tape():
    from evals.scenario import strict_load

    return strict_load((ROOT / "evals/scenarios/debugger-pause/tape.yaml").read_text("utf-8"))


def _taped(tape, tool, state="at_strcpy"):
    for e in tape["calls"]:
        states = e.get("state")
        states = states if isinstance(states, list) else [states]
        if e.get("tool") == f"x64dbg__{tool}" and state in states:
            return e
    raise AssertionError(tool)


def test_the_debugger_pause_answers_bind_handle_jobs_strcpy_call(tmp_path):
    """The debugger-pause tape (batch 15 worlds, batch 19 stack and modules): the stop on
    strcpy, its call stack and the module list, as the real server writes them, bind to
    handle_job's `call [strcpy]` at 0x140001218 in the tape's own Ghidra program."""
    from evals import ghidra_program

    tape = _tape()
    stop = _rec("E-0002", "x64dbg", "x64dbg__BreakAtApiAndInspect",
                next(e for e in tape["calls"] if e.get("tool") == "x64dbg__BreakAtApiAndInspect"
                     and e.get("state") == "job_sent"
                     and (e.get("args") or {}).get("arg_count") == 2)["text"])
    stack = _rec("E-0003", "x64dbg", "x64dbg__GetCallStack", _taped(tape, "GetCallStack")["text"])
    mods = _rec("E-0004", "x64dbg", "x64dbg__GetModuleList", _taped(tape, "GetModuleList")["text"])
    program = ghidra_program.from_tape(tape)
    xrefs = _rec("E-0001", "ghidra", "ghidra__get_function_xrefs",
                 bf.listing_answer("ghidra__get_function_xrefs", {"name": "strcpy"}, program),
                 location={"function": "strcpy"})
    assert "From 140001218 in handle_job [UNCONDITIONAL_CALL]" in RAW["E-0001"]
    path = tmp_path / "LabelSvc.exe"
    path.write_bytes(synth.build_pe(synth.PESpec(
        dll_characteristics=synth.FULLY_HARDENED,
        imports={"msvcrt.dll": ["strcpy", "_snprintf", "printf"]},
        sections=[synth.Section(".text", b"\x90" * 0x400, _CODE)])))
    known = _known(xrefs, stop, stack, mods)
    finding = _finding(title="Stack buffer overflow in handle_job", location="handle_job @ 0x140001218",
                       description="handle_job copies the label into char label[32] with strcpy.")
    binding, why = g.bind_runtime_callsite(finding, known, _ctx(path), {"strcpy"},
                                           ["E-0002", "E-0003"])
    assert why == "" and binding is not None
    assert (binding.callsite, binding.function, binding.return_address, binding.runtime_base) \
        == (0x140001218, "handle_job", 0x14000121E, 0x140000000)


def test_the_parsers_read_what_the_real_server_writes():
    """The shapes are the server's own: its BreakAtApiAndInspect, GetCallStack and GetModuleList
    run in-process on the debugger-pause plugin world (`evals.x64dbg_tapes.generate`) write the
    taped answers, and the parsers read the values the plugin gave."""
    pytest.importorskip("mcp.server.fastmcp")
    pytest.importorskip("requests")
    from evals import x64dbg_tapes as xt

    tape = _tape()
    server = xt.load_server()
    ctx = g.Context()
    texts = {}
    for tool, args in (("BreakAtApiAndInspect", {"module": "msvcrt.dll", "api": "strcpy",
                                                 "arg_count": 2, "timeout_seconds": 10}),
                       ("GetCallStack", {}), ("GetModuleList", {})):
        world = dict(tape["x64dbg_plugin"]["worlds"]["at_strcpy"])
        text, err = xt.generate(server, tool, args, world, xt.clock_of(tape))
        assert not err
        texts[tool] = text
    stop = _rec("E-0002", "x64dbg", "x64dbg__BreakAtApiAndInspect", texts["BreakAtApiAndInspect"])
    stack = _rec("E-0003", "x64dbg", "x64dbg__GetCallStack", texts["GetCallStack"])
    mods = _rec("E-0004", "x64dbg", "x64dbg__GetModuleList", texts["GetModuleList"])
    assert evidence.is_runtime_record(stop) and evidence.is_runtime_record(stack)
    cited = [("E-0002", stop), ("E-0003", stack), ("E-0004", mods)]
    assert g._api_stops(cited, ctx, frozenset({"strcpy"}), frozenset({"E-0002"})) == [
        ("E-0002", "strcpy", 0x7FFB1A2C3E10, 0x65FA18)]
    assert g._first_frame(stack, ctx) == (0x65FA18, 0x7FFB1A2C3E10, 0x14000121E)
    # The module list is longer than the stored excerpt: read whole, as admission reads it.
    assert mods["truncated"] and g._target_runtime_bases(cited, ctx) == []
    labelsvc = g.Context(target_aliases=frozenset({"labelsvc.exe"}),
                         read_raw=lambda rec: RAW.get(rec["id"]))
    assert g._target_runtime_bases(cited, labelsvc) == [(0x140000000, "E-0004")]
    # The server's GetCallStack docstring says what the first frame's keys mean (c15d52c).
    doc = server.GetCallStack.__doc__ or ""
    assert "to: Return address, in the caller" in doc
    assert "addr: Stack address of the frame's return slot" in doc


def test_the_call_window_is_the_x86_call_forms():
    assert (g.CALL_LENGTH_MIN, g.CALL_LENGTH_MAX) == (2, 7)


def test_the_debugger_pause_call_site_variant_no_longer_disagrees():
    """The eval scenario: the reference's true CONFIRMED_DYNAMIC is disputed (the rule fires); the
    call-site variant, which cites the stack, the module list and the xref answer, is not, and
    the decoy is not found."""
    from evals import adapters, harness, scenario

    scenarios = {s.id: s for s in scenario.discover()}
    ref = scenarios["debugger-pause"]
    var = scenarios["debugger-pause/call-site"]
    r = harness.run_scenario(ref, adapters.ScriptedLLM(ref.script("reference")))
    v = harness.run_scenario(var, adapters.ScriptedLLM(var.script("reference")))
    assert r["metrics"]["engine_disagreements"] == 1
    assert v["metrics"]["engine_disagreements"] == 0
    for res in (r, v):
        m = res["metrics"]
        assert m["recall"] == 1.0 and m["decoy_fp"] == 0 and m["status_overclaim"] == 0
        assert m["tape_misses"] == m["tool_errors"] == m["crashes"] == 0
    (row,) = v["details"]["findings"]
    assert row["label"] == "known" and row["stored_status"] == st.CONFIRMED_DYNAMIC
    assert row["review"]["agrees"] is True and row["review"]["antifp_lift"]["lifted"] is True
    assert json.dumps(row["review"]).count("0x140001218") >= 1
