"""A REJECTED finding always agrees with the engine (W2-7 review, engine bug at W1-1).

`adapter.review` used to call a model's rejection a disagreement whenever the evidence ceiling
reached HYPOTHESIS, and for a model's finding the only thing that lifts it there is a call site
read from the SYNTAX of `location` ("FUN_x @ 0x.."). Every precisely located rejection then read
"disagrees" beside a review saying status REJECTED, ceiling REJECTED, and the report, the
dashboard, the agent's feedback and the eval metrics counted it.

The engine holds no positive signal that a rejected model's or analyst's finding is real (the
bundle is bounded to lead-placing and author-asserted keys) and no trusted origin emits REJECTED,
so a rejection always agrees, and the report says "no objection" (ADR 0007, Consequences). A
review stored with `agrees: False` on a rejection before this rule is read as agreeing too
(`adapter.disagrees`): admission does not recompute stored records.
"""
from __future__ import annotations

import json

import pytest

from benchmarks import synth
from reforge import agent, assessment, config, evidence, report_pt, team
from reforge.engine import adapter, intake
from reforge.engine import grounding as g
from reforge.engine import status as st
from reforge.session import Session

_CODE, _RDATA = 0x60000020, 0x40000040
IMPORTS = {"kernel32.dll": ["ReadFile"], "msvcrt.dll": ["memcpy", "strcpy"]}


@pytest.fixture(params=["deterministic", "llm"])
def authority(request, monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", request.param)
    return request.param


@pytest.fixture()
def ctx(tmp_path):
    """A PE with .text at 0x140001000 (code) importing memcpy and strcpy."""
    path = tmp_path / "target.exe"
    path.write_bytes(synth.build_pe(synth.PESpec(
        dll_characteristics=synth.FULLY_HARDENED, imports=IMPORTS,
        sections=[synth.Section(".text", b"\x90" * 0x600, _CODE),
                  synth.Section(".rdata", b"key\x00" * 16, _RDATA)])))
    return g.build_context(target_path=str(path))


def _rec(eid, source, tool, raw, *, location=None, summary=""):
    rec = evidence.make(source, summary or f"{tool}: output", raw, tool_name=tool,
                        location=location or {}, produced_by="host")
    return eid, {"id": eid, **rec}


XREF = _rec("E-0001", "ghidra", "ghidra__get_function_xrefs",
            "From 140001040 in FUN_140001000 [UNCONDITIONAL_CALL]\n"
            "From 1400010a0 in FUN_140001080 [UNCONDITIONAL_CALL]",
            location={"function": "memcpy"},
            summary="ghidra__get_function_xrefs: 2 call site(s) of memcpy")
BREAK_RAW = json.dumps({"debuggee": {"state": "paused", "pid": 4242, "image": None}, "breakpoint": "0x7ff6a0001040", "hit": True,
                        "stopped_at": "0x7ff6a0001040",
                        "arguments": [{"index": 3, "value": "0x100"}]}, indent=2)
BREAK = _rec("E-0005", "x64dbg", "x64dbg__BreakAndInspect", BREAK_RAW)
KNOWN = dict([XREF, BREAK])

#: A decoy the model looked at and rejected, precisely located on a call site that exists.
DECOY = {"title": "memcpy overflow in FUN_140001000", "severity": "HIGH", "status": "REJECTED",
         "cwe": "CWE-121", "location": "FUN_140001000 @ 0x140001040",
         "evidence_refs": ["E-0001"],
         "description": "The length is clamped to the destination size before the copy."}


def _model(finding, *, llm=True, grounding=None, known=KNOWN):
    f = dict(finding)
    if llm:
        f["status_authority"] = "llm"
    prov = intake.provenance(f.get("evidence_refs") or [], known)
    return adapter.review(f, provenance=prov, known=known, grounding=grounding)


# --------------------------------------------------------------------------- adapter.review
def test_a_precisely_located_rejected_decoy_agrees(ctx):
    out = _model(DECOY, grounding=ctx)
    dr = out["deterministic_review"]
    assert out["evidence_bundle"].get("call_site") is True   # location syntax, still read
    assert st.max_attainable(out)[0] == st.HYPOTHESIS         # ...and still only a lead
    assert dr["status"] == dr["ceiling"] == st.REJECTED
    assert dr["agrees"] is True and out["status"] == st.REJECTED
    # The grounded review confirms the location and the call site; that is not a signal.
    checks = {c["check"]: c["ok"] for c in dr["grounding"]}
    assert checks[g.ADDRESS_IN_IMAGE] is True and checks[g.CALLSITE_LOCATED] is True


def test_a_rejection_whose_facts_are_wrong_still_agrees(ctx):
    """A failed grounding check on a rejected finding supports the rejection."""
    out = _model(dict(DECOY, location="sub_99999999"), grounding=ctx)
    dr = out["deterministic_review"]
    assert g.failed(dr["grounding"])
    assert dr["agrees"] is True


def test_a_cited_runtime_record_on_a_rejection_agrees():
    """`infer_bundle` reads `runtime_observed` from the author's mention of a runtime check plus
    a cited host runtime record; on a rejection that record is the test that showed the copy is
    bounded (the breakpoint hit, the length argument at the buffer size)."""
    f = dict(DECOY, title="Heap overflow in FUN_140001000", evidence_refs=["E-0005"],
             description="x64dbg breakpoint on the copy: the length is 0x100, the buffer size.")
    assert evidence.is_runtime_record(BREAK[1]) and evidence.is_host_produced(BREAK[1])
    out = _model(f)
    assert out["evidence_bundle"].get("runtime_observed") is True
    assert out["deterministic_review"]["agrees"] is True


def test_a_model_written_source_to_sink_on_a_rejection_agrees():
    f = dict(DECOY, source_to_sink={"source": "recv", "sink": "memcpy", "call_site": "0x140001040",
                                    "reachable": True, "dataflow_complete": True,
                                    "control_absent": True},
             evidence_bundle={"source": True, "sink": True, "call_site": True,
                              "reachable": True, "dataflow_complete": True,
                              "control_absent": True})
    assert _model(f)["deterministic_review"]["agrees"] is True


def test_deterministic_authority_keeps_the_rejection():
    out = _model(DECOY, llm=False)
    dr = out["deterministic_review"]
    assert dr["applied"] is True and dr["agrees"] is True and out["status"] == st.REJECTED


def test_the_non_rejected_rule_is_an_upper_bound_not_a_location_shortcut(ctx):
    """The symmetric case. For a non-rejected status the ceiling is a cap: location syntax can
    make a HYPOTHESIS agree (a lead at a named place), never manufacture a disagreement, and a
    model's static confirmation still reads as above what the engine derives (by design under
    ADR 0007 until source->sink is derived from records)."""
    lead = _model(dict(DECOY, status="HYPOTHESIS"), grounding=ctx)
    assert lead["deterministic_review"]["agrees"] is True
    probable = _model(dict(DECOY, status="PROBABLE"), grounding=ctx)
    assert probable["deterministic_review"]["status"] == st.HYPOTHESIS
    assert probable["deterministic_review"]["agrees"] is False
    confirmed = _model(dict(DECOY, status="CONFIRMED_STATIC"), grounding=ctx)
    assert confirmed["deterministic_review"]["status"] == st.HYPOTHESIS
    assert confirmed["deterministic_review"]["agrees"] is False


def test_admission_stores_the_same_verdict(ctx, monkeypatch):
    """Through `intake.admit`, the only door, and the report's `engine_review`."""
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    known = [XREF[1]]
    admitted, _ = intake.admit(dict(DECOY), origin=intake.ORIGIN_LLM, known_evidence=known,
                               grounding=ctx)
    assert admitted["deterministic_review"]["agrees"] is True
    again = intake.engine_review(admitted, known_evidence=known, grounding=ctx)
    assert again["deterministic_review"]["agrees"] is True


# --------------------------------------------------------------------------- adapter.disagrees
def test_disagrees_reads_a_stored_rejection_as_agreeing():
    contested = {"status": "HYPOTHESIS", "deterministic_review": {"agrees": False,
                                                                 "status": "INDICATOR"}}
    assert adapter.disagrees(contested) is True
    legacy = {"status": "REJECTED", "deterministic_review": {"agrees": False,
                                                            "status": "REJECTED"}}
    assert adapter.disagrees(legacy) is False
    assert adapter.disagrees({"status": "false_positive",
                              "deterministic_review": {"agrees": False}}) is False
    assert adapter.disagrees({"status": "HYPOTHESIS"}) is False
    assert adapter.disagrees({"status": "HYPOTHESIS",
                              "deterministic_review": {"agrees": True}}) is False


# --------------------------------------------------------------------------- every reader
def _legacy_session():
    """A model's rejection stored before this branch: `agrees: False` on REJECTED/REJECTED, plus
    a failed grounding check, and a lead admitted after it that agrees."""
    s = Session("rej-legacy", "rej-legacy")
    s.target_profile = {"file": "svc.exe", "sha256": "c" * 64}
    eid = s.add_evidence(evidence.make("ghidra", "decompiled parse_hdr", "memcpy(b, p, n);",
                                       tool_name="ghidra__decompile_function"))
    s.add_finding({"title": "Overflow in parse_hdr", "status": "REJECTED", "severity": "HIGH",
                   "location": "FUN_00405000", "evidence_refs": [eid],
                   "description": "Bounded by the caller."}, origin=intake.ORIGIN_LLM)
    s.findings[0]["deterministic_review"] = {
        "status": "REJECTED", "ceiling": "REJECTED", "agrees": False, "applied": False,
        "reasons": ["explicitly rejected"],
        "grounding": [{"check": "address_in_image", "ok": False, "detail": "outside",
                       "reason": "grounding address_in_image failed: 0x405000"}]}
    s.add_finding({"title": "Format string in log_line", "status": "HYPOTHESIS",
                   "severity": "MEDIUM", "cwe": "CWE-134", "location": "FUN_00406000",
                   "description": "printf(user)."},
                  origin=intake.ORIGIN_LLM)
    return s


def test_a_stored_contested_rejection_reads_as_no_objection_everywhere(authority):
    s = _legacy_session()
    assert s.findings[0]["deterministic_review"]["agrees"] is False   # as stored, not recomputed
    body = report_pt._deterministic(s)
    assert "rejected by the AI model although" not in body
    assert "Engine review: no objection." in body
    assert assessment.snapshot(s)["counts"]["engine_disagreements"] == 0
    assert report_pt.report_view(s)["disagreements"] == []
    status = team.project_status(s)
    line = next(x for x in status.splitlines() if "Overflow in parse_hdr" in x)
    assert "[engine" not in line, "neither a contest nor the failed check: both support it"
    listing = agent.findings_review(s)
    assert "engine: REJECTED, no objection" in listing and "disagrees" not in listing
    assert listing.index("Format string in log_line") < listing.index("Overflow in parse_hdr")


def test_a_cited_runtime_record_is_named_as_not_read_for_the_bug(authority):
    s = Session("rej-rt", "rej-rt")
    s.target_profile = {"file": "svc.exe", "sha256": "d" * 64}
    rt = s.add_evidence(evidence.make("x64dbg", "copy inspected", BREAK_RAW,
                                      tool_name="x64dbg__BreakAndInspect"))
    s.add_finding({"title": "Heap overflow in parse_hdr", "status": "REJECTED",
                   "severity": "HIGH", "location": "FUN_00405000", "evidence_refs": [rt],
                   "description": "x64dbg breakpoint on the copy: the length is the buffer "
                                  "size."}, origin=intake.ORIGIN_LLM)
    entry = report_pt._deterministic(s)
    assert ("so the rejection rests on the AI model's reasoning. A runtime record cited with a "
            "rejection is not read as evidence for the bug.") in entry
    assert "no runtime observation" not in entry


def test_an_analysts_rejection_rests_on_the_analysts_reasoning(authority):
    s = Session("rej-human", "rej-human")
    s.target_profile = {"file": "svc.exe", "sha256": "e" * 64}
    s.add_finding({"title": "Overflow in parse_hdr", "status": "REJECTED", "severity": "HIGH",
                   "location": "FUN_00405000", "description": "Bounded by the caller."},
                  origin=intake.ORIGIN_HUMAN)
    body = report_pt._deterministic(s)
    assert "from the analyst's evidence, so the rejection rests on the analyst's reasoning." \
        in body
