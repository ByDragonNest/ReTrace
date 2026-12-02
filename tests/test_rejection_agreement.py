"""When does a REJECTED finding disagree with the engine (W2-7 review, engine bug at W1-1)?

`adapter.review` used to call a model's rejection a disagreement whenever the evidence ceiling
reached HYPOTHESIS, and for a model's finding the only thing that lifts it there is a call site
read from the SYNTAX of `location` ("FUN_x @ 0x.."). Every precisely located rejection then read
"disagrees" beside a review saying status REJECTED, ceiling REJECTED. A rejection now disagrees
only on a positive signal that the finding is real (`adapter.rejection_signals`).

Each case runs `adapter.review` directly with the provenance intake would pass (`None` for a
trusted analyzer, `intake.provenance(...)` for a model), and with the grounded review where the
location is real, so the passed grounding checks are shown not to count as a signal either.
"""
from __future__ import annotations

import json

import pytest

from benchmarks import synth
from reforge import evidence
from reforge.engine import adapter, grounding as g, intake, status as st

_CODE, _RDATA = 0x60000020, 0x40000040
IMPORTS = {"kernel32.dll": ["LoadLibraryW", "ReadFile"], "msvcrt.dll": ["memcpy", "strcpy"]}


@pytest.fixture()
def ctx(tmp_path):
    """A PE with .text at 0x140001000 (code) importing memcpy/strcpy/LoadLibraryW."""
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
BREAK = _rec("E-0005", "x64dbg", "x64dbg__BreakAndInspect", json.dumps(
    {"hit": True, "stopped_at": "0x7ff6a0001040",
     "arguments": [{"index": 3, "value": "0x100"}]}, indent=2))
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


def _trusted(finding, *, llm=True):
    f = dict(finding)
    if llm:
        f["status_authority"] = "llm"
    return adapter.review(f, provenance=None, known=KNOWN)


# --------------------------------------------------------------------------- no positive signal
def test_a_precisely_located_rejected_decoy_agrees(ctx):
    out = _model(DECOY, grounding=ctx)
    dr = out["deterministic_review"]
    assert out["evidence_bundle"].get("call_site") is True   # location syntax, still read
    assert st.max_attainable(out)[0] == st.HYPOTHESIS         # ...and still only a lead
    assert dr["status"] == dr["ceiling"] == st.REJECTED
    assert dr["agrees"] is True and dr["rejection_signals"] == []
    assert out["status"] == st.REJECTED
    # The grounded review confirms the location and the call site; that is not a signal.
    checks = {c["check"]: c["ok"] for c in dr["grounding"]}
    assert checks[g.ADDRESS_IN_IMAGE] is True and checks[g.CALLSITE_LOCATED] is True


def test_a_rejection_whose_facts_are_wrong_still_agrees(ctx):
    """A failed grounding check on a rejected finding supports the rejection."""
    out = _model(dict(DECOY, location="sub_99999999"), grounding=ctx)
    dr = out["deterministic_review"]
    assert g.failed(dr["grounding"])
    assert dr["agrees"] is True and dr["rejection_signals"] == []


def test_a_cited_runtime_record_on_a_rejection_is_not_a_signal():
    """`infer_bundle` reads `runtime_observed` from the author's mention of a runtime check
    plus a cited host runtime record; on a rejection that record is the test that showed the
    copy is bounded (here: the breakpoint hit, with the length argument at the buffer size)."""
    f = dict(DECOY, title="Heap overflow in FUN_140001000", evidence_refs=["E-0005"],
             description="x64dbg breakpoint on the copy: the length is 0x100, the buffer size.")
    assert evidence.is_runtime_record(BREAK[1]) and evidence.is_host_produced(BREAK[1])
    out = _model(f)
    assert out["evidence_bundle"].get("runtime_observed") is True
    assert out["deterministic_review"]["agrees"] is True
    assert out["deterministic_review"]["rejection_signals"] == []


def test_a_model_written_source_to_sink_is_not_a_signal():
    f = dict(DECOY, source_to_sink={"source": "recv", "sink": "memcpy", "call_site": "0x140001040",
                                    "reachable": True, "dataflow_complete": True,
                                    "control_absent": True},
             evidence_bundle={"source": True, "sink": True, "call_site": True,
                              "reachable": True, "dataflow_complete": True,
                              "control_absent": True})
    out = _model(f)
    assert out["deterministic_review"]["agrees"] is True
    assert out["deterministic_review"]["rejection_signals"] == []


def test_a_trusted_call_site_alone_is_a_lead_not_a_signal():
    out = _trusted(dict(DECOY, evidence_bundle={"call_site": True}))
    assert out["deterministic_review"]["agrees"] is True
    assert out["deterministic_review"]["rejection_signals"] == []


# --------------------------------------------------------------------------- positive signals
def test_a_trusted_complete_source_to_sink_contradicts_a_rejection():
    full = {"source": True, "sink": True, "call_site": True, "reachable": True,
            "dataflow_complete": True, "control_absent": True}
    out = _trusted(dict(DECOY, evidence_bundle=full))
    dr = out["deterministic_review"]
    assert dr["agrees"] is False and dr["status"] == st.REJECTED
    # memcpy in the title triggers the overflow rule, and the bundle corroborates it.
    assert dr["rejection_signals"] == [
        "the evidence bundle supports CONFIRMED_STATIC (complete source->sink, function "
        "reachable, control absent)",
        "anti-FP rule overflow_from_strcpy_import is corroborated (call_site, reachable, "
        "dataflow_complete observed)"]
    assert out["status"] == st.REJECTED            # the model's rejection stands (LLM-first)


def test_trusted_fingerprints_contradict_a_rejection():
    out = _trusted(dict(DECOY, title="zlib 1.2.11 inflate CVE", evidence_bundle={
        "independent_fingerprints": 2}))
    assert out["deterministic_review"]["agrees"] is False
    assert out["deterministic_review"]["rejection_signals"] == [
        "the evidence bundle supports PROBABLE (>=2 independent fingerprints)"]


def test_a_corroborated_anti_fp_rule_contradicts_a_rejection():
    """The rule's trigger (LoadLibrary) with every observation it requires: the engine saw what
    turns the import into DLL hijacking, though the lattice ceiling is only HYPOTHESIS."""
    f = dict(DECOY, title="DLL search order hijack via LoadLibraryW", cwe="CWE-427",
             evidence_bundle={"call_site": True, "unqualified_path_observed": True,
                              "writable_search_dir_observed": True})
    out = _trusted(f)
    dr = out["deterministic_review"]
    assert st.max_attainable(out)[0] == st.HYPOTHESIS
    assert dr["agrees"] is False
    assert dr["rejection_signals"] == [
        "anti-FP rule dll_hijack_from_loadlibrary is corroborated (unqualified_path_observed, "
        "writable_search_dir_observed observed)"]
    # The same observations asserted by the model are dropped by `bound`: no signal.
    model = _model(f)
    assert model["deterministic_review"]["agrees"] is True


def test_an_uncorroborated_anti_fp_rule_lowers_and_is_no_signal():
    full = {"source": True, "sink": True, "call_site": True, "reachable": True,
            "dataflow_complete": True, "control_absent": True}
    f = dict(DECOY, title="DLL hijack via LoadLibraryW", evidence_bundle=full)
    out = _trusted(f)
    # The fired rule strips reachable/dataflow/control: nothing above HYPOTHESIS is left.
    assert "dll_hijack_from_loadlibrary" in out["antifp_fired"]
    assert out["deterministic_review"]["agrees"] is True


# --------------------------------------------------------------------------- authority, symmetry
def test_deterministic_authority_records_the_signals_and_keeps_the_rejection():
    full = {"source": True, "sink": True, "call_site": True, "reachable": True,
            "dataflow_complete": True, "control_absent": True}
    out = _trusted(dict(DECOY, evidence_bundle=full), llm=False)
    dr = out["deterministic_review"]
    assert dr["applied"] is True and dr["agrees"] is True
    assert out["status"] == st.REJECTED and dr["rejection_signals"]
    assert _model(DECOY, llm=False)["deterministic_review"]["rejection_signals"] == []


def test_signals_are_recorded_only_for_a_rejection():
    out = _model(dict(DECOY, status="HYPOTHESIS"))
    assert "rejection_signals" not in out["deterministic_review"]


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


def test_admission_stores_the_same_verdict(ctx):
    """Through `intake.admit`, the only door (and the report's `engine_review`)."""
    known = [XREF[1]]
    from reforge import config
    old = config.FINDING_AUTHORITY
    config.FINDING_AUTHORITY = "llm"
    try:
        admitted, _ = intake.admit(dict(DECOY), origin=intake.ORIGIN_LLM, known_evidence=known,
                                   grounding=ctx)
        assert admitted["deterministic_review"]["agrees"] is True
        again = intake.engine_review(admitted, known_evidence=known, grounding=ctx)
        assert again["deterministic_review"]["agrees"] is True
        assert again["deterministic_review"]["rejection_signals"] == []
    finally:
        config.FINDING_AUTHORITY = old
