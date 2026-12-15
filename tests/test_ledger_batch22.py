"""Batch 22, branch "engine22": the call-site ledger, the runtime queue, verbatim runtime quotes
and named rejection holds (contract sections 1 and 2, docs/proposals/2026-12-15-batch22-contract.md).

1. `ledger.entries`: every located sink call site and every HIGH/CRITICAL lead, with a stable
   `C-` id and the engine's own outcome.
2. `ledger.record`: each rule of the contract (blocked needs a reason, confirmed needs a
   CONFIRMED finding, a model's refutation needs host evidence and is checked against stored
   call sites, an analyst's outcome is never replaced by the model's).
3. Persistence in `session.ledger_outcomes`.
4. `ledger.runtime_queue` and the exploitability phase.
5. Verbatim runtime quotes at admission.
6. A held rejection names itself.
"""
from __future__ import annotations

import json
import re

import pytest

from reforge import agent, config, evidence, readiness, workflow
from reforge.engine import adapter, intake, ledger, rejection
from reforge.engine import status as st
from reforge.session import Session


@pytest.fixture(params=["deterministic", "llm"])
def authority(request, monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", request.param)
    return request.param


@pytest.fixture
def llm_authority(monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")


def _xref(s, sym, lines, produced_by="host"):
    rec = evidence.make("ghidra", f"ghidra__get_function_xrefs: {sym}", "\n".join(lines),
                        tool_name="ghidra__get_function_xrefs", location={"function": sym},
                        produced_by=produced_by)
    return s.add_evidence(rec)


def _decompiled(s, function, body):
    rec = evidence.make("ghidra", f"decompiled {function}", body,
                        tool_name="ghidra__decompile_function", location={"function": function})
    return s.add_evidence(rec)


def _stop(at="0x401234"):
    """A BreakAndInspect stop the x64dbg server verified (batch 21's reply shape)."""
    return evidence.make("x64dbg", "x64dbg__BreakAndInspect: hit",
                         json.dumps({"debuggee": {"state": "paused", "pid": 4242,
                                                  "image": {"path": "C:\\lab\\target.exe"}},
                                     "breakpoint": at, "hit": True, "stopped_at": at,
                                     "arguments": [{"index": 1, "value": "0x100"}]}),
                         tool_name="x64dbg__BreakAndInspect")


def _project():
    """A launcher: two CreateProcessA calls (one with a HIGH finding), a bounded lstrcpynA call."""
    s = Session()
    eid = _xref(s, "CreateProcessA", ["From 00401234 in FUN_00401000 [COMPUTED_CALL]",
                                      "From 00401300 in FUN_00401280 [UNCONDITIONAL_CALL]"])
    _xref(s, "lstrcpynA", ["From 00402000 in FUN_00401f00 [UNCONDITIONAL_CALL]"])
    s.add_finding({"title": "Untrusted search path via CreateProcessA", "severity": "HIGH",
                   "location": "FUN_00401000 @ 0x00401234", "cwe": "CWE-426",
                   "status": "HYPOTHESIS", "description": "Launches helper.exe by bare name.",
                   "evidence_refs": [eid]}, origin=intake.ORIGIN_LLM)
    return s, eid


def _by(s, **kw):
    return next(e for e in ledger.entries(s) if all(e.get(k) == v for k, v in kw.items()))


# =========================================================================== 1. entries
def test_entries_have_the_contract_s_shape_and_the_engine_s_outcomes(authority):
    s, eid = _project()
    rows = ledger.entries(s)
    assert len(rows) == 3
    for e in rows:
        assert set(e) == {"id", "kind", "api", "address", "function", "finding_id", "severity",
                          "outcome", "reason", "evidence_refs", "decided_by", "updated_at"}
        assert re.fullmatch(r"C-[0-9a-f]{8}", e["id"]) and e["outcome"] in ledger.OUTCOMES
    lead = _by(s, address="0x401234")
    assert lead["kind"] == "callsite" and lead["api"] == "createprocess"
    assert lead["finding_id"] == s.findings[0]["id"] and lead["severity"] == "HIGH"
    assert lead["outcome"] == "needs_runtime" and lead["decided_by"] == "engine"
    assert lead["evidence_refs"] == [eid] and lead["function"] == "FUN_00401000"
    bare = _by(s, address="0x401300")
    assert bare["outcome"] == "open" and bare["decided_by"] is None and bare["finding_id"] is None
    bounded = _by(s, api="lstrcpyn")
    assert bounded["outcome"] == "not_applicable" and bounded["decided_by"] == "engine"


def test_ids_are_stable_across_calls_and_a_reload():
    s, _ = _project()
    first = [e["id"] for e in ledger.entries(s)]
    assert first == [e["id"] for e in ledger.entries(s)]
    assert first == [e["id"] for e in ledger.entries(Session.from_dict(s.to_dict()))]
    # Derived from (canonical sink, address): the same call site in another project has the
    # same id, and a finding's place does not change it.
    other, _ = _project()
    assert sorted(first) == sorted(e["id"] for e in ledger.entries(other))


def test_only_host_records_and_engine_sinks_make_call_sites():
    s = Session()
    _xref(s, "CreateProcessA", ["From 00401234 in FUN_00401000 [COMPUTED_CALL]"],
          produced_by="bridge")                                     # posted, not observed
    _xref(s, "CreateFileA", ["From 00401500 in FUN_00401480 [DATA]"])   # no call
    _xref(s, "GetTickCount", ["From 00401600 in FUN_00401580 [UNCONDITIONAL_CALL]"])
    _decompiled(s, "FUN_00401700", 'void FUN_00401700(void)\n{\n  puts("strcpy(a,b)");\n}')
    assert ledger.entries(s) == []


def test_decompiled_code_is_read_only_for_the_copy_exec_and_load_sinks():
    s = Session()
    _decompiled(s, "FUN_00401800",
                'void FUN_00401800(char *p)\n{\n  void *b = malloc(0x10);\n'
                '  printf("%s\\n", p);\n  FILE *f = fopen("a.ini", "r");\n'
                '  system(p);\n  memcpy(b, p, 0x10);\n}')
    assert sorted(e["api"] for e in ledger.entries(s)) == ["memcpy", "system"]
    # An xref answer someone asked for still makes call sites of every engine sink.
    _xref(s, "printf", ["From 00401810 in FUN_00401800 [UNCONDITIONAL_CALL]"])
    assert "printf" in {e["api"] for e in ledger.entries(s)}


def test_a_pasted_xref_answer_makes_no_call_site():
    s = Session()
    rec = evidence.make("ghidra", "ghidra__get_function_xrefs: strcpy",
                        "From 00401234 in FUN_00401000 [UNCONDITIONAL_CALL]",
                        tool_name="ghidra__get_function_xrefs", location={"function": "strcpy"})
    rec["pasted"] = True
    s.add_evidence(rec)
    assert ledger.entries(s) == []


def test_a_decompiled_call_is_a_function_level_entry_until_an_xref_locates_it():
    s = Session()
    _decompiled(s, "FUN_00401100", "void FUN_00401100(char *p)\n{\n  lstrcpyA(&DAT_1,p);\n}")
    (fn,) = ledger.entries(s)
    assert fn["api"] == "lstrcpy" and fn["address"] is None and fn["function"] == "FUN_00401100"
    ledger.record(s, fn["id"], "needs_runtime", reason="", evidence_refs=[], origin="llm")
    _xref(s, "lstrcpyA", ["From 00401120 in FUN_00401100 [UNCONDITIONAL_CALL]"])
    (located,) = ledger.entries(s)
    assert located["address"] == "0x401120" and located["id"] != fn["id"]
    # The outcome recorded on the function-level entry carries over to the located call.
    assert located["outcome"] == "needs_runtime" and located["decided_by"] == "llm"


def test_leads_findings_and_pending_leads(authority):
    s = Session()
    s.add_finding({"title": "Heap overflow in the parser", "severity": "CRITICAL",
                   "location": "FUN_00405000", "cwe": "CWE-122", "status": "HYPOTHESIS",
                   "description": "Length taken from the packet."}, origin=intake.ORIGIN_LLM)
    s.add_finding({"title": "Format string in the logger", "severity": "MEDIUM",
                   "location": "FUN_00406000", "cwe": "CWE-134", "status": "HYPOTHESIS",
                   "description": "printf of a user string."}, origin=intake.ORIGIN_LLM)
    s.leads = [{"title": "Command execution via system", "severity": "HIGH",
                "location": "imports", "cwe": "CWE-78", "status": "INDICATOR"},
               {"title": "Weak random", "severity": "LOW", "location": "imports"}]
    rows = ledger.entries(s)
    assert [(e["kind"], e["severity"], e["outcome"]) for e in rows] == [
        ("lead", "CRITICAL", "needs_runtime"), ("lead", "HIGH", "open")]
    assert rows[0]["finding_id"] == s.findings[0]["id"]
    assert rows[1]["finding_id"] is None and rows[1]["api"] == "system"
    # The finding's id stays when its location is refined (the first admission anchors it).
    before = rows[0]["id"]
    s.add_finding({"title": "Heap overflow in the parser", "location": "FUN_00405000",
                   "impact": "Heap corruption."}, origin=intake.ORIGIN_LLM)
    assert ledger.entries(s)[0]["id"] == before


def test_entries_are_bounded_with_the_queue_first(monkeypatch):
    s = Session()
    _xref(s, "strcpy", [f"From {0x401000 + i:08x} in FUN_00400f00 [UNCONDITIONAL_CALL]"
                        for i in range(20)])
    s.add_finding({"title": "Overflow in FUN_00500000", "severity": "HIGH",
                   "location": "FUN_00500000", "cwe": "CWE-121", "status": "HYPOTHESIS",
                   "description": "strcpy of the packet"}, origin=intake.ORIGIN_LLM)
    monkeypatch.setattr(ledger, "MAX_ENTRIES", 10)
    rows = ledger.entries(s)
    assert len(rows) == 10 and rows[0]["outcome"] == "needs_runtime"
    summ = ledger.summary(s)
    assert summ["total"] == 21 and summ["omitted"] == 11 and summ["runtime_queue"] == 1
    monkeypatch.setattr(ledger, "MAX_CALLSITES", 5)
    s.add_evidence(evidence.make("ghidra", "x", "y", tool_name="ghidra__list_imports"))
    assert ledger.summary(s)["total"] == 6


# =========================================================================== 2. record
def test_an_unknown_id_or_outcome_is_refused():
    s, _ = _project()
    eid = ledger.entries(s)[0]["id"]
    with pytest.raises(ledger.OutcomeRejected, match="no ledger entry"):
        ledger.record(s, "C-00000000", "open", reason="", evidence_refs=[], origin="llm")
    with pytest.raises(ledger.OutcomeRejected, match="must be one of"):
        ledger.record(s, eid, "fixed", reason="", evidence_refs=[], origin="llm")
    with pytest.raises(ledger.OutcomeRejected):
        ledger.record(s, eid, "open", reason="", evidence_refs=[], origin="static_analysis")
    assert s.ledger_outcomes == {}


def test_blocked_needs_a_reason():
    s, _ = _project()
    eid = _by(s, address="0x401234")["id"]
    with pytest.raises(ledger.OutcomeRejected, match="blocked needs a reason"):
        ledger.record(s, eid, "blocked", reason="  ", evidence_refs=[], origin="llm")
    e = ledger.record(s, eid, "blocked", reason="No debugger is connected to this lab.",
                      evidence_refs=[], origin="llm")
    assert e["outcome"] == "blocked" and e["decided_by"] == "llm"
    assert e["reason"] == "No debugger is connected to this lab."


def test_confirmed_needs_a_confirmed_finding_at_the_entry(llm_authority):
    s, eid = _project()
    entry = _by(s, address="0x401234")
    with pytest.raises(ledger.OutcomeRejected, match="confirmed needs a CONFIRMED"):
        ledger.record(s, entry["id"], "confirmed", reason="", evidence_refs=[], origin="llm")
    with pytest.raises(ledger.OutcomeRejected, match="confirmed needs a CONFIRMED"):
        ledger.record(s, _by(s, address="0x401300")["id"], "confirmed", reason="",
                      evidence_refs=[], origin="human")
    # A static confirmation of a HIGH finding does not settle its runtime check for the model;
    # an analyst may decide it does.
    s.add_finding({"title": "Untrusted search path via CreateProcessA",
                   "location": "FUN_00401000 @ 0x00401234", "status": "CONFIRMED_STATIC",
                   "evidence_refs": [eid]}, origin=intake.ORIGIN_LLM)
    assert s.findings[0]["status"] == st.CONFIRMED_STATIC
    with pytest.raises(ledger.OutcomeRejected, match="still needs its runtime check"):
        ledger.record(s, entry["id"], "confirmed", reason="", evidence_refs=[], origin="llm")
    e = ledger.record(s, entry["id"], "confirmed", reason="Reviewed the decompiled launch.",
                      evidence_refs=[eid], origin="human")
    assert e["outcome"] == "confirmed" and e["decided_by"] == "analyst"


def test_a_model_s_runtime_confirmation_is_the_entry_s(llm_authority):
    s, eid = _project()
    stop = s.add_evidence(_stop())
    s.add_finding({"title": "Untrusted search path via CreateProcessA",
                   "location": "FUN_00401000 @ 0x00401234", "status": "CONFIRMED_DYNAMIC",
                   "evidence_refs": [eid, stop]}, origin=intake.ORIGIN_LLM)
    assert s.findings[0]["status"] == st.CONFIRMED_DYNAMIC
    entry = _by(s, address="0x401234")
    assert entry["outcome"] == "confirmed" and entry["decided_by"] == "llm"
    assert ledger.runtime_queue(s) == []


def test_a_refutation_needs_host_evidence():
    s, eid = _project()
    entry = _by(s, address="0x401300")
    posted = s.add_evidence(evidence.make("ghidra", "posted", "FUN_00401280 builds a constant",
                                          tool_name="ghidra__decompile_function",
                                          produced_by="bridge"))
    for refs in ([], ["E-9999"], [posted]):
        with pytest.raises(ledger.OutcomeRejected, match="refuted needs at least one cited"):
            ledger.record(s, entry["id"], "refuted", reason="The command line is constant.",
                          evidence_refs=refs, origin="llm")
    e = ledger.record(s, entry["id"], "refuted", reason="The command line is constant.",
                      evidence_refs=[eid, "E-9999"], origin="llm")
    assert e["outcome"] == "refuted" and e["evidence_refs"] == [eid]
    # An analyst's refutation is the review: no evidence rule.
    e = ledger.record(s, entry["id"], "refuted", reason="Checked by hand.", evidence_refs=[],
                      origin="human")
    assert e["decided_by"] == "analyst"


@pytest.mark.parametrize("reason", [
    "CreateProcessA is a dead import: it is never called.",
    "There are no xrefs to CreateProcessA.",
    "Imported but never used."])
def test_a_refutation_stored_call_sites_contradict_is_refused(reason):
    """The real run: an exec lead refuted as a dead import whose COMPUTED_CALL the project's
    own evidence held (batch 21's rejection rule, applied to the ledger)."""
    s, eid = _project()
    for entry in (_by(s, address="0x401300"), _by(s, address="0x401234")):
        with pytest.raises(ledger.OutcomeRejected) as exc:
            ledger.record(s, entry["id"], "refuted", reason=reason, evidence_refs=[eid],
                          origin="llm")
        msg = str(exc.value)
        assert msg.startswith("Not recorded: stored call sites contradict this refutation")
        assert eid in msg and "0x401234" in msg
        assert "FUN_00401" not in msg                 # fixed wording: no target text
    assert s.ledger_outcomes == {}


def test_an_analyst_s_outcome_is_never_overwritten_by_the_model(authority):
    s, eid = _project()
    entry = _by(s, address="0x401300")
    ledger.record(s, entry["id"], "refuted", reason="Constant command line.", evidence_refs=[],
                  origin="human")
    for outcome in ledger.OUTCOMES:
        with pytest.raises(ledger.OutcomeRejected, match="an analyst settled this entry"):
            ledger.record(s, entry["id"], outcome, reason="x", evidence_refs=[eid],
                          origin="llm")
    e = ledger.record(s, entry["id"], "needs_runtime", reason="Reopened.", evidence_refs=[],
                      origin="human")
    assert e["outcome"] == "needs_runtime" and e["decided_by"] == "analyst"
    assert [h["outcome"] for h in s.ledger_outcomes[entry["id"]]["history"]] == ["refuted"]
    # An analyst's decision on the finding counts as the analyst's outcome of its entry.
    lead = _by(s, address="0x401234")
    s.review_finding(s.findings[0], decision="reject", reason="Path is absolute in practice.",
                     reviewer="alice")
    lead = _by(s, id=lead["id"])
    assert lead["outcome"] == "refuted" and lead["decided_by"] == "analyst"
    with pytest.raises(ledger.OutcomeRejected, match="an analyst settled"):
        ledger.record(s, lead["id"], "needs_runtime", reason="", evidence_refs=[], origin="llm")


def test_the_ledger_keeps_a_bounded_number_of_outcomes(monkeypatch):
    s, _ = _project()
    ids = [e["id"] for e in ledger.entries(s)]
    monkeypatch.setattr(ledger, "MAX_RECORDED", 2)
    ledger.record(s, ids[0], "blocked", reason="r", evidence_refs=[], origin="human")
    ledger.record(s, ids[1], "open", reason="", evidence_refs=[], origin="llm")
    ledger.record(s, ids[2], "open", reason="", evidence_refs=[], origin="llm")
    assert set(s.ledger_outcomes) == {ids[0], ids[2]}       # the model's oldest went
    ledger.record(s, ids[1], "blocked", reason="r", evidence_refs=[], origin="human")
    assert set(s.ledger_outcomes) == {ids[0], ids[1]}       # never an analyst's
    with pytest.raises(ledger.OutcomeRejected, match="all of them an analyst's"):
        ledger.record(s, ids[2], "open", reason="", evidence_refs=[], origin="llm")


# =========================================================================== 3. persistence
def test_recorded_outcomes_survive_a_reload():
    s, eid = _project()
    entry = _by(s, address="0x401300")
    ledger.record(s, entry["id"], "refuted", reason="Constant\ncommand line.",
                  evidence_refs=[eid], origin="llm")
    back = Session.from_dict(json.loads(json.dumps(s.to_dict())))
    assert back.ledger_outcomes == s.ledger_outcomes
    again = _by(back, id=entry["id"])
    assert again["outcome"] == "refuted" and again["reason"] == "Constant command line."
    assert again["decided_by"] == "llm" and again["evidence_refs"] == [eid]


def test_a_stored_ledger_is_kept_only_in_shape():
    good = {"outcome": "blocked", "decided_by": "analyst", "reason": "r" * 900,
            "evidence_refs": ["E-0001", "not an id"], "updated_at": 5.0,
            "history": [{"outcome": "open", "decided_by": "llm", "updated_at": 1.0},
                        {"outcome": "pwned"}]}
    out = ledger.load_outcomes({
        "C-0123abcd": good, "C-xyz": good, "C-89abcdef": {**good, "outcome": "done"},
        "C-11111111": {**good, "decided_by": "engine"}, "C-22222222": "blocked"})
    assert list(out) == ["C-0123abcd"]
    assert len(out["C-0123abcd"]["reason"]) == ledger.MAX_REASON
    assert out["C-0123abcd"]["evidence_refs"] == ["E-0001"]
    assert out["C-0123abcd"]["history"] == [{"outcome": "open", "decided_by": "llm",
                                             "updated_at": 1.0}]
    assert ledger.load_outcomes(None) == {} and ledger.load_outcomes(["x"]) == {}


# =========================================================================== 4. the queue
def test_the_queue_holds_needs_runtime_and_open_high_leads(authority):
    s, eid = _project()
    queue = ledger.runtime_queue(s)
    assert [q["address"] for q in queue] == ["0x401234"] and queue[0]["blocked"] == ""
    # A MEDIUM finding is not queued; a bare call site the model marks needs_runtime is.
    bare = _by(s, address="0x401300")
    ledger.record(s, bare["id"], "needs_runtime", reason="", evidence_refs=[], origin="llm")
    assert {q["address"] for q in ledger.runtime_queue(s)} == {"0x401234", "0x401300"}
    # The model may mark a HIGH lead open: it stays queued until something settles it.
    lead = _by(s, address="0x401234")
    ledger.record(s, lead["id"], "open", reason="", evidence_refs=[], origin="llm")
    assert lead["id"] in [q["id"] for q in ledger.runtime_queue(s)]
    ledger.record(s, lead["id"], "blocked", reason="The helper needs a licence dongle.",
                  evidence_refs=[], origin="llm")
    ledger.record(s, bare["id"], "refuted", reason="Constant command line.",
                  evidence_refs=[eid], origin="llm")
    assert ledger.runtime_queue(s) == []
    assert ledger.summary(s) == {"total": 3, "by_outcome": {
        "open": 0, "needs_runtime": 0, "confirmed": 0, "refuted": 1, "blocked": 1,
        "not_applicable": 1}, "runtime_queue": 0, "omitted": 0, "blocked": ""}


def test_a_cited_runtime_record_or_a_runtime_confirmation_settles_it(llm_authority):
    s, eid = _project()
    lead = _by(s, address="0x401234")
    ledger.record(s, lead["id"], "needs_runtime", reason="", evidence_refs=[], origin="llm")
    stop = s.add_evidence(_stop())
    s.add_finding({"title": "Untrusted search path via CreateProcessA",
                   "location": "FUN_00401000 @ 0x00401234", "evidence_refs": [stop]},
                  origin=intake.ORIGIN_LLM)
    # Cited, not confirmed: the recorded needs_runtime still queues it.
    assert [q["id"] for q in ledger.runtime_queue(s)] == [lead["id"]]
    s.ledger_outcomes.clear()
    entry = _by(s, id=lead["id"])
    assert entry["outcome"] == "open" and stop in entry["reason"]
    assert ledger.runtime_queue(s) == []
    # A runtime confirmation settles an entry the model had left needs_runtime.
    ledger.record(s, lead["id"], "needs_runtime", reason="", evidence_refs=[], origin="llm")
    s.add_finding({"title": "Untrusted search path via CreateProcessA",
                   "location": "FUN_00401000 @ 0x00401234", "status": "CONFIRMED_DYNAMIC",
                   "evidence_refs": [stop]}, origin=intake.ORIGIN_LLM)
    assert _by(s, id=lead["id"])["outcome"] == "confirmed"
    assert ledger.runtime_queue(s) == []


def test_a_debugger_record_not_cited_or_a_capture_does_not_settle_it(authority):
    s, _ = _project()
    s.add_evidence(_stop())
    cap = s.add_evidence(evidence.make("procmon", "procmon__procmon_query_events",
                                       json.dumps({"count": 1, "events": [
                                           {"Operation": "Process Create"}]}),
                                       tool_name="procmon__procmon_query_events"))
    s.add_finding({"title": "Untrusted search path via CreateProcessA",
                   "location": "FUN_00401000 @ 0x00401234", "evidence_refs": [cap]},
                  origin=intake.ORIGIN_LLM)
    assert len(ledger.runtime_queue(s)) == 1


@pytest.mark.parametrize("block", ["static", "no_debugger", "denied", "target_state"])
def test_a_project_block_marks_every_queued_item(authority, block):
    s, _ = _project()
    if block == "static":
        s.mode = "static"
        why = ledger.BLOCK_STATIC
    elif block == "no_debugger":
        s.note_agent_run([{"server": "ghidra", "state": "connected", "tools": 30},
                          {"server": "x64dbg", "state": "offline", "tools": 0}])
        why = ledger.BLOCK_NO_TOOL
    elif block == "denied":
        s.log_tool("x64dbg__DebugRun", {}, "DENIED by operator.", True, False)
        why = ledger.BLOCK_DENIED
    else:
        s.log_tool("x64dbg__ReadCallArguments", {}, "Not run: the debugger has no debuggee "
                   "loaded", True, None, refused="target_state")
        why = ledger.BLOCK_TARGET_STATE
    (item,) = ledger.runtime_queue(s)
    assert item["blocked"] == why and ledger.summary(s)["blocked"] == why
    readiness.forget(s.id)
    snap = workflow.snapshot(s)
    assert snap["runtime_blocked"] == why and snap["runtime_pending"] == []
    assert snap["runtime_outcomes"][0]["outcome"] == f"blocked: {why}"
    assert {p["key"]: p["done"] for p in workflow.guidance(s)["phases"]}["exploitability"]


def test_a_debugger_call_after_a_target_state_refusal_lifts_the_block():
    s, _ = _project()
    s.log_tool("x64dbg__DebugRun", {}, "Not run", True, None, refused="target_state")
    s.log_tool("x64dbg__DebugRun", {}, "running", False, True)
    assert ledger.runtime_block(s) == ""
    # Another refusal (a static project's, a denial limit) is not a block of its own.
    s.log_tool("x64dbg__DebugRun", {}, "Refused", True, None, refused="denial_limit")
    assert ledger.runtime_block(s) == ""


# =========================================================================== 5. workflow
def _done(s):
    readiness.forget(s.id)
    return {p["key"]: p["done"] for p in workflow.guidance(s)["phases"]}["exploitability"]


def test_the_exploitability_phase_waits_for_the_queue_and_names_it(authority):
    s, eid = _project()
    assert _done(s) is False
    s.phase = "exploitability"
    lead = _by(s, address="0x401234")
    step = workflow.guidance(s)["next_steps"][0]
    assert step == (f"1 open HIGH/CRITICAL lead without a runtime outcome (runtime queue: "
                    f"{lead['id']} (createprocess at 0x401234, finding {s.findings[0]['id']}))")
    bare = _by(s, address="0x401300")
    ledger.record(s, bare["id"], "needs_runtime", reason="", evidence_refs=[], origin="llm")
    step = workflow.guidance(s)["next_steps"][0]
    assert step.startswith("1 open HIGH/CRITICAL lead without a runtime outcome, 1 other "
                           "runtime check queued (runtime queue: ")
    assert bare["id"] in step and "FUN_00401280" not in step     # no target text unframed
    ledger.record(s, bare["id"], "refuted", reason="Constant.", evidence_refs=[eid],
                  origin="llm")
    ledger.record(s, lead["id"], "blocked", reason="No lab machine for the helper.",
                  evidence_refs=[], origin="llm")
    assert _done(s) is True
    assert workflow.snapshot(s)["runtime_queue"] == []


def test_the_queue_step_counts_what_it_does_not_name(monkeypatch):
    s = Session()
    for i in range(7):
        s.add_finding({"title": f"Overflow {i}", "severity": "HIGH",
                       "location": f"FUN_0050{i}000", "cwe": "CWE-121",
                       "status": "HYPOTHESIS", "description": "copy"},
                      origin=intake.ORIGIN_LLM)
    s.phase = "exploitability"
    step = workflow.guidance(s)["next_steps"][0]
    assert step.startswith("7 open HIGH/CRITICAL leads without a runtime outcome")
    assert step.endswith("; 2 more)") and step.count("C-") == 5


# =========================================================================== 6. quotes
def _quoted(s, quotes, also=(), **kw):
    stop = s.add_evidence(_stop())
    cand = {"title": "Untrusted search path via CreateProcessA", "severity": "HIGH",
            "location": "FUN_00401000 @ 0x00401234", "cwe": "CWE-426",
            "status": "HYPOTHESIS", "description": "Launches helper.exe by bare name.",
            "evidence_refs": [stop, *also],
            "runtime_quotes": [dict(q, evidence_id=q.get("evidence_id", stop))
                               if isinstance(q, dict) else q for q in quotes],
            **kw}
    _added, f = s.admit_finding(cand, origin=intake.ORIGIN_LLM)
    return f, stop


def test_a_verbatim_quote_is_kept(authority):
    s = Session()
    f, stop = _quoted(s, [{"text": '"stopped_at":   "0x401234",\n "arguments"'}])
    assert f[intake.QUOTES_VERIFIED] == [{"evidence_id": stop,
                                          "text": '"stopped_at": "0x401234", "arguments"',
                                          "server": "x64dbg", "tool": "BreakAndInspect"}]
    assert intake.QUOTES_DROPPED not in f and intake.RUNTIME_QUOTES not in f
    assert intake.quote_feedback(f) == ""


def test_a_paraphrase_is_dropped_and_reported(authority):
    s = Session()
    f, stop = _quoted(s, [{"text": "the debugger stopped at 0x401234"},
                          {"text": '"hit": true'}])
    assert f[intake.QUOTES_VERIFIED][0]["text"] == '"hit": true'
    note = f"dropped runtime_quotes item 1: its text is not a verbatim excerpt of {stop}'s " \
           "stored output"
    assert f[intake.QUOTES_DROPPED] == [note] and note in f["blocked_enrichment"]
    fb = intake.quote_feedback(f)
    assert fb.startswith("Runtime quotes: " + note) and "0x401234" not in fb.split(note)[1]


def test_a_quote_of_a_record_that_is_not_runtime_or_not_cited_is_dropped(authority):
    s = Session()
    ghidra = _xref(s, "CreateProcessA", ["From 00401234 in FUN_00401000 [COMPUTED_CALL]"])
    other = s.add_evidence(_stop("0x401300"))
    f, _ = _quoted(s, [{"evidence_id": ghidra, "text": "From 00401234 in FUN_00401000"},
                       {"evidence_id": other, "text": '"stopped_at": "0x401300"'},
                       {"evidence_id": "E-9999", "text": "anything at all"},
                       {"evidence_id": "<script>", "text": "anything at all"},
                       {"text": "short"}], also=[ghidra])
    assert intake.QUOTES_VERIFIED not in f
    assert f[intake.QUOTES_DROPPED] == [
        f"dropped runtime_quotes item 1: {ghidra} is not a runtime record ReTrace's host "
        "produced",
        f"dropped runtime_quotes item 2: {other} is not among the finding's evidence_refs",
        "dropped runtime_quotes item 3: E-9999 is not an evidence id of this project",
        "dropped runtime_quotes item 4: its evidence_id is not an evidence id of this project",
        "dropped runtime_quotes item 5: shorter than 8 characters"]
    assert "<script>" not in json.dumps(f[intake.QUOTES_DROPPED])


def test_too_many_or_too_long_quotes_are_dropped():
    s = Session()
    f, _ = _quoted(s, [{"text": '"hit": true'}] * 6 + [{"text": "y" * 301}])
    assert len(f[intake.QUOTES_VERIFIED]) == 1
    assert f[intake.QUOTES_DROPPED] == ["dropped 2 runtime_quotes item(s) beyond the first 5"]
    f, _ = _quoted(Session(), [{"text": "z" * 301}, "not an object"])
    assert f[intake.QUOTES_DROPPED] == [
        "dropped runtime_quotes item 1: longer than 300 characters; quote a shorter excerpt",
        "dropped runtime_quotes item 2: not an object with evidence_id and text"]


@pytest.mark.parametrize("origin", [intake.ORIGIN_LLM, intake.ORIGIN_HUMAN,
                                    intake.ORIGIN_STATIC])
def test_a_forged_verified_quote_is_stripped(origin):
    s = Session()
    stop = s.add_evidence(_stop())
    forged = [{"evidence_id": stop, "text": "EIP overwritten with 0x41414141"}]
    _added, f = s.admit_finding({
        "title": "Overflow at the launcher", "severity": "MEDIUM", "location": "FUN_00401000",
        "cwe": "CWE-121", "status": "HYPOTHESIS", "evidence_refs": [stop],
        intake.QUOTES_VERIFIED: forged, intake.QUOTES_DROPPED: ["planted"]}, origin=origin)
    assert intake.QUOTES_VERIFIED not in f and intake.QUOTES_DROPPED not in f
    if origin in intake.UNTRUSTED_ORIGINS:
        assert ("ignored admission-owned field 'runtime_quotes_verified' supplied by the "
                "candidate") in f["blocked_enrichment"]


def test_quotes_never_change_a_status(authority):
    plain, _ = _quoted(Session(), [])
    quoted, _ = _quoted(Session(), [{"text": '"hit": true'}])
    assert quoted["status"] == plain["status"]
    assert quoted["deterministic_review"] == plain["deterministic_review"]


def test_verified_quotes_follow_the_finding_s_evidence(authority):
    s = Session()
    f, stop = _quoted(s, [{"text": '"hit": true'}])
    s.add_finding({"title": f["title"], "location": f["location"],
                   "impact": "Runs a planted helper."}, origin=intake.ORIGIN_LLM)
    assert len(f[intake.QUOTES_VERIFIED]) == 1 and intake.QUOTES_DROPPED not in f
    s.add_finding({"title": f["title"], "location": f["location"],
                   "runtime_quotes": [{"evidence_id": stop, "text": '"breakpoint": "0x401234"'}]},
                  origin=intake.ORIGIN_LLM)
    assert [q["text"] for q in f[intake.QUOTES_VERIFIED]] == ['"hit": true',
                                                              '"breakpoint": "0x401234"']
    s.review_finding(f, decision="uncite", reason="The stop was on another build.",
                     reviewer="alice", evidence_ids=[stop])
    assert intake.QUOTES_VERIFIED not in f


def test_a_quote_on_a_finding_the_model_does_not_own_is_dropped():
    s = Session()
    stop = s.add_evidence(_stop())
    s.add_finding({"title": "Launcher finding", "severity": "MEDIUM", "location": "FUN_1",
                   "cwe": "CWE-426", "evidence_refs": [stop]}, origin=intake.ORIGIN_HUMAN)
    _added, f = s.admit_finding({"title": "Launcher finding", "location": "FUN_1",
                                 "runtime_quotes": [{"evidence_id": stop,
                                                     "text": '"hit": true'}]},
                                origin=intake.ORIGIN_LLM)
    assert intake.QUOTES_VERIFIED not in f
    assert f[intake.QUOTES_DROPPED] == ["dropped runtime_quotes: this write does not change "
                                        "the finding's evidence"]


def test_a_quote_past_the_excerpt_is_read_from_the_stored_output():
    s = Session()
    tail = '"marker": "end of a long stop"'
    raw = json.dumps({"debuggee": {"state": "paused", "pid": 1,
                                   "image": {"path": "C:\\lab\\t.exe"}},
                      "breakpoint": "0x401234", "hit": True, "stopped_at": "0x401234",
                      "memory": "00" * 2000, "marker": "end of a long stop"})
    rec = evidence.make("x64dbg", "x64dbg__BreakAndInspect: hit", raw,
                        tool_name="x64dbg__BreakAndInspect")
    stop = s.add_evidence(rec, raw_full=raw)
    assert s.evidence[-1]["truncated"] and s.evidence[-1].get("raw_ref")
    assert evidence.is_runtime_record(s.evidence[-1])
    _added, f = s.admit_finding({
        "title": "Launch", "severity": "MEDIUM", "location": "FUN_1", "cwe": "CWE-426",
        "evidence_refs": [stop], "runtime_quotes": [{"evidence_id": stop, "text": tail}]},
        origin=intake.ORIGIN_LLM)
    assert [q["text"] for q in f[intake.QUOTES_VERIFIED]] == [tail]


# =========================================================================== 7. named holds
DEAD = {"title": "Command execution via CreateProcessA", "severity": "HIGH",
        "status": "REJECTED", "cwe": "CWE-78", "location": "import table",
        "description": "CreateProcessA is a dead import: it is never called."}


def test_a_held_rejection_names_itself(authority):
    s = Session()
    _xref(s, "CreateProcessA", ["From 00401234 in FUN_00401000 [COMPUTED_CALL]"])
    s.add_finding(dict(DEAD), origin=intake.ORIGIN_LLM)
    f = s.findings[-1]
    name = rejection.HELD_CALL_SITES
    assert name == "rejection held by the engine: stored call sites contradict it"
    assert f[rejection.FIELD]["name"] == name
    assert f["deterministic_review"]["reasons"][1] == name
    assert f["deterministic_review"]["rejection_held"]["name"] == name
    assert f["status_capped_note"].startswith(f"declared REJECTED, held at HYPOTHESIS: {name}; "
                                              "the rejection says CreateProcessA")
    assert len(f"anti-FP[x]: {name}") < 160
    # The validator's text says it in one line, whatever the cut does to the long reason.
    assert name in agent.findings_review(s)
    assert rejection.name_of(f[rejection.FIELD]) == name
    assert rejection.name_of({"kind": rejection.CALL_EVIDENCE}) == name     # stored before
    assert rejection.name_of(None) == ""


def test_an_open_steps_hold_has_its_own_name(authority):
    s = Session()
    s.add_finding(dict(DEAD, location="FUN_00401000 @ 0x00401234",
                       description="The command line looks constant.",
                       missing_validation_steps=["Check the CreateProcessA arguments"]),
                  origin=intake.ORIGIN_LLM)
    f = s.findings[-1]
    assert f[rejection.FIELD]["kind"] == rejection.OPEN_STEPS
    assert f["deterministic_review"]["reasons"][1] == rejection.HELD_OPEN_STEPS
    assert rejection.HELD_OPEN_STEPS in f["status_capped_note"]
    assert not adapter.is_rejection(f)


def test_the_ledger_shows_a_held_rejection_as_an_open_lead(authority):
    s = Session()
    _xref(s, "CreateProcessA", ["From 00401234 in FUN_00401000 [COMPUTED_CALL]"])
    s.add_finding(dict(DEAD, location="FUN_00401000 @ 0x00401234"), origin=intake.ORIGIN_LLM)
    f = s.findings[-1]
    assert f[rejection.FIELD]["kind"] == rejection.CALL_EVIDENCE
    assert _by(s, address="0x401234")["outcome"] == "needs_runtime"
    # Once an analyst rejects it, the entry is refuted by the analyst.
    s.review_finding(f, decision="reject", reason="The call is dead code in this build.",
                     reviewer="alice")
    entry = _by(s, address="0x401234")
    assert entry["outcome"] == "refuted" and entry["decided_by"] == "analyst"
