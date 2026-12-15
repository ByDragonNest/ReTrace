"""Batch 21, branch "engine": what a real owner run showed the deterministic path gets wrong.

1. A model's rejection is checked against the project's stored evidence: a "dead import" whose
   call the project's Ghidra records show, or a rejection whose own missing_validation_steps
   still ask about its subject, is HELD at HYPOTHESIS until an analyst decides.
2. Anti-FP coverage: the Win32 copy family (wsprintf, lstrcpy, lstrcat, _mbscpy, StrCpy) and
   CreateFileA fire their rules; bounded copies do not; no note quotes a target's string.
3. A model's MEDIUM+ finding with neither a location nor a CWE is a tooling note: refused.
4. Finding identity keys CWE families, so a model moving CWE-121 -> CWE-787 updates the finding.
5. Evidence dedup keys on the call's location, so citations point at the right address.
6. The exploitability phase needs a runtime outcome for every open HIGH/CRITICAL lead, and
   validation comes before reporting.
7. Procmon: ComSpec in an environment block is not a command-interpreter launch.
8. Strings: the "url" category holds host names, not every dotted word.
"""
from __future__ import annotations

import hashlib
import json
import re

import pytest

from reforge import agent, config, evidence, heuristics, readiness, string_signal, team, workflow
from reforge.engine import adapter, antifp, dedup, intake, rejection
from reforge.engine import status as st
from reforge.session import Session


@pytest.fixture(params=["deterministic", "llm"])
def authority(request, monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", request.param)
    return request.param


def _xref(s, sym, lines, produced_by="host"):
    rec = evidence.make("ghidra", f"ghidra__get_function_xrefs: {sym}", "\n".join(lines),
                        tool_name="ghidra__get_function_xrefs", location={"function": sym},
                        produced_by=produced_by)
    return s.add_evidence(rec)


DEAD = {"title": "Command execution via CreateProcessA", "severity": "HIGH",
        "status": "REJECTED", "cwe": "CWE-78", "location": "import table",
        "plain": "The launch import is unused.",
        "description": "CreateProcessA is a dead import: it is never called."}


def _held_project():
    s = Session("b21", "b21")
    eid = _xref(s, "CreateProcessA", ["From 00401234 in FUN_00401000 [COMPUTED_CALL]"])
    s.add_finding(dict(DEAD), origin=intake.ORIGIN_LLM, tool="llm:test")
    return s, s.findings[-1], eid


# =========================================================================== 1. rejections
def test_a_dead_import_rejection_with_a_stored_call_is_held(authority):
    s, f, eid = _held_project()
    assert f["status"] == st.HYPOTHESIS and f["declared_status"] == st.REJECTED
    held = f[rejection.FIELD]
    assert held["kind"] == rejection.CALL_EVIDENCE and held["refs"] == [eid]
    dr = f["deterministic_review"]
    assert dr["agrees"] is False and dr["status"] == st.HYPOTHESIS
    assert dr["reasons"][0].startswith("the rejection says CreateProcessA is not called")
    assert eid in dr["reasons"][0] and "0x401234" in dr["reasons"][0]
    assert not adapter.is_rejection(f) and adapter.disagrees(f)
    # Fixed wording: the calling function's name (target text) stays in the detail.
    assert "FUN_00401000" not in f["status_capped_note"] and "FUN_00401000" in held["detail"]
    assert f["status_capped_note"].startswith("declared REJECTED, held at HYPOTHESIS")


def test_the_hold_is_visible_to_the_lead_and_the_validator(authority):
    s, f, _ = _held_project()
    # Batch 22: the hold says what holds it, not "[engine suggests HYPOTHESIS]".
    name = "rejection held by the engine: stored call sites contradict it"
    assert f"[{name}]" in team.project_status(s)
    assert "engine suggests" not in team.project_status(s)
    text = agent.findings_review(s)
    assert f"engine: {name} (the rejection says CreateProcessA is not called" in text
    assert "no objection" not in text


def test_the_hold_blocks_delivery_until_an_analyst_decides(authority):
    s, f, _ = _held_project()
    readiness.forget(s.id)
    assert readiness.blocking_count(s) == 1
    s.review_finding(f, decision="reject", reason="Checked by hand: the call is dead code.",
                     reviewer="alice")
    assert f["status"] == st.REJECTED and rejection.FIELD not in f
    assert not adapter.disagrees(f)
    readiness.forget(s.id)
    assert readiness.blocking_count(s) == 0
    # The report view of the decided record does not hold it again.
    view = intake.engine_review(f, known_evidence=s.evidence)
    assert view["status"] == st.REJECTED and rejection.FIELD not in view


def test_an_analyst_accept_keeps_the_held_lead(authority):
    s, f, _ = _held_project()
    s.review_finding(f, decision="accept", reason="Agreed: keep it as an open lead.",
                     reviewer="alice")
    assert f["status"] == st.HYPOTHESIS and rejection.FIELD not in f


def test_the_report_view_holds_a_stored_held_record_again(authority):
    s, f, _ = _held_project()
    view = intake.engine_review(f, known_evidence=s.evidence)
    assert view["status"] == st.HYPOTHESIS and view["deterministic_review"]["agrees"] is False
    assert view[rejection.FIELD]["kind"] == rejection.CALL_EVIDENCE


def test_a_model_prose_update_keeps_the_hold_and_a_new_status_replaces_it(authority):
    s, f, _ = _held_project()
    s.add_finding({"title": DEAD["title"], "location": DEAD["location"],
                   "impact": "Launches a helper by bare name."}, origin=intake.ORIGIN_LLM)
    assert f["status"] == st.HYPOTHESIS and rejection.FIELD in f
    if authority == "llm":
        s.add_finding({"title": DEAD["title"], "location": DEAD["location"],
                       "status": "HYPOTHESIS",
                       "description": "CreateProcessA launches the helper by bare name."},
                      origin=intake.ORIGIN_LLM)
        assert f["status"] == st.HYPOTHESIS and rejection.FIELD not in f
        assert not adapter.disagrees(f)


def test_a_rejection_on_analysis_of_the_call_stands(authority):
    s = Session("b21", "b21")
    eid = _xref(s, "CreateProcessA", ["From 00401234 in FUN_00401000 [COMPUTED_CALL]"])
    s.add_finding(dict(DEAD, location="FUN_00401000 @ 0x00401234", evidence_refs=[eid],
                       description="The command line is a constant; no input reaches it."),
                  origin=intake.ORIGIN_LLM)
    f = s.findings[-1]
    assert f["status"] == st.REJECTED and rejection.FIELD not in f
    assert adapter.is_rejection(f) and not adapter.disagrees(f)


@pytest.mark.parametrize("lines,produced_by", [
    (["From 00401234 in FUN_00401000 [DATA]"], "host"),              # no call in the answer
    (["From 00401234 in FUN_00401000 [COMPUTED_CALL]"], "bridge"),   # not ReTrace's own output
    (["From 00401234 in CreateProcessA [UNCONDITIONAL_JUMP]"], "host"),  # the sink's thunk
])
def test_no_hold_without_a_host_call_record(authority, lines, produced_by):
    s = Session("b21", "b21")
    _xref(s, "CreateProcessA", lines, produced_by=produced_by)
    s.add_finding(dict(DEAD), origin=intake.ORIGIN_LLM)
    assert s.findings[-1]["status"] == st.REJECTED


def test_a_claim_about_the_caller_is_not_a_claim_about_the_import(authority):
    s = Session("b21", "b21")
    _xref(s, "CreateProcessA", ["From 00401234 in FUN_00401000 [COMPUTED_CALL]"])
    s.add_finding(dict(DEAD, location="FUN_00401000 @ 0x00401234",
                       description="FUN_00401000 is never called, so the launch is dead code."),
                  origin=intake.ORIGIN_LLM)
    assert s.findings[-1]["status"] == st.REJECTED


def test_disassembly_and_decompiled_calls_count():
    s = Session("b21", "b21")
    s.add_evidence(evidence.make("ghidra", "disasm", "004010c6: CALL dword ptr "
                                 "[->USER32.DLL::wsprintfA]", tool_name="ghidra__disassemble",
                                 location={"function": "FUN_004010c0"}))
    s.add_evidence(evidence.make("ghidra", "dec", "void FUN_00401100(char *p)\n{\n"
                                 "  lstrcpyA(&DAT_00403000,p);\n}",
                                 tool_name="ghidra__decompile_function",
                                 location={"function": "FUN_00401100"}))
    known = evidence.index(s.evidence)
    sites = rejection.call_sites(known, ["wsprintf", "lstrcpy"])
    assert {(x.symbol, x.address) for x in sites} == {("wsprintf", "0x4010c6"),
                                                      ("lstrcpy", "")}


def test_a_literal_or_a_comment_naming_a_sink_is_no_call():
    """Fix round: a target string "CreateProcessA(" in decompiled code, a char literal, a C or a
    listing comment naming the sink cannot hold a rejection; the same line's real call still
    counts."""
    s = Session("b21", "b21")
    s.add_evidence(evidence.make("ghidra", "dec", "void FUN_00401100(void)\n{\n"
                                 '  puts("CreateProcessA(cmd) failed");\n'
                                 "  /* CreateProcessA(x) */ log('C');  // CreateProcessA(y)\n}",
                                 tool_name="ghidra__decompile_function",
                                 location={"function": "FUN_00401100"}))
    s.add_evidence(evidence.make("ghidra", "disasm", "004010c6: PUSH 0x403000 ; "
                                 "CALL CreateProcessA in the original source",
                                 tool_name="ghidra__disassemble",
                                 location={"function": "FUN_004010c0"}))
    known = evidence.index(s.evidence)
    assert rejection.call_sites(known, ["createprocess"]) == []
    s.add_evidence(evidence.make("ghidra", "dec", "void FUN_00401200(char *c)\n{\n"
                                 '  CreateProcessA(0,c,0,0,0,0,0,0,"CreateProcessA(",0);\n}',
                                 tool_name="ghidra__decompile_function",
                                 location={"function": "FUN_00401200"}))
    known = evidence.index(s.evidence)
    assert [x.function for x in rejection.call_sites(known, ["createprocess"])] == ["FUN_00401200"]


def test_the_cwe_names_the_class_when_the_finding_names_no_sink(authority):
    s = Session("b21", "b21")
    _xref(s, "CreateProcessA", ["From 00401234 in FUN_00401000 [COMPUTED_CALL]"])
    s.add_finding({"title": "Untrusted search path for the helper", "severity": "HIGH",
                   "status": "REJECTED", "cwe": "CWE-426", "location": "import table",
                   "description": "Dead import, nothing is launched."},
                  origin=intake.ORIGIN_LLM)
    assert s.findings[-1]["status"] == st.HYPOTHESIS


def test_missing_steps_about_its_own_subject_keep_a_hypothesis(authority):
    s = Session("b21", "b21")
    s.add_finding(dict(DEAD, location="FUN_00401000 @ 0x00401234",
                       description="The command line looks constant.",
                       missing_validation_steps=["Read the CreateProcessA arguments at "
                                                 "runtime"]), origin=intake.ORIGIN_LLM)
    f = s.findings[-1]
    assert f["status"] == st.HYPOTHESIS and f[rejection.FIELD]["kind"] == rejection.OPEN_STEPS
    assert "still ask about CreateProcessA" in f["status_capped_note"]
    s2 = Session("b21b", "b21b")
    s2.add_finding(dict(DEAD, location="FUN_00401000 @ 0x00401234",
                        description="The command line is constant.",
                        missing_validation_steps=["Check the installer's ACL"]),
                   origin=intake.ORIGIN_LLM)
    assert s2.findings[-1]["status"] == st.REJECTED
    # The address the rejection is about counts as its subject.
    s3 = Session("b21c", "b21c")
    s3.add_finding(dict(DEAD, title="Rejected launch", location="FUN_00401000 @ 0x00401234",
                        description="Constant.",
                        missing_validation_steps=["Break at 0x401234 and read the stack"]),
                   origin=intake.ORIGIN_LLM)
    assert s3.findings[-1]["status"] == st.HYPOTHESIS


def test_an_analyst_written_rejection_is_not_held():
    s = Session("b21", "b21")
    _xref(s, "CreateProcessA", ["From 00401234 in FUN_00401000 [COMPUTED_CALL]"])
    s.add_finding(dict(DEAD), origin=intake.ORIGIN_HUMAN)
    assert s.findings[-1]["status"] == st.REJECTED


def test_a_candidate_cannot_plant_the_marker():
    s = Session("b21", "b21")
    s.add_finding(dict(DEAD, description="Unused.", **{rejection.FIELD: {"kind": "x"}}),
                  origin=intake.ORIGIN_LLM)
    f = s.findings[-1]
    assert f["status"] == st.REJECTED and rejection.FIELD not in f


def test_the_scan_is_bounded(monkeypatch):
    monkeypatch.setattr(rejection, "MAX_RECORDS", 2)
    s = Session("b21", "b21")
    for i in range(3):
        s.add_evidence(evidence.make("ghidra", f"n{i}", f"nothing {i}",
                                     tool_name="ghidra__list_functions"))
    _xref(s, "CreateProcessA", ["From 00401234 in FUN_00401000 [COMPUTED_CALL]"])
    assert rejection.call_sites(evidence.index(s.evidence), ["createprocess"]) == []


# =========================================================================== 2. anti-FP
@pytest.mark.parametrize("word,fires", [
    ("wsprintfA", True), ("wsprintfW", True), ("lstrcpyA", True), ("lstrcpyW", True),
    ("lstrcatA", True), ("lstrcatW", True), ("_mbscpy", True), ("StrCpyW", True),
    ("strcpy", True), ("memcpy", True), ("sprintf", True),
    ("StringCbCopyA", False), ("StringCchCopyW", False), ("strcpy_s", False),
    ("lstrcpynA", False), ("StrCpyNW", False), ("strncpy", False), ("my_strcpy", False),
])
def test_the_overflow_rule_covers_the_unbounded_win32_copies(word, fires):
    f = {"title": f"Overflow via {word}", "location": "FUN_00401000"}
    assert bool(antifp.would_fire(f, antifp.LIFTABLE)) is fires
    assert ("overflow_from_strcpy_import" in (antifp.apply_rules(dict(f)).get("antifp_fired")
                                              or [])) is fires


@pytest.mark.parametrize("word", ["CreateFileA", "CreateFileW", "CreateFile"])
def test_the_file_rule_covers_createfilea(word):
    f = antifp.apply_rules({"title": f"Arbitrary file write via {word}"})
    assert f["antifp_fired"] == ["arbitrary_write_from_createfile"]


def test_no_rule_note_quotes_a_target_string():
    for _name, _rx, _req, why in antifp.RULES:
        assert "Texts" not in why and "GetTempFileNameW" not in why
    old = ("anti-FP[path_traversal_from_dotdot_string]: A literal '..\\Texts\\' string is not "
           "traversal without untrusted input reaching the path.")
    f = antifp.apply_rules({"title": "Path traversal", "description": "uses ..\\ in a path",
                            "coverage_gaps": [old, "a gap of my own"]})
    assert old not in f["coverage_gaps"] and "a gap of my own" in f["coverage_gaps"]
    assert any(g.startswith("anti-FP[path_traversal_from_dotdot_string]: A '..' sequence")
               for g in f["coverage_gaps"])


# =========================================================================== 3. tooling notes
def test_a_tooling_note_is_not_a_finding():
    s = Session("b21", "b21")
    note = {"title": "x64dbg has no debuggee loaded", "severity": "HIGH", "status": "HYPOTHESIS",
            "description": "Every dynamic call failed."}
    with pytest.raises(intake.NotAFinding) as exc:
        s.add_finding(dict(note), origin=intake.ORIGIN_LLM)
    assert isinstance(exc.value, intake.FindingRejected) and exc.value.field == "location"
    assert "missing_validation_steps" in exc.value.reason
    assert "wait_for_reload" in exc.value.reason and "Nothing was stored" in exc.value.reason
    assert "debuggee loaded" not in exc.value.reason        # nothing of the candidate quoted
    assert s.findings == []


@pytest.mark.parametrize("extra,origin", [
    ({"severity": "LOW"}, intake.ORIGIN_LLM),
    ({"severity": "INFO"}, intake.ORIGIN_LLM),
    ({"cwe": "CWE-78"}, intake.ORIGIN_LLM),
    ({"location": "FUN_00401000"}, intake.ORIGIN_LLM),
    ({}, intake.ORIGIN_HUMAN),
    ({}, intake.ORIGIN_STATIC),
])
def test_a_placed_or_low_or_non_model_finding_is_admitted(extra, origin):
    s = Session("b21", "b21")
    s.add_finding({"title": "Something", "severity": "HIGH", "status": "HYPOTHESIS", **extra},
                  origin=origin)
    assert len(s.findings) == 1


def test_an_update_of_an_existing_finding_is_not_refused():
    s = Session("b21", "b21")
    s.add_finding({"title": "Lead", "severity": "LOW", "status": "HYPOTHESIS"},
                  origin=intake.ORIGIN_LLM)
    s.add_finding({"title": "Lead", "severity": "HIGH", "status": "HYPOTHESIS"},
                  origin=intake.ORIGIN_LLM)
    assert len(s.findings) == 1


# =========================================================================== 4. CWE identity
def _id(cwe, **kw):
    return dedup.finding_id({"title": "Overflow in FUN_00401000", "cwe": cwe,
                             "location": "FUN_00401000 @ 0x00401234", **kw}, "sha")


def _old_id(f, sha="sha"):
    """The id the code before batch 21 gave a finding: its own CWE in the key."""
    m = re.search(r"cwe-?(\d+)", str(f.get("cwe") or ""), re.I)
    parts = [sha, dedup._root_cause(f), dedup._component(f), dedup._location(f),
             f"cwe-{m.group(1)}" if m else ""]
    return "F-" + hashlib.sha256("|".join(parts).encode()).hexdigest()[:12]


@pytest.mark.parametrize("cwe", ["CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-787",
                                 "CWE-22", "CWE-36", "CWE-77", "CWE-426", "CWE-427", "CWE-259",
                                 "CWE-798", "CWE-125"])
def test_every_stored_id_keeps_resolving(cwe):
    """Fix round: the family is not the identity, so a finding stored under any member keeps
    the id it was given before batch 21, and the report view shows that id."""
    f = {"title": "Overflow in FUN_00401000", "cwe": cwe, "location": "FUN_00401000 @ 0x00401234"}
    assert dedup.finding_id(f, "sha") == _old_id(f)
    assert dedup.deduplicate([dict(f)], "sha")[0]["id"] == _old_id(f)


def test_the_family_key_is_shared_by_its_members():
    assert len({dedup.finding_id({"title": "Overflow in FUN_1", "cwe": c, "location": "FUN_1"},
                                 family=True)
                for c in ("CWE-120", "CWE-121", "CWE-122", "CWE-787", "CWE-119")}) == 1
    assert len({dedup.finding_id({"title": "Traversal in FUN_1", "cwe": c, "location": "FUN_1"},
                                 family=True) for c in ("CWE-22", "CWE-23", "CWE-36")}) == 1
    assert dedup.cwe_family("CWE-125") == 125


def test_a_model_moving_cwe_within_a_family_updates_one_report_entry():
    """A restatement (another title, the same evidence or none of its own) is merged."""
    from reforge import report_pt
    s = Session("b21", "b21")
    base = {"title": "Stack overflow in FUN_00401000", "severity": "HIGH",
            "status": "HYPOTHESIS", "location": "FUN_00401000 @ 0x00401234",
            "description": "strcpy into a local buffer."}
    s.add_finding(dict(base, cwe="CWE-121"), origin=intake.ORIGIN_LLM)
    s.add_finding(dict(base, title="Buffer overflow in FUN_00401000", cwe="CWE-787"),
                  origin=intake.ORIGIN_LLM)
    assert len(s.findings) == 2
    assert s.findings[0]["id"] == _old_id(s.findings[0], "")
    view = report_pt.report_view(s)["findings"]
    assert len(view) == 1 and view[0]["id"] == s.findings[0]["id"]


def test_an_update_by_the_owner_within_the_family_keeps_the_id(monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")    # the model's write sets its CWE
    s = Session("b21", "b21")
    base = {"title": "Stack overflow in FUN_00401000", "severity": "HIGH",
            "status": "HYPOTHESIS", "location": "FUN_00401000 @ 0x00401234",
            "description": "strcpy into a local buffer."}
    s.add_finding(dict(base, cwe="CWE-121"), origin=intake.ORIGIN_LLM)
    first = s.findings[0]["id"]
    s.add_finding(dict(base, cwe="CWE-787"), origin=intake.ORIGIN_LLM)
    assert len(s.findings) == 1 and s.findings[0]["cwe"] == "CWE-787"
    assert s.findings[0]["id"] == first
    s.add_finding(dict(base, cwe="CWE-125"), origin=intake.ORIGIN_LLM)   # another family
    assert s.findings[0]["id"] != first
    # A candidate cannot choose the identity.
    s2 = Session("b21b", "b21b")
    s2.add_finding(dict(base, cwe="CWE-787", cwe_identity="CWE-121"), origin=intake.ORIGIN_LLM)
    assert s2.findings[0]["id"] == _old_id(dict(base, cwe="CWE-787"), "")
    assert "cwe_identity" not in s2.findings[0]


def _ev_id(s, text):
    return s.add_evidence(evidence.make("ghidra", "dec", text, tool_name="ghidra__decompile_function"))


@pytest.mark.parametrize("a,b", [("CWE-121", "CWE-122"), ("CWE-22", "CWE-36")])
def test_two_findings_with_their_own_evidence_stay_apart(a, b):
    """Reviewers' NOTE-1: a stack and a heap overflow in one function, or a CWE-22 and a CWE-36,
    each from its own records, are two findings."""
    from reforge import report_pt
    s = Session("b21", "b21")
    e1, e2 = _ev_id(s, "FUN_00401000: strcpy(local_108, p)"), _ev_id(s, "FUN_00401000: memcpy(q, p, n)")
    for cwe, ref, title in ((a, e1, "First defect in FUN_00401000"),
                            (b, e2, "Second defect in FUN_00401000")):
        s.add_finding({"title": title, "severity": "HIGH", "status": "HYPOTHESIS", "cwe": cwe,
                       "location": "FUN_00401000 @ 0x00401234", "evidence_refs": [ref],
                       "root_cause": "memory-corruption", "description": "a defect"},
                      origin=intake.ORIGIN_LLM)
    view = report_pt.report_view(s)["findings"]
    assert len(view) == 2
    assert {v["id"] for v in view} == {f["id"] for f in s.findings}


def test_another_owners_family_member_stays_apart():
    f1 = {"title": "Overflow in FUN_1", "cwe": "CWE-121", "location": "FUN_1", "origin": "llm",
          "status": "HYPOTHESIS", "severity": "HIGH"}
    f2 = dict(f1, cwe="CWE-787", origin="static_analysis")
    assert len(dedup.deduplicate([f1, f2])) == 2


@pytest.mark.parametrize("cwe,text,want", [
    ("CWE-121", "wsprintfA copies argv into a global buffer at DAT_00403000", "CWE-787"),
    ("CWE-121", "strcpy into a stack buffer local_108", "CWE-121"),
    ("CWE-121", "the copy target is a global buffer; the stack cookie does not help", "CWE-121"),
    ("CWE-121", "a copy into a buffer", "CWE-121"),
    ("CWE-122", "strcpy into the local buffer local_20 on the stack", "CWE-121"),
    ("CWE-121", "memcpy into a heap block from malloc", "CWE-122"),
    (["CWE-121", "CWE-120"], "lstrcpyA into the global buffer g_name", ["CWE-787", "CWE-120"]),
])
def test_a_region_cwe_follows_the_region_the_finding_names(cwe, text, want):
    s = Session("b21", "b21")
    s.add_finding({"title": "Overflow", "severity": "HIGH", "status": "HYPOTHESIS", "cwe": cwe,
                   "location": "FUN_00401000", "description": text}, origin=intake.ORIGIN_LLM)
    f = s.findings[-1]
    assert f["cwe"] == want
    noted = any(str(b).startswith("normalised cwe CWE-12") for b in
                f.get("blocked_enrichment") or [])
    assert noted is (want != cwe)


@pytest.mark.parametrize("cwe,text,want", [
    # A global named only as the source says nothing about the destination's region.
    ("CWE-122", "strcpy(local_108, DAT_00403000) copies the config into a stack buffer", "CWE-121"),
    ("CWE-121", "memcpy copies g_config into a heap block from malloc", "CWE-122"),
    ("CWE-121", "strcpy(local_108, DAT_00403000) overflows the stack buffer", "CWE-121"),
    # Written to, it does.
    ("CWE-121", "lstrcpyA(g_name, argv[1]) has no bound", "CWE-787"),
    ("CWE-121", "the copy overflows into DAT_00403000", "CWE-787"),
])
def test_a_global_counts_only_as_the_destination(cwe, text, want):
    s = Session("b21", "b21")
    s.add_finding({"title": "Overflow", "severity": "HIGH", "status": "HYPOTHESIS", "cwe": cwe,
                   "location": "FUN_00401000", "description": text}, origin=intake.ORIGIN_LLM)
    assert s.findings[-1]["cwe"] == want


@pytest.mark.parametrize("origin", [intake.ORIGIN_HUMAN, "static_analysis"])
def test_an_analyst_or_analyzer_cwe_is_kept_as_written(origin):
    s = Session("b21", "b21")
    s.add_finding({"title": "Overflow", "severity": "HIGH", "status": "HYPOTHESIS",
                   "cwe": "CWE-121", "location": "FUN_00401000",
                   "description": "wsprintfA copies argv into a global buffer at DAT_00403000"},
                  origin=origin)
    assert s.findings[-1]["cwe"] == "CWE-121"


# =========================================================================== 5. evidence dedup
def test_same_output_at_two_addresses_is_two_records():
    s = Session("b21", "b21")

    def read(addr):
        rec = evidence.make("x64dbg", "x64dbg__MemoryRead: 00 00", "00 00 00 00",
                            tool_name="x64dbg__MemoryRead", location={"address": addr})
        return s.add_evidence(rec)

    a, b, again = read("0x401000"), read("0x402000"), read("0x401000")
    assert a != b and again == a
    assert [e["location"]["address"] for e in s.evidence] == ["0x401000", "0x402000"]


# =========================================================================== 6. workflow
def _lead(s, refs=(), status="HYPOTHESIS", severity="HIGH"):
    eid = s.add_evidence(evidence.make("ghidra", "dec", "FUN_00401200 calls strcpy(dst, p)",
                                       tool_name="ghidra__decompile_function"))
    s.add_finding({"title": "Stack overflow in FUN_00401200", "severity": severity,
                   "location": "FUN_00401200 @ 0x00401234", "cwe": "CWE-121",
                   "status": status, "description": "strcpy of the packet",
                   "evidence_refs": [eid, *refs]}, origin=intake.ORIGIN_LLM)
    return s.findings[-1]


def _done(s, key):
    readiness.forget(s.id)
    return {p["key"]: p["done"] for p in workflow.guidance(s)["phases"]}[key]


def _break_record():
    """A BreakAndInspect stop in the x64dbg server's reply shape (batch 21): the `debuggee` header
    the server writes when it verified the debuggee paused, the breakpoint it set, where cip
    stopped (the same address) and `hit` true."""
    return evidence.make("x64dbg", "x64dbg__BreakAndInspect: hit",
                         json.dumps({"debuggee": {"state": "paused", "pid": 4242,
                                                  "image": {"path": "C:\\lab\\target.exe"}},
                                     "breakpoint": "0x401234", "hit": True,
                                     "stopped_at": "0x401234",
                                     "arguments": [{"index": 1, "value": "0x100"}]}),
                         tool_name="x64dbg__BreakAndInspect")


def test_any_debugger_record_no_longer_completes_exploitability(authority):
    s = Session("wf", "wf")
    _lead(s)
    s.log_tool("x64dbg__DebugRun", {}, "running", False, True)
    s.add_evidence(_break_record())                    # not cited by the lead
    assert workflow.snapshot(s)["dynamic_evidence"] is True
    assert _done(s, "exploitability") is False
    s.phase = "exploitability"
    assert "1 open HIGH/CRITICAL lead without a runtime outcome" in \
        workflow.guidance(s)["next_steps"][0]


def test_a_cited_runtime_record_settles_the_lead(authority):
    s = Session("wf", "wf")
    eid = s.add_evidence(_break_record())
    _lead(s, refs=[eid])
    assert _done(s, "exploitability") is True


def test_an_uploaded_capture_alone_does_not_settle_it(authority):
    s = Session("wf", "wf")
    cap = evidence.make("procmon", "procmon__procmon_query_events",
                        json.dumps({"count": 1, "events": [{"Operation": "CreateFile"}]}),
                        tool_name="procmon__procmon_query_events")
    eid = s.add_evidence(cap)
    assert evidence.is_runtime_record(s.evidence[-1])
    _lead(s, refs=[eid])
    assert _done(s, "exploitability") is False


def test_a_static_confirmation_does_not_settle_it(monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    s = Session("wf", "wf")
    f = _lead(s, status="CONFIRMED_STATIC")
    assert f["status"] == st.CONFIRMED_STATIC
    assert workflow.snapshot(s)["confirmed"]
    assert _done(s, "exploitability") is False


def test_medium_leads_do_not_need_a_runtime_outcome(authority):
    s = Session("wf", "wf")
    _lead(s, severity="MEDIUM")
    assert _done(s, "exploitability") is True


@pytest.mark.parametrize("block", ["static", "no_debugger", "denied"])
def test_a_recorded_block_settles_it(authority, block):
    s = Session("wf", "wf")
    _lead(s)
    if block == "static":
        s.mode = "static"
        reason = "static project"
    elif block == "no_debugger":
        s.note_agent_run([{"server": "ghidra", "state": "connected", "tools": 30},
                          {"server": "x64dbg", "state": "offline", "tools": 0}])
        reason = "no runtime tool"
    else:
        s.log_tool("x64dbg__DebugRun", {}, "DENIED by operator.", True, False)
        reason = "the operator denied"
    snap = workflow.snapshot(s)
    assert snap["runtime_blocked"].startswith(reason)
    assert snap["runtime_outcomes"][0]["outcome"].startswith("blocked: ")
    assert _done(s, "exploitability") is True


def test_a_debugger_that_ran_after_a_denial_lifts_the_block(authority):
    s = Session("wf", "wf")
    _lead(s)
    s.log_tool("x64dbg__DebugRun", {}, "DENIED by operator.", True, False)
    s.log_tool("x64dbg__DebugRun", {}, "running", False, True)
    assert _done(s, "exploitability") is False


def test_validation_comes_before_reporting():
    order = [p["key"] for p in workflow.PHASES]
    assert order.index("validation") < order.index("reporting") == len(order) - 1
    # The vocabulary the retrace MCP server lists is unchanged (a set of names).
    assert sorted(workflow._KEYS) == sorted(order)


def test_validation_is_judged_without_a_report(authority):
    s = Session("wf", "wf")
    f = _lead(s, severity="MEDIUM")
    assert s.report_generated is False
    assert _done(s, "validation") is False             # an undecided lead blocks delivery
    s.review_finding(f, decision="reject", reason="Length checked by the caller upstream.",
                     reviewer="alice")
    assert _done(s, "validation") is True
    assert workflow.guidance(s)["phase"] != "validation"


# =========================================================================== 7. procmon ComSpec
def _procmon_xml(tmp_path, events):
    from benchmarks import traces
    p = tmp_path / "trace.xml"
    p.write_bytes(traces.procmon_xml(events))
    return str(p)


def test_comspec_in_the_environment_is_not_a_command_launch(tmp_path):
    from benchmarks import traces as T
    path = _procmon_xml(tmp_path, T.target_start(environment=T.FULL_ENVIRONMENT))
    res = heuristics.analyze_procmon(path, target_names=["app.exe"])
    assert not [f for f in res["findings"] if f["id"] == "procmon.command.spawn"]


def test_a_child_interpreter_is_still_a_command_launch(tmp_path):
    from benchmarks import traces as T
    path = _procmon_xml(tmp_path, T.target_start(environment=T.FULL_ENVIRONMENT) + [
        T.Event("app.exe", 1234, "Process Create", "C:\\App\\helper.exe",
                detail='PID: 2400, Command line: "C:\\Windows\\System32\\cmd.exe" /c x')])
    (f,) = [f for f in heuristics.analyze_procmon(path, target_names=["app.exe"])["findings"]
            if f["id"] == "procmon.command.spawn"]
    assert len(f["evidence"]) == 1 and "Process Create" in f["evidence"][0]


# =========================================================================== 8. strings
@pytest.mark.parametrize("text,kind", [
    ("update.vendor.com", "url"), ("www.example.it", "url"), ("api.vendor.io/v1", "url"),
    ("telemetry.vendor.net:8443/api", "url"), ("help.vendor.de", "url"),
    ("Texts.txt", "generic"), ("v1.2", "generic"), ("System.IO", "generic"),
    ("logger.info", "generic"), ("user.id", "generic"), ("this.name", "generic"),
    ("example.it", "generic"), ("MyApp.Settings", "generic"), ("1.2.co", "generic"),
    ("report.pdf", "generic"), ("a.b", "generic"),
])
def test_the_url_category_holds_host_names(text, kind):
    assert string_signal.classify(text) == kind
