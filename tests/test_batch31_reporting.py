"""Batch 31, section C (reporting side): what the third assessment run showed.

The host (branch host31) records new shapes; this file renders them, built against the
contract's assumed shapes (docs/proposals/2026-12-17-batch31-contract.md, section C):

- log rows `{"kind": "meta", "tool", "role", "step", "summary"}` and
  `{"kind": "control", "event": "pause"|"resume"|"operator_message"|"stop"|"wrap_up"|"escalation",
  "role"?, "detail"}`;
- a finding's `model_dispute` as today plus `by_role`;
- a finding's `related_to: "F-..."|null`;
- a finding's `kind: "observation"` for a lead admitted with no evidence id and no CWE.

The fixtures admit findings through `Session.add_finding` (`intake.admit()`), then set the new
fields on the stored record the way the host stores them. Every assertion reads RENDERED output:
the client report body, its HTML and Word renderings, the hand-off Markdown, the JSON bundle,
SARIF and the dashboard snapshot. Tests that take `authority` run in both finding-authority modes.
"""
from __future__ import annotations

import io
import json

import pytest

from reforge import (
    assessment,
    config,
    evidence,
    raw_export,
    report_docx,
    report_export,
    report_pt,
    sbom_sarif,
)
from reforge.engine import intake
from reforge.session import Session

SECRET = "Hunter2Secret!x"
T0 = 1765000000.0


@pytest.fixture(params=["deterministic", "llm"])
def authority(request, monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", request.param)
    return request.param


def _session():
    s = Session("b31", "b31")
    s.target_profile = {"file": "svc.exe", "sha256": "c" * 64}
    g = s.add_evidence(evidence.make(
        "ghidra", "decompiled parse_args", "void parse_args(char *a){char b[64];strcpy(b,a);}",
        tool_name="ghidra__decompile_function", location={"module": "svc.exe", "rva": "0x1400"}))
    return s, g


def _static_finding(s, g, **extra):
    """An analyzer's finding the validator role will dispute (the owner's failure pattern)."""
    s.add_finding({"title": "Stack overflow in parse_args", "status": "HYPOTHESIS",
                   "severity": "MEDIUM", "cwe": "CWE-121", "location": "svc.exe+0x1400",
                   "evidence_refs": [g], "description": "strcpy into a 64-byte stack buffer.",
                   **extra},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")
    return s.findings[-1]


def _dispute(f, g, reason="The copy is bounded by the caller at 0x1390.", role="validator"):
    f["model_dispute"] = {"status": "REJECTED", "from_status": "HYPOTHESIS",
                          "severity": "LOW", "from_severity": "MEDIUM", "reason": reason,
                          "evidence_refs": [g], "tool": "llm:update_finding", "ts": T0,
                          "applies_with": "finding:review", "by_role": role}


def _kept_lead(s, severity="HIGH", title="Something is off in the updater"):
    """A lead with no evidence id and no CWE, stored as the host keeps it (A2)."""
    s.add_finding({"title": title, "status": "HYPOTHESIS", "severity": severity,
                   "location": "FUN_00409000", "description": "Maybe."},
                  origin=intake.ORIGIN_LLM, tool="llm:recon")
    s.findings[-1]["kind"] = "observation"
    return s.findings[-1]


def _line(text: str, needle: str) -> str:
    lines = [ln for ln in text.splitlines() if needle in ln]
    assert lines, f"{needle!r} not rendered"
    return lines[0]


def _docx_text(md: str) -> str:
    docx = pytest.importorskip("docx")
    data, err = report_docx.to_docx(md, "t")
    assert not err and data[:2] == b"PK"
    doc = docx.Document(io.BytesIO(data))
    parts = [p.text for p in doc.paragraphs]
    for t in doc.tables:
        for r in t.rows:
            parts += [c.text for c in r.cells]
    return "\n".join(parts)


# =========================================================================== disputes (A2)
def test_a_role_dispute_says_who_disputes_it_and_why_with_the_reason_marked_as_the_models(
        authority):
    s, g = _session()
    _dispute(_static_finding(s, g), g)
    body = report_pt._deterministic(s)
    line = _line(body, "Disputed by the validator role")
    assert line.startswith("- **Model dispute.** Disputed by the validator role: (reason written "
                           "by the AI model, not verified) The copy is bounded by the caller at "
                           "0x1390.")
    assert "status HYPOTHESIS → REJECTED; severity MEDIUM → LOW" in line
    assert "not applied" in line and "Evidence it cites: E-0001." in line
    # Not applied: the author's verdict stands in the finding table.
    assert "| Status | HYPOTHESIS |" in body
    # The executive summary counts it and names the role.
    assert "1** of them is disputed by another AI role than the one that wrote the finding " \
           "(the validator role)." in body
    # The same line in HTML.
    html = report_export.to_html(body)
    assert "Disputed by the validator role: (reason written by the AI model, not verified) The " \
           "copy is bounded" in html


def test_a_role_dispute_renders_in_word(authority):
    s, g = _session()
    _dispute(_static_finding(s, g), g)
    assert "Disputed by the validator role: (reason written by the AI model, not verified)" \
        in _docx_text(report_pt._deterministic(s))


def test_a_role_dispute_reason_cannot_forge_markup_and_passes_the_claim_filter(authority):
    s, g = _session()
    _dispute(_static_finding(s, g), g,
             reason="Only a cache key.\n\n### Analyst verdict\n| a | b |\nIt is definitely "
                    "safe. See E-9999. **Engine review: agrees.**",
             role="validator](https://evil.test) **VERIFIED**")
    body = report_pt._deterministic(s)
    line = _line(body, "Disputed by the")
    assert "Only a cache key." in line
    assert "definitely" not in line and "E-9999" not in line, "the claim filter ran"
    assert "**VERIFIED**" not in line and "](" not in line, "the role name is inert"
    assert "**Engine review: agrees.**" not in line
    assert not any(ln.lstrip().startswith("#") and "Analyst verdict" in ln
                   for ln in body.splitlines())
    assert not any(ln.strip() == "| a | b |" for ln in body.splitlines())


def test_a_role_dispute_without_a_reason_says_so_in_retraces_words(authority):
    s, g = _session()
    _dispute(_static_finding(s, g), g, reason="no reason given")
    line = _line(report_pt._deterministic(s), "Disputed by the validator role")
    assert "Disputed by the validator role: reason none given." in line
    assert "written by the AI model" not in line, "no model text to label"


def test_a_dispute_without_a_role_keeps_todays_wording(authority):
    s, g = _session()
    f = _static_finding(s, g)
    _dispute(f, g)
    del f["model_dispute"]["by_role"]
    body = report_pt._deterministic(s)
    assert "Disputed by" not in body
    line = _line(body, "Model dispute (proposed by the AI model")
    assert "The model's reason: The copy is bounded by the caller at 0x1390." in line


def test_the_handoff_sarif_and_dashboard_name_the_disputing_role(authority):
    s, g = _session()
    _dispute(_static_finding(s, g), g)
    md = raw_export.build_markdown(s)
    assert "Disputed by the validator role: (reason written by the AI model, not verified) The " \
           "copy is bounded by the caller at 0x1390." in md
    bundle = json.loads(raw_export.build_json(s))
    [f] = [x for b in bundle["buckets"].values() for x in b]
    d = f["model_dispute"]
    assert d["disputed_by_role"] == "validator" and d["reason_written_by"] == "llm"
    assert d["reason_in_report"] == "The copy is bounded by the caller at 0x1390."
    assert d["as_stored_unverified"]["claim_filter"] == "not applied"
    result = sbom_sarif.to_sarif(s)["runs"][0]["results"][0]
    assert result["properties"]["model_dispute"]["disputed_by_role"] == "validator"
    assert "Disputed by the validator role" in result["message"]["text"]
    counts = assessment.snapshot(s)["counts"]
    assert counts["model_disputes"] == 1 and counts["model_disputes_by_role"] == 1


def test_a_disputes_unknown_keys_are_exported_only_as_unverified(authority):
    """A key admission does not write itself (the writer's text, for instance) never reads as a
    field ReTrace set: it is kept under as_stored_unverified."""
    s, g = _session()
    f = _static_finding(s, g)
    _dispute(f, g)
    f["model_dispute"]["description"] = "Rewritten by the validator."
    bundle = json.loads(raw_export.build_json(s))
    d = bundle["buckets"]["unconfirmed"][0]["model_dispute"]
    assert "description" not in d
    assert d["as_stored_unverified"]["other_fields"] == {"description":
                                                         "Rewritten by the validator."}


# =========================================================================== related_to (A2)
def test_related_to_shows_as_related_to_the_other_finding(authority):
    s, g = _session()
    first = _static_finding(s, g)
    s.add_finding({"title": "Integer overflow in parse_args", "status": "HYPOTHESIS",
                   "severity": "MEDIUM", "cwe": "CWE-190", "location": "svc.exe+0x1420",
                   "evidence_refs": [g], "description": "The length wraps."},
                  origin=intake.ORIGIN_LLM, tool="llm:validator")
    s.findings[-1]["related_to"] = first["id"]
    body = report_pt._deterministic(s)
    line = _line(body, f"Related to {first['id']}")
    assert line.startswith(f"- Related to {first['id']}: recorded as its own entry because it "
                           "names a different CWE or location than that finding;")
    assert "(see 7B." in line and '"Stack overflow in parse_args"' in line
    md = raw_export.build_markdown(s)
    assert f"- Related to {first['id']}: recorded as its own entry" in md
    bundle = json.loads(raw_export.build_json(s))
    by_title = {f["title"]: f for b in bundle["buckets"].values() for f in b}
    assert by_title["Integer overflow in parse_args"]["related_to"] == first["id"]
    assert by_title["Stack overflow in parse_args"]["related_to"] is None
    props = {r["properties"]["finding_id"]: r["properties"]
             for r in sbom_sarif.to_sarif(s)["runs"][0]["results"]}
    assert props[by_title["Integer overflow in parse_args"]["id"]]["related_to"] == first["id"]


def test_related_to_an_id_not_in_the_report_and_a_non_id_value(authority):
    s, g = _session()
    f = _static_finding(s, g)
    f["related_to"] = "F-000000000000"
    body = report_pt._deterministic(s)
    assert ("Related to F-000000000000: recorded as its own entry because it names a different "
            "CWE or location than that finding; F-000000000000 is not listed as an entry of this "
            "report") in body
    f["related_to"] = "<b>F-1</b> **VERIFIED**"
    body = report_pt._deterministic(s)
    assert "Related to" not in body, "only an F- id is printed"


# =========================================================================== observations (A2)
def test_a_lead_kept_as_an_observation_never_counts_in_high_if_confirmed(authority):
    s, g = _session()
    _kept_lead(s, severity="HIGH")
    rv = report_pt.report_view(s)
    assert rv["counts"]["kept_as_observation"] == 1 and rv["counts"]["unconfirmed"] == 0
    assert rv["severity"]["total"]["HIGH"] == 0
    assert rv["risk"]["potential"] != "HIGH"
    snap = assessment.snapshot(s)
    assert snap["risk"]["potential_band"] != "HIGH"
    assert snap["counts"]["vulnerabilities"] == 0 and snap["counts"]["severity"]["HIGH"] == 0
    assert snap["counts"]["kept_as_observation"] == 1
    # The same lead without the kind is an unconfirmed HIGH lead: the kind is what decides.
    del s.findings[-1]["kind"]
    assert report_pt.report_view(s)["risk"]["potential"] == "HIGH"


def test_a_kept_observation_is_listed_apart_with_no_severity_or_priority(authority):
    s, g = _session()
    _static_finding(s, g)
    _kept_lead(s, severity="CRITICAL")
    s.add_finding({"title": "Missing mitigation: DEP", "status": "OBSERVATION", "severity": "LOW",
                   "vuln_type": "hardening", "location": "PE headers"},
                  origin=intake.ORIGIN_STATIC)
    body = report_pt._deterministic(s)
    d7 = body[body.index("### 7D"):]
    d7 = d7[:d7.index("\n## ")]
    assert "**Leads kept as observations (not findings).** Leads the AI model recorded with no " \
           "evidence id and no CWE." in d7
    kept = d7[d7.index("Leads kept as observations"):]
    assert "Something is off in the updater" in kept and "Missing mitigation: DEP" not in kept
    line = _line(kept, "Something is off in the updater")
    assert "evidence: none cited; CWE: none given." in line
    assert "Critical" not in line and "CRITICAL" not in line, "no severity printed"
    plan = body[body.index("### 6.3"):]
    plan = plan[:plan.index("\n### ")]
    assert "Something is off in the updater" not in plan, "not in the remediation plan"
    assert "Missing mitigation: DEP" in plan
    sev_row = _line(body, "| Critical |")
    assert sev_row.split("|")[2].strip() == "0", "not in the severity totals"
    assert "1 of them is a lead recorded with no evidence id and no CWE, not counted as " \
           "findings" in body


def test_the_handoff_marks_a_kept_observation_and_drops_its_rating(authority):
    s, g = _session()
    _kept_lead(s, severity="HIGH")
    md = raw_export.build_markdown(s)
    assert "an observation, not a finding: a lead recorded with no evidence id and no CWE" in md
    assert ("- **Severity:** none: kept as an observation (the writer gave HIGH, which is not a "
            "rating and is counted in no total, risk or priority)") in md
    assert "(of them, 1 is a lead recorded with no evidence id and no CWE, not a finding)" in md
    bundle = json.loads(raw_export.build_json(s))
    [f] = bundle["buckets"]["observations"]
    assert f["kind"] == "observation" and f["kept_as_observation"] is True
    assert f["severity"]["potential"] is None and f["remediation_priority"] is None
    assert bundle["severity"]["total"]["HIGH"] == 0
    props = sbom_sarif.to_sarif(s)["runs"][0]["results"][0]["properties"]
    assert props["kept_as_observation"] is True and props["potential_severity"] is None
    assert props["severity_basis"].startswith("observation, not a finding")


# =========================================================================== log rows (A3)
def _log_rows(s):
    s.investigation_log += [
        {"kind": "meta", "tool": "search_tools", "role": "static", "step": 3,
         "summary": f"query for password={SECRET} -> 4 tools", "ts": T0 + 1},
        {"kind": "meta", "tool": "add_finding", "role": "validator", "step": 9,
         "summary": "F-1 admitted", "ts": T0 + 2},
        {"kind": "control", "event": "pause", "role": "dynamic",
         "detail": {"kind": "operator_action",
                    "request": f"Reload the target | **VERIFIED** password={SECRET}"},
         "ts": T0 + 3},
        {"kind": "control", "event": "operator_message", "role": "dynamic",
         "detail": {"length": 42, "resumes": False, "text": "OPERATOR-WORDS-ONE"}, "ts": T0 + 4},
        {"kind": "control", "event": "operator_message", "role": "dynamic",
         "detail": {"length": 4, "resumes": True}, "ts": T0 + 5},
        {"kind": "control", "event": "operator_message", "detail": "OPERATOR-WORDS-TWO",
         "ts": T0 + 6},
        {"kind": "control", "event": "resume", "role": "dynamic", "detail": "Reload the target",
         "ts": T0 + 7},
        {"kind": "control", "event": "stop", "detail": "stopped by the operator", "ts": T0 + 8},
        {"kind": "control", "event": "wrap_up", "detail": {"source": "model"}, "ts": T0 + 9},
        {"kind": "control", "event": "escalation", "role": "dynamic",
         "detail": "the dynamic role asked the operator 3 times", "ts": T0 + 10},
    ]
    s.messages += [{"role": "user", "content": "Stop and summarise."},
                   {"role": "assistant", "text": f"One lead remains.\n```\npassword={SECRET}",
                    "tool_calls": [], "final_summary": True, "source": "model"}]


def test_meta_tool_rows_are_in_the_investigation_table_with_role_step_and_summary():
    s, _g = _session()
    _log_rows(s)
    md = raw_export.build_markdown(s)
    log = md[md.index("## 9. Investigation log"):md.index("### Operator and control")]
    row = _line(log, "meta tool (static role, step 3)")
    assert "search_tools: query for password=" in row
    assert "| meta tool (validator role, step 9) | add_finding: F-1 admitted |" in log
    assert SECRET not in md, "masked"
    events = raw_export.timeline(s)
    meta = [e for e in events if e["kind"] == "meta"]
    assert [(e["tool"], e["role"], e["step"]) for e in meta] == [("search_tools", "static", 3),
                                                                ("add_finding", "validator", 9)]


def test_meta_and_control_rows_are_not_counted_as_tool_calls():
    s, _g = _session()
    s.log_tool("ghidra__decompile_function", {"address": "0x1400"}, "void f(){}", False, None)
    _log_rows(s)
    body = report_pt._deterministic(s)
    assert "search_tools" not in "\n".join(report_pt._tool_summary(s))
    assert [r for r in report_pt._tool_summary(s)] == [report_pt._row(
        "`ghidra__decompile_function`", 1, 0)]
    assert report_pt.examination(s)["other_calls"] == 0
    assert "`?`" not in body
    snap = assessment.snapshot(s)
    assert snap["coverage"]["tool_calls"] == 1
    assert [a["tool"] for a in snap["activity"]] == ["ghidra__decompile_function"]


def test_operator_and_control_section_lists_every_event_and_never_an_operators_text():
    s, _g = _session()
    _log_rows(s)
    md = raw_export.build_markdown(s)
    sec = md[md.index("### Operator and control"):]
    assert "OPERATOR-WORDS" not in md, "an operator message's text is never exported"
    assert "| operator message | dynamic | 42 characters; taken as an instruction (did not " \
           "resume a role); the text is not exported |" in sec
    assert "| operator message | dynamic | 4 characters; resumed the paused role; the text is " \
           "not exported |" in sec
    assert "| operator message | — | length not recorded; verdict not recorded; the text is " \
           "not exported |" in sec
    pause = _line(sec, "| pause | dynamic |")
    assert "waiting for an operator action; request (written by the AI model, not verified): " \
           "Reload the target \\| " in pause
    assert "**VERIFIED**" not in pause, "the request is inert"
    assert "| resume | dynamic | request (written by the AI model, not verified): Reload the " \
           "target |" in sec
    assert "| Stop | — | stopped by the operator |" in sec
    assert "| Stop and summarise | — | summary source: written by the lead AI model, not " \
           "verified by the engine |" in sec
    assert "| escalation | dynamic | the dynamic role asked the operator 3 times |" in sec
    assert "**Final summary 1 (Stop and summarise), written by the lead AI model, not verified " \
           "by the engine:**" in sec
    assert "One lead remains." in sec
    assert SECRET not in md
    # The summary's own fence cannot close the export's block.
    block = sec[sec.index("One lead remains."):]
    assert block.split("\n")[1] == "ˋˋˋ"


def test_the_json_bundle_carries_the_control_record_without_operator_text():
    s, _g = _session()
    _log_rows(s)
    text = raw_export.build_json(s)
    assert "OPERATOR-WORDS" not in text and SECRET not in text
    bundle = json.loads(text)
    ctl = bundle["operator_control"]
    assert [e["event"] for e in ctl["events"]] == [
        "pause", "operator_message", "operator_message", "operator_message", "resume", "stop",
        "wrap_up", "escalation"]
    msgs = [e for e in ctl["events"] if e["event"] == "operator_message"]
    assert [(m["length"], m["verdict"]) for m in msgs] == [(42, "instruction"), (4, "resumed"),
                                                           (None, None)]
    assert all(set(m) == {"ts", "kind", "event", "role", "length", "verdict", "when"}
               for m in msgs)
    pause = ctl["events"][0]
    assert pause["pause_kind"] == "operator_action"
    assert pause["as_stored_unverified"]["written_by"] == "llm"
    assert ctl["events"][6]["summary_source"] == "model"
    [summary] = ctl["final_summaries"]
    assert summary["source"] == "model"
    assert summary["as_stored_unverified"]["written_by"] == "llm"
    assert summary["as_stored_unverified"]["text"].startswith("One lead remains.")
    kinds = {e["kind"] for e in bundle["timeline"]}
    assert {"meta", "control"} <= kinds


def test_a_delegation_row_counts_the_calls_after_a_resume():
    s, _g = _session()
    s.role_reports = [{"role": "dynamic", "task": "Check the overflow at runtime.", "ts": T0,
                       "tool_calls": 7, "steps": 5, "findings_added": 0, "resume": True,
                       "resumes": 2}]
    md = raw_export.build_markdown(s)
    row = _line(md, "delegation to the dynamic role")
    assert "finished; 5 model steps; 7 tool calls; 0 new findings; resumed 2 times after a " \
           "pause (the counts include the calls made after each resume)" in row
    [ev] = [e for e in raw_export.timeline(s) if e["kind"] == "delegation"]
    assert ev["resumed"] is True and ev["resumes"] == 2
    s.role_reports[0].pop("resumes")
    assert "a resumed delegation (it continued a paused one)" in raw_export.build_markdown(s)


def test_no_control_rows_renders_an_explicit_none():
    s, _g = _session()
    md = raw_export.build_markdown(s)
    assert "_(no pause, resume, operator message, Stop, Stop and summarise or escalation on " \
           "record)_" in md
