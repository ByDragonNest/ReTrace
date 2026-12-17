"""Batch 31, section C (reporting side): what the third assessment run showed.

Renders the shapes the host writes (docs/proposals/2026-12-17-batch31-contract.md, section C,
and the fix round's shapes):

- log rows written by the host's own writers, `Session.log_meta` (`{"kind": "meta", "tool",
  "role"?, "step", "summary"}`) and `Session.log_control` (`{"kind": "control", "event",
  "detail": str, "role"?}` plus `length`/`resumes` on an operator message, `pause_kind` on a
  pause, a resume or an escalation, `source` on a wrap-up);
- a finding's `model_dispute` (today's keys, `status` the requested status, `text` the writer's
  prose as a field mapping, `by_role` only on a cross-role dispute) and `other_disputes` (further
  roles' disputes, same shape, at most 3);
- a finding's `status_by: "llm:<role>"` when another role's status raise was applied;
- a finding's `related_to` and `kind: "observation"`;
- a paused delegation's `resumes` and `after_resume`, written by `team.run_role` itself in
  `test_after_resume_from_the_real_host_shows_on_the_delegation_row`.

The fixtures admit findings through `Session.add_finding` (`intake.admit()`), then set the new
finding fields on the stored record the way the host stores them. Every assertion reads RENDERED
output: the client report body, its HTML and Word renderings, the hand-off Markdown, the JSON
bundle, SARIF and the dashboard snapshot. Tests that take `authority` run in both modes.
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
    team,
)
from reforge.engine import intake
from reforge.session import ROLE_CONTEXT, Session
from tests.test_pause_resume import (  # noqa: F401 - the fixture and the fakes
    Host,
    Model,
    _ctx,
    _decompile,
    _pause,
    _role,
    env,
)
from tests.test_pause_resume import _session as _pr_session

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
    """An analyzer's finding: no model role owns it."""
    s.add_finding({"title": "Stack overflow in parse_args", "status": "HYPOTHESIS",
                   "severity": "MEDIUM", "cwe": "CWE-121", "location": "svc.exe+0x1400",
                   "evidence_refs": [g], "description": "strcpy into a 64-byte stack buffer.",
                   **extra},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")
    return s.findings[-1]


def _role_finding(s, g, role="static"):
    """A finding the static role's model wrote: a cross-role write on it is a dispute (A2)."""
    s.add_finding({"title": "Stack overflow in parse_args", "status": "HYPOTHESIS",
                   "severity": "MEDIUM", "cwe": "CWE-121", "location": "svc.exe+0x1400",
                   "evidence_refs": [g], "description": "strcpy into a 64-byte stack buffer."},
                  origin=intake.ORIGIN_LLM, tool=f"llm:{role}")
    return s.findings[-1]


def _dispute_shape(g, reason="The copy is bounded by the caller at 0x1390.", role="validator",
                   text=None):
    """A cross-role dispute as the host stores it: the requested status (not applied), the
    reason, the writer's prose as `text`, and `by_role`."""
    return {"status": "REJECTED", "from_status": "HYPOTHESIS", "from_severity": "MEDIUM",
            "reason": reason, "evidence_refs": [g], "tool": "llm:update_finding", "ts": T0,
            "applies_with": "finding:review", "by_role": role,
            "text": text if text is not None else
            {"description": "The length is checked at 0x1390 before the copy."}}


def _dispute(f, g, **kw):
    f["model_dispute"] = _dispute_shape(g, **kw)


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
    _dispute(_role_finding(s, g), g)
    body = report_pt._deterministic(s)
    line = _line(body, "Disputed by the validator role")
    assert line == (
        "- **Model dispute.** Disputed by the validator role: (reason written by the AI model, "
        "not verified) The copy is bounded by the caller at 0x1390. It proposes REJECTED (the "
        "finding is HYPOTHESIS); not applied, the finding keeps its author's text and verdict "
        "until an analyst or the lead decides. Evidence it cites: E-0001. Proposed on "
        "2025-12-06 05:46 UTC.")
    wrote = _line(body, "What the validator role wrote")
    assert wrote == ('- What the validator role wrote (AI model text, not verified, not applied '
                     'to the finding): description: "The length is checked at 0x1390 before the '
                     'copy.".')
    # Not applied: the author's verdict and text stand.
    assert "| Status | HYPOTHESIS |" in body
    assert "strcpy into a 64-byte stack buffer." in body
    # The executive summary counts it and names the role.
    assert "1** of them is disputed by another AI role than the one that wrote the finding " \
           "(the validator role)." in body
    # The same lines in HTML.
    html = report_export.to_html(body)
    assert "Disputed by the validator role: (reason written by the AI model, not verified) The " \
           "copy is bounded" in html
    assert "What the validator role wrote" in html


def test_a_reason_without_a_full_stop_does_not_run_into_the_next_sentence(authority):
    s, g = _session()
    _dispute(_role_finding(s, g), g, reason="It never overflows at runtime")
    line = _line(report_pt._deterministic(s), "Disputed by the validator role")
    assert "It never overflows at runtime. It proposes REJECTED" in line


def test_the_lead_is_named_only_where_the_lead_can_decide(authority):
    """A cross-role dispute on a role's finding: the lead or an analyst decides. On one an
    analyst has decided, or on a finding no model role owns, only an analyst does."""
    s, g = _session()
    f = _role_finding(s, g)
    _dispute(f, g)
    assert "until an analyst or the lead decides" in report_pt._deterministic(s)
    f["analyst_review"] = {"decision": "accept", "reason": "Checked by hand.",
                           "reviewer": "analyst", "ts": T0}
    line = _line(report_pt._deterministic(s), "Disputed by the validator role")
    assert "the lead" not in line and "not applied, it needs an analyst's review." in line
    s2, g2 = _session()
    _dispute(_static_finding(s2, g2), g2)
    line = _line(report_pt._deterministic(s2), "Disputed by the validator role")
    assert "the lead" not in line and "not applied, it needs an analyst's review." in line


def test_other_roles_disputes_are_listed_too(authority):
    s, g = _session()
    f = _role_finding(s, g)
    _dispute(f, g)
    f["other_disputes"] = [
        {**_dispute_shape(g, reason="The buffer is 256 bytes, not 64.", role="dynamic",
                          text={"impact": "None at runtime."}), "status": "PROBABLE"},
        _dispute_shape(g, reason="Seen in the recon notes.", role="recon", text={})]
    body = report_pt._deterministic(s)
    also = _line(body, "Also disputed by the dynamic role")
    assert also.startswith("- **Model dispute.** Also disputed by the dynamic role: (reason "
                           "written by the AI model, not verified) The buffer is 256 bytes, not "
                           "64. It proposes PROBABLE (the finding is HYPOTHESIS); not applied")
    assert '- What the dynamic role wrote (AI model text, not verified, not applied to the ' \
           'finding): impact: "None at runtime."' in body
    assert "Also disputed by the recon role" in body
    assert "(the dynamic role, the recon role, the validator role)" in body
    bundle = json.loads(raw_export.build_json(s))
    [entry] = bundle["buckets"]["unconfirmed"]
    assert [d["disputed_by_role"] for d in entry["other_disputes"]] == ["dynamic", "recon"]
    assert entry["other_disputes"][0]["text_in_report"] == {"impact": "None at runtime."}
    props = sbom_sarif.to_sarif(s)["runs"][0]["results"][0]["properties"]
    assert [d["disputed_by_role"] for d in props["other_disputes"]] == ["dynamic", "recon"]
    assert assessment.snapshot(s)["counts"]["model_disputes_by_role"] == 1


def test_a_role_dispute_renders_in_word(authority):
    s, g = _session()
    _dispute(_role_finding(s, g), g)
    text = _docx_text(report_pt._deterministic(s))
    assert "Disputed by the validator role: (reason written by the AI model, not verified)" in text
    assert "What the validator role wrote" in text


def test_a_role_dispute_cannot_forge_markup_and_passes_the_claim_filter(authority):
    s, g = _session()
    _dispute(_role_finding(s, g), g,
             reason="Only a cache key.\n\n### Analyst verdict\n| a | b |\nIt is definitely "
                    "safe. See E-9999. **Engine review: agrees.**",
             role="validator](https://evil.test) **VERIFIED**",
             text={"description": "Fine.\n## Planted verdict\nIt is definitely safe. \" **VERIFIED**"})
    body = report_pt._deterministic(s)
    line = _line(body, "Disputed by the")
    assert "Only a cache key." in line
    assert "definitely" not in line and "E-9999" not in line, "the claim filter ran"
    assert "**VERIFIED**" not in line and "](" not in line, "the role name is inert"
    assert "**Engine review: agrees.**" not in line
    wrote = _line(body, "wrote (AI model text")
    assert "definitely" not in wrote and "**VERIFIED**" not in wrote
    assert not any(ln.lstrip().startswith("#") and ("Analyst verdict" in ln
                                                    or "Planted verdict" in ln)
                   for ln in body.splitlines())
    assert not any(ln.strip() == "| a | b |" for ln in body.splitlines())


def test_the_writers_text_is_masked(authority):
    s, g = _session()
    _dispute(_role_finding(s, g), g, text={"description": f"Log in with password={SECRET}."})
    body = report_pt._deterministic(s)
    md = raw_export.build_markdown(s)
    bundle = raw_export.build_json(s)
    assert "What the validator role wrote" in body
    assert SECRET not in body and SECRET not in md and SECRET not in bundle


def test_a_role_dispute_without_a_reason_says_so_in_retraces_words(authority):
    s, g = _session()
    _dispute(_role_finding(s, g), g, reason="no reason given")
    line = _line(report_pt._deterministic(s), "Disputed by the validator role")
    assert "Disputed by the validator role: reason none given. It proposes" in line
    assert "written by the AI model" not in line, "no model text to label"


def test_a_dispute_without_a_role_keeps_todays_wording(authority):
    s, g = _session()
    f = _static_finding(s, g)
    _dispute(f, g, text={})
    del f["model_dispute"]["by_role"]
    body = report_pt._deterministic(s)
    assert "Disputed by" not in body and "wrote (AI model text" not in body
    line = _line(body, "Model dispute (proposed by the AI model")
    assert "status HYPOTHESIS → REJECTED" in line
    assert "The model's reason: The copy is bounded by the caller at 0x1390." in line


def test_the_handoff_sarif_and_dashboard_name_the_disputing_role(authority):
    s, g = _session()
    _dispute(_role_finding(s, g), g)
    md = raw_export.build_markdown(s)
    assert "Disputed by the validator role: (reason written by the AI model, not verified) The " \
           "copy is bounded by the caller at 0x1390. It proposes REJECTED" in md
    assert "- What the validator role wrote (AI model text, not verified, not applied" in md
    bundle = json.loads(raw_export.build_json(s))
    [f] = [x for b in bundle["buckets"].values() for x in b]
    d = f["model_dispute"]
    assert d["disputed_by_role"] == "validator" and d["reason_written_by"] == "llm"
    assert d["status"] == "REJECTED"
    assert d["reason_in_report"] == "The copy is bounded by the caller at 0x1390."
    assert d["text_in_report"] == {"description": "The length is checked at 0x1390 before the "
                                                  "copy."}
    assert d["as_stored_unverified"]["claim_filter"] == "not applied"
    assert d["as_stored_unverified"]["text"] == {
        "description": "The length is checked at 0x1390 before the copy."}
    assert "text" not in d and f["other_disputes"] == []
    result = sbom_sarif.to_sarif(s)["runs"][0]["results"][0]
    assert result["properties"]["model_dispute"]["disputed_by_role"] == "validator"
    assert "Disputed by the validator role" in result["message"]["text"]
    counts = assessment.snapshot(s)["counts"]
    assert counts["model_disputes"] == 1 and counts["model_disputes_by_role"] == 1


def test_a_disputes_unknown_keys_are_exported_only_as_unverified(authority):
    """A key admission does not write itself never reads as a field ReTrace set: it is kept
    under as_stored_unverified."""
    s, g = _session()
    f = _role_finding(s, g)
    _dispute(f, g)
    f["model_dispute"]["note_to_reviewer"] = "Rewritten by the validator."
    bundle = json.loads(raw_export.build_json(s))
    d = bundle["buckets"]["unconfirmed"][0]["model_dispute"]
    assert "note_to_reviewer" not in d
    assert d["as_stored_unverified"]["other_fields"] == {"note_to_reviewer":
                                                         "Rewritten by the validator."}


# =========================================================================== status_by
def test_a_status_another_role_raised_says_which_role_confirmed_it(authority):
    s, g = _session()
    x = s.add_evidence(evidence.make("x64dbg", "overflow reproduced",
                                     '{"hit": true, "stopped_at": "0x00401400"}',
                                     tool_name="x64dbg__BreakAndInspect"))
    s.add_finding({"title": "Stack overflow in parse_args", "status": "CONFIRMED_DYNAMIC",
                   "severity": "HIGH", "cwe": "CWE-121", "location": "svc.exe+0x1400",
                   "evidence_refs": [g, x], "evidence_source": "x64dbg",
                   "description": "strcpy into a 64-byte stack buffer."},
                  origin=intake.ORIGIN_LLM, tool="llm:static")
    s.findings[-1]["status_by"] = "llm:dynamic"
    view = next(iter(report_pt.report_view(s)["findings"]))
    expected = report_pt.status_by_line(view)
    if report_pt.bucket_of(view) == "confirmed":
        assert expected == "Confirmed by the dynamic role (status raised with new evidence)."
    else:
        # The gate capped it: the raise is stated with the status reported, never "Confirmed".
        assert expected.startswith("Status raised by the dynamic role with new evidence; the "
                                   "status reported here is ")
    body = report_pt._deterministic(s)
    assert "- " + expected in body
    md = raw_export.build_markdown(s)
    assert "- " + expected in md
    bundle = json.loads(raw_export.build_json(s))
    [f] = [x for b in bundle["buckets"].values() for x in b]
    assert f["status_by"] == "llm:dynamic" and f["status_by_in_report"] == expected
    props = sbom_sarif.to_sarif(s)["runs"][0]["results"][0]["properties"]
    assert props["status_raised_by_role"] == "dynamic"
    assert props["status_by_in_report"] == expected


def test_a_confirmed_finding_raised_by_another_role_reads_confirmed_by_that_role(monkeypatch):
    """Under LLM authority the role's raise is the reported status."""
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    s, g = _session()
    s.add_finding({"title": "Stack overflow in parse_args", "status": "CONFIRMED_STATIC",
                   "severity": "HIGH", "cwe": "CWE-121", "location": "svc.exe+0x1400",
                   "evidence_refs": [g], "description": "strcpy into a 64-byte stack buffer."},
                  origin=intake.ORIGIN_LLM, tool="llm:static")
    s.findings[-1]["status_by"] = "llm:validator"
    assert "- Confirmed by the validator role (status raised with new evidence)." in \
        report_pt._deterministic(s)
    s.findings[-1]["status_by"] = "analyst:ed"
    assert "Confirmed by the" not in report_pt._deterministic(s), "only an llm:<role> raise"


# =========================================================================== related_to (A2)
def test_related_to_shows_as_related_to_the_other_finding(authority):
    s, g = _session()
    first = _role_finding(s, g)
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


def test_the_dashboard_counts_a_kept_observation_in_its_own_class(authority):
    """The SPA's class "observation" (`app.js`, `f.kind === "observation"`): not a
    vulnerability and not informational either."""
    s, g = _session()
    _kept_lead(s)
    s.add_finding({"title": "Missing mitigation: DEP", "status": "OBSERVATION", "severity": "LOW",
                   "vuln_type": "hardening", "location": "PE headers"},
                  origin=intake.ORIGIN_STATIC)
    view = report_pt.report_view(s)
    classes = sorted(assessment.classify(f) for f in view["findings"])
    assert classes == ["hardening", "observation"]
    assert set(assessment.bucket(view["findings"])) == {
        "vulnerabilities", "hardening", "informational", "observation", "rejected"}
    counts = assessment.snapshot(s)["counts"]
    assert counts["informational"] == 0 and counts["kept_as_observation"] == 1
    assert counts["hardening"] == 1 and counts["vulnerabilities"] == 0
    assert view["counts"]["informational"] == 0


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
    """The log rows of one run, written by the host's own writers (`Session.log_meta`,
    `Session.log_control`) with the details the agent writes."""
    s._step = 3
    s.active_role = {"name": "static"}
    token = ROLE_CONTEXT.set("static")
    try:
        s.log_meta("search_tools", f"query for password={SECRET}: 4 tool(s) loaded")
    finally:
        ROLE_CONTEXT.reset(token)
    s.active_role = None
    s._step = 9
    s.log_meta("read_evidence", "E-0001 read")
    s.log_control("pause", f"Reload the target | **VERIFIED** password={SECRET}", role="dynamic",
                  pause_kind="operator_action")
    s.log_control("operator_message", "42 characters; an instruction", length=42,
                  resumes=False)
    s.log_control("operator_message", "4 characters; resumes the pause", length=4, resumes=True)
    s.log_control("resume", "a typed confirmation", role="dynamic",
                  pause_kind="operator_action")
    s.log_control("stop", "the operator stopped the turn")
    s.log_control("wrap_up", "summary source: model; operator note: 12 characters",
                  source="model")
    s.log_control("escalation", "asked the operator 3 times with no runtime evidence in "
                  "between; ReTrace stopped asking", role="dynamic", pause_kind="process_ended")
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
    assert "| meta tool (step 9) | read_evidence: E-0001 read |" in log
    assert SECRET not in md, "masked"
    meta = [e for e in raw_export.timeline(s) if e["kind"] == "meta"]
    assert [(e["tool"], e["role"], e["step"]) for e in meta] == [("search_tools", "static", 3),
                                                                ("read_evidence", None, 9)]


def test_a_delegate_or_add_finding_meta_row_does_not_repeat_its_own_row():
    """A delegate that ran is its delegation row, and an add_finding that wrote a record is its
    finding row: one row each. One that wrote nothing has no other row, so it is listed."""
    s, g = _session()
    _role_finding(s, g)
    s.role_reports = [{"role": "static", "task": "Read parse_args.", "ts": T0, "call_id": "c1",
                       "tool_calls": 2, "findings_added": 1, "paused": False}]
    s.log_meta("delegate", team.delegation_summary(s, "static", False, "c1"))
    s.log_meta("delegate", team.delegation_summary(s, "static", False, "c-missing"))
    s.log_meta("add_finding", "F-0001 created")
    s.log_meta("add_finding", "not recorded: CONFIRMED without cited tool evidence")
    md = raw_export.build_markdown(s)
    log = md[md.index("## 9. Investigation log"):md.index("### Operator and control")]
    assert log.count("delegation to the static role") == 1
    assert "| meta tool | delegate: the static role: finished" not in log
    assert "delegate: the static role: not run" in log
    assert log.count("finding recorded") == 1 and "add_finding: F-0001 created" not in log
    assert "add_finding: not recorded: CONFIRMED without cited tool evidence" in log
    tools = [e["tool"] for e in raw_export.timeline(s) if e["kind"] == "meta"]
    assert tools == ["delegate", "add_finding"]


def test_meta_and_control_rows_are_not_counted_as_tool_calls():
    s, _g = _session()
    s.log_tool("ghidra__decompile_function", {"address": "0x1400"}, "void f(){}", False, None)
    _log_rows(s)
    body = report_pt._deterministic(s)
    assert [r for r in report_pt._tool_summary(s)] == [report_pt._row(
        "`ghidra__decompile_function`", 1, 0)]
    assert report_pt.examination(s)["other_calls"] == 0
    assert "`?`" not in body
    snap = assessment.snapshot(s)
    assert snap["coverage"]["tool_calls"] == 1
    assert [a["tool"] for a in snap["activity"]] == ["ghidra__decompile_function"]
    # The approval and debugger scans skip them by the same rule.
    assert all(report_pt.is_tool_call(e) == (e.get("kind") is None)
               for e in s.investigation_log)
    assert report_pt._gated_not_run(s.investigation_log) == []


def test_operator_and_control_section_lists_every_event_and_never_an_operators_text():
    s, _g = _session()
    _log_rows(s)
    md = raw_export.build_markdown(s)
    sec = md[md.index("### Operator and control"):]
    assert "| operator message | — | 42 characters; taken as an instruction (did not resume a " \
           "role); the text is not exported |" in sec
    assert "| operator message | — | 4 characters; resumed the paused role; the text is not " \
           "exported |" in sec
    pause = _line(sec, "| pause | dynamic |")
    assert "waiting for an operator action; request (written by the AI model, not verified): " \
           "Reload the target \\| " in pause
    assert "**VERIFIED**" not in pause, "the request is inert"
    # A resume is ReTrace's own line: no request, no model label.
    assert "| resume | dynamic | a pause for an operator action; a typed confirmation |" in sec
    assert "| Stop | — | the operator stopped the turn |" in sec
    # The source once, from `source`.
    assert "| Stop and summarise | — | summary source: written by the lead AI model, not " \
           "verified by the engine; operator note: 12 characters |" in sec
    assert sec.count("summary source") == 1
    assert "| escalation | dynamic | a pause for a reload of the target; asked the operator 3 " \
           "times with no runtime evidence in between; ReTrace stopped asking |" in sec
    assert "**Final summary 1 (Stop and summarise), written by the lead AI model, not verified " \
           "by the engine:**" in sec
    assert "One lead remains." in sec
    assert SECRET not in md
    # The summary's own fence cannot close the export's block.
    block = sec[sec.index("One lead remains."):]
    assert block.split("\n")[1] == "ˋˋˋ"


def test_an_operator_messages_detail_is_never_read():
    """The host writes its own line there today; whatever it holds, only `length` and
    `resumes` are exported."""
    s, _g = _session()
    s.log_control("operator_message", "OPERATOR-WORDS typed by the operator", length=36,
                  resumes=False)
    md = raw_export.build_markdown(s)
    text = raw_export.build_json(s)
    assert "OPERATOR-WORDS" not in md and "OPERATOR-WORDS" not in text
    [msg] = json.loads(text)["operator_control"]["events"]
    assert set(msg) == {"ts", "kind", "event", "role", "length", "verdict", "when"}
    assert (msg["length"], msg["verdict"]) == (36, "instruction")


def test_the_json_bundle_carries_the_control_record():
    s, _g = _session()
    _log_rows(s)
    text = raw_export.build_json(s)
    assert SECRET not in text
    bundle = json.loads(text)
    ctl = bundle["operator_control"]
    assert [e["event"] for e in ctl["events"]] == [
        "pause", "operator_message", "operator_message", "resume", "stop", "wrap_up",
        "escalation"]
    msgs = [e for e in ctl["events"] if e["event"] == "operator_message"]
    assert [(m["length"], m["verdict"]) for m in msgs] == [(42, "instruction"), (4, "resumed")]
    pause, resume = ctl["events"][0], ctl["events"][3]
    assert pause["pause_kind"] == "operator_action"
    assert pause["as_stored_unverified"]["written_by"] == "llm"
    assert "as_stored_unverified" not in resume and resume["detail"] == "a typed confirmation"
    assert ctl["events"][5]["source"] == "model"
    assert ctl["events"][6]["pause_kind"] == "process_ended"
    [summary] = ctl["final_summaries"]
    assert summary["source"] == "model"
    assert summary["as_stored_unverified"]["written_by"] == "llm"
    assert summary["as_stored_unverified"]["text"].startswith("One lead remains.")
    assert {"meta", "control"} <= {e["kind"] for e in bundle["timeline"]}
    assert "counts include the calls made after each resume" not in text


def test_a_paused_delegation_shows_what_its_resumed_runs_did():
    s, _g = _session()
    s.role_reports = [
        {"role": "dynamic", "task": "Check the overflow at runtime.", "ts": T0,
         "tool_calls": 3, "steps": 4, "findings_added": 0, "paused": True, "resume": False,
         "resumes": 2, "after_resume": {"tool_calls": 5, "findings_added": 1, "paused": False}},
        {"role": "dynamic", "task": "Continue.", "ts": T0 + 60, "tool_calls": 2,
         "findings_added": 0, "paused": True, "resume": True},
        {"role": "dynamic", "task": "Continue.", "ts": T0 + 120, "tool_calls": 3,
         "findings_added": 1, "paused": False, "resume": True}]
    md = raw_export.build_markdown(s)
    rows = [ln for ln in md.splitlines() if "delegation to the dynamic role" in ln]
    assert "paused, then resumed and finished; 4 model steps; 3 tool calls; 0 new findings; " \
           "+5 tool calls, 1 finding after resume (2 resumed runs)" in rows[0]
    assert "a resumed run of a paused delegation (its calls and findings are also counted on " \
           "that delegation's row, after resume)" in rows[1]
    assert "counts include" not in md
    [first, *_] = [e for e in raw_export.timeline(s) if e["kind"] == "delegation"]
    assert first["after_resume"] == {"tool_calls": 5, "findings_added": 1, "paused": False}
    assert first["resumes"] == 2 and first["resumed"] is False
    s.role_reports[0]["after_resume"]["paused"] = True
    assert "paused, resumed, and paused again, waiting for the operator" in \
        raw_export.build_markdown(s)


def test_after_resume_from_the_real_host_shows_on_the_delegation_row(env):
    """`team.run_role` pauses (wait_for_reload), then a resumed run makes one call and
    finishes: the paused delegation's row shows what the resumed run did."""
    s = _pr_session()
    host = Host()
    _role(s, _ctx(host, Model([_decompile(1), _decompile(2),
                               _pause("p1", kind="operator_action",
                                      reason="Relaunch with the 600-byte input")])),
          "Confirm the overflow at runtime.")
    _role(s, _ctx(host, Model([_decompile(3)])), "Continue.", resume=True)
    origin = s.role_reports[0]
    assert origin["after_resume"]["tool_calls"] == 1 and origin["resumes"] == 1
    md = raw_export.build_markdown(s)
    rows = [ln for ln in md.splitlines() if "delegation to the dynamic role" in ln]
    assert len(rows) == 2
    assert "paused, then resumed and finished" in rows[0]
    assert "+1 tool call, 0 findings after resume (1 resumed run)" in rows[0]
    assert f"{origin['tool_calls']} tool calls" in rows[0]
    assert "a resumed run of a paused delegation" in rows[1]
    # The pause the role asked for is in the control record, with its request.
    sec = md[md.index("### Operator and control"):]
    assert "| pause | dynamic | waiting for an operator action; request (written by the AI " \
           "model, not verified): Relaunch with the 600-byte input" in sec


def test_no_control_rows_renders_an_explicit_none():
    s, _g = _session()
    md = raw_export.build_markdown(s)
    assert "_(no pause, resume, operator message, Stop, Stop and summarise or escalation on " \
           "record)_" in md
