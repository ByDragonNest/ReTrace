"""Reporting follow-ups (backlog, Wave 3 notes): every test reads the RENDERED output.

1. SARIF: a finding an analyst rejected is a suppressed result (`suppressions`, kind
   `external`, status `accepted`, the analyst's reason as the justification), never an alert;
   an accepted one is a normal result carrying the decision (ADR 0007, W3-2 notes).
2. A title that loses a ReTrace label phrase does not print as ". X" (`report_pt._title`).
3. Scope limits: the tools a single-agent run did not have, and the calls that needed the
   operator's approval and did not run (denied, unanswered), are stated in the technical
   report (executive summary and Appendix C), the hand-off export, SARIF and the dashboard
   snapshot.
4. `readiness.view_key` changes with the settings the redaction reads, so readiness never
   serves a view with a newly set secret unmasked.
5. The Word running header of a hostile upload name: one line, no control characters,
   bounded; rendered with python-docx when it is installed.

Findings enter only through `Session.add_finding` -> `intake.admit()` and decisions through
`Session.review_finding`. Nothing is executed: hosts are recorders, models are scripted.
"""
from __future__ import annotations

import asyncio
import json
import re

import jsonschema
import pytest
from test_sarif_cyclonedx_validity import _errors, _format_checker, _load  # noqa: E402

from reforge import (
    assessment,
    config,
    evidence,
    raw_export,
    readiness,
    report_docx,
    report_pt,
    sbom_sarif,
    team,
)
from reforge.engine import intake
from reforge.session import AGENT_RUNS_KEPT, Session


@pytest.fixture(params=["deterministic", "llm"])
def authority(request, monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", request.param)
    return request.param


@pytest.fixture(scope="module")
def sarif_validator():
    return jsonschema.Draft4Validator(_load("sarif-schema-2.1.0.json"),
                                      format_checker=_format_checker())


def _session(sid="rfu"):
    s = Session(sid, sid)
    s.target_profile = {"file": "svc.exe", "sha256": "d" * 64}
    eid = s.add_evidence(evidence.make(
        "ghidra", "decompiled parse_hdr", "void parse_hdr(char*p){char b[16];strcpy(b,p);}",
        tool_name="ghidra__decompile_function",
        location={"module": "svc.exe", "rva": "0x1400"}))
    return s, eid


def _model_lead(s, eid, title="Stack overflow in parse_hdr", **extra):
    s.add_finding({"title": title, "status": "HYPOTHESIS", "severity": "HIGH",
                   "cwe": "CWE-121", "location": "svc.exe+0x1400", "evidence_refs": [eid],
                   "description": "The packet is copied with strcpy into a 16-byte buffer.",
                   "impact": "Remote code execution.", **extra},
                  origin=intake.ORIGIN_LLM, tool="llm:add_finding")
    return s.findings[-1]


def _line(md: str, start: str) -> str:
    return next(ln for ln in md.splitlines() if ln.startswith(start))


def _run(doc) -> dict:
    [run] = doc["runs"]
    return run


REASON = "The caller checks the length upstream; ruled out in the lab debugger."


# =========================================================================== 1. SARIF
def test_an_analyst_rejected_finding_is_a_suppressed_result_never_an_alert(
        authority, sarif_validator):
    s, eid = _session()
    f = _model_lead(s, eid)
    s.review_finding(f, decision="reject", reason=REASON, reviewer="alice",
                     reviewer_name="Alice Rossi")
    doc = sbom_sarif.to_sarif(s)
    assert _errors(sarif_validator, doc) == []
    run = _run(doc)
    [res] = run["results"]
    assert res["kind"] == "review" and res["level"] == "none"
    [sup] = res["suppressions"]
    assert sup["kind"] == "external" and sup["status"] == "accepted"
    assert sup["justification"] == REASON
    assert sup["properties"]["decided_by"] == "alice"
    assert sup["properties"]["decided_by_name"] == "Alice Rossi"
    assert sup["properties"]["decision"] == "reject"
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", sup["properties"]["decided_at"])
    # Never rated: no security-severity on the result or its rule, no severity, no CVSS.
    rule = run["tool"]["driver"]["rules"][res["ruleIndex"]]
    assert res["ruleId"] == rule["id"] == "CWE-121/ruled-out-by-analyst"
    assert "security-severity" not in rule["properties"]
    assert "security-severity" not in res["properties"]
    assert rule["defaultConfiguration"]["level"] == "none"
    props = res["properties"]
    assert props["confirmed_severity"] is None and props["potential_severity"] is None
    assert props["cvss"]["score"] is None and props["cvss"]["vector"] is None
    assert props["impact"] is None and props["recommendation"] is None
    assert props["bucket"] == "refuted" and props["report_section"] == "7C.1"
    # The message is the analyst's reason, not the rejected claim.
    text = res["message"]["text"]
    assert text.startswith("Ruled out by an analyst as a false positive, not a vulnerability: "
                           "Stack overflow in parse_hdr")
    assert REASON in text and "16-byte buffer" not in text
    # The same finding id as when it was a lead: a consumer sees it dismissed, not vanished.
    rv = report_pt.report_view(s)
    assert res["partialFingerprints"][sbom_sarif.FINGERPRINT_KEY] == rv["refuted"][0]["id"]
    [listed] = run["properties"]["refuted_hypotheses"]
    assert listed["suppressed_result"] is True
    decision = props["analyst_decision"]
    assert decision["decision"] == "reject" and decision["reason"] == REASON
    assert decision["rejected_by_analyst"] is True and decision["status"] == "REJECTED"
    assert decision["previous_status"] == "HYPOTHESIS"


def test_agreeing_with_a_writers_rejection_is_suppressed_too(authority, sarif_validator):
    s, eid = _session()
    f = _model_lead(s, eid)
    s.review_finding(f, decision="reject", reason=REASON, reviewer="alice")
    s.review_finding(f, decision="accept", reason="Agreed: the length is checked upstream.",
                     reviewer="bob")
    run = _run(sbom_sarif.to_sarif(s))
    [res] = run["results"]
    assert res["suppressions"][0]["justification"] == "Agreed: the length is checked upstream."
    assert res["suppressions"][0]["properties"]["decision_label"] == "agreed with the rejection"


@pytest.mark.parametrize("origin", [intake.ORIGIN_HUMAN, intake.ORIGIN_LLM])
def test_a_rejection_no_analyst_decided_stays_out_of_the_results(authority, origin):
    """Recorded as REJECTED by its own writer (an analyst's own refuted hypothesis, or the AI
    model's), with no analyst decision on it: listed under refuted_hypotheses only."""
    s, eid = _session()
    s.add_finding({"title": "Hardcoded password in strings", "status": "REJECTED",
                   "severity": "HIGH", "location": "FUN_00409000", "evidence_refs": [eid],
                   "description": "Turned out to be a UI label."},
                  origin=origin, tool="writer")
    assert s.findings[-1]["status"] == "REJECTED" and not s.findings[-1].get("analyst_review")
    run = _run(sbom_sarif.to_sarif(s))
    assert run["results"] == []
    [listed] = run["properties"]["refuted_hypotheses"]
    assert listed["suppressed_result"] is False


def test_an_accepted_finding_is_a_normal_result_carrying_the_decision(authority):
    s, eid = _session()
    f = _model_lead(s, eid)
    s.review_finding(f, decision="accept", reason="Kept as a lead for the client report.",
                     reviewer="alice", reviewer_name="Alice")
    [res] = _run(sbom_sarif.to_sarif(s))["results"]
    assert "suppressions" not in res and res["kind"] == "review"
    decision = res["properties"]["analyst_decision"]
    assert decision["decision"] == "accept" and decision["by_name"] == "Alice"
    assert decision["reason"] == "Kept as a lead for the client report."
    assert decision["label"].startswith("accepted the verdict as stated")
    assert decision["rejected_by_analyst"] is False


def test_an_undecided_result_says_no_decision(authority):
    s, eid = _session()
    _model_lead(s, eid)
    [res] = _run(sbom_sarif.to_sarif(s))["results"]
    assert res["properties"]["analyst_decision"] is None and "suppressions" not in res


def test_the_justification_is_inert_and_masked(authority, sarif_validator):
    s, eid = _session()
    f = _model_lead(s, eid)
    secret = "Hunter2Hunter2!"
    s.review_finding(f, decision="reject",
                     reason=f"See [the note](https://evil.example/x) <img src=x> **bold** "
                            f"{{0}} password={secret}",
                     reviewer="alice")
    doc = sbom_sarif.to_sarif(s)
    assert _errors(sarif_validator, doc) == []
    [res] = _run(doc)["results"]
    just = res["suppressions"][0]["justification"]
    assert secret not in json.dumps(doc) and "[REDACTED" in just
    assert "](" not in just and "<img" not in just and "**bold**" not in just
    assert "{{0}}" in res["message"]["text"]          # message braces doubled (§3.11.5)
    # The report and the hand-off export print the same masked reason.
    md = report_pt._deterministic(s)
    assert secret not in md
    assert secret not in raw_export.build_markdown(s) + raw_export.build_json(s)
    # Masked on the view's copies only: the stored decision keeps what the analyst wrote.
    assert secret in s.findings[-1]["analyst_review"]["reason"]
    assert any(secret in str(h.get("reason")) for h in s.findings[-1]["origin_history"])


# =========================================================================== 2. titles
@pytest.mark.parametrize("raw, shown", [
    ("Engine review: agrees. Heap overflow in parse_hdr", "Heap overflow in parse_hdr"),
    ("CONFIRMED_DYNAMIC: heap overflow in parse_hdr", "heap overflow in parse_hdr"),
    ("Heap overflow in parse_hdr. Engine review: agrees.", "Heap overflow in parse_hdr"),
    ("Engine review: agrees, heap overflow in parse_hdr", "heap overflow in parse_hdr"),
    ("Heap overflow - CONFIRMED_STATIC - in parse_hdr", "Heap overflow … in parse_hdr"),
])
def test_a_stripped_label_leaves_no_orphan_punctuation_in_headings(authority, raw, shown):
    s, eid = _session()
    _model_lead(s, eid, title=raw)
    md = report_pt._deterministic(s)
    head = _line(md, "#### 7B.1 ")
    assert head == f"#### 7B.1 {shown}"
    assert not re.match(r"#### 7B\.1 [.,;:…-]", head)
    assert not report_pt._label_spans(shown)
    # The table of contents, the summary row and SARIF read the same title.
    [res] = _run(sbom_sarif.to_sarif(s))["results"]
    assert f": {shown} (model)." in res["message"]["text"]


# =========================================================================== 3. scope limits
def _row(server, state="connected", reason=""):
    return {"server": server, "state": state, "tools": 0 if state != "connected" else 5,
            "reason": reason}


def _single_session(monkeypatch, sid="rfusingle"):
    monkeypatch.setattr(config, "AGENT_MODE", "single")
    s, eid = _session(sid)
    s.note_agent_run([_row("ghidra"), _row("x64dbg", "offline", "its script is missing")])
    s.note_agent_run([_row("ghidra"), _row("x64dbg")])
    return s, eid


def _gated(s):
    """What `agent._gated_mcp_call` logs: two distinct unanswered runtime checks (one asked
    twice), one denied, one denied then run (not a limit), a denied write, a static-mode
    refusal, and a harness's posting that says `approved: false` (not counted)."""
    a, b, c, d = ({"address": f"0x40{n}000"} for n in "1234")
    s.log_tool("x64dbg__DebugRun", a, "NOT RUN: no operator answered", True, None,
               refused="approval_timeout")
    s.log_tool("x64dbg__DebugRun", b, "NOT RUN: an earlier approval", True, None,
               refused="approval_timeout")
    s.log_tool("x64dbg__DebugRun", b, "NOT RUN: an earlier approval", True, None,
               refused="approval_timeout")
    s.log_tool("x64dbg__DebugRun", c, "DENIED by operator. Action was not executed.", True,
               False)
    s.log_tool("x64dbg__DebugRun", d, "DENIED by operator.", True, False)
    s.log_tool("x64dbg__DebugRun", d, "hit at 0x404000", False, True)        # ran later
    s.log_tool("frida__trace_sinks", {}, "DENIED by operator.", True, False)
    s.log_tool("fuzz__triage_crash", {"crash_file": "c1"}, "refused: static", True, None,
               refused="static_mode")
    s.log_tool("fuzz__triage_crash", {}, "posted", True, False, produced_by="bridge")


def test_a_single_agent_run_without_a_tool_states_it(monkeypatch, authority):
    s, eid = _single_session(monkeypatch)
    _model_lead(s, eid)
    md = report_pt._deterministic(s)
    scope = _line(md, "**Scope limits.**")
    assert "1 analysis tool was not fully available during some or all analysis runs" in scope
    assert scope.endswith("Appendix C lists each limit.")
    app_c = md[md.index(f"### {report_pt.T['appC']}"):]
    assert "**Analysis coverage.**" in app_c
    assert ("- Debugger (x64dbg) was not fully available during 1 of 2 runs of the "
            "single-agent analysis (offline in 1); reported reason: its script is missing. "
            "What it would have shown in that run is not covered.") in app_c
    assert "Decompilation (ghidra)" not in app_c


def test_unanswered_and_denied_runtime_checks_are_stated(monkeypatch, authority):
    s, eid = _single_session(monkeypatch)
    s.agent_runs = []
    _gated(s)
    _model_lead(s, eid)
    md = report_pt._deterministic(s)
    scope = _line(md, "**Scope limits.**")
    assert ("4 runtime checks that needed the operator's approval did not run; 1 runtime "
            "check was not run because the project is in static mode (the target is never "
            "run)") in scope
    app_c = md[md.index(f"### {report_pt.T['appC']}"):]
    debug = _line(app_c, "- Runtime check `x64dbg__DebugRun`")
    assert debug == (
        "- Runtime check `x64dbg__DebugRun` (debugger, x64dbg; it runs the target) did not "
        "run: 1 check denied by the operator; 2 checks not run because an approval request in "
        "the same analysis run got no answer in time. What these checks would have shown is "
        "not covered; section 7B lists, for each unconfirmed lead, what is still to "
        "validate.")
    frida = _line(app_c, "- Runtime check `frida__trace_sinks`")
    assert "1 check denied by the operator. What it would have shown is not covered" in frida
    fuzz = _line(app_c, "- Runtime check `fuzz__triage_crash`")
    assert "did not run: 1 check not run because the project is in static mode" in fuzz
    assert "denied" not in fuzz, "a harness's posting is not the operator's denial"
    # Client-facing: no refusal mechanics.
    assert "refused" not in app_c


def test_the_scope_limits_reach_the_handoff_sarif_and_the_dashboard(monkeypatch, authority,
                                                                     sarif_validator):
    s, eid = _single_session(monkeypatch)
    _gated(s)
    _model_lead(s, eid)
    md = raw_export.build_markdown(s)
    section = md[md.index("### Analysis coverage (analysis runs, tools and approvals)"):
                 md.index("## 2. Findings")]
    assert "Debugger (x64dbg) was not fully available during 1 of 2 runs" in section
    assert "Server `x64dbg`." in section
    assert "A single-agent run records the state of every catalogued server" in section
    bundle = json.loads(raw_export.build_json(s))
    cov = bundle["analysis_coverage"]
    assert cov["single_runs"] == 2 and cov["team_mode"] is False
    [x64] = cov["single_servers_not_connected"]
    assert x64["server"] == "x64dbg" and x64["runs"] == 2 and x64["states"] == {"offline": 1}
    debug = next(r for r in cov["approvals_not_run"] if r["tool"] == "x64dbg__DebugRun")
    assert debug["denied"] == 1 and debug["unanswered"] == 2 and debug["runs_target"] is True
    assert debug["checks"] == 3, "distinct checks; one that ran later is not counted"
    assert "approvals_not_run" in bundle["about"]
    doc = sbom_sarif.to_sarif(s)
    assert _errors(sarif_validator, doc) == []
    scope = _run(doc)["properties"]["scope_limits"]
    assert scope["summary"].startswith("In this assessment 1 analysis tool was not fully")
    assert scope["analysis_coverage"]["single_servers_not_connected"][0]["server"] == "x64dbg"
    snap = assessment.snapshot(s)["scope_limits"]
    assert snap["limited"] is True and snap["servers_not_available"] == ["x64dbg"]
    assert snap["runtime_checks_not_run"] == 5          # 4 needed approval, 1 static mode
    assert snap["summary"] == scope["summary"]


def test_an_empty_result_with_scope_limits_is_never_called_clean(monkeypatch):
    s, _eid = _single_session(monkeypatch)
    md = report_pt._deterministic(s)
    digest = _line(md, f"> **{report_pt.T['plain_h']}**")
    assert "no lead remains open in this program" not in digest
    assert "in what this assessment examined" in digest and "not available" in digest


def test_a_project_with_every_tool_and_no_gated_call_states_no_limit(monkeypatch):
    monkeypatch.setattr(config, "AGENT_MODE", "single")
    s, _eid = _session("rfuclean")
    s.note_agent_run([_row("ghidra"), _row("x64dbg")])
    md = report_pt._deterministic(s)
    assert "**Scope limits.**" not in md
    assert ("- Every enabled analysis tool was available to the single-agent analysis runs "
            "on record.") in md
    assert "no lead remains open in this program" in md
    assert assessment.snapshot(s)["scope_limits"]["limited"] is False


def test_single_agent_runs_before_the_record_say_availability_is_unknown(monkeypatch):
    monkeypatch.setattr(config, "AGENT_MODE", "single")
    s, _eid = _session("rfulegacy")
    s.messages = [{"role": "user", "content": "Audit"},
                  {"role": "assistant", "text": "Looking at parse_hdr."}]
    md = report_pt._deterministic(s)
    assert ("- Tool availability is not recorded for some single-agent analysis runs of "
            "this project (made before ReTrace recorded it): which tools they had is not "
            "known.") in md
    assert "tool availability was not recorded for some analysis runs" in \
        _line(md, "**Scope limits.**")


def test_the_run_record_is_persisted_and_bounded():
    s = Session("rfupersist", "p")
    for _ in range(AGENT_RUNS_KEPT + 5):
        s.note_agent_run([_row("x64dbg", "offline", "its process exited"),
                          "junk", {"state": "offline"}])
    assert len(s.agent_runs) == AGENT_RUNS_KEPT
    back = Session.from_dict(json.loads(json.dumps(s.to_dict())))
    assert back.agent_runs == s.agent_runs
    assert back.agent_runs[-1]["servers"] == [
        {"server": "x64dbg", "state": "offline", "tools": 0, "reason": "its process exited"}]
    cov = report_pt.analysis_coverage(back)
    assert cov["single_runs_trimmed"] is True
    assert "(the last 200 on record)" in "\n".join(report_pt._coverage_lines(cov))


def test_run_server_report_covers_the_whole_catalogue():
    class _Host:
        def server_names(self):
            return ["ghidra", "x64dbg"]

        def server_state(self, name):
            return ("offline", "its process exited") if name == "x64dbg" else ("connected", "")

    class _Reg:
        def all_qualified(self):
            return ["ghidra__decompile_function"]

    rows = team.run_server_report({"host": _Host(), "registry": _Reg()})
    assert [(r["server"], r["state"], r["reason"]) for r in rows] == [
        ("ghidra", "connected", ""), ("x64dbg", "offline", "its process exited")]
    # A host without a catalogue: the registry's servers.
    rows = team.run_server_report({"host": object(), "registry": _Reg()})
    assert [(r["server"], r["state"]) for r in rows] == [("ghidra", "connected")]


def test_a_scripted_single_agent_turn_records_its_tools_and_the_unanswered_check(
        monkeypatch, tmp_path):
    """End to end: a single-agent turn on a host whose debugger is offline asks for a runtime
    check nobody answers; the report states both limits."""
    from test_agent_paths_and_approvals import Host, Registry, Scripted, _real_approvals
    from test_agent_paths_and_approvals import _session as _approval_session

    from reforge import agent
    from reforge.llm import ToolCall

    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(config, "WORKSPACE_DIR", ws)
    monkeypatch.setattr(config, "ALLOW_OUTSIDE_WORKSPACE", False)
    monkeypatch.setattr(config, "EXTERNAL_ROOTS", [])
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    monkeypatch.setattr(config, "ALLOW_UNISOLATED_EXECUTION", True)
    monkeypatch.setattr(config, "SAFETY_MODE", "assisted")
    monkeypatch.setattr(config, "LLM_PROVIDER", "anthropic")
    monkeypatch.setattr(agent, "llm_first_active", lambda: False)
    monkeypatch.setattr(agent, "approval_timeout_minutes", lambda: 0.001)

    class _OfflineFrida(Host):
        def server_names(self):
            return ["frida", "fuzz", "ghidra", "x64dbg"]

        def server_state(self, name):
            if name == "frida":
                return "offline", "its command is not installed"
            return "connected", ""

    host = _OfflineFrida()
    s = _real_approvals(_approval_session(ws, []))
    llm = Scripted([ToolCall("c1", "fuzz__triage_crash", {})])
    monkeypatch.setattr(agent, "get_llm", lambda route=None: llm)
    asyncio.run(agent.run_turn(s, host=host, registry=Registry(host), user_text="Run it",
                               agent_mode="single"))
    assert host.calls == []
    [run] = s.agent_runs
    assert {r["server"]: r["state"] for r in run["servers"]} == {
        "frida": "offline", "fuzz": "connected", "ghidra": "connected", "x64dbg": "connected"}
    md = report_pt._deterministic(s)
    app_c = md[md.index(f"### {report_pt.T['appC']}"):]
    assert ("- Instrumentation (frida) was not fully available during 1 of 1 run of the "
            "single-agent analysis (offline in 1); reported reason: its command is not "
            "installed.") in app_c
    assert ("- Runtime check `fuzz__triage_crash` (fuzzing, fuzz; it runs the target) did not "
            "run: 1 check not run because an approval request in the same analysis run got no "
            "answer in time.") in app_c


def test_a_team_turn_records_no_single_agent_run(monkeypatch):
    """Team runs record their servers per role report, not here."""
    from reforge import agent

    s = Session("rfuteam", "t")
    calls = []

    async def fake_loop(session, ctx, max_steps, system_prompt=None):
        calls.append(session._lead_mode)

    class _Llm:
        available = True

    monkeypatch.setattr(agent, "_loop", fake_loop)
    monkeypatch.setattr(agent, "get_llm", lambda route=None: _Llm())
    monkeypatch.setattr(agent, "_ensure_static", lambda session: asyncio.sleep(0))

    class _Reg:
        def always_on(self):
            return []

        def all_qualified(self):
            return []

        def search(self, *a, **k):
            return []

    monkeypatch.setattr(agent, "resolve_mode_tools", lambda registry, mode, session=None: [])
    asyncio.run(agent.run_turn(s, host=None, registry=_Reg(), user_text="Go",
                               agent_mode="team"))
    assert calls == [True] and s.agent_runs == []
    asyncio.run(agent.run_turn(s, host=None, registry=_Reg(), user_text="Go",
                               agent_mode="single"))
    assert calls == [True, False] and len(s.agent_runs) == 1


# =========================================================================== fix round
def test_a_run_with_only_disabled_servers_states_no_scope_limit(monkeypatch, authority):
    """H1: a server the operator or the platform disabled (x64dbg on macOS) is not a limit of
    the assessment, and its Servers-panel reason never reaches the client report."""
    monkeypatch.setattr(config, "AGENT_MODE", "single")
    s, _eid = _session("rfudisabled")
    s.note_agent_run([_row("ghidra"),
                      _row("x64dbg", "disabled", "not started on this platform by default; "
                                                 "enable it in the Servers panel to use it "
                                                 "anyway"),
                      _row("bindiff", "disabled", "not enabled in the Servers panel"),
                      _row("driver", "not_configured", "not in the server catalogue")])
    md = report_pt._deterministic(s)
    assert "**Scope limits.**" not in md
    assert "no lead remains open in this program" in _line(md, f"> **{report_pt.T['plain_h']}**")
    app_c = md[md.index(f"### {report_pt.T['appC']}"):]
    for advice in ("Servers panel", "platform"):
        assert advice not in md, advice
    for name in ("x64dbg", "bindiff", "driver"):
        assert name not in app_c, name
    cov = report_pt.analysis_coverage(s)
    assert not report_pt.scope_limited(cov) and cov["single_servers_not_connected"] == []
    assert [d["server"] for d in cov["single_servers_disabled"]] == ["bindiff", "driver",
                                                                      "x64dbg"]
    snap = assessment.snapshot(s)["scope_limits"]
    assert snap["limited"] is False and snap["servers_disabled"] == ["bindiff", "driver",
                                                                      "x64dbg"]
    sarif = _run(sbom_sarif.to_sarif(s))["properties"]["scope_limits"]
    assert sarif["summary"] is None and "single_servers_disabled" not in \
        sarif["analysis_coverage"]
    # The analyst's hand-off lists them, for information, without the advice.
    handoff = raw_export.build_markdown(s)
    line = _line(handoff, "- For information (not a limit stated to the client)")
    assert "debugger (x64dbg)" in line and "Servers panel" not in line


def test_operator_advice_in_a_reason_stays_out_of_client_deliverables(monkeypatch):
    monkeypatch.setattr(config, "AGENT_MODE", "single")
    s, _eid = _session("rfuadvice")
    s.note_agent_run([_row("ghidra", "degraded", "the GhidraMCP plugin is not answering; open "
                                                 "the target in Ghidra with the plugin "
                                                 "enabled"),
                      _row("reach", "offline", "failed to start (details in the Servers "
                                               "panel)")])
    md = report_pt._deterministic(s)
    assert ("- Decompilation (ghidra) was not fully available during 1 of 1 run of the "
            "single-agent analysis (degraded in 1); reported reason: the GhidraMCP plugin is "
            "not answering. What it would have shown in that run is not covered.") in md
    assert ("- Reachability analysis (reach) was not fully available during 1 of 1 run of the "
            "single-agent analysis (offline in 1). What it would have shown in that run is "
            "not covered.") in md
    assert "Servers panel" not in md and "open the target" not in md
    sarif = json.dumps(_run(sbom_sarif.to_sarif(s))["properties"]["scope_limits"])
    assert "Servers panel" not in sarif and "open the target" not in sarif
    assert "details in the Servers panel" in raw_export.build_markdown(s)


def test_a_cut_reason_takes_no_full_stop_after_its_ellipsis(monkeypatch):
    monkeypatch.setattr(config, "AGENT_MODE", "single")
    s, _eid = _session("rfuellipsis")
    s.note_agent_run([_row("reach", "offline", "x" * 200)])
    line = _line(report_pt._deterministic(s), "- Reachability analysis (reach)")
    assert "…." not in line and "… What it would have shown" in line


@pytest.mark.parametrize("raw, shown", [
    ("Integer underflow CONFIRMED_STATIC -1 length", "Integer underflow … -1 length"),
    ("CONFIRMED_STATIC .NET deserialization", ".NET deserialization"),
    ("Command injection CONFIRMED_DYNAMIC --config parsing",
     "Command injection … --config parsing"),
    ("Overflow… in parse… CONFIRMED_STATIC", "Overflow… in parse…"),
    ("Overflow … CONFIRMED_STATIC … in parse", "Overflow … … … in parse"),
    ("Overflow, confirmed HYPOTHESIS dynamic", "Overflow, confirmed … dynamic"),
    ("Mark \ue000 kept CONFIRMED_STATIC", "Mark \ufffd kept"),
])
def test_stripping_touches_only_what_it_removed(raw, shown):
    """M1: punctuation after a removed phrase goes only when a space or the end follows it;
    only the separators the strip inserted are merged, never a "…" the writer typed."""
    out = report_pt.neutralise_labels(raw, strip=True)
    assert out == shown
    assert not report_pt._label_spans(out)


@pytest.mark.parametrize("raw", ["Wait…  what. -1 x", "Heap overflow.", "a … … b", "-- x --"])
def test_a_title_with_no_label_is_left_exactly_as_it_is(raw):
    assert report_pt.neutralise_labels(raw, strip=True) == raw


def test_turns_before_the_first_run_record_are_marked_unrecorded(monkeypatch):
    """L4: the agent's model calls older than the first run record."""
    monkeypatch.setattr(config, "AGENT_MODE", "single")
    s, _eid = _session("rfuolder")
    s.note_agent_run([_row("ghidra")])
    first = s.agent_runs[0]["ts"]
    s.llm_usage = [{"ts": first + 5, "provider": "x", "model": "m"},
                   {"ts": first - 100, "provider": "x", "model": "m",
                    "purpose": "report enrichment"},
                   {"ts": first - 50, "provider": "x", "model": "m", "role": "static"}]
    assert report_pt.analysis_coverage(s)["single_runs_unrecorded"] is False
    s.llm_usage.append({"ts": first - 60, "provider": "x", "model": "m"})
    assert report_pt.analysis_coverage(s)["single_runs_unrecorded"] is True
    assert "- Tool availability is not recorded for some single-agent analysis runs" in \
        report_pt._deterministic(s)


def test_the_dashboard_loads_when_the_coverage_cannot_be_read(monkeypatch):
    """L6."""
    s, eid = _session("rfuguard")
    _model_lead(s, eid)

    def boom(_s):
        raise RuntimeError("unreadable")

    monkeypatch.setattr(report_pt, "analysis_coverage", boom)
    snap = assessment.snapshot(s)["scope_limits"]
    assert snap["limited"] is None and snap["summary"].startswith("unavailable")


# =========================================================================== 4. readiness key
def test_a_secret_set_after_the_view_was_built_is_masked_at_once(monkeypatch):
    """A local endpoint's key has no recognisable shape: only the value set in Settings masks
    it (`redact._known_secrets`)."""
    key = "zebracat4123lantern"
    monkeypatch.setattr(config, "LOCAL_API_KEY", "")
    s, eid = _session("rfukey")
    _model_lead(s, eid)
    s.findings[-1]["description"] = f"The binary embeds {key} in parse_hdr."
    readiness.forget(s.id)
    first = readiness.view(s)
    assert key in first["findings"][0]["description"]
    before = readiness.view_key(s)
    monkeypatch.setattr(config, "LOCAL_API_KEY", key)
    assert readiness.view_key(s) != before and not readiness.fresh(s)
    again = readiness.view(s)
    assert key not in again["findings"][0]["description"]
    assert "[REDACTED" in again["findings"][0]["description"]


def test_the_analyst_name_is_part_of_the_view_key(monkeypatch):
    s, eid = _session("rfuname")
    _model_lead(s, eid)
    monkeypatch.setattr(config, "ANALYST_NAME", "Alice")
    readiness.forget(s.id)
    readiness.view(s)
    assert readiness.fresh(s)
    monkeypatch.setattr(config, "ANALYST_NAME", "Bob")
    assert not readiness.fresh(s)
    key = repr(readiness.view_key(s))
    assert "Bob" not in key and "Alice" not in key, "the key holds digests, not the values"


# =========================================================================== 5. DOCX
HOSTILE = ("Q3 build\x00\x07\x1b[31m\r\n## Forged heading\t**bold** [x](https://evil.example)"
           "\u202eexe.pdf\ud800" + "A" * 5000)


def test_the_word_header_of_a_hostile_name_is_one_safe_bounded_line():
    out = report_docx.header_title(f"ReTrace Report — {HOSTILE}")
    assert len(out) <= report_docx.HEADER_TITLE_MAX and out.endswith("…")
    assert "\n" not in out and "\r" not in out and "\t" not in out
    assert not any(ord(ch) < 0x20 or 0x7f <= ord(ch) <= 0x9f for ch in out)
    assert "\u202e" not in out and not any(0xD800 <= ord(ch) <= 0xDFFF for ch in out)
    assert out.startswith("ReTrace Report — Q3 build[31m ## Forged heading **bold** [x](")
    assert report_docx.header_title("") == "ReTrace Report"
    assert report_docx.header_title("\x00\x01 \u200b") == "ReTrace Report"
    assert report_docx.header_title("ReTrace Report — svc.exe") == "ReTrace Report — svc.exe"


def test_a_hostile_upload_name_renders_safely_in_word(monkeypatch):
    docx = pytest.importorskip("docx")
    import io

    s, eid = _session("rfudocx")
    s.target_name = HOSTILE
    _model_lead(s, eid)
    md = report_pt._deterministic(s)
    data, err = report_docx.to_docx(md, f"ReTrace Report — {HOSTILE}")
    assert err == "" and data
    doc = docx.Document(io.BytesIO(data))
    header = doc.sections[0].header.paragraphs[0].text
    assert header.startswith("ReTrace Report — Q3 build") and "\n" not in header
    body = "\n".join(p.text for p in doc.paragraphs)
    assert "Forged heading" in body
    # The name is text: no paragraph of its own became a heading, no hyperlink was made.
    assert not any(p.text.strip() == "Forged heading" for p in doc.paragraphs)
    assert "evil.example" not in "".join(r.target_ref for r in doc.part.rels.values()
                                          if r.is_external)
