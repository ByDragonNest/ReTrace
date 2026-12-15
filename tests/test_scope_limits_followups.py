"""Scope-limit follow-ups: every test reads RENDERED output (Markdown, the readiness list, the
SPA's HTML).

1. The Overview shows the assessment's `scope_limits` block: dense, every name, tool and reason
   escaped; one quiet line when no limit is recorded; "could not be read" when unknown.
2. Readiness raises a ``scope_limit`` advisory (never a blocker) when the report states scope
   limits. Its wording is the analyst's and may say what to do; the client report states the
   limit and never that advice. The advice is computed on every `readiness.compute`, outside
   the report-view memo, so it follows a change of the analysis coverage at once.
3. Appendix C agrees in number: a plural server purpose ("Windows permission checks
   (winsec)") takes "were" and "they"; every count-bearing phrase reads right for 1 and for
   more than 1.

Findings enter only through `Session.add_finding` -> `intake.admit()`. Nothing is executed.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from reforge import assessment, config, evidence, readiness, report_pt
from reforge.engine import intake
from reforge.session import Session

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "reforge" / "web"
APP = (WEB / "app.js").read_text(encoding="utf-8")
ASSESS = (WEB / "assessment.js").read_text(encoding="utf-8")
CSS = (WEB / "styles.css").read_text(encoding="utf-8")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")


@pytest.fixture(params=["deterministic", "llm"])
def authority(request, monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", request.param)
    return request.param


@pytest.fixture(autouse=True)
def _single(monkeypatch):
    monkeypatch.setattr(config, "AGENT_MODE", "single")


def _session(sid="slf"):
    s = Session(sid, sid)
    s.target_profile = {"file": "svc.exe", "sha256": "e" * 64}
    eid = s.add_evidence(evidence.make(
        "ghidra", "decompiled parse_hdr", "void parse_hdr(char*p){char b[16];strcpy(b,p);}",
        tool_name="ghidra__decompile_function",
        location={"module": "svc.exe", "rva": "0x1400"}))
    return s, eid


def _lead(s, eid, title="Stack overflow in parse_hdr", loc="svc.exe+0x1400"):
    s.add_finding({"title": title, "status": "HYPOTHESIS", "severity": "HIGH",
                   "cwe": "CWE-121", "location": loc, "evidence_refs": [eid],
                   "description": "The packet is copied with strcpy into a 16-byte buffer."},
                  origin=intake.ORIGIN_LLM, tool="llm:add_finding")
    return s.findings[-1]


def _row(server, state="connected", reason=""):
    return {"server": server, "state": state, "tools": 0 if state != "connected" else 5,
            "reason": reason}


def _line(md: str, start: str) -> str:
    return next(ln for ln in md.splitlines() if ln.startswith(start))


def _app_c(md: str) -> str:
    return md[md.index(f"### {report_pt.T['appC']}"):]


def _scope_items(r):
    return [a for i in r["advisory"] for a in i["advice"] if a["kind"] == "scope_limit"]


ADVICE_WORDS = ("Servers panel", "rerun", "Rerun", "approve them", "rules of engagement",
                "To widen")


# =========================================================================== 3. Appendix C
@pytest.mark.parametrize("server, label, verb, pron", [
    ("winsec", "Windows permission checks (winsec)", "were", "they"),
    ("crypto", "Cryptography checks (crypto)", "were", "they"),
    ("x64dbg", "Debugger (x64dbg)", "was", "it"),
    ("reach", "Reachability analysis (reach)", "was", "it"),
])
@pytest.mark.parametrize("offline", [1, 2])
def test_appendix_c_agrees_in_number_for_every_server_and_count(server, label, verb, pron,
                                                                offline):
    s, eid = _session(f"slf{server}{offline}")
    for i in range(3):
        state = "offline" if i < offline else "connected"
        s.note_agent_run([_row("ghidra"), _row(server, state)])
    _lead(s, eid)
    line = _line(_app_c(report_pt._deterministic(s)), f"- {label}")
    where = "in that run" if offline == 1 else "in those runs"
    assert line == (f"- {label} {verb} not fully available during {offline} of 3 runs of the "
                    f"single-agent analysis (offline in {offline}). What {pron} would have "
                    f"shown {where} is not covered.")
    assert "checks (winsec) was" not in line and "checks (crypto) was" not in line


def test_a_single_run_of_a_plural_server_reads_right_with_a_reason():
    s, eid = _session("slfone")
    s.note_agent_run([_row("winsec", "degraded", "the helper is not answering")])
    _lead(s, eid)
    line = _line(_app_c(report_pt._deterministic(s)), "- Windows permission checks (winsec)")
    assert line == ("- Windows permission checks (winsec) were not fully available during 1 of "
                    "1 run of the single-agent analysis (degraded in 1); reported reason: the "
                    "helper is not answering. What they would have shown in that run is not "
                    "covered.")


def test_a_team_role_without_a_plural_server_agrees_too():
    s, eid = _session("slfteam")
    s.agent_mode = "team"
    s.role_reports = [{"role": "deployment", "summary": "x", "paused": False,
                       "servers": [_row("winsec", "offline", "its script is missing")]},
                      {"role": "deployment", "summary": "x", "paused": False,
                       "servers": [_row("winsec", "offline", "its script is missing")]}]
    _lead(s, eid)
    line = _line(_app_c(report_pt._deterministic(s)), "- Windows permission checks (winsec)")
    assert line.startswith("- Windows permission checks (winsec) were not fully available "
                           "during 2 of 2 runs of review of the deployment")
    assert line.endswith("What they would have shown in those runs is not covered.")


@pytest.mark.parametrize("n, text", [
    (1, "1 hypothesis remains unvalidated."),
    (2, "2 hypotheses remain unvalidated."),
])
def test_appendix_c_counts_unvalidated_hypotheses_in_number_in_client_words(n, text):
    s, eid = _session(f"slfhyp{n}")
    for i in range(n):
        _lead(s, eid, title=f"Stack overflow {i}", loc=f"svc.exe+0x14{i}0")
    md = report_pt._deterministic(s)
    app_c = _app_c(md)
    assert f"⚠️ {text}" in app_c
    assert "1 hypotheses remain" not in app_c and "2 hypothesis remains" not in app_c
    # The analyst's advice stays out of the client deliverable.
    assert "before delivering" not in md and "confirm or reject" not in app_c


@pytest.mark.parametrize("n, analyst", [
    (1, "1 unvalidated hypothesis: confirm or reject it before delivering."),
    (2, "2 unvalidated hypotheses: confirm or reject them before delivering."),
])
def test_the_analysts_validation_warning_keeps_its_advice_in_number(n, analyst):
    from reforge import findings as fx
    s, eid = _session(f"slfhypa{n}")
    for i in range(n):
        _lead(s, eid, title=f"Stack overflow {i}", loc=f"svc.exe+0x14{i}0")
    [w] = [w for w in fx.validate(s) if w["kind"] == "unvalidated"]
    assert w["msg"] == analyst and w["count"] == n


def test_appendix_c_states_single_source_and_truncation_without_advice():
    s, eid = _session("slfsrc")
    s.add_finding({"title": "Hard-coded key in svc.exe", "status": "CONFIRMED_STATIC",
                   "severity": "MEDIUM", "cwe": "CWE-798", "location": "svc.exe+0x2000",
                   "evidence": "the key is in .rdata"}, origin=intake.ORIGIN_HUMAN)
    s.log_tool("ghidra__decompile_function", {"a": 1}, "…(output truncated)", False, None)
    md = report_pt._deterministic(s)
    app_c = _app_c(md)
    assert "consider independent corroboration" not in md
    assert "a manual review may be needed" not in md
    assert ("Some tool outputs were truncated: the part that was cut may not have been "
            "examined.") in app_c


@pytest.mark.parametrize("calls, counts, shown", [
    (1, "1 check denied by the operator", "What it would have shown is not covered"),
    (3, "3 checks denied by the operator", "What these checks would have shown is not covered"),
])
def test_an_approval_line_counts_checks_in_number(calls, counts, shown):
    s, eid = _session(f"slfapp{calls}")
    for i in range(calls):
        s.log_tool("x64dbg__DebugRun", {"address": f"0x40{i}000"}, "DENIED by operator.",
                   True, False)
    _lead(s, eid)
    line = _line(_app_c(report_pt._deterministic(s)), "- Runtime check `x64dbg__DebugRun`")
    assert f"did not run: {counts}. {shown}" in line


@pytest.mark.parametrize("servers, statics, phrase", [
    (["winsec"], 1, "1 analysis tool was not fully available during some or all analysis runs; "
                    "1 runtime check was not run because the project is in static mode"),
    (["winsec", "x64dbg"], 2, "2 analysis tools were not fully available during some or all "
                              "analysis runs; 2 runtime checks were not run because the project "
                              "is in static mode"),
])
def test_the_scope_sentence_agrees_in_number(servers, statics, phrase):
    s, eid = _session(f"slfsum{statics}")
    s.note_agent_run([_row(x, "offline") for x in servers])
    for i in range(statics):
        s.log_tool("fuzz__triage_crash", {"crash_file": f"c{i}"}, "refused", True, None,
                   refused="static_mode")
    _lead(s, eid)
    md = report_pt._deterministic(s)
    assert phrase in _line(md, "**Scope limits.**")


# =========================================================================== 2. readiness
def test_scope_limits_raise_an_advisory_never_a_blocker(authority):
    s, eid = _session("slfready")
    s.note_agent_run([_row("ghidra"), _row("winsec", "offline", "its script is missing")])
    s.log_tool("x64dbg__DebugRun", {"address": "0x401000"}, "DENIED by operator.", True, False)
    f = _lead(s, eid)
    s.review_finding(f, decision="accept", reason="Matches the debugger trace I took.",
                     reviewer="alice")
    readiness.forget(s.id)
    r = readiness.compute(s)
    [item] = _scope_items(r)
    assert item["label"] == "Scope limit"
    assert item["message"] == (
        "Coverage was limited: 1 analysis tool was not fully available during some or all "
        "analysis runs; 1 runtime check that needed approval did not run (denied, unanswered, "
        "or changed after approval). The report states these limits to the client in the "
        "executive summary and Appendix C. To widen the coverage before delivery: start or "
        "repair their servers in the Servers panel, then rerun the analysis; rerun the checks "
        "and approve them, if the rules of engagement allow.")
    assert all(x["kind"] != "scope_limit" for i in r["blocking"] for x in i["reasons"])
    assert r["counts"]["by_kind"]["scope_limit"] == 1
    w = next(x for x in readiness.warnings(r) if x["kind"] == "scope_limit")
    assert w["level"] == "info" and w["msg"].startswith("Scope limit: Coverage was limited")
    # Names stay out of the sentence: the panel shows them, escaped.
    assert "winsec" not in item["message"] and "x64dbg" not in item["message"]
    # The client report states the limits and none of the analyst's advice.
    md = report_pt._deterministic(s)
    assert "**Scope limits.**" in md
    for word in ADVICE_WORDS:
        assert word not in md, word


@pytest.mark.parametrize("n, words", [
    (1, "1 analysis tool was not fully available"),
    (2, "2 analysis tools were not fully available"),
])
def test_the_scope_advisory_agrees_in_number(n, words):
    s, eid = _session(f"slfadv{n}")
    s.note_agent_run([_row(x, "offline") for x in ("winsec", "reach")[:n]])
    for i in range(n):
        s.log_tool("fuzz__triage_crash", {"crash_file": f"c{i}"}, "refused", True, None,
                   refused="static_mode")
    _lead(s, eid)
    [item] = _scope_items(readiness.compute(s))
    assert words in item["message"]
    static = ("1 runtime check was refused because the project is in static mode" if n == 1
              else "2 runtime checks were refused because the project is in static mode")
    assert static in item["message"]
    assert "leave static mode only if the rules of engagement allow running the target" in \
        item["message"]


def test_no_scope_limit_no_advisory_and_disabled_servers_are_not_one():
    s, eid = _session("slfnone")
    s.note_agent_run([_row("ghidra"), _row("x64dbg", "disabled", "enable it in the Servers "
                                                                 "panel")])
    _lead(s, eid)
    r = readiness.compute(s)
    assert _scope_items(r) == [] and "scope_limit" not in r["counts"]["by_kind"]


def test_the_scope_advisory_follows_the_log_while_the_view_stays_memoised():
    """The memo keys the report view only; the scope advice is read on every compute, so a
    denied check appears, and a check that ran later disappears, with no view rebuilt."""
    s, eid = _session("slfmemo")
    s.note_agent_run([_row("ghidra")])
    _lead(s, eid)
    readiness.forget(s.id)
    assert _scope_items(readiness.compute(s)) == []
    key = readiness.view_key(s)
    args = {"address": "0x401000"}
    s.log_tool("x64dbg__DebugRun", args, "DENIED by operator.", True, False)
    assert readiness.view_key(s) == key and readiness.fresh(s), "the view does not change"
    [item] = _scope_items(readiness.compute(s))
    assert "1 runtime check that needed approval did not run" in item["message"]
    s.log_tool("x64dbg__DebugRun", args, "hit at 0x401000", False, True)     # ran later
    assert readiness.fresh(s)
    assert _scope_items(readiness.compute(s)) == []
    # The same on a project copy the routes compute from.
    s.note_agent_run([_row("winsec", "offline")])
    assert _scope_items(readiness.compute(report_pt._Snapshot(s)))


def test_unreadable_coverage_is_advice_never_silence(monkeypatch):
    s, eid = _session("slfboom")
    _lead(s, eid)

    def boom(_s):
        raise RuntimeError("unreadable")

    monkeypatch.setattr(report_pt, "analysis_coverage", boom)
    [item] = _scope_items(readiness.compute(s))
    assert item["message"].startswith("ReTrace could not read the analysis coverage")
    snap = assessment.snapshot(s)
    assert snap["scope_limits"]["limited"] is None
    assert snap["readiness"]["counts"]["by_kind"]["scope_limit"] == 1


def test_the_assessment_reads_the_coverage_once_for_panel_and_readiness(monkeypatch):
    s, eid = _session("slfonce")
    s.note_agent_run([_row("winsec", "offline")])
    _lead(s, eid)
    calls = []
    real = report_pt.analysis_coverage
    monkeypatch.setattr(report_pt, "analysis_coverage", lambda x: calls.append(1) or real(x))
    snap = assessment.snapshot(s)
    assert len(calls) == 1
    assert snap["scope_limits"]["servers_not_available"] == ["winsec"]
    assert snap["readiness"]["counts"]["by_kind"]["scope_limit"] == 1


def test_the_readiness_route_carries_the_scope_advisory(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from reforge.server import app, store
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        pid = c.post("/api/projects", json={"name": "slfroute"}).json()["id"]
        s = store.get(pid)
        s.log_tool("frida__trace_sinks", {}, "DENIED by operator.", True, False)
        r = c.get(f"/api/projects/{pid}/report/readiness").json()
        assert [a["kind"] for i in r["advisory"] for a in i["advice"]] == ["scope_limit"]
        rep = c.post(f"/api/report/{pid}").json()
        assert any(w["kind"] == "scope_limit" for w in rep["warnings"])
        for word in ADVICE_WORDS:
            assert word not in rep["markdown"], word


# =========================================================================== 1. the SPA
def _block(src: str, start: str) -> str:
    i = src.index(start)
    if start.startswith("function"):
        return src[i:src.index("\n}\n", i) + 3]
    line = src[i:src.index("\n", i) + 1]
    if line.rstrip().endswith("{") or line.rstrip().endswith("["):
        end = "\n};\n" if line.rstrip().endswith("{") else "\n];\n"
        return src[i:src.index(end, i) + len(end)]
    return line


_JS = "\n".join([
    _block(APP, "const ESC_MAP"), _block(APP, "const esc ="),
    "function icon(n){ return ''; }",
    _block(ASSESS, "const SCOPE_OUTCOMES"), _block(ASSESS, "function scopeCount("),
    _block(ASSESS, "function scopeStates("), _block(ASSESS, "function scopeServerRows("),
    _block(ASSESS, "function scopeAdvice("), _block(ASSESS, "function scopeLimitsHtml("),
])

HOSTILE = '<img src=x onerror="alert(1)">'


def _render(value) -> str:
    script = _JS + f"\nprocess.stdout.write(scopeLimitsHtml({json.dumps(value)}));"
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    return res.stdout


def test_the_overview_renders_the_scope_panel():
    body = ASSESS[ASSESS.index("function renderAssessment("):ASSESS.index("/* ---------- hero")]
    assert "scopeLimitsHtml(snap.scope_limits)" in body


@needs_node
def test_the_scope_panel_is_dense_and_escapes_every_name_and_reason():
    s, eid = _session("slfspa")
    s.agent_mode = "single"
    s.note_agent_run([_row("ghidra"), _row(HOSTILE, "offline", f"reason {HOSTILE}"),
                      _row("x64dbg", "disabled", "off")])
    s.log_tool(f"{HOSTILE}__run", {"a": 1}, "DENIED by operator.", True, False)
    s.log_tool("x64dbg__DebugRun", {"a": 1}, "NOT RUN", True, None, refused="approval_timeout")
    s.log_tool("x64dbg__DebugRun", {"a": 2}, "DENIED", True, False)
    _lead(s, eid)
    sl = assessment.snapshot(s)["scope_limits"]
    assert sl["limited"] is True
    html = _render(sl)
    assert "<img" not in html and "onerror=\"" not in html
    assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in html
    assert "Scope limits" in html and "Servers not available" in html
    assert "Checks that needed approval and did not run" in html
    assert "1 of 1 run" in html and "offline in 1" in html
    assert "1 unanswered · 1 denied" in html or "1 denied · 1 unanswered" in html
    assert "x64dbg__DebugRun" in html and "Runtime check" in html
    assert "not a limit stated to the client" in html and "x64dbg" in html
    # The summary sentence is the report's own, escaped.
    assert report_pt._neutral(sl["summary"])[:20] in html or sl["summary"][:20] in html


@needs_node
def test_the_scope_panel_escapes_a_hostile_snapshot_in_every_field():
    sl = {"limited": True, "summary": HOSTILE, "static_coverage": [HOSTILE],
          "servers_not_available": [HOSTILE], "servers_disabled": [HOSTILE],
          "availability_unrecorded": True, "runtime_checks_not_run": 1,
          "approvals_not_run": [{"tool": HOSTILE, "server": HOSTILE, "runs_target": True,
                                 "checks": HOSTILE, "denied": 1}],
          "analysis_coverage": {
              "team_mode": True, "roles_not_run": [{"role": HOSTILE, "servers": [HOSTILE]}],
              "roles_run": [{"role": HOSTILE, "delegations": 1, "paused": True}],
              "servers_not_connected": [{"role": HOSTILE, "server": HOSTILE, "delegations": 2,
                                         "not_connected": HOSTILE, "states": {HOSTILE: 1},
                                         "reasons": [HOSTILE]}]}}
    html = _render(sl)
    assert "<img" not in html
    assert html.count("&lt;img") >= 10
    assert "Team roles" in html and "not run" in html and "paused" in html
    assert "Tool availability was not recorded" in html


@needs_node
@pytest.mark.parametrize("value, expect, absent", [
    ({"limited": False, "summary": "", "servers_disabled": []}, "No scope limits recorded.",
     "Servers not available"),
    ({"limited": None, "summary": "unavailable: the analysis coverage could not be read"},
     "Scope limits could not be read", "No scope limits recorded"),
])
def test_the_scope_panel_says_none_or_unknown_in_one_line(value, expect, absent):
    html = _render(value)
    assert expect in html and absent not in html
    assert "<table" not in html


@needs_node
def test_no_scope_block_renders_nothing():
    assert _render(None) == ""


_READY_JS = "\n".join([
    _block(APP, "const ESC_MAP"), _block(APP, "const esc ="), "function icon(n){ return ''; }",
    "function findingKey(o){ return ''; }",
    "function localizeFindingText(t){ return t == null ? '' : String(t); }",
    _block(ASSESS, "const READY_KIND"), _block(ASSESS, "const READY_BLOCK_ORDER"),
    _block(ASSESS, "function readinessKinds("), _block(ASSESS, "function readinessHeadline("),
    _block(ASSESS, "function readinessRowHtml("), _block(ASSESS, "function readinessHtml("),
])


@needs_node
def test_an_empty_project_with_scope_limits_is_not_called_clean_in_the_reports_view():
    s = Session("slfempty", "slfempty")
    s.note_agent_run([_row("winsec", "offline")])
    r = readiness.compute(s)
    assert r["state"] == "empty" and _scope_items(r)
    script = _READY_JS + f"\nprocess.stdout.write(readinessHtml({json.dumps(r)}, 'page'));"
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    html = res.stdout
    assert ("The report will state that no vulnerability was confirmed and no lead remains open "
            "in what this assessment examined, and the limits of what it examined.") in html
    assert "identified" not in html
    assert "Scope limit" in html and "Coverage was limited" in html


@needs_node
def test_an_empty_project_without_limits_mirrors_the_reports_clean_sentence():
    s = Session("slfclean", "slfclean")
    s.note_agent_run([_row("ghidra")])
    r = readiness.compute(s)
    assert r["state"] == "empty" and not _scope_items(r)
    script = _READY_JS + f"\nprocess.stdout.write(readinessHtml({json.dumps(r)}, 'page'));"
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    assert ("No findings recorded. The report will state that no vulnerability was confirmed "
            "and no lead remains open.") in res.stdout
    assert "identified" not in res.stdout and "in what this assessment examined" not in res.stdout
    # The report's own sentence for the same project.
    assert "No vulnerability was confirmed and no lead remains open" in \
        report_pt._deterministic(s)


def test_the_scope_styles_use_tokens_only():
    import re
    block = CSS[CSS.index("/* ── scope limits (Overview)"):]
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(", block)


@needs_node
@pytest.mark.parametrize("value, present, absent", [
    # A static coverage limit of the analyzers: nothing to start or approve.
    ({"limited": True, "summary": "", "static_coverage": ["The binary is packed."],
      "approvals_not_run": [], "analysis_coverage": {}},
     [], ["To widen", "servers", "approve", "static mode"]),
    ({"limited": True, "summary": "x", "static_coverage": [], "approvals_not_run": [],
      "analysis_coverage": {"single_servers_not_connected": [
          {"server": "winsec", "runs": 1, "not_connected": 1, "states": {"offline": 1},
           "reasons": []}]}},
     ["To widen the coverage before delivery: start or repair the servers listed below, then "
      "rerun the analysis."], ["approve", "static mode"]),
    ({"limited": True, "summary": "x", "static_coverage": [], "analysis_coverage": {},
      "approvals_not_run": [{"tool": "fuzz__triage_crash", "runs_target": True, "checks": 1,
                             "static_mode": 1}]},
     ["leave static mode only if the rules of engagement allow running the target"],
     ["servers listed", "approve them"]),
    ({"limited": True, "summary": "x", "static_coverage": [], "analysis_coverage": {
        "team_mode": True, "roles_not_run": [{"role": "recon", "servers": []}],
        "roles_run": [{"role": "dynamic", "delegations": 1, "paused": True}]},
      "approvals_not_run": [{"tool": "x64dbg__DebugRun", "runs_target": True, "checks": 1,
                             "unanswered": 1}]},
     ["delegate the roles that did not run", "answer the pending requests",
      "rerun the checks and approve them"], ["servers listed", "static mode"]),
])
def test_the_panels_advice_follows_the_limits_on_record(value, present, absent):
    html = _render(value)
    sub = html[html.index('class="assess-sub"'):html.index("</p>", html.index('class="assess-sub"'))]
    for text in present:
        assert text in sub, text
    for text in absent:
        assert text not in sub, text


# =========================================================================== 4. coverage cost
def _hashes(monkeypatch):
    calls = []
    real = report_pt._args_key
    monkeypatch.setattr(report_pt, "_args_key", lambda a: calls.append(1) or real(a))
    return calls


def test_each_logged_call_is_hashed_once_and_the_coverage_is_never_stale(monkeypatch):
    """The expensive part (the digest of each call's arguments) is kept per entry object; the
    rest is read from the project on every call, so every change is seen at once."""
    hashes = _hashes(monkeypatch)
    s, eid = _session("slfcov")
    readiness.forget(s.id)
    args = {"address": "0x401000"}
    for i in range(50):
        s.log_tool("ghidra__decompile_function", {"n": i}, "ok", False, None)
    assert report_pt.analysis_coverage(s)["approvals_not_run"] == []
    assert len(hashes) == 50
    report_pt.analysis_coverage(s)
    report_pt.analysis_coverage(report_pt._Snapshot(s))             # the routes' copy hits too
    assert len(hashes) == 50
    s.log_tool("x64dbg__DebugRun", args, "DENIED", True, False)
    assert report_pt.analysis_coverage(s)["approvals_not_run"][0]["denied"] == 1
    assert len(hashes) == 51                                       # only the new entry
    s.log_tool("x64dbg__DebugRun", args, "ran", False, True)
    assert report_pt.analysis_coverage(s)["approvals_not_run"] == []   # it ran later
    # A log replaced on a reload is hashed afresh, and read as it now is.
    s.investigation_log = [dict(e) for e in s.investigation_log[:-1]]
    assert report_pt.analysis_coverage(s)["approvals_not_run"][0]["denied"] == 1
    assert len(hashes) == 52 + 51
    # An entry's arguments replaced (never done by ReTrace) are not served from the memo.
    s.investigation_log[-1]["args"] = {"address": "0x402000"}
    s.log_tool("x64dbg__DebugRun", args, "ran", False, True)
    assert report_pt.analysis_coverage(s)["approvals_not_run"][0]["denied"] == 1
    # Everything else is read live: runs, usage settled in place, mode, role reports in place.
    s.note_agent_run([_row("winsec", "offline")])
    assert report_pt.analysis_coverage(s)["single_servers_not_connected"][0]["server"] == \
        "winsec"
    first = s.agent_runs[0]["ts"]
    s.llm_usage = [{"ts": first + 1, "provider": "x", "model": "m"}]
    assert report_pt.analysis_coverage(s)["single_runs_unrecorded"] is False
    s.llm_usage[0].update({"ts": first - 1})
    assert report_pt.analysis_coverage(s)["single_runs_unrecorded"] is True
    s.agent_mode = "team"
    s.role_reports.append({"role": "dynamic", "summary": "y", "paused": True, "servers": []})
    assert report_pt.analysis_coverage(s)["roles_run"][0]["paused"] is True
    s.role_reports[-1]["paused"] = False
    assert report_pt.analysis_coverage(s)["roles_run"][0]["paused"] is False
    readiness.forget(s.id)
    before = len(hashes)
    report_pt.analysis_coverage(s)
    assert len(hashes) - before == len(s.investigation_log), "a deleted project is forgotten"


def test_two_projects_with_one_id_never_share_digests(monkeypatch):
    """Hand-built logs without timestamps, same id, same length, same newest entry."""
    a, b = Session("slfsame", "slfsame"), Session("slfsame", "slfsame")
    a.investigation_log = [{"tool": "x64dbg__DebugRun", "args": {"n": 1}, "approved": False},
                           {"tool": "ghidra__x", "args": {}}]
    b.investigation_log = [{"tool": "x64dbg__DebugRun", "args": {"n": 2}, "approved": True},
                           {"tool": "ghidra__x", "args": {}}]
    assert report_pt.analysis_coverage(a)["approvals_not_run"][0]["denied"] == 1
    assert report_pt.analysis_coverage(b)["approvals_not_run"] == []
    assert report_pt.analysis_coverage(a)["approvals_not_run"][0]["denied"] == 1


def test_the_runtime_class_is_read_live(monkeypatch):
    s, eid = _session("slfrisk")
    s.log_tool("acme__probe", {"a": 1}, "DENIED", True, False)
    monkeypatch.setattr(report_pt, "_runs_target", lambda tool: True)
    assert report_pt.analysis_coverage(s)["approvals_not_run"][0]["runs_target"] is True
    monkeypatch.setattr(report_pt, "_runs_target", lambda tool: False)
    assert report_pt.analysis_coverage(s)["approvals_not_run"][0]["runs_target"] is False


def test_the_report_reads_the_coverage_once(monkeypatch):
    s, eid = _session("slfrep")
    s.note_agent_run([_row("winsec", "offline")])
    _lead(s, eid)
    calls = []
    real = report_pt.analysis_coverage
    monkeypatch.setattr(report_pt, "analysis_coverage", lambda x: calls.append(1) or real(x))
    out: dict = {}
    md = report_pt._deterministic(s, out=out)
    assert len(calls) == 1
    assert "**Scope limits.**" in md and "- Windows permission checks (winsec) were" in md
    assert _scope_items(out["readiness"])
