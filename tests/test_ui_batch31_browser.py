"""Batch 31 SPA in a real browser (contract docs/proposals/2026-12-17-batch31-contract.md, section
C, UI bullets): the dispute line and "Related to F-…" on finding cards, observations apart from
findings and out of every count, the delegation row counting the calls made after a resume, and
the investigation timeline's compact meta-tool and control rows, in both themes.

The real index.html, app.js, styles.css and palette.js load in Chromium under the server's own
Content-Security-Policy, from a fake origin (the Page of tests/test_ui_batch29_browser.py): no
ReTrace server, no model, no network. Findings and the tool log are stubs of section C's assumed
shapes (SHAPES in tests/test_ui_batch31.py). Skipped when Playwright or its Chromium is not
installed.
"""
from __future__ import annotations

import pytest

from tests.test_ui_batch29_browser import PID, Page, browser  # noqa: F401 - `browser` is a fixture

PAYLOAD = '"><img src=x onerror=alert(1)><script>alert(2)</script>'
F_A, F_B, F_C = "F-0a1b2c3d4e5f", "F-ffffffffffff", "F-cccccccccccc"


def findings():
    return [
        {"id": F_A, "title": "Stack buffer overflow in the record parser", "location": "FUN_00415f18 @ 0x00415f62",
         "severity": "HIGH", "status": "PROBABLE", "cwe": "CWE-121", "produced_by_tool": "llm:static",
         "evidence_refs": ["E-0001"], "confidence": 0.7, "related_to": None,
         "model_dispute": {"by_role": "validator", "status": "REJECTED", "from_status": "PROBABLE",
                           "reason": "The length is bounded at 0x00415f40 before the copy ‮ok‬ " + PAYLOAD,
                           "evidence_refs": ["E-0002"], "tool": "llm", "ts": 1797512400,
                           "text": {"description": "The copy at 0x00415f62 is bounded by the check at 0x00415f40. " + PAYLOAD,
                                    "impact": "None: the record length never exceeds 0x200."}},
         "other_disputes": [{"by_role": "dynamic", "reason": "BreakAtApiAndInspect read a 0x400-byte length",
                             "status": "CONFIRMED", "from_status": "PROBABLE", "evidence_refs": ["E-0005"],
                             "text": {"description": "At 0x00415f62 the length was 0x400 with a 0x200 buffer."}},
                            {"by_role": "recon", "reason": "Not reachable from the command line", "severity": "LOW",
                             "from_severity": "HIGH", "evidence_refs": []}]},
        {"id": F_B, "title": "Integer overflow in the record length", "location": "FUN_00415f18 @ 0x00415f40",
         "severity": "MEDIUM", "status": "HYPOTHESIS", "cwe": "CWE-190", "produced_by_tool": "llm:validator",
         "evidence_refs": ["E-0002"], "related_to": F_A, "status_by": "llm:dynamic"},
        {"id": F_C, "kind": "observation", "title": "Possible format string in the logger",
         "location": "FUN_00412a00", "severity": "HIGH", "status": "HYPOTHESIS", "produced_by_tool": "llm:recon",
         "evidence_refs": [], "cwe": None},
        {"id": "F-dddddddddddd", "title": "No /GS stack cookie", "severity": "LOW", "status": "CONFIRMED",
         "vuln_type": "hardening", "evidence_refs": ["E-0003"]},
    ]


LOG = [
    {"ts": 1797512400, "tool": "ghidra__decompile_function", "args": {"name": "FUN_00415f18"},
     "result_preview": "int FUN_00415f18(char *p) { ... }", "is_error": False, "approved": None, "role": "static"},
    {"ts": 1797512401, "kind": "meta", "tool": "add_finding", "role": "static", "step": 14,
     "summary": "Recorded " + F_A + ": stack buffer overflow (HIGH) " + PAYLOAD},
    {"ts": 1797512402, "kind": "meta", "tool": "read_evidence", "role": "validator", "step": 3, "summary": "E-0001, 1,500 characters"},
    {"ts": 1797512403, "kind": "control", "event": "pause", "role": "dynamic", "detail": "reload: load the run copy in x64dbg"},
    {"ts": 1797512404, "kind": "control", "event": "operator_message", "detail": "38 characters, resumed"},
    {"ts": 1797512405, "kind": "control", "event": "resume", "role": "dynamic", "detail": "resumed by the operator"},
    {"ts": 1797512406, "kind": "control", "event": "escalation", "role": "dynamic", "detail": "the same pause asked 3 times"},
    {"ts": 1797512407, "tool": "x64dbg__BreakAtApiAndInspect", "args": {"api": "CreateFileA"}, "result_preview": "hit",
     "is_error": True, "approved": True, "role": "dynamic"},
    {"ts": 1797512408, "kind": "control", "event": "stop", "detail": "Stop pressed"},
    {"ts": 1797512409, "kind": "control", "event": "wrap_up", "detail": "summary written by the model"},
]


def _page(browser, theme="dark"):  # noqa: F811
    p = Page(browser, theme=theme)
    p.project = dict(p.project, findings=findings())
    p.answers[("GET", f"/api/projects/{PID}/toollog")] = {"log": LOG}
    p.js("openProject(%r)" % PID)
    p.wait("findingsData.length === 4")
    return p


@pytest.fixture()
def app(browser):  # noqa: F811 - the fixture imported above
    p = _page(browser)
    yield p
    assert not p.errors, p.errors
    p.page.context.close()


def _no_live_markup(app, sel):
    return app.js("""(sel) => { const r = document.querySelector(sel); return r ? r.querySelectorAll('img, script, [onerror]').length : -1; }""", sel)


def _contrast(app, sel):
    """WCAG contrast of the element's text on the first opaque background up its ancestors (tints
    blended over it)."""
    return app.js("""(sel) => {
      const el = document.querySelector(sel); if(!el) return -1;
      const rgb = (s) => (s.match(/[\\d.]+/g) || []).map(Number);
      const lum = ([r,g,b]) => { const f = (c) => { c/=255; return c<=.03928 ? c/12.92 : Math.pow((c+.055)/1.055, 2.4); };
        return .2126*f(r)+.7152*f(g)+.0722*f(b); };
      const layers = []; let n = el;
      while(n && n.nodeType === 1){ const c = rgb(getComputedStyle(n).backgroundColor); if(c.length) layers.push(c);
        if(c.length && (c[3] === undefined || c[3] === 1)) break; n = n.parentElement; }
      let bg = [255,255,255];
      for(const c of layers.reverse()){ const a = c[3] === undefined ? 1 : c[3]; bg = [0,1,2].map(i => c[i]*a + bg[i]*(1-a)); }
      const fg = rgb(getComputedStyle(el).color);
      const a = fg[3] === undefined ? 1 : fg[3]; const f = [0,1,2].map(i => fg[i]*a + bg[i]*(1-a));
      const L1 = lum(f), L2 = lum(bg); return (Math.max(L1,L2)+.05)/(Math.min(L1,L2)+.05); }""", sel)


# ============================================================================ 1. finding cards
def test_the_list_row_shows_the_dispute_and_the_related_finding(app):
    app.js("switchTab('findings')")
    row_a = app.page.locator('#findingsList > button.finding[data-fidx="0"]')
    dispute = row_a.locator(".f-dispute")
    assert dispute.is_visible()
    text = dispute.inner_text()
    assert text.startswith("AI model")
    assert "Disputed by the validator role: “The length is bounded at 0x00415f40 before the copy ⟨U+202E⟩ok⟨U+202C⟩" in text
    assert "(written by the AI model, not verified)" in dispute.get_attribute("title")
    assert _no_live_markup(app, "#findingsList") == 0
    assert row_a.locator(".f-more-disputes").inner_text() == "+2 more disputes"
    chip = app.page.locator('#findingsList > button.finding[data-fidx="1"] .f-statusby')
    assert chip.inner_text() == "confirmed by dynamic"
    assert chip.get_attribute("title") == "Confirmed by the dynamic role: it raised the status with new evidence"
    rel = app.page.locator('#findingsList > button.finding[data-fidx="1"] .f-related')
    assert rel.inner_text() == f"Related to {F_A} Stack buffer overflow in the record parser"
    # One line under the title, across the row: it does not grow a second card.
    box = app.js("""() => { const s = document.querySelector('#findingsList > button.finding[data-fidx="0"] .f-sub').getBoundingClientRect();
      const t = document.querySelector('#findingsList > button.finding[data-fidx="0"] .f-title').getBoundingClientRect();
      return [s.height, s.left - t.left, s.top - t.bottom]; }""")
    assert box[0] <= 24 and abs(box[1]) <= 1 and box[2] >= 0, box


def test_the_case_file_states_the_dispute_and_links_the_related_finding_by_keyboard(app):
    app.js("switchTab('findings')")
    app.page.locator('#findingsList > button.finding[data-fidx="0"]').click()
    app.wait("!document.getElementById('findingModal').hidden")
    block = app.page.locator("#findingBody .cf-dispute-role")
    assert block.is_visible()
    t = block.inner_text()
    assert "Disputed by the validator role: “The length is bounded at 0x00415f40" in t
    assert "(written by the AI model, not verified)." in t
    assert "It proposes REJECTED; not applied." in t
    assert "The author's text, severity and confidence stay until the lead or you decide." in t
    # What the validator wrote, behind the foreign edge, labelled as the model's.
    wrote = block.locator(".cf-dispute-wrote")
    assert wrote.locator(".cf-dispute-text-h").inner_text() == "What the validator role wrote Written by the AI model, not verified."
    assert PAYLOAD in wrote.locator(".cf-dispute-text").inner_text()
    assert app.js("getComputedStyle(document.querySelector('#findingBody .cf-dispute-text')).borderTopStyle") == "dashed"
    # The other disputes, listed; their prose opens on demand, from the keyboard.
    other = app.page.locator("#findingBody .cf-disputes-other")
    assert other.locator(".cf-review-k").text_content() == "Other disputes (2)"
    items = other.locator("li")
    assert items.count() == 2
    assert "Disputed by the dynamic role:" in items.nth(0).inner_text() and "It proposes CONFIRMED; not applied." in items.nth(0).inner_text()
    assert "It proposes severity HIGH → LOW; not applied." in items.nth(1).inner_text()
    more = items.nth(0).locator("details.cf-dispute-more")
    assert not more.locator(".cf-dispute-text").is_visible()
    more.locator("summary").focus()
    app.page.keyboard.press("Enter")
    assert more.locator(".cf-dispute-text").is_visible()
    assert app.page.locator("#findingBody [data-rv='apply_dispute']").count() == 1
    assert app.page.locator("#findingBody .cf-head .cf-sev").inner_text() == "HIGH", "the author's severity stays"
    assert _no_live_markup(app, "#findingBody") == 0
    # The competing hypothesis links back by id, from the keyboard.
    app.js("openFinding(1)")
    app.wait("document.getElementById('findingBody').dataset.fidx === '1'")
    assert app.page.locator("#findingBody .cf-statusby").inner_text() == \
        "Confirmed by the dynamic role: it raised the status with new evidence."
    link = app.page.locator("#findingBody .cf-relto-link")
    assert link.inner_text() == F_A
    assert "A competing hypothesis" in app.page.locator("#findingBody .cf-relto").inner_text()
    link.focus()
    assert app.js("document.activeElement.classList.contains('cf-relto-link')")
    app.page.keyboard.press("Enter")
    app.wait("document.getElementById('findingBody').dataset.fidx === '0'")
    assert "Stack buffer overflow" in app.page.locator("#findingBody .cf-title").inner_text()


# ============================================================================ 2. observations
def test_observations_are_apart_and_never_counted(app):
    app.js("switchTab('findings')")
    assert app.page.locator("#findingsList > button.finding").count() == 2, "the two vulnerabilities only"
    summary = app.page.locator("#findingsSummary").inner_text()
    assert summary.startswith("2 vulnerabilities · 1 hardening · 0 informational · 1 observation, not counted")
    assert app.page.locator("#fcount").inner_text() == "2"
    assert app.page.locator("#fcount").get_attribute("title") == "2 vulnerabilities; 3 findings in all; 1 observation, not counted"
    group = app.page.locator('#findingsList details[data-fgroup="observations"]')
    assert group.count() == 1
    s = group.locator("summary").inner_text()
    assert s.startswith("Observations") and "not findings: no evidence record and no CWE; not counted in any total" in s
    # Under "All classes" it is still apart: never in the main list.
    app.page.select_option("#fClass", "")
    assert app.page.locator("#findingsList > button.finding").count() == 3
    assert app.page.locator('#findingsList > button.finding[data-fidx="2"]').count() == 0
    group.locator("summary").click()
    row = group.locator("button.finding.obs")
    assert row.is_visible()
    assert row.locator(".sev").inner_text() == "OBS"
    assert row.locator(".f-obs-sev").inner_text() == "stated HIGH"
    assert row.locator(".f-obs-sev").get_attribute("title") == "The lead stated HIGH; an observation is not counted"
    assert row.locator(".f-class").inner_text() == "Observation"
    row.click()
    app.wait("!document.getElementById('findingModal').hidden")
    assert "An observation, not a finding" in app.page.locator("#findingBody .cf-obs-note").inner_text()
    # An observation needs no decision, so the review strip does not count it.
    assert app.page.locator("#reviewStrip").inner_text().startswith("2 findings need your decision · 1 with a model dispute")


# ============================================================================ 3. the delegation row after a resume
def test_the_paused_delegation_counts_the_calls_after_its_resume(app):
    evs = [{"kind": "role_start", "role": "dynamic", "task": "Break on CreateFileA and read its arguments.", "call_id": "c1", "ts": 10}]
    for i in range(2):
        evs += [{"kind": "tool_call", "tool": "x64dbg__BreakAtApiAndInspect", "args": {"api": "CreateFileA"}, "role": "dynamic",
                 "tool_call_id": f"a{i}", "ts": 11},
                {"kind": "tool_result", "tool": "x64dbg__BreakAtApiAndInspect", "text": "hit", "role": "dynamic",
                 "tool_call_id": f"a{i}", "ts": 11}]
    evs += [{"kind": "tool_call", "tool": "read_evidence", "args": {"id": "E-0001"}, "gated": False, "meta": True, "role": "dynamic", "ts": 12},
            {"kind": "tool_result", "tool": "read_evidence", "text": "E-0001 …", "is_error": False, "meta": True, "role": "dynamic", "ts": 12},
            # Meta events outside the meta set: not counted.
            {"kind": "tool_call", "tool": "findings_review", "args": {}, "gated": False, "meta": True, "role": "dynamic", "ts": 12},
            {"kind": "tool_result", "tool": "findings_review", "text": "2 findings", "is_error": False, "meta": True, "role": "dynamic", "ts": 12},
            {"kind": "role_end", "role": "dynamic", "call_id": "c1", "paused": True, "tool_calls": 2, "duration_ms": 61000, "ts": 13},
            {"kind": "role_start", "role": "dynamic", "task": "continue", "call_id": "c2", "resume": True, "ts": 20}]
    for i in range(3):
        evs += [{"kind": "tool_call", "tool": "x64dbg__ExecCommand", "args": {"command": "bp 0x41102f"}, "role": "dynamic",
                 "tool_call_id": f"b{i}", "ts": 21},
                {"kind": "tool_result", "tool": "x64dbg__ExecCommand", "text": "ok", "role": "dynamic", "tool_call_id": f"b{i}", "ts": 21}]
    evs += [{"kind": "tool_call", "tool": "add_finding", "args": {"title": "x"}, "gated": False, "meta": True, "role": "dynamic", "ts": 22},
            {"kind": "tool_result", "tool": "add_finding", "text": "Recorded", "is_error": False, "meta": True, "role": "dynamic", "ts": 22},
            {"kind": "tool_call", "tool": "attack_surface", "args": {}, "gated": False, "meta": True, "role": "dynamic", "ts": 22},
            {"kind": "tool_result", "tool": "attack_surface", "text": "…", "is_error": False, "meta": True, "role": "dynamic", "ts": 22}]
    app.ev(*evs)
    metas = app.page.locator("#stream .run-block .run-meta")
    assert metas.count() == 2
    assert metas.nth(0).inner_text() == "· paused, then resumed · 2 tool calls · 1 meta-tool call · +3 tool calls after resume · 1 min 01 s"
    assert metas.nth(1).inner_text() == "· running · resumed · 3 tool calls · 1 meta-tool call"
    app.ev({"kind": "role_end", "role": "dynamic", "call_id": "c2", "resume": True, "tool_calls": 3, "summary": "CreateFileA fails: the data file is missing.", "ts": 30})
    assert "· +3 tool calls after resume ·" in metas.nth(0).inner_text()
    assert metas.nth(1).inner_text().startswith("· finished · resumed · 3 tool calls")
    assert app.page.locator("#stream .run-block").nth(1).get_attribute("data-resumes") == "c1"


# ============================================================================ 4. the timeline
def test_the_timeline_shows_meta_and_control_rows_compactly_and_filters_them(app):
    app.js("switchTab('toollog')")
    app.wait("document.querySelectorAll('#toollogList .tl-row').length === %d" % len(LOG))
    assert app.page.locator("#tcount").inner_text() == "2", "MCP tool calls only"
    compact = app.page.locator("#toollogList .tl-compact")
    assert compact.count() == len(LOG) - 2
    meta = app.page.locator("#toollogList .tl-meta").first
    assert meta.locator(".tl-n").inner_text() == "#2"
    assert meta.locator(".tl-tool").inner_text() == "add_finding"
    assert meta.locator(".tl-role").inner_text() == "static" and meta.locator(".tl-step").inner_text() == "step 14"
    assert PAYLOAD in meta.locator(".tl-sum").inner_text()
    assert _no_live_markup(app, "#toollogList") == 0
    # One line each: a compact row is no taller than two lines of small text.
    heights = app.js("() => [...document.querySelectorAll('#toollogList .tl-compact')].map(r => r.getBoundingClientRect().height)")
    assert max(heights) <= 34, heights
    card = app.js("() => document.querySelector('#toollogList .tl-row:not(.tl-compact)').getBoundingClientRect().height")
    assert card > max(heights)
    events = app.page.locator("#toollogList .tl-event").all_inner_texts()
    assert events == ["Paused", "Operator message", "Resumed", "Pause escalated", "Stopped by the operator", "Stop and summarise"]
    app.page.select_option("#tlKind", "control")
    assert app.page.locator("#toollogList .tl-row").count() == 6
    assert app.page.locator("#toollogList .tl-n").first.inner_text() == "#4", "numbered by place in the log"
    app.page.select_option("#tlKind", "tool")
    assert app.page.locator("#toollogList .tl-row").count() == 2
    app.page.select_option("#tlKind", "meta")
    app.page.fill("#tlSearch", "read_evidence")
    assert app.page.locator("#toollogList .tl-row").count() == 1


# ============================================================================ 5. both themes, contrast
@pytest.mark.parametrize("theme", ["dark", "light"])
def test_the_new_lines_hold_contrast_in_both_themes(browser, theme):  # noqa: F811
    p = _page(browser, theme)
    try:
        assert p.js("document.documentElement.dataset.theme") == theme
        p.js("switchTab('findings')")
        assert _contrast(p, "#findingsList .f-dispute") >= 4.5
        assert _contrast(p, "#findingsList .f-related .mono") >= 4.5
        assert _contrast(p, "#findingsList .f-more-disputes") >= 4.5
        assert _contrast(p, "#findingsList .f-statusby") >= 4.5
        p.js("_fGroupOpen.observations = true; renderFindings()")
        assert _contrast(p, "#findingsList .finding.obs .sev-obs") >= 4.5
        p.js("switchTab('toollog')")
        p.wait("document.querySelectorAll('#toollogList .tl-row').length > 0")
        for sel in (".tl-ctl-pause .tl-event", ".tl-ctl-resume .tl-event", ".tl-ctl-stop .tl-event",
                    ".tl-ctl-operator_message .tl-event", ".tl-meta .tl-sum", ".tl-meta .tl-role"):
            assert _contrast(p, "#toollogList " + sel) >= 4.5, sel
        assert not p.errors, p.errors
    finally:
        p.page.context.close()
