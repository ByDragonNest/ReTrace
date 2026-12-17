"""Batch 31 SPA, the parts node can run (contract docs/proposals/2026-12-17-batch31-contract.md,
section C, UI bullets): the dispute line and the related finding on finding cards, observations
apart from findings, the delegation row counting the calls made after a resume, and the
investigation timeline's compact meta-tool and control rows.

tests/test_ui_batch31_browser.py checks the same items in a real browser. The UI is built against
section C's assumed shapes, listed in SHAPES; the host branch produces them in parallel, so these
tests use stubs of exactly those shapes.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.test_team_run_view import _run_spa

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "reforge" / "web"
APP = (WEB / "app.js").read_text(encoding="utf-8")
CSS = (WEB / "styles.css").read_text(encoding="utf-8")
HTML = (WEB / "index.html").read_text(encoding="utf-8")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")

SHAPES = {
    "meta_row": 'log row {"kind": "meta", "tool", "role", "step", "summary"} (role empty or absent for a single '
                'agent; step an integer; the summary one line written by ReTrace, never content)',
    "control_row": 'log row {"kind": "control", "event": "pause"|"resume"|"operator_message"|"stop"|"wrap_up"|'
                   '"escalation", "role"?, "detail"}; `detail` is a string (an object is shown as compact JSON)',
    "dispute": "finding `model_dispute` as today plus `by_role` (only on a cross-role dispute), `text` (the other "
               "role's prose fields {description, impact, …}, a dict as intake stores it) and `status` "
               "(the requested status, only when it was not applied); without `by_role` it keeps today's view",
    "other_disputes": "finding `other_disputes`: a list of the same shape, at most 3",
    "status_by": 'finding `status_by: "llm:<role>"` when another role raised the status with new evidence',
    "meta_events": "tool_call events with `meta: true` for search_tools, add_finding, read_evidence, wait_for_reload, "
                   "settle_callsite, propose_runtime_plan, stage_input_file, delegate and review_leads; the run "
                   "view counts that set without delegate, and no other meta event",
    "related_to": 'finding `related_to`: "F-…" or null',
    "observation": 'finding `kind: "observation"` for a lead admitted with no evidence and no CWE',
    "resume": "no new event: a resumed delegation is role_start's (or the transcript role item's) `resume: true`; "
              "its block's count is its tool_call events live and `tool_calls` at role_end or after a reload",
}

PAYLOAD = '"><img src=x onerror=alert(1)><script>alert(2)</script>'


def _fn(name: str) -> str:
    key = f"\nfunction {name}(" if f"\nfunction {name}(" in APP else f"\nasync function {name}("
    i = APP.index(key) + 1
    return APP[i:APP.index("\n}\n", i) + 3]


def _decl(start: str) -> str:
    i = APP.index(start)
    line = APP[i:APP.index("\n", i)]
    if line.rstrip().endswith("{"):
        return APP[i:APP.index("\n};\n", i) + 4]
    return APP[i:APP.index(";\n", i) + 2]


_BASE = "\n".join([
    _decl("const ESC_MAP"), _decl("const esc ="), _fn("icon"), _fn("visibleText"), _fn("capText"),
    _decl("const RUN_ROLE_NAME"), _fn("runLabel"), _fn("localizeFindingText"),
    _fn("findingClass"), _fn("findingKey"), _fn("findingIndexByRef"),
    _fn("isObservation"), _fn("roleRefText"), _fn("disputeByText"), _fn("statusByRole"), _fn("disputeShown"),
    _fn("disputeLineText"), _fn("disputeAsksText"), _fn("roleDisputeReason"), _fn("disputeTextRows"),
    _decl("const ENRICH_LABEL"), _fn("disputeTextHtml"), _fn("roleDisputeLineHtml"), _fn("otherDisputesHtml"),
    _fn("findingIdText"), _fn("relatedFinding"), _fn("findingSubHtml"), _fn("relatedToHtml"),
    _decl("const OBSERVATION_NOTE"),
    _fn("disputeChanges"), _fn("disputeReason"), _decl("const DECISION_WORD"), _fn("decisionWord"),
    _fn("reviewWhen"), _fn("reviewBlockHtml"),
    _fn("planIdText"), _fn("planTagHtml"),
    _decl("const TL_CONTROL"), _fn("fmtTime"), _fn("renderToollog"),
    _fn("tlCallCount"),
    "let _rv = {idx:-1, done:null};",
    "const findingsData = []; const findingKeyIdx = new Map(); let toollogData = [];",
    "const els = {toollogList: {innerHTML: ''}, tlKind: {value: 'all'}};",
    "function $(sel){ return els[sel.slice(1)] || null; }",
])


def _node(code: str) -> dict:
    res = subprocess.run([NODE, "-e", _BASE + "\nconst out = {};\n" + code + "\nprocess.stdout.write(JSON.stringify(out));"],
                         capture_output=True, text=True, timeout=30, env={"TZ": "UTC", "PATH": "/usr/bin:/bin:/usr/local/bin"})
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


def _js(v) -> str:
    return json.dumps(v)


def _clean(html: str) -> None:
    """Escaped once: no live markup from the payload, and no raw bidi control."""
    assert "<img" not in html and "<script>" not in html
    assert "‮" not in html and "⁦" not in html


# ============================================================================ 1. dispute line
@needs_node
def test_the_list_row_names_the_disputing_role_and_quotes_its_reason_as_the_models():
    out = _node(f"""
out.sub = findingSubHtml({{title: "t", model_dispute: {{by_role: "validator", reason: "The bound check at 0x401a2c \\u202edrops\\u202c the length. " + {_js(PAYLOAD)}, status: "REJECTED", from_status: "PROBABLE"}}}});
out.none = findingSubHtml({{title: "t", model_dispute: {{by_role: "validator", reason: "no reason given"}}}});
out.legacy = findingSubHtml({{title: "t", model_dispute: {{reason: "old dispute", status: "REJECTED"}}}});
out.odd = findingSubHtml({{title: "t", model_dispute: {{by_role: "Validator <b>x</b>", reason: "r"}}}});
out.long = disputeLineText({{by_role: "static", reason: "x".repeat(400)}}, 140);
""")
    sub = out["sub"]
    _clean(sub)
    assert '<span class="f-who">AI model</span>Disputed by the validator role: “The bound check at 0x401a2c ⟨U+202E⟩drops' in sub
    assert "&lt;img src=x onerror=alert(1)&gt;" in sub
    # The whole line, framed as the model's, is in the title for the cut-off row.
    assert "(written by the AI model, not verified)" in sub
    assert "Disputed by the validator role: no reason given" in out["none"]
    assert out["legacy"] == "", "a dispute from before batch 31 keeps today's chip only"
    assert "a role named “Validator &lt;b&gt;x&lt;/b&gt;”" in out["odd"] and "<b>" not in out["odd"]
    assert out["long"].startswith("Disputed by the static role: “") and out["long"].endswith("…”")
    assert len(out["long"]) < 200


@needs_node
def test_the_case_file_states_the_dispute_and_keeps_the_authors_verdict():
    out = _node(f"""
const f = {{title: "Stack overflow", model_dispute: {{by_role: "validator", reason: "Length is checked at 0x401a20 " + {_js(PAYLOAD)},
  status: "REJECTED", from_status: "PROBABLE", severity: "LOW", from_severity: "HIGH", evidence_refs: ["E-0004"]}}}};
out.role = reviewBlockHtml(f, 0);
out.nochange = reviewBlockHtml({{title: "x", model_dispute: {{by_role: "static", reason: "Competing reading", evidence_refs: []}}}}, 0);
out.legacy = reviewBlockHtml({{title: "x", model_dispute: {{reason: "the flag is set", status: "REJECTED", from_status: "PROBABLE"}}}}, 0);
""")
    role = out["role"]
    _clean(role)
    assert ('<strong class="cf-dispute-by">Disputed by the validator role:</strong> “Length is checked at 0x401a20 '
            '&quot;&gt;&lt;img src=x onerror=alert(1)&gt;') in role
    assert "(written by the AI model, not verified)." in role
    assert "It proposes REJECTED; severity HIGH → LOW; not applied." in role
    assert '<span class="mono">E-0004</span>' in role
    assert "The author's text, severity and confidence stay until the lead or you decide." in role
    assert 'data-rv="apply_dispute"' in role and 'data-rv="dismiss_dispute"' in role
    assert "It proposes no status or severity change." in out["nochange"]
    assert "The AI model proposes" in out["legacy"] and "Disputed by" not in out["legacy"]


# ============================================================================ 2. related finding
@needs_node
def test_related_to_links_to_the_case_file_of_that_finding():
    out = _node(f"""
findingsData.push({{id: "F-0a1b2c3d4e5f", title: "Heap overflow in parse_record " + {_js(PAYLOAD)}}},
                  {{id: "F-ffffffffffff", title: "Competing: integer overflow", related_to: "F-0a1b2c3d4e5f"}});
out.link = relatedToHtml(findingsData[1]);
out.unknown = relatedToHtml({{title: "x", related_to: "F-123456789abc"}});
out.hostile = relatedToHtml({{title: "x", related_to: {_js(PAYLOAD)}}});
out.none = relatedToHtml({{title: "x", related_to: null}});
out.sub = findingSubHtml(findingsData[1]);
""")
    link = out["link"]
    _clean(link)
    assert ('Related to <button class="btn-link mono cf-relto-link" type="button" data-open-finding="0" '
            'title="Open the case file: Heap overflow in parse_record &quot;&gt;&lt;img') in link
    assert ">F-0a1b2c3d4e5f</button>" in link
    assert "A competing hypothesis: recorded as a finding of its own because its CWE or location differs." in link
    assert "<button" not in out["unknown"] and '<span class="mono">F-123456789abc</span>' in out["unknown"]
    assert "(no finding with this id in this project)" in out["unknown"]
    _clean(out["hostile"])
    assert out["none"] == ""
    # The list row is a button: the related finding is text there, never a nested control.
    assert "<button" not in out["sub"] and 'Related to <span class="mono">F-0a1b2c3d4e5f</span>' in out["sub"]
    _clean(out["sub"])


# ============================================================================ 3. observations
@needs_node
def test_an_observation_has_its_own_class_and_no_other_finding_becomes_one():
    out = _node("""
out.cls = [findingClass({kind: "observation", severity: "HIGH", status: "PROBABLE"}),
           findingClass({severity: "HIGH", status: "PROBABLE"}),
           findingClass({severity: "HIGH", status: "observation"}),
           findingClass({kind: "finding", severity: "HIGH", status: "PROBABLE"})];
""")
    assert out["cls"] == ["observation", "vulnerability", "informational", "vulnerability"]


def test_observations_are_listed_apart_and_left_out_of_every_count():
    render = _fn("renderFindings")
    assert "const nObs=counts.observation||0, nReal=findingsData.length-nObs;" in render
    assert 'setCount("#fcount", counts.vulnerability||0);' in render
    assert ".filter(x=>!isObservation(x.f) && findingMatchesFilter(x.f))" in render
    assert "+ rest + obs;" in render
    assert "!isObservation(x.f) && findingClass(x.f)!==\"vulnerability\"" in _fn("otherFindingsHtml")
    obs = _fn("observationsHtml")
    assert "not findings: no evidence record and no CWE; not counted in any total" in obs
    assert 'data-fgroup="observations"' in obs
    assert '"obs"' in _fn("findingRowHtml")
    # needsDecision: an observation is not a verdict to sign (its class is neither).
    assert 'return cls==="vulnerability" || cls==="rejected";' in _fn("needsDecision")


# ============================================================================ 4. delegation row after a resume
@needs_node
def test_the_paused_delegation_counts_the_calls_made_after_its_resume_live():
    out = _run_spa(r"""
      handle({kind:"role_start", role:"dynamic", task:"Break on CreateFileA", call_id:"c1", ts:10});
      for(let i=0;i<2;i++) handle({kind:"tool_call", tool:"x64dbg__BreakAtApiAndInspect", args:{}, role:"dynamic", ts:11});
      handle({kind:"tool_call", tool:"read_evidence", meta:true, args:{}, role:"dynamic", ts:12});
      handle({kind:"role_end", role:"dynamic", call_id:"c1", paused:true, tool_calls:2, ts:13});
      out.paused = blocks();
      handle({kind:"role_start", role:"dynamic", task:"continue", call_id:"c2", resume:true, ts:20});
      for(let i=0;i<3;i++) handle({kind:"tool_call", tool:"x64dbg__ExecCommand", args:{}, role:"dynamic", ts:21});
      handle({kind:"tool_call", tool:"add_finding", meta:true, args:{}, role:"dynamic", ts:22});
      handle({kind:"tool_result", tool:"add_finding", meta:true, text:"Recorded", is_error:false, role:"dynamic", ts:22});
      handle({kind:"tool_call", tool:"search_tools", meta:true, args:{}, role:"dynamic", ts:22});
      handle({kind:"tool_result", tool:"search_tools", meta:true, text:"3 tools", is_error:false, role:"dynamic", ts:22});
      // Meta events outside the meta set are not ReTrace meta-tool calls: never counted.
      for(const t of ["findings_review", "attack_surface", "record_dataflow", "project_status"]){
        handle({kind:"tool_call", tool:t, args:{}, gated:false, meta:true, role:"dynamic", ts:22});
        handle({kind:"tool_result", tool:t, text:"x", is_error:false, meta:true, role:"dynamic", ts:22});
      }
      out.live = blocks();
      handle({kind:"role_end", role:"dynamic", call_id:"c2", resume:true, tool_calls:4, ts:30});
      out.done = blocks();
      out.link = stream.children.filter(e=>e.has("run-block")).map(e=>e.dataset.resumes || "");
      out.result = stream.children.filter(e=>e.has("run-block")).map(e=>e.querySelector(".run-summary").textContent);
    """)
    (p,) = out["paused"]
    assert p["meta"] == " · paused · 2 tool calls · 1 meta-tool call"
    first, second = out["live"]
    assert first["meta"] == " · paused, then resumed · 2 tool calls · 1 meta-tool call · +3 tool calls after resume"
    assert second["meta"] == " · running · resumed · 3 tool calls · 2 meta-tool calls"
    first, second = out["done"]
    # role_end's report count replaces the live one, on both rows.
    assert first["meta"].endswith("+4 tool calls after resume")
    assert second["meta"] == " · finished · resumed · 4 tool calls · 2 meta-tool calls"
    assert out["link"] == ["", "c1"]
    assert out["result"][0] == ("Paused for the operator; the delegation went on in the resumed run below, "
                                "which holds its result.")


@needs_node
def test_a_chain_of_resumes_adds_up_and_a_closed_or_other_roles_block_is_never_resumed():
    out = _run_spa(r"""
      runRestore({t:"role", role:"dynamic", status:"paused", call_id:"c1", tool_calls:5, resume:false});
      runRestore({t:"role", role:"static", status:"paused", call_id:"c2", tool_calls:1, resume:false});
      runRestore({t:"role", role:"dynamic", status:"paused", call_id:"c3", tool_calls:2, resume:true});
      runRestore({t:"role", role:"dynamic", status:"finished", call_id:"c4", tool_calls:7, resume:true, summary:"Done."});
      out.chain = blocks().map(b=>b.meta);
      reset();
      runRestore({t:"role", role:"dynamic", status:"paused", call_id:"c5", tool_calls:3, closed:"operator_wrap_up"});
      runRestore({t:"role", role:"dynamic", status:"finished", call_id:"c6", tool_calls:1, resume:true});
      out.closed = blocks().map(b=>b.meta);
      reset();
      // A resumed block opened late (after a reconnect): its count is not known.
      runRestore({t:"role", role:"recon", status:"paused", call_id:"c7", tool_calls:2});
      runRestore({t:"role", role:"recon", status:"running", call_id:"c8", resume:true});
      out.late = blocks().map(b=>b.meta);
    """)
    c1, c2, c3, c4 = out["chain"]
    assert c1 == " · paused, then resumed · 5 tool calls · +9 tool calls after resume"
    assert c2 == " · paused · 1 tool call", "another role's pause is not this delegation"
    assert c3 == " · paused, then resumed · resumed · 2 tool calls", "the count is the first row's"
    assert c4 == " · finished · resumed · 7 tool calls"
    assert out["closed"][0] == " · paused, then closed by you · 3 tool calls"
    assert "after resume" not in out["closed"][0]
    assert out["late"][0] == " · paused, then resumed · 2 tool calls · at least +0 tool calls after resume"


def test_the_resume_count_needs_no_new_event():
    handle = _fn("handle")
    assert 'if(e.tool==="delegate") runDelegateCall(e); else runCountMeta(e);' in handle
    for name in ("runStart", "runEnd", "runRestore"):
        assert "runLinkResume(run);" in _fn(name), name
    assert "if(run.prev) runPaint(runChainRoot(run));" in _fn("runPaint")
    assert 'run.next && run.status==="paused" ? "paused, then resumed"' in _fn("runPaint")


# ============================================================================ 5. the timeline
LOG = [
    {"ts": 1797512400, "tool": "ghidra__decompile_function", "args": {"name": "FUN_00415f18"}, "result_preview": "int f()",
     "is_error": False, "approved": None, "role": "static"},
    {"ts": 1797512401, "kind": "meta", "tool": "add_finding", "role": "static", "step": 14,
     "summary": "Recorded F-0a1b2c3d4e5f ‮HIGH‬ " + PAYLOAD},
    {"ts": 1797512402, "kind": "control", "event": "pause", "role": "dynamic",
     "detail": "reload: Load the run copy in x64dbg " + PAYLOAD},
    {"ts": 1797512403, "kind": "control", "event": "operator_message", "detail": "412 characters, resumed"},
    {"ts": 1797512404, "kind": "control", "event": "resume", "role": "dynamic", "detail": "resumed by the operator"},
    {"ts": 1797512405, "kind": "control", "event": "escalation", "role": "dynamic", "detail": "asked 3 times"},
    {"ts": 1797512406, "kind": "control", "event": "stop", "detail": ""},
    {"ts": 1797512407, "kind": "control", "event": "wrap_up", "detail": {"source": "model"}},
    {"ts": 1797512408, "kind": "control", "event": "reboot" + PAYLOAD, "detail": "x"},
    {"ts": 1797512409, "kind": "meta", "tool": "search_tools", "role": "", "step": 2, "summary": "3 tools found"},
    {"ts": 1797512410, "kind": "runtime_plan", "plan_id": "P-1a2b3c4d", "summary": "Runtime plan P-1a2b3c4d for F-0001: approved"},
]


@needs_node
def test_meta_and_control_rows_are_one_compact_line_each_and_escaped():
    out = _node(f"""
toollogData = {_js(LOG)};
renderToollog("");
out.all = els.toollogList.innerHTML;
out.count = tlCallCount(toollogData);
""")
    html = out["all"]
    _clean(html)
    assert out["count"] == 1, "the rail counts MCP tool calls only"
    rows = re.findall(r'<div class="tl-row[^"]*"', html)
    assert len(rows) == len(LOG)
    assert html.count("tl-compact") == len(LOG) - 1
    meta = html[html.index('class="tl-row tl-compact tl-meta"'):]
    meta = meta[:meta.index("</div>")]
    assert '<span class="tl-n">#2</span>' in meta and ">meta</span>" in meta
    assert '<span class="tl-tool">add_finding</span>' in meta and ">static</span>" in meta
    assert '<span class="tl-step">step 14</span>' in meta
    assert "Recorded F-0a1b2c3d4e5f ⟨U+202E⟩HIGH⟨U+202C⟩ &quot;&gt;&lt;img" in meta
    for cls, label in (("pause", "Paused"), ("operator_message", "Operator message"), ("resume", "Resumed"),
                       ("escalation", "Pause escalated"), ("stop", "Stopped by the operator"),
                       ("wrap_up", "Stop and summarise")):
        assert f'tl-ctl tl-ctl-{cls}"' in html and f'<span class="tl-event">{label}</span>' in html, cls
    assert "tl-ctl-other" in html and "reboot&quot;&gt;&lt;img" in html
    assert "{&quot;source&quot;:&quot;model&quot;}" in html, "an object detail is shown as compact JSON"
    # A single agent's meta row names no role.
    single = html[html.index('<span class="tl-tool">search_tools</span>'):]
    assert single.index("tl-step") < single.index("</div>") and 'class="tl-role"' not in single[:single.index("</div>")]
    assert 'class="plan-tag"' in html and '<span class="tl-kind">plan</span>' in html
    # The tool call keeps its card, now with the role that ran it.
    assert '<span class="tl-tool">ghidra__decompile_function</span><span class="tl-role"' in html
    assert '<div class="tl-args">' in html and '<pre class="tl-out">int f()</pre>' in html


@needs_node
def test_the_kind_filter_keeps_each_rows_place_in_the_log():
    out = _node(f"""
toollogData = {_js(LOG)};
els.tlKind.value = "control"; renderToollog(""); out.control = els.toollogList.innerHTML;
els.tlKind.value = "meta"; renderToollog("search"); out.meta = els.toollogList.innerHTML;
els.tlKind.value = "tool"; renderToollog(""); out.tool = els.toollogList.innerHTML;
els.tlKind.value = "all"; renderToollog("no such text"); out.none = els.toollogList.innerHTML;
toollogData = []; renderToollog(""); out.empty = els.toollogList.innerHTML;
""")
    assert out["control"].count("tl-ctl ") == 7 and "tl-meta" not in out["control"]
    assert '<span class="tl-n">#3</span>' in out["control"]
    assert out["meta"].count("tl-meta") == 1 and '<span class="tl-n">#10</span>' in out["meta"]
    assert out["tool"].count('class="tl-row') == 1 and '<span class="tl-n">#1</span>' in out["tool"]
    assert "No row matches." in out["none"]
    assert "No calls recorded." in out["empty"]


def test_the_timeline_filter_is_labelled_and_the_count_is_calls_only():
    assert '<select id="tlKind" class="tm-select" aria-label="Rows to show">' in HTML
    assert 'id="tlSearch" class="field-in" placeholder="filter by tool, arguments, result..." aria-label="Filter the tool log"' in HTML
    for value, label in (("all", "All rows"), ("tool", "MCP tool calls"), ("meta", "ReTrace tools (meta)"),
                         ("control", "Operator and control")):
        assert f'<option value="{value}"' in HTML and f">{label}</option>" in HTML
    assert "setTcount(tlCallCount(toollogData));" in _fn("loadToollog")


# ============================================================================ 6. CSP, tokens, English
def test_nothing_inline_and_every_model_string_made_visible():
    for name in ("findingSubHtml", "relatedToHtml", "observationsHtml", "renderToollog", "runLinkResume",
                 "runAfterResume", "runCountMeta", "disputeLineText", "disputeByText", "reviewBlockHtml",
                 "disputeTextHtml", "disputeTextRows", "otherDisputesHtml", "roleDisputeLineHtml", "disputeAsksText"):
        body = _fn(name)
        assert "style=" not in body and not re.search(r"\son[a-z]+=", body), name
        assert "typeof " not in body or name == "renderToollog", name
    assert "visibleText(String(d.reason" in _fn("disputeLineText")
    assert "visibleText(String(d.reason" in _fn("disputeShown")
    assert "capText(visibleText(r), 40)" in _fn("roleRefText") and "roleRefText(d.by_role)" in _fn("disputeByText")
    assert "visibleText(localizeFindingText(" in _fn("relatedToHtml")
    assert "esc(disputeReason(f, d))" in _fn("reviewBlockHtml")
    assert "const d=disputeShown(f.model_dispute);" in _fn("reviewBlockHtml")


def test_the_batch_31_styles_use_the_batch_31_tokens_and_both_themes_inherit_them():
    tokens = CSS[CSS.index("/* ── disputes, observations and the timeline (batch 31)"):CSS.index("/* ── chrome metrics")]
    for t in ("--dispute:var(--gate)", "--obs-fg:var(--muted)", "--obs-edge:var(--line-strong)",
              "--tl-pause:var(--gate)", "--tl-resume:var(--ok)", "--tl-stop:var(--deny)", "--tl-op:var(--sev-low)"):
        assert t in tokens, t
    block = CSS[CSS.index("Batch 31: disputes between roles"):]
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(", block), "aliases only, no literal colour"
    assert "!important" not in block
    for sel in (".finding .f-sub{", ".f-dispute{", ".f-who{", ".finding.obs{", ":is(.sev,.cf-sev).sev-obs{",
                ".f-group-obs{", ".cf-relto{", ".tl-row.tl-compact{", ".tl-kind{", ".tl-sum{"):
        assert sel in block, sel
    # The row keeps its single-line layout on narrow screens too.
    assert "@media (max-width:1100px){ .finding .f-sub{grid-column:2;grid-row:3;margin-top:0} }" in block


# ============================================================================ 7. fix round (fix31u)
@needs_node
def test_the_case_file_shows_what_the_disputing_role_wrote_framed_as_the_models():
    out = _node(f"""
const base = {{by_role: "validator", reason: "Bounded", status: "REJECTED", from_status: "PROBABLE", evidence_refs: ["E-0002"]}};
out.hostile = reviewBlockHtml({{title: "t", model_dispute: {{...base, text: {{description: "The copy is bounded \\u202eby\\u202c 0x40. " + {_js(PAYLOAD)}}}}}}}, 0);
out.obj = reviewBlockHtml({{title: "t", model_dispute: {{...base, text: {{description: "Bounded at 0x00415f40.", impact: "None.", evidence_refs: ["E-1"]}}}}}}, 0);
out.noreason = reviewBlockHtml({{title: "t", model_dispute: {{by_role: "static", reason: "no reason given", text: {{description: "It is a different CWE."}}}}}}, 0);
out.legacy = reviewBlockHtml({{title: "t", model_dispute: {{reason: "r", status: "REJECTED", from_status: "PROBABLE", text: {{impact: "old prose"}}}}}}, 0);
out.empty = disputeTextHtml({{by_role: "static", text: {{description: "  "}}}}, false);
out.none = disputeTextHtml({{by_role: "static"}}, false);
""")
    s = out["hostile"]
    _clean(s)
    assert ('<div class="cf-dispute-wrote"><div class="cf-dispute-text-h">What the validator role wrote '
            '<span class="cf-who">Written by the AI model, not verified.</span></div>') in s
    assert 'class="cf-dispute-text" tabindex="0" aria-label="What the validator role wrote"' in s
    assert "The copy is bounded ⟨U+202E⟩by⟨U+202C⟩ 0x40. &quot;&gt;&lt;img" in s
    assert "It proposes REJECTED; not applied." in s
    o = out["obj"]
    assert '<h4 class="cf-h4">Technical analysis</h4><p>Bounded at 0x00415f40.</p>' in o
    assert '<h4 class="cf-h4">Impact</h4><p>None.</p>' in o and "E-1" not in o.split("cf-dispute-text")[1]
    assert "Disputed by the static role:</strong> none given as a separate reason; what it wrote is below." in out["noreason"]
    assert "What the AI model wrote" in out["legacy"] and "The AI model proposes" in out["legacy"]
    assert out["empty"] == "" and out["none"] == ""


@needs_node
def test_other_disputes_are_listed_and_the_row_counts_them():
    out = _node(f"""
const others = [{{by_role: "dynamic", reason: "Runtime shows the check " + {_js(PAYLOAD)}, status: "CONFIRMED", text: {{description: "At 0x00415f40 the length is 0x200."}}}},
                {{by_role: "recon", reason: "Unreachable from input", severity: "LOW", from_severity: "HIGH"}}];
const f = {{title: "t", model_dispute: {{by_role: "validator", reason: "Bounded", status: "REJECTED"}}, other_disputes: others}};
out.block = reviewBlockHtml(f, 0);
out.sub = findingSubHtml(f);
out.one = findingSubHtml({{title: "t", model_dispute: {{by_role: "validator", reason: "r"}}, other_disputes: [others[1]]}});
out.none = findingSubHtml({{title: "t", model_dispute: {{by_role: "validator", reason: "r"}}, other_disputes: []}});
out.alone = findingSubHtml({{title: "t", other_disputes: [others[1]]}});
""")
    b = out["block"]
    _clean(b)
    assert '<span class="cf-review-k">Other disputes (2)</span>' in b
    assert "Disputed by the dynamic role:</strong> “Runtime shows the check &quot;&gt;&lt;img" in b
    assert "It proposes CONFIRMED; not applied." in b
    assert ("Disputed by the recon role:</strong> “Unreachable from input” (written by the AI model, not verified). "
            "It proposes severity HIGH → LOW; not applied.") in b
    # Their prose folds; the pending one's does not.
    assert b.count('<details class="cf-dispute-more">') == 1 and "What the dynamic role wrote" in b
    assert "Apply and Dismiss act on the pending dispute above only." in b
    assert b.count('data-rv="apply_dispute"') == 1
    assert '<span class="f-more-disputes">+2 more disputes</span></span>' in out["sub"]
    assert "+1 more dispute<" in out["one"]
    assert "more dispute" not in out["none"]
    assert out["alone"] == '<div class="f-sub"><span class="f-dispute-line"><span class="f-more-disputes">+1 more dispute</span></span></div>'


def test_status_by_shows_on_the_row_and_in_the_case_file():
    card = _fn("findingCardHTML")
    assert 'class="f-statusby"' in card and "confirmed by ${esc(" in card
    assert "Confirmed by ${roleRefText(statusByRole(f))}: it raised the status with new evidence" in card
    case = APP[APP.index("async function openFinding("):APP.index("const loadingView=")]
    assert ('<p class="cf-statusby"><strong>Confirmed by ${esc(roleRefText(statusByRole(f)))}</strong>: '
            'it raised the status with new evidence.</p>') in case
    out = _node("""
out.r = [statusByRole({status_by: "llm:validator"}), statusByRole({status_by: "human"}), statusByRole({}),
         roleRefText(statusByRole({status_by: "llm:Bad <b>"}))];
""")
    assert out["r"] == ["validator", "", "", "a role named “Bad <b>”"], "esc is applied where it is shown"


def test_the_meta_count_is_the_meta_set_and_nothing_else():
    decl = _decl("const RUN_META_TOOLS")
    for t in ("search_tools", "add_finding", "read_evidence", "wait_for_reload", "settle_callsite",
              "propose_runtime_plan", "stage_input_file", "review_leads"):
        assert f'"{t}"' in decl, t
    for t in ("delegate", "findings_review", "attack_surface", "record_dataflow", "project_status"):
        assert f'"{t}"' not in decl, t
    assert "!RUN_META_TOOLS.has(String(e.tool))" in _fn("runCountMeta")


@needs_node
def test_a_row_without_kind_is_a_call_and_an_unknown_kind_is_one_line():
    out = _node(f"""
toollogData = [{{tool: "x64dbg__GetMemoryMap", args: {{}}, ts: 1}}, {{kind: "meta", tool: "add_finding", role: "static", step: 1, summary: "s"}},
               {{kind: "audit" + {_js(PAYLOAD)}, summary: "a new row kind", role: "static", ts: 2}}, {{kind: "runtime_plan", plan_id: "P-1a2b3c4d", summary: "p"}}];
renderToollog(""); out.html = els.toollogList.innerHTML; out.n = tlCallCount(toollogData);
""")
    assert out["n"] == 1
    _clean(out["html"])
    assert 'class="tl-row tl-compact tl-other"' in out["html"] and "a new row kind" in out["html"]
    assert "!e.kind" in _fn("tlCallCount") and "TL_NOT_CALL" not in APP
