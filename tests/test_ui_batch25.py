"""Batch 25 SPA: plan-scoped runtime approval (ADR 0008 with the owner decisions of 2026-12-16).

What has to hold:
- One card per plan, from `status` with `code="awaiting_plan"`. It shows the lead (a link to its
  case file), the hypothesis framed as the model's unverified text, the file and its SHA-256, or,
  when `image_verified` is false, the host's `image_note` ("file matched by name only, hash not
  verified") instead of a hash; every breakpoint, read (expression and max_bytes) and tool; the
  host's `reads_note`; the run budget; and, only for a plan that runs the target unisolated
  (`runs_target` and `unisolated_reason`), "Runs the target" and the unisolated warning, once.
- Approve, deny, approve with a note. Narrowing: uncheck breakpoints, reads or tools, lower
  max_runs. Nothing can widen the plan: a drop names only what the plan holds, the budget select
  only offers lower values and refuses anything else. The body is the contract's, with `narrow`
  only when something was narrowed. A 422 lists the server's messages on the card; a 404 closes it.
- The active-plan strip: plan id, runs used out of the budget (from `plan_active`), a live
  countdown (a timer with a function, no inline code), Revoke that asks first; `plan_ended` in
  plain words; restored on reload from GET /api/projects/{pid}/plans.
- Calls made under a plan carry a "plan P-…" tag in the run view and the Tool log. A per-call card
  raised while a plan is active says it is outside the plan.
- Everything a model or the server wrote is escaped; inputs are labelled; nothing inline (CSP);
  English only.

The JavaScript runs in node against stubbed SSE events and fetch answers shaped like what the
server sends (`runtime_plan.view`, `runtime_plan.listing`, the `status` events of agent.py,
runtime_plan.py and server.py).
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "reforge" / "web"
APP = (WEB / "app.js").read_text(encoding="utf-8")
CSS = (WEB / "styles.css").read_text(encoding="utf-8")
HTML = (WEB / "index.html").read_text(encoding="utf-8")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")

#: Markup a model, a planted string in the target or the server can put in any field.
PAYLOAD = '"><img src=x onerror=alert(1)><script>alert(2)</script>'


def _block(start: str) -> str:
    i = APP.index(start)
    if start.startswith(("function", "async function", "class")):
        return APP[i:APP.index("\n}\n", i) + 3]
    return APP[i:APP.index(";\n", i) + 2]


def _fn(name: str) -> str:
    key = f"\nfunction {name}(" if f"\nfunction {name}(" in APP else f"\nasync function {name}("
    i = APP.index(key) + 1
    return APP[i:APP.index("\n}\n", i) + 3]


#: The whole runtime-plan section, without its DOM wiring at the end (it needs a real page).
_PLAN = APP[APP.index("/* ---------- runtime plans (ADR 0008"):APP.index("/* Runtime plan wiring:")]

_BASE = "\n".join(_block(s) for s in (
    "const ESC_MAP", "const esc =", "function icon(", "class ApiError", "async function api(",
    "function apiAnnounces(", "function apiStatusLine(", "function apiErrorText(",
    "function visibleText(", "function capText(", "const DECISION_SIGN_IN",
)) + "\n" + _PLAN

_HARNESS = r"""
const apiProblem = (e) => e;
let sessionId = "P1";
const findingsData = [{id: "F-0007", title: "Stack overflow in parse_header"}];
let routes = {}, sent = [], announced = [], intervals = [], cleared = [], signals = 0;
async function fetch(path, init){
  const method = ((init && init.method) || "GET").toUpperCase();
  sent.push({method, path, body: init && init.body ? JSON.parse(init.body) : null});
  const a = routes[method + " " + path] || {status: 404, body: {error: {code: "not_found", message: "Not Found"}}};
  const body = typeof a.body === "string" ? a.body : JSON.stringify(a.body);
  return {ok: a.status >= 200 && a.status < 300, status: a.status, statusText: a.statusText || "",
          text: async () => body};
}
class Headers { constructor(){ this.h = {}; } has(k){ return k in this.h; } set(k, v){ this.h[k] = v; } }
function fakeEl(tag){
  return {tag, dataset: {}, attrs: {}, children: [], innerHTML: "", className: "", hidden: false,
    textContent: "", listeners: {},
    setAttribute(k, v){ this.attrs[k] = String(v); }, removeAttribute(k){ delete this.attrs[k]; },
    addEventListener(t, f){ (this.listeners[t] = this.listeners[t] || []).push(f); },
    appendChild(c){ this.children.push(c); return c; },
    querySelector(){ return fakeEl("q"); }, querySelectorAll(){ return []; },
    focus(){ document.activeElement = this; }, contains(){ return false; }, remove(){},
    scrollIntoView(){}};
}
// The page the section lives in (app.js): the chat stream, the strip, the decision signals.
const stream = fakeEl("stream");
stream.querySelector = () => null;
const els = {planStrip: fakeEl("section"), planLive: fakeEl("div")};
els.planStrip.hidden = true;
els.planStrip.querySelector = () => null;
const document = {activeElement: null, createElement: (t) => fakeEl(t)};
function $(sel){ return sel.startsWith("#") ? (els[sel.slice(1)] || null) : null; }
function announceDecision(key, text){ announced.push(text); }
function renderDecisionSignals(){ signals++; }
function clearEmpty(){} function endAssistant(){} function scrollDown(){}
function runSinkFor(){ return stream; }
function closeModal(){} function switchTab(){} function openFindingRef(){}
function setInterval(fn, ms){ intervals.push({fn: typeof fn, ms}); return intervals.length; }
function clearInterval(h){ cleared.push(h); }
function setTimeout(fn, ms){ return 0; }       // a scheduled refresh is not run in these tests
function clearTimeout(){}

const NOW = Date.parse("2026-12-16T10:00:00Z");
const UNISOLATED = "the target will run unisolated on this machine (no VM), with your privileges; running the target always asks, in every safety mode";
const NAME_ONLY = "file matched by name only, hash not verified";
const READS_NOTE = "ReadCallArguments and ReadStringSmart read the call's arguments and the strings they point to, beyond the reads listed here.";
// runtime_plan.view(plan): the plan's fields, image_note only when not verified, runs_target,
// unisolated_reason only for a plan that runs the target unisolated, reads_note.
function plan(over){
  const p = Object.assign({
    plan_id: "P-1a2b3c4d", finding_id: "F-0007",
    hypothesis: "The length field is copied into a 256-byte stack buffer without a check.",
    target_sha256: "ab".repeat(32), image_verified: true, image_name: "sample.exe",
    breakpoints: ["0x401000", "kernel32!CreateFileW", "0x402a10"],
    reads: [{expr: "[rsp+0x20]", max_bytes: 256}, {expr: "rcx", max_bytes: 64}],
    tools: ["BreakAtApiAndInspect", "ReadCallArguments", "MemoryRead", "DebugRun"],
    max_runs: 3, runs_used: 0, created_at: new Date(NOW).toISOString(),
    expires_at: new Date(NOW + 15*60*1000).toISOString(),
    state: "proposed", end_reason: null, decision: null, plan_sha256: "cd".repeat(32), calls: [],
    runs_target: true, unisolated_reason: UNISOLATED, reads_note: READS_NOTE,
  }, over || {});
  if(!p.image_verified && !("image_note" in (over || {}))) p.image_note = NAME_ONLY;
  if(p.state === "active" && !("expires_in_s" in (over || {}))) p.expires_in_s = 900;
  return p;
}
// agent.py: the awaiting_plan event (the card's wait is `expires_in_s`, the plan is view(plan)).
function awaiting(over){ return {kind: "status", code: "awaiting_plan", plan: plan(over), busy: true,
  expires_in_s: 300, text: "Awaiting approval: runtime plan " + ((over && over.plan_id) || "P-1a2b3c4d"),
  consequence: "Runs the target process under the debugger.", risk_level: "HIGH",
  provenance: {proposed_by: "model", provider: "local", model: "qwen3:8b"}, ts: NOW/1000}; }
// runtime_plan.listing(session)
function listing(rows, active){ return {plans: rows, active: active || null, max_runs_cap: 5, plan_minutes: 15,
  plan_tools: ["BreakAtApiAndInspect", "BreakAndInspect", "ReadCallArguments", "ReadStringSmart",
               "MemoryRead", "DebugRun", "WaitForBreak", "GetCallStack"]}; }
const card = () => stream.children[stream.children.length - 1];
const cardHtml = () => card().innerHTML + card().children.map(c => c.innerHTML).join("");
const out = {};
"""


def _run(code: str):
    res = subprocess.run([NODE, "-e", _BASE + _HARNESS + code], capture_output=True, text=True,
                         timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


def _node(script: str):
    return _run(script + "\nprocess.stdout.write(JSON.stringify(out));")


def _async(script: str):
    return _run("(async () => {\n" + script + "\n})().then(() => process.stdout.write(JSON.stringify(out)))"
                ".catch(e => { console.error((e && e.stack) || e); process.exit(1); });")


# =========================================================================== the card
@needs_node
def test_the_card_shows_the_whole_plan_and_the_unisolated_warning_once():
    out = _node(r"""
planStatusEvent(awaiting());
out.html = cardHtml();
out.cls = card().className;
out.role = card().attrs.role;
out.label = card().attrs["aria-label"];
out.focus = document.activeElement && document.activeElement.tag;
out.pending = planPendingCount();
out.announced = announced;
// the same event again (a replay) draws nothing new
planStatusEvent(awaiting());
out.cards = stream.children.length;
""")
    html = out["html"]
    assert out["cls"] == "approval-card plan-card" and out["role"] == "alertdialog"
    assert out["label"] == "Runtime plan requires approval"
    assert "Runtime plan requires approval" in html and "P-1a2b3c4d" in html
    # the lead, linked to its case file, with the title the project holds
    assert 'data-plan-open="F-0007"' in html and "Stack overflow in parse_header" in html
    # the hypothesis, framed as the model's, unverified
    assert "<figcaption>Written by the AI model, not verified</figcaption>" in html
    assert "<blockquote>The length field is copied into a 256-byte stack buffer" in html
    # the file and its SHA-256, no name-only warning
    assert "sample.exe" in html and "ab" * 32 in html and "hash not verified" not in html
    # every breakpoint, read (expression and max_bytes) and tool, each a checked checkbox
    for b in ("0x401000", "kernel32!CreateFileW", "0x402a10", "[rsp+0x20]", "rcx",
              "BreakAtApiAndInspect", "ReadCallArguments", "MemoryRead", "DebugRun"):
        assert f'<span class="plan-v mono">{b}</span>' in html, b
    assert "≤ 256 bytes" in html and "≤ 64 bytes" in html
    assert html.count('class="plan-keep-in"') == 9 and html.count(" checked") == 9
    assert "Breakpoints (3)" in html and "Reads (2)" in html and "Tools (4)" in html
    # the run budget
    assert "Up to <strong class=\"mono\">3</strong> runs of the target" in html
    # UNISOLATED_REASON once
    assert html.count("unisolated on this machine") == 1
    # what stays per call
    assert "every write, patch, network or spawn call still asks with its own card" in html
    # actions: a labelled note, Deny (focused) and Approve
    assert '<span class="ap-note-label">Note to the AI model (optional)</span>' in html
    assert ">Deny</button>" in html and ">Approve plan</button>" in html
    assert out["focus"] == "q"                     # the bar's Deny (querySelector stub)
    assert out["pending"] == 1 and out["announced"] == ["Decision needed: runtime plan P-1a2b3c4d"]
    assert out["cards"] == 1


@needs_node
def test_an_unverified_image_shows_the_hosts_image_note_instead_of_a_hash():
    out = _node(r"""
planStatusEvent(awaiting({image_verified: false, target_sha256: null}));
out.html = cardHtml();
// verified: no warning, even if a note came along
stream.children.length = 0;
planStatusEvent(awaiting({plan_id: "P-00000002", image_note: "unused"}));
out.verified = cardHtml();
""")
    html = out["html"]
    assert "<strong>Warning: file matched by name only, hash not verified.</strong>" in html
    assert "plan-unverified" in html and 'role="note"' in html
    assert "<dt>SHA-256</dt>" not in html and "sample.exe" in html
    assert "unused" not in out["verified"] and "plan-unverified" not in out["verified"]
    # the warning is the server's text: the SPA keeps no copy of its own
    assert "file matched by name only" not in APP

@needs_node
def test_the_budget_select_only_goes_down():
    out = _node(r"""
const st = planCardState(awaiting());
out.options = [...planCardHtml(st).matchAll(/<option value="(\d+)"/g)].map(m => +m[1]);
out.up = planSetMaxRuns(st, 4);
out.big = planSetMaxRuns(st, 99);
out.zero = planSetMaxRuns(st, 0);
out.frac = planSetMaxRuns(st, 1.5);
out.text = planSetMaxRuns(st, "2; drop table");
out.after = st.max_runs;
out.down = planSetMaxRuns(st, 2);
out.now = st.max_runs;
out.narrow = planNarrow(st);
out.same = (planSetMaxRuns(st, 3), planNarrow(st));
""")
    assert out["options"] == [3, 2, 1]
    assert not any(out[k] for k in ("up", "big", "zero", "frac", "text"))
    assert out["after"] == 3
    assert out["down"] is True and out["now"] == 2 and out["narrow"] == {"max_runs": 2}
    assert out["same"] is None, "the proposed budget is not a narrowing"


@needs_node
def test_narrowing_bodies_drop_only_what_the_plan_holds():
    out = _node(r"""
const st = planCardState(awaiting());
out.plain = planDecisionBody(st, "approve");
planSetDrop(st, "breakpoints", 1, true);       // kernel32!CreateFileW
planSetDrop(st, "reads", 0, true);             // [rsp+0x20]
planSetDrop(st, "tools", 3, true);             // DebugRun
planSetMaxRuns(st, 1);
out.narrowed = planDecisionBody(st, "approve");
out.summary = planNarrowSummary(st);
// out of range, a negative, a name instead of an index, another kind: nothing changes
out.bad = [planSetDrop(st, "breakpoints", 9, true), planSetDrop(st, "reads", -1, true),
           planSetDrop(st, "tools", "MemoryWrite", true), planSetDrop(st, "args", 0, true)];
out.still = planDecisionBody(st, "approve");
// checked again: no longer dropped
planSetDrop(st, "reads", 0, false);
out.recheck = planDecisionBody(st, "approve").narrow;
""")
    assert out["plain"] == {"decision": "approve"}
    assert out["narrowed"] == {"decision": "approve", "narrow": {
        "drop_breakpoints": ["kernel32!CreateFileW"], "drop_reads": [0],
        "drop_tools": ["DebugRun"], "max_runs": 1}}
    assert out["summary"] == "Narrowed: 1 breakpoint, 1 read, 1 tool dropped; runs lowered from 3 to 1."
    assert out["bad"] == [False, False, False, False]
    assert out["still"] == out["narrowed"]
    assert out["recheck"] == {"drop_breakpoints": ["kernel32!CreateFileW"], "drop_tools": ["DebugRun"],
                              "max_runs": 1}


@needs_node
def test_nothing_on_the_card_can_widen_the_plan():
    """Whatever the operator does, every value the body names is in the proposed plan and the
    budget is never above it. The card has no input that adds a value."""
    out = _node(r"""
const st = planCardState(awaiting());
const p = st.plan;
const seen = [];
for(let trial = 0; trial < 300; trial++){
  const kinds = ["breakpoints", "reads", "tools", "args"];
  planSetDrop(st, kinds[trial % 4], (trial * 7) % 12 - 2, trial % 3 !== 0);
  planSetMaxRuns(st, (trial % 9) - 2);
  seen.push(planDecisionBody(st, "approve"));
}
out.widen = seen.filter(b => {
  const n = b.narrow; if(!n) return false;
  return (n.drop_breakpoints || []).some(x => !p.breakpoints.includes(x))
    || (n.drop_reads || []).some(i => !(Number.isInteger(i) && i >= 0 && i < p.reads.length))
    || (n.drop_tools || []).some(x => !p.tools.includes(x))
    || ("max_runs" in n && !(n.max_runs >= 1 && n.max_runs < p.max_runs))
    || Object.keys(n).some(k => !["drop_breakpoints", "drop_reads", "drop_tools", "max_runs"].includes(k));
}).length;
out.keys = [...new Set(seen.flatMap(b => Object.keys(b)))].sort();
const html = planCardHtml(st) + planActionsHtml(st);
out.inputs = [...html.matchAll(/<(input|select|textarea)\b[^>]*>/g)].map(m => m[0].match(/class="([^"]+)"/)[1]);
""")
    assert out["widen"] == 0
    assert out["keys"] == ["decision", "narrow"]
    assert sorted(set(out["inputs"])) == ["field-in ap-note-input plan-note", "field-in plan-max-runs", "plan-keep-in"]


@needs_node
def test_unchecking_every_tool_blocks_approve_and_says_deny_instead():
    out = _node(r"""
const st = planCardState(awaiting());
for(let i = 0; i < 4; i++) planSetDrop(st, "tools", i, true);
const dyn = planCardDyn(st);
out.disabled = dyn.approveDisabled; out.blocked = dyn.blockedText;
""")
    assert out["disabled"] is True
    assert out["blocked"] == "Every tool is unchecked, so the plan could run nothing: deny it instead."


# =========================================================================== deciding
@needs_node
def test_approve_posts_the_contract_body_and_starts_the_strip():
    out = _async(r"""
planStatusEvent(awaiting());
const st = plans.cards.get("P-1a2b3c4d");
planSetDrop(st, "breakpoints", 2, true);
planSetMaxRuns(st, 2);
const active = plan({state: "active", breakpoints: ["0x401000", "kernel32!CreateFileW"], max_runs: 2,
  decision: {by: "analyst", at: "2026-12-16T10:00:00Z", note_hmac: null, narrowed: {drop_breakpoints: ["0x402a10"], max_runs: 2}}});
routes["POST /api/projects/P1/plans/P-1a2b3c4d"] = {status: 200, body: {ok: true, plan: active}};
await decidePlan("P-1a2b3c4d", "approve");
out.sent = sent;
out.outcome = st.outcome; out.outcomeText = st.outcomeText;
out.active = plans.active && [plans.active.plan_id, plans.active.max_runs, plans.active.runs_used];
out.strip = els.planStrip.innerHTML; out.hidden = els.planStrip.hidden; out.state = els.planStrip.dataset.state;
out.timer = intervals;
out.live = els.planLive.textContent;
out.pending = planPendingCount();
// a second click sends nothing
await decidePlan("P-1a2b3c4d", "approve");
out.posts = sent.length;
""")
    assert out["sent"] == [{"method": "POST", "path": "/api/projects/P1/plans/P-1a2b3c4d", "body": {
        "decision": "approve", "narrow": {"drop_breakpoints": ["0x402a10"], "max_runs": 2}}}]
    assert out["outcome"] == "approved"
    assert out["outcomeText"] == ("Approved. Narrowed: 1 breakpoint dropped; runs lowered from 3 to 2. "
                                  "The plan is active.")
    assert out["active"] == ["P-1a2b3c4d", 2, 0]
    assert out["hidden"] is False and out["state"] == "active"
    assert "Plan active" in out["strip"] and "<strong class=\"mono\">0/2</strong>" in out["strip"]
    assert out["timer"] == [{"fn": "function", "ms": 1000}], "the countdown is a timer with a function"
    assert out["live"] == "Runtime plan P-1a2b3c4d is active: 2 runs allowed."
    assert out["pending"] == 0 and out["posts"] == 1


@needs_node
def test_deny_and_approve_with_a_note():
    out = _async(r"""
planStatusEvent(awaiting());
planStatusEvent(awaiting({plan_id: "P-00000002"}));
const a = plans.cards.get("P-1a2b3c4d"), b = plans.cards.get("P-00000002");
// a note typed on the deny, narrowing is not sent with a deny
planSetNote(a, "  wrong lead, check the import thunk first  ");
planSetDrop(a, "tools", 0, true);
routes["POST /api/projects/P1/plans/P-1a2b3c4d"] = {status: 200, body: {ok: true, plan: plan({state: "denied"})}};
await decidePlan("P-1a2b3c4d", "deny");
out.deny = sent[0].body; out.denied = a.outcome; out.activeAfterDeny = plans.active;
// approve with a note: the button says so, the note is bounded
planSetNote(b, "only read the buffer after the call " + "x".repeat(600));
out.label = planCardDyn(b).approveLabel;
out.noteLen = b.note.length;
routes["POST /api/projects/P1/plans/P-00000002"] = {status: 200, body: {ok: true,
  plan: plan({plan_id: "P-00000002", state: "active"})}};
await decidePlan("P-00000002", "approve");
out.approve = sent[1].body;
out.approved = b.outcome;
// the server's copy of the approved plan starts the strip
out.active = plans.active && plans.active.plan_id;
""")
    assert out["deny"] == {"decision": "deny", "note": "wrong lead, check the import thunk first"}
    assert out["denied"] == "denied" and out["activeAfterDeny"] is None
    assert out["label"] == "Approve plan with note"
    assert out["noteLen"] == 500
    assert out["approve"]["decision"] == "approve" and "narrow" not in out["approve"]
    assert out["approve"]["note"].startswith("only read the buffer after the call")
    assert len(out["approve"]["note"]) == 500
    assert out["approved"] == "approved" and out["active"] == "P-00000002"


@needs_node
def test_a_422_lists_each_message_on_the_card_and_keeps_it_open():
    out = _async(r"""
planStatusEvent(awaiting());
const st = plans.cards.get("P-1a2b3c4d");
routes["POST /api/projects/P1/plans/P-1a2b3c4d"] = {status: 422, body: {detail: [
  {loc: ["body", "narrow", "max_runs"], msg: "max_runs can only be lowered"},
  {loc: ["body", "narrow", "drop_breakpoints"], msg: PAY}]}};
await decidePlan("P-1a2b3c4d", "approve");
out.errors = st.errors; out.outcome = st.outcome; out.sending = st.sending;
out.html = planCardHtml(st);
// a sentence instead of the validator's list
routes["POST /api/projects/P1/plans/P-1a2b3c4d"] = {status: 422, body: {detail: "the plan is no longer proposed"}};
await decidePlan("P-1a2b3c4d", "approve");
out.sentence = st.errors;
// another refusal: the status line, not the list
routes["POST /api/projects/P1/plans/P-1a2b3c4d"] = {status: 409, body: {error: {code: "conflict", message: "already decided"}}};
await decidePlan("P-1a2b3c4d", "deny");
out.conflict = [st.errors, st.status, st.outcome];
""".replace("PAY", json.dumps(PAYLOAD)))
    assert out["errors"] == ["max_runs: max_runs can only be lowered", "drop_breakpoints: " + PAYLOAD]
    assert out["outcome"] is None and out["sending"] is False
    html = out["html"]
    assert '<div class="plan-errors" role="alert">' in html
    assert "<strong>The server refused the decision:</strong>" in html
    assert "<li>max_runs: max_runs can only be lowered</li>" in html
    assert "<img" not in html and "<script>" not in html and "&lt;img src=x onerror=alert(1)&gt;" in html
    assert out["sentence"] == ["the plan is no longer proposed"]
    assert out["conflict"] == [[], "The decision was not sent: HTTP 409 · conflict: already decided", None]


# =========================================================================== the strip
@needs_node
def test_the_strip_shows_runs_and_a_live_countdown():
    out = _node(r"""
plans.active = plan({state: "active", runs_used: 1});
out.html = planStripHtml(plans, NOW + 2*60*1000 + 30*1000);
out.left = planTimeLeft(plans.active.expires_at, NOW + 2*60*1000 + 30*1000);
out.soon = planTimeLeft(plans.active.expires_at, NOW + 14*60*1000 + 30*1000);
out.over = planTimeLeft(plans.active.expires_at, NOW + 16*60*1000);
out.none = planTimeLeft("", NOW);
""")
    html = out["html"]
    assert '<span class="plan-kind">Plan active</span><code class="plan-id mono">P-1a2b3c4d</code>' in html
    assert 'lead <button class="fd-ref mono" type="button" data-plan-open="F-0007"' in html
    assert "runs <strong class=\"mono\">1/3</strong>" in html
    assert '<span class="plan-meter" aria-hidden="true"><i class="on"></i><i></i><i></i></span>' in html
    assert '<span class="plan-left mono" data-soon="0">12:30 left</span>' in html
    assert 'aria-label="Revoke plan P-1a2b3c4d">Revoke</button>' in html
    assert out["left"]["text"] == "12:30 left" and out["left"]["soon"] is False
    assert out["soon"]["text"] == "0:30 left" and out["soon"]["soon"] is True
    assert out["over"] == {"ms": 0, "text": "time is up, ending…", "soon": True}
    assert out["none"]["text"] == "until the turn ends"


@needs_node
def test_a_name_only_plan_says_so_on_the_strip():
    out = _node(r"""
plans.active = plan({state: "active", image_verified: false});
out.html = planStripHtml(plans, NOW);
""")
    assert "file matched by name only, hash not verified" in out["html"]


@needs_node
def test_revoke_asks_first_then_posts_once():
    out = _async(r"""
planActivate(plan({state: "active"}));
routes["POST /api/projects/P1/plans/P-1a2b3c4d/revoke"] = {status: 200, body: {ok: true,
  plan: plan({state: "ended", end_reason: "revoked", runs_used: 1})}};
// Revoke without the question answered sends nothing
await planRevoke();
out.before = sent.length;
planAskRevoke();
out.question = els.planStrip.innerHTML;
// Keep plan: the question goes, nothing is sent
planCancelRevoke();
out.kept = [plans.confirming, sent.length, !!plans.active];
planAskRevoke();
await planRevoke();
await planRevoke();
out.sent = sent;
out.active = plans.active;
out.strip = els.planStrip.innerHTML; out.state = els.planStrip.dataset.state;
out.live = els.planLive.textContent;
out.cleared = cleared.length;
planDismiss();
out.dismissed = els.planStrip.hidden;
""")
    assert out["before"] == 0
    q = out["question"]
    assert "Revoke plan P-1a2b3c4d? Later debugger calls will each ask again." in q
    assert ">Revoke now</button>" in q and ">Keep plan</button>" in q
    assert out["kept"] == [False, 0, True]
    assert out["sent"] == [{"method": "POST", "path": "/api/projects/P1/plans/P-1a2b3c4d/revoke", "body": {}}]
    assert out["active"] is None and out["state"] == "ended"
    assert "Plan P-1a2b3c4d ended: it was revoked. 1 of 3 runs used." in out["strip"]
    assert ">Dismiss</button>" in out["strip"]
    assert out["live"] == "Plan P-1a2b3c4d ended: it was revoked. 1 of 3 runs used."
    assert out["cleared"] == 1, "the countdown stops"
    assert out["dismissed"] is True


@needs_node
def test_a_failed_revoke_says_the_plan_is_still_active():
    out = _async(r"""
planActivate(plan({state: "active"}));
routes["POST /api/projects/P1/plans/P-1a2b3c4d/revoke"] = {status: 403, body: {error: {code: "forbidden", message: "approval:grant required"}}};
planAskRevoke();
await planRevoke();
out.active = !!plans.active; out.note = plans.stripNote; out.html = els.planStrip.innerHTML;
""")
    assert out["active"] is True
    assert out["note"] == "Not revoked: HTTP 403 · forbidden: approval:grant required. The plan is still active."
    assert 'class="plan-s-note" role="alert"' in out["html"]


@needs_node
def test_plan_ended_says_why_in_plain_words():
    out = _node(r"""
const reasons = ["budget", "expired", "revoked", "target_changed", "no_debuggee", "turn_end", "name_mismatch",
                 "role_end", "mode_static", "unanswered", "made_up", ""];
plans.minutes = 15;                                 // from the listing
out.texts = {};
for(const r of reasons){
  planActivate(plan({state: "active", runs_used: r === "budget" ? 3 : 1}));
  // runtime_plan.flush: plan_id, end_reason, text, plan (and busy)
  planStatusEvent({kind: "status", code: "plan_ended", plan_id: "P-1a2b3c4d", end_reason: r, busy: true,
    text: "Runtime plan P-1a2b3c4d ended.", plan: plan({state: "ended", end_reason: r, runs_used: r === "budget" ? 3 : 1})});
  out.texts[r] = els.planStrip.innerHTML.match(/<span class="plan-s-end">([^<]*)<\/span>/)[1];
}
out.active = plans.active;
""")
    t = out["texts"]
    assert t["budget"] == "Plan P-1a2b3c4d ended: the run budget was spent. 3 of 3 runs used."
    assert t["expired"].startswith("Plan P-1a2b3c4d ended: its time ran out (a plan lasts until the end "
                                   "of the turn or 15 minutes, whichever comes first).")
    assert "the role that proposed it finished" in t["role_end"]
    assert "the project was switched to static" in t["mode_static"]
    assert "a per-call approval went unanswered" in t["unanswered"]
    assert t["revoked"] == "Plan P-1a2b3c4d ended: it was revoked. 1 of 3 runs used."
    assert "loaded a different file from the one the plan was approved for" in t["target_changed"]
    assert "no program was loaded in the debugger" in t["no_debuggee"]
    assert "the turn ended" in t["turn_end"]
    assert "file&#39;s name did not match the plan&#39;s file, so the call was refused" in t["name_mismatch"]
    assert "the server gave the reason &quot;made_up&quot;" in t["made_up"]
    assert "no reason was given" in t[""]
    assert out["active"] is None


@needs_node
def test_a_plan_card_settles_when_its_plan_ends_or_the_turn_ends():
    out = _node(r"""
planStatusEvent(awaiting());
planStatusEvent(awaiting({plan_id: "P-00000002"}));
// approved elsewhere: a status event carrying the active plan
planStatusEvent({kind: "status", code: "plan_active", plan: plan({state: "active"}), busy: true,
  text: "Runtime plan P-1a2b3c4d active"});
out.first = plans.cards.get("P-1a2b3c4d").outcome;
planTurnOver();
out.second = plans.cards.get("P-00000002").outcome;
planStatusEvent({kind: "status", code: "plan_ended", plan_id: "P-1a2b3c4d", end_reason: "turn_end", busy: false,
  text: "Runtime plan P-1a2b3c4d ended: the turn ended.", plan: plan({state: "ended", end_reason: "turn_end"})});
out.firstEnded = [plans.cards.get("P-1a2b3c4d").outcome, plans.cards.get("P-1a2b3c4d").outcomeText];
out.pending = planPendingCount();
""")
    assert out["first"] == "approved" and out["second"] == "gone"
    assert out["firstEnded"] == ["ended", "Plan P-1a2b3c4d ended: the turn ended. 0 of 3 runs used."]
    assert out["pending"] == 0


@needs_node
def test_a_reload_restores_the_strip_and_a_waiting_plan_from_the_listing():
    out = _async(r"""
// newest first, as runtime_plan.listing returns them
routes["GET /api/projects/P1/plans"] = {status: 200, body: listing([
  plan({state: "proposed", plan_id: "P-bbbbbbbb"}),
  plan({state: "active", runs_used: 2, plan_id: "P-aaaaaaaa"}),
  plan({state: "ended", end_reason: "budget", plan_id: "P-cccccccc"}),
], "P-aaaaaaaa")};
await planRestore("P1");
out.active = plans.active && [plans.active.plan_id, plans.active.runs_used];
out.strip = els.planStrip.innerHTML; out.hidden = els.planStrip.hidden;
out.cards = [...plans.cards.keys()];
out.restored = cardHtml().includes("Restored after reload");
out.wait = cardHtml().includes("If nobody answers");   // a listed plan has no card wait to show
out.focus = document.activeElement;                // a restored card does not take focus
out.timer = intervals.length;
out.minutes = plans.minutes;
// the listing again: nothing drawn twice
await planRestore("P1");
out.drawn = stream.children.length;
// the plan ended while this tab was away: the listing says why
routes["GET /api/projects/P1/plans"] = {status: 200, body: listing([
  plan({state: "proposed", plan_id: "P-bbbbbbbb"}),
  plan({state: "ended", end_reason: "role_end", runs_used: 2, plan_id: "P-aaaaaaaa"})], null)};
await planRestore("P1");
out.ended = els.planStrip.innerHTML;
// the server restarted: plans are not kept
planDismiss();
planActivate(plan({state: "active", plan_id: "P-dddddddd"}));
routes["GET /api/projects/P1/plans"] = {status: 200, body: listing([], null)};
await planRestore("P1");
out.gone = els.planStrip.innerHTML;
out.cardAfter = plans.cards.get("P-bbbbbbbb").outcome;
// no rights or no answer: nothing changes, nothing thrown
plans = plansFresh();
routes["GET /api/projects/P1/plans"] = {status: 403, body: {error: {code: "forbidden", message: "no"}}};
await planRestore("P1");
out.refused = plans.active;
""")
    assert out["active"] == ["P-aaaaaaaa", 2]
    assert out["hidden"] is False and "<strong class=\"mono\">2/3</strong>" in out["strip"]
    assert out["cards"] == ["P-bbbbbbbb"] and out["restored"] is True and out["wait"] is False
    assert out["focus"] is None and out["timer"] == 1 and out["minutes"] == 15
    assert out["drawn"] == 1
    assert "Plan P-aaaaaaaa ended: the role that proposed it finished. 2 of 3 runs used." in out["ended"]
    assert "Plan P-dddddddd ended: the server no longer lists it" in out["gone"]
    assert out["cardAfter"] == "closed"
    assert out["refused"] is None

# =========================================================================== the plan tag
@needs_node
def test_calls_made_under_a_plan_carry_the_tag_in_the_run_view_and_the_tool_log():
    blocks = _block("function addTool(") + "\n" + _block("function fmtTime(")
    out = _node(blocks + r"""
function clearEmpty(){} function endAssistant(){} function scrollDown(){} function runEnsure(){ return null; }
function setTcount(){} function runPaint(){}
const cards = {};
const c1 = addTool({tool: "x64dbg__DebugRun", args: {}, gated: true, plan_id: "P-1a2b3c4d"});
const c2 = addTool({tool: "ghidra__decompile_function", args: {name: "main"}});
const c3 = addTool({tool: "x64dbg__MemoryRead", args: {}, plan_id: PAY});
out.tagged = c1.innerHTML; out.plain = c2.innerHTML; out.hostile = c3.innerHTML;
els.toollogList = fakeEl("div");
let toollogData = [{tool: "x64dbg__DebugRun", args: {}, ts: 1, approved: true, plan_id: "P-1a2b3c4d"},
                   {tool: "ghidra__list_functions", args: {}, ts: 2}];
renderToollog("");
out.log = els.toollogList.innerHTML;
""".replace("PAY", json.dumps(PAYLOAD)))
    tag = ('<span class="plan-tag" title="Run under runtime plan P-1a2b3c4d, without a card of its own">'
           'plan P-1a2b3c4d</span>')
    assert tag in out["tagged"] and "plan-tag" not in out["plain"]
    assert "<img" not in out["hostile"] and "&lt;img src=x onerror=alert(1)&gt;" in out["hostile"]
    assert out["log"].count('class="plan-tag"') == 1 and tag in out["log"]


def test_the_tag_and_the_events_are_wired_where_the_contract_says():
    handle = _fn("handle")
    status = handle[handle.index('case "status":'):handle.index('case "error":')]
    assert "planStatusEvent(e);" in status
    tool_call = handle[handle.index('case "tool_call":'):handle.index('case "tool_result":')]
    assert "planTagHtml(e.plan_id)" in tool_call
    # the runs count comes from plan_active only; tool events do not move it
    assert "planToolEvent" not in APP and "plan_runs_used" not in APP
    for kind in ("done", "stopped"):
        case = handle[handle.index(f'case "{kind}":'):]
        assert "planTurnOver()" in case[:case.index("break;")], kind
    assert "plan_id:it.plan_id" in _fn("restoreTool")
    assert "planRestore(id)" in _fn("resyncTurnState") and "planRestore(id)" in _fn("openProject")
    assert "planReset()" in _fn("openProject") and "planReset()" in _fn("deselectProject")
    assert "+ planPendingCount();" in _fn("renderDecisionSignals")
    assert "items.push(...planDecisionItems());" in _fn("syncDecisionDrawer")
    # no dormant code: nothing in app.js asks whether one of its own plan functions exists
    assert not re.search(r'typeof plan[A-Za-z]*\s*===?\s*"function"', APP)
    assert not re.search(r'typeof (stream|findingsData|DECISION_SIGN_IN)\s*!==?\s*"undefined"', _PLAN)


@needs_node
def test_a_status_event_that_is_not_busy_does_not_stop_the_spinner_mid_turn():
    out = _node(_fn("handle") + r"""
const status = {hidden: true, cls: new Set(), classList: {toggle(c, on){ on ? status.cls.add(c) : status.cls.delete(c); }}};
const text = {textContent: "Working"}, stop = {hidden: false};
els.status = status; els.statusText = text; els.stopBtn = stop;
function runStatusLine(){}
let seen = [];
function planStatusEvent(e){ seen.push(e.code); }
// server.py: plan_decided with its text and busy (false: the decision itself is not work)
handle({kind: "status", code: "plan_decided", plan_id: "P-1a2b3c4d", decision: "approve", busy: false,
  text: "Runtime plan P-1a2b3c4d approved", plan: plan({state: "active"})});
out.midTurn = [status.cls.has("busy"), text.textContent];
handle({kind: "status", code: "plan_ended", plan_id: "P-1a2b3c4d", end_reason: "budget", busy: false,
  text: "Runtime plan P-1a2b3c4d ended: its run budget was spent.", plan: plan({state: "ended"})});
out.ended = [status.cls.has("busy"), text.textContent];
stop.hidden = true;                                 // the turn is over (setIdle)
handle({kind: "status", code: "plan_ended", plan_id: "P-1a2b3c4d", end_reason: "turn_end", busy: false, text: "ended"});
out.after = status.cls.has("busy");
out.seen = seen;
""")
    assert out["midTurn"] == [True, "Runtime plan P-1a2b3c4d approved"]
    assert out["ended"] == [True, "Runtime plan P-1a2b3c4d ended: its run budget was spent."]
    assert out["after"] is False
    assert out["seen"] == ["plan_decided", "plan_ended", "plan_ended"]

# =========================================================================== per-call vs plan
@needs_node
def test_a_per_call_card_raised_while_a_plan_runs_says_it_is_outside_the_plan():
    out = _node(r"""
out.none = planOutsideHtml();
planActivate(plan({state: "active"}));
out.active = planOutsideHtml();
""")
    assert out["none"] == ""
    assert "Outside plan <code class=\"mono\">P-1a2b3c4d</code>" in out["active"]
    assert "this call is a write, or uses a tool, address, read size or run the plan does not cover" in out["active"]
    render = _fn("renderApproval")
    assert '${opts.drawer ? "" : planOutsideHtml()}' in render
    # the two cards never look alike: the plan card has its own head, edge and kind
    assert ".plan-card{border-left-width:4px}" in CSS
    assert '<span class="plan-kind">Plan</span>' in _PLAN

# =========================================================================== escaping
@needs_node
def test_every_model_written_field_is_escaped():
    out = _node(r"""
const hostile = plan({plan_id: PAY, finding_id: PAY, hypothesis: PAY + "‮gnp.exe", target_sha256: PAY,
  image_name: PAY, breakpoints: [PAY], reads: [{expr: PAY, max_bytes: PAY}], tools: [PAY], expires_at: PAY,
  unisolated_reason: PAY, reads_note: PAY, image_note: PAY});
findingsData.push({id: PAY, title: PAY});
planStatusEvent({kind: "status", code: "awaiting_plan", plan: hostile, expires_in_s: 300});
out.card = cardHtml();
plans.active = planNormalize(Object.assign({}, hostile, {state: "active"}));
out.strip = planStripHtml(plans, NOW);
plans.confirming = true;
out.question = planStripHtml(plans, NOW);
plans.active = null; plans.ended = {plan: planNormalize(hostile), reason: PAY};
out.ended = planStripHtml(plans, NOW);
out.outside = (plans.active = planNormalize(hostile), planOutsideHtml());
out.tag = planTagHtml(PAY);
out.drawer = planDecisionItems().map(i => i.build().innerHTML).join("");
const unver = planNormalize(Object.assign({}, hostile, {image_verified: false}));
out.unver = planCardHtml(planCardState({plan: unver}));
out.unverStrip = (plans.active = unver, planStripHtml(plans, NOW));
out.endText = esc(planEndText(PAY, unver));
""".replace("PAY", json.dumps(PAYLOAD)))
    for name, html in out.items():
        assert "<img" not in html and "<script>" not in html, name
        assert not re.search(r"""\sstyle\s*=|\son[a-z]+\s*=\s*["']""", html), name
    assert "&lt;img src=x onerror=alert(1)&gt;" in out["card"]
    esc_pay = "&quot;&gt;&lt;img src=x onerror=alert(1)&gt;"
    assert f"<strong>Unisolated:</strong> {esc_pay}" in out["card"]          # unisolated_reason
    assert 'plan-reads-note">' in out["card"] and out["card"].count(esc_pay) >= 8  # reads_note and the rest
    assert f"<strong>Warning: {esc_pay}" in out["unver"] and esc_pay in out["unverStrip"]  # image_note
    assert "⟨U+202E⟩" in out["card"], "a bidi override in the hypothesis is made visible"
    # an attribute never carries raw model text: indexes only on the checkboxes
    assert all(re.fullmatch(r'data-i="\d+"', m) for m in re.findall(r'data-i="[^"]*"', out["card"]))


# =========================================================================== markup, CSP, tokens
def test_the_strip_is_a_labelled_region_with_its_own_live_region():
    assert '<section id="planStrip" class="plan-strip" aria-label="Runtime plan" hidden></section>' in HTML
    live = re.search(r'<div id="planLive"[^>]*>', HTML).group(0)
    assert 'role="status"' in live and 'aria-live="polite"' in live
    # the countdown is not in a live region: it would speak every second
    assert "plan-left" not in HTML


def test_the_new_code_keeps_to_the_csp_and_the_design_tokens():
    section = _PLAN + APP[APP.index("/* Runtime plan wiring:"):][:2000]
    assert not re.search(r"""\sstyle\s*=\s*["'\\$]""", section)
    assert not re.search(r"""\son[a-z]+\s*=\s*["'\\]""", section)
    assert "eval(" not in section and "new Function" not in section
    assert not re.search(r"""set(?:Timeout|Interval)\(\s*["'`]""", section)
    assert "setInterval(planTick, 1000)" in section
    plan_css = CSS[CSS.index("/* ── runtime plan (ADR 0008)"):CSS.index(".plan-s-note{")]
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", plan_css), "literal colour outside the tokens"
    for sel in (".plan-card{", ".plan-hyp{", ".plan-unverified{", ".plan-keep{", ".plan-strip{",
                ".plan-left[data-soon=\"1\"]{", ".plan-tag{", ".plan-outside{", ".plan-errors{"):
        assert sel in CSS, sel
    # the hypothesis sits behind the foreign edge, like every other text ReTrace did not write
    assert "border:1px dashed var(--foreign-line)" in CSS[CSS.index(".plan-hyp{"):][:120]


def test_every_control_is_labelled():
    labels = re.findall(r"<label class=\"(plan-keep|plan-runs|ap-note)\">", _PLAN)
    assert set(labels) == {"plan-keep", "plan-runs", "ap-note"}
    assert "<legend>" in _PLAN
    # the checkbox sits inside its label, so the bound it keeps is its name
    assert '<label class="plan-keep"><input type="checkbox" class="plan-keep-in"' in _PLAN


def test_the_screen_is_english_only():
    from tests.test_localization_a11y import _ITALIAN
    assert not _ITALIAN.search(_PLAN)


# =========================================================================== plan25's extra codes
@needs_node
def test_plan_active_moves_the_strip_and_keeps_it_for_reads_after_the_last_run():
    out = _node(r"""
planStatusEvent(awaiting());
planStatusEvent({kind: "status", code: "plan_active", plan: plan({state: "active", runs_used: 0}), busy: true,
  text: "Runtime plan P-1a2b3c4d: 0 of 3 runs used"});
out.card = plans.cards.get("P-1a2b3c4d").outcome;
planStatusEvent({kind: "status", code: "plan_active", plan: plan({state: "active", runs_used: 2}), busy: true,
  text: "Runtime plan P-1a2b3c4d: 2 of 3 runs used"});
out.two = els.planStrip.innerHTML;
planStatusEvent({kind: "status", code: "plan_active", plan: plan({state: "active", runs_used: 3}), busy: true,
  text: "Runtime plan P-1a2b3c4d: 3 of 3 runs used"});
out.three = els.planStrip.innerHTML;
out.active = !!plans.active;
""")
    assert out["card"] == "approved"
    assert "<strong class=\"mono\">2/3</strong>" in out["two"] and "reads only" not in out["two"]
    assert "<strong class=\"mono\">3/3</strong>" in out["three"]
    assert "run budget spent: reads only" in out["three"] and out["active"] is True


@needs_node
def test_plan_decided_closes_the_card_in_every_tab():
    out = _node(r"""
planStatusEvent(awaiting());
planStatusEvent(awaiting({plan_id: "P-00000002"}));
planStatusEvent({kind: "status", code: "plan_decided", plan_id: "P-00000002", decision: "deny", busy: true,
  text: "Runtime plan P-00000002 denied",
  plan: plan({plan_id: "P-00000002", state: "denied"})});
out.denied = plans.cards.get("P-00000002").outcome;
out.noStrip = plans.active;
planStatusEvent({kind: "status", code: "plan_decided", plan_id: "P-1a2b3c4d", decision: "approve", busy: true,
  text: "Runtime plan P-1a2b3c4d approved",
  plan: plan({state: "active"})});
out.approved = plans.cards.get("P-1a2b3c4d").outcome;
out.strip = plans.active && plans.active.plan_id;
out.pending = planPendingCount();
""")
    assert out["denied"] == "denied" and out["noStrip"] is None
    assert out["approved"] == "approved" and out["strip"] == "P-1a2b3c4d" and out["pending"] == 0


@needs_node
def test_the_card_waits_as_long_as_awaiting_plan_says():
    out = _node(r"""
planStatusEvent(Object.assign(awaiting(), {expires_in_s: 600}));
out.ten = cardHtml();
stream.children.length = 0;
const e = awaiting({plan_id: "P-00000002"}); delete e.expires_in_s;
planStatusEvent(e);
out.none = cardHtml();
// the plan's own expires_in_s (an active plan's time left) is not the card's wait
stream.children.length = 0;
const f = awaiting({plan_id: "P-00000003", expires_in_s: 42}); delete f.expires_in_s;
planStatusEvent(f);
out.planOwn = cardHtml();
""")
    assert "If nobody answers within 10 minutes, the plan is not run." in out["ten"]
    assert "If nobody answers" not in out["none"] and "If nobody answers" not in out["planOwn"]


@needs_node
def test_a_plan_that_does_not_run_the_target_has_no_run_warning_and_shows_the_reads_note():
    out = _node(r"""
planStatusEvent(awaiting({tools: ["ReadCallArguments", "GetCallStack"], runs_target: false, unisolated_reason: null}));
out.reads = cardHtml();
stream.children.length = 0;
// runs the target, but isolated: no unisolated_reason, no warning
planStatusEvent(awaiting({plan_id: "P-00000002", runs_target: true, unisolated_reason: null}));
out.isolated = cardHtml();
""")
    for html in (out["reads"], out["isolated"]):
        assert "Runs the target</span>" not in html and "plan-unisolated" not in html
        assert "unisolated on this machine" not in html
    assert "ReadCallArguments and ReadStringSmart read the call&#39;s arguments" in out["reads"]
    assert 'class="plan-scope plan-reads-note"' in out["reads"]
    # no run budget to lower on a plan that never runs the target
    assert "<dt>Runs</dt><dd>None: no tool in this plan runs the target." in out["reads"]
    assert '<div class="plan-budget" hidden>' in out["reads"] and '<div class="plan-budget">' in out["isolated"]

@needs_node
def test_plan_widened_and_plan_not_found():
    out = _async(r"""
planStatusEvent(awaiting());
const st = plans.cards.get("P-1a2b3c4d");
routes["POST /api/projects/P1/plans/P-1a2b3c4d"] = {status: 422, body: {error: {code: "plan_widened",
  message: "narrow adds a breakpoint the plan does not hold"}}};
await decidePlan("P-1a2b3c4d", "approve");
out.widened = [st.errors, st.outcome];
routes["POST /api/projects/P1/plans/P-1a2b3c4d"] = {status: 404, body: {error: {code: "plan_not_found", message: "no such plan"}}};
await decidePlan("P-1a2b3c4d", "approve");
out.gone = [st.outcome, st.outcomeText];
""")
    assert out["widened"] == [["narrow adds a breakpoint the plan does not hold"], None]
    assert out["gone"] == ["closed", "No longer pending: the server no longer has this plan"]


def test_only_the_shapes_the_server_sends_are_read():
    restore = _fn("planRestore") + _fn("planList")
    for gone in ("recent", "as_of", ".now", "skew", "Array.isArray(j)"):
        assert gone not in restore, gone
    norm = _fn("planNormalize")
    assert "expires_in_s" not in norm
    assert "PLAN_UNISOLATED_FALLBACK" not in APP and "PLAN_RUNS_MAX" not in APP
    assert "e.reason" not in _PLAN and "plan.reason" not in _PLAN
