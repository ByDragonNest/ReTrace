"""Batch 29 SPA, the parts node can run: chat and control (contract
docs/proposals/2026-12-17-batch29-contract.md, UI items 1-6; copy and acceptance in the UX spec).

What has to hold, besides what tests/test_ui_batch29_browser.py checks in a real browser:
1. A priced model call adds nothing to the stream. The badge stays live, the usage panel says
   "Last call: {role} · {provider · model} · {cost} {how} · {n} input / {n} output tokens ·
   {hh:mm:ss}" (costLabel reused), a live role block says "{n} calls · ${x} so far", and the
   fallback note reaches the stream only when no role block is live.
2. The stream follows only while pinned (48 px); the jump button and its accessible name.
3. Stop and summarise: the popover's sentence counts what this tab can see; the routes and states.
4. Typed text during a pause is an instruction: the pause card settles only on a user_message the
   server marks `resumes` (the resume button, or done / reloaded / ok / continue / resume, which the
   server decides). Buttons that start an analysis send `launch: true` (code review M1).
5. The streak and escalation words; 6. "Approved · failed: {error_line} (failed {n} times in this
   turn)".
Everything the model or the server wrote is escaped; nothing inline (CSP); English only.

Shapes this UI assumes where the contract leaves them open are in SHAPES below; the tests use them.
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
PALETTE = (WEB / "palette.js").read_text(encoding="utf-8")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")

SHAPES = {
    "pause_escalated": "the event carries the pause kind as `pause_kind` (as awaiting_reload does): an "
                       "event's own `kind` is its type in Session.emit, so `kind=` cannot be sent",
    "pause_streak": "pending.pause_streak = {role, kind, count, first_at, last_at, states, requests:[{at, text}]}; "
                    "`requests` lists the streak's requests oldest first, the last one the open pause's "
                    "own; times are server seconds",
    "streak_live": "a live awaiting_reload carries the same view as `pause_streak` (null when there is none)",
    "streak_sequence": "the live card shows at most \"Asked 2 times\": the third identical request is "
                       "refused and arrives as pause_escalated (count 3), not as awaiting_reload",
    "escalated_restore": "after a reload, a pause_streak with count >= 3 and no open pause is the escalation",
    "final_summary": "the summary is an `assistant` event with final_summary and source; the transcript's "
                     "assistant item carries the same two fields when it is the final summary",
    "wrap_up_done": "wrap_up_done ends the wrap-up turn in the UI (setIdle), whether or not `done` follows",
    "retry": "POST /api/projects/{pid}/pause/retry takes no body; a 2xx means the role resumes in a turn",
    "resume_echo": "user_message carries `resumes: bool`; the card settles on it, in every tab",
    "launch": "POST /api/message takes `launch: true` from Launch, Validate all, validate a finding and "
              "review the leads",
    "closed": "a transcript role item carries `closed`: \"operator_wrap_up\" or null",
    "not_run": "the delegate result of a refused delegation starts with \"Not run: the operator has not "
               "confirmed\" (unconfirmed) or \"Not run: the operator ended the analysis\" (wrapping_up); "
               "a role item's `reason` says the same",
    "states": "escalation states: exactly session.PAUSE_STATES",
    "pending_after_turn": "no pause_cleared event: on `done` the UI reads pending once from GET /api/projects/{pid}",
    "tool_result": "error_line (redacted, <= 160) and failed_in_turn are on the tool_result of a failed "
                   "approved call",
}

PAYLOAD = '"><img src=x onerror=alert(1)><script>alert(2)</script>'


def _fn(name: str) -> str:
    i = APP.index(f"\nfunction {name}(") + 1 if f"\nfunction {name}(" in APP \
        else APP.index(f"\nasync function {name}(") + 1
    return APP[i:APP.index("\n}\n", i) + 3]


def _decl(start: str) -> str:
    i = APP.index(start)
    line = APP[i:APP.index("\n", i)]
    if line.rstrip().endswith("{"):
        return APP[i:APP.index("\n};\n", i) + 4]
    return APP[i:APP.index(";\n", i) + 2]


_SECTION = APP[APP.index("/* ---------- pauses that repeat, text during a pause"):
               APP.index("/* ---------- runtime plans (ADR 0008, batch 25)")]
_FOLLOW = APP[APP.index("/* ---------- following the stream (batch 29)"):APP.index("const EMPTY_HTML")]

_BASE = "\n".join([
    _decl("const ESC_MAP"), _decl("const esc ="), _fn("fmtUsd"), _decl("const USAGE_PROVIDER"),
    _fn("usageName"), _fn("usageWho"), _fn("usageNum"), _fn("usageFallbackFrom"), _fn("usageCalls"),
    _fn("usageModelsText"), _fn("usageCostText"), _fn("costLabel"), _fn("clockText"),
    _fn("usageLastCallText"), _fn("usagePanelHtml"), _fn("renderUsage"), _fn("runCountCall"),
    _fn("runSpendText"), _fn("visibleText"), _fn("capText"),
])


def _node(code: str) -> dict:
    script = _BASE + "\n" + code
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30,
                         env={"TZ": "UTC", "PATH": "/usr/bin:/bin:/usr/local/bin"})
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


# ============================================================================ 1. costs
@needs_node
def test_a_priced_call_adds_no_note_and_the_panel_says_the_last_call():
    out = _node(r"""
const notes = [];
function addNote(text, cls, fromRun){ notes.push([text, !!fromRun]); }
function renderCostBadge(){} function runPaint(){} function pauseSinceCall(){}
let usageLast = {}, usageLastCall = null;
let runLive = {role:"dynamic", calls:0, cost:0, unpriced:0, restored:false, fbLive:""};
const row = (i, extra) => Object.assign({ts: 1797512400 + i, provider:"openrouter", model:"moonshotai/kimi-k2",
  role:"dynamic", usage:{input_tokens:12000 + i, output_tokens:300}, estimated_cost_usd:0.0021,
  cost_note:"provider_reported"}, extra || {});
for(let i = 0; i < 20; i++) renderUsage({calls:i + 1, estimated_cost_usd:0.0021 * (i + 1)}, row(i));
const out = {afterPriced: notes.length, spend: runSpendText(runLive), calls: runLive.calls};
renderUsage({calls:21}, row(20, {fallback_from:"openrouter:moonshotai/kimi-k2", provider:"local", model:"qwen3:8b",
  estimated_cost_usd:null, cost_note:"local_compute"}));
out.fallbackLive = [notes.length, runLive.fbLive, runSpendText(runLive)];
runLive = null;
renderUsage({calls:22}, row(21, {role:"lead"}));                                   // priced, no block
out.leadPriced = notes.length;
renderUsage({calls:23}, row(22, {role:"lead", fallback_from:{provider:"anthropic", model:"claude-x"}}));
out.fallbackStream = notes.slice();
out.panel = usagePanelHtml({by_role:{dynamic:{calls:20, models:[{provider:"openrouter", model:"moonshotai/kimi-k2"}],
  estimated_cost_usd:0.042}}, estimated_cost_usd:0.042}, usageLastCall);
out.noLast = usagePanelHtml({by_role:{dynamic:{calls:1}}}, null);
out.single = usageLastCallText({ts:1797512400, provider:"local", model:"qwen3:8b", role:"single", usage:{},
  estimated_cost_usd:null, cost_note:"local_compute"});
out.estimate = usageLastCallText({ts:1797512400, provider:"openrouter", model:"x/y", role:"static",
  usage:{input_tokens:1234567, output_tokens:89}, estimated_cost_usd:0.25, cost_note:"provider_price_estimate"});
out.restored = runSpendText({calls:3, cost:0, unpriced:3, restored:true});
process.stdout.write(JSON.stringify(out));
""")
    assert out["afterPriced"] == 0, "no addNote for a priced call"
    assert out["calls"] == 20 and out["spend"] == "20 calls · $0.0420 so far"
    assert out["fallbackLive"] == [0, "openrouter:moonshotai/kimi-k2", "21 calls · $0.0420 so far (1 not priced)"]
    assert out["leadPriced"] == 0
    assert out["fallbackStream"] == [["Fallback used: anthropic:claude-x failed; OpenRouter · moonshotai/kimi-k2 answered.", False]]
    panel = out["panel"]
    assert '<p class="usage-last"><span>Last call: lead</span> · <span>OpenRouter</span> · <span>moonshotai/kimi-k2</span> · ' \
           '<span>$0.002100 as reported by OpenRouter</span> · <span>12,022 input / 300 output tokens</span> · <span>13:00:22</span></p>' in panel
    assert "Last call:" not in out["noLast"]
    assert out["single"] == ("Last call: agent · local · qwen3:8b · not priced (your own compute) · "
                             "0 input / 0 output tokens · 13:00:00")
    assert out["estimate"] == ("Last call: static · OpenRouter · x/y · $0.2500 estimated from OpenRouter's published "
                               "prices · 1,234,567 input / 89 output tokens · 13:00:00")
    assert out["restored"] == "3 calls since this page loaded, not priced"


def test_tools_loaded_go_in_the_role_block_and_the_cost_note_is_gone():
    loaded = _fn("toolsLoaded")
    assert "if(!runLive){ addNote(text, undefined, true); return; }" in loaded
    assert 'd.className="run-tools"' in loaded and "runBody(runLive).appendChild(d)" in loaded
    assert ".textContent=names.join" in loaded, "tool names are set as text"
    assert 'case "tools_loaded": toolsLoaded(e); break;' in APP
    create = _fn("runCreate")
    assert '<span class="run-spend" hidden></span>' in create
    paint = _fn("runPaint")
    assert 'spend.hidden=!(run.status==="running" && run.calls>0)' in paint and "spend.textContent=" in paint
    assert "Project total: ${usageCostText(usageLast)}." not in APP


# ============================================================================ 2. following
def test_the_follow_rules_are_the_spec_s():
    assert "const FOLLOW_PIN_PX = 48;" in _FOLLOW
    assert "stream.scrollHeight - stream.scrollTop - stream.clientHeight <= FOLLOW_PIN_PX" in _FOLLOW
    assert ".stream{overflow-anchor:none}" in CSS, "anchoring by hand, the same in every browser"
    # Every place that adds to the stream says what it added, and decisions say so.
    for call in ("scrollDown(el);", "scrollDown(d);", "scrollDown(n); return n;", "scrollDown(card); return card;",
                 "scrollDown(card); cards.last=card;", "scrollDown(run.el);"):
        assert call in APP, call
    assert APP.count("scrollDown(card, true);") == 3, "a pause, an approval and a plan card are decisions"
    assert "scrollDown(x.card, true);" in _SECTION, "and the escalation"
    # Forced follow: sending (and so resuming), opening a project, a retry and a wrap-up.
    assert "followForce(); addMsg(\"user\",text);" in _fn("sendMessage")
    assert _fn("openProject").count("followForce();") == 1
    assert "followForce();" in _fn("pauseRetry") and "followForce();" in _fn("confirmWrapUp")
    # A block the analyst reads inside does not fold under them.
    assert 'runSetOpen(run, run.status==="paused" || runReadingInside(run));' in _fn("runEnd")
    jump = re.search(r'<button id="streamJump"[^>]*>', HTML).group(0)
    assert 'aria-controls="stream"' in jump and 'type="button"' in jump and "hidden" in jump
    assert 'aria-keyshortcuts="End"' in jump
    assert re.search(r'<div id="streamLive" class="sr-only" role="status" aria-live="polite"', HTML)
    stream = re.search(r'<div id="stream"[^>]*>', HTML).group(0)
    assert 'role="region"' in stream and 'aria-label="Investigation transcript"' in stream and 'tabindex="0"' in stream
    # The jump button comes right after the stream in the document (and so in the tab order).
    after = HTML[HTML.index('<div id="stream"'):]
    assert after.index('id="streamJump"') < after.index('id="status"') < after.index('id="input"')
    paint = _fn("followPaint")
    assert '`Decision waiting · ${n} new` : `${n} new`' in paint
    assert '`Decision waiting, ${msgs}` : msgs' in paint and '"New messages below"' in paint


@needs_node
def test_the_anchor_search_reads_a_few_elements_not_the_whole_stream():
    out = _node(_fn("followFirstBelow") + r"""
let reads = 0;
// 2000 elements 50 px tall, top to bottom; every 7th one hidden (no height, a zero rect).
const items = Array.from({length: 2000}, (_, i) => {
  const hidden = i % 7 === 3;
  return {i, offsetHeight: hidden ? 0 : 50,
    getBoundingClientRect(){ reads++; return hidden ? {top: 0, bottom: 0} : {top: i * 50, bottom: i * 50 + 50}; }};
});
const at = (top) => { reads = 0; const el = followFirstBelow(items, top); return [el ? el.i : null, reads]; };
process.stdout.write(JSON.stringify({first: at(-1), mid: at(50_000.5), hiddenNext: at(3 * 50 + 10),
  end: at(10 ** 9), empty: followFirstBelow([], 0)}));
""")
    assert out["first"][0] == 0
    assert out["mid"][0] == 1000 and out["mid"][1] <= 16, out["mid"]
    assert out["hiddenNext"][0] == 4, "a hidden element is skipped for the next shown one"
    assert out["end"][0] is None and out["empty"] is None
    pick = _fn("followAnchorPick")
    assert "followFirstBelow(stream.children, top)" in pick and "for(const c of stream.children)" not in pick


@needs_node
def test_not_run_reasons_and_closed_roles():
    out = _node("\n".join([_decl("const RUN_NOT_RUN"), _fn("runNotRunReason")]) + r"""
const texts = ["Not run: the operator has not confirmed this role's paused step (dynamic).",
  "Not run: the operator ended the analysis.", "Not run: the turn is paused for the operator.", "Something else"];
process.stdout.write(JSON.stringify(texts.map(t => RUN_NOT_RUN[runNotRunReason(t, "dynamic")])));
""")
    assert out == ["Not run: the operator has not confirmed this role's paused step",
                   "Not run: the operator ended the analysis",
                   "Not run: the turn is paused for the operator.",
                   "Not run: ReTrace refused this delegation. The lead's next message says what it does instead."]
    restore = _fn("runRestore")
    assert 'run.closed=it.closed==="operator_wrap_up";' in restore
    assert 'runSetOpen(run, status==="running" || (status==="paused" && !run.closed));' in restore
    assert 'run.status==="paused" && !run.closed ? run : null' in _fn("runPauseHost"), "no pause lands in a closed block"


# ============================================================================ 3. stop and summarise
_WRAP = "\n".join([_decl("const WRAP_CLOSED"), _fn("wrapSummaryText"), _fn("wrapSinglePause")])


@needs_node
def test_the_popover_says_what_will_happen_with_the_numbers_this_tab_sees():
    out = _node(_WRAP + r"""
let stopHidden = false, roles = ["dynamic"], currentAgentMode = "team";
const decisions = {approvals: new Map([["a", 1], ["b", 2]]), reload: null};
const $ = (s) => ({hidden: stopHidden});
function wrapPausedRoles(){ return roles; }
const out = {busy: wrapSummaryText()};
// A single agent's pause has no role: not a delegation.
stopHidden = true; decisions.approvals = new Map(); roles = []; currentAgentMode = "single";
decisions.reload = {e: {role: null, pause_kind: "process_ended"}};
out.single = wrapSummaryText();
decisions.reload = null;
roles = ["dynamic", "reconstruct"]; currentAgentMode = "team";
out.two = wrapSummaryText();
roles = [];
out.nothing = wrapSummaryText();
process.stdout.write(JSON.stringify(out));
""")
    assert out["busy"] == ("ReTrace stops the running step, closes 1 paused or pending delegation (dynamic), withdraws "
                           "2 open approvals, and asks the lead for one final summary with no tools. Nothing else runs.")
    assert out["single"] == ("ReTrace clears the agent's pause, and asks the agent for one final summary with no "
                             "tools. Nothing else runs.")
    assert "delegation" not in out["single"]
    # Closed roles (live or restored) are not paused work: never listed, never a reason to show the button.
    assert 'filter(r=>r.status==="paused" && !r.closed)' in _fn("wrapPausedRoles")
    assert "if(r && r.e.role) roles.push(String(r.e.role));" in _fn("wrapPausedRoles")
    assert "wrapSinglePause() || wrapPausedRoles().length>0" in _fn("wrapPaint")
    assert out["two"] == ("ReTrace closes 2 paused or pending delegations (dynamic, reconstruct), and asks the lead "
                          "for one final summary with no tools. Nothing else runs.")
    assert out["nothing"] == "ReTrace asks the lead for one final summary with no tools. Nothing else runs."


def test_stop_and_summarise_is_where_the_contract_puts_it():
    # The split control: plain Stop keeps paused work; the popover is a labelled dialog.
    assert re.search(r'<button id="stopBtn" class="stop" type="button" hidden[^>]*>.*Stop <span class="stop-keep">'
                     r'\(keep paused work\)</span></button>', HTML)
    wrap = re.search(r'<button id="wrapBtn"[^>]*>Stop and summarise</button>', HTML).group(0)
    assert 'aria-haspopup="dialog"' in wrap and 'aria-controls="wrapPop"' in wrap and "hidden" in wrap
    pop = re.search(r'<div id="wrapPop"[^>]*>', HTML).group(0)
    assert 'role="dialog"' in pop and 'aria-labelledby="wrapTitle"' in pop and 'aria-describedby="wrapText"' in pop
    assert ">End the analysis and write the summary?</h3>" in HTML
    assert 'for="wrapNote"' in HTML and "Anything the summary must cover (optional)" in HTML
    assert 'id="wrapNote" class="field-in" rows="2" maxlength="500"' in HTML
    assert '<p id="wrapErr" class="wrap-err" role="alert" hidden></p>' in HTML
    # On every pause card and its drawer copy, the escalation card, the line above the composer
    # and the palette.
    assert "rw-wrap" in _fn("renderReloadWait") and "rw-wrap" in _fn("pauseDecisionItem")
    assert "esc-wrap" in _fn("escalationItem") and "pl-wrap" in _fn("paintPauseLine")
    assert '{ label: "Stop and summarise"' in PALETTE and 'openWrapUp($("#wrapBtn"))' in PALETTE
    # The route, the note (at most 500), the states and the inline error.
    confirm = _fn("confirmWrapUp")
    assert "api(`/api/projects/${pid}/wrap_up`, {json:note ? {note} : {}})" in confirm
    assert ".slice(0, WRAP_NOTE_MAX)" in confirm and "const WRAP_NOTE_MAX = 500;" in _SECTION
    assert 'err.code==="wrap_up_running"' in confirm and "`Not stopped: ${why}. Try again.`" in confirm
    assert '"Stopping…" : "Stop and summarise"' in _fn("wrapPaintSending")
    assert 'setBusy("Writing the final summary (no tools)…");' in _fn("wrapRunning")
    # Shown next to Stop while a turn runs, alone when idle with paused work, never during the wrap-up.
    paint = _fn("wrapPaint")
    assert "btn.hidden=!sessionId || wrap.running || (stop.hidden && !paused);" in paint
    assert "wrapPaint();" in _fn("setIdle") and "wrapPaint();" in _fn("setBusy")
    # The events.
    for case in ('case "wrap_up_started": wrapStarted(e); break;', 'case "wrap_up_done": wrapDone(); break;',
                 'addMsg("assistant",e.text,e.final_summary ? {source:e.source} : null)'):
        assert case in APP, case
    msg = _fn("addMsg")
    assert '"Written by ReTrace from the project record (the model did not answer)"' in msg
    assert "<span class=\"fs-title\">Final summary</span>" in msg
    assert 'const WRAP_CLOSED = "Closed: you ended the analysis.";' in _SECTION
    assert '"paused, then closed by you"' in _fn("runPaint")


# ============================================================================ 4. typed text during a pause
def test_only_the_server_s_resumes_settles_a_pause():
    # The server decides what resumes (the button's resume flag, or a Q2 word): the UI matches no text.
    assert "pauseResumes" not in APP and "PAUSE_RESUME_WORDS" not in APP
    handler = _fn("handle")
    user = handler[handler.index('case "user_message": {'):handler.index('case "done":')]
    assert 'if(e.resumes) clearPendingReload("resumed", eventTime(e));' in user
    assert user.count("clearPendingReload") == 1
    # The resume button's accepted POST does not settle the card by itself: its echo does.
    resume = _fn("resumeFromPause")
    assert "clearPendingReload" not in resume
    assert 'if(sent){ r.resuming=true; r.note="Resuming…"; paintReload(); paintPauseLine(); return; }' in resume
    assert "if(!r || r.sending || r.resuming || !pid) return;" in resume
    # The resend icon only re-sends: no flag, nothing settled here.
    i = APP.index("// Resend is a plain re-send")
    resend = APP[i:APP.index("\n});\n", i)]
    assert 'sendMessage(bubble.dataset.text||"");' in resend and "clearPendingReload" not in resend
    # A pause the server cleared on its own is closed when the turn ends.
    assert "pendingAfterTurn();" in handler[handler.index('case "done":'):]
    after = _fn("pendingAfterTurn")
    assert "api(`/api/projects/${pid}`)" in after and "reconcilePending(p.pending, !!p.busy);" in after


def test_buttons_that_start_an_analysis_send_launch():
    assert "resume:!!(opts && opts.resume),launch:!!(opts && opts.launch)" in _fn("sendMessage")
    assert "sendMessage(cannedPrompt(mode), {launch:true});" in _fn("launch")                       # Launch
    assert 'sendMessage(cannedPrompt("validate"), {launch:true}); });' in APP                       # Validate all
    assert "sendMessage(validationPrompt(f), {launch:true});" in _fn("askFindingDetail")           # a finding
    assert 'Say which leads you set aside and why.", {launch:true});' in APP                       # the leads
    # Typed text and the resend icon never do.
    i = APP.index('$("#composer").addEventListener("submit"')
    assert "sendMessage(text);" in APP[i:APP.index("});", i)]


def test_the_pause_copy_and_the_resume_flag():
    hint = _fn("pauseHint")
    assert "`Do the steps above, then press \"I've done these steps, resume\" (or type done).`" in hint
    assert "`Reload the target in x64dbg, then press \"I've reloaded the target, resume\" (or type reloaded).`" in hint
    line = _fn("paintPauseLine")
    assert "is paused. A message here goes to ${to} as an instruction; the request stays open. To continue, press " in line
    assert '"${esc(resumeLabel(r.e))}"' in line and ">Stop and summarise</button>." in line
    assert '<p id="pauseLine" class="pause-line" hidden></p>' in HTML
    assert HTML.index('id="pauseLine"') < HTML.index('<form id="composer"')
    # Only the resume button sends resume: true; resumeText is unchanged.
    assert "await sendMessage(resumeText(r.e), {resume:true});" in _fn("resumeFromPause")
    assert "resume:!!(opts && opts.resume)" in _fn("sendMessage")
    assert 'const base = e && e.pause_kind==="operator_action" ? "Done. Continue" : "Reloaded. Continue";' in _fn("resumeText")
    # A free-text user_message does not settle the pause card.
    assert 'if(e.resumes) clearPendingReload("resumed", eventTime(e));' in APP


# ============================================================================ 5. streak and escalation
@needs_node
def test_the_streak_and_escalation_words():
    out = _node("\n".join([_decl("const PAUSE_STATE_TEXT"), _fn("pauseStatesText"), _fn("pauseOrdinal"),
                           _fn("pauseRoleTitle")]) + r"""
process.stdout.write(JSON.stringify({
  three: pauseStatesText(["no_debuggee", "no_debuggee", "no_debuggee"]),
  mixed: pauseStatesText(["no_debuggee", "unknown", "unknown", "weird<b>state"]),
  all: ["paused", "running", "no_debuggee", "terminated", "unknown", "not_checked"].map(v=>pauseStatesText([v])),
  keys: Object.keys(PAUSE_STATE_TEXT).sort(),
  gone: pauseStatesText(["not_needed", "unavailable", "alive"]),
  ord: [1, 2, 3, 4, 11, 12, 13, 21, 22, 23].map(pauseOrdinal),
  who: [pauseRoleTitle("dynamic"), pauseRoleTitle(null)]}));
""")
    assert out["three"] == "x64dbg reports no debuggee ×3"
    assert out["mixed"] == "x64dbg reports no debuggee; x64dbg state unknown ×2; weirdbstate"
    assert out["all"] == ["x64dbg reports the debuggee paused", "x64dbg reports the debuggee running",
                          "x64dbg reports no debuggee", "x64dbg reports the debuggee has terminated",
                          "x64dbg state unknown", "not checked"]
    from reforge.session import PAUSE_STATES
    assert out["keys"] == sorted(PAUSE_STATES), "the UI maps exactly the words the streak can carry"
    assert out["gone"] == "not_needed; unavailable; alive", "words the backend does not report are not mapped"
    assert out["ord"] == ["1st", "2nd", "3rd", "4th", "11th", "12th", "13th", "21st", "22nd", "23rd"]
    assert out["who"] == ["Dynamic", "The agent"]
    esc_item = _fn("escalationItem")
    assert "`${who} is stuck: asked you ${e.count} times to ${what}, nothing changed.`" in esc_item
    assert 'x.kind==="process_ended" ? "load the target" : "act"' in esc_item
    assert "Each time, ReTrace's debugger check read: " in esc_item
    assert "This usually means ReTrace cannot read the debugger's state, not that a step was missed." in esc_item
    for label in (">Check the debugger connection</button>", ">Try once more</button>", ">Stop and summarise</button>"):
        assert label in esc_item, label
    assert "api(`/api/projects/${pid}/pause/retry`, {method:\"POST\"})" in _fn("pauseRetry")
    streak = _fn("pauseStreakApply")
    assert "`Asked ${r.streak.count} times`" in _fn("paintReload")
    assert "First asked ${esc(clockText(st.first_at, false))} · last ${esc(clockText(st.last_at, false))}" in streak
    assert "Since the last request: ${esc(since)}" in streak and '"; nothing new recorded."' in streak
    assert "Earlier requests (${earlier.length})" in streak and "esc(visibleText(q.text))" in streak
    assert "const earlier=st.requests.slice(0, -1);" in streak, "the last request is the open pause's own"
    assert "Paused, resumed at ${esc(clockText(at, false))}" in _fn("pauseFoldEarlier")
    assert "asked again below" in _fn("pauseFoldEarlier")
    # The live pause carries its streak; no project fetch per pause, no deferred announcement.
    put = _fn("setPendingReload")
    assert "if(!restored) pauseStreakApply(r, e.pause_streak);" in put
    assert "`${pauseRoleTitle(role)} asked again (${pauseOrdinal(r.streak.count)} time)`" in put
    assert "pauseStreakFetch" not in APP and "deferAnnounce" not in APP
    assert 'case "awaiting_reload": setPendingReload(e, false); break;' in APP
    # One decision for a streak: the pause or the escalation, never both.
    signals = _fn("renderDecisionSignals")
    assert "(decisions.reload ? 1 : 0) + (decisions.escalation ? 1 : 0)" in signals
    assert "if(streak && streak.count>=PAUSE_CAP && !decisions.reload)" in _fn("reconcilePending")
    assert ('case "pause_escalated": setEscalation({role:e.role, kind:e.pause_kind, count:e.count, '
            'states:e.states, at:eventTime(e)}, false); break;') in APP


# ============================================================================ 6. approved and failed
@needs_node
def test_a_failed_approved_call_says_what_failed_escaped():
    out = _node("\n".join([_fn("icon") if "\nfunction icon(" in APP else "function icon(){ return ''; }",
                           _decl("const APPROVAL_OUTCOMES"), _fn("approvalOutcomeText"), _fn("approvalFailedHtml")]).replace(
        "DECISION_GONE", '"gone"').replace("DECISION_CLOSED", '"closed"') + r"""
const decisions = {failures: new Map([["a", {line: "Failed to spawn", count: 1}], ["b", {line: PAY, count: 3}],
  ["c", {line: "", count: 2}]])};
process.stdout.write(JSON.stringify({one: approvalOutcomeText("a", "failed"), three: approvalOutcomeText("b", "failed"),
  html: approvalFailedHtml(decisions.failures.get("b")), executed: approvalOutcomeText("a", "executed"),
  empty: approvalOutcomeText("c", "failed"), emptyHtml: approvalFailedHtml(decisions.failures.get("c"))}));
""".replace("PAY", json.dumps(PAYLOAD)))
    assert out["one"] == "Approved · failed: Failed to spawn"
    assert out["three"] == f"Approved · failed: {PAYLOAD} (failed 3 times in this turn)"
    assert "<img" not in out["html"] and "&lt;img src=x onerror=alert(1)&gt;" in out["html"]
    assert out["html"].startswith('Approved · failed: <code class="ap-res-err">')
    assert out["executed"] == "Approved: executed"
    assert out["empty"] == "Approved · failed: (no output) (failed 2 times in this turn)"
    assert out["emptyHtml"] == "Approved · failed: (no output) (failed 2 times in this turn)", "ReTrace's words, not mono"
    mark = _fn("markApprovalCard")
    assert '"The model was told the call failed and decides the next step."' in mark
    assert ">Show output</button>" in mark
    show = _fn("approvalShowOutput")
    assert "runSetOpen(block.__run, true)" in show and 'f.card.classList.add("open")' in show
    assert 'out.focus({preventScroll:true})' in show
    assert "line:visibleText(e.error_line), count:Number(e.failed_in_turn)" in _fn("decisionToolResult")
    assert "approvalOutcomeText(id, outcome)" in _fn("settleApproval"), "the drawer notice says the same"


# ============================================================================ CSP, tokens, owner rules, English
def test_the_new_code_keeps_to_the_csp_the_tokens_and_the_owner_rules():
    new = _SECTION + _FOLLOW + "\n".join(_fn(n) for n in (
        "renderUsage", "usageLastCallText", "clockText", "runCountCall", "runSpendText", "toolsLoaded",
        "runReadingInside", "approvalOutcomeText", "approvalFailedHtml", "approvalShowOutput", "addMsg"))
    assert not re.search(r"""\sstyle\s*=\s*["'\\$]""", new)
    assert not re.search(r"""\son[a-z]+\s*=\s*["'\\]""", new)
    assert "typeof" not in new, "no typeof guards for same-file symbols"
    assert not re.search(r"esc\((?:[^()]|\([^()]*\))*\)\.slice\(", new)
    for block in ("stream-wrap", "pauseLine", "wrapPop", "streamJump"):
        i = HTML.index(block)
        chunk = HTML[i - 200:i + 1600]
        assert "style=" not in chunk and not re.search(r"\son[a-z]+=", chunk), block
    for token in ("--jump-bg:", "--jump-decision:", "--on-jump-decision:", "--streak:", "--streak-soft:",
                  "--streak-line:", "--wrap-tone:", "--wrap-soft:", "--wrap-line:", "--on-wrap-tone:", "--summary-edge:"):
        assert token in CSS, token
    for rule in (".stream-jump{", ".stream-jump.is-decision{", ".usage-last{", ".run-spend{", ".run-tools{",
                 ".stop-split{", ".wrap-pop{", ".wrap-err{", ".wrap-go{", ".pause-line{", ".rw-streak{",
                 ".reload-wait.rw-folded{", ".pause-escalated{", ".msg.final-summary{", ".fs-title{",
                 ".ap-res-err{", ".ap-res-next{", ".reload-wait[data-settled]{"):
        assert rule in CSS, rule
    # New colours only through the batch-29 aliases of tested pairs: no literal colour in the block.
    block = CSS[CSS.index("CHAT AND CONTROL (batch 29)"):]
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(", block)


def test_the_new_text_is_english():
    from tests.test_localization_a11y import _IT_WORD
    new = _SECTION + _FOLLOW + _fn("usageLastCallText") + _fn("runSpendText") + _fn("approvalOutcomeText")
    strings = re.findall(r'"((?:[^"\\\n]|\\.){12,})"|`([^`]{12,})`', new)
    words = " ".join(a or b for a, b in strings)
    assert not _IT_WORD.search(words), _IT_WORD.search(words)
    chunk = HTML[HTML.index('<span class="stop-split">'):HTML.index('<button id="exportRawTop"')]
    assert not _IT_WORD.search(re.sub(r"<[^>]+>", " ", chunk))
