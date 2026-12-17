"""Batch 29 SPA in a real browser: following the stream, Stop and summarise, the pause streak and
the approved-and-failed line (contract docs/proposals/2026-12-17-batch29-contract.md, UI items;
acceptance in the UX spec of the same day).

Node cannot lay out a page, and "the view does not move" is a property of layout. These tests load
the real index.html, app.js, styles.css and palette.js in Chromium (Playwright) under the server's
own Content-Security-Policy, from a fake origin served by route interception: no ReTrace server,
no model, no network. The API answers are stubs shaped like the contract; events are fed to the
app's own `handle()`, exactly as the event stream would. Skipped when Playwright or its Chromium is
not installed.
"""
from __future__ import annotations

import json
import mimetypes
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "reforge" / "web"
ORIGIN = "http://retrace.test"

sync_api = pytest.importorskip("playwright.sync_api")


def _csp() -> str:
    from reforge.server import CONTENT_SECURITY_POLICY
    return CONTENT_SECURITY_POLICY


PID = "p29demo"
STATUS = {"provider": "openrouter", "llm_available": True, "llm_reachable": True, "model": "moonshotai/kimi-k2",
          "total_tools": 82, "safety_mode": "assisted", "deployment_profile": "workstation", "require_approval": True,
          "operating_profile": "frontier", "lang": "en", "auth_required": False, "servers": {}}
WHOAMI = {"subject": "local-operator", "display_name": "Local operator", "email": "", "roles": ["administrator"],
          "auth_method": "loopback", "is_local_operator": True, "sign_in_needed": False,
          "permissions": ["analysis:run", "project:read", "project:write", "project:create", "finding:write"],
          "deployment_profile": "workstation", "identity_provider": "local", "reviewer_name": ""}


def project_payload(pending=None, transcript=None, busy=False):
    return {"id": PID, "name": "client assessment", "target_path": None, "mode": "dynamic", "agent_mode": "team",
            "agent_mode_source": "project", "target_name": None, "busy": busy, "findings": [], "evidence": [],
            "static_strings": [], "static_imports": [], "string_overrides": {}, "llm_usage": [],
            "usage_summary": {}, "artifacts": [], "leads": [], "transcript": transcript or [],
            "as_of": 1.0, "pending": pending or {"approvals": [], "reload": None, "as_of": 1.0}}


class Page:
    """One page of the SPA with stubbed answers. `answers[(method, path)]` is a dict or a callable
    returning (status, body); `posts` records what the page sent."""

    def __init__(self, browser, theme="dark", width=1440, height=900):
        self.answers = {}
        self.posts = []
        self.errors = []
        self.project = project_payload()
        ctx = browser.new_context(viewport={"width": width, "height": height}, color_scheme=theme)
        ctx.add_init_script(f"try{{localStorage.setItem('reforge-theme', {json.dumps(theme)});}}catch(e){{}}")
        self.page = ctx.new_page()
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))
        self.page.on("console", lambda m: self.errors.append(m.text)
                     if m.type == "error" and "Content Security Policy" in m.text else None)
        self.page.route(ORIGIN + "/**", self._route)
        self.page.goto(ORIGIN + "/")
        self.wait("typeof sessionId !== 'undefined' && sessionId === %s" % json.dumps(PID))
        self.page.evaluate("switchTab('chat')")

    def _route(self, route):
        req = route.request
        url = req.url[len(ORIGIN):]
        path = url.split("?")[0]
        if path.startswith("/api/"):
            if req.method != "GET":
                try:
                    body = json.loads(req.post_data or "null")
                except ValueError:
                    body = req.post_data
                self.posts.append((req.method, path, body))
            status, body = self._answer(req.method, path)
            route.fulfill(status=status, content_type="application/json", body=json.dumps(body))
            return
        f = WEB / ("index.html" if path == "/" else path.lstrip("/"))
        if not f.is_file():
            route.fulfill(status=404, body="")
            return
        ctype = mimetypes.guess_type(str(f))[0] or "application/octet-stream"
        headers = {"content-security-policy": _csp()} if path == "/" else {}
        route.fulfill(status=200, content_type=ctype, body=f.read_bytes(), headers=headers)

    def _answer(self, method, path):
        a = self.answers.get((method, path))
        if callable(a):
            return a()
        if a is not None:
            return 200, a
        if path == "/api/status":
            return 200, STATUS
        if path == "/api/whoami":
            return 200, WHOAMI
        if path == "/api/projects" and method == "GET":
            return 200, {"projects": [{"id": PID, "name": "client assessment", "created": 1, "updated": 1,
                                       "owner": "local-operator", "findings": 0, "messages": 0, "usage": []}]}
        if path == f"/api/projects/{PID}":
            return 200, self.project
        if path.startswith("/api/stream/"):
            return 404, {"error": {"code": "not_found", "message": "no stream in this test"}}
        return 404, {"error": {"code": "not_found", "message": "not stubbed"}}

    def wait(self, expr):
        """Polls `expr` in the page. As a function: the CSP refuses the eval a string predicate needs."""
        self.page.wait_for_function(f"() => ({expr})")

    def ev(self, *events):
        self.page.evaluate("(evs) => { for(const e of evs) handle(e); }", list(events))

    def js(self, expr, arg=None):
        return self.page.evaluate(expr, arg)

    def frames(self, n=2):
        self.page.evaluate(f"() => new Promise(r => {{ let k={n}; const f=()=>(--k ? requestAnimationFrame(f) : r()); requestAnimationFrame(f); }})")


@pytest.fixture(scope="module")
def browser():
    try:
        pw = sync_api.sync_playwright().start()
    except Exception as exc:  # noqa: BLE001 - no driver: nothing to test here
        pytest.skip(f"Playwright did not start: {exc}")
    try:
        b = pw.chromium.launch()
    except Exception as exc:  # noqa: BLE001 - Chromium not installed
        pw.stop()
        pytest.skip(f"Chromium is not installed for Playwright: {exc}")
    yield b
    b.close()
    pw.stop()


@pytest.fixture()
def app(browser):
    p = Page(browser)
    yield p
    assert not p.errors, p.errors
    p.page.context.close()


def _fill(app, n=40):
    """A team turn with enough in it to scroll: a role block with tool cards and notes."""
    evs = [{"kind": "role_start", "role": "dynamic", "task": "Break on CreateProcessA and read its arguments.",
            "call_id": "c1", "ts": 10}]
    for i in range(n):
        evs.append({"kind": "tool_call", "tool": "x64dbg__ExecCommand", "args": {"command": f"bp 0x40{i:04x}"},
                    "role": "dynamic", "tool_call_id": f"t{i}", "ts": 11})
        evs.append({"kind": "tool_result", "tool": "x64dbg__ExecCommand", "text": f"ok {i}", "role": "dynamic",
                    "tool_call_id": f"t{i}", "ts": 11})
    evs.append({"kind": "role_end", "role": "dynamic", "call_id": "c1", "summary": "Done.", "tool_calls": n, "ts": 12})
    for i in range(30):
        evs.append({"kind": "assistant", "text": f"Lead message {i}: the call site at 0x401{i:03x} reads its argument from the command line."})
    app.ev(*evs)
    app.frames()


def _scroll_up(app, px=600):
    app.page.hover("#stream")
    app.page.mouse.wheel(0, -px)
    app.wait("!follow.pinned")
    app.frames(3)


def _top(app):
    return app.js("stream.scrollTop")


def _first_visible_top(app):
    return app.js("""() => { const v = stream.getBoundingClientRect().top + 1;
      const el = [...stream.querySelectorAll('.msg, .tool, .run-head, .note')].find(e => e.getBoundingClientRect().bottom > v);
      return [el.textContent.slice(0, 40), el.getBoundingClientRect().top]; }""")


# ============================================================================ 2. pinned autoscroll
def test_reading_up_during_a_streamed_answer_keeps_the_view_still_and_counts_what_is_new(app):
    _fill(app)
    app.ev({"kind": "assistant_delta", "text": "Streaming "})
    app.frames()
    _scroll_up(app)
    before = _top(app)
    for i in range(50):
        app.ev({"kind": "assistant_delta", "text": f"token{i} " * 6 + ("\n\n" if i % 7 == 0 else "")})
        app.frames(1)
    app.frames()
    assert abs(_top(app) - before) <= 2, (before, _top(app))
    jump = app.page.locator("#streamJump")
    assert jump.is_visible()
    text = jump.inner_text()
    assert text.startswith("↓") and "new" in text
    n = int(text.split()[1])
    assert n > 0
    label = jump.get_attribute("aria-label")
    assert label == f"{n} new message{'s' if n != 1 else ''}"
    assert jump.get_attribute("aria-controls") == "stream"
    assert app.js("$('#streamLive').textContent") == "New messages below"


def test_at_the_bottom_new_content_follows_and_no_button_shows(app):
    _fill(app)
    for i in range(30):
        app.ev({"kind": "assistant_delta", "text": f"line {i}\n\n"})
        app.frames(1)
    app.frames()
    assert app.js("stream.scrollHeight - stream.scrollTop - stream.clientHeight") <= 2
    assert not app.page.locator("#streamJump").is_visible()


def test_the_button_and_end_jump_to_the_bottom_and_focus_the_composer(app):
    _fill(app)
    _scroll_up(app)
    app.ev({"kind": "assistant", "text": "One more message."})
    app.page.click("#streamJump")
    app.wait("stream.scrollHeight - stream.scrollTop - stream.clientHeight <= 2")
    assert not app.page.locator("#streamJump").is_visible()
    assert app.js("document.activeElement.id") == "input"
    # End, with focus in the stream.
    _scroll_up(app)
    app.ev({"kind": "assistant", "text": "And another."})
    app.page.focus("#stream")
    app.page.keyboard.press("End")
    app.wait("stream.scrollHeight - stream.scrollTop - stream.clientHeight <= 2")
    assert app.js("follow.pinned") is True
    assert app.js("document.activeElement.id") == "input"
    # The live region speaks once per unpinned stretch, not per item.
    _scroll_up(app)
    app.js("$('#streamLive').textContent = ''")
    app.ev({"kind": "assistant", "text": "a"}, {"kind": "assistant", "text": "b"})
    assert app.js("$('#streamLive').textContent") == "New messages below"
    app.js("$('#streamLive').textContent = ''")
    app.ev({"kind": "assistant", "text": "c"})
    assert app.js("$('#streamLive').textContent") == ""


def test_an_approval_while_unpinned_does_not_move_the_view_and_the_button_leads_to_deny(app):
    _fill(app)
    _scroll_up(app)
    before = _top(app)
    app.ev({"kind": "awaiting_approval", "approval_id": "ap1", "tool": "x64dbg__DebugRun", "args": {},
            "reason": "Runs the target", "risk_level": "HIGH", "requested_at": 20, "ts": 20})
    app.frames()
    assert abs(_top(app) - before) <= 2
    jump = app.page.locator("#streamJump")
    assert "Decision waiting" in jump.inner_text()
    assert jump.get_attribute("aria-label").startswith("Decision waiting, ")
    assert "is-decision" in jump.get_attribute("class")
    jump.click()
    assert app.js("document.activeElement.classList.contains('ap-deny')") is True


def test_a_block_that_folds_above_the_view_moves_nothing_on_screen(app):
    evs = [{"kind": "role_start", "role": "static", "task": "Map the sinks.", "call_id": "s1", "ts": 10}]
    for i in range(25):
        evs.append({"kind": "tool_call", "tool": "ghidra__decompile_function", "args": {"name": f"f{i}"},
                    "role": "static", "tool_call_id": f"g{i}", "ts": 11})
    app.ev(*evs)
    # The lead's text below the block, long enough to read without the block in view.
    app.ev(*[{"kind": "note", "text": f"note {i}"} for i in range(1)])
    app.js("runLive = null")   # the lead speaks after the role (as role_end would leave it)
    app.ev(*[{"kind": "assistant", "text": f"Lead paragraph {i}. " * 8} for i in range(40)])
    app.frames()
    # Read somewhere in the middle of the lead's text, the block entirely above.
    app.js("stream.scrollTop = stream.scrollHeight - stream.clientHeight - 900")
    app.page.hover("#stream")
    app.page.mouse.wheel(0, -50)
    app.wait("!follow.pinned")
    app.frames(3)
    assert app.js("document.querySelector('.run-block').getBoundingClientRect().bottom < stream.getBoundingClientRect().top")
    label, top = _first_visible_top(app)
    app.ev({"kind": "role_end", "role": "static", "call_id": "s1", "summary": "Three sinks.", "tool_calls": 25, "ts": 30})
    app.frames()
    assert app.js("document.querySelector('.run-body').hidden") is True, "it folded"
    label2, top2 = _first_visible_top(app)
    assert label2 == label and abs(top2 - top) <= 2, (label, top, label2, top2)


def test_sending_a_message_always_ends_at_the_bottom(app):
    app.answers[("POST", "/api/message")] = {"ok": True}
    _fill(app)
    _scroll_up(app)
    app.js("setIdle()")
    app.page.fill("#input", "Look at the second call site.")
    app.page.press("#input", "Enter")
    app.frames()
    assert app.js("stream.scrollHeight - stream.scrollTop - stream.clientHeight") <= 2
    assert app.js("follow.pinned") is True
    sent = [b for m, p, b in app.posts if p == "/api/message"]
    assert sent and sent[-1]["text"] == "Look at the second call site."
    assert sent[-1]["resume"] is False and sent[-1]["launch"] is False, "typed text is neither"


def test_the_buttons_that_start_an_analysis_send_launch(app):
    app.answers[("POST", "/api/message")] = {"ok": True}
    app.page.locator('.launch-btn[data-launch="dynamic"]').click()
    app.wait("$('#stopBtn').hidden === false")
    app.js("setIdle()")
    app.js("findingsData.push({id: 'F-0001', title: 'CreateProcessA with an unquoted path'})")
    app.js("switchTab('findings')")
    app.page.locator("#validateAll").click()
    app.js("setIdle()")
    sent = [b for m, p, b in app.posts if p == "/api/message"]
    assert len(sent) == 2 and all(b["launch"] is True and b["resume"] is False for b in sent)


# ============================================================================ 1. costs out of the stream
def test_priced_calls_add_nothing_to_the_stream_and_the_panel_has_the_last_call(app):
    app.ev({"kind": "role_start", "role": "dynamic", "task": "t", "call_id": "c1", "ts": 10})
    total = 0.0
    for i in range(20):
        total += 0.0021
        app.ev({"kind": "usage", "last": {"ts": 1797512400 + i, "provider": "openrouter", "model": "moonshotai/kimi-k2",
                                          "role": "dynamic", "usage": {"input_tokens": 12000 + i, "output_tokens": 300},
                                          "estimated_cost_usd": 0.0021, "cost_note": "provider_reported"},
                "summary": {"calls": i + 1, "estimated_cost_usd": round(total, 6), "input_tokens": 1, "output_tokens": 1,
                            "models": [{"provider": "openrouter", "model": "moonshotai/kimi-k2", "calls": i + 1}],
                            "latest": {"provider": "openrouter", "model": "moonshotai/kimi-k2"},
                            "by_role": {"dynamic": {"calls": i + 1, "estimated_cost_usd": round(total, 6),
                                                    "models": [{"provider": "openrouter", "model": "moonshotai/kimi-k2"}]}}}})
    assert app.js("stream.querySelectorAll('.note').length") == 0
    assert "$0.0420" in app.page.locator("#costBadge").inner_text()
    assert app.page.locator(".run-spend").inner_text() == "20 calls · $0.0420 so far"
    app.page.click("#costBadge")
    last = app.page.locator(".usage-last").inner_text()
    assert last.startswith("Last call: dynamic · OpenRouter · moonshotai/kimi-k2 · $0.002100 as reported by OpenRouter · "
                           "12,019 input / 300 output tokens · ")
    # A fallback inside the live block: marked on it, no stream note.
    app.ev({"kind": "usage", "last": {"ts": 1797512500, "provider": "local", "model": "qwen3:8b", "role": "dynamic",
                                      "usage": {}, "estimated_cost_usd": None, "cost_note": "local_compute",
                                      "fallback_from": "openrouter:moonshotai/kimi-k2"},
            "summary": {"calls": 21, "estimated_cost_usd": round(total, 6), "local_calls": 1}})
    assert app.js("stream.querySelectorAll('.note').length") == 0
    assert app.page.locator(".run-fb").is_visible()


# ============================================================================ 3. stop and summarise
def test_stop_and_summarise_confirms_sends_the_note_and_shows_the_final_summary(app):
    app.answers[("POST", f"/api/projects/{PID}/wrap_up")] = lambda: (202, {"closed": ["dynamic"], "withdrawn": 1})
    app.ev({"kind": "role_start", "role": "dynamic", "task": "t", "call_id": "c1", "ts": 10},
           {"kind": "role_end", "role": "dynamic", "call_id": "c1", "paused": True, "summary": "PAUSED", "ts": 11})
    app.js("setBusy('Working…')")
    assert " ".join(app.page.locator("#stopBtn").text_content().split()) == "Stop (keep paused work)"
    wrap = app.page.locator("#wrapBtn")
    assert wrap.is_visible()
    wrap.click()
    pop = app.page.locator("#wrapPop")
    assert pop.is_visible() and app.js("document.activeElement.id") == "wrapNote"
    assert app.page.locator("#wrapTitle").inner_text() == "End the analysis and write the summary?"
    assert app.page.locator("#wrapText").inner_text() == (
        "ReTrace stops the running step, closes 1 paused or pending delegation (dynamic), and asks the lead "
        "for one final summary with no tools. Nothing else runs.")
    # Esc cancels and gives focus back.
    app.page.keyboard.press("Escape")
    assert not pop.is_visible() and app.js("document.activeElement.id") == "wrapBtn"
    wrap.click()
    app.page.keyboard.type("Say which call sites stay open.")
    app.page.keyboard.press("Enter")
    app.wait("$('#wrapPop').hidden")
    assert app.posts[-1] == ("POST", f"/api/projects/{PID}/wrap_up", {"note": "Say which call sites stay open."})
    assert app.js("$('#statusText').textContent") == "Writing the final summary (no tools)…"
    assert not wrap.is_visible() and app.page.locator("#stopBtn").is_visible()
    app.ev({"kind": "wrap_up_started", "closed": ["dynamic"], "withdrawn": 1},
           {"kind": "assistant", "text": "**Examined:** CreateProcessA call sites.", "final_summary": True, "source": "model"},
           {"kind": "wrap_up_done"})
    assert "Closed: you ended the analysis." in app.page.locator(".run-block").inner_text()
    assert "paused, then closed by you" in app.page.locator(".run-meta").inner_text()
    fs = app.page.locator(".msg.final-summary")
    assert fs.locator(".fs-title").inner_text().lower() == "final summary"
    assert fs.locator(".fs-who").inner_text() == "Written by the lead AI model, with no tools."
    app.ev({"kind": "assistant", "text": "Findings: none confirmed.", "final_summary": True, "source": "retrace"})
    assert app.page.locator(".msg.fs-retrace .fs-who").inner_text() == \
        "Written by ReTrace from the project record (the model did not answer)"
    assert not wrap.is_visible(), "nothing paused any more, the turn is over"


def test_a_refused_wrap_up_says_why_inline(app):
    app.answers[("POST", f"/api/projects/{PID}/wrap_up")] = lambda: (409, {"error": {"code": "wrap_up_running", "message": "x"}})
    app.js("setBusy('Working…')")
    app.page.click("#wrapBtn")
    app.page.click("#wrapGo")
    err = app.page.locator("#wrapErr")
    err.wait_for(state="visible")
    assert err.inner_text() == "Not stopped: a final summary is already being written. Try again."
    assert err.get_attribute("role") == "alert"
    assert app.page.locator("#wrapGo").inner_text() == "Stop and summarise"


# ============================================================================ 4-5. pauses
_PAUSE = {"reason": "Reload the target in x64dbg", "next_plan": "Break on CreateProcessA", "pause_kind": "process_ended",
          "verified": True, "role_task": "t"}


def _pause(app, at, role="dynamic", streak=None):
    app.ev({"kind": "awaiting_reload", **_PAUSE, "role": role, "requested_at": at, "ts": at, "pause_streak": streak})


def _holds(app, at, role="dynamic", streak=None):
    """The server's pending list while the pause requested at `at` is open (read on `done`)."""
    app.project = project_payload(pending={"approvals": [], "as_of": at, "pause_streak": streak,
                                           "reload": {**_PAUSE, "role": role, "requested_at": at}})


def test_a_typed_instruction_keeps_the_pause_open_and_the_button_resumes(app):
    app.answers[("POST", "/api/message")] = {"ok": True}
    app.ev({"kind": "role_start", "role": "dynamic", "task": "t", "call_id": "c1", "ts": 10})
    _holds(app, 20)
    _pause(app, 20)
    app.ev({"kind": "role_end", "role": "dynamic", "call_id": "c1", "paused": True, "ts": 21}, {"kind": "done", "ts": 22})
    line = app.page.locator("#pauseLine")
    assert line.is_visible()
    assert line.inner_text().startswith("Dynamic is paused. A message here goes to the lead as an instruction; "
                                        "the request stays open. To continue, press \"I've reloaded the target, resume\". "
                                        "To end, use Stop and summarise.")
    app.ev({"kind": "user_message", "text": "stop the analysis and make a summary", "resumes": False, "ts": 30})
    assert app.page.locator(".reload-wait:not([data-settled])").count() == 1, "an instruction does not settle it"
    # The server decides: even the button's own words, re-sent from the resend icon, are not a
    # resume unless the server says so.
    app.ev({"kind": "user_message", "text": "Reloaded. Continue with the dynamic role.", "resumes": False, "ts": 30.5})
    assert app.page.locator(".reload-wait:not([data-settled])").count() == 1
    app.ev({"kind": "user_message", "text": "  Done. ", "resumes": True, "ts": 31})
    assert app.page.locator(".reload-wait:not([data-settled])").count() == 0, "a resume the server marks settles it"
    _holds(app, 40)
    _pause(app, 40)
    app.ev({"kind": "done", "ts": 41})
    app.frames()
    resume = app.page.locator(".reload-wait:not([data-settled]) .rw-resume")
    resume.click()
    app.wait("decisions.reload && decisions.reload.resuming")
    sent = [b for m, p, b in app.posts if p == "/api/message"][-1]
    assert sent["resume"] is True and sent["launch"] is False and sent["text"] == "Reloaded. Continue with the dynamic role."
    # Accepted, not yet settled: the card says so and cannot be pressed twice; the echo settles it.
    card = app.page.locator(".reload-wait:not([data-settled])")
    assert card.locator(".rw-status").inner_text() == "Resuming…" and resume.is_disabled()
    app.ev({"kind": "user_message", "text": "Reloaded. Continue with the dynamic role.", "resumes": True, "ts": 50})
    assert app.js("decisions.reload") is None
    assert app.page.locator(".reload-wait:not([data-settled])").count() == 0


def _streak(n, ats):
    """The server's streak view after the n-th identical request (agent.note_pause_request)."""
    texts = ("Reload the target", "Reload it again", "Reload once more")
    return {"role": "dynamic", "kind": "process_ended", "count": n, "first_at": ats[0], "last_at": ats[n - 1],
            "states": ["no_debuggee"] * n, "requests": [{"at": ats[k], "text": texts[k]} for k in range(n)]}


def test_a_repeat_is_one_live_card_then_the_escalation_and_the_pill_stays_at_one(app):
    """The real sequence: the 1st and 2nd requests pause (the 2nd card says "Asked 2 times"); the
    3rd is refused by the server and arrives as pause_escalated, never as a third live card."""
    t0 = 1797512400
    ats = (t0, t0 + 240, t0 + 420)
    for n in (1, 2):
        at = ats[n - 1]
        app.ev({"kind": "role_start", "role": "dynamic", "task": "t", "call_id": f"c{n}", "ts": at - 1})
        app.ev({"kind": "tool_call", "tool": "x64dbg__x64dbg_state", "args": {}, "role": "dynamic", "ts": at - 1})
        _holds(app, at, streak=_streak(n, ats))
        _pause(app, at, streak=_streak(n, ats))
        app.ev({"kind": "role_end", "role": "dynamic", "call_id": f"c{n}", "paused": True, "ts": at + 1},
               {"kind": "done", "ts": at + 2})
        app.frames()
        assert app.js("$('#decisionPillText').textContent") == "Waiting for you · 1"
        if n == 1:
            assert app.page.locator(".reload-wait .rw-asked").first.is_hidden(), "a first request has no count"
            app.ev({"kind": "user_message", "text": "Reloaded. Continue with the dynamic role.", "resumes": True,
                    "ts": at + 5})
    live = app.page.locator(".reload-wait:not([data-settled])")
    assert live.count() == 1
    assert live.locator(".rw-asked").inner_text() == "Asked 2 times"
    assert live.locator(".rw-since").inner_text() == \
        "Since the last request: 0 model steps, 1 tool call (x64dbg_state); nothing new recorded."
    assert live.locator(".rw-earlier summary").inner_text() == "Earlier requests (1)"
    live.locator(".rw-earlier summary").click()
    assert [t.inner_text() for t in live.locator(".rw-said").all()] == ["Reload the target"], "not this pause's own"
    folded = app.page.locator(".reload-wait.rw-folded")
    assert folded.count() == 1 and "asked again below" in folded.first.inner_text()
    assert app.js("$('#decisionLive').textContent") == "Dynamic asked again (2nd time)"
    # Resumed, the role asks a third time: refused, escalated.
    app.ev({"kind": "user_message", "text": "Reloaded. Continue with the dynamic role.", "resumes": True, "ts": ats[1] + 5},
           {"kind": "role_start", "role": "dynamic", "task": "t", "call_id": "c3", "ts": ats[2] - 1},
           {"kind": "pause_escalated", "role": "dynamic", "pause_kind": "process_ended", "count": 3,
            "states": ["no_debuggee"] * 3, "ts": ats[2]})
    assert app.page.locator(".reload-wait:not([data-settled])").count() == 0
    assert app.page.locator(".reload-wait.rw-folded").count() == 2
    assert app.page.locator("#stream .pause-escalated").count() == 1
    assert app.js("$('#decisionPillText').textContent") == "Waiting for you · 1"
    assert app.page.locator(".rw-asked:visible").count() == 0, "never \"Asked 3 times\" on a live card"


def test_a_role_closed_by_stop_and_summarise_is_not_paused_after_a_reload(app):
    """The transcript role item's `closed`: shown closed, folded, never listed as paused work."""
    app.project = project_payload(transcript=[
        {"t": "user", "text": "Validate the CreateProcessA call site."},
        {"t": "role", "role": "dynamic", "task": "Break on CreateProcessA", "status": "paused", "call_id": "c1",
         "summary": "PAUSED", "closed": "operator_wrap_up"},
        {"t": "role", "role": "reconstruct", "task": "Rebuild the parser", "status": "paused", "call_id": "c2",
         "summary": "PAUSED", "closed": None}])
    app.js(f"openProject({json.dumps(PID)})")
    app.wait("stream.querySelectorAll('.run-block').length === 2")
    blocks = app.page.locator(".run-block")
    assert "paused, then closed by you" in blocks.nth(0).locator(".run-meta").inner_text()
    assert app.js("stream.querySelectorAll('.run-block')[0].__run.closed") is True
    assert app.js("stream.querySelectorAll('.run-block')[1].__run.closed") is False
    assert app.js("wrapPausedRoles()") == ["reconstruct"]
    app.js("setBusy('Working…')")
    app.page.click("#wrapBtn")
    assert app.page.locator("#wrapText").inner_text() == (
        "ReTrace stops the running step, closes 1 paused or pending delegation (reconstruct), and asks the lead "
        "for one final summary with no tools. Nothing else runs.")


def test_a_single_agent_pause_is_cleared_not_closed(app):
    app.js("currentAgentMode = 'single'")
    _holds(app, 20, role=None)
    _pause(app, 20, role=None)
    app.ev({"kind": "done", "ts": 21})
    app.frames()
    wrap = app.page.locator("#wrapBtn")
    assert wrap.is_visible(), "idle with a paused agent: Stop and summarise stands alone"
    wrap.click()
    assert app.page.locator("#wrapText").inner_text() == (
        "ReTrace clears the agent's pause, and asks the agent for one final summary with no tools. Nothing else runs.")


def test_the_escalation_card_offers_three_ways_out_and_retry_calls_the_route(app):
    app.answers[("POST", f"/api/projects/{PID}/pause/retry")] = lambda: (202, {"ok": True})
    app.ev({"kind": "role_start", "role": "dynamic", "task": "t", "call_id": "c3", "ts": 299},
           {"kind": "pause_escalated", "role": "dynamic", "pause_kind": "process_ended", "count": 3,
            "states": ["no_debuggee", "no_debuggee", "no_debuggee"], "ts": 300})
    card = app.page.locator("#stream .pause-escalated")
    assert card.locator("strong").inner_text() == \
        "Dynamic is stuck: asked you 3 times to load the target, nothing changed."
    assert "Each time, ReTrace's debugger check read: x64dbg reports no debuggee ×3." in card.inner_text()
    assert [b.inner_text() for b in card.locator(".rw-actions button").all()] == \
        ["Check the debugger connection", "Try once more", "Stop and summarise"]
    assert app.js("$('#decisionPillText').textContent") == "Waiting for you · 1"
    card.locator(".esc-retry").click()
    app.wait("!decisions.escalation")
    assert app.posts[-1][:2] == ("POST", f"/api/projects/{PID}/pause/retry")
    assert app.page.locator("#decisionPill").is_hidden()


# ============================================================================ 6. approved and failed
def test_an_approved_call_that_failed_says_what_failed_and_shows_its_output(app):
    app.answers[("POST", "/api/approve")] = {"ok": True}
    app.ev({"kind": "role_start", "role": "dynamic", "task": "t", "call_id": "c1", "ts": 10},
           {"kind": "tool_call", "tool": "frida__trace", "args": {"target": "x"}, "role": "dynamic", "tool_call_id": "f1",
            "gated": True, "ts": 11},
           {"kind": "awaiting_approval", "approval_id": "ap1", "tool": "frida__trace", "args": {"target": "x"},
            "role": "dynamic", "reason": "Runs the target", "risk_level": "HIGH", "requested_at": 12, "ts": 12})
    app.page.locator("#stream .approval-card .ap-approve").click()
    app.wait("decisions.running")
    app.ev({"kind": "tool_result", "tool": "frida__trace", "text": "Failed to spawn: unable to find executable\nat line 2",
            "is_error": True, "role": "dynamic", "tool_call_id": "f1", "error_line": "Failed to spawn: unable to find executable",
            "failed_in_turn": 3, "ts": 13})
    res = app.page.locator("#stream .approval-card .ap-resolved")
    assert res.locator(".ap-res-line").inner_text() == \
        "Approved · failed: Failed to spawn: unable to find executable (failed 3 times in this turn)"
    assert app.page.locator("#stream .approval-card .ap-res-next").inner_text() == \
        "The model was told the call failed and decides the next step."
    assert app.js("document.querySelector('.tool').classList.contains('open')") is False
    res.locator(".ap-show-output").click()
    assert app.js("document.activeElement.classList.contains('tool-out')") is True
    assert app.js("document.activeElement.closest('.tool').classList.contains('open')") is True
    assert "Failed to spawn" in app.js("document.activeElement.textContent")


# ============================================================================ accessibility
def test_the_new_controls_are_named_and_reachable_by_keyboard(app):
    _fill(app)
    _scroll_up(app)
    app.ev({"kind": "assistant", "text": "x"})
    # The jump button is right after the stream (and what the stream holds) in the tab order.
    app.js("[...stream.querySelectorAll('button')].filter(b => b.getClientRects().length).pop().focus()")
    app.page.keyboard.press("Tab")
    assert app.js("document.activeElement.id") == "streamJump"
    names = app.js("""() => ['#stream', '#streamJump', '#wrapBtn', '#stopBtn', '#wrapNote'].map(s => {
        const el = document.querySelector(s);
        return [s, el.getAttribute('aria-label') || el.labels?.[0]?.textContent || el.textContent.trim()]; })""")
    for sel, name in names:
        assert name.strip(), sel
    assert app.js("document.querySelector('#stream').getAttribute('role')") == "region"
