"""Batch 30 SPA in a real browser: inputs at runtime (contract
docs/proposals/2026-12-17-batch30-contract.md, UI items 1-7, with the owner's and the lead's
additions: the run folder path always shown, the run copy's path and "Open this file in x64dbg"
when `reaches == "no"`, the remote banner only as the fallback).

The real index.html, app.js, styles.css and palette.js load in Chromium under the server's own
Content-Security-Policy, from a fake origin (the Page of tests/test_ui_batch29_browser.py): no
ReTrace server, no model, no network. Events go to the app's own `handle()`; the API answers are
stubs shaped like B5-B7 (SHAPES in tests/test_ui_batch30.py lists what the UI assumes beyond them).
Skipped when Playwright or its Chromium is not installed.
"""
from __future__ import annotations

import copy
import json

import pytest

from tests.test_ui_batch29_browser import PID, Page, browser  # noqa: F401 - `browser` is a fixture

#: A fake Windows workspace; `\u1234` is a backslash-u sequence that must stay as typed.
RUN_FOLDER = "C:\\Users\\u1234\\ReTrace\\workspace\\" + PID + "\\run"
RUN_COPY = RUN_FOLDER + "\\target.exe"
PAYLOAD = '"><img src=x onerror=alert(1)><script>alert(2)</script>'
#: A right-to-left override inside a file name: shown as ⟨U+202E⟩, never applied.
BIDI_NAME = "license\u202Etxt.cfg"
BIDI_PURPOSE = "Check that the parser accepts \u2066the header\u2069 " + PAYLOAD
SHA_A = "9f2c4e1ab07d33c1e5f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8"
SHA_B = "0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c"
ARGS = ["-mode", "batch", "-in", "C:\\data dir\\input.dat", "-v", "--", "a\u202Eb", PAYLOAD, "x"]


def approval(kind, ri, tool, args, aid=None, **extra):
    e = {"kind": "awaiting_approval", "approval_id": aid or f"ap-{kind}", "tool": tool, "args": args,
         "risk_level": "MEDIUM", "risk_class": "write_or_patch", "role": "dynamic",
         "reason": "Writes the debuggee's memory or the operator's setup.",
         "consequence": "Approving lets the dynamic role make this one change; nothing else runs.",
         "runtime_input": ri, "requested_at": 20, "ts": 20}
    e.update(extra)
    return e


def cmd_card(args=None):
    a = ARGS if args is None else args
    return approval("command_line", {"kind": "command_line", "args": a, "length": 87},
                    "x64dbg__SetDebuggeeCommandLine", {"args": a})


def disable_card():
    rows = [{"addr": "0x40151a", "module": "target.exe", "type": "software", "foreign": False},
            {"addr": "0x77783730", "module": "kernel32.dll", "type": "software", "foreign": True},
            {"addr": "0x77795150", "module": "kernel32.dll" + PAYLOAD, "type": "hardware", "foreign": True}]
    return approval("disable_breakpoints", {"kind": "disable_breakpoints", "rows": rows},
                    "x64dbg__DisableBreakpoints", {"addrs": [r["addr"] for r in rows]})


def staged_ri(reaches="yes_x64dbg", **over):
    ri = {"kind": "staged_file", "name": BIDI_NAME, "size": 2048, "sha256": SHA_A, "source": "text",
          "purpose": BIDI_PURPOSE, "reaches": reaches,
          "preview_text": "[header]\r\nversion=3\r\nkey=" + PAYLOAD + "\r\n", "preview_cut": True,
          "run_folder": RUN_FOLDER, "run_copy_path": RUN_COPY}
    ri.update(over)
    return ri


def staged_card(reaches="yes_x64dbg", aid=None, **over):
    ri = staged_ri(reaches, **over)
    return approval("staged_file", ri, "stage_input_file", {"name": ri["name"], "text": "…", "purpose": ri["purpose"]},
                    aid=aid or f"ap-staged-{reaches}")


def state(reaches="yes_x64dbg", files=2, cmd=True, verified=True, pid=4242, debuggee_pid=4242):
    """The `runtime_inputs` event: the B6 state plus input_id, reaches, run_folder, run_copy_path
    and debuggee_pid."""
    staged = [{"name": "data.cfg", "size": 412, "sha256": SHA_A, "source": "text",
               "purpose": "argv parser opens it beside the executable", "staged_at": 1797512400, "role": "dynamic",
               "target_sha256": SHA_B},
              {"name": BIDI_NAME, "size": 16, "sha256": SHA_B, "source": "hex", "purpose": PAYLOAD,
               "staged_at": 1797512700, "role": "dynamic", "target_sha256": SHA_B}][:files]
    return {"kind": "runtime_inputs",
            "command_line": {"args": ARGS, "command_line": "\"" + RUN_COPY + "\" " + " ".join(ARGS), "pid": pid,
                             "verified": verified, "set_at": 1797512300, "role": "dynamic"} if cmd else None,
            "staged": staged, "tried": [], "input_id": "I-1a2b3c4d", "reaches": reaches,
            "run_folder": RUN_FOLDER, "run_copy_path": RUN_COPY, "debuggee_pid": debuggee_pid, "ts": 30}


def plan_view(inputs, state_="proposed"):
    return {"plan_id": "P-5e6f7a8b", "finding_id": "F-0003", "hypothesis": "The parser copies argv[4] into a 64-byte stack buffer.",
            "target_sha256": SHA_B, "image_verified": True, "image_name": "target.exe", "runs_target": True,
            "unisolated_reason": "", "reads_note": "", "breakpoints": ["0x401a2c"],
            "reads": [{"expr": "esp", "max_bytes": 256}], "tools": ["BreakAndInspect"], "max_runs": 3,
            "runs_used": 1, "expires_at": "2099-01-01T00:00:00Z", "state": state_, "inputs": inputs}


PLAN_INPUTS = {"input_id": "I-1a2b3c4d", "command_line": {"args": ARGS[:5], "verified": True},
               "staged": [{"name": "data.cfg", "size": 412, "sha256": SHA_A}]}


@pytest.fixture()
def app(browser):  # noqa: F811 - the fixture imported above
    p = Page(browser)
    yield p
    assert not p.errors, p.errors
    p.page.context.close()


def _card(app, kind):
    # The chat's copy; the decision drawer holds a second one, hidden while it is closed.
    return app.page.locator(f'#stream .approval-card[data-input="{kind}"]').last


def _no_live_markup(app, sel):
    """No element the model's text could have made: no img, no script, no onerror anywhere in `sel`."""
    return app.js("""(sel) => { const r = document.querySelector(sel); return r ? r.querySelectorAll('img, script, [onerror]').length : -1; }""", sel)


# ============================================================================ 1. command line card
def test_the_command_line_card_lists_each_argument_in_order_as_data(app):
    app.ev(cmd_card())
    card = _card(app, "command_line")
    assert card.is_visible()
    items = card.locator("ol.ap-argv > li")
    assert items.count() == len(ARGS)
    assert items.nth(0).locator(".ap-argn").inner_text() == "argv[1]"
    assert items.nth(8).locator(".ap-argn").inner_text() == "argv[9]"
    assert items.nth(3).locator("code").inner_text() == "C:\\data dir\\input.dat"
    assert items.nth(6).locator("code").inner_text() == "a⟨U+202E⟩b"
    assert items.nth(7).locator("code").inner_text() == PAYLOAD
    assert _no_live_markup(app, '#stream .approval-card[data-input="command_line"]') == 0
    label = card.locator("ol.ap-argv").get_attribute("aria-label")
    assert label == f"Arguments the program will read, in order ({len(ARGS)})"
    text = card.inner_text()
    assert "Program\nthe file x64dbg is debugging, as x64dbg names it" in text
    assert "87 characters" in text
    assert "Written by the AI model, not verified." in text
    assert ("Changes the command line of the process paused in x64dbg, before it starts. "
            "The program reads these arguments when it runs.") in text
    # The generic payload block would repeat the arguments: hidden for this card.
    assert card.locator(".ap-command").count() == 0
    assert "Set the command line of the program paused in x64dbg" in text
    # Deny holds focus, as on every approval card.
    assert app.js("document.activeElement.classList.contains('ap-deny')") is True


def test_an_empty_argument_list_says_it_clears_the_arguments(app):
    app.ev(cmd_card([]))
    card = _card(app, "command_line")
    assert card.locator("ol.ap-argv").count() == 0
    assert "(none: clears the arguments)" in card.inner_text()


# ============================================================================ 2. disable breakpoints card
def test_the_disable_card_is_a_captioned_table_of_who_set_each_breakpoint(app):
    app.ev(disable_card())
    card = _card(app, "disable_breakpoints")
    table = card.locator("table.ap-bp-tbl")
    assert table.locator("caption").inner_text() == "Breakpoints to disable (3)"
    heads = table.locator("thead th").all_text_contents()
    assert [h.strip() for h in heads] == ["Address", "Module", "Type", "Set by"]
    rows = table.locator("tbody tr")
    assert rows.count() == 3
    assert rows.nth(0).locator("td").all_inner_texts() == ["0x40151a", "target.exe", "software", "this project"]
    assert rows.nth(1).locator("td").last.inner_text() == "an earlier x64dbg session"
    assert rows.nth(2).locator("td").nth(1).inner_text() == "kernel32.dll" + PAYLOAD
    assert _no_live_markup(app, '#stream .approval-card[data-input="disable_breakpoints"]') == 0
    assert ("They stay in x64dbg's breakpoint list, disabled; you can turn them on again in x64dbg's "
            "Breakpoints tab.") in card.inner_text()
    assert "Disable 3 breakpoints in x64dbg" in card.inner_text()


# ============================================================================ 3. staged-file card
REACHES_TEXT = {
    "yes_x64dbg": "Yes: x64dbg runs the run copy from this folder.",
    "yes_frida": "Yes: Frida starts the run copy in this folder.",
    "no": "No: x64dbg runs the target from another folder on this machine.",
    "operator": "x64dbg runs on another machine. After approving, download the file from Runtime inputs and copy it beside the target there.",
    "unknown": "Not known yet: no debugger reading.",
}


@pytest.mark.parametrize("reaches", list(REACHES_TEXT))
def test_the_staged_file_card_says_whether_the_file_reaches_the_target(app, reaches):
    app.ev(staged_card(reaches))
    card = _card(app, "staged_file")
    text = card.inner_text()
    assert REACHES_TEXT[reaches] in text
    assert "license⟨U+202E⟩txt.cfg" in card.locator("dl.ap-grid dd code").first.inner_text()
    assert "\u202e" not in text.lower() and "\u2066" not in text
    assert "⟨U+2066⟩the header⟨U+2069⟩" in card.locator(".plan-hyp blockquote").inner_text()
    assert card.locator(".plan-hyp figcaption").inner_text() == "Written by the AI model, not verified"
    assert _no_live_markup(app, '#stream .approval-card[data-input="staged_file"]') == 0
    assert "2048 bytes" in text and SHA_A in text
    assert "Text written by the AI model" in text
    assert "The project's run folder, beside the run copy of the target." in text
    assert RUN_FOLDER in text, "the run folder, with the \\u sequence as typed"
    # The generic Target row would repeat the name.
    assert "\nTarget\n" not in text
    opener = card.locator(".inp-open")
    if reaches == "no":
        assert opener.count() == 1 and opener.get_attribute("role") == "note"
        assert "Open this file in x64dbg (File > Open) so the staged files reach the program." in opener.inner_text()
        assert opener.locator(".inp-path").inner_text() == RUN_COPY
        btn = opener.locator("button.copy-btn")
        assert btn.get_attribute("aria-label") == "Copy the run copy's path"
        assert btn.get_attribute("data-copy") == RUN_COPY
    else:
        assert opener.count() == 0


def test_the_staged_file_card_preview_hex_replaces_and_artifact(app):
    app.ev(staged_card("yes_x64dbg", aid="ap-hex", source="hex", preview_text=None,
                       preview_hex="4d5a3c696d673e00" + "41" * 24, preview_cut=True, size=600,
                       replaces={"size": 412, "sha256": SHA_B}))
    card = app.page.locator('#stream .approval-card[data-approval-id="ap-hex"]')
    text = card.inner_text()
    assert "Bytes written by the AI model" in text
    assert "Preview (first 32 of 600 bytes), as a hex dump; written by the AI model" in text
    dump = card.locator("pre.ap-preview").inner_text().split("\n")
    assert dump[0] == "00000000  4d 5a 3c 69 6d 67 3e 00 41 41 41 41 41 41 41 41  |MZ<img>.AAAAAAAA|"
    assert dump[1].startswith("00000010  41 41")
    assert "Replaces\nThe file staged before under this name: 412 bytes, SHA-256 " + SHA_B in text
    assert "Replace license⟨U+202E⟩txt.cfg in the project's run folder" in text
    app.ev(staged_card("operator", aid="ap-art", source="artifact", artifact_id="A-0123456789",
                       artifact_name="parsed_" + PAYLOAD, preview_cut=False, size=60,
                       preview_text="a\u202eb\nline two"))
    card = app.page.locator('#stream .approval-card[data-approval-id="ap-art"]')
    text = card.inner_text()
    assert "Copy of artifact A-0123456789 (parsed_" + PAYLOAD + ")" in text
    assert "Preview (the whole file, 60 bytes), as text" in text
    assert card.locator("pre.ap-preview").inner_text() == "a⟨U+202E⟩b\nline two"
    assert _no_live_markup(app, '#stream .approval-card[data-approval-id="ap-art"]') == 0


def test_a_text_preview_shows_crlf_as_lines_not_markers(app):
    app.ev(staged_card("yes_x64dbg", aid="ap-crlf"))
    pre = app.page.locator('#stream .approval-card[data-approval-id="ap-crlf"] pre.ap-preview').inner_text()
    assert pre.split("\n")[:2] == ["[header]", "version=3"]
    assert PAYLOAD in pre and "U+000D" not in pre


# ============================================================================ 4. the panel
def _panel(app):
    return app.page.locator("#inputsPanel")


def _open(app):
    if _panel(app).locator(".inp-toggle").get_attribute("aria-expanded") != "true":
        _panel(app).locator(".inp-toggle").click()


def test_the_panel_folds_to_one_line_that_still_shows_the_run_folder(app):
    assert not _panel(app).is_visible(), "hidden until the state is read"
    app.ev(state())
    panel = _panel(app)
    assert panel.is_visible()
    assert panel.get_attribute("aria-label") == "Runtime inputs"
    toggle = panel.locator(".inp-toggle")
    assert toggle.get_attribute("aria-expanded") == "false"
    assert toggle.get_attribute("aria-controls") == "inputsBody"
    assert not panel.locator("#inputsBody").is_visible()
    head = panel.locator(".inp-head").inner_text()
    assert panel.locator(".inp-title").text_content() == "Runtime inputs" and "I-1a2b3c4d" in head
    assert "9 arguments; files: data.cfg, license⟨U+202E⟩txt.cfg" in head
    assert panel.locator(".inp-folder .inp-path").inner_text() == RUN_FOLDER
    assert panel.locator(".inp-folder button.copy-btn").get_attribute("aria-label") == "Copy the run folder path"
    assert panel.locator(".inp-chip").inner_text() == "reaches the program (x64dbg)"
    # Keyboard: Enter on the toggle unfolds, focus stays on it.
    toggle.focus()
    app.page.keyboard.press("Enter")
    assert panel.locator(".inp-toggle").get_attribute("aria-expanded") == "true"
    assert panel.locator("#inputsBody").is_visible()
    assert app.js("document.activeElement.classList.contains('inp-toggle')") is True


def test_the_panel_lists_the_command_line_and_the_staged_files(app):
    app.ev(state())
    _open(app)
    body = _panel(app).locator("#inputsBody")
    chips = body.locator(".inp-grid .inp-arg")
    assert chips.count() == len(ARGS)
    assert chips.nth(7).inner_text() == PAYLOAD
    text = body.inner_text()
    assert "set in process 4242" in text and "verified" in text
    table = body.locator("table.inp-tbl")
    assert table.locator("caption").inner_text() == "Staged files (2)"
    assert [h.strip() for h in table.locator("thead th").all_text_contents()][:4] == ["Name", "Size", "SHA-256", "Staged by"]
    row = table.locator("tbody tr").nth(1)
    cells = row.locator("td")
    assert cells.nth(0).inner_text() == "license⟨U+202E⟩txt.cfg"
    assert cells.nth(2).locator("code").inner_text() == SHA_B[:12] + "…"
    assert cells.nth(2).locator("button.copy-btn").get_attribute("data-copy") == SHA_B
    assert cells.nth(3).inner_text().startswith("Staged by dynamic at ")
    dl = row.locator("button.inp-dl")
    assert dl.get_attribute("aria-label") == "Download license⟨U+202E⟩txt.cfg"
    assert row.locator("button.inp-rm").get_attribute("aria-label") == "Remove license⟨U+202E⟩txt.cfg"
    assert "Reaches the target\nYes: x64dbg runs the run copy from this folder." in text
    assert "Current input set\nI-1a2b3c4d" in text
    assert _no_live_markup(app, "#inputsPanel") == 0


@pytest.mark.parametrize("verified,pid,debuggee,word", [
    (True, 4242, 4242, "verified"),
    (False, 4242, 4242, "x64dbg holds a different command line"),
    (None, 4242, 4242, "not read back"),
    (True, 4242, 5150, "x64dbg's own (not set by ReTrace)"),
    (True, 4242, None, "verified"),
])
def test_the_command_line_status_words(app, verified, pid, debuggee, word):
    app.ev(state(verified=verified, pid=pid, debuggee_pid=debuggee))
    _open(app)
    dd = _panel(app).locator(".inp-grid dd").first
    assert dd.locator(".inp-st").inner_text() == word
    if debuggee == 5150:
        assert "ReTrace set one in process 4242, which x64dbg no longer holds." in dd.inner_text()
        assert dd.locator(".inp-arg").count() == 0


def test_nothing_set_is_the_empty_state(app):
    app.ev(state(files=0, cmd=False))
    _open(app)
    body = _panel(app).locator("#inputsBody").inner_text()
    assert "No inputs set. The target runs with x64dbg's own command line and no extra files." in body
    assert _panel(app).locator("table").count() == 0
    assert _panel(app).locator(".inp-folder .inp-path").inner_text() == RUN_FOLDER


def test_a_remote_debugger_gets_a_note_banner_not_an_alert(app):
    app.ev(state("operator"))
    _open(app)
    banner = _panel(app).locator(".inp-banner")
    assert banner.get_attribute("role") == "note"
    assert banner.inner_text() == ("x64dbg runs on another machine. Copy these files beside the target there; "
                                   "ReTrace cannot put them there itself.")
    assert _panel(app).locator(".inp-chip").inner_text() == "remote x64dbg: copy by hand"
    assert _panel(app).locator("[role=alert]").count() == 0
    app.ev(state("yes_x64dbg"))
    assert _panel(app).locator(".inp-banner").count() == 0


def test_another_folder_shows_the_run_copy_to_open_in_x64dbg(app):
    app.ev(state("no"))
    _open(app)
    opener = _panel(app).locator(".inp-open")
    assert opener.get_attribute("role") == "note"
    assert "Open this file in x64dbg (File > Open) so the staged files reach the program." in opener.inner_text()
    assert opener.locator(".inp-path").inner_text() == RUN_COPY
    assert opener.locator("button.copy-btn").get_attribute("data-copy") == RUN_COPY
    assert _panel(app).locator(".inp-chip").inner_text() == "x64dbg runs another copy"


def test_a_static_project_hides_an_empty_panel(app):
    app.js("setMode('static')")
    app.ev(state(files=0, cmd=False))
    assert not _panel(app).is_visible()
    app.ev(state(files=1, cmd=False))
    assert _panel(app).is_visible(), "a staged file is shown in every mode"


def test_a_copy_button_copies_and_says_so(app):
    app.ev(state())
    app.js("Object.defineProperty(navigator, 'clipboard', {configurable: true, value: {writeText: async (t) => { window.__copied = t; }}})")
    _panel(app).locator(".inp-folder button.copy-btn").click()
    app.wait("window.__copied !== undefined")
    assert app.js("window.__copied") == RUN_FOLDER
    assert app.js("$('#inputsLive').textContent") == "Copied."
    assert _panel(app).locator(".inp-folder .copy-l").inner_text() == "Copied"
    # Without a clipboard (plain HTTP on a LAN address) it says what to do instead.
    app.js("Object.defineProperty(navigator, 'clipboard', {configurable: true, value: undefined})")
    _panel(app).locator(".inp-folder button.copy-btn").click()
    app.wait("$('#inputsLive').textContent !== 'Copied.'")
    assert app.js("$('#inputsLive').textContent") == "The browser refused the copy: select the text and copy it."


def test_the_state_comes_back_from_the_route_on_open_and_from_pending(app):
    url = f"/api/projects/{PID}/runtime_inputs"
    body = copy.deepcopy(state("no"))
    body.pop("kind")
    app.answers[("GET", url)] = body
    app.js(f"inputsRestore({json.dumps(PID)})")
    app.wait("inputs.state && inputs.state.reaches === 'no'")
    assert _panel(app).locator(".inp-chip").inner_text() == "x64dbg runs another copy"
    pend = copy.deepcopy(state("operator", files=1))
    pend.pop("kind")
    app.js("(p) => reconcilePending({approvals: [], reload: null, as_of: 1, runtime_inputs: p}, false)", pend)
    assert app.js("inputs.state.reaches") == "operator"


# ============================================================================ the Remove flow
def test_remove_asks_first_escape_keeps_the_file(app):
    app.ev(state())
    _open(app)
    rm = _panel(app).locator("button.inp-rm").first
    rm.click()
    confirm = _panel(app).locator(".inp-confirm")
    assert confirm.get_attribute("role") == "group"
    assert confirm.locator(".inp-q").inner_text() == "Remove data.cfg from the run folder? The next run will not have it."
    assert app.js("document.activeElement.classList.contains('inp-rm-yes')") is True
    assert _panel(app).locator("button.inp-rm").first.get_attribute("aria-expanded") == "true"
    app.page.keyboard.press("Escape")
    assert _panel(app).locator(".inp-confirm").count() == 0
    assert app.js("document.activeElement.dataset.inpFocus") == "rm:0"
    assert not [p for p in app.posts if p[0] == "DELETE"]


def test_remove_deletes_then_reads_the_state_again(app):
    app.ev(state())
    _open(app)
    url = f"/api/projects/{PID}/staged_inputs/data.cfg"
    app.answers[("DELETE", url)] = {"removed": "data.cfg"}
    after = copy.deepcopy(state())
    after["staged"] = after["staged"][1:]
    after["input_id"] = "I-99887766"
    after.pop("kind")
    app.answers[("GET", f"/api/projects/{PID}/runtime_inputs")] = after
    _panel(app).locator("button.inp-rm").first.click()
    _panel(app).locator("button.inp-rm-yes").click()
    app.wait("inputs.state.input_id === 'I-99887766'")
    assert ("DELETE", url, None) in app.posts
    assert _panel(app).locator("tbody tr").count() == 1
    assert app.js("$('#inputsLive').textContent") == "Removed data.cfg from the run folder."
    assert _panel(app).locator(".inp-confirm").count() == 0


def test_remove_of_a_file_the_server_no_longer_has_says_so_inline(app):
    app.ev(state())
    _open(app)
    url = f"/api/projects/{PID}/staged_inputs/license%E2%80%AEtxt.cfg"
    app.answers[("DELETE", url)] = lambda: (404, {"error": {"code": "not_staged", "message": "not staged"}})
    _panel(app).locator("button.inp-rm").nth(1).click()
    _panel(app).locator("button.inp-rm-yes").click()
    app.wait("document.querySelector('#inputsPanel .inp-err') !== null")
    err = _panel(app).locator(".inp-confirm .inp-err")
    assert err.get_attribute("role") == "alert"
    assert err.inner_text() == ("Not removed: ReTrace has no staged file named license⟨U+202E⟩txt.cfg. "
                                "It was removed already, or the target changed.")
    assert app.js("document.activeElement.classList.contains('inp-rm-no')") is True
    # The next state without that file: the answer stays, under the table.
    app.ev(state(files=1))
    assert _panel(app).locator(".inp-confirm").count() == 0
    assert "Not removed: ReTrace has no staged file named" in _panel(app).locator(".inp-msg").inner_text()


# ============================================================================ 5. plan card and strip
def test_the_plan_card_has_an_inputs_row_and_the_strip_the_input_set(app):
    app.ev({"kind": "status", "code": "awaiting_plan", "text": "Plan proposed", "plan": plan_view(PLAN_INPUTS),
            "expires_in_s": 300, "role": "dynamic", "ts": 40})
    card = app.page.locator('.plan-card[data-plan-id="P-5e6f7a8b"]')
    text = card.inner_text()
    assert "Inputs\nI-1a2b3c4d" in text
    assert card.locator(".plan-inputs .inp-arg").count() == 5
    assert "data.cfg" in card.locator(".plan-in-file").inner_text()
    assert "412 bytes · " + SHA_A[:12] + "…" in text
    assert "Changing an input later asks with its own card; this plan stays." in text
    app.ev({"kind": "status", "code": "plan_active", "text": "Plan active", "plan": plan_view(PLAN_INPUTS, "active"), "ts": 41})
    strip = app.page.locator("#planStrip .plan-s-inputs")
    assert strip.text_content() == "inputs I-1a2b3c4d"
    # A later change is the panel's current set, on the strip too; the plan stays active.
    nxt = state()
    nxt["input_id"] = "I-0f0f0f0f"
    app.ev(nxt)
    assert strip.text_content() == "inputs I-0f0f0f0f"
    assert app.js("plans.active.plan_id") == "P-5e6f7a8b"


def test_a_plan_with_no_inputs_says_x64dbgs_own(app):
    app.ev({"kind": "status", "code": "awaiting_plan", "text": "Plan proposed",
            "plan": plan_view({"input_id": "I-00000000", "command_line": None, "staged": []}),
            "expires_in_s": 300, "role": "dynamic", "ts": 40})
    text = app.page.locator(".plan-card").inner_text()
    assert "x64dbg's own command line, no staged files" in text



# ============================================================================ fix round (lead, 2026-12-17)
def test_the_staged_and_disable_cards_say_how_to_undo_them(app):
    app.ev(staged_card("yes_x64dbg"), disable_card())
    staged = _card(app, "staged_file").locator(".ap-consequence").inner_text()
    assert staged == ("What approving this permits: Writes this file into the project's run folder. "
                      "You can remove it from Runtime inputs.")
    disable = _card(app, "disable_breakpoints").locator(".ap-consequence").inner_text()
    assert disable == ("What approving this permits: Disables these breakpoints in x64dbg. You can turn them on "
                       "again in x64dbg's Breakpoints tab.")
    for kind in ("staged_file", "disable_breakpoints"):
        assert "nothing else runs" not in _card(app, kind).inner_text()


def test_a_run_class_card_keeps_its_rows_and_shows_the_inputs_of_the_run(app):
    ri = {"kind": "run_inputs", "input_id": "I-1a2b3c4d", "args": ARGS[:4], "staged": [{"name": BIDI_NAME, "size": 16, "sha256": SHA_B}]}
    app.ev(approval("run_inputs", ri, "x64dbg__BreakAndInspect", {"address": "0x401a2c", "max_bytes": 64},
                    aid="ap-run", risk_class="dynamic_execution"))
    card = app.page.locator('#stream .approval-card[data-approval-id="ap-run"]')
    text = card.inner_text()
    assert "Target\n0x401a2c" in text, "the generic rows stay on a run-class card"
    assert "Approving lets the dynamic role make this one change" in text, "and the server's consequence"
    block = card.locator("figure.ap-run-inputs")
    assert "Inputs for this run" in block.locator("figcaption").inner_text()
    assert "Written by the AI model, not verified" in block.inner_text()
    assert block.locator(".inp-arg").count() == 4
    assert block.locator(".ap-run-files li code").inner_text() == "license⟨U+202E⟩txt.cfg"
    assert card.get_attribute("data-input") is None
    assert _no_live_markup(app, '#stream .approval-card[data-approval-id="ap-run"]') == 0


def test_a_redacted_preview_says_so(app):
    app.ev(staged_card("yes_x64dbg", aid="ap-red", redacted=True))
    note = app.page.locator('#stream .approval-card[data-approval-id="ap-red"] .inp-redacted')
    assert note.get_attribute("role") == "note"
    assert note.inner_text() == "Secret-like values are hidden in this preview; the file itself is unchanged."


def test_reaches_all_on_the_card_shows_each_line(app):
    app.ev(staged_card("no", aid="ap-both", reaches_all=["no", "yes_frida"]))
    lines = app.page.locator('#stream .approval-card[data-approval-id="ap-both"] .inp-reaches .inp-reach').all_inner_texts()
    assert lines == ["No: x64dbg runs the target from another folder on this machine.",
                     "Yes: Frida starts the run copy in this folder."]


def test_download_goes_through_the_session_aware_fetch_and_saves_the_staged_name(app):
    app.ev(state())
    _open(app)
    app.answers[("GET", f"/api/projects/{PID}/staged_inputs/data.cfg")] = {"bytes": "as stubbed"}
    with app.page.expect_download() as dl:
        _panel(app).locator("button.inp-dl").first.click()
    assert dl.value.suggested_filename == "data.cfg"
    assert _panel(app).locator(".inp-err").count() == 0
    assert app.js("document.activeElement.dataset.inpFocus") == "dl:0"


def test_a_file_changed_on_disk_is_not_downloaded_and_says_so_in_its_row(app):
    app.ev(state())
    _open(app)
    app.answers[("GET", f"/api/projects/{PID}/staged_inputs/data.cfg")] = lambda: (
        409, {"error": {"code": "changed_on_disk", "message": "changed"}})
    _panel(app).locator("button.inp-dl").first.click()
    app.wait("document.querySelector('#inputsPanel .inp-err-row') !== null")
    err = _panel(app).locator(".inp-err-row .inp-err")
    assert err.get_attribute("role") == "alert"
    assert err.inner_text() == "The file changed on disk since it was staged; not downloaded."
    assert app.js("document.activeElement.dataset.inpFocus") == "dl:0"


def test_the_panel_wording_for_the_agent_remote_and_no_run_folder(app):
    st = state("operator")
    st["staged"][0]["role"] = ""
    app.ev(st)
    _open(app)
    text = _panel(app).inner_text()
    assert "Staged by the agent at " in text
    assert "Reaches the target\nx64dbg runs on another machine: download each file and copy it beside the target there." in text
    assert "After approving" not in text
    none = state(files=0, cmd=False)
    none["run_folder"] = ""
    app.ev(none)
    assert _panel(app).locator(".inp-folder").inner_text() == (
        "Run folder\nNo run folder: the target runs from its own folder, so files cannot be staged.")
