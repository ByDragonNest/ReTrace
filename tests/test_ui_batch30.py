"""Batch 30 SPA, the parts node can run: inputs at runtime (contract
docs/proposals/2026-12-17-batch30-contract.md, UI items 1-7, B5-B7 shapes; the owner's and the
lead's additions: the run folder path always on the panel, the run copy's path and "Open this file
in x64dbg (File > Open)" with a copy button when `reaches == "no"`, the remote banner as fallback).

What has to hold, besides what tests/test_ui_batch30_browser.py checks in a real browser:
1. The command line card lists argv[1]… in order as data, "(none: clears the arguments)" for [],
   the length, the fixed consequence, and no generic payload rows.
2. The disable-breakpoints card is a captioned table with "Set by".
3. The staged-file card: name, size, hash, source, the purpose framed as unverified, destination
   with the run folder, replaces, preview (text or hex dump, "first {n} of {size} bytes"), and the
   reaches line for each of the five values.
4. The Runtime inputs panel: the run folder always, the command line status words, the staged
   files table, the remote banner (role note), the run copy note, the current input set, the
   empty state.
5. The plan card's Inputs row and its note; the strip's input set.
6. The ledger's "Inputs tried" with the outcome words.
7. Captions and names; nothing inline (CSP); English; every model or target string through
   visibleText and esc.

Shapes this UI assumes beyond the contract are in SHAPES; the lead reconciles them with the backend.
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

SHAPES = {
    "paths": "the runtime_inputs event, pending.runtime_inputs, GET …/runtime_inputs and the staged_file "
             "runtime_input carry `run_folder` (string) and `run_copy_path` (string); the lead reconciles "
             "the names with the backend",
    "route_state": "GET /api/projects/{pid}/runtime_inputs answers the same object as the event (B6 state plus "
                   "input_id, reaches, run_folder, run_copy_path, debuggee_pid), without `kind`",
    "debuggee_pid": "the state carries `debuggee_pid`: the pid of the gate's last x64dbg reading, null when there "
                    "is none; a command line whose pid differs is \"x64dbg's own (not set by ReTrace)\"",
    "inputs_tried_summary": "each ledger entry's inputs_tried row carries `summary`, the same text as the queue "
                            "line's \"(9 arguments; files: data.cfg)\" / \"(none set by ReTrace)\"",
    "reaches": "`reaches` in the event is one of yes_x64dbg, yes_frida, no, operator, unknown, as on the card",
    "plan_inputs": "a plan without `inputs` (none is sent after batch 30) shows no Inputs row",
}

PAYLOAD = '"><img src=x onerror=alert(1)><script>alert(2)</script>'
RUN_FOLDER = "C:\\Users\\u1234\\ReTrace\\workspace\\p30\\run"
RUN_COPY = RUN_FOLDER + "\\target.exe"
SHA = "9f2c4e1ab07d33c1e5f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8"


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


#: The batch 30 section, without its DOM wiring.
_SECTION = APP[APP.index("/* ---------- runtime inputs (batch 30)"):APP.index("/* Runtime inputs wiring:")]
_PLAN_INPUTS = APP[APP.index("/* ---- inputs at runtime (batch 30), shared"):APP.index("/* The card's markup. Everything")]

_BASE = "\n".join([
    _decl("const ESC_MAP"), _decl("const esc ="), _fn("icon"), _fn("visibleText"), _fn("capText"),
    _fn("clockText"), _decl("const planArr"), _decl("const planInt"), _fn("planIdText"),
    _fn("planInputsNormalize"), _PLAN_INPUTS,
    _decl("const LEDGER_TRIED_OUTCOME"), _fn("ledgerTriedHtml"),
    "let currentMode = 'dynamic'; const plans = {inputId: ''};",
    "function planPaintStrip(){} function $(){ return null; }",
    "const localStorage = {getItem(){ return null; }, setItem(){}};",
    _SECTION,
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
    assert "&lt;img src=x onerror=alert(1)&gt;" in html or PAYLOAD not in html
    assert "\u202e" not in html and "\u2066" not in html


# ============================================================================ 1. command line card
@needs_node
def test_the_command_line_rows_list_each_argument_numbered_and_escaped():
    args = ["-in", "C:\\a b\\x.dat", "a\u202eb", PAYLOAD]
    out = _node(f"""
const ri = {{kind: "command_line", args: {_js(args)}, length: 57}};
out.rows = inputsCardRowsHtml(ri); out.block = inputsCardBlockHtml(ri); out.op = inputsOperation(ri);
out.empty = inputsCardRowsHtml({{kind: "command_line", args: [], length: 24}});
out.consequence = INPUTS_CONSEQUENCE.command_line;
""")
    rows = out["rows"]
    _clean(rows)
    assert '<dt>Program</dt><dd>the file x64dbg is debugging, as x64dbg names it</dd>' in rows
    assert '<ol class="ap-argv" aria-label="Arguments the program will read, in order (4)">' in rows
    assert '<li><span class="ap-argn mono">argv[1]</span><code class="inp-arg mono">-in</code></li>' in rows
    assert '<span class="ap-argn mono">argv[3]</span><code class="inp-arg mono">a⟨U+202E⟩b</code>' in rows
    assert "argv[4]</span><code class=\"inp-arg mono\">&quot;&gt;&lt;img" in rows
    assert "Written by the AI model, not verified." in rows
    assert '<dt>Length</dt><dd><span class="mono">57</span> characters</dd>' in rows
    assert out["block"] == ""
    assert out["op"] == "Set the command line of the program paused in x64dbg"
    assert "(none: clears the arguments)" in out["empty"] and "ap-argv" not in out["empty"]
    assert out["consequence"] == ("Changes the command line of the process paused in x64dbg, before it starts. "
                                  "The program reads these arguments when it runs.")


def test_the_card_hides_the_generic_payload_for_runtime_inputs():
    render = _fn("renderApproval")
    assert "const payloads=ri ? [] : approvalPayloads(e.tool, e.args, e.payload_keys);" in render
    assert 'const target=ri && ri.kind==="staged_file" ? null : approvalTarget(' in render
    assert "const consequence=ri ? INPUTS_CONSEQUENCE[ri.kind] : e.consequence;" in render
    # A run-class card keeps its own rows and adds the inputs of the run (fix round).
    assert 'const ri=runInputs ? null : (e.runtime_input || null);' in render
    assert '${runInputs ? inputsRunBlockHtml(runInputs) : ""}' in render
    assert '${ri ? inputsCardRowsHtml(ri) : ""}' in render and '${ri ? inputsCardBlockHtml(ri) : ""}' in render
    # The card's own rows come before the payloads and the details, as on every card.
    assert render.index("inputsCardRowsHtml(ri)") < render.index("payloads.map(") < render.index('<details class="ap-args">')


# ============================================================================ 2. disable-breakpoints card
@needs_node
def test_the_disable_table_has_a_caption_and_who_set_each_row():
    rows = [{"addr": "0x40151a", "module": "target.exe", "type": "software", "foreign": False},
            {"addr": "0x77783730", "module": "kernel32.dll\u202e" + PAYLOAD, "type": "hardware", "foreign": True}]
    out = _node(f"""
const ri = {{kind: "disable_breakpoints", rows: {_js(rows)}}};
out.block = inputsCardBlockHtml(ri); out.rows = inputsCardRowsHtml(ri); out.op = inputsOperation(ri);
out.one = inputsOperation({{kind: "disable_breakpoints", rows: [{_js(rows[0])}]}});
""")
    b = out["block"]
    _clean(b)
    assert "<caption>Breakpoints to disable (2)</caption>" in b
    assert ('<thead><tr><th scope="col">Address</th><th scope="col">Module</th><th scope="col">Type</th>'
            '<th scope="col">Set by</th></tr></thead>') in b
    assert '<td>this project</td></tr>' in b
    assert '<tr class="ap-bp-foreign"><td class="mono ap-bp-addr">0x77783730</td>' in b
    assert '<td>an earlier x64dbg session</td>' in b
    assert "kernel32.dll⟨U+202E⟩&quot;&gt;&lt;img" in b
    assert ("They stay in x64dbg's breakpoint list, disabled; you can turn them on again in x64dbg's "
            "Breakpoints tab.") in b
    assert out["rows"] == ""
    assert out["op"] == "Disable 2 breakpoints in x64dbg" and out["one"] == "Disable 1 breakpoint in x64dbg"


# ============================================================================ 3. staged-file card
REACHES = {
    "yes_x64dbg": "Yes: x64dbg runs the run copy from this folder.",
    "yes_frida": "Yes: Frida starts the run copy in this folder.",
    "no": "No: x64dbg runs the target from another folder on this machine.",
    "operator": ("x64dbg runs on another machine. After approving, download the file from Runtime inputs "
                 "and copy it beside the target there."),
    "unknown": "Not known yet: no debugger reading.",
}


def _staged(**over):
    ri = {"kind": "staged_file", "name": "lic\u202eense.cfg", "size": 2048, "sha256": SHA, "source": "text",
          "purpose": "\u2066purpose\u2069 " + PAYLOAD, "reaches": "yes_x64dbg",
          "preview_text": "a=1\r\nb=" + PAYLOAD, "preview_cut": True,
          "run_folder": RUN_FOLDER, "run_copy_path": RUN_COPY}
    ri.update(over)
    return ri


@needs_node
@pytest.mark.parametrize("reaches", list(REACHES))
def test_the_staged_card_says_where_the_file_goes_and_whether_it_reaches(reaches):
    out = _node(f"""
const ri = {_js(_staged(reaches=reaches))};
out.rows = inputsCardRowsHtml(ri); out.block = inputsCardBlockHtml(ri); out.op = inputsOperation(ri);
""")
    rows = out["rows"]
    _clean(rows)
    _clean(out["block"])
    assert '<dt>Name</dt><dd><code class="mono">lic⟨U+202E⟩ense.cfg</code></dd>' in rows
    assert '<dt>Size</dt><dd><span class="mono">2048</span> bytes</dd>' in rows
    assert f'<code class="mono plan-sha">{SHA}</code>' in rows
    assert "<dt>Source</dt><dd>Text written by the AI model</dd>" in rows
    assert ('<dt>Purpose</dt><dd><figure class="plan-hyp"><figcaption>Written by the AI model, not verified'
            '</figcaption><blockquote>⟨U+2066⟩purpose⟨U+2069⟩ &quot;&gt;&lt;img') in rows
    assert "<dt>Destination</dt><dd>The project's run folder, beside the run copy of the target." in rows
    assert f'<code class="inp-path mono">{RUN_FOLDER}</code>' in rows, "the \\u sequence stays as typed"
    assert 'aria-label="Copy the run folder path"' in rows
    assert f'<span class="inp-reach" data-tone="{"ok" if reaches.startswith("yes") else ("none" if reaches == "unknown" else "gate")}">{REACHES[reaches].replace(chr(39), "&#39;")}</span>' in rows
    if reaches == "no":
        assert '<div class="inp-open" role="note">' in rows
        assert "Open this file in x64dbg (File &gt; Open) so the staged files reach the program." in rows
        assert f'data-copy="{RUN_COPY}" aria-label="Copy the run copy&#39;s path"' in rows
    else:
        assert "inp-open" not in rows
    assert "Replaces" not in rows
    assert out["op"] == "Write lic⟨U+202E⟩ense.cfg in the project's run folder"
    b = out["block"]
    assert "<figcaption>Preview (first 62 of 2048 bytes), as text; written by the AI model</figcaption>" in b
    assert "a=1\nb=&quot;&gt;&lt;img" in b, "CRLF read as lines"


@needs_node
def test_the_staged_card_hex_preview_replaces_and_artifact_source():
    out = _node(f"""
const hex = {_js(_staged(source="hex", preview_text=None, preview_hex="4d5a3c3e" + "00" * 14, size=18,
                         preview_cut=False, replaces={"size": 412, "sha256": "ab" * 32}))};
delete hex.preview_text;
out.hexRows = inputsCardRowsHtml(hex); out.hexBlock = inputsCardBlockHtml(hex); out.hexOp = inputsOperation(hex);
const art = {_js(_staged(source="artifact", artifact_id="A-0123456789", artifact_name="parsed" + PAYLOAD))};
out.artRows = inputsCardRowsHtml(art);
out.dump = inputsHexDump("00" + "41".repeat(16) + "7f");
""")
    assert "<dt>Source</dt><dd>Bytes written by the AI model</dd>" in out["hexRows"]
    assert ('<dt>Replaces</dt><dd>The file staged before under this name: <span class="mono">412</span> bytes, '
            'SHA-256 <code class="mono plan-sha">' + "ab" * 32 + "</code></dd>") in out["hexRows"]
    assert out["hexOp"].startswith("Replace lic⟨U+202E⟩ense.cfg")
    b = out["hexBlock"]
    assert "Preview (the whole file, 18 bytes), as a hex dump" in b
    assert "00000000  4d 5a 3c 3e 00 00 00 00 00 00 00 00 00 00 00 00  |MZ&lt;&gt;............|" in b
    assert "00000010  00 00" in b
    assert ("Copy of artifact <code class=\"mono\">A-0123456789</code> (parsed&quot;&gt;&lt;img src=x "
            "onerror=alert(1)&gt;&lt;script&gt;alert(2)&lt;/script&gt;)") in out["artRows"]
    lines = out["dump"].split("\n")
    assert lines[0] == "00000000  00 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41  |.AAAAAAAAAAAAAAA|"
    assert lines[1] == "00000010  41 7f" + " " * 42 + "  |A.|"


# ============================================================================ 4. the panel
def _state(**over):
    s = {"command_line": {"args": ["-mode", "a b", PAYLOAD], "command_line": "x", "pid": 4242, "verified": True,
                          "set_at": 1797512300, "role": "dynamic"},
         "staged": [{"name": "data.cfg", "size": 412, "sha256": SHA, "source": "text", "purpose": "p",
                     "staged_at": 1797512400, "role": "dynamic", "target_sha256": SHA},
                    {"name": "x\u202ey.bin", "size": 16, "sha256": "cd" * 32, "source": "hex", "purpose": PAYLOAD,
                     "staged_at": 1797512700, "role": "dyn" + PAYLOAD, "target_sha256": SHA}],
         "tried": [], "input_id": "I-1a2b3c4d", "reaches": "yes_x64dbg", "run_folder": RUN_FOLDER,
         "run_copy_path": RUN_COPY, "debuggee_pid": 4242}
    s.update(over)
    return s


def _panel(state, ui=None, pid="p30"):
    u = {"open": True, "confirm": None, "confirmErr": "", "removing": False, "msg": ""}
    u.update(ui or {})
    return _node(f"out.html = inputsPanelHtml(inputsNormalize({_js(state)}), {_js(u)}, {_js(pid)});")["html"]


@needs_node
def test_the_panel_head_always_shows_the_run_folder_even_folded():
    html = _panel(_state(), {"open": False})
    _clean(html)
    head, body = html.split('<div id="inputsBody"', 1)
    assert 'aria-expanded="false" aria-controls="inputsBody"' in head
    assert '<span class="inp-title">Runtime inputs</span><code class="inp-id mono">I-1a2b3c4d</code>' in head
    assert "3 arguments; files: data.cfg, x⟨U+202E⟩y.bin" in head
    assert f'<span class="inp-k">Run folder</span><span class="inp-path-line"><code class="inp-path mono">{RUN_FOLDER}</code>' in head
    assert 'aria-label="Copy the run folder path"' in head
    assert '<span class="inp-chip" data-tone="ok">reaches the program (x64dbg)</span>' in head
    assert body.startswith(' class="inp-body" hidden>')


@needs_node
def test_the_panel_body_lists_the_command_line_and_the_files_with_named_actions():
    html = _panel(_state())
    _clean(html)
    assert '<code class="inp-arg mono">a b</code>' in html
    assert 'set in process <span class="mono">4242</span>' in html
    assert '<span class="inp-st" data-tone="ok">verified</span>' in html
    assert "<caption>Staged files (2)</caption>" in html
    assert f'<code class="mono" title="{SHA}">{SHA[:12]}…</code>' in html
    assert f'data-copy="{SHA}" aria-label="Copy the SHA-256 of data.cfg"' in html
    assert 'Staged by dynamic at <span class="mono">13:00</span>' in html
    assert "Staged by dyn&quot;&gt;&lt;img" in html
    # Download is a button through downloadApi (the session header goes with it), by row index.
    assert '<button class="btn-sm inp-dl" type="button" data-i="1" aria-label="Download x⟨U+202E⟩y.bin"' in html
    assert "href=" not in html.split("<table", 1)[1].split("</table>")[0].replace('href="#i-', "")
    assert 'data-i="1" aria-label="Remove x⟨U+202E⟩y.bin"' in html and 'data-inp-focus="rm:1"' in html
    assert 'aria-label="Remove x⟨U+202E⟩y.bin"' in html and 'aria-label="Download x⟨U+202E⟩y.bin"' in html
    assert ('<dt>Reaches the target</dt><dd><span class="inp-reaches"><span class="inp-reach" data-tone="ok">Yes: x64dbg '
            'runs the run copy from this folder.</span></span></dd>') in html
    assert '<dt>Current input set</dt><dd><code class="mono">I-1a2b3c4d</code>' in html
    assert "inp-banner" not in html and "inp-open" not in html


@needs_node
@pytest.mark.parametrize("over,word,tone", [
    ({}, "verified", "ok"),
    ({"verified": False}, "x64dbg holds a different command line", "gate"),
    ({"verified": None}, "not read back", "gate"),
])
def test_the_command_line_status_words(over, word, tone):
    cl = dict(_state()["command_line"], **over)
    html = _panel(_state(command_line=cl))
    assert f'<span class="inp-st" data-tone="{tone}">{word}</span>' in html


@needs_node
def test_a_command_line_for_another_process_is_x64dbgs_own():
    html = _panel(_state(debuggee_pid=5150))
    assert '<span class="inp-st" data-tone="none">x64dbg\'s own (not set by ReTrace)</span>' in html
    assert 'ReTrace set one in process <span class="mono">4242</span>, which x64dbg no longer holds.' in html
    assert "inp-arg" not in html.split("<table")[0]
    # No reading at all: the command line ReTrace set still stands.
    assert '<span class="inp-st" data-tone="ok">verified</span>' in _panel(_state(debuggee_pid=None))


@needs_node
def test_the_empty_state_and_the_remote_and_run_copy_notes():
    empty = _panel(_state(command_line=None, staged=[]))
    assert ('<p class="inp-empty">No inputs set. The target runs with x64dbg&#39;s own command line and no extra '
            'files.</p>') in empty
    assert RUN_FOLDER in empty and "<table" not in empty
    assert "none set by ReTrace" in empty
    remote = _panel(_state(reaches="operator"))
    assert ('<p class="inp-banner" role="note"><svg class="ic ic-sm" aria-hidden="true"><use href="#i-alert"/></svg>'
            '<span>x64dbg runs on another machine. Copy these files beside the target there; ReTrace cannot put '
            'them there itself.</span></p>') in remote
    assert 'role="alert"' not in remote
    assert '<span class="inp-chip" data-tone="gate">remote x64dbg: copy by hand</span>' in remote
    # With nothing staged there is nothing to copy: the reaches line says it, no banner.
    assert "inp-banner" not in _panel(_state(reaches="operator", staged=[]))
    other = _panel(_state(reaches="no"))
    assert '<div class="inp-open" role="note">' in other
    assert f'<code class="inp-path mono">{RUN_COPY}</code>' in other
    assert f'data-copy="{RUN_COPY}" aria-label="Copy the run copy&#39;s path"' in other
    assert '<span class="inp-chip" data-tone="gate">x64dbg runs another copy</span>' in other


@needs_node
def test_the_remove_question_and_its_error_are_in_the_row():
    asking = _panel(_state(), {"confirm": "data.cfg"})
    assert '<tr class="inp-asking">' in asking
    assert 'aria-label="Remove data.cfg" aria-expanded="true"' in asking
    assert '<div class="inp-confirm" role="group" aria-label="Remove data.cfg">' in asking
    assert ('<span class="inp-q">Remove <code class="mono">data.cfg</code> from the run folder? The next run will not '
            'have it.</span>') in asking
    failed = _panel(_state(), {"confirm": "data.cfg", "confirmErr": "Not removed: " + PAYLOAD})
    _clean(failed)
    assert '<p class="inp-err" role="alert">Not removed: &quot;&gt;&lt;img' in failed
    busy = _panel(_state(), {"confirm": "data.cfg", "removing": True})
    assert "Removing…</button>" in busy


def test_remove_calls_delete_on_the_named_route_and_explains_a_404():
    rm = _fn("inputsRemove")
    assert ('await api(`/api/projects/${encodeURIComponent(pid)}/staged_inputs/${encodeURIComponent(name)}`, '
            '{method: "DELETE"});') in rm
    assert "err.status===404" in rm
    assert "Not removed: ReTrace has no staged file named ${visibleText(name)}. It was removed already, or the target changed." in rm
    assert "await inputsRestore(pid);" in rm
    assert 'case "runtime_inputs": inputsApply(e); break;' in APP
    assert "if(pending.runtime_inputs) inputsApply(pending.runtime_inputs);" in _fn("reconcilePending")


@needs_node
def test_a_static_project_hides_the_panel_until_something_is_set():
    out = _node(f"""
currentMode = "static";
out.empty = inputsShown(inputsNormalize({_js(_state(command_line=None, staged=[]))}));
out.files = inputsShown(inputsNormalize({_js(_state(command_line=None))}));
currentMode = "auto";
out.auto = inputsShown(inputsNormalize({_js(_state(command_line=None, staged=[]))}));
out.none = inputsShown(null);
""")
    assert out == {"empty": False, "files": True, "auto": True, "none": False}


# ============================================================================ 5. plan card and strip
@needs_node
def test_the_plan_inputs_row():
    inputs = {"input_id": "I-1a2b3c4d", "command_line": {"args": ["-x", PAYLOAD], "verified": None},
              "staged": [{"name": "d\u202e.cfg", "size": 412, "sha256": SHA}]}
    out = _node(f"""
out.full = planInputsHtml(planInputsNormalize({_js(inputs)}));
out.none = planInputsHtml(planInputsNormalize({{input_id: "I-00000000", command_line: null, staged: []}}));
out.files = planInputsHtml(planInputsNormalize({{input_id: "I-2", command_line: null, staged: {_js(inputs["staged"])}}}));
""")
    _clean(out["full"])
    assert out["full"].startswith('<div class="plan-inputs"><code class="plan-iid mono">I-1a2b3c4d</code>')
    assert '<span class="plan-in-k">Command line</span><span class="inp-args"><code class="inp-arg mono">-x</code>' in out["full"]
    assert '<span class="plan-in-st">not read back</span>' in out["full"]
    assert (f'<span class="plan-in-file"><code class="mono">d⟨U+202E⟩.cfg</code><span class="plan-x">412 bytes · '
            f'{SHA[:12]}…</span></span>') in out["full"]
    assert "x64dbg's own command line, no staged files" in out["none"]
    assert '<span class="plan-in-k">Command line</span><span class="plan-in-v">x64dbg\'s own</span>' in out["files"]
    card = _fn("planCardHtml")
    assert ('${p.inputs?`<dt>Inputs</dt><dd>${planInputsHtml(p.inputs)}<p class="plan-inputs-note">Changing an input '
            'later asks with its own card; this plan stays.</p></dd>`:""}') in card
    strip = _fn("planStripHtml")
    assert 'const iid = state.inputId || (a.inputs ? a.inputs.input_id : "");' in strip
    assert ('`<span class="plan-s-inputs" title="The input set the next run uses">inputs <code class="mono">'
            '${esc(planIdText(iid))}</code></span>`') in strip
    assert "plans.inputId]);" in _fn("planPaintStrip")
    assert "plans.inputId = inputs.state.input_id;" in _fn("inputsApply")


# ============================================================================ 6. the ledger
@needs_node
def test_the_ledger_shows_up_to_five_inputs_tried_with_their_outcome_words():
    rows = [{"input_id": "I-1a2b3c4d", "summary": "9 arguments; files: data.cfg", "outcome": "ended", "at": 1797512900},
            {"input_id": "I-2", "summary": "files: x\u202e" + PAYLOAD, "outcome": "not_reached", "at": 1797512800},
            {"input_id": "I-3", "summary": "none set by ReTrace", "outcome": "hit", "at": 1797512700},
            {"input_id": "I-4", "summary": "1 argument", "outcome": "other", "at": 1797512600},
            {"input_id": "I-5", "summary": "2 arguments", "outcome": "ended", "at": 1797512500},
            {"input_id": "I-6", "summary": "3 arguments", "outcome": "ended", "at": 1797512400}]
    out = _node(f"""
out.html = ledgerTriedHtml({{id: "C-0001", inputs_tried: {_js(rows)}}});
out.none = ledgerTriedHtml({{id: "C-0002", inputs_tried: []}});
""")
    h = out["html"]
    _clean(h)
    assert '<div class="led-tried"><span class="led-tried-k">Inputs tried</span><ul class="led-tried-l" aria-label="Inputs tried at C-0001">' in h
    assert h.count("<li>") == 5 and "I-6" not in h
    assert ('<li><code class="mono">I-1a2b3c4d</code><span class="led-tried-sum">9 arguments; files: data.cfg</span>'
            '<span class="led-tried-out" data-outcome="miss">ended before the breakpoint</span>'
            '<span class="led-tried-at mono">13:08</span></li>') in h
    assert ">breakpoint not reached<" in h and 'data-outcome="hit">hit<' in h and ">other<" in h
    assert "files: x⟨U+202E⟩&quot;&gt;&lt;img" in h
    assert out["none"] == ""
    assert "${ledgerTriedHtml(e)}" in _fn("ledgerQueueRowHtml") and "${ledgerTriedHtml(e)}" in _fn("ledgerRowHtml")


# ============================================================================ 7. CSP, tokens, names, English
def test_the_new_code_keeps_to_the_csp_the_tokens_and_the_owner_rules():
    new = _SECTION + _PLAN_INPUTS + _fn("ledgerTriedHtml") + APP[APP.index("/* Runtime inputs wiring:"):APP.index("/* ---------- projects ---------- */")]
    assert not re.search(r"""\sstyle\s*=\s*["'\\$]""", new)
    assert not re.search(r"""\son[a-z]+\s*=\s*["'\\]""", new)
    assert "typeof" not in new, "no typeof guards for same-file symbols"
    assert not re.search(r"esc\((?:[^()]|\([^()]*\))*\)\.slice\(", new)
    assert "innerHTML" not in new.replace("box.innerHTML = inputsPanelHtml(st, inputs, sessionId);", "").replace('box.innerHTML = "";', "")
    i = HTML.index('id="inputsPanel"')
    chunk = HTML[i - 600:i + 300]
    assert "style=" not in chunk and not re.search(r"\son[a-z]+=", chunk)
    assert '<section id="inputsPanel" class="inputs-panel" aria-label="Runtime inputs" hidden></section>' in HTML
    assert '<div id="inputsLive" class="sr-only" role="status" aria-live="polite" aria-atomic="true"></div>' in HTML
    assert HTML.index('id="planStrip"') < HTML.index('id="inputsPanel"') < HTML.index('<div class="content">')
    for token in ("--inp-yes:", "--inp-yes-soft:", "--inp-yes-line:", "--inp-act:", "--inp-act-soft:",
                  "--inp-act-line:", "--inp-arg-bg:", "--inp-arg-line:", "--inp-panel-bg:", "--inp-panel-line:"):
        assert token in CSS, token
    for rule in (".inputs-panel{", ".inp-head{", ".inp-toggle{", ".inp-chip{", ".inp-folder{", ".copy-btn{",
                 ".inp-body{", ".inp-arg{", ".inp-banner,.inp-open{", ".inp-tbl{", ".inp-confirm{", ".ap-argv{",
                 ".ap-bp-tbl", ".ap-preview{", ".led-tried{", ".plan-s-inputs{", ".plan-inputs{"):
        assert rule in CSS, rule
    block = CSS[CSS.index("RUNTIME INPUTS (batch 30)"):]
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(", block), "colours only through the --inp-* aliases"


def test_focus_is_visible_and_names_carry_the_file_name():
    for sel in (".inp-toggle:focus-visible", ".inp-dl:focus-visible", ".copy-btn:focus-visible",
                ".inp-rm:focus-visible", ".ap-preview:focus-visible"):
        assert sel in CSS, sel
    table = _fn("inputsTableHtml")
    assert 'aria-label="${esc(`Download ${name}`)}"' in table and 'aria-label="${esc(`Remove ${name}`)}"' in table
    assert "<caption>Staged files (${files.length})</caption>" in table
    assert 'tabindex="0"' in _fn("inputsCardBlockHtml"), "a scrolling preview is reachable from the keyboard"


def test_the_new_text_is_english():
    from tests.test_localization_a11y import _IT_WORD
    new = _SECTION + _PLAN_INPUTS + _fn("ledgerTriedHtml") + _decl("const LEDGER_TRIED_OUTCOME")
    strings = re.findall(r'"((?:[^"\\\n]|\\.){12,})"|`([^`]{12,})`', new)
    words = " ".join(a or b for a, b in strings)
    assert not _IT_WORD.search(words), _IT_WORD.search(words)
    i = HTML.index("Runtime inputs (batch 30)")
    assert not _IT_WORD.search(HTML[i:i + 600])


# ============================================================================ fix round (lead, 2026-12-17)
@needs_node
def test_each_card_says_its_own_consequence_not_the_generic_one():
    out = _node("out.c = INPUTS_CONSEQUENCE;")
    assert out["c"] == {
        "command_line": ("Changes the command line of the process paused in x64dbg, before it starts. "
                         "The program reads these arguments when it runs."),
        "staged_file": "Writes this file into the project's run folder. You can remove it from Runtime inputs.",
        "disable_breakpoints": ("Disables these breakpoints in x64dbg. You can turn them on again in x64dbg's "
                                "Breakpoints tab."),
    }


@needs_node
def test_a_redacted_card_says_the_values_are_hidden_not_changed():
    out = _node(f"""
out.cmd = inputsCardRowsHtml({{kind: "command_line", args: ["-key", "[redacted]"], length: 20, redacted: true}});
out.plain = inputsCardRowsHtml({{kind: "command_line", args: ["-key"], length: 10}});
out.file = inputsCardBlockHtml({_js(_staged(redacted=True))});
out.fileplain = inputsCardBlockHtml({_js(_staged())});
""")
    assert ('<p class="inp-redacted" role="note"><svg class="ic ic-sm" aria-hidden="true"><use href="#i-lock"/></svg>'
            '<span>Secret-like values are hidden in this list; the arguments sent to x64dbg are unchanged.</span></p>') in out["cmd"]
    assert "Secret-like values are hidden in this preview; the file itself is unchanged." in out["file"]
    assert out["file"].index("inp-redacted") < out["file"].index("<pre")
    assert "inp-redacted" not in out["plain"] and "inp-redacted" not in out["fileplain"]


@needs_node
def test_reaches_all_shows_every_place_the_file_reaches():
    out = _node(f"""
out.both = inputsCardRowsHtml({_js(_staged(reaches="no", reaches_all=["no", "yes_frida"]))});
out.one = inputsCardRowsHtml({_js(_staged(reaches="yes_x64dbg", reaches_all=["yes_x64dbg"]))});
out.panel = inputsPanelHtml(inputsNormalize({_js(_state(reaches="no", reaches_all=["no", "yes_frida"]))}),
  {{open: true, confirm: null, confirmErr: "", removing: false, msg: ""}}, "p30");
""")
    both = ('<span class="inp-reaches"><span class="inp-reach" data-tone="gate">No: x64dbg runs the target from another '
            'folder on this machine.</span><span class="inp-reach" data-tone="ok">Yes: Frida starts the run copy in '
            'this folder.</span></span>')
    assert both in out["both"] and '<div class="inp-open" role="note">' in out["both"]
    assert out["one"].count('class="inp-reach"') == 1
    assert both in out["panel"] and '<div class="inp-open" role="note">' in out["panel"]


@needs_node
def test_the_inputs_of_a_run_class_card():
    ri = {"kind": "run_inputs", "input_id": "I-1a2b3c4d", "args": ["-in", "a‮b", PAYLOAD],
          "staged": [{"name": "d‮.cfg", "size": 412, "sha256": SHA}]}
    out = _node(f"""
out.full = inputsRunBlockHtml({_js(ri)});
out.own = inputsRunBlockHtml({{kind: "run_inputs", input_id: "I-00000000", args: null, staged: []}});
out.empty = inputsRunBlockHtml({{kind: "run_inputs", input_id: "I-2", args: [], staged: []}});
""")
    f = out["full"]
    _clean(f)
    assert f.startswith('<figure class="ap-run-inputs"><figcaption>Inputs for this run <code class="mono">I-1a2b3c4d</code>'
                        '<span class="ap-prov-note">Written by the AI model, not verified</span></figcaption>')
    assert '<code class="inp-arg mono">a⟨U+202E⟩b</code>' in f
    assert '<ul class="ap-run-files" aria-label="Files staged for this run (1)">' in f
    assert f'<li><code class="mono">d⟨U+202E⟩.cfg</code><span class="plan-x">412 bytes · {SHA[:12]}…</span></li>' in f
    assert "<span class=\"plan-in-v\">x64dbg's own command line</span>" in out["own"]
    assert '<span class="plan-in-k">Staged files</span><span class="plan-in-v">none</span>' in out["own"]
    assert "none: clears the arguments" in out["empty"]


@needs_node
def test_the_panel_wording_of_the_fix_round():
    remote = _panel(_state(reaches="operator"))
    assert ('<span class="inp-reach" data-tone="gate">x64dbg runs on another machine: download each file and copy it '
            'beside the target there.</span>') in remote
    assert "After approving" not in remote
    agent = _panel(_state(staged=[dict(_state()["staged"][0], role="")]))
    assert 'Staged by the agent at <span class="mono">13:00</span>' in agent
    assert "unnamed" not in agent
    nofolder = _panel(_state(run_folder="", staged=[], command_line=None), {"open": False})
    assert ('<span class="inp-k">Run folder</span><span class="inp-none">No run folder: the target runs from its own '
            'folder, so files cannot be staged.</span>') in nofolder
    assert "copy-btn" not in nofolder.split('<div id="inputsBody"')[0]


@needs_node
def test_a_failed_download_is_said_in_its_row():
    html = _panel(_state(), {"dlFail": {"name": "data.cfg", "text": "The file changed on disk since it was staged; not downloaded."}})
    row = html.split('aria-label="Remove data.cfg"', 1)[1]
    assert row.split("</tr>", 1)[1].startswith(
        '<tr class="inp-err-row"><td colspan="6"><p class="inp-err" role="alert">The file changed on disk since it was '
        'staged; not downloaded.</p></td></tr>')
    dl = _fn("inputsDownload")
    assert "await downloadApi(`/api/projects/${encodeURIComponent(pid)}/staged_inputs/${encodeURIComponent(name)}`," in dl
    assert 'refused.status===409 && code==="changed_on_disk" ? INPUTS_CHANGED_ON_DISK' in dl
    api = _fn("downloadApi")
    assert "if(onRefused) onRefused(r); else alert(\"Download failed.\");" in api


def test_the_fix_round_css_is_there():
    for rule in (".inp-reaches{", ".inp-redacted{", ".inp-err-row td{", ".ap-run-inputs{", ".ap-run-files{"):
        assert rule in CSS, rule
