"""SPA groundwork (W3-1): one API client with visible errors, one source of English text, no dead
code in the SPA.

- `api()` is the one way new code calls the API. A refused (403) or failed (5xx) call, or one that
  got no answer, throws and is announced; it can no longer parse into an empty answer. The evidence
  view rendered "No evidence." when the evidence route answered 403, and the case file said "No
  source->sink path has been established" when the source-to-sink route did.
- The markup is the one source of its English text. `applyLang()` rewrote ~80 static strings at
  start-up from a second catalogue (with duplicate keys, positional selectors, and icons dropped
  from eight buttons on the way); it is gone, and the catalogue holds only what JavaScript renders.
- Dead code is gone: the IOC dashboard CSS (malware analysis, outside the mission), the legacy
  finding-detail and node-panel CSS, the phase chip that was never shown, and the second modal
  backdrop handler.

Source-level checks like the other SPA tests, and the behaviour of the error paths executed with
`node` when it is installed.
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
ASSESS = (WEB / "assessment.js").read_text(encoding="utf-8")
PALETTE = (WEB / "palette.js").read_text(encoding="utf-8")
HTML = (WEB / "index.html").read_text(encoding="utf-8")
CSS = (WEB / "styles.css").read_text(encoding="utf-8")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")


def _block(src: str, start: str) -> str:
    """A top-level JS declaration: a function or class up to its closing brace, or one line."""
    i = src.index(start)
    if start.startswith(("function", "async function", "class")):
        return src[i:src.index("\n}\n", i) + 3]
    return src[i:src.index("\n", i) + 1]


# --------------------------------------------------------------------------- the API client
_CLIENT = "\n".join([
    _block(APP, "const ESC_MAP"), _block(APP, "const esc ="),
    _block(APP, "class ApiError"), _block(APP, "async function api("),
    _block(APP, "function apiAnnounces("), _block(APP, "let _apiProblems"),
    _block(APP, "function apiProblem("), _block(APP, "function apiNotice("),
    _block(APP, "function apiStatusLine("),
    _block(APP, "function apiErrorText("), _block(APP, "function apiErrorHtml("),
])

_HARNESS = r"""
const els = {"#apiProblem": {hidden: true}, "#apiProblemText": {innerHTML: ""}};
const $ = (s) => els[s] || null;
let answer = null, seen = [];
async function fetch(path, init) {
  seen.push({path, init});
  if (answer.throws) throw new TypeError("Failed to fetch");
  return {ok: answer.status >= 200 && answer.status < 300, status: answer.status,
          statusText: answer.statusText || "", text: async () => answer.body};
}
"""


def _run_client(cases: list) -> list:
    script = _HARNESS + _CLIENT + f"""
(async () => {{
  const out = [];
  for (const c of {json.dumps(cases)}) {{
    answer = c.answer; seen = [];
    els["#apiProblem"].hidden = true; els["#apiProblemText"].innerHTML = ""; _apiProblems = 0;
    const row = {{}};
    try {{ row.value = await api(c.path, c.init); }}
    catch (e) {{
      row.error = {{name: e.name, status: e.status, code: e.code, message: e.message,
                   method: e.method, path: e.path, text: apiErrorText(e),
                   html: apiErrorHtml("Evidence could not be loaded.", e)}};
    }}
    row.announced = !els["#apiProblem"].hidden;
    row.strip = els["#apiProblemText"].innerHTML;
    row.sent = seen.map(s => ({{path: s.path, method: s.init && s.init.method,
                               body: s.init && s.init.body,
                               headers: s.init && s.init.headers instanceof Headers
                                 ? Object.fromEntries(s.init.headers.entries()) : null}}));
    out.push(row);
  }}
  process.stdout.write(JSON.stringify(out));
}})();
"""
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


def _envelope(status, code, message):
    return json.dumps({"error": {"code": code, "message": message, "status": status}})


@needs_node
def test_api_returns_the_body_of_a_success():
    ok, empty, posted = _run_client([
        {"path": "/api/projects/p1/evidence", "answer": {"status": 200, "body": '{"evidence": []}'}},
        {"path": "/api/stop", "answer": {"status": 204, "body": ""}},
        {"path": "/api/projects", "init": {"json": {"name": "A"}},
         "answer": {"status": 200, "body": '{"id": "p2"}'}},
    ])
    assert ok["value"] == {"evidence": []} and not ok["announced"]
    assert empty["value"] is None and not empty["announced"]
    assert posted["value"] == {"id": "p2"}
    sent = posted["sent"][0]
    assert sent["method"] == "POST" and json.loads(sent["body"]) == {"name": "A"}
    assert sent["headers"]["content-type"] == "application/json"


@needs_node
def test_a_refused_call_throws_and_is_announced():
    """The case the backlog names: a 403 on the evidence route is an error, not an empty list."""
    (row,) = _run_client([{
        "path": "/api/projects/p1/evidence",
        "answer": {"status": 403, "body": _envelope(403, "route_not_authorized",
                                                    "role viewer may not read <evidence>")}}])
    assert "value" not in row
    err = row["error"]
    assert err["name"] == "ApiError" and err["status"] == 403
    assert err["code"] == "route_not_authorized" and err["method"] == "GET"
    assert err["path"] == "/api/projects/p1/evidence"
    assert row["announced"] and "Refused by the API." in row["strip"]
    assert "GET /api/projects/p1/evidence" in row["strip"] and "HTTP 403 · route_not_authorized" in row["strip"]
    # The server's message is data: escaped in the strip and in place of the list.
    assert "&lt;evidence&gt;" in row["strip"] and "<evidence>" not in row["strip"]
    assert "&lt;evidence&gt;" in err["html"] and "<evidence>" not in err["html"]
    assert 'class="load-error"' in err["html"] and "Evidence could not be loaded." in err["html"]


@needs_node
def test_a_query_string_never_reaches_the_error_text():
    (row,) = _run_client([{
        "path": "/api/projects/p1/raw-export?download=1&token=s3cret",
        "answer": {"status": 500, "body": _envelope(500, "internal_error", "boom")}}])
    assert row["error"]["path"] == "/api/projects/p1/raw-export"
    assert "s3cret" not in row["strip"] and "download=1" not in row["strip"]
    assert "s3cret" not in row["error"]["html"]


@needs_node
def test_server_failures_and_silence_are_announced():
    failed, unanswered, garbled = _run_client([
        {"path": "/api/projects/p1/source-to-sink",
         "answer": {"status": 500, "body": _envelope(500, "internal_error", "boom")}},
        {"path": "/api/projects/p1", "answer": {"throws": True}},
        {"path": "/api/projects/p1", "answer": {"status": 200, "body": "<html>proxy</html>"}},
    ])
    assert failed["error"]["status"] == 500 and failed["announced"]
    assert "The API failed." in failed["strip"] and "internal_error" in failed["strip"]
    assert unanswered["error"]["status"] == 0 and unanswered["announced"]
    assert "The API did not answer." in unanswered["strip"]
    assert garbled["error"]["code"] == "unreadable_answer" and garbled["announced"]


@needs_node
def test_sign_in_states_point_to_sign_in_and_leave_the_strip_to_the_banners():
    """401 and 403 session_required raise the wrapper's banners; the strip does not repeat them,
    and the error text in place says how to sign in."""
    unauth, session = _run_client([
        {"path": "/api/projects", "answer": {"status": 401, "body": _envelope(401, "unauthenticated", "no")}},
        {"path": "/api/settings", "init": {"method": "POST"},
         "answer": {"status": 403, "body": _envelope(403, "session_required", "sign in")}},
    ])
    assert unauth["error"]["status"] == 401 and not unauth["announced"]
    assert "retrace login" in unauth["error"]["text"]
    assert session["error"]["code"] == "session_required" and not session["announced"]
    assert "signed-in browser session" in session["error"]["text"]
    assert "retrace login" in session["error"]["text"]


@needs_node
def test_a_404_is_the_callers_to_explain():
    (row,) = _run_client([{"path": "/api/projects/gone",
                           "answer": {"status": 404, "body": _envelope(404, "not_found", "project not found")}}])
    assert row["error"]["status"] == 404 and not row["announced"]
    assert row["error"]["text"] == "HTTP 404 · not_found: project not found"


def test_api_goes_through_the_wrapped_fetch():
    """The session header and the sign-in banners live in the window.fetch wrapper; api() must call
    the wrapped fetch, not a saved original."""
    body = _block(APP, "async function api(")
    assert "await fetch(path, init)" in body and "realFetch" not in body
    wrapper = APP[:APP.index("class ApiError")]
    assert 'headers.set("X-Retrace-Session", check)' in wrapper
    assert "response.status === 401" in wrapper and "showAuthBanner()" in wrapper
    assert 'j.error.code === "session_required"' in wrapper and "showSessionBanner()" in wrapper


def test_the_banners_use_the_design_tokens():
    """The sign-in banners carried hard-coded inline styles (#7f1d1d, system-ui)."""
    wrapper = APP[:APP.index("class ApiError")]
    assert "style.cssText" not in wrapper and "#7f1d1d" not in wrapper and "system-ui" not in wrapper
    for cls in (".sys-banner{", ".sys-banner-auth{", ".sys-banner-session{", ".sign-out-btn{",
                ".api-problem{", ".load-error{"):
        assert cls in CSS, cls
    block = CSS[CSS.index(".sys-banner{"):CSS.index(".sign-out-btn:hover")]
    assert not re.search(r"#[0-9a-fA-F]{3,6}\b", block), "a component hardcodes a colour"
    assert 'id="apiProblem"' in HTML and 'role="alert"' in re.search(r'<div id="apiProblem"[^>]*>', HTML).group(0)
    assert re.search(r'<button id="apiProblemClose"[^>]*aria-label="[^"]+"', HTML)


# --------------------------------------------------------------------------- where it matters
def test_findings_evidence_and_case_file_paths_use_the_client():
    for src, start in ((APP, "async function boot("), (APP, "async function fetchProjects("),
                       (APP, "async function openProject("), (APP, "async function loadEvidence("),
                       (APP, "async function ensureFindingAux("), (APP, "async function createProject("),
                       (ASSESS, "async function loadAssessment("), (ASSESS, "async function loadPosture("),
                       (ASSESS, "async function loadReports("), (PALETTE, "async function buildPaletteIndex(")):
        body = _block(src, start)
        assert "api(" in body, start
        assert "fetch(" not in body, f"{start} still calls fetch directly"


@needs_node
def test_a_refused_evidence_fetch_does_not_read_as_no_evidence():
    script = _HARNESS + _CLIENT + "\n".join([
        _block(APP, "function icon("), _block(APP, "function evidenceLocation("),
        "let evidenceData = [], evidenceLoadError = null;",
        _block(APP, "function renderEvidence("),
    ]) + r"""
const box = {innerHTML: ""}; els["#evidenceList"] = box;
const err = new ApiError(403, "route_not_authorized", "no", "GET", "/api/projects/p1/evidence");
const out = {};
evidenceLoadError = err; renderEvidence(""); out.refusedEmpty = box.innerHTML;
evidenceData = [{id: "E-0001", source: "ghidra", summary: "strcpy call"}];
renderEvidence(""); out.refusedStale = box.innerHTML;
renderEvidence("no-such-record"); out.refusedStaleFiltered = box.innerHTML;
evidenceLoadError = null; evidenceData = []; renderEvidence(""); out.empty = box.innerHTML;
process.stdout.write(JSON.stringify(out));
"""
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    out = json.loads(res.stdout)
    assert "No evidence." not in out["refusedEmpty"]
    assert "Evidence could not be loaded" in out["refusedEmpty"] and "HTTP 403" in out["refusedEmpty"]
    assert "could not be refreshed" in out["refusedStale"] and "E-0001" in out["refusedStale"]
    assert "could not be refreshed" in out["refusedStaleFiltered"]
    assert "This is not an empty evidence list" not in out["refusedStaleFiltered"]
    assert "No evidence." in out["empty"]


@needs_node
def test_the_case_file_says_when_a_section_failed_to_load():
    script = _HARNESS + _CLIENT + "\n".join([
        _block(APP, "function chainsForFinding("), _block(APP, "function sourceSinkHtml("),
        _block(APP, "function validationHtml("),
    ]) + r"""
const err = new ApiError(403, "route_not_authorized", "no", "GET", "/api/projects/p1/source-to-sink");
const f = {title: "strcpy overflow"};
process.stdout.write(JSON.stringify({
  s2sRefused: sourceSinkHtml(f, null, err), s2sNone: sourceSinkHtml(f, [], null),
  valRefused: validationHtml(f, null, err), valNone: validationHtml(f, null, null),
}));
"""
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    out = json.loads(res.stdout)
    assert "No source→sink path has been established" not in out["s2sRefused"]
    assert "could not be loaded" in out["s2sRefused"] and "HTTP 403" in out["s2sRefused"]
    assert "No source→sink path has been established" in out["s2sNone"]
    assert "validator is unavailable" not in out["valRefused"] and "HTTP 403" in out["valRefused"]
    assert "validator is unavailable" in out["valNone"]


def test_an_unloaded_project_is_not_an_empty_project():
    body = _block(APP, "function renderFindings(")
    assert body.index("if(projectLoadError)") < body.index("if(!findingsData.length)")
    assert "This is not an empty project." in body
    opened = _block(APP, "async function openProject(")
    assert "projectOpenFailed(id, e); return false;" in opened
    assert opened.index("api(") < opened.index("sessionId=id")
    aux = _block(APP, "async function ensureFindingAux(")
    assert "chainsError" in aux and "validatorError" in aux
    assert "aux.chainsError" in APP and "aux.validatorError" in APP


# --------------------------------------------------------------------------- one source of text
def test_nothing_rewrites_the_markup_at_start_up():
    for gone in ("applyLang", "initLang", "ensureInfoPanel", "setTailText", "setPlaceholder(",
                 "Object.assign(I18N"):
        assert gone not in APP, f"{gone} is back"
    assert "data-i18n" not in HTML, "markup keys a catalogue nothing reads"
    # The two workflow notes applyLang inserted are markup now.
    assert 'id="stringsExplainPanel" class="analysis-note"' in HTML
    assert 'id="importsExplainPanel" class="analysis-note"' in HTML


def _catalogue_keys() -> list:
    start = APP.index("\n  en: {") + len("\n  en: {")
    return re.findall(r'"([a-zA-Z0-9_.\-]+)"\s*:', APP[start:APP.index("\n};", start)])


def test_the_catalogue_holds_what_javascript_renders_and_nothing_else():
    keys = _catalogue_keys()
    assert len(keys) == len(set(keys)), "a key is defined twice (the later one silently wins)"
    used = set(re.findall(r'\bt\("([a-zA-Z0-9_.\-]+)"\)', APP))
    assert used <= set(keys), f"t() keys with no text: {sorted(used - set(keys))}"
    assert set(keys) <= used, f"catalogue entries nothing renders: {sorted(set(keys) - used)}"
    assert not re.search(r"\bt\((?!\")", APP.replace("function t(key)", "")), "a computed t() key"


def test_buttons_keep_their_icons():
    """applyLang assigned textContent to eight buttons and dropped their icons."""
    for bid in ("validateAll", "evLocalAi", "strLocalAi", "runGraphDiff", "projCreate",
                "targetBtn", "saveSettings"):
        tag = re.search(rf'<button id="{bid}"[^>]*>(.*?)</button>', HTML, re.S)
        assert tag and "<svg" in tag.group(1), bid


# --------------------------------------------------------------------------- dead code
def test_one_backdrop_handler_and_it_closes_through_close_modal():
    assert APP.count('classList?.contains("modal")') == 1
    assert 'e.target.id===id' not in APP, "the second backdrop handler (no focus restore) is back"
    handler = APP[APP.index('document.addEventListener("mousedown"'):]
    assert "closeModal(e.target)" in handler[:200]


def test_the_phase_chip_that_was_never_shown_is_gone():
    assert "phaseChip" not in HTML and "phaseChip" not in APP
    for gone in ("togglePhasePop", "renderPhase", "loadPhase", "phase-pop", "phase-chip"):
        assert gone not in APP and gone not in CSS, gone


#: Unreferenced on purpose: design-system primitives documented in styles.css (button weights,
#: badge tones, the tooltip, the inset region, the screen-reader-only utility). Anything else a
#: stylesheet styles must be something the SPA renders.
_PRIMITIVES = {"sr-only", "btn-ghost", "tip", "inset", "badge-ok", "badge-deny", "badge-accent",
               "badge-sev"}


def test_no_stylesheet_rule_styles_markup_nothing_renders():
    """Every class a rule styles is rendered by the SPA. A class kept on purpose without a user
    belongs in `_PRIMITIVES` above, with the reason; adding it there is the visible decision."""
    css = re.sub(r"/\*.*?\*/", "", CSS, flags=re.S)
    classes = set()
    for sel in re.findall(r"([^{}]+)\{", css):
        if not sel.strip().startswith("@"):
            classes.update(re.findall(r"\.(-?[A-Za-z_][\w-]*)", sel))
    src = "\n".join((APP, ASSESS, PALETTE, HTML))
    words = set(re.findall(r"[A-Za-z_][\w-]*", src))
    # classes built at render time: `sev-${x}`, "f-class-"+x
    prefixes = set(re.findall(r"([A-Za-z][\w-]*-)(?:\$\{|\"\s*\+|'\s*\+)", src))
    dead = sorted(c for c in classes - _PRIMITIVES
                  if c not in words and not any(c.startswith(p) for p in prefixes))
    assert not dead, f"CSS for markup nothing renders: {dead}"
    assert "ioc" not in CSS.lower(), "IOC dashboard styles are malware analysis, outside the mission"
    assert "#view-iocs" not in CSS and "lang-toggle" not in CSS


# --------------------------------------------------------------------------- no mixed project state
_PROJECT_HARNESS = r"""
// The model chip (Team & models, tested in test_ui_batch24): this harness loads the project
// functions only, so it stands in for the chip.
const chipRefreshes = [];
function refreshModelChip(pid){ chipRefreshes.push(pid); }
// The runtime plans (tested in test_ui_batch25): a project switch resets them and reads them again.
function planReset(){}
async function planRestore(){}
// The runtime inputs (tested in test_ui_batch30): the same, a reset and a read.
function inputsReset(){}
async function inputsRestore(){}
const mk = () => ({hidden: false, value: "", textContent: "", innerHTML: "",
                   querySelector: () => null});
const els = {};
const $ = (s) => (els[s] = els[s] || mk());
let routes = {}, seen = [], calls = [];
async function fetch(path, init) {
  const method = ((init && init.method) || "GET").toUpperCase();
  seen.push(method + " " + path);
  const a = routes[method + " " + path] || {status: 404, body: ""};
  return {ok: a.status >= 200 && a.status < 300, status: a.status, statusText: "",
          text: async () => a.body, json: async () => JSON.parse(a.body || "{}")};
}
const rec = (name) => (...args) => { calls.push(name); };
const connect = rec("connect"), enable = (on) => calls.push("enable:" + on);
const resetChat = rec("resetChat"), resetFindings = rec("resetFindings");
const setEcount = rec("setEcount"), setTcount = rec("setTcount"), setCount = rec("setCount");
const renderStrings = rec("renderStrings"), renderImports = rec("renderImports");
const renderArtifacts = rec("renderArtifacts"), renderToollog = rec("renderToollog");
const renderUsage = rec("renderUsage"), renderFindings = rec("renderFindings");
const renderEvidence = rec("renderEvidence"), invalidatePaletteIndex = rec("invalidatePaletteIndex");
const loadProjects = rec("loadProjects");
const confirm = () => true, alert = rec("alert");
let sessionId = null, evSource = null, projectLoadError = null, evidenceLoadError = null;
let evidenceData = [], toollogData = [], stringsData = [], importsData = [], artifactsData = [];
function selectA() {
  sessionId = "A"; evSource = {closed: false, close() { this.closed = true; }};
  evidenceData = [{id: "E-0001"}]; stringsData = ["a"]; importsData = ["CreateProcessA"];
  $("#railProj").value = "A"; $("#activeProj").textContent = "Project A"; calls = []; seen = [];
}
function state() {
  return {sessionId, streamOpen: !!(evSource && !evSource.closed), rail: $("#railProj").value,
          active: $("#activeProj").textContent, evidence: evidenceData.length,
          strings: stringsData.length, projectLoadError: !!projectLoadError, calls,
          strip: $("#apiProblem").hidden === false ? $("#apiProblemText").innerHTML : ""};
}
"""


def _run_projects(scenario: str) -> dict:
    blocks = "\n".join([
        _CLIENT, _block(APP, "async function fetchProjects("),
        _block(APP, "function projectOpenFailed("), _block(APP, "function deselectProject("),
        _block(APP, "async function openProject("), _block(APP, "async function deleteProject("),
    ])
    script = _PROJECT_HARNESS + blocks + f"""
(async () => {{
  const unavailable = {{status: 503, body: {json.dumps(_envelope(503, "unavailable", "store locked"))}}};
  {scenario}
  process.stdout.write(JSON.stringify(state()));
}})();
"""
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


@needs_node
def test_a_failed_switch_keeps_the_open_project_fully_selected():
    """The rail said B while the session, the stream and the data were A's: the next upload or
    chat landed in A."""
    out = _run_projects('selectA(); $("#railProj").value = "B"; '
                        'routes = {"GET /api/projects/B": unavailable}; await openProject("B");')
    assert out["sessionId"] == "A" and out["rail"] == "A" and out["streamOpen"]
    assert out["active"] == "Project A" and out["evidence"] == 1 and out["strings"] == 1
    assert not out["projectLoadError"], "A's views must not say A could not be loaded"
    assert "connect" not in out["calls"] and "enable:false" not in out["calls"]
    assert "Project B could not be opened" in out["strip"] and "HTTP 503" in out["strip"]


@needs_node
def test_a_failed_first_open_leaves_no_project():
    out = _run_projects('routes = {"GET /api/projects/B": unavailable}; await openProject("B");')
    assert out["sessionId"] is None and not out["streamOpen"] and out["rail"] == ""
    assert out["projectLoadError"] and "enable:false" in out["calls"]


@needs_node
def test_a_failed_reopen_after_deleting_the_open_project_leaves_no_project():
    out = _run_projects(
        'selectA(); routes = {"DELETE /api/projects/A": {status: 200, body: "{}"},'
        ' "GET /api/projects": {status: 200, body: JSON.stringify({projects: [{id: "B"}]})},'
        ' "GET /api/projects/B": unavailable}; await deleteProject("A");')
    assert out["sessionId"] is None and not out["streamOpen"]
    assert out["evidence"] == 0 and out["strings"] == 0 and out["active"] == "—"
    assert out["projectLoadError"] and "enable:false" in out["calls"]


@needs_node
def test_failed_case_file_loads_are_not_cached():
    script = _HARNESS + _CLIENT + "\n".join([
        "let sessionId = \"p1\";",
        _block(APP, "let _findingAux="), _block(APP, "async function ensureFindingAux("),
    ]) + r"""
(async () => {
  answer = {status: 500, body: ""};
  await ensureFindingAux(); await ensureFindingAux();
  const failed = seen.length;
  answer = {status: 200, body: '{"chains": [], "results": []}'};
  await ensureFindingAux(); const recovered = seen.length;
  await ensureFindingAux(); const cached = seen.length;
  process.stdout.write(JSON.stringify({failed, recovered, cached}));
})();
"""
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    out = json.loads(res.stdout)
    assert out["failed"] == 4, "a failed answer was kept: the second case file did not ask again"
    assert out["recovered"] == 6 and out["cached"] == 6, "a good answer is reused per project"


def test_the_report_centre_names_a_failed_readiness_load():
    # W3-4: the report centre's one list is the readiness list (the validator's categories were a
    # second, contradictory count); a failed load is still named on the page, never shown as
    # "nothing blocks delivery".
    body = _block(ASSESS, "function renderReports(")
    assert 'apiErrorHtml("Could not compute readiness. Exports still work.' in body
    assert "readyError)" in body
    assert "readyRes && readyRes.__error" in _block(ASSESS, "async function loadReports(")


def test_hardening_from_the_security_review():
    assert 'value="${esc(p.id)}"' in _block(APP, "async function loadProjects(")
    z = int(re.search(r"--z-system:(\d+)", CSS).group(1))
    others = [int(v) for v in re.findall(r"z-index:(\d+)", CSS)]
    assert z > max(others), "a layer covers the sign-in banners"
    assert "split(/[?#]/)[0]" in _block(APP, "class ApiError")
