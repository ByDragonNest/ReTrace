"""Batch 22 SPA: analyst-authored findings, call-site outcomes and verbatim runtime quotes.

What has to hold:
- "New finding" (Findings view, and the N key) and "Edit" (case file) open one form. Every input is
  labelled, reachable from the keyboard and bounded like the server: title 200, each text 8000, at
  most 20 evidence records. CONFIRMED_* is offered only once an evidence record is picked, and
  unpicking the last one drops a confirmed status back to HYPOTHESIS.
- A new finding is POSTed to /api/projects/{pid}/findings with the contract's fields only; an edit
  is PATCHed to /api/projects/{pid}/findings/{fid} with only what changed. A 422 `detail` is shown
  in the form, as text. Another author's finding says "Your edit is recorded as the analyst's
  decision"; an analyst's finding carries "written by the analyst".
- GET /api/projects/{pid}/ledger is shown as the "Call-site outcomes" tab: the runtime queue first,
  the counts by outcome, then a filterable table. An outcome is set with a reason through
  POST .../ledger/{entry_id}; an analyst's outcome is marked. Model and target text stays text.
- `runtime_quotes_verified` is shown in the case file as quotations, each with its record id.

The JavaScript is executed with node against stubbed fetch answers, like the other SPA tests.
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

#: Markup a model, a bridge or the target can write into any field.
PAYLOAD = '"><img src=x onerror=alert(1)><script>alert(2)</script>'


def _block(start: str) -> str:
    """A top-level declaration: a function up to its closing brace, a const up to its `;`."""
    i = APP.index(start)
    if start.startswith(("function", "async function", "class")):
        return APP[i:APP.index("\n}\n", i) + 3]
    return APP[i:APP.index(";\n", i) + 2]


_BASE = "\n".join(_block(s) for s in (
    "const ESC_MAP", "const esc =", "function icon(", "class ApiError", "async function api(",
    "function apiAnnounces(", "function apiStatusLine(", "function apiErrorText(",
    "function apiErrorHtml(", "function findingStatusLabel(", "function findingKey(",
    "function localizeFindingText(", "function firstLine(", "function evidenceById(",
    "function evidenceLocationText(", "const ANALYZER_LABEL", "function statusSetBy(",
    "function findingIndexByRef(", "const SEV_ORDER", "function isRejected(",
    "function preRejectionStatus(", "function outcomeText(",
    # batch 22
    "const AF_MAX", "const AF_SEVERITIES", "const AF_STATUSES", "const AF_STATUS_LABEL",
    "const AF_TEXTS", "const AF_EV_SHOWN", "function isAnalystFinding(", "function editableByYou(", "function afCited(",
    "function afIsConfirmed(",
    "function afValuesOf(", "function afNormal(", "function findingFormErrors(",
    "function findingFormBody(", "function afEvidenceText(", "function afEvidenceMatches(",
    "function afPickedHtml(", "function afOptionsHtml(", "function afStatusOptionsHtml(",
    "const AF_REASON_MIN", "function afDecisions(", "function decisionFormErrors(",
    "function decisionFormBody(", "function decideAuthor(", "function decisionFormHtml(",
    "function afOutcomeText(",
    "function afFieldHtml(", "function findingFormHtml(", "function afReadForm(",
    "function afRefsChanged(", "function afShowErrors(", "function afErrorText(",
    "async function submitFindingForm(", "function analystBadgeHtml(", "function caseEditHtml(",
    "function runtimeQuotesHtml(",
    "const LEDGER_OUTCOMES", "const LEDGER_LABEL", "const LEDGER_BY", "const LEDGER_REASON_MIN",
    "let _ledger =", "function ledgerOutcomeHtml(", "function ledgerByHtml(", "function ledgerCounts(",
    "function ledgerMatches(", "function ledgerFindingHtml(", "function ledgerSevHtml(",
    "function ledgerApiHtml(", "function visibleText(", "function clockText(",
    "const LEDGER_TRIED_OUTCOME", "function ledgerTriedHtml(",  # batch 30: inputs tried
    "function ledgerRowHtml(", "function ledgerQueueRowHtml(",
    "function ledgerFormHtml(", "function ledgerBody(", "function ledgerHtml(",
    "function ledgerBlock(", "function ledgerModelSettled(",
    "function ledgerEntry(", "async function submitLedgerOutcome(",
))

_HARNESS = r"""
const apiProblem = (e) => e;
let sessionId = "P1", _evLoading = false, evidenceLoadError = null, _af = null;
var evidenceData = [];
const findingsData = [], findingKeyIdx = new Map();
let routes = {}, sent = [];
async function fetch(path, init) {
  const method = ((init && init.method) || "GET").toUpperCase();
  sent.push({method, path, body: init && init.body ? JSON.parse(init.body) : null});
  const a = routes[method + " " + path] || {status: 404, body: ""};
  return {ok: a.status >= 200 && a.status < 300, status: a.status, statusText: a.statusText || "",
          text: async () => a.body};
}
/* A small DOM: elements by id, with the few members the form code reads and writes. */
function el(id, value) {
  return {id, value: value == null ? "" : value, hidden: false, textContent: "", innerHTML: "",
          attrs: {}, focused: false, disabled: false,
          setAttribute(k, v) { this.attrs[k] = String(v); }, removeAttribute(k) { delete this.attrs[k]; },
          focus() { this.focused = true; }, scrollIntoView() {}};
}
function fakeBody(values) {
  const els = {};
  Object.entries(values).forEach(([id, v]) => { els[id] = el(id, v); });
  ["afNote", "afServerErr", "afSubmit", "afPicked", "afOpts", "afEvCount", "afEvErr"].forEach(id => { els[id] = els[id] || el(id); });
  for (const k of ["afTitle","afSeverity","afCwe","afLocation","afDescription","afImpact","afRecommendation","afStatus","afReason"]) {
    els[k + "Err"] = els[k + "Err"] || el(k + "Err");
  }
  return {els, html: "", set innerHTML(v) { this.html = v; }, get innerHTML() { return this.html; },
          querySelector(sel) { return sel.startsWith("#") ? (els[sel.slice(1)] || null) : null; }};
}
const modal = {hidden: false};
function $(sel) { return sel === "#findingFormModal" ? modal : null; }
function bindFindingForm() {}
function staleFindingAux() {}
let refreshed = 0, opened = [], ledgerLoads = 0, rendered = 0, _rv = null;
function rvFresh(idx) { return {idx}; }
async function refreshFindingsFromServer() { refreshed++; }
async function openFindingRef(ref) { opened.push(ref); return true; }
async function loadLedger() { ledgerLoads++; }
function renderLedger() { rendered++; }
"""


def _node(script: str):
    res = subprocess.run([NODE, "-e", _BASE + _HARNESS + script], capture_output=True, text=True,
                         timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


# =========================================================================== form validation
@needs_node
def test_the_form_refuses_what_the_server_would_refuse():
    out = _node(r"""
const ok = {title:"Stack overflow in FUN_1", severity:"HIGH", cwe:"cwe-121", location:"FUN_1 @ 0x401000",
  description:"d", impact:"", recommendation:"", evidence_refs:["E-0001"], status:"CONFIRMED_STATIC"};
const e = (over, keep) => findingFormErrors({...ok, ...over}, keep);
process.stdout.write(JSON.stringify({
  ok: e({}),
  noTitle: e({title:"   "}),
  longTitle: e({title:"x".repeat(201)}),
  title200: e({title:"x".repeat(200)}),
  noSeverity: e({severity:""}),
  badSeverity: e({severity:"URGENT"}),
  badCwe: e({cwe:"121"}),
  longText: e({impact:"y".repeat(8001)}),
  text8000: e({impact:"y".repeat(8000)}),
  longLocation: e({location:"z".repeat(301)}), location300: e({location:"z".repeat(300)}),
  refs21: e({evidence_refs:Array.from({length:21}, (_, i) => "E-" + String(i).padStart(4, "0"))}),
  refs20: e({evidence_refs:Array.from({length:20}, (_, i) => "E-" + String(i).padStart(4, "0"))}),
  confirmedNoRefs: e({evidence_refs:[]}),
  dynamicNoRefs: e({evidence_refs:[], status:"CONFIRMED_DYNAMIC"}),
  hypothesisNoRefs: e({evidence_refs:[], status:"HYPOTHESIS"}),
  badStatus: e({status:"PROBABLE"}),
  keepOnEdit: e({status:""}, true),
  emptyOnNew: e({status:""}, false),
}));
""")
    assert out["ok"] == {} and out["title200"] == {} and out["text8000"] == {} and out["refs20"] == {}
    assert set(out["noTitle"]) == {"title"} and set(out["longTitle"]) == {"title"}
    assert "200" in out["longTitle"]["title"]
    assert set(out["noSeverity"]) == {"severity"} and set(out["badSeverity"]) == {"severity"}
    assert set(out["badCwe"]) == {"cwe"}
    assert set(out["longText"]) == {"impact"} and "8000" in out["longText"]["impact"]
    assert set(out["longLocation"]) == {"location"} and out["location300"] == {}
    assert set(out["refs21"]) == {"evidence_refs"} and "20" in out["refs21"]["evidence_refs"]
    assert "evidence record" in out["confirmedNoRefs"]["status"]
    assert set(out["dynamicNoRefs"]) == {"status"} and out["hypothesisNoRefs"] == {}
    assert set(out["badStatus"]) == {"status"}
    assert out["keepOnEdit"] == {}, "an edit may keep a status that is none of the four"
    assert set(out["emptyOnNew"]) == {"status"}


@needs_node
def test_a_new_finding_body_carries_the_contract_fields_only():
    out = _node(r"""
process.stdout.write(JSON.stringify({
  full: findingFormBody({title:"  Heap overflow  ", severity:"high", cwe:" cwe-122 ", location:"FUN_2",
    description:"d", impact:"i", recommendation:"r", evidence_refs:["E-0002", "E-0001", "E-0002", " "],
    status:"confirmed_static"}),
  bare: findingFormBody({title:"t", severity:"LOW", cwe:"", location:"", description:"", impact:"",
    recommendation:"", evidence_refs:[], status:""}),
}));
""")
    assert out["full"] == {"title": "Heap overflow", "severity": "HIGH", "status": "CONFIRMED_STATIC",
                           "cwe": "CWE-122", "location": "FUN_2", "description": "d", "impact": "i",
                           "recommendation": "r", "evidence_refs": ["E-0002", "E-0001"]}
    assert out["bare"] == {"title": "t", "severity": "LOW", "status": "HYPOTHESIS"}
    allowed = {"title", "severity", "cwe", "location", "description", "impact", "recommendation",
               "evidence_refs", "status"}
    assert set(out["full"]) <= allowed


@needs_node
def test_an_edit_sends_only_what_changed():
    out = _node(r"""
const orig = {id:"F-1", title:"Overflow", severity:"high", cwe:"CWE-121", location:"FUN_1",
  description:"d", remediation:"use strncpy", evidence_refs:["E-0001","E-0002"], status:"HYPOTHESIS",
  origin:"llm", model_enrichment:{x:"y"}};
const v = afValuesOf(orig);
const observation = {...orig, status:"OBSERVATION"};
process.stdout.write(JSON.stringify({
  values: v,
  same: findingFormBody(v, orig),
  reordered: findingFormBody({...v, evidence_refs:["E-0002","E-0001"]}, orig),
  title: findingFormBody({...v, title:"Overflow in FUN_1 "}, orig),
  cleared: findingFormBody({...v, cwe:""}, orig),
  refs: findingFormBody({...v, evidence_refs:["E-0001"]}, orig),
  added: findingFormBody({...v, evidence_refs:["E-0003"]}, orig),
  status: findingFormBody({...v, status:"CONFIRMED_STATIC"}, orig),
  keep: findingFormBody({...afValuesOf(observation), severity:"MEDIUM"}, observation),
}));
""")
    assert out["values"]["recommendation"] == "use strncpy" and out["values"]["severity"] == "HIGH"
    assert out["same"] is None and out["reordered"] is None
    assert out["title"] == {"title": "Overflow in FUN_1"}
    assert out["cleared"] == {"cwe": ""}
    # A cited id is never dropped by an edit (the server refuses it: `evidence_removal`); an
    # addition sends the cited ids and the new one.
    assert out["refs"] is None
    assert out["added"] == {"evidence_refs": ["E-0001", "E-0002", "E-0003"]}
    assert out["status"] == {"status": "CONFIRMED_STATIC"}
    assert out["keep"] == {"severity": "MEDIUM"}, "a kept status is not sent"


# =========================================================================== form markup
@needs_node
def test_every_input_is_labelled_bounded_and_escaped():
    out = _node(r"""
const P = %s;
evidenceData = [{id:"E-0001", tool_name:P, summary:P, location:{function:P}}, {id:"E-0002", summary:"xref"}];
const st = {mode:"new", orig:null, values:{...afValuesOf(null), title:P, location:P, description:P},
  refs:[], status:"HYPOTHESIS", errors:{title:P}, serverError:"The server refused it: " + P,
  busy:false, query:P, note:""};
const none = findingFormHtml(st);
st.refs = ["E-0001", P]; st.query = "";
const picked = findingFormHtml(st);
process.stdout.write(JSON.stringify({none, picked}));
""" % json.dumps(PAYLOAD))
    for name, html in out.items():
        for raw in ("<img", "<script", "onerror=alert(1)>"):
            assert raw not in html, (name, raw)
        # Every control has a label naming it.
        ids = re.findall(r'<(?:input|select|textarea)\b[^>]*\bid="([^"]+)"', html)
        assert {"afTitle", "afSeverity", "afCwe", "afLocation", "afDescription", "afImpact",
                "afRecommendation", "afEvSearch", "afStatus"} <= set(ids)
        for i in ids:
            assert '<label class="af-label' in html and f'for="{i}"' in html, i
        # The server's bounds.
        assert re.search(r'id="afTitle"[^>]*maxlength="200"', html)
        for t in ("afDescription", "afImpact", "afRecommendation"):
            assert re.search(rf'id="{t}"[^>]*maxlength="8000"', html), t
        assert 'aria-invalid="true"' in html and 'aria-describedby="afTitleErr"' in html
        assert 'role="alert"' in html
    none, picked = out["none"], out["picked"]
    assert re.search(r'<option value="CONFIRMED_STATIC"[^>]*disabled', none)
    assert re.search(r'<option value="CONFIRMED_DYNAMIC"[^>]*disabled', none)
    assert not re.search(r'<option value="CONFIRMED_STATIC"[^>]*disabled', picked)
    assert '0 / 20' in none and '2 / 20' in picked
    assert 'data-af-unpick="E-0001"' in picked and 'aria-label="Remove E-0001"' in picked


@needs_node
def test_at_twenty_records_the_rest_cannot_be_picked():
    out = _node(r"""
evidenceData = Array.from({length:25}, (_, i) => ({id:"E-" + String(i + 1).padStart(4, "0"), summary:"r" + i}));
const st = {refs:evidenceData.slice(0, 20).map(e => e.id), query:""};
const html = afOptionsHtml(st);
process.stdout.write(JSON.stringify({
  checked: (html.match(/ checked/g) || []).length,
  disabled: (html.match(/ disabled/g) || []).length,
  search: afEvidenceMatches("r21").map(e => e.id),
}));
""")
    assert out == {"checked": 20, "disabled": 5, "search": ["E-0022"]}


@needs_node
def test_unpicking_the_last_record_drops_a_confirmed_status():
    out = _node(r"""
const body = fakeBody({afStatus:"CONFIRMED_DYNAMIC"});
const st = {mode:"new", orig:null, refs:[], status:"CONFIRMED_DYNAMIC", query:"", note:""};
afRefsChanged(body, st);
process.stdout.write(JSON.stringify({status: st.status, note: body.els.afNote.textContent,
  options: body.els.afStatus.innerHTML}));
""")
    assert out["status"] == "HYPOTHESIS"
    assert "back to hypothesis" in out["note"]
    assert re.search(r'<option value="HYPOTHESIS" selected', out["options"])


@needs_node
def test_another_authors_finding_says_what_an_edit_means():
    out = _node(r"""
const model = {title:"t", origin:"llm", status_authority:"llm", status:"HYPOTHESIS"};
const human = {title:"t", origin:"human", status:"HYPOTHESIS"};
const st = (f) => ({mode:isAnalystFinding(f) ? "edit" : "decide", orig:f, values:afValuesOf(f), refs:[],
  status:"HYPOTHESIS", reason:"", errors:{}, serverError:"", busy:false, query:"", note:""});
process.stdout.write(JSON.stringify({
  modelEdit: caseEditHtml(model), humanEdit: caseEditHtml(human),
  modelForm: findingFormHtml(st(model)), humanForm: findingFormHtml(st(human)),
  modelBadge: analystBadgeHtml(model), humanBadge: analystBadgeHtml(human),
}));
""")
    assert "Your edit is recorded as the analyst's decision" in out["modelEdit"]
    assert 'aria-describedby="cfEditNote"' in out["modelEdit"]
    assert "analyst's decision" not in out["humanEdit"] and 'id="cfEdit"' in out["humanEdit"]
    assert "Your edit is recorded as the analyst's decision" in out["modelForm"]
    assert "analyst's decision" not in out["humanForm"]
    # Another author's finding gets a decision form: no field of the finding can be typed in.
    assert 'id="afTitle"' not in out["modelForm"] and 'id="afReason"' in out["modelForm"]
    assert 'id="afTitle"' in out["humanForm"] and 'id="afReason"' not in out["humanForm"]
    assert out["modelBadge"] == "" and "written by the analyst" in out["humanBadge"]
    assert "analystBadgeHtml(f)" in _block("function findingCardHTML(")
    shell = _block("async function openFinding(")
    assert "analystBadgeHtml(f)" in shell and "caseEditHtml(f)" in shell
    assert "openFindingForm(idx)" in shell


# =========================================================================== submit (stubbed fetch)
@needs_node
def test_a_new_finding_is_posted_and_a_422_detail_is_shown_as_text():
    out = _node(r"""
const P = %s;
const body = fakeBody({afTitle:"Heap overflow", afSeverity:"HIGH", afCwe:"CWE-122", afLocation:"FUN_2",
  afDescription:"", afImpact:"", afRecommendation:"", afStatus:"CONFIRMED_STATIC"});
_af = {mode:"new", idx:null, orig:null, values:afValuesOf(null), refs:["E-0001"], status:"CONFIRMED_STATIC",
  errors:{}, serverError:"", busy:false, query:"", note:"", pid:"P1"};
const st = _af;
routes["POST /api/projects/P1/findings"] = {status:422, body:JSON.stringify({detail:"CONFIRMED_STATIC needs a record that shows the sink: " + P})};
(async () => {
  await submitFindingForm(body);
  const refused = {serverError: st.serverError, html: body.html, busy: st.busy, open: _af === st};
  routes["POST /api/projects/P1/findings"] = {status:200, body:JSON.stringify({finding:{id:"F-9", title:"Heap overflow", location:"FUN_2"}})};
  await submitFindingForm(body);
  process.stdout.write(JSON.stringify({refused, sent, closed: _af === null && modal.hidden, refreshed, opened}));
})();
""" % json.dumps(PAYLOAD))
    refused = out["refused"]
    assert refused["open"] and refused["busy"] is False
    assert refused["serverError"].startswith("The server refused it: CONFIRMED_STATIC needs")
    assert "<img" not in refused["html"] and "&lt;img src=x" in refused["html"]
    assert out["sent"][0] == {"method": "POST", "path": "/api/projects/P1/findings",
                              "body": {"title": "Heap overflow", "severity": "HIGH",
                                       "status": "CONFIRMED_STATIC", "cwe": "CWE-122",
                                       "location": "FUN_2", "evidence_refs": ["E-0001"]}}
    assert out["closed"] and out["refreshed"] == 1
    assert out["opened"] == [{"key": "heap overflow|fun_2", "id": "F-9"}]


@needs_node
def test_an_edit_is_patched_to_the_finding_and_an_invalid_form_sends_nothing():
    out = _node(r"""
const orig = {id:"F-5ee6/x", title:"Overflow", severity:"HIGH", cwe:"CWE-121", location:"FUN_1",
  evidence_refs:["E-0001"], status:"HYPOTHESIS", origin:"human"};
const fields = (over) => fakeBody({afTitle:"Overflow", afSeverity:"HIGH", afCwe:"CWE-121", afLocation:"FUN_1",
  afDescription:"", afImpact:"", afRecommendation:"", afStatus:"HYPOTHESIS", ...over});
const state = () => ({mode:"edit", idx:0, orig, values:afValuesOf(orig), refs:["E-0001"], status:"HYPOTHESIS",
  errors:{}, serverError:"", busy:false, query:"", note:"", pid:"P1"});
routes["PATCH /api/projects/P1/findings/F-5ee6%2Fx"] = {status:200, body:JSON.stringify({finding:{...orig, severity:"CRITICAL"}})};
(async () => {
  const bad = fields({afTitle:"", afCwe:"121"}); _af = state();
  await submitFindingForm(bad);
  const invalid = {sent: sent.length, errors: Object.keys(_af.errors).sort(),
    focused: bad.els.afTitle.focused, invalid: bad.els.afTitle.attrs["aria-invalid"],
    msg: bad.els.afTitleErr.textContent, shown: bad.els.afTitleErr.hidden === false};
  const same = fields({}); _af = state();
  await submitFindingForm(same);
  const unchanged = {sent: sent.length, note: same.els.afNote.textContent};
  _af = state();
  await submitFindingForm(fields({afSeverity:"CRITICAL"}));
  process.stdout.write(JSON.stringify({invalid, unchanged, sent}));
})();
""")
    assert out["invalid"] == {"sent": 0, "errors": ["cwe", "title"], "focused": True,
                              "invalid": "true", "msg": "A title is required.", "shown": True}
    assert out["unchanged"]["sent"] == 0 and "Nothing changed" in out["unchanged"]["note"]
    assert out["sent"] == [{"method": "PATCH", "path": "/api/projects/P1/findings/F-5ee6%2Fx",
                            "body": {"severity": "CRITICAL"}}]


@needs_node
def test_api_reads_a_422_detail_whether_a_sentence_or_the_validators_list():
    out = _node(r"""
(async () => {
  const res = {};
  routes["POST /a"] = {status:422, statusText:"Unprocessable Entity", body:JSON.stringify({detail:"bad <b>status</b>"})};
  try { await api("/a", {json:{}}); } catch (e) { res.sentence = afErrorText(e); }
  routes["POST /a"] = {status:422, statusText:"Unprocessable Entity", body:JSON.stringify({detail:[
    {loc:["body","title"], msg:"String should have at most 200 characters"}, {loc:["body","severity"], msg:"Field required"}]})};
  try { await api("/a", {json:{}}); } catch (e) { res.list = afErrorText(e); }
  routes["POST /a"] = {status:422, body:JSON.stringify({error:{code:"finding_refused", message:"from the envelope"}})};
  try { await api("/a", {json:{}}); } catch (e) { res.envelope = afErrorText(e); }
  routes["POST /a"] = {status:409, body:JSON.stringify({error:{code:"project_busy", message:"busy"}})};
  try { await api("/a", {json:{}}); } catch (e) { res.busy = afErrorText(e); }
  process.stdout.write(JSON.stringify(res));
})();
""")
    assert out["sentence"] == "The server refused it: bad <b>status</b>"   # escaped where drawn
    assert out["list"] == ("The server refused it: title: String should have at most 200 "
                           "characters; severity: Field required")
    assert out["envelope"] == "The server refused it: from the envelope"
    assert "agent is working" in out["busy"]


# =========================================================================== the ledger
_LEDGER = {
    "entries": [
        {"id": "C-00000001", "kind": "callsite", "api": "strcpy", "address": "0x00401234",
         "function": "FUN_00401200", "finding_id": "F-1", "severity": "HIGH",
         "outcome": "needs_runtime", "reason": "argument length not observed", "evidence_refs": [],
         "decided_by": "llm", "updated_at": 1.0},
        {"id": "C-00000002", "kind": "callsite", "api": PAYLOAD, "address": PAYLOAD,
         "function": PAYLOAD, "finding_id": PAYLOAD, "severity": PAYLOAD, "outcome": PAYLOAD,
         "reason": PAYLOAD, "evidence_refs": [PAYLOAD], "decided_by": PAYLOAD, "updated_at": None},
        {"id": "C-00000003", "kind": "callsite", "api": "memcpy", "address": "0x00403310",
         "function": "FUN_00403300", "finding_id": None, "severity": None, "outcome": "refuted",
         "reason": "bounded by sizeof(dst)", "evidence_refs": ["E-0004"], "decided_by": "analyst",
         "updated_at": 2.0},
        {"id": "C-00000004", "kind": "lead", "api": None, "address": None, "function": "FUN_5",
         "finding_id": None, "severity": "CRITICAL", "outcome": "blocked",
         "reason": "no debugger connected", "evidence_refs": [], "decided_by": "engine",
         "updated_at": 3.0},
    ],
    "summary": {"total": 4, "by_outcome": {"open": 1, "needs_runtime": 1, "confirmed": 0,
                                           "refuted": 1, "blocked": 1, "not_applicable": 0},
                "runtime_queue": 1},
}
_LEDGER["runtime_queue"] = [_LEDGER["entries"][0]]


def _ledger_node(script: str):
    return _node("const DATA = %s;\n" % json.dumps(_LEDGER) + r"""
findingsData.push({id:"F-1", title:"Stack overflow", location:"FUN_00401200", status:"HYPOTHESIS"});
_ledger = {forSession:"P1", data:DATA, error:null, loading:false, filter:{q:"", outcome:"", by:""}, form:null, msg:""};
""" + script)


@needs_node
def test_the_ledger_shows_the_queue_first_then_counts_then_a_table_all_as_text():
    out = _ledger_node(r"""
const html = ledgerHtml();
const filtered = (f) => { _ledger.filter = {q:"", outcome:"", by:"", ...f}; const h = ledgerHtml();
  return (h.match(/<tr class="led-row/g) || []).length; };
process.stdout.write(JSON.stringify({html,
  all: filtered({}), refuted: filtered({outcome:"refuted"}), analyst: filtered({by:"analyst"}),
  undecided: filtered({by:"none"}), q: filtered({q:"0x00403310"}), qReason: filtered({q:"DEBUGGER"}),
  counts: ledgerCounts({entries: DATA.entries}),
}));
""")
    html = out["html"]
    for raw in ("<img", "<script", "onerror=alert(1)>"):
        assert raw not in html, raw
    assert html.index("Runtime queue") < html.index('class="led-counts"') < html.index("<table")
    for head in ("API", "Address", "Function", "Finding", "Outcome", "Reason", "Decided by"):
        assert f'<th scope="col">{head}</th>' in html, head
    assert 'data-led-outcome="refuted" aria-pressed="false"' in html
    assert re.search(r'led-refuted">refuted</span><span class="mono">1</span>', html)
    # An analyst's outcome is marked, and the row says so too.
    assert 'class="led-by-analyst"' in html and 'class="led-row led-analyst"' in html
    # The linked finding opens its case file; an unknown id is text.
    assert 'data-led-finding="F-1"' in html
    assert out["all"] == 4 and out["refuted"] == 1 and out["analyst"] == 1
    assert out["undecided"] == 0 and out["q"] == 1 and out["qReason"] == 1
    assert out["counts"]["refuted"] == 1 and out["counts"]["needs_runtime"] == 1


@needs_node
def test_an_empty_or_failed_ledger_says_so():
    out = _node(r"""
_ledger = {forSession:"P1", data:{entries:[], runtime_queue:[], summary:{total:0, by_outcome:{}}},
  error:null, loading:false, filter:{q:"", outcome:"", by:""}, form:null, msg:""};
const empty = ledgerHtml();
_ledger.data = null; _ledger.error = new ApiError(404, "not_found", "Not Found", "GET", "/api/projects/P1/ledger");
const failed = ledgerHtml();
process.stdout.write(JSON.stringify({empty, failed}));
""")
    assert "Nothing waits for a runtime check" in out["empty"] and "No call site or lead" in out["empty"]
    assert "Call-site outcomes could not be loaded" in out["failed"] and "HTTP 404" in out["failed"]


@needs_node
def test_an_outcome_needs_a_reason_and_well_formed_evidence_ids():
    out = _node(r"""
process.stdout.write(JSON.stringify({
  ok: ledgerBody("refuted", "  constant format string  ", "E-0012, E-0013 E-0012"),
  noRefs: ledgerBody("blocked", "no debugger connected", ""),
  short: ledgerBody("blocked", " too short ", ""),
  noReason: ledgerBody("blocked", "   ", ""),
  badOutcome: ledgerBody("fixed", "x", ""),
  badId: ledgerBody("refuted", "bounded by sizeof(dst)", "E-0012, <b>"),
  long: ledgerBody("refuted", "x".repeat(2001), ""),
}));
""")
    assert out["ok"] == {"body": {"outcome": "refuted", "reason": "constant format string",
                                  "evidence_refs": ["E-0012", "E-0013"]}}
    assert out["noRefs"] == {"body": {"outcome": "blocked", "reason": "no debugger connected"}}
    assert "at least 10 characters" in out["noReason"]["error"]
    assert "at least 10 characters" in out["short"]["error"]
    assert "Choose an outcome" in out["badOutcome"]["error"]
    assert "Not an evidence id" in out["badId"]["error"]
    assert "2000" in out["long"]["error"]


@needs_node
def test_setting_an_outcome_posts_it_and_a_422_is_shown_in_the_form():
    out = _ledger_node(r"""
const P = %s;
routes["POST /api/projects/P1/ledger/C-00000001"] = {status:422, body:JSON.stringify({detail:"refuted contradicts the stored call site " + P})};
_ledger.form = {id:"C-00000001", where:"table", outcome:"refuted", reason:"constant format", refs:"E-0002", busy:false, error:""};
(async () => {
  await submitLedgerOutcome();
  const refused = {error: _ledger.form && _ledger.form.error, html: ledgerHtml()};
  routes["POST /api/projects/P1/ledger/C-00000001"] = {status:200, body:JSON.stringify({...DATA.entries[0], outcome:"refuted", decided_by:"analyst"})};
  _ledger.form.busy = false;
  await submitLedgerOutcome();
  process.stdout.write(JSON.stringify({refused, sent, form: _ledger.form, msg: _ledger.msg, ledgerLoads}));
})();
""" % json.dumps(PAYLOAD))
    refused = out["refused"]
    assert refused["error"].startswith("The server refused this outcome: refuted contradicts")
    assert "<img" not in refused["html"] and "&lt;img src=x" in refused["html"]
    assert 'role="alert"' in refused["html"]
    assert out["sent"][0] == {"method": "POST", "path": "/api/projects/P1/ledger/C-00000001",
                              "body": {"outcome": "refuted", "reason": "constant format",
                                       "evidence_refs": ["E-0002"]}}
    assert out["form"] is None and out["msg"] == "C-00000001: outcome recorded as refuted."
    assert out["ledgerLoads"] == 1


@needs_node
def test_confirmed_is_offered_only_under_a_confirmed_finding():
    out = _ledger_node(r"""
_ledger.form = {id:"C-00000001", where:"table", outcome:"open", reason:"", refs:"", busy:false, error:""};
const hyp = ledgerFormHtml(DATA.entries[0]);
findingsData[0].status = "CONFIRMED_DYNAMIC";
const conf = ledgerFormHtml(DATA.entries[0]);
const unlinked = ledgerFormHtml(DATA.entries[2]);
process.stdout.write(JSON.stringify({hyp, conf, unlinked}));
""")
    assert re.search(r'<option value="confirmed"[^>]*disabled', out["hyp"])
    assert not re.search(r'<option value="confirmed"[^>]*disabled', out["conf"])
    assert re.search(r'<option value="confirmed"[^>]*disabled', out["unlinked"])
    for html in out.values():
        for label in ("ledOutcome", "ledRefs", "ledReason"):
            assert f'<label class="af-label" for="{label}">' in html, label
        assert re.search(r'id="ledReason"[^>]*maxlength="2000"', html)
    assert "An analyst set this outcome" in _node(r"""
_ledger = {form:{id:"C-3", where:"table", outcome:"refuted", reason:"", refs:"", busy:false, error:""}};
process.stdout.write(JSON.stringify(ledgerFormHtml({id:"C-3", decided_by:"analyst", outcome:"refuted"})));
""")


# =========================================================================== verbatim quotes
@needs_node
def test_verified_quotes_are_quotations_with_their_record_and_stay_text():
    out = _node(r"""
const P = %s;
process.stdout.write(JSON.stringify({
  quotes: runtimeQuotesHtml({runtime_quotes_verified:[
    {evidence_id:"E-0003", text:"Breakpoint hit at 0x00401234\nRDX=0x14FB00"},
    {evidence_id:P, text:P}, {evidence_id:"E-0004", text:"   "}, "not an object", null]}),
  none: runtimeQuotesHtml({}),
  notList: runtimeQuotesHtml({runtime_quotes_verified:"E-0003"}),
}));
""" % json.dumps(PAYLOAD))
    q = out["quotes"]
    for raw in ("<img", "<script", "onerror=alert(1)>"):
        assert raw not in q, raw
    assert q.count('<blockquote class="cf-quote-text">') == 2, "blank and malformed quotes are dropped"
    assert "Breakpoint hit at 0x00401234\nRDX=0x14FB00" in q
    assert 'data-quote-ev="E-0003"' in q and ">E-0003</button>" in q
    assert '<span class="cf-h-n">2</span>' in q
    assert out["none"] == "" and out["notList"] == ""
    shell = _block("async function openFinding(")
    assert "${runtimeQuotesHtml(f)}" in shell and "bindQuotes(body, idx)" in shell


# =========================================================================== markup and styles
def test_the_findings_area_has_two_labelled_tabs_and_a_labelled_form_dialog():
    tabs = re.search(r'<div class="f-tabs" role="tablist" aria-label="[^"]+">(.*?)</div>', HTML, re.S)
    assert tabs, "the tab list"
    assert 'id="fTabList"' in tabs.group(1) and 'aria-controls="fPanelList"' in tabs.group(1)
    assert 'id="fTabLedger"' in tabs.group(1) and 'aria-controls="fPanelLedger"' in tabs.group(1)
    assert 'id="fPanelList" role="tabpanel" aria-labelledby="fTabList"' in HTML
    assert 'id="fPanelLedger" role="tabpanel" aria-labelledby="fTabLedger" hidden' in HTML
    dialog = re.search(r'<div id="findingFormModal"[^>]*>', HTML).group(0)
    assert 'role="dialog"' in dialog and 'aria-modal="true"' in dialog
    assert 'aria-labelledby="findingFormTitle"' in dialog and 'id="findingFormTitle"' in HTML
    assert re.search(r'<button id="closeFindingForm"[^>]*aria-label="Close"', HTML)
    assert re.search(r'<button id="newFinding"[^>]*aria-keyshortcuts="N"[^>]*>.*?New finding</button>', HTML)
    # The form dialog comes after the case file, so an edit opened from a case file is on top.
    assert HTML.index('id="findingModal"') < HTML.index('id="findingFormModal"')
    # Arrow keys move between the tabs; N opens the form only when nothing else has the keyboard.
    wiring = APP[APP.index("function showFindingsTab("):APP.index("/* ---------- SSE ---------- */")]
    for key in ('"ArrowRight"', '"ArrowLeft"', '"Home"', '"End"'):
        assert key in wiring, key
    assert "INPUT|TEXTAREA|SELECT" in wiring
    assert "New finding" in PALETTE and "Open call-site outcomes" in PALETTE


def test_the_writes_use_the_client_and_the_contract_routes():
    submit = _block("async function submitFindingForm(")
    assert "api(`/api/projects/${pid}/findings/${encodeURIComponent(st.orig.id || \"\")}`, {method:\"PATCH\", json:payload})" in submit
    assert "api(`/api/projects/${pid}/findings`, {json:payload})" in submit
    assert "api(`/api/projects/${pid}/ledger/${encodeURIComponent(id)}`, {json:built.body})" in _block("async function submitLedgerOutcome(")
    assert "api(`/api/projects/${pid}/ledger`)" in _block("async function loadLedger(")
    for name in ("async function submitFindingForm(", "async function submitLedgerOutcome(",
                 "async function loadLedger("):
        assert "fetch(" not in _block(name), name


def test_the_new_styles_use_tokens_only():
    block = CSS[CSS.index("analyst findings, call-site outcomes, runtime quotes (batch 22)"):]
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", block), "a hardcoded colour"
    assert not re.search(r"rgba?\(", block), "a colour outside the tokens"
    for tone in ("--gate", "--ok", "--deny", "--tone-unknown"):
        assert f"var({tone})" in block, tone


# =========================================================================== decisions (operator22)
@needs_node
def test_another_authors_finding_is_decided_by_status_and_reason_only():
    out = _node(r"""
const open = {id:"F-7", title:"Overflow", location:"FUN_1", severity:"HIGH", status:"CONFIRMED_STATIC", origin:"llm",
  evidence_refs:["E-0001"]};
const rejected = {id:"F-8", title:"x", status:"REJECTED", origin:"static_analysis",
  analyst_review:{decision:"reject", previous_status:"PROBABLE"}};
const state = (f) => ({mode:"decide", idx:0, orig:f, values:afValuesOf(f), refs:[], status:"", reason:"",
  errors:{}, serverError:"", busy:false, query:"", note:"", pid:"P1"});
routes["PATCH /api/projects/P1/findings/F-7"] = {status:200, body:JSON.stringify({finding:{...open, status:"REJECTED"},
  outcome:{decision:"reject", status:"REJECTED"}, changed:["status"], ignored_fields:[]})};
(async () => {
  const res = {
    open: afDecisions(open).map(d => d.status), rejected: afDecisions(rejected).map(d => d.status),
    none: decisionFormErrors({status:"", reason:"short"}, open),
    other: decisionFormErrors({status:"HYPOTHESIS", reason:"a reason that is long enough"}, open),
    ok: decisionFormErrors({status:"REJECTED", reason:"a reason that is long enough"}, open),
    rejectedHtml: findingFormHtml(state(rejected)),
  };
  const bad = fakeBody({afReason:"too short"}); bad.els.afDecide0 = el("afDecide0");
  _af = state(open); await submitFindingForm(bad);
  res.badSent = sent.length; res.badFocus = bad.els.afDecide0.focused;
  res.badReason = bad.els.afReasonErr ? bad.els.afReasonErr.textContent : null;
  const good = fakeBody({afReason:"  Constant format string in every caller.  "}); good.els.afDecide0 = el("afDecide0");
  _af = state(open); _af.status = "REJECTED"; await submitFindingForm(good);
  res.sent = sent;
  process.stdout.write(JSON.stringify(res));
})();
""")
    assert out["open"] == ["CONFIRMED_STATIC", "REJECTED"]
    assert out["rejected"] == ["REJECTED", "PROBABLE"], "the pre-rejection status reopens"
    assert set(out["none"]) == {"status", "reason"}
    assert set(out["other"]) == {"status"}, "only accept, reject or reopen"
    assert out["ok"] == {}
    assert "Reopen it (probable)" in out["rejectedHtml"] and 'name="afDecision"' in out["rejectedHtml"]
    assert '<label class="af-label" for="afReason">Reason</label>' in out["rejectedHtml"]
    assert re.search(r'id="afReason"[^>]*maxlength="2000"', out["rejectedHtml"])
    assert out["badSent"] == 0 and out["badFocus"] is True and "at least 10" in out["badReason"]
    assert out["sent"] == [{"method": "PATCH", "path": "/api/projects/P1/findings/F-7",
                            "body": {"status": "REJECTED",
                                     "reason": "Constant format string in every caller."}}]


@needs_node
def test_409s_and_the_outcome_say_what_the_server_did():
    out = _node(r"""
(async () => {
  const res = {};
  for (const [k, body] of [["notAnalyst", {detail:"not_the_analysts_finding"}],
                           ["notAnalystCode", {error:{code:"not_the_analysts_finding", message:"x"}}],
                           ["duplicate", {detail:"A finding with this title and location exists: F-3."}],
                           ["busy", {error:{code:"project_busy", message:"busy"}}]]) {
    routes["POST /f"] = {status:409, body:JSON.stringify(body)};
    try { await api("/f", {json:{}}); } catch (e) { res[k] = afErrorText(e); }
  }
  res.created = afOutcomeText("new", {outcome:{status:"HYPOTHESIS", capped:true, capped_note:"no record shows the sink"},
    ignored_fields:["cvss"]}, {status:"HYPOTHESIS"});
  res.edited = afOutcomeText("edit", {outcome:{}, changed:["title","severity"], ignored_fields:[]}, {status:"HYPOTHESIS"});
  res.decided = afOutcomeText("decide", {outcome:{decision:"reject", status:"REJECTED"}}, {status:"REJECTED"});
  process.stdout.write(JSON.stringify(res));
})();
""")
    assert "not written by an analyst" in out["notAnalyst"] and "not written by an analyst" in out["notAnalystCode"]
    assert out["duplicate"] == "The server refused it: A finding with this title and location exists: F-3."
    assert "agent is working" in out["busy"]
    assert out["created"] == ("Finding recorded. Status hypothesis. The evidence gate holds the status "
                              "there: no record shows the sink. Not taken by the server: cvss.")
    assert out["edited"] == "Changes saved. Status hypothesis. Changed: title, severity."
    assert out["decided"].startswith("Rejected.")


@needs_node
def test_a_vanished_ledger_entry_says_so():
    out = _ledger_node(r"""
routes["POST /api/projects/P1/ledger/C-00000001"] = {status:404, body:JSON.stringify({error:{code:"not_found", message:"no such entry"}})};
_ledger.form = {id:"C-00000001", where:"table", outcome:"refuted", reason:"constant format string", refs:"", busy:false, error:""};
(async () => { await submitLedgerOutcome(); process.stdout.write(JSON.stringify(_ledger.form.error)); })();
""")
    assert out == "This entry is no longer in the ledger. Refresh the list."


# =========================================================================== fix round
@needs_node
def test_the_servers_flags_decide_the_badge_and_which_form_opens():
    out = _node(r"""
/* The server's flags win over the origin: an analyst's finding another analyst wrote is
   decided, not rewritten; a finding the flags call the analyst's is badged as such. */
const mine = {title:"t", origin:"human", status:"HYPOTHESIS", written_by_the_analyst:true, editable_by_you:true};
const colleague = {title:"t", origin:"human", status:"HYPOTHESIS", written_by_the_analyst:true, editable_by_you:false};
const model = {title:"t", origin:"llm", status:"HYPOTHESIS", written_by_the_analyst:false, editable_by_you:false};
const mode = (f) => editableByYou(f) ? "edit" : "decide";
const st = (f) => ({mode:mode(f), orig:f, values:afValuesOf(f), refs:[], status:"HYPOTHESIS", reason:"",
  errors:{}, serverError:"", busy:false, query:"", note:""});
process.stdout.write(JSON.stringify({
  modes: [mine, colleague, model].map(mode),
  badges: [mine, colleague, model].map(analystBadgeHtml),
  colleagueForm: findingFormHtml(st(colleague)), colleagueEdit: caseEditHtml(colleague),
  mineEdit: caseEditHtml(mine),
  fallback: [editableByYou({origin:"human"}), editableByYou({origin:"llm"})],
}));
""")
    assert out["modes"] == ["edit", "decide", "decide"]
    assert "written by the analyst" in out["badges"][0] and "written by the analyst" in out["badges"][1]
    assert out["badges"][2] == ""
    assert 'id="afTitle"' not in out["colleagueForm"] and 'id="afReason"' in out["colleagueForm"]
    assert "analyst's decision" in out["colleagueEdit"] and "analyst's decision" not in out["mineEdit"]
    assert out["fallback"] == [True, False]
    assert "editableByYou(orig)" in _block("function openFindingForm(")


@needs_node
def test_an_edit_cannot_unpick_a_cited_record_and_says_where_to_remove_it():
    out = _node(r"""
evidenceData = [{id:"E-0001", summary:"decompile FUN_1"}, {id:"E-0002", summary:"xrefs"}];
const orig = {id:"F-1", title:"t", severity:"HIGH", evidence_refs:["E-0001"], status:"HYPOTHESIS",
  editable_by_you:true, updated_at:1700000000.5};
const st = {mode:"edit", orig, values:afValuesOf(orig), refs:["E-0001","E-0002"], status:"HYPOTHESIS",
  errors:{}, serverError:"", busy:false, query:"", note:"", pid:"P1"};
const fresh = {mode:"new", orig:null, values:afValuesOf(null), refs:["E-0001"], status:"HYPOTHESIS",
  errors:{}, serverError:"", busy:false, query:"", note:""};
const err = new ApiError(422, "evidence_removal", "Removing a cited evidence id is a decision", "PATCH", "/x");
routes["PATCH /api/projects/P1/findings/F-1"] = {status:200, body:JSON.stringify({finding:orig})};
(async () => {
  _af = {...st, idx:0};
  await submitFindingForm(fakeBody({afTitle:"t", afSeverity:"CRITICAL", afCwe:"", afLocation:"",
    afDescription:"", afImpact:"", afRecommendation:"", afStatus:"HYPOTHESIS"}));
  process.stdout.write(JSON.stringify({picked: afPickedHtml(st), opts: afOptionsHtml(st),
    freshPicked: afPickedHtml(fresh), freshOpts: afOptionsHtml(fresh), msg: afErrorText(err), sent}));
})();
""")
    picked, opts = out["picked"], out["opts"]
    # The cited record has no remove button; the one picked in this edit has.
    assert 'data-af-unpick="E-0001"' not in picked and 'data-af-unpick="E-0002"' in picked
    assert "af-chip-cited" in picked and "Remove as wrongly cited" in picked
    assert re.search(r'data-af-pick="E-0001" checked disabled', opts)
    assert not re.search(r'data-af-pick="E-0002"[^>]*disabled', opts)
    # A new finding has nothing cited yet: everything can be unpicked.
    assert 'data-af-unpick="E-0001"' in out["freshPicked"] and "Remove as wrongly cited" not in out["freshPicked"]
    assert not re.search(r'data-af-pick="E-0001"[^>]*disabled', out["freshOpts"])
    assert "Remove as wrongly cited" in out["msg"]
    # The edit is pinned to the version the analyst read and keeps the cited id.
    assert out["sent"][0]["body"] == {"severity": "CRITICAL", "evidence_refs": ["E-0001", "E-0002"],
                                      "seen_updated_at": 1700000000.5}


@needs_node
def test_the_ledger_says_the_projects_block_once_and_lists_what_only_the_model_settled():
    data = json.loads(json.dumps(_LEDGER))
    block = "This project is static: nothing runs the target. " + PAYLOAD
    q = dict(data["entries"][0], blocked=block)
    q2 = dict(q, id="C-00000009", api="memcpy")
    data["runtime_queue"] = [q, q2]
    data["summary"]["blocked"] = block
    settled = {"id": "C-00000010", "kind": "callsite", "api": "sprintf", "address": "0x00405000",
               "function": "FUN_00405000", "finding_id": "F-1", "severity": "HIGH",
               "outcome": "refuted", "reason": "constant format", "evidence_refs": [],
               "decided_by": "llm", "updated_at": 4.0}
    low = dict(settled, id="C-00000011", severity="LOW")
    data["entries"] += [settled, low]
    data["summary"]["omitted"] = 3
    out = _node("const DATA = %s;\n" % json.dumps(data) + r"""
findingsData.push({id:"F-1", title:"Stack overflow", location:"FUN_00401200", status:"HYPOTHESIS"});
_ledger = {forSession:"P1", data:DATA, error:null, loading:false, filter:{q:"", outcome:"", by:""}, form:null, msg:""};
const html = ledgerHtml();
_ledger.form = {id:"C-00000010", where:"model", outcome:"refuted", reason:"", refs:"", busy:false, error:""};
const formed = ledgerHtml();
_ledger.data = {...DATA, runtime_queue:[], summary:{...DATA.summary, blocked:""}};
_ledger.form = null;
const none = ledgerHtml();
process.stdout.write(JSON.stringify({html, formed, none, fromItems: ledgerBlock({runtime_queue:DATA.runtime_queue})}));
""")
    html = out["html"]
    assert html.count("Blocked for the whole project") == 1
    assert "<img" not in html and "&lt;img src=x" in html
    assert "This project is static" in out["fromItems"]
    assert "settled by the AI model only" in html
    model = html[html.index('id="ledModelH"'):html.index('class="led-counts"')]
    assert 'data-led-set="C-00000010" data-led-where="model"' in model
    assert "C-00000011" not in model, "a LOW entry is not listed among the high and critical"
    assert "C-00000001" not in model, "a queued entry is listed in the queue, not here"
    assert "3 more entries are not listed" in html
    assert out["formed"].count('id="ledReason"') == 1
    assert "Blocked for the whole project" not in out["none"]


@needs_node
def test_the_headline_names_the_project_blockers_it_has():
    out = json.loads(subprocess.run([NODE, "-e", "\n".join(
        _ablock(s) for s in ("const READY_KIND", "const READY_BLOCK_ORDER",
                             "function readinessKinds(", "function readinessHeadline(")) + r"""
const item = (k) => ({finding_id:null, reasons:[{kind:k, label:READY_KIND[k], message:"m"}]});
const rd = (items, f, byKind, adv) => ({state:"blocked", blocking:[...items, ...Array(f).fill({finding_id:"F-1", reasons:[]})],
  counts:{blocking:items.length + f, advisory:adv || 0, project_blocking:items.length, by_kind:byKind}});
const counts = (p, byKind) => ({state:"blocked", counts:{blocking:p, advisory:0, project_blocking:p, by_kind:byKind}});
process.stdout.write(JSON.stringify({
  ne: readinessHeadline(rd([item("not_examined")], 0, {not_examined:1})),
  rt: readinessHeadline(rd([item("runtime_pending")], 0, {runtime_pending:1})),
  both: readinessHeadline(rd([item("not_examined"), item("runtime_pending")], 2, {not_examined:1, runtime_pending:1, contested:2}), true),
  countsOnly: readinessHeadline(counts(1, {runtime_pending:1})),
  advisoryRt: readinessKinds({contested:1, runtime_pending:1}, rd([], 1, {contested:1, runtime_pending:1}, 1)),
  advisoryRtCounts: readinessKinds({not_examined:1, runtime_pending:1}, counts(1, {not_examined:1, runtime_pending:1})),
  order: READY_BLOCK_ORDER,
}));
"""], capture_output=True, text=True, timeout=30).stdout)
    assert out["ne"] == "The assessment itself blocks delivery: no code of the target was examined"
    assert out["rt"] == ("The assessment itself blocks delivery: high or critical call sites still "
                         "wait for a runtime check")
    assert "no code of the target was examined" not in out["rt"]
    assert out["both"] == ("The assessment itself (no code of the target was examined; high or "
                           "critical call sites still wait for a runtime check) and 2 findings "
                           "still block delivery")
    assert out["countsOnly"].endswith("high or critical call sites still wait for a runtime check")
    # runtime_pending is advisory when no runtime tool can run the check: not named as blocking.
    assert out["advisoryRt"] == "1 contested"
    assert out["advisoryRtCounts"] == "1 not examined"
    assert out["order"][:2] == ["not_examined", "runtime_pending"]


ASSESS_JS = (WEB / "assessment.js").read_text(encoding="utf-8")


def _ablock(start: str) -> str:
    i = ASSESS_JS.index(start)
    if start.startswith("function"):
        return ASSESS_JS[i:ASSESS_JS.index("\n}\n", i) + 3]
    return ASSESS_JS[i:ASSESS_JS.index(";\n", i) + 2]
