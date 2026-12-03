"""Case file: one verdict, proof first (W3-3).

What has to hold:
- the full stored output of an evidence record is readable from the case file through
  `GET /api/projects/{pid}/evidence/{eid}/raw`: declared in the route policy, project-scoped, read
  from the project's own evidence directory by id, redacted with the ingest profile (the proof's
  hex and digests stay; secrets become their keyed fingerprint); 404 when there is no such record
  or no stored file;
- the evidence list says which findings cite each record (`cited_by`, derived, never stored);
- the validator's verdicts are keyed by finding id (`by_id`) and carry the finding's title and
  location, so the SPA no longer reads another finding's verdict by array index; each verdict
  says where the finding lands in the report (bucket, the report's CVSS line, merges, related);
- the SPA shows the stored status with the engine's review labelled beside it, never the
  validator's own category as a second status, keeps "Ev 0" visible, lists vulnerabilities
  first, filters the evidence view by exact id, and renders the report-placement fields
  (`model_enrichment`, `merged`, `related`) and the report's CVSS line (R1-10, R1-29).
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from reforge import config, evidence, route_policy
from reforge.engine import intake
from reforge.identity import Permission

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "reforge" / "web"
APP = (WEB / "app.js").read_text(encoding="utf-8")
CSS = (WEB / "styles.css").read_text(encoding="utf-8")
HTML = (WEB / "index.html").read_text(encoding="utf-8")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")

RAW = ("GET", "/api/projects/{pid}/evidence/{eid}/raw")


@pytest.fixture()
def api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from reforge.server import app
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield c


def _long_output():
    body = "\n".join(f"0x{0x401000 + i * 4:08x}: mov eax, [ebp+0x{i:02x}] ; strcpy path step {i}"
                     for i in range(200))
    return body + "\nconfig password=hunter2hunter2hunter2\nEND-OF-OUTPUT"


def _project(api, raw=None):
    from reforge.server import store
    pid = api.post("/api/projects", json={"name": "case-file"}).json()["id"]
    s = store.get(pid)
    raw = raw if raw is not None else _long_output()
    rec = evidence.make("ghidra", "decompiled FUN_00401200", raw,
                        tool_name="ghidra__decompile_function")
    long_id = s.add_evidence(rec, raw_full=raw)
    short = evidence.make("ghidra", "short", "strcpy(dst, src)", tool_name="ghidra__xrefs")
    short_id = s.add_evidence(short, raw_full="strcpy(dst, src)")
    s.add_finding({"title": "Stack overflow in FUN_00401200", "location": "FUN_00401200 @ 0x00401234",
                   "severity": "HIGH", "cwe": "CWE-121", "status": "HYPOTHESIS",
                   "evidence_refs": [long_id, short_id]}, origin=intake.ORIGIN_LLM, tool="llm:test")
    s.add_finding({"title": "Second look at FUN_00401200", "location": "FUN_00401200",
                   "severity": "MEDIUM", "cwe": "CWE-120", "status": "HYPOTHESIS",
                   "evidence_refs": [long_id]}, origin=intake.ORIGIN_LLM, tool="llm:test")
    s.persist()
    return pid, s, long_id, short_id


# =========================================================================== the raw route
def test_the_raw_route_is_declared_and_classed_for_the_harness():
    from reforge import harness
    assert route_policy.ROUTE_PERMISSIONS[RAW] == Permission.PROJECT_READ.value
    assert RAW in harness.ROUTE_CLASSES, "a harness-readable route needs an egress class"
    assert harness.ROUTE_CLASSES[RAW][0] == harness.DERIVED


def test_the_full_output_round_trips_past_the_excerpt_cap(api):
    pid, s, long_id, _ = _project(api)
    rec = next(e for e in s.evidence if e["id"] == long_id)
    assert rec["truncated"] and len(rec["raw_excerpt"]) == evidence.EXCERPT_CAP
    r = api.get(f"/api/projects/{pid}/evidence/{long_id}/raw")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["id"] == long_id and body["complete"] is True and body["redaction"] == "ingest"
    assert body["chars"] == len(body["text"]) > evidence.EXCERPT_CAP
    assert body["text"].endswith("END-OF-OUTPUT")
    # The proof survives (addresses and offsets); the secret does not.
    assert "0x00401000: mov eax, [ebp+0x00]" in body["text"]
    assert "hunter2hunter2hunter2" not in body["text"]


def test_a_record_without_a_stored_file_or_no_record_is_404(api):
    pid, _s, _long, short_id = _project(api)
    r = api.get(f"/api/projects/{pid}/evidence/{short_id}/raw")
    assert r.status_code == 404 and r.json()["error"]["code"] == "raw_not_kept"
    for eid in ("E-9999", "E-0001x", "..%2Fx", "E-%D9%A0%D9%A0%D9%A0%D9%A1"):
        r = api.get(f"/api/projects/{pid}/evidence/{eid}/raw")
        assert r.status_code == 404, eid


def test_the_raw_route_reads_the_projects_own_file_by_id_never_the_records_path(api, tmp_path):
    pid, s, long_id, _ = _project(api)
    outside = tmp_path / "outside.txt"
    outside.write_text("NOT THIS PROJECT'S EVIDENCE", encoding="utf-8")
    rec = next(e for e in s.evidence if e["id"] == long_id)
    rec["raw_ref"] = str(outside)
    body = api.get(f"/api/projects/{pid}/evidence/{long_id}/raw").json()
    assert "NOT THIS PROJECT" not in body["text"] and body["text"].endswith("END-OF-OUTPUT")


def test_the_raw_route_redacts_a_file_stored_before_ingest_redaction(api):
    from reforge import workspace
    from reforge.redact import project_key, redact
    pid, s, long_id, _ = _project(api)
    path = workspace.project_dir(pid) / "evidence" / f"{long_id}.txt"
    path.write_text("legacy record\napi_key=AKIAABCDEFGHIJKLMNOP\n0x00401234 strcpy",
                    encoding="utf-8")
    text = api.get(f"/api/projects/{pid}/evidence/{long_id}/raw").json()["text"]
    assert "AKIAABCDEFGHIJKLMNOP" not in text and "0x00401234 strcpy" in text
    # The same keyed fingerprint the stored excerpt and the report carry.
    expected = redact("api_key=AKIAABCDEFGHIJKLMNOP", profile="ingest", fp_key=project_key(pid))
    assert expected in text


def test_the_raw_route_is_project_scoped(api, monkeypatch):
    from reforge import session as session_mod
    pid, _s, long_id, _ = _project(api)
    monkeypatch.setattr(session_mod, "can_access", lambda actor, s: False)
    r = api.get(f"/api/projects/{pid}/evidence/{long_id}/raw")
    assert r.status_code == 404
    assert long_id not in r.text and "END-OF-OUTPUT" not in r.text


# =========================================================================== cited by
def test_the_evidence_list_says_which_findings_cite_each_record(api):
    pid, s, long_id, short_id = _project(api)
    rows = {e["id"]: e for e in api.get(f"/api/projects/{pid}/evidence").json()["evidence"]}
    first, second = s.findings
    assert rows[long_id]["cited_by"] == [first["id"], second["id"]]
    assert rows[short_id]["cited_by"] == [first["id"]]
    assert all("cited_by" not in e for e in s.evidence), "derived on read, never stored"
    summary = api.get(f"/api/projects/{pid}/evidence?view=summary").json()["evidence"]
    assert all("cited_by" not in e for e in summary), "the summary view keeps its fixed shape"


# =========================================================================== the validator
@pytest.mark.parametrize("authority", ["deterministic", "llm"])
def test_validator_results_are_keyed_by_id_and_say_where_the_report_puts_them(
        api, monkeypatch, authority):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", authority)
    pid, s, *_ = _project(api)
    out = api.get(f"/api/projects/{pid}/validate-findings").json()
    assert [r["finding_id"] for r in out["results"]] == [f["id"] for f in s.findings]
    for f in s.findings:
        r = out["results"][out["by_id"][f["id"]]]
        assert (r["title"], r["location"]) == (f["title"], f["location"])
        place = r["report"]
        assert place["bucket"] in ("confirmed", "unconfirmed", "refuted", "observations")
        assert "label" in place["cvss"] and place["merged_into"] is None


def test_report_placement_names_a_merged_look_alike_and_a_kept_apart_one():
    from reforge import finding_validator as fv
    from reforge.session import Session
    s = Session("cf", "cf")
    eid = s.add_evidence(evidence.make("ghidra", "x", "strcpy(dst, src)",
                                       tool_name="ghidra__decompile_function"))
    base = {"title": "Stack overflow in parse", "location": "FUN_00401200 @ 0x00401234",
            "severity": "HIGH", "cwe": "CWE-121", "evidence_refs": [eid]}
    s.findings.append({**base, "id": "F-a", "status": "HYPOTHESIS", "origin": "llm"})
    s.findings.append({**base, "id": "F-b", "status": "HYPOTHESIS", "origin": "llm",
                       "title": "Stack overflow in parse "})
    s.findings.append({**base, "id": "F-c", "status": "REJECTED", "origin": "static_analysis"})
    out = fv.validate_session(s)
    places = [r["report"] for r in out["results"]]
    assert all(p is not None for p in places)
    merged = [p for p in places if p["merged"]]
    into = [p for p in places if p["merged_into"]]
    related = [p for p in places if p["related"]]
    assert merged or into or related, "dedup placement is visible"
    for p in into:
        assert "cvss" not in p and p["merged_into"]["title"]


def test_two_findings_sharing_an_id_are_not_keyed_by_it():
    from reforge import finding_validator as fv
    from reforge.session import Session
    s = Session("cf", "cf")
    s.findings.append({"id": "F-x", "title": "A", "location": "0x1", "severity": "LOW",
                       "status": "HYPOTHESIS"})
    s.findings.append({"id": "F-x", "title": "B", "location": "0x2", "severity": "LOW",
                       "status": "HYPOTHESIS"})
    out = fv.validate_session(s)
    assert "F-x" not in out["by_id"]
    assert [r["title"] for r in out["results"]] == ["A", "B"]


# =========================================================================== the SPA (source)
def _block(start: str) -> str:
    """A top-level declaration: a function up to its closing brace, a const up to its `;`."""
    i = APP.index(start)
    if start.startswith(("function", "async function")):
        return APP[i:APP.index("\n}\n", i) + 3]
    return APP[i:APP.index(";\n", i) + 2]


def test_the_case_file_has_one_status_and_labels_the_engine():
    row = _block("function engineRowHtml(")
    assert "Engine review: agrees" in row and "Engine review: would allow at most" in row
    assert "What would strengthen it" in _block("function validationHtml(")
    for gone in ("Status is gated deterministically", "Satisfying these promotes the finding",
                 "What is still missing", "Exportable as CONFIRMED", "Record not loaded in this view."):
        assert gone not in APP, gone
    # Hardening and informational findings get no source-to-sink or runtime item.
    assert "Missing source-to-sink evidence" in _block("const NOT_FOR_OBSERVATIONS")
    assert "NOT_FOR_OBSERVATIONS" in _block("function strengthenItems(")


def test_the_verdict_is_matched_by_id_or_title_and_location_never_by_index():
    body = _block("function verdictFor(")
    assert "by_id" in body and "findingKey(r)===key" in body
    assert "results[idx]" not in APP


def test_the_list_shows_the_stored_status_ev_0_and_vulnerabilities_first():
    card = _block("function findingCardHTML(")
    assert "f-ev-zero" in card and "Ev ${evCount}" in card
    assert "findingStatusLabel(f.status)" in card and "engineDisagrees(f, rv)" in card
    assert ".finding .f-ev.f-ev-zero{color:var(--deny)}" in CSS
    assert 'findingFilter={q:"",severity:"",cls:"vulnerability"' in APP
    assert '<option value="vulnerability" selected>' in HTML
    assert "otherFindingsHtml()" in _block("function renderFindings(")
    assert 'id="fEngine"' in HTML and 'aria-pressed="false"' in HTML


def test_the_evidence_view_filters_by_exact_id_and_shows_cited_by():
    body = _block("function renderEvidence(")
    assert "EVIDENCE_ID_RE" in body and "Cited by" in body
    assert "/^E-\\d{4,8}$/" in body


def test_the_case_file_reads_the_raw_route_through_the_client():
    body = _block("async function loadFullOutput(")
    assert "api(`/api/projects/${pid}/evidence/${encodeURIComponent(eid)}/raw`)" in body
    assert "fetch(" not in body
    assert '"raw_not_kept"' in body


def test_the_case_file_renders_the_report_placement_fields():
    for name in ("function reportPlacementHtml(", "function modelTextHtml(",
                 "function caseStripHtml("):
        assert name in APP, name
    assert "f.cvss" not in APP, "the dropped `cvss` field (R1-29)"
    assert "report.cvss" in _block("async function openFinding(")


def test_the_new_styles_use_tokens_only():
    block = CSS[CSS.index("Case file: one verdict, proof first (W3-3)"):]
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", block)
    assert ".cf-sec.cf-fix{padding:" in CSS, "the remediation box has its own padding"


def test_the_nav_badge_does_not_stretch_and_is_neutral():
    assert ".nav-item .nav-badge{flex:none" in CSS
    assert "#fcount:not([hidden]){background:var(--crit-soft)" not in CSS


def test_the_case_file_is_invalidated_by_finding_and_evidence_events():
    handle = _block("function handle(")
    assert 'case "finding": staleFindingAux();' in handle
    assert 'case "evidence": if(e.evidence){ staleFindingAux();' in handle


# =========================================================================== the SPA (behaviour)
_BASE = "\n".join(_block(s) for s in (
    "const ESC_MAP", "const esc =", "function icon(", "function findingStatusLabel(",
    "const FINDING_CLASS_LABEL", "function findingClass(", "function findingKey(",
    "const NOT_FOR_OBSERVATIONS", "function strengthenItems(", "const ANALYZER_LABEL",
    "function statusSetBy(", "function engineReviewOf(", "function engineDisagrees(",
    "function groundingHtml(", "function engineRowHtml(", "function validationHtml(",
    "function provenanceHtml(", "function verdictHtml(", "function verdictFor(",
))


def _node(script: str) -> dict:
    res = subprocess.run([NODE, "-e", _BASE + "\n" + script], capture_output=True, text=True,
                         timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


@needs_node
def test_the_verdict_block_states():
    out = _node(r"""
const out = {};
const model = {title:"t", status:"CONFIRMED_STATIC", severity:"HIGH", origin:"llm", status_authority:"llm"};
out.disagree = verdictHtml(model, {engine_status:"HYPOTHESIS", engine_agrees:false, engine_applied:false,
  engine_reasons:["no runtime record cited"], warnings:["No dynamic confirmation"]}, null, false);
out.agree = verdictHtml({...model, status:"HYPOTHESIS"}, {engine_status:"HYPOTHESIS",
  engine_agrees:true, engine_applied:false, engine_reasons:[], warnings:[]}, null, false);
out.hardening = verdictHtml({title:"Missing mitigation: DEP / NX", status:"OBSERVATION",
  vuln_type:"hardening", severity:"LOW", origin:"static_analysis"},
  {engine_status:"OBSERVATION", engine_agrees:true, engine_applied:true, warnings:[
   "Missing source-to-sink evidence", "No dynamic confirmation", "Missing remediation"]}, null, false);
out.legacy = verdictHtml({...model, admission_error:"bad <field>"}, null, null, false);
out.stored = verdictHtml({...model, deterministic_review:{status:"PROBABLE", agrees:false, applied:false,
  reasons:["x"]}}, null, null, true);
out.rejected = verdictHtml({...model, status:"REJECTED"}, {engine_status:"HYPOTHESIS",
  engine_agrees:false, engine_applied:false, warnings:[]}, null, false);
process.stdout.write(JSON.stringify(out));
""")
    assert "set by the AI model" in out["disagree"]
    assert "Engine review: would allow at most hypothesis" in out["disagree"]
    assert "no runtime record cited" in out["disagree"]
    assert "The model set this status" in out["disagree"]
    assert "Engine review: agrees" in out["agree"]
    assert "source-to-sink" not in out["hardening"].lower()
    assert "dynamic confirmation" not in out["hardening"].lower()
    assert "Missing remediation" in out["hardening"] and "set by static analysis" in out["hardening"]
    assert "predates write-time admission" in out["legacy"] and "bad &lt;field&gt;" in out["legacy"]
    assert "Checking the engine review" in out["stored"]
    assert "as recorded at the finding" in out["stored"], "a stored review says it is the stored one"
    assert "would allow at most" not in out["rejected"], "a rejection never disagrees"
    for html in out.values():
        assert html.count("cf-verdict-status") == 1, "one status in the verdict block"


@needs_node
def test_a_verdict_is_found_by_id_then_by_title_and_location():
    out = _node(r"""
const v = {results:[{finding_id:"F-1", title:"A", location:"0x1", engine_status:"HYPOTHESIS"},
                    {finding_id:"F-1", title:"B", location:"0x2", engine_status:"PROBABLE"},
                    {finding_id:"F-3", title:"C", location:"0x3", engine_status:"OBSERVATION"}],
           by_id:{"F-3": 2}};
process.stdout.write(JSON.stringify({
  b: verdictFor({id:"F-1", title:"B", location:"0x2"}, v).engine_status,
  c: verdictFor({id:"F-3", title:"C", location:"0x3"}, v).engine_status,
  moved: verdictFor({id:"F-3", title:"Other", location:"0x9"}, v),
  none: verdictFor({id:"F-9", title:"Z", location:"0"}, null),
}));
""")
    assert out == {"b": "PROBABLE", "c": "OBSERVATION", "moved": None, "none": None}


@needs_node
def test_unresolved_references_never_look_like_records_and_ids_filter_exactly():
    blocks = "\n".join(_block(s) for s in (
        "function apiStatusLine(", "function evidenceById(", "function evidenceLocationText(",
        "function evidenceLocation(", "const CF_EXCERPT_LINES", "const CF_RENDER_MAX",
        "function evDomId(", "function firstLine(", "function outputBlockHtml(",
        "function producerText(", "function uncitedHtml(", "function claimedEvidenceHtml(",
        "function evidenceRowHtml(", "function evidenceListHtml(", "function evidenceHtml(",
        "function renderEvidence(",
    ))
    out = _node(blocks + r"""
let _cf = {key:"k", open:new Set(["E-0001"]), lines:new Set(), full:new Map(), msg:""};
let _evLoading = false, evidenceLoadError = null;
let evidenceData = [
  {id:"E-0001", source:"ghidra", tool_name:"ghidra__decompile_function", summary:"FUN_1 decompiled",
   raw_excerpt:Array.from({length:20}, (_, i) => "line " + i + " <b>").join("\n"), truncated:true,
   produced_by:"host", location:{function:"FUN_1"}},
  {id:"E-0002", source:"ghidra", summary:"mentions E-0001", raw_excerpt:"see E-0001"},
];
const box = {innerHTML:""}; const $ = (s) => s === "#evidenceList" ? box : null;
const f = {title:"t", evidence_refs:["E-0001"], unresolved_evidence_refs:["E-0042"]};
const out = {row: evidenceListHtml(f)};
renderEvidence("E-0001"); out.exact = box.innerHTML;
renderEvidence("e-0001"); out.substring = box.innerHTML;
process.stdout.write(JSON.stringify(out));
""")
    row = out["row"]
    assert "E-0042" in row and "no such evidence record. The model cited it" in row
    assert "Record not loaded" not in row
    assert "Show full output" in row and "Show all 20 lines" in row and "clamped" in row
    assert "&lt;b&gt;" in row and "<b>" not in row
    assert 'aria-expanded="true"' in row and "Open in Evidence view" in row
    assert "E-0001" in out["exact"] and "E-0002" not in out["exact"]
    assert "E-0002" in out["substring"], "a lower-case text search is still a text search"


