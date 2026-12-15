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
#: A secret-shaped input, split into adjacent literals (tests/test_no_secret_literals.py).
_AKID = "AKIA" "ABCDEFGHIJKLMNOP"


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


def test_a_truncated_record_without_its_rest_says_so(api):
    from reforge.server import store
    pid, s, *_ = _project(api)
    # A record built with only its excerpt (no full output given): its rest was never stored.
    rec = evidence.make("static_analysis", "cut", "x" * 3000, tool_name="static")
    eid = store.get(pid).add_evidence(rec)
    r = api.get(f"/api/projects/{pid}/evidence/{eid}/raw")
    assert r.status_code == 404
    assert r.json()["error"]["message"] == ("The rest of this output (beyond the first 1,500 "
                                            "characters) was not stored.")


@pytest.mark.parametrize("size", [evidence.EXCERPT_CAP + 1, 1800, 2000])
def test_an_output_just_over_the_excerpt_is_kept_in_full(api, size):
    """Outputs of 1,501 to 2,000 characters were cut to the excerpt and their rest was lost."""
    from reforge.server import store
    pid, *_ = _project(api)
    raw = ("A" * (size - 3)) + "END"
    eid = store.get(pid).add_evidence(evidence.make("ghidra", "mid", raw, tool_name="t"),
                                      raw_full=raw)
    body = api.get(f"/api/projects/{pid}/evidence/{eid}/raw").json()
    assert body["chars"] == size and body["text"].endswith("END")


@pytest.mark.skipif(not hasattr(__import__("os"), "link"), reason="no hard links")
def test_a_hard_linked_or_symlinked_evidence_file_is_refused(api, tmp_path):
    import os

    from reforge import workspace
    pid, _s, long_id, _ = _project(api)
    path = workspace.project_dir(pid) / "evidence" / f"{long_id}.txt"
    outside = tmp_path / "outside.txt"
    outside.write_text("OUTSIDE-THE-PROJECT\n" * 200, encoding="utf-8")
    path.unlink()
    os.link(outside, path)
    r = api.get(f"/api/projects/{pid}/evidence/{long_id}/raw")
    assert r.status_code == 404 and "OUTSIDE" not in r.text
    path.unlink()
    path.symlink_to(outside)
    r = api.get(f"/api/projects/{pid}/evidence/{long_id}/raw")
    assert r.status_code == 404 and "OUTSIDE" not in r.text


def test_storing_an_output_never_writes_through_a_planted_link(tmp_path, monkeypatch):
    from reforge import workspace
    from reforge.session import Session
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path / "ws")
    s = Session("linkproj", "linkproj")
    folder = workspace.project_dir(s.id) / "evidence"
    folder.mkdir(parents=True)
    victim = tmp_path / "victim.txt"
    victim.write_text("UNTOUCHED", encoding="utf-8")
    (folder / "E-0001.txt").symlink_to(victim)
    raw = "B" * 5000
    eid = s.add_evidence(evidence.make("ghidra", "x", raw, tool_name="t"), raw_full=raw)
    assert eid == "E-0001"
    assert victim.read_text(encoding="utf-8") == "UNTOUCHED", "written through the symlink"
    stored = folder / "E-0001.txt"
    assert not stored.is_symlink() and stored.read_text(encoding="utf-8") == raw
    assert not [p for p in folder.iterdir() if p.name.endswith(".tmp")], "no temporary left"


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
    path.write_text("legacy record\napi_key=" + _AKID + "\n0x00401234 strcpy", encoding="utf-8")
    text = api.get(f"/api/projects/{pid}/evidence/{long_id}/raw").json()["text"]
    assert _AKID not in text and "0x00401234 strcpy" in text
    # The same keyed fingerprint the stored excerpt and the report carry.
    expected = redact("api_key=" + _AKID, profile="ingest", fp_key=project_key(pid))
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


def _parity_session():
    from reforge.session import Session
    s = Session("cf", "cf")
    eid = s.add_evidence(evidence.make("ghidra", "x", "strcpy(dst, src) at 0x00401234",
                                       tool_name="ghidra__decompile_function"))
    base = {"title": "Stack overflow in parse", "location": "FUN_00401200 @ 0x00401234",
            "severity": "HIGH", "cwe": "CWE-121", "evidence_refs": [eid]}
    # A cross-owner look-alike with the same verdict (merged) and one an analyst rejected
    # (kept apart, related).
    s.findings.append({**base, "id": "F-a", "status": "HYPOTHESIS", "origin": "static_analysis"})
    s.findings.append({**base, "id": "F-b", "status": "HYPOTHESIS", "origin": "llm"})
    s.findings.append({**base, "id": "F-c", "status": "REJECTED", "origin": "llm",
                       "analyst_review": {"decision": "reject", "reason": "ruled out upstream"}})
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    s.findings.append({"title": "Weak hash", "location": "FUN_00402000", "severity": "MEDIUM",
                       "cwe": "CWE-328", "id": "F-d", "status": "CONFIRMED_STATIC",
                       "origin": "llm", "cvss_vector": vector, "llm_cvss_vector": vector,
                       "evidence_refs": [eid]})
    return s


@pytest.mark.parametrize("authority", ["deterministic", "llm"])
def test_report_placement_matches_the_report_view(monkeypatch, authority):
    """The case file's "In the report" says what the report does: the same bucket and the same
    CVSS line as `report_view` and `cvss_assessment`, for every finding."""
    from reforge import finding_validator as fv
    from reforge import report_pt as rp
    monkeypatch.setattr(config, "FINDING_AUTHORITY", authority)
    s = _parity_session()
    out = fv.validate_session(s)
    view = {f["id"]: f for f in rp.report_view(s)["findings"]}
    merged = related = 0
    for r in out["results"]:
        place = r["report"]
        entry = view[place["view_id"]]
        assert place["bucket"] == rp.bucket_of(entry), r["finding_id"]
        if place["merged_into"] is None:
            assert place["cvss"]["label"] == rp.cvss_assessment(entry)["label"], r["finding_id"]
        merged += len(place["merged"]) + bool(place["merged_into"])
        related += len(place["related"])
    assert merged >= 2, "the cross-owner look-alike is merged, both sides say so"
    assert related >= 2, "the rejected look-alike is kept apart, both sides say so"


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
    assert "/^E-\\d{1,8}$/" in body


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
    "function provenanceHtml(", "function verdictHtml(", "const _verdictKeys", "function verdictFor(",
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
        "function cfFullOf(", "function evDomId(", "function firstLine(", "function outputBlockHtml(",
        "function producerText(", "function uncitedHtml(", "function claimedEvidenceHtml(",
        "function evidenceRowHtml(", "function evidenceListHtml(", "function evidenceHtml(",
        "function renderEvidence(",
    ))
    out = _node(blocks + r"""
let sessionId = "A"; let _cf = {key:"k", open:new Set(["E-0001"]), lines:new Set(), full:new Map(), msg:""};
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


_CF_BLOCKS = ("function apiStatusLine(", "function evidenceById(", "function evidenceLocationText(",
              "const CF_EXCERPT_LINES", "const CF_RENDER_MAX", "function cfStateFor(",
              "function cfFullOf(", "function evDomId(", "function firstLine(",
              "function outputBlockHtml(", "function producerText(", "function uncitedHtml(",
              "function claimedEvidenceHtml(", "function evidenceRowHtml(",
              "function evidenceListHtml(", "function evidenceHtml(", "function outputTextOf(",
              "async function loadFullOutput(")


@needs_node
def test_one_projects_full_output_never_shows_in_anothers_case_file():
    """Review PoC (spa_poc.py): `_cf` was keyed by title|location only, so project A's loaded
    output showed, and was copied and downloaded, in project B's case file with the same finding
    and evidence id; a project switch while loading left "Loading full output…" for good."""
    blocks = "\n".join(_block(s) for s in _CF_BLOCKS)
    out = _node(blocks + r"""
let _cf = {key:null, open:new Set(), lines:new Set(), full:new Map(), msg:""};
let _evLoading = false, evidenceLoadError = null, sessionId = "A";
const findingsData = [], findingKeyIdx = new Map();
const $ = () => ({hidden: false});
let rendered = 0; function rerenderCaseEvidence(){ rendered++; }
let release; const answer = new Promise(r => { release = r; });
async function api(path){ await answer; return {text: "CLIENT-A FULL OUTPUT", chars: 20, complete: true}; }
const out = {};
(async () => {
  let evidenceData = [{id:"E-0003", summary:"A", raw_excerpt:"A excerpt", truncated:true, produced_by:"host"}];
  globalThis.evidenceData = evidenceData;
  const f = {title:"Missing mitigation: DEP / NX", location:"PE headers", evidence_refs:["E-0003"]};
  findingsData.push(f);
  cfStateFor(f);
  // A: the full output is loaded and shown.
  const loadA = loadFullOutput({}, 0, "E-0003"); release(); await loadA;
  out.aShows = evidenceListHtml(f).includes("CLIENT-A FULL OUTPUT");
  // Switch to B (same finding title and location, same evidence id).
  sessionId = "B";
  globalThis.evidenceData = [{id:"E-0003", summary:"B", raw_excerpt:"B excerpt", truncated:true, produced_by:"host"}];
  cfStateFor(f); _cf.open.add("E-0003");
  out.bRow = evidenceListHtml(f);
  out.bCopy = outputTextOf("E-0003");
  // A load started in B, then a switch to C before the answer: nothing is left loading in C.
  let release2; const answer2 = new Promise(r => { release2 = r; });
  api = async () => { await answer2; return {text: "B FULL", chars: 6, complete: true}; };
  const loadB = loadFullOutput({}, 0, "E-0003");
  sessionId = "C"; cfStateFor(f); _cf.open.add("E-0003");
  release2(); await loadB;
  globalThis.evidenceData = [{id:"E-0003", summary:"C", raw_excerpt:"C excerpt", truncated:true, produced_by:"host"}];
  out.cRow = evidenceListHtml(f);
  process.stdout.write(JSON.stringify(out));
})();
""".replace("let evidenceData = [", "evidenceData = [").replace(
        "let _evLoading", "var evidenceData = [];\nlet _evLoading"))
    assert out["aShows"], "the loaded output shows in its own project"
    assert "CLIENT-A FULL OUTPUT" not in out["bRow"] and "B excerpt" in out["bRow"]
    assert out["bCopy"] == "B excerpt", "copy and download read the shown project's output"
    assert "Loading full output" not in out["cRow"] and "B FULL" not in out["cRow"]
    assert "Show full output" in out["cRow"]


@needs_node
def test_every_case_file_field_is_escaped():
    """Review fuzz (spa_poc.py): markup in every field a model, a bridge or the target can write
    stays text in the evidence rows, the verdict, the report placement and the model's text."""
    extra = ("function cfFullOf(", "function evDomId(", "function firstLine(",
             "function outputBlockHtml(", "function producerText(", "function uncitedHtml(",
             "function claimedEvidenceHtml(", "function evidenceRowHtml(",
             "function evidenceListHtml(", "function evidenceHtml(", "function apiStatusLine(",
             "function evidenceById(", "function evidenceLocationText(", "const CF_EXCERPT_LINES",
             "const CF_RENDER_MAX", "const ENRICH_LABEL", "function modelTextHtml(",
             "function placementRefHtml(", "const BUCKET_LABEL", "function reportPlacementHtml(",
             "function localizeFindingText(", "function evidenceLocation(", "function renderEvidence(")
    out = _node("\n".join(_block(s) for s in extra) + r"""
let sessionId = "A", _evLoading = false, evidenceLoadError = null;
const findingKeyIdx = new Map();
const P = '"><img src=x onerror=alert(1)>\'`<script>alert(2)</script>';
var evidenceData = [{id:"E-0001", summary:P, raw_excerpt:P+"\n"+P, truncated:true, produced_by:"bridge",
  tool_name:P, source:P, hash:P, location:{function:P, address:P}, cited_by:[P], _cited:[{id:P,title:P,key:P}]}];
let _cf = {key:null, open:new Set(["E-0001"]), lines:new Set(), full:new Map(), msg:P};
const fx = {title:P, location:P, evidence_refs:["E-0001", P], unresolved_evidence_refs:[P], evidence:[P],
  analyst_uncited:[P], model_enrichment:{[P]:P, description:P}, model_enrichment_filtered:[P],
  status:P, origin:P, declared_status:P, status_capped_note:P, blocked_enrichment:[P],
  origin_history:[{origin:P, action:P}]};
const out = {};
_cf.full.set("E-0001", {state:"error", err:P, pid:"A"}); out.err = evidenceListHtml(fx);
_cf.full.set("E-0001", {state:"ok", text:P, chars:5, complete:false, pid:"A"}); out.ok = evidenceListHtml(fx);
out.model = modelTextHtml(fx);
const ref = {id:P, title:P, location:P, origin:P, status:P, severity:P, kept_verdict:true};
out.place = reportPlacementHtml(fx, {report:{bucket:P, merged_into:ref, merged:[ref], related:[ref],
  cvss:{label:P, vector:P, note:P, score:P}}});
out.verdict = verdictHtml(fx, {engine_status:P, engine_agrees:false, engine_applied:true, engine_reasons:[P],
  grounding:[{check:P, ok:P, detail:P}], warnings:[P]}, null, false);
const box = {innerHTML:""}; const $ = (s) => s === "#evidenceList" ? box : null;
renderEvidence(""); out.list = box.innerHTML;
process.stdout.write(JSON.stringify(out));
""")
    for name, html in out.items():
        for raw in ("<img", "<script", "onerror=alert(1)>"):
            assert raw not in html, (name, raw)





@needs_node
def test_a_rejection_never_disagrees_whoever_says_so():
    out = _node(r"""
const rv = {status:"HYPOTHESIS", agrees:false};
process.stdout.write(JSON.stringify({
  open: engineDisagrees({status:"CONFIRMED_STATIC"}, rv),
  stored: engineDisagrees({status:"REJECTED"}, rv),
  declared: engineDisagrees({status:"HYPOTHESIS", declared_status:"false_positive"}, rv),
  review: engineDisagrees({status:"CONFIRMED_STATIC"}, {status:"REJECTED", agrees:false}),
  agrees: engineDisagrees({status:"CONFIRMED_STATIC"}, {status:"HYPOTHESIS", agrees:true}),
}));
""")
    assert out == {"open": True, "stored": False, "declared": False, "review": False,
                   "agrees": False}


@needs_node
def test_concurrent_case_files_share_one_aux_fetch():
    """Two case files opened while the verdicts load: one fetch, and neither reads a half-filled
    answer as "validator unavailable" or "no source-to-sink path"."""
    out = _node(_block("let _findingAux=") + _block("async function ensureFindingAux(") + r"""
let sessionId = "p1", calls = 0;
async function api(path){
  calls++; await new Promise(r => setTimeout(r, 20));
  return path.endsWith("validate-findings") ? {results: [], by_id: {}} : {chains: [{sink: "strcpy"}]};
}
(async () => {
  const [a, b] = await Promise.all([ensureFindingAux(), ensureFindingAux()]);
  const again = await ensureFindingAux();
  process.stdout.write(JSON.stringify({calls, a: !!a.validator && a.chains.length, b: !!b.validator && b.chains.length,
    same: a === b && b === again}));
})();
""")
    assert out == {"calls": 2, "a": 1, "b": 1, "same": True}


