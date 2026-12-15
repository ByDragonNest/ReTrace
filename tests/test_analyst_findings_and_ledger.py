"""Batch 22, operator side: the analyst writes and edits findings, records call-site outcomes,
and the report, readiness and the exports carry the call-site ledger, the verified runtime
quotes and the "written by the analyst" label.

What has to hold (contract `docs/proposals/2026-12-15-batch22-contract.md` §4):
- every route is declared (`route_policy`), reads and writes are told apart, and an undeclared
  route is refused;
- an analyst's finding goes through `intake.admit()` with origin `human`; fields only admission
  writes are dropped; a CONFIRMED_* status without a cited tool record is 422 `{"detail": msg}`
  in admission's words, and nothing is stored;
- the analyst's write signs as the analyst: the external harness and loopback trust alone are
  refused; the analyst owns it, so a model's later write is a dispute;
- a PATCH on the model's finding is a review decision (keep_owner, `finding:review`), never an
  edit of the model's text under its name;
- every write is audited with the texts' lengths and keyed digests, never the texts;
- the ledger routes wrap `ledger.entries`, `runtime_queue`, `summary` and
  `record(origin="human")`, an `OutcomeRejected` is 422;
- the report's Appendix D, the readiness blocker and the exports read the same ledger.

The ledger itself is another branch's (`engine/ledger.py`): a stand-in module is put in
`sys.modules`, as the lead asked. Every report test reads rendered output.
"""
from __future__ import annotations

import json
import sys
import time
import types

import pytest

from reforge import config, evidence, raw_export, readiness, report_pt, route_policy, sbom_sarif
from reforge.engine import intake
from reforge.engine import status as st
from reforge.identity import HARNESS, LOOPBACK_OPERATOR, Permission, Principal, Role
from reforge.session import Session

LEDGER = "reforge.engine.ledger"


# =========================================================================== the stand-in ledger
class OutcomeRejected(ValueError):
    pass


def _fake_ledger(base: list[dict], *, fail: bool = False):
    """A module with the contract's functions, over `base` and `session.ledger_outcomes`."""
    mod = types.ModuleType(LEDGER)
    mod.OUTCOMES = ("open", "needs_runtime", "confirmed", "refuted", "blocked", "not_applicable")
    mod.OutcomeRejected = OutcomeRejected
    mod.calls = []

    def entries(session):
        if fail:
            raise RuntimeError("ledger exploded")
        recorded = getattr(session, "ledger_outcomes", None) or {}
        out = []
        for e in base:
            e = {"kind": "callsite", "api": None, "address": None, "function": None,
                 "finding_id": None, "severity": None, "outcome": "open", "reason": "",
                 "evidence_refs": [], "decided_by": None, "updated_at": None, **e}
            e.update(recorded.get(e["id"], {}))
            out.append(e)
        return out

    def runtime_queue(session):
        return [e for e in entries(session) if e["outcome"] == "needs_runtime"
                or (e["outcome"] == "open" and e.get("severity") in ("HIGH", "CRITICAL"))]

    def summary(session):
        es = entries(session)
        by = {o: sum(1 for e in es if e["outcome"] == o) for o in mod.OUTCOMES}
        return {"total": len(es), "by_outcome": by, "runtime_queue": len(runtime_queue(session))}

    def record(session, entry_id, outcome, *, reason, evidence_refs, origin):
        mod.calls.append({"entry_id": entry_id, "outcome": outcome, "reason": reason,
                          "evidence_refs": list(evidence_refs), "origin": origin})
        if not any(e["id"] == entry_id for e in entries(session)):
            raise KeyError(entry_id)
        if outcome == "confirmed":
            raise OutcomeRejected("confirmed needs a CONFIRMED_* finding at this call site.")
        if not hasattr(session, "ledger_outcomes"):
            session.ledger_outcomes = {}
        session.ledger_outcomes[entry_id] = {
            "outcome": outcome, "reason": reason, "evidence_refs": list(evidence_refs),
            "decided_by": "analyst" if origin == "human" else "llm", "updated_at": time.time()}
        return next(e for e in entries(session) if e["id"] == entry_id)

    mod.entries, mod.runtime_queue, mod.summary, mod.record = (entries, runtime_queue, summary,
                                                                record)
    return mod


BASE = [
    {"id": "C-0000000a", "api": "strcpy", "address": "0x401234", "function": "FUN_00401200",
     "severity": "HIGH", "outcome": "needs_runtime", "decided_by": "llm",
     "reason": "Engine review: agrees. The copy | length is | not checked.",
     "evidence_refs": ["E-0001"]},
    {"id": "C-0000000b", "api": "memcpy", "address": "0x401300", "function": "FUN_00401280",
     "severity": "MEDIUM", "outcome": "blocked", "decided_by": "analyst",
     "reason": "No debugger in the lab for this build."},
    {"id": "C-0000000c", "api": "system", "address": "0x401400", "function": "FUN_00401380",
     "outcome": "refuted", "decided_by": "engine", "reason": "constant argument"},
    {"id": "C-0000000d", "kind": "lead", "function": "FUN_00402000", "severity": "LOW",
     "outcome": "open"},
]


@pytest.fixture()
def ledger(monkeypatch):
    mod = _fake_ledger(BASE)
    monkeypatch.setitem(sys.modules, LEDGER, mod)
    return mod


@pytest.fixture()
def no_ledger(monkeypatch):
    """This build without a ledger module (an import of it fails as a missing module)."""
    monkeypatch.setitem(sys.modules, LEDGER, None)


# =========================================================================== API fixtures
@pytest.fixture()
def api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from reforge.server import app
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    # Many requests per test: they must not spend the API-wide per-minute budget the next test
    # files share (a limit of 0 counts nothing).
    monkeypatch.setattr(config, "RATE_LIMIT_PER_MINUTE", 0)
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield c


class _As:
    """Run a block as `principal`, the rest of the stack real."""

    def __init__(self, principal):
        self.principal = principal

    def __enter__(self):
        from reforge import server
        self._original = server.principal_of
        server.principal_of = lambda request: self.principal
        return self.principal

    def __exit__(self, *exc):
        from reforge import server
        server.principal_of = self._original


def _role(role, subject="local-operator"):
    return Principal(subject=subject, roles=frozenset({role}))


def _audit(monkeypatch):
    from reforge import audit
    seen = []
    real = audit.record
    monkeypatch.setattr(audit, "record", lambda action, **kw: (seen.append((action, kw)),
                                                               real(action, **kw))[1])
    return seen


def _project(api, name="b22"):
    from reforge.server import store
    pid = api.post("/api/projects", json={"name": name}).json()["id"]
    s = store.get(pid)
    tool = s.add_evidence(evidence.make("ghidra", "FUN_00401200 copies the packet",
                                        "FUN_00401200: strcpy(local_108, param_1);",
                                        tool_name="ghidra__decompile_function",
                                        location={"function": "FUN_00401200"}))
    s.persist()
    return pid, s, tool


def _model_finding(s, eid, **kw):
    s.add_finding({"title": "Stack overflow in FUN_00414878",
                   "location": "FUN_00414878 @ 0x00414890", "severity": "HIGH",
                   "cwe": "CWE-121", "status": "HYPOTHESIS",
                   "description": "The packet is copied with strcpy.", "evidence_refs": [eid],
                   **kw}, origin=intake.ORIGIN_LLM, tool="llm:test")
    s.persist()
    return s.findings[-1]


ANALYST = {"title": "Heap overflow in parse_record", "severity": "HIGH", "cwe": "CWE-122",
           "location": "FUN_00401200 @ 0x401234",
           "description": "The record length is trusted.", "impact": "Code execution.",
           "recommendation": "Bound the copy by the buffer size."}


# =========================================================================== declared routes
ROUTES = {
    ("POST", "/api/projects/{pid}/findings"): Permission.FINDING_WRITE,
    ("PATCH", "/api/projects/{pid}/findings/{fid}"): Permission.FINDING_WRITE,
    ("GET", "/api/projects/{pid}/ledger"): Permission.PROJECT_READ,
    ("POST", "/api/projects/{pid}/ledger/{entry_id}"): Permission.FINDING_WRITE,
}


def test_the_four_routes_are_declared_and_registered():
    from reforge.server import app
    for key, permission in ROUTES.items():
        assert route_policy.ROUTE_PERMISSIONS[key] == permission.value, key
    registered = {(m, r.path) for r in app.router.routes for m in (getattr(r, "methods", None)
                                                                   or ())}
    assert set(ROUTES) <= registered
    assert route_policy.undeclared(app.router.routes) == []
    # One handler for the shared POST: the bridge's direct registration is replaced.
    posts = [r for r in app.router.routes if getattr(r, "path", "") ==
             "/api/projects/{pid}/findings" and "POST" in (r.methods or ())]
    assert len(posts) == 1 and posts[0].endpoint.__name__ == "create_finding"


def test_a_reader_reads_the_ledger_and_writes_nothing(api, ledger):
    pid, s, _eid = _project(api)
    with _As(_role(Role.READ_ONLY)):
        assert api.get(f"/api/projects/{pid}/ledger").status_code == 200
        for method, path, body in (
                ("POST", f"/api/projects/{pid}/findings", ANALYST),
                ("PATCH", f"/api/projects/{pid}/findings/F-1", {"severity": "LOW"}),
                ("POST", f"/api/projects/{pid}/ledger/C-0000000a",
                 {"outcome": "refuted", "reason": "a reason long enough"})):
            r = api.request(method, path, json=body)
            assert r.status_code == 403, (method, path, r.text)
            assert r.json()["error"]["context"]["permission"] == "finding:write"
    with _As(Principal(subject="local-operator")):          # no role at all
        r = api.get(f"/api/projects/{pid}/ledger")
        assert r.status_code == 403
        assert r.json()["error"]["context"]["permission"] == "project:read"
    assert s.findings == [] and ledger.calls == []


@pytest.mark.parametrize("key", sorted(ROUTES))
def test_each_route_is_refused_once_it_leaves_the_table(api, ledger, monkeypatch, key):
    pid, _s, _eid = _project(api)
    monkeypatch.delitem(route_policy.ROUTE_PERMISSIONS, key)
    method, template = key
    path = template.replace("{pid}", pid).replace("{fid}", "F-1").replace(
        "{entry_id}", "C-0000000a")
    with _As(_role(Role.ADMINISTRATOR)):
        r = api.request(method, path, json={})
    assert r.status_code == 403 and r.json()["error"]["code"] == "route_not_authorized"


def test_loopback_trust_alone_cannot_sign_as_the_analyst(api, ledger, monkeypatch):
    seen = _audit(monkeypatch)
    pid, s, _eid = _project(api)
    f = _model_finding(s, _eid)
    with _As(LOOPBACK_OPERATOR):
        for method, path, body in (
                ("POST", f"/api/projects/{pid}/findings", ANALYST),
                ("PATCH", f"/api/projects/{pid}/findings/{f['id']}",
                 {"status": "REJECTED", "reason": "a reason long enough"}),
                ("POST", f"/api/projects/{pid}/ledger/C-0000000a",
                 {"outcome": "refuted", "reason": "a reason long enough"})):
            r = api.request(method, path, json=body)
            assert r.status_code == 403, (method, path, r.text)
            assert r.json()["error"]["code"] == "session_required"
    assert len(s.findings) == 1 and f["status"] == st.HYPOTHESIS and ledger.calls == []
    refused = [kw for a, kw in seen if a in ("finding.analyst_write", "ledger.record")]
    assert len(refused) == 3 and all(kw["outcome"] == "refused" for kw in refused)


def test_the_harness_never_writes_as_the_analyst(api, ledger):
    """The harness holds finding:write: its finding is the model's (`{"finding": ...}`), and
    the analyst's body, edit and outcome are refused in the handler."""
    pid, s, _eid = _project(api)
    f = _model_finding(s, _eid)
    with _As(HARNESS):
        for method, path, body in (
                ("POST", f"/api/projects/{pid}/findings", ANALYST),
                ("PATCH", f"/api/projects/{pid}/findings/{f['id']}", {"severity": "LOW"}),
                ("POST", f"/api/projects/{pid}/ledger/C-0000000a",
                 {"outcome": "refuted", "reason": "a reason long enough"})):
            r = api.request(method, path, json=body)
            assert r.status_code == 403, (method, path, r.text)
    assert len(s.findings) == 1 and f["severity"] == "HIGH" and ledger.calls == []
    assert not any(x.get("origin") == intake.ORIGIN_HUMAN for x in s.findings)


def test_the_bridge_body_still_reaches_the_bridge(api):
    """`{"finding": {...}}` on the shared route is the bridge's, origin `llm`, unchanged."""
    pid, s, eid = _project(api)
    r = api.post(f"/api/projects/{pid}/findings",
                 json={"finding": {"title": "Use after free in FUN_1", "location": "FUN_1",
                                   "severity": "HIGH", "cwe": "CWE-416", "status": "HYPOTHESIS",
                                   "evidence_refs": [eid]}, "agent": "claude"})
    assert r.status_code == 200, r.text
    assert r.json()["created"] is True and r.json()["finding"]["origin"] == intake.ORIGIN_LLM
    assert s.findings[-1]["produced_by_tool"] == "external:claude"
    bad = api.post(f"/api/projects/{pid}/findings", json={"finding": "not an object"})
    assert bad.status_code == 422


# =========================================================================== analyst create
def test_an_analyst_finding_goes_through_admission_as_human(api, monkeypatch):
    seen = []
    real = intake.admit
    monkeypatch.setattr(intake, "admit", lambda *a, **kw: (seen.append(kw), real(*a, **kw))[1])
    pid, s, eid = _project(api)
    r = api.post(f"/api/projects/{pid}/findings",
                 json={**ANALYST, "severity": "high", "cwe": "cwe-122", "evidence_refs": [eid]})
    assert r.status_code == 200, r.text
    body = r.json()
    rec = body["finding"]
    assert [kw["origin"] for kw in seen] == [intake.ORIGIN_HUMAN]
    assert rec["origin"] == intake.ORIGIN_HUMAN and rec["origin_history"][0]["origin"] == "human"
    assert rec["severity"] == "HIGH" and rec["cwe"] == "CWE-122"
    assert rec["status"] == st.HYPOTHESIS and rec["evidence_refs"] == [eid]
    assert rec["produced_by_tool"] == "analyst:local-operator"
    assert body["outcome"]["requested_status"] == st.HYPOTHESIS
    assert report_pt._is_analyst(s.findings[0])


def test_forged_admission_owned_fields_are_dropped(api):
    pid, s, eid = _project(api)
    forged = {"origin": "llm", "id": "F-forged", "status_authority": "llm",
              "deterministic_review": {"status": "CONFIRMED_DYNAMIC", "agrees": True},
              "analyst_review": {"decision": "accept", "by": "mallory"},
              "runtime_quotes_verified": [{"evidence_id": eid, "text": "pwned"}],
              "produced_by_tool": "x64dbg", "origin_history": [{"origin": "dynamic_analysis"}],
              "evidence_bundle": {"runtime_observed": True}}
    r = api.post(f"/api/projects/{pid}/findings", json={**ANALYST, **forged})
    assert r.status_code == 200, r.text
    rec = s.findings[0]
    assert rec["origin"] == intake.ORIGIN_HUMAN and rec["id"] != "F-forged"
    assert "runtime_quotes_verified" not in rec and "analyst_review" not in rec
    assert rec.get("status_authority") != "llm"
    assert rec["produced_by_tool"] == "analyst:local-operator"
    assert [h["origin"] for h in rec["origin_history"]] == ["human"]
    assert not (rec.get("evidence_bundle") or {}).get("runtime_observed")
    assert r.json()["ignored_fields"] == sorted(forged)


@pytest.mark.parametrize("patch", [
    {"title": "x" * 201}, {"title": "   "}, {"description": "x" * 8001},
    {"impact": "x" * 8001}, {"recommendation": "x" * 8001}, {"location": "x" * 301},
    {"cwe": "787"}, {"cwe": "CWE-787 overflow"}, {"cwe": "CWE-1234567"},
    {"severity": "SEVERE"}, {"status": "CONFIRMED"}, {"status": "PROBABLE"},
    {"evidence_refs": [f"E-{i:04d}" for i in range(21)]}, {"evidence_refs": ["0001"]},
    {"evidence_refs": ["E-" + "1" * 60]}, {"title": None},
], ids=lambda p: next(iter(p)) + ":" + str(next(iter(p.values())))[:12])
def test_every_field_is_validated_and_bounded(api, patch):
    pid, s, _eid = _project(api)
    r = api.post(f"/api/projects/{pid}/findings", json={**ANALYST, **patch})
    assert r.status_code == 422, r.text
    assert s.findings == []


def test_a_confirmation_without_a_tool_record_is_422_in_admissions_words(api, monkeypatch):
    seen = _audit(monkeypatch)
    pid, s, _eid = _project(api)
    note = s.add_evidence(evidence.make("user", "my note", "I saw it crash",
                                        tool_name="manual:note"))
    for refs in ([], [note]):
        r = api.post(f"/api/projects/{pid}/findings",
                     json={**ANALYST, "status": "CONFIRMED_STATIC", "evidence_refs": refs})
        assert r.status_code == 422, r.text
        body = r.json()
        assert body["detail"] == body["error"]["message"]
        assert body["detail"].startswith("CONFIRMED_STATIC needs at least one cited evidence id "
                                         "that resolves to a tool record ReTrace holds")
        assert "Nothing was stored." in body["detail"]
        assert body["error"]["code"] == "evidence_required"
    unknown = api.post(f"/api/projects/{pid}/findings",
                       json={**ANALYST, "evidence_refs": ["E-9999"]})
    assert unknown.status_code == 422 and unknown.json()["error"]["code"] == "evidence_not_found"
    assert "E-9999" in unknown.json()["detail"]
    assert s.findings == []
    assert [kw["reason"] for a, kw in seen if a == "finding.analyst_write"] == [
        "evidence_required", "evidence_required", "evidence_not_found"]


def test_a_confirmation_citing_a_tool_record_is_stored_and_its_cap_is_said(api):
    pid, s, eid = _project(api)
    r = api.post(f"/api/projects/{pid}/findings",
                 json={**ANALYST, "status": "CONFIRMED_DYNAMIC", "evidence_refs": [eid]})
    assert r.status_code == 200, r.text
    out = r.json()["outcome"]
    rec = s.findings[0]
    assert out["requested_status"] == st.CONFIRMED_DYNAMIC
    # A decompile record is not runtime proof: the gate caps the label, and the answer says so.
    assert rec["status"] != st.CONFIRMED_DYNAMIC and out["capped"] is True
    assert out["status"] == rec["status"]


def test_create_only_creates_it_never_takes_a_models_finding_over(api):
    pid, s, eid = _project(api)
    f = _model_finding(s, eid)
    r = api.post(f"/api/projects/{pid}/findings",
                 json={**ANALYST, "title": f["title"], "location": f["location"],
                       "severity": "LOW", "description": "mine now"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "finding_exists"
    assert r.json()["error"]["context"]["finding_id"] == f["id"]
    assert len(s.findings) == 1 and f["origin"] == intake.ORIGIN_LLM
    assert f["severity"] == "HIGH" and f["description"] == "The packet is copied with strcpy."


def test_a_busy_project_refuses_the_analysts_writes(api, ledger):
    pid, s, eid = _project(api)
    f = _model_finding(s, eid)
    s.busy = True
    try:
        for method, path, body in (
                ("POST", f"/api/projects/{pid}/findings", ANALYST),
                ("PATCH", f"/api/projects/{pid}/findings/{f['id']}",
                 {"status": "REJECTED", "reason": "a reason long enough"}),
                ("POST", f"/api/projects/{pid}/ledger/C-0000000a",
                 {"outcome": "refuted", "reason": "a reason long enough"})):
            r = api.request(method, path, json=body)
            assert r.status_code == 409 and r.json()["error"]["code"] == "project_busy"
    finally:
        s.busy = False
    assert len(s.findings) == 1 and ledger.calls == []


def test_a_create_is_audited_by_length_and_digest_never_by_text(api, monkeypatch):
    seen = _audit(monkeypatch)
    pid, s, eid = _project(api)
    r = api.post(f"/api/projects/{pid}/findings", json={**ANALYST, "evidence_refs": [eid]})
    assert r.status_code == 200
    ok = [kw for a, kw in seen if a == "finding.analyst_write" and kw["outcome"] == "ok"]
    assert len(ok) == 1
    entry = ok[0]
    assert entry["operation"] == "create" and entry["finding_id"] == s.findings[0]["id"]
    assert entry["status"] == st.HYPOTHESIS and entry["evidence_ids"] == [eid]
    assert entry["description_chars"] == len(ANALYST["description"])
    assert entry["title_chars"] == len(ANALYST["title"])
    assert any(k in entry for k in ("description_hmac_sha256", "description_sha256"))
    text = repr(entry)
    for value in (ANALYST["description"], ANALYST["impact"], ANALYST["title"]):
        assert value not in text


def test_the_analyst_outranks_the_model_on_the_analysts_finding(api):
    pid, s, eid = _project(api)
    api.post(f"/api/projects/{pid}/findings", json={**ANALYST, "evidence_refs": [eid]})
    rec = s.findings[0]
    s.add_finding({"title": rec["title"], "location": rec["location"], "status": "REJECTED",
                   "severity": "LOW", "description": "Not a bug, the length is checked."},
                  origin=intake.ORIGIN_LLM, tool="llm:test")
    assert rec["origin"] == intake.ORIGIN_HUMAN and rec["status"] == st.HYPOTHESIS
    assert rec["severity"] == "HIGH" and rec["description"] == ANALYST["description"]
    assert rec["model_dispute"]["status"] == st.REJECTED
    assert "length is checked" in rec["model_enrichment"]["description"]
    md = report_pt._deterministic(s)
    assert "- Claimed by: analyst (written by the analyst) (`human`)" in md
    assert "**Description (written by the analyst).** The record length is trusted." in md


# =========================================================================== PATCH
def _create(api, pid, **kw):
    r = api.post(f"/api/projects/{pid}/findings", json={**ANALYST, **kw})
    assert r.status_code == 200, r.text
    return r.json()["finding"]


def test_the_analyst_edits_their_own_finding_through_admission(api, monkeypatch):
    seen = []
    real = intake.admit
    monkeypatch.setattr(intake, "admit", lambda *a, **kw: (seen.append(kw), real(*a, **kw))[1])
    audit = _audit(monkeypatch)
    pid, s, eid = _project(api)
    rec = _create(api, pid, evidence_refs=[eid])
    seen.clear()
    r = api.patch(f"/api/projects/{pid}/findings/{rec['id']}",
                  json={**ANALYST, "severity": "CRITICAL", "evidence_refs": [eid],
                        "description": "The record length is trusted; proven in the lab.",
                        "seen_updated_at": rec["updated_at"]})
    assert r.status_code == 200, r.text
    stored = s.findings[0]
    assert [kw["origin"] for kw in seen] == [intake.ORIGIN_HUMAN]
    assert r.json()["changed"] == ["description", "severity"]
    assert stored["severity"] == "CRITICAL" and stored["origin"] == intake.ORIGIN_HUMAN
    assert stored["description"].endswith("proven in the lab.")
    assert report_pt._is_analyst(stored) and len(s.findings) == 1
    ok = [kw for a, kw in audit if a == "finding.analyst_write" and kw["outcome"] == "ok"]
    assert ok[-1]["operation"] == "edit" and ok[-1]["fields"] == ["description", "severity"]
    assert "proven in the lab" not in repr(ok[-1]) and ok[-1]["description_chars"] > 0
    # Nothing changed: no write, no audit.
    n = len(audit)
    same = api.patch(f"/api/projects/{pid}/findings/{rec['id']}", json={"severity": "CRITICAL"})
    assert same.status_code == 200 and same.json()["changed"] == [] and len(audit) == n


def test_an_edit_of_the_analysts_finding_is_checked_like_a_create(api):
    pid, s, eid = _project(api)
    rec = _create(api, pid, evidence_refs=[eid])
    other = _create(api, pid, title="Another finding", location="FUN_2")
    url = f"/api/projects/{pid}/findings/{rec['id']}"
    removal = api.patch(url, json={"evidence_refs": []})
    assert removal.status_code == 422 and removal.json()["error"]["code"] == "evidence_removal"
    unknown = api.patch(url, json={"evidence_refs": [eid, "E-9999"]})
    assert unknown.status_code == 422 and unknown.json()["error"]["code"] == "evidence_not_found"
    confirm = api.patch(f"/api/projects/{pid}/findings/{other['id']}",
                        json={"status": "CONFIRMED_STATIC"})
    assert confirm.status_code == 422 and confirm.json()["error"]["code"] == "evidence_required"
    assert confirm.json()["detail"].startswith("CONFIRMED_STATIC needs at least one cited")
    onto = api.patch(url, json={"title": other["title"], "location": other["location"]})
    assert onto.status_code == 409 and onto.json()["error"]["code"] == "finding_exists"
    stale = api.patch(url, json={"severity": "LOW", "seen_updated_at": 1.0})
    assert stale.status_code == 409 and stale.json()["error"]["code"] == "finding_changed"
    assert api.patch(f"/api/projects/{pid}/findings/F-000000000000",
                     json={"severity": "LOW"}).status_code == 404
    assert api.patch(url, json={"title": "x" * 201}).status_code == 422
    assert s.findings[0]["severity"] == "HIGH" and s.findings[0]["evidence_refs"] == [eid]
    assert s.findings[1]["status"] == st.HYPOTHESIS and len(s.findings) == 2


def test_a_patch_on_the_models_finding_never_rewrites_its_text(api, monkeypatch):
    pid, s, eid = _project(api)
    f = _model_finding(s, eid)
    url = f"/api/projects/{pid}/findings/{f['id']}"
    for body in ({"description": "Rewritten by the analyst."}, {"severity": "LOW"},
                 {"cwe": "CWE-787"}, {"location": "FUN_9"}, {"title": "Better title"},
                 {"status": "REJECTED", "reason": "a reason long enough",
                  "impact": "Nothing at all."}):
        r = api.patch(url, json=body)
        assert r.status_code == 409, (body, r.text)
        assert r.json()["error"]["code"] == "not_the_analysts_finding"
        assert "written by the AI model" in r.json()["error"]["message"]
    assert f["description"] == "The packet is copied with strcpy." and f["severity"] == "HIGH"
    assert f["origin"] == intake.ORIGIN_LLM and "analyst_review" not in f
    # The same values it already has are not an edit: what is left is the status decision.
    r = api.patch(url, json={"title": f["title"], "location": f["location"], "severity": "HIGH",
                             "cwe": "CWE-121", "description": f["description"],
                             "evidence_refs": [eid]})
    assert r.status_code == 422 and r.json()["error"]["code"] == "nothing_to_decide"


def test_a_status_patch_on_the_models_finding_is_the_review_decision(api, monkeypatch):
    seen = _audit(monkeypatch)
    pid, s, eid = _project(api)
    f = _model_finding(s, eid)
    url = f"/api/projects/{pid}/findings/{f['id']}"
    short = api.patch(url, json={"status": "REJECTED", "reason": "nope"})
    assert short.status_code == 422 and "detail" in short.json()
    not_a_decision = api.patch(url, json={"status": "CONFIRMED_STATIC",
                                          "reason": "I am sure it is real."})
    assert not_a_decision.status_code == 409
    assert not_a_decision.json()["error"]["code"] == "status_not_a_decision"
    r = api.patch(url, json={"status": "REJECTED",
                             "reason": "The input is length-checked upstream."})
    assert r.status_code == 200, r.text
    assert r.json()["outcome"]["decision"] == "reject"
    assert f["status"] == st.REJECTED and f["origin"] == intake.ORIGIN_LLM
    assert f["analyst_review"]["decision"] == "reject"
    assert f["analyst_review"]["by"] == "local-operator"
    assert f["description"] == "The packet is copied with strcpy."
    assert not report_pt._is_analyst(f)
    reviews = [kw for a, kw in seen if a == "finding.review" and kw["outcome"] == "ok"]
    assert reviews[-1]["decision"] == "reject" and reviews[-1]["via"] == "edit"
    assert reviews[-1]["reason_chars"] == len("The input is length-checked upstream.")
    assert "length-checked" not in repr(reviews[-1])
    # Reopen only to the status it had before the rejection.
    wrong = api.patch(url, json={"status": "CONFIRMED_STATIC", "reason": "wrong build tested"})
    assert wrong.status_code == 422 and "(HYPOTHESIS)" in wrong.json()["detail"]
    back = api.patch(url, json={"status": "HYPOTHESIS", "reason": "wrong build tested"})
    assert back.status_code == 200 and back.json()["outcome"]["decision"] == "reopen"
    assert f["status"] == st.HYPOTHESIS and not intake.decided(f)
    accept = api.patch(url, json={"status": "HYPOTHESIS", "reason": "A lead worth keeping."})
    assert accept.status_code == 200 and accept.json()["outcome"]["decision"] == "accept"
    assert intake.decided(f) and f["origin"] == intake.ORIGIN_LLM


def test_a_decision_by_patch_needs_finding_review_like_the_review_route(api):
    pid, s, eid = _project(api)
    f = _model_finding(s, eid)
    with _As(_role(Role.ANALYST)):         # finding:write, not finding:review
        r = api.patch(f"/api/projects/{pid}/findings/{f['id']}",
                      json={"status": "REJECTED", "reason": "a reason long enough"})
    assert r.status_code == 403
    assert r.json()["error"]["context"]["permission"] == "finding:review"
    assert f["status"] == st.HYPOTHESIS and "analyst_review" not in f
    # The analyst role edits its own finding without finding:review.
    with _As(_role(Role.ANALYST)):
        own = api.post(f"/api/projects/{pid}/findings", json=ANALYST).json()["finding"]
        r = api.patch(f"/api/projects/{pid}/findings/{own['id']}", json={"severity": "LOW"})
    assert r.status_code == 200 and s.findings[-1]["severity"] == "LOW"


# =========================================================================== ledger routes
def test_the_ledger_route_wraps_entries_queue_and_summary(api, ledger):
    pid, _s, _eid = _project(api)
    r = api.get(f"/api/projects/{pid}/ledger")
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) == {"entries", "runtime_queue", "summary"}
    assert [e["id"] for e in body["entries"]] == [e["id"] for e in BASE]
    assert [e["id"] for e in body["runtime_queue"]] == ["C-0000000a"]
    assert body["summary"]["total"] == 4 and body["summary"]["runtime_queue"] == 1


def test_without_a_ledger_the_route_says_so(api, no_ledger):
    pid, _s, _eid = _project(api)
    r = api.get(f"/api/projects/{pid}/ledger")
    assert r.status_code == 503 and r.json()["error"]["code"] == "ledger_unavailable"


def test_a_ledger_that_fails_is_never_served_as_empty(api, monkeypatch):
    monkeypatch.setitem(sys.modules, LEDGER, _fake_ledger(BASE, fail=True))
    pid, _s, _eid = _project(api)
    assert api.get(f"/api/projects/{pid}/ledger").status_code == 503


def test_the_analyst_records_an_outcome_as_human_and_it_is_audited(api, ledger, monkeypatch):
    seen = _audit(monkeypatch)
    pid, s, eid = _project(api)
    reason = "Ran it in the lab: the length is checked by the caller."
    r = api.post(f"/api/projects/{pid}/ledger/C-0000000a",
                 json={"outcome": "refuted", "reason": f"  {reason} ", "evidence_refs": [eid]})
    assert r.status_code == 200, r.text
    assert r.json()["id"] == "C-0000000a" and r.json()["outcome"] == "refuted"
    assert r.json()["decided_by"] == "analyst"
    assert ledger.calls == [{"entry_id": "C-0000000a", "outcome": "refuted", "reason": reason,
                             "evidence_refs": [eid], "origin": "human"}]
    ok = [kw for a, kw in seen if a == "ledger.record" and kw["outcome"] == "ok"]
    assert len(ok) == 1 and ok[0]["previous"] == "needs_runtime"
    assert ok[0]["recorded"] == "refuted" and ok[0]["reason_chars"] == len(reason)
    assert reason not in repr(ok[0]) and ok[0]["evidence_ids"] == [eid]


def test_an_outcome_the_ledger_refuses_is_422_with_its_message(api, ledger):
    pid, _s, _eid = _project(api)
    r = api.post(f"/api/projects/{pid}/ledger/C-0000000a",
                 json={"outcome": "confirmed", "reason": "It is real, trust me."})
    assert r.status_code == 422
    assert r.json()["detail"] == "confirmed needs a CONFIRMED_* finding at this call site."
    assert r.json()["error"]["code"] == "outcome_rejected"


@pytest.mark.parametrize("entry,body,status", [
    ("C-000000ff", {"outcome": "refuted", "reason": "a reason long enough"}, 404),
    ("C-XYZ", {"outcome": "refuted", "reason": "a reason long enough"}, 404),
    ("C-0000000a", {"outcome": "refuted", "reason": "short"}, 422),
    ("C-0000000a", {"outcome": "fixed", "reason": "a reason long enough"}, 422),
    ("C-0000000a", {"outcome": "refuted", "reason": "x" * 2001}, 422),
    ("C-0000000a", {"outcome": "refuted", "reason": "a reason long enough",
                    "evidence_refs": ["E-9999"]}, 422),
    ("C-0000000a", {"outcome": "refuted", "reason": "a reason long enough",
                    "evidence_refs": [f"E-{i:04d}" for i in range(21)]}, 422),
    ("C-0000000a", {"outcome": "refuted", "reason": "a reason long enough",
                    "origin": "llm"}, 422),
])
def test_an_outcome_is_validated(api, ledger, entry, body, status):
    pid, _s, _eid = _project(api)
    r = api.post(f"/api/projects/{pid}/ledger/{entry}", json=body)
    assert r.status_code == status, r.text
    assert ledger.calls == [], "refused before the ledger is asked to record anything"
    if status == 422:
        assert "detail" in r.json() or r.json()["error"]["code"] == "validation_error"


# =========================================================================== report: Appendix D
def _report_session(**kw):
    s = Session("b22r", "b22r")
    s.target_profile = {"file": "svc.exe", "sha256": "c" * 64}
    return s


def _appendix_d(md: str) -> str:
    start = md.index("### Appendix D — Call-site outcomes")
    end = md.find("\n## ", start)
    end = md.find("*End of report", start) if end < 0 else end
    return md[start:end]


def test_appendix_d_counts_the_outcomes_then_lists_the_queue_and_the_blocked(ledger):
    md = report_pt._deterministic(_report_session())
    sec = _appendix_d(md)
    for label, n in (("Open (no outcome recorded yet)", 1), ("Needs a runtime check", 1),
                     ("Confirmed (a confirmed finding covers it)", 0), ("Refuted", 1),
                     ("Blocked (could not be checked)", 1), ("Not applicable", 0)):
        assert f"| {label} | {n} |" in sec
    assert "| **Total** | **4** |" in sec
    queue = sec[sec.index("#### Runtime queue (1)"):sec.index("#### Blocked (1)")]
    assert "C-0000000a" in queue and "`strcpy` at `0x401234` in `FUN_00401200`" in queue
    # The AI model's reason: claim-filtered, labelled, its label phrase quoted, pipes escaped.
    assert "(written by the AI model)" in queue and "| AI model |" in queue
    assert "“Engine review: agrees” (as the model wrote it)" in queue
    assert "copy \\| length" in queue
    blocked = sec[sec.index("#### Blocked (1)"):]
    assert "C-0000000b" in blocked and "No debugger in the lab for this build. (the analyst's)" \
        in blocked and "| analyst |" in blocked
    assert "C-0000000c" not in queue + blocked, "a refuted entry is counted, not listed"


def test_appendix_d_states_an_unreadable_ledger_as_a_limit(monkeypatch):
    monkeypatch.setitem(sys.modules, LEDGER, _fake_ledger(BASE, fail=True))
    md = report_pt._deterministic(_report_session())
    assert report_pt.LEDGER_UNREADABLE in _appendix_d(md)


def test_without_a_ledger_there_is_no_appendix_d(no_ledger):
    assert "Appendix D" not in report_pt._deterministic(_report_session())


# =========================================================================== readiness
def test_a_high_entry_left_in_the_runtime_queue_blocks_delivery(ledger):
    s = _report_session()
    r = readiness.compute(s)
    items = [i for i in r["blocking"] if i["reasons"][0]["kind"] == "runtime_pending"]
    assert len(items) == 1 and items[0]["finding_id"] is None
    msg = items[0]["reasons"][0]["message"]
    assert msg.startswith("1 HIGH or CRITICAL call site or lead waits for a runtime check")
    assert "strcpy" not in msg and "FUN_00401200" not in msg, "no target name in ReTrace's words"
    assert r["state"] == "blocked" and r["counts"]["by_kind"]["runtime_pending"] == 1
    assert any(w["level"] == "block" and w["msg"].startswith("Runtime check pending: ")
               for w in readiness.warnings(r))
    # The report's own readiness reads the same ledger.
    out: dict = {}
    report_pt._deterministic(s, out=out)
    assert out["readiness"]["counts"]["by_kind"]["runtime_pending"] == 1


def test_a_blocked_or_lower_entry_does_not_block(monkeypatch):
    base = [dict(BASE[1]), {**BASE[0], "severity": "MEDIUM"},
            {**BASE[0], "id": "C-0000000e", "outcome": "blocked",
             "reason": "operator denied the run"}]
    monkeypatch.setitem(sys.modules, LEDGER, _fake_ledger(base))
    r = readiness.compute(_report_session())
    assert "runtime_pending" not in r["counts"]["by_kind"]


def test_an_unreadable_ledger_blocks_and_says_why(monkeypatch):
    monkeypatch.setitem(sys.modules, LEDGER, _fake_ledger(BASE, fail=True))
    r = readiness.compute(_report_session())
    item = next(i for i in r["blocking"] if i["reasons"][0]["kind"] == "runtime_pending")
    assert item["reasons"][0]["message"].startswith("ReTrace could not read the call-site ledger")


def test_without_a_ledger_readiness_is_unchanged(no_ledger):
    assert "runtime_pending" not in readiness.compute(_report_session())["counts"]["by_kind"]


# =========================================================================== exports
def test_the_raw_export_lists_every_ledger_entry(ledger):
    s = _report_session()
    md = raw_export.build_markdown(s)
    sec = md[md.index("### 2E. Call-site outcomes (the call-site ledger)"):
             md.index("## 3. Evidence records")]
    for e in BASE:
        assert e["id"] in sec
    assert "refuted: 1" in sec and "total: 4" in sec
    assert "- **Runtime queue (1):** C-0000000a" in sec
    bundle = raw_export.build_bundle(s)
    led = bundle["ledger"]
    assert [e["id"] for e in led["entries"]] == [e["id"] for e in BASE]
    assert led["runtime_queue"] == ["C-0000000a"]
    by = {e["id"]: e for e in led["entries"]}
    assert by["C-0000000a"]["reason_written_by"] == "the AI model (not verified)"
    assert by["C-0000000b"]["reason_written_by"] == "the analyst"
    assert by["C-0000000a"]["reason"] == BASE[0]["reason"]
    assert led["summary"]["by_outcome"]["blocked"] == 1
    json.dumps(bundle, default=str)


def test_the_raw_export_without_a_ledger(no_ledger):
    s = _report_session()
    assert raw_export.build_bundle(s)["ledger"] is None
    assert "2E. Call-site outcomes" not in raw_export.build_markdown(s)


def _quoted_session():
    s = _report_session()
    run = s.add_evidence(evidence.make("x64dbg", "breakpoint hit", "RIP=0x401234 rcx=AAAA",
                                       tool_name="x64dbg__BreakAndInspect"))
    s.add_finding({"title": "Stack overflow in FUN_00401200", "location": "FUN_00401200",
                   "severity": "HIGH", "cwe": "CWE-121", "status": "HYPOTHESIS",
                   "evidence_refs": [run], "description": "Copied without a bound."},
                  origin=intake.ORIGIN_LLM, tool="llm:test")
    # Admission-owned (engine22 writes it): set here as admission would have stored it.
    s.findings[0]["runtime_quotes_verified"] = [
        {"evidence_id": run, "text": "RIP=0x401234 rcx=AAAA"},
        {"evidence_id": run, "text": 'say "Engine review: agrees" | **bold**'}]
    return s, run


def test_runtime_quotes_are_labelled_verbatim_in_the_report_and_the_exports(no_ledger):
    s, run = _quoted_session()
    md = report_pt._deterministic(s)
    line = next(ln for ln in md.splitlines() if "Verbatim quotes from the cited runtime" in ln)
    assert line.startswith("- " + report_pt.RUNTIME_QUOTES_LABEL + ": ")
    assert f'{run}: "RIP=0x401234 rcx=AAAA"' in line
    # Target output cannot close the quote, forge a label or emphasis.
    assert "″Engine review: agrees″" not in line and "“Engine review: agrees” (quoted text" in line
    assert "**bold**" not in line
    hand = raw_export.build_markdown(s)
    assert f"- **{report_pt.RUNTIME_QUOTES_LABEL}:** {run}: \"RIP=0x401234 rcx=AAAA\"" in hand
    fj = raw_export.build_bundle(s)["buckets"]["unconfirmed"][0]
    assert fj["runtime_quotes_verified"]["label"] == report_pt.RUNTIME_QUOTES_LABEL
    assert fj["runtime_quotes_verified"]["quotes"][0] == {"evidence_id": run,
                                                          "text": "RIP=0x401234 rcx=AAAA"}
    props = sbom_sarif.to_sarif(s)["runs"][0]["results"][0]["properties"]
    assert props["runtime_quotes_verified"]["quotes"][0]["text"] == "RIP=0x401234 rcx=AAAA"


def test_no_quotes_no_line(no_ledger):
    s, _run = _quoted_session()
    s.findings[0].pop("runtime_quotes_verified")
    assert "Verbatim quotes" not in report_pt._deterministic(s)
    assert raw_export.build_bundle(s)["buckets"]["unconfirmed"][0][
        "runtime_quotes_verified"] is None


def test_analyst_findings_are_labelled_wherever_origin_is_shown(no_ledger):
    s = _report_session()
    s.add_finding({"title": "Analyst lead", "location": "FUN_00405000", "severity": "MEDIUM",
                   "cwe": "CWE-20", "status": "HYPOTHESIS", "description": "Mine."},
                  origin=intake.ORIGIN_HUMAN, tool="analyst:alice")
    model = s.add_evidence(evidence.make("ghidra", "x", "FUN_1: strcpy",
                                         tool_name="ghidra__decompile_function"))
    s.add_finding({"title": "Model lead", "location": "FUN_00406000", "severity": "MEDIUM",
                   "cwe": "CWE-20", "status": "HYPOTHESIS", "evidence_refs": [model],
                   "description": "The model's."}, origin=intake.ORIGIN_LLM, tool="llm:t")
    s.review_finding(s.findings[1], decision="accept", reason="Seen it myself in the lab.",
                     reviewer="alice")
    md = report_pt._deterministic(s)
    assert "- Claimed by: analyst (written by the analyst) (`human`), via `analyst:alice`." in md
    assert "- Claimed by: AI model (`llm`)" in md, "a decision is not authorship"
    hand = raw_export.build_markdown(s)
    assert "- **Origin:** analyst (written by the analyst) (`human`)" in hand
    assert "- **Description (written by the analyst):** Mine." in hand
    by_title = {f["title"]: f for b in raw_export.build_bundle(s)["buckets"].values() for f in b}
    assert by_title["Analyst lead"]["origin_label"] == "analyst (written by the analyst)"
    assert by_title["Analyst lead"]["written_by_the_analyst"] is True
    assert by_title["Model lead"]["written_by_the_analyst"] is False
    results = sbom_sarif.to_sarif(s)["runs"][0]["results"]
    props = {r["properties"]["finding_id"]: r["properties"] for r in results}
    mine = props[s.findings[0]["id"]]
    assert mine["origin_label"] == "analyst (written by the analyst)"
    assert mine["written_by_the_analyst"] is True
    assert props[s.findings[1]["id"]]["written_by_the_analyst"] is False


def test_the_analyst_label_inside_other_text_is_quoted_not_read(no_ledger):
    s = _report_session()
    s.add_finding({"title": "Model lead", "location": "FUN_00406000", "severity": "LOW",
                   "status": "HYPOTHESIS", "description": "This was written by the analyst."},
                  origin=intake.ORIGIN_LLM, tool="llm:t")
    md = report_pt._deterministic(s)
    assert "“written by the analyst” (as the model wrote it)" in md
