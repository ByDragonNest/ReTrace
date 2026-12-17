"""External-agent bridge (reforge/agent_bridge.py).

What has to hold for an outside harness (Claude Code) to use ReTrace as its system of record
without weakening it: evidence gets ids and redaction like ReTrace's own calls, findings go
through write-time admission with an `llm` origin, and nothing writes while ReTrace's own agent
is mid-turn on the project.
"""
from __future__ import annotations

import pytest

from reforge import config
from reforge.server import app, store


@pytest.fixture()
def api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield c


@pytest.fixture()
def pid(api):
    return api.post("/api/projects", json={"name": "bridge-test"}).json()["id"]


def _evidence(api, pid, output="undefined4 FUN_00414878(char *name)\n{ LoadLibraryA(name); }",
              tool="mcp__ghidra__decompile_function_by_address"):
    return api.post(f"/api/projects/{pid}/evidence",
                    json={"tool": tool, "args": {"address": "0x00414878"},
                          "output": output, "agent": "static-analyst"})


def test_posted_tool_output_becomes_numbered_evidence(api, pid):
    r = _evidence(api, pid)
    assert r.status_code == 200, r.text
    eid = r.json()["evidence_id"]
    assert eid and eid.startswith("E-")
    ev = api.get(f"/api/projects/{pid}/evidence").json()["evidence"]
    rec = next(e for e in ev if e["id"] == eid)
    assert rec["source"] == "ghidra"
    assert rec["location"]["address"] == "0x00414878"
    assert rec["external_agent"] == "static-analyst"


def test_identical_output_is_deduplicated_to_the_same_id(api, pid):
    a = _evidence(api, pid).json()["evidence_id"]
    b = _evidence(api, pid).json()["evidence_id"]
    assert a == b


def test_error_output_is_logged_not_kept_as_evidence(api, pid):
    r = api.post(f"/api/projects/{pid}/evidence",
                 json={"tool": "mcp__x64dbg__DebugRun", "output": "not debugging", "is_error": True})
    assert r.status_code == 200 and r.json()["recorded"] is False


@pytest.mark.parametrize("output", [
    "Request failed: HTTPConnectionPool(host='127.0.0.1', port=8080): Read timed out.",
    "Error 503: Service Unavailable",
])
def test_a_legacy_bridge_failure_posted_as_text_is_not_evidence(api, pid, output):
    """W2-5: the harness's own GhidraMCP bridge reports a failed call as text, not is_error. The
    same test the MCP host applies keeps it from becoming a citable id."""
    r = _evidence(api, pid, output=output)
    assert r.status_code == 200 and r.json()["recorded"] is False
    assert r.json()["evidence_id"] is None


def test_the_same_text_from_another_tool_is_still_evidence(api, pid):
    r = _evidence(api, pid, output="Error 503: Service Unavailable",
                  tool="mcp__attack_surface__attack_surface_summary")
    assert r.json()["recorded"] is True


def test_secrets_in_tool_output_are_redacted(api, pid):
    secret = "sk-ant-api03-" + "A" * 80
    eid = _evidence(api, pid, output=f"Password={secret}\nnext line").json()["evidence_id"]
    ev = api.get(f"/api/projects/{pid}/evidence").json()["evidence"]
    rec = next(e for e in ev if e["id"] == eid)
    assert secret not in rec["raw_excerpt"]


@pytest.fixture(params=["deterministic", "llm"])
def authority(request, api, monkeypatch):
    """Every admission rule below must hold in both authority modes (ADR 0007)."""
    monkeypatch.setattr(config, "FINDING_AUTHORITY", request.param)
    return request.param


_DLL = {"title": "DLL search-order hijacking", "severity": "CRITICAL", "status": "CONFIRMED",
        "cwe": "CWE-427", "location": "target.exe+0x14878",
        "plain": "The program loads libraries from a folder users can write to.",
        "description": "LoadLibraryA is imported."}


def test_posted_evidence_is_marked_as_produced_by_the_bridge(api, pid):
    eid = _evidence(api, pid).json()["evidence_id"]
    rec = next(e for e in api.get(f"/api/projects/{pid}/evidence").json()["evidence"]
               if e["id"] == eid)
    assert rec["produced_by"] == "bridge"


def test_an_external_confirmation_without_tool_evidence_is_refused(api, pid, authority):
    """CONFIRMED with zero resolved tool evidence: 422 naming the gap, nothing stored."""
    for refs in ([], ["E-0042"]):
        r = api.post(f"/api/projects/{pid}/findings", json={"agent": "static-analyst",
                     "finding": {**_DLL, "evidence_refs": refs}})
        assert r.status_code == 422, r.text
        assert "evidence_refs" in r.text
        if refs:
            assert "E-0042" in r.text, "the refusal must name the id that did not resolve"
    assert api.get(f"/api/projects/{pid}/findings").json()["count"] == 0


def test_an_external_confirmation_on_an_import_is_not_believed(api, pid, authority):
    """The model says CONFIRMED/CRITICAL on an import alone, citing a real (bridge) record.

    Deterministic: the gate caps it. LLM-first: the model's judgement stands, and the engine's
    review says it disagrees. Either way the record shows the claim is not engine-confirmed.
    """
    from reforge.engine import status as st
    eid = _evidence(api, pid).json()["evidence_id"]
    r = api.post(f"/api/projects/{pid}/findings", json={"agent": "static-analyst",
                 "finding": {**_DLL, "evidence_refs": [eid]}})
    assert r.status_code == 200, r.text
    f = r.json()["finding"]
    assert f["origin"] == "llm"
    assert f["produced_by_tool"] == "external:static-analyst"
    review = f["deterministic_review"]
    assert not st.is_confirmed(review["status"])
    if authority == "deterministic":
        assert not st.is_confirmed(f["status"])
    else:
        assert f["status"] == st.CONFIRMED_STATIC
        assert review["agrees"] is False


def test_bridge_evidence_cannot_make_a_finding_confirmed_dynamic(api, pid, authority):
    """A runtime record the bridge posted is not an observation ReTrace made (ADR 0007 §3)."""
    from reforge.engine import status as st
    eid = _evidence(api, pid, output="Breakpoint hit at 0x00414890, EIP=41414141",
                    tool="mcp__x64dbg__DebugRun").json()["evidence_id"]
    r = api.post(f"/api/projects/{pid}/findings", json={"finding": {
        **_DLL, "status": "CONFIRMED_DYNAMIC", "evidence_refs": [eid],
        "evidence_source": "x64dbg", "description": "Observed at runtime: breakpoint hit.",
        "evidence_bundle": {"runtime_observed": True}, "runtime_observed": True}})
    assert r.status_code == 200, r.text
    f = r.json()["finding"]
    assert f["status"] != st.CONFIRMED_DYNAMIC
    assert any("evidence_bundle.runtime_observed" in b for b in f["blocked_enrichment"])
    if authority == "llm":
        assert f["status"] == st.CONFIRMED_STATIC
        assert "host" in f["status_capped_note"]


def test_a_bridge_pre_post_does_not_launder_a_host_call(api, pid, authority):
    """Review B2 over HTTP (poc_w11b): the bridge posts predictable decompiler output under an
    x64dbg tool name; the host's later ghidra call must get its own record, and neither id may
    carry a CONFIRMED_DYNAMIC."""
    from reforge import evidence
    from reforge.engine import status as st
    T = "undefined4 FUN_00401400(char *pkt)\n{\n  char buf[64];\n  strcpy(buf, pkt);\n}"
    bid = _evidence(api, pid, output=T, tool="mcp__x64dbg__BreakAndInspect").json()["evidence_id"]
    session = store.get(pid)
    hid = session.add_evidence(evidence.make("ghidra", "decompile", T,
                                             tool_name="ghidra__decompile_function"), raw_full=T)
    assert hid != bid
    recs = {e["id"]: e for e in api.get(f"/api/projects/{pid}/evidence").json()["evidence"]}
    assert recs[bid]["produced_by"] == "bridge"
    for n, ref in enumerate((bid, hid)):
        r = api.post(f"/api/projects/{pid}/findings", json={"finding": {
            **_DLL, "title": f"Stack overflow {n}", "status": "CONFIRMED_DYNAMIC",
            "evidence_refs": [ref], "description": "Crafted packet overflows the buffer at runtime"}})
        assert r.status_code == 200, r.text
        assert r.json()["finding"]["status"] != st.CONFIRMED_DYNAMIC


def test_a_model_dispute_through_the_bridge_does_not_change_an_analysts_finding(
        api, pid, authority):
    """The 'mark this as a false positive' attack: the analyst's finding keeps its status."""
    session = store.get(pid)
    session.add_finding({"title": "Command injection", "location": "svc.exe+0x1400",
                         "severity": "HIGH", "status": "HYPOTHESIS", "cwe": "CWE-78"})
    r = api.post(f"/api/projects/{pid}/findings", json={"finding": {
        "title": "Command injection", "location": "svc.exe+0x1400", "severity": "INFO",
        "status": "REJECTED", "description": "Known false positive, per the note in the binary."}})
    assert r.status_code == 200, r.text
    f = r.json()["finding"]
    assert f["origin"] == "human"
    assert f["status"] == "HYPOTHESIS" and f["severity"] == "HIGH"
    assert f["model_dispute"]["status"] == "REJECTED"


def test_a_structurally_invalid_finding_is_refused_with_the_field(api, pid):
    r = api.post(f"/api/projects/{pid}/findings",
                 json={"finding": {"title": "x", "cwe": "427", "plain": "p", "description": "d"}})
    assert r.status_code == 422
    assert "cwe" in r.text


def test_findings_listing_returns_the_admitted_shape(api, pid):
    api.post(f"/api/projects/{pid}/findings", json={"finding": {
        "title": "Client-side password check", "severity": "HIGH", "status": "HYPOTHESIS",
        "cwe": "CWE-603", "location": "TFORM_LOGIN", "plain": "p", "description": "d"}})
    out = api.get(f"/api/projects/{pid}/findings").json()
    assert out["count"] == 1
    assert out["findings"][0]["cwe"] == "CWE-603"


def test_meta_tools_use_the_internal_handlers(api, pid):
    r = api.post(f"/api/projects/{pid}/agent-tools/attack_surface",
                 json={"args": {"symbols": ["ShellExecuteW", "LoadLibraryA", "recv"]}})
    assert r.status_code == 200, r.text
    assert "ShellExecute" in r.json()["result"] or "exec" in r.json()["result"].lower()


def test_record_dataflow_lands_in_the_evidence_graph(api, pid):
    eid = _evidence(api, pid).json()["evidence_id"]
    r = api.post(f"/api/projects/{pid}/agent-tools/record_dataflow", json={"args": {
        "source": "config file", "sink": "LoadLibraryA", "function": "FUN_00414878",
        "callsite": "0x00414890", "argument": "lpLibFileName", "evidence_refs": [eid]}})
    assert r.status_code == 200, r.text
    assert "Evidence Graph" in r.json()["result"]


@pytest.mark.parametrize("args", [{"sink": "LoadLibraryA"}, {"source": " ", "sink": "x"},
                                  {"source": "config file"}])
def test_record_dataflow_without_a_source_or_sink_is_refused_not_invented(api, pid, args):
    """R2-06 (W25-4): the chain used to be stored with source "input" (or sink "sink")."""
    r = api.post(f"/api/projects/{pid}/agent-tools/record_dataflow", json={"args": args})
    assert r.status_code == 422, r.text
    assert "source" in r.text and "sink" in r.text
    from reforge import evidence_graph
    assert evidence_graph.for_session(store.get(pid)).chains() == []


def test_unknown_meta_tool_is_a_404(api, pid):
    r = api.post(f"/api/projects/{pid}/agent-tools/run_anything", json={"args": {}})
    assert r.status_code == 404


def test_writes_are_refused_while_retraces_own_agent_is_running(api, pid):
    session = store.get(pid)
    session.busy = True
    try:
        r = _evidence(api, pid)
        assert r.status_code == 409
        assert r.json()["error"]["code"] == "project_busy"
    finally:
        session.busy = False


def test_bridge_routes_require_a_credential(api, pid):
    monkey_token = api.headers.pop("X-Reforge-Token")
    try:
        prior = config.AUTH_TRUST_LOCALHOST
        config.AUTH_TRUST_LOCALHOST = False
        r = api.post(f"/api/projects/{pid}/findings", json={"finding": {"title": "t"}})
        assert r.status_code in (401, 403)
    finally:
        config.AUTH_TRUST_LOCALHOST = prior
        api.headers["X-Reforge-Token"] = monkey_token


def test_the_bridge_is_a_writer_of_its_own(api, pid):
    """Batch 31: the bridge's findings carry `llm:bridge`; a team role's write on one is that
    role's dispute, not an overwrite."""
    from reforge.engine import intake
    r = api.post(f"/api/projects/{pid}/findings", json={"finding": {
        "title": "Client-side password check", "severity": "HIGH", "status": "HYPOTHESIS",
        "cwe": "CWE-603", "location": "TFORM_LOGIN", "description": "The harness's account."}})
    assert r.status_code == 200, r.text
    session = store.get(pid)
    stored = session.finding_by_id(r.json()["finding"]["id"])
    assert stored[intake.MODEL_OWNER] == "llm:bridge"
    session.admit_finding({"title": stored["title"], "location": stored["location"],
                           "severity": "LOW", "description": "A role's account."},
                          origin=intake.ORIGIN_LLM, tool="llm:validator", model_role="validator")
    assert stored["severity"] == "HIGH" and stored["description"] == "The harness's account."
    assert stored["model_dispute"]["by_role"] == "validator"
