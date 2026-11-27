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


def test_secrets_in_tool_output_are_redacted(api, pid):
    secret = "sk-ant-api03-" + "A" * 80
    eid = _evidence(api, pid, output=f"Password={secret}\nnext line").json()["evidence_id"]
    ev = api.get(f"/api/projects/{pid}/evidence").json()["evidence"]
    rec = next(e for e in ev if e["id"] == eid)
    assert secret not in rec["raw_excerpt"]


def test_an_external_confirmation_without_runtime_evidence_is_capped(api, pid):
    """The model says CONFIRMED/CRITICAL on an import alone; admission must not believe it."""
    r = api.post(f"/api/projects/{pid}/findings", json={"agent": "static-analyst", "finding": {
        "title": "DLL search-order hijacking", "severity": "CRITICAL", "status": "CONFIRMED",
        "cwe": "CWE-427", "location": "target.exe+0x14878",
        "plain": "The program loads libraries from a folder users can write to.",
        "description": "LoadLibraryA is imported.",
    }})
    assert r.status_code == 200, r.text
    f = r.json()["finding"]
    assert f["origin"] == "llm"
    assert f["produced_by_tool"] == "external:static-analyst"
    assert str(f["status"]).lower() not in ("confirmed", "confirmed_dynamic", "confirmed-dynamic")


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
    from fastapi.testclient import TestClient
    monkey_token = api.headers.pop("X-Reforge-Token")
    try:
        prior = config.AUTH_TRUST_LOCALHOST
        config.AUTH_TRUST_LOCALHOST = False
        r = api.post(f"/api/projects/{pid}/findings", json={"finding": {"title": "t"}})
        assert r.status_code in (401, 403)
    finally:
        config.AUTH_TRUST_LOCALHOST = prior
        api.headers["X-Reforge-Token"] = monkey_token
