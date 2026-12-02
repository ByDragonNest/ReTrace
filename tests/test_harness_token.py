"""The harness token and the end of loopback-as-analyst (owner decision Q1, R1-16 / R1-51).

On the workstation profile any loopback process counted as the analyst: an external harness
(Claude Code) could POST /api/settings, grant approvals, and read project data past
retrace_mcp's egress declaration by calling the API directly. Now:

* loopback trust without the analyst's credential is the local operator WITHOUT
  `settings:write` and `approval:grant` (403 `session_required`); a signed-in browser (one-time
  link, or the access token) has them;
* `GET /` no longer hands the session cookie to whoever fetches it from loopback;
* the harness token is its own principal (subject `harness`) with four permissions, and every
  answer it gets passes a server-side egress gate that records it in the ledger.
"""
from __future__ import annotations

import importlib.util
import json
import os
import stat
import sys
import time
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from reforge import auth, config, harness, model_gateway as mg            # noqa: E402
from reforge.identity import (HARNESS, HARNESS_PERMISSIONS, LOCAL_OPERATOR,  # noqa: E402
                              LOOPBACK_OPERATOR, ROLE_PERMISSIONS, SESSION_ONLY, Permission,
                              Role)

SECRET = "sk-a" "nt-api03-HARNESSGATE0123456789abcdef"
LOOPBACK_CLIENT = ("127.0.0.1", 50123)


# --------------------------------------------------------------------------- the door (pure)
def _admit(tok="", *, host="127.0.0.1", required=True, trust=True, harness_token="h" * 40):
    return auth.admitted_by("/api/projects", "GET", host, token_provided=tok,
                            token_expected="a" * 40, auth_required=required,
                            trust_localhost=trust, harness_token=harness_token)


def test_the_harness_token_is_recognised_before_anything_that_would_grant_more():
    assert _admit("h" * 40) == auth.HARNESS
    assert _admit("h" * 40, required=False) == auth.HARNESS      # auth off: still the harness
    assert _admit("h" * 40, host="203.0.113.9", trust=False) == auth.HARNESS


def test_the_analyst_token_loopback_trust_and_refusal_are_told_apart():
    assert _admit("a" * 40) == auth.TOKEN
    assert _admit("") == auth.LOOPBACK_TRUST
    assert _admit("wrong") == auth.LOOPBACK_TRUST                # a stale cookie on loopback
    assert _admit("", host="203.0.113.9") == ""
    assert _admit("", trust=False) == ""
    assert _admit("", harness_token="") == auth.LOOPBACK_TRUST    # no harness token configured
    assert _admit("", harness_token="", host="203.0.113.9") == ""


def test_a_one_time_sign_in_code_works_once_and_only_with_its_key():
    used: dict = {}
    code = auth.mint_login_code("k" * 40)
    assert "k" * 10 not in code
    assert auth.check_login_code(code, "k" * 40, used) is True
    assert auth.check_login_code(code, "k" * 40, used) is False, "replayed"
    other = auth.mint_login_code("k" * 40)
    assert auth.check_login_code(other, "x" * 40, {}) is False, "wrong key"
    exp, nonce, mac = other.split(".")
    assert auth.check_login_code(f"{exp}.{nonce}.{'0' * len(mac)}", "k" * 40, {}) is False
    assert auth.check_login_code(f"{int(exp) + 3600}.{nonce}.{mac}", "k" * 40, {}) is False
    old = auth.mint_login_code("k" * 40, now=time.time() - auth.LOGIN_TTL_S - 5)
    assert auth.check_login_code(old, "k" * 40, {}) is False, "expired"
    for junk in ("", "a.b", "x" * 500, "1.2.3"):
        assert auth.check_login_code(junk, "k" * 40, {}) is False


# --------------------------------------------------------------------------- principals
def test_loopback_trust_is_the_operator_without_settings_and_approvals():
    admin = ROLE_PERMISSIONS[Role.ADMINISTRATOR]
    assert SESSION_ONLY == {Permission.SETTINGS_WRITE, Permission.APPROVAL_GRANT}
    assert LOOPBACK_OPERATOR.global_permissions() == admin - SESSION_ONLY
    assert LOOPBACK_OPERATOR.subject == LOCAL_OPERATOR.subject       # still owns its projects
    for perm in SESSION_ONLY:
        assert not LOOPBACK_OPERATOR.can(perm, "anyproject")
        assert LOOPBACK_OPERATOR.needs_session(perm)
        assert LOCAL_OPERATOR.can(perm)


def test_the_harness_holds_exactly_its_four_permissions():
    assert HARNESS.global_permissions() == HARNESS_PERMISSIONS == {
        Permission.PROJECT_READ, Permission.FINDING_WRITE, Permission.EGRESS_DECLARE,
        Permission.EVIDENCE_RECORD}
    assert not HARNESS.roles and HARNESS.is_harness() and not LOCAL_OPERATOR.is_harness()
    assert HARNESS.describe()["subject"] == "harness"
    assert HARNESS.describe()["acts_for"] == LOCAL_OPERATOR.subject
    for perm in (Permission.SETTINGS_WRITE, Permission.SETTINGS_READ, Permission.APPROVAL_GRANT,
                 Permission.ANALYSIS_RUN, Permission.RAW_EXPORT, Permission.REPORT_EXPORT,
                 Permission.ARTIFACT_UPLOAD, Permission.PROJECT_WRITE, Permission.AUDIT_READ):
        assert not HARNESS.can(perm)
        assert not HARNESS.needs_session(perm), "signing in must not be offered to the harness"


def test_evidence_record_changes_nothing_for_any_role():
    """The bridge routes moved from analysis:run to evidence:record: every role that held the
    one holds the other, so no analyst lost or gained a route."""
    for role, perms in ROLE_PERMISSIONS.items():
        assert (Permission.ANALYSIS_RUN in perms) == (Permission.EVIDENCE_RECORD in perms), role


# --------------------------------------------------------------------------- the token file
@pytest.fixture()
def state(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.delenv(harness.TOKEN_ENV, raising=False)
    harness._cache.update(key=None, token="")
    mg._SUMMARY_CACHE.clear()
    yield tmp_path
    harness._cache.update(key=None, token="")


def test_the_token_is_minted_once_private_and_rotated(state):
    assert harness.current() == ""
    assert harness.ensure() is True
    path = state / harness.TOKEN_FILENAME
    first = harness.current()
    assert len(first) >= 32 and path.read_text().strip() == first
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert harness.ensure() is True and harness.current() == first     # not re-minted
    harness.rotate()
    assert harness.current() not in ("", first)
    assert not [p for p in state.iterdir() if p.name.endswith(".tmp")]


@pytest.mark.skipif(os.name != "posix", reason="POSIX modes and links")
def test_a_link_or_a_readable_file_is_not_trusted_blindly(state, tmp_path_factory):
    elsewhere = tmp_path_factory.mktemp("elsewhere") / "t"
    elsewhere.write_text("z" * 40)
    (state / harness.TOKEN_FILENAME).symlink_to(elsewhere)
    assert harness.current() == ""
    assert harness.ensure() is False, "a planted link must not be written through"
    (state / harness.TOKEN_FILENAME).unlink()
    loose = state / harness.TOKEN_FILENAME
    loose.write_text("y" * 40)
    loose.chmod(0o644)
    assert harness.current() == "y" * 40
    assert stat.S_IMODE(loose.stat().st_mode) == 0o600


def test_a_short_or_empty_token_is_never_accepted(state, monkeypatch):
    (state / harness.TOKEN_FILENAME).write_text("short\n")
    os.chmod(state / harness.TOKEN_FILENAME, 0o600)
    assert harness.current() == ""
    monkeypatch.setenv(harness.TOKEN_ENV, "tiny")
    assert harness.current() == ""
    assert _admit("", harness_token=harness.current(), host="203.0.113.9") == ""


# --------------------------------------------------------------------------- over HTTP
@pytest.fixture()
def app_state(state, monkeypatch):
    from reforge import agent_bridge, server

    monkeypatch.setattr(config, "AUTH_REQUIRED", True)
    monkeypatch.setattr(config, "AUTH_TRUST_LOCALHOST", True)
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "local")
    monkeypatch.setattr(config, "OPERATING_PROFILE", "frontier")
    monkeypatch.setattr(agent_bridge, "_decl_times", {})
    monkeypatch.setattr(server, "_USED_LOGIN_CODES", {})
    return server


def _client(server, *, loopback=True, headers=None):
    from fastapi.testclient import TestClient

    return TestClient(server.app, client=LOOPBACK_CLIENT if loopback else ("203.0.113.9", 5),
                      follow_redirects=False, headers=headers or {})


@pytest.fixture()
def project(app_state):
    """A project the local operator owns, with a finding that carries a secret."""
    with _client(app_state, headers={"X-Reforge-Token": config.AUTH_TOKEN}) as c:
        pid = c.post("/api/projects", json={"name": "harness-gate"}).json()["id"]
        r = c.post(f"/api/projects/{pid}/findings", json={"finding": {
            "title": f"Hardcoded key {SECRET}", "cwe": "CWE-798", "location": "a.exe+0x10",
            "severity": "HIGH", "status": "HYPOTHESIS", "plain": "p", "description": "d"}})
        assert r.status_code == 200, r.text
    return pid


def _ledger_entries(purpose_prefix="harness-api:"):
    return [e for e in mg.ledger(500) if str(e.get("detail", {}).get("purpose", ""))
            .startswith(purpose_prefix)]


def test_loopback_without_a_session_cannot_change_settings_or_approve(app_state, project):
    with _client(app_state) as c:
        assert c.get("/api/projects").status_code == 200        # the SPA still works
        who = c.get("/api/whoami").json()
        assert who["auth_method"] == "loopback"
        assert not {"settings:write", "approval:grant"} & set(who["permissions"])
        for prefix in ("/api", "/api/v1"):
            r = c.post(f"{prefix}/settings", json={"finding_authority": "llm"})
            assert r.status_code == 403 and r.json()["error"]["code"] == "session_required"
            r = c.post(f"{prefix}/approve", json={"session_id": project, "approval_id": "A-1",
                                                  "decision": "approve"})
            assert r.status_code == 403 and r.json()["error"]["code"] == "session_required"
            assert "retrace login" in r.json()["error"]["message"]


def test_the_analyst_token_still_approves_over_loopback(app_state, project):
    with _client(app_state, headers={"X-Reforge-Token": config.AUTH_TOKEN}) as c:
        r = c.post("/api/approve", json={"session_id": project, "approval_id": "A-1",
                                         "decision": "deny"})
        assert r.status_code == 200 and r.json() == {"ok": False}


def test_loading_the_page_from_loopback_no_longer_hands_out_the_session_cookie(app_state):
    with _client(app_state) as c:
        r = c.get("/")
        assert r.status_code == 200 and "reforge_token=" not in r.headers.get("set-cookie", "")
    with _client(app_state, headers={"X-Reforge-Token": config.AUTH_TOKEN}) as c:
        assert "reforge_token=" in c.get("/").headers.get("set-cookie", "")


def test_a_sign_in_link_works_once_and_its_cookie_can_approve(app_state, project):
    code = auth.mint_login_code(config.AUTH_TOKEN)
    with _client(app_state) as c:
        r = c.get(f"/?login={code}")
        assert r.status_code == 303 and r.headers["location"] == "/"
        cookie = r.headers.get("set-cookie", "").lower()
        assert "reforge_token=" in cookie and "httponly" in cookie and "samesite=strict" in cookie
        assert c.get("/api/whoami").json()["auth_method"] == "local"
        r = c.post("/api/approve", json={"session_id": project, "approval_id": "A-1",
                                         "decision": "deny"})
        assert r.status_code == 200
    with _client(app_state) as fresh:
        again = fresh.get(f"/?login={code}")
        assert again.status_code == 200 and "reforge_token=" not in again.headers.get(
            "set-cookie", ""), "a sign-in link must work once"


def test_the_sign_in_link_is_printed_not_logged_and_never_carries_a_token(app_state, capsys,
                                                                          caplog):
    with caplog.at_level("INFO"), _client(app_state) as c:
        c.get("/api/status")
    err = capsys.readouterr().err
    assert "/?login=" in err and config.AUTH_TOKEN not in err
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert "?login=" not in logged and config.AUTH_TOKEN not in logged
    assert harness.current() and harness.current() not in logged + err
    assert str(harness.token_path()) in logged


def test_the_access_log_masks_a_sign_in_code():
    from reforge.server import _TokenQueryFilter
    import logging

    record = logging.LogRecord("uvicorn.access", 20, "", 0, '%s "GET /?login=123.abc.def HTTP"',
                               ("127.0.0.1",), None)
    _TokenQueryFilter().filter(record)
    assert "123.abc.def" not in record.getMessage()


def _as_harness(server, *, loopback=True):
    harness.ensure()
    return _client(server, loopback=loopback,
                   headers={"X-Reforge-Token": harness.current(), harness.CLIENT_HEADER: "t"})


def test_the_harness_token_is_its_own_principal(app_state, project):
    with _as_harness(app_state) as c:
        who = c.get("/api/whoami").json()
        assert who["subject"] == "harness" and who["auth_method"] == "harness_token"
        assert set(who["permissions"]) == {p.value for p in HARNESS_PERMISSIONS}
        for prefix in ("/api", "/api/v1"):
            for method, path, body in (
                    ("POST", "/settings", {"finding_authority": "llm"}),
                    ("GET", "/settings", None),
                    ("POST", "/approve", {"session_id": project, "approval_id": "A-1",
                                          "decision": "approve"}),
                    ("POST", f"/projects/{project}/target", {"path": "/bin/ls"}),
                    ("POST", f"/projects/{project}/mode", {"mode": "dynamic"}),
                    ("GET", f"/projects/{project}/raw-export", None)):
                r = c.request(method, prefix + path, json=body)
                assert r.status_code == 403, (method, path, r.text)
                assert r.json()["error"]["code"] == "forbidden", "never 'sign in' for the harness"
    from reforge import audit
    denied = [e for e in audit.read(limit=200) if e.get("action") == "authz.denied"]
    assert denied and all(e["actor"]["subject"] == "harness" for e in denied[:6])


def test_the_harness_works_the_operators_project_and_every_answer_is_ledgered(app_state,
                                                                               project):
    with _as_harness(app_state, loopback=False) as c:
        listed = c.get("/api/v1/projects").json()
        assert project in json.dumps(listed)
        found = c.get(f"/api/v1/projects/{project}/findings")
        assert found.status_code == 200
        assert SECRET not in found.text and "[REDACTED]" in found.text
        ev = c.post(f"/api/v1/projects/{project}/evidence",
                    json={"tool": "manual:icacls", "output": "BUILTIN\\Users:(F)"})
        assert ev.status_code == 200 and ev.json()["recorded"] is True
        listing = c.get(f"/api/v1/projects/{project}/evidence",
                        params={"limit": 5, "view": "summary"}).json()["evidence"]
        assert listing[0]["id"] == ev.json()["evidence_id"]
        assert set(listing[0]) == {"id", "tool_name", "summary", "location", "external_agent"}
    entries = _ledger_entries()
    purposes = [e["detail"]["purpose"] for e in entries]
    assert "harness-api:GET /api/projects/{pid}/findings" in purposes
    assert "harness-api:POST /api/projects/{pid}/evidence" in purposes
    assert all(e["actor"]["subject"] == "harness" for e in entries)
    assert all(e["detail"]["provider"] == "external_harness" for e in entries)
    findings_entry = next(e for e in entries if e["detail"]["purpose"].endswith("/findings"))
    assert findings_entry["detail"]["data_class"] == "findings"
    assert findings_entry["detail"]["redactions"] >= 1
    # The analyst still sees the record as stored.
    with _client(app_state, headers={"X-Reforge-Token": config.AUTH_TOKEN}) as c:
        assert SECRET in c.get(f"/api/projects/{project}/findings").text


def test_under_local_only_nothing_reaches_the_harness_but_writes_still_apply(app_state, project,
                                                                            monkeypatch):
    monkeypatch.setattr(config, "OPERATING_PROFILE", "local_only")
    with _as_harness(app_state) as c:
        r = c.get(f"/api/projects/{project}/findings")
        assert r.status_code == 403 and r.json()["error"]["code"] == "egress_withheld"
        assert "Hardcoded" not in r.text
        w = c.post(f"/api/projects/{project}/evidence",
                   json={"tool": "manual:icacls", "output": "C:\\app BUILTIN\\Users:(M)"})
        assert w.status_code == 200 and w.json()["applied"] is True
        assert "Do not repeat" in w.json()["withheld"]
        bad = c.post(f"/api/projects/{project}/findings", json={"finding": {
            "title": "x", "location": "y", "status": "CONFIRMED", "cwe": "CWE-1"}})
        assert bad.status_code == 422 and bad.json()["error"]["code"] == "egress_withheld"
        # The gate's own verdict is not gated: retrace_mcp must learn it was refused.
        d = c.post("/api/egress/harness", json={"tool": "retrace_findings",
                                                 "data_class": "findings", "payload_chars": 5,
                                                 "sent_chars": 5, "redactions": 0})
        assert d.status_code == 200 and d.json()["allowed"] is False
    from reforge.server import store
    assert any("BUILTIN" in json.dumps(e) for e in store.get(project).evidence)
    denied = [e for e in _ledger_entries() if e["action"] == "llm.egress_denied"]
    assert len(denied) >= 3


def test_under_hybrid_code_is_withheld_from_the_harness(app_state, project, monkeypatch):
    monkeypatch.setattr(config, "OPERATING_PROFILE", "hybrid")
    code = ("void FUN_00401000(char *param_1) {\n  char local_108[256];\n  strcpy(local_108, "
            "param_1);\n  if (iVar1 == 0) { return; }\n}\n")
    with _client(app_state, headers={"X-Reforge-Token": config.AUTH_TOKEN}) as c:
        c.post(f"/api/projects/{project}/evidence",
               json={"tool": "mcp__ghidra__decompile_function", "output": code,
                     "args": {"name": "FUN_00401000"}})
    with _as_harness(app_state) as c:
        full = c.get(f"/api/projects/{project}/evidence")
        assert full.status_code == 403 and "strcpy" not in full.text
        assert c.get(f"/api/projects/{project}/findings").status_code == 200


def test_the_event_stream_is_refused_to_the_harness(app_state, project):
    with _as_harness(app_state) as c:
        r = c.get(f"/api/stream/{project}")
        assert r.status_code == 403 and r.json()["error"]["code"] == "egress_withheld"


def test_a_harness_declaration_is_audited_not_counted_twice(app_state, project):
    from reforge import audit

    body = {"tool": "retrace_findings", "project_id": project, "data_class": "findings",
            "payload_chars": 10, "sent_chars": 10, "redactions": 0}
    with _as_harness(app_state) as c:
        assert c.post("/api/egress/harness", json=body).json()["allowed"] is True
    assert not _ledger_entries("harness:retrace_findings")
    declared = [e for e in audit.read(limit=50) if e.get("action") == "harness.declared"]
    assert declared and declared[0]["actor"]["subject"] == "harness"
    with _client(app_state, headers={"X-Reforge-Token": config.AUTH_TOKEN}) as c:
        assert c.post("/api/egress/harness", json=body).json()["allowed"] is True
    assert _ledger_entries("harness:retrace_findings"), "the analyst's declaration is egress"


def test_the_bridge_header_refuses_any_credential_but_the_harness_token(app_state):
    for headers in ({harness.CLIENT_HEADER: "retrace_mcp"},
                    {harness.CLIENT_HEADER: "retrace_mcp", "X-Reforge-Token": config.AUTH_TOKEN}):
        with _client(app_state, headers=headers) as c:
            r = c.get("/api/projects")
            assert r.status_code == 401 and r.json()["error"]["code"] == "harness_token_required"


def test_the_harness_token_is_refused_off_the_workstation_profile(app_state, monkeypatch):
    harness.ensure()
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "team")
    with _client(app_state, headers={"X-Reforge-Token": harness.current()}) as c:
        assert c.get("/api/projects").status_code == 401


def test_a_rotated_token_stops_working_at_the_next_request(app_state):
    harness.ensure()
    old = harness.current()
    with _client(app_state, loopback=False, headers={"X-Reforge-Token": old}) as c:
        assert c.get("/api/whoami").json()["subject"] == "harness"
        harness.rotate()
        assert c.get("/api/whoami").status_code == 401
    with _client(app_state, loopback=False,
                 headers={"X-Reforge-Token": harness.current()}) as c:
        assert c.get("/api/whoami").json()["subject"] == "harness"


# --------------------------------------------------------------------------- retrace_mcp
def _bridge(monkeypatch):
    import requests as real_requests

    spec = importlib.util.spec_from_file_location("retrace_mcp_harness_token",
                                                  ROOT / "servers" / "retrace_mcp.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    sent = []

    class _Resp:
        status_code, text = 200, "{}"

        def json(self):
            return {"allowed": True, "reason": "ok"}

    def request(method, url, headers=None, **kw):
        sent.append((method, url, dict(headers or {})))
        return _Resp()

    monkeypatch.setattr(module, "requests", types.SimpleNamespace(
        request=request, ConnectionError=real_requests.ConnectionError,
        Timeout=real_requests.Timeout))
    monkeypatch.delenv("RETRACE_TOKEN", raising=False)
    return module, sent


def test_retrace_mcp_sends_the_harness_token_and_says_it_is_the_harness(monkeypatch, tmp_path):
    bridge, sent = _bridge(monkeypatch)
    assert bridge.HARNESS_TOKEN_FILENAME == harness.TOKEN_FILENAME
    assert bridge.HARNESS_HEADER == harness.CLIENT_HEADER
    token = tmp_path / "tok"
    token.write_text("q" * 43 + "\n")
    monkeypatch.setenv(bridge.TOKEN_FILE_ENV, str(token))
    bridge.retrace_workflow(project="p0a1b2")
    assert sent and all(h["X-Reforge-Token"] == "q" * 43 for _m, _u, h in sent)
    assert all(h[harness.CLIENT_HEADER] for _m, _u, h in sent)


def test_retrace_mcp_with_no_harness_token_sends_nothing(monkeypatch, tmp_path):
    from mcp.server.fastmcp.exceptions import ToolError

    bridge, sent = _bridge(monkeypatch)
    monkeypatch.setenv(bridge.TOKEN_FILE_ENV, str(tmp_path / "missing"))
    with pytest.raises(ToolError) as exc:
        bridge.retrace_findings(project="p0a1b2")
    assert "no harness token" in str(exc.value) and "retrace harness-token" in str(exc.value)
    assert sent == []


def test_retrace_mcp_finds_the_token_in_the_state_directory(monkeypatch, tmp_path):
    bridge, sent = _bridge(monkeypatch)
    monkeypatch.delenv(bridge.TOKEN_FILE_ENV, raising=False)
    monkeypatch.setenv("REFORGE_STATE_DIR", str(tmp_path))
    (tmp_path / harness.TOKEN_FILENAME).write_text("w" * 43)
    bridge.retrace_projects()
    assert sent[0][2]["X-Reforge-Token"] == "w" * 43


def test_retrace_mcp_asks_for_the_evidence_summary_view(monkeypatch, tmp_path):
    bridge, sent = _bridge(monkeypatch)
    calls = []
    monkeypatch.setattr(bridge, "_call",
                        lambda method, path, body=None, params=None:
                        calls.append((method, path, params)) or {"evidence": []})
    monkeypatch.setattr(bridge, "_hand_over", lambda tool, project, text, wrote=False: text)
    bridge.retrace_list_evidence(contains="icacls", limit=7, project="p0a1b2")
    assert calls == [("GET", "/projects/p0a1b2/evidence",
                      {"contains": "icacls", "limit": 7, "view": "summary"})]


# --------------------------------------------------------------------------- CLI
def test_the_cli_names_the_token_file_and_never_prints_a_token(state, capsys):
    from reforge import __main__ as cli

    harness.ensure()
    assert cli.main(["harness-token"]) == 0
    out = capsys.readouterr()
    assert str(harness.token_path()) in out.out and harness.current() not in out.out + out.err
    old = harness.current()
    assert cli.main(["harness-token", "rotate"]) == 0
    out = capsys.readouterr()
    assert harness.current() != old
    assert harness.current() not in out.out + out.err and old not in out.out + out.err


def test_retrace_login_prints_a_one_time_link_not_the_token(state, capsys, monkeypatch):
    from reforge import __main__ as cli

    monkeypatch.setattr(config, "AUTH_REQUIRED", True)
    assert cli.main(["login"]) == 0
    out = capsys.readouterr().out
    assert "/?login=" in out and config.AUTH_TOKEN not in out
    code = out.split("?login=", 1)[1].split()[0]
    assert auth.check_login_code(code, config.AUTH_TOKEN, {}) is True
