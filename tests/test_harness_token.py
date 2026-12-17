"""The harness token, browser sessions and the end of loopback-as-analyst (owner decision Q1,
R1-16 / R1-51, and fix round 1).

On the workstation profile any loopback process counted as the analyst: an external harness
(Claude Code) could POST /api/settings, grant approvals, and read project data past
retrace_mcp's egress declaration by calling the API directly. Now:

* loopback trust without a signed-in session is the local operator WITHOUT `settings:write`,
  `approval:grant`, `project:delete` and `raw:export` (403 `session_required`);
* a sign-in creates a server-side browser session: the cookie is a random id, never the access
  token; the session-only acts also need the tab's check value (a header), so a replayed cookie
  is not enough;
* the harness token is its own principal (subject `harness`) with four permissions, and every
  answer it gets passes a server-side egress gate that records it in the ledger, at no less than
  its route's declared class.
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

from reforge import auth, browser_session, config, harness  # noqa: E402
from reforge import model_gateway as mg
from reforge.identity import (  # noqa: E402
    HARNESS,
    HARNESS_PERMISSIONS,
    LOCAL_OPERATOR,
    LOOPBACK_OPERATOR,
    ROLE_PERMISSIONS,
    SESSION_COOKIE_OPERATOR,
    SESSION_ONLY,
    SESSION_OPERATOR,
    Permission,
    Role,
)

SECRET = "sk-a" "nt-api03-HARNESSGATE0123456789abcdef"
LOOPBACK_CLIENT = ("127.0.0.1", 50123)
CHECK = browser_session.CHECK_HEADER


# --------------------------------------------------------------------------- the door (pure)
def _admit(tok="", *, host="127.0.0.1", required=True, trust=True, harness_token="h" * 40,
           session=False):
    return auth.admitted_by("/api/projects", "GET", host, token_provided=tok,
                            token_expected="a" * 40, auth_required=required,
                            trust_localhost=trust, harness_token=harness_token,
                            session_valid=session)


def test_the_harness_token_is_recognised_before_anything_that_would_grant_more():
    assert _admit("h" * 40) == auth.HARNESS
    assert _admit("h" * 40, required=False) == auth.HARNESS      # auth off: still the harness
    assert _admit("h" * 40, host="203.0.113.9", trust=False, session=True) == auth.HARNESS


def test_token_session_loopback_and_refusal_are_told_apart():
    assert _admit("a" * 40) == auth.TOKEN
    assert _admit("a" * 40, session=True) == auth.TOKEN
    assert _admit("", session=True) == auth.SESSION
    assert _admit("", host="203.0.113.9", session=True) == auth.SESSION
    assert _admit("") == auth.LOOPBACK_TRUST
    assert _admit("wrong") == auth.LOOPBACK_TRUST                # a stale header on loopback
    assert _admit("", host="203.0.113.9") == ""
    assert _admit("", trust=False) == ""
    assert _admit("", harness_token="") == auth.LOOPBACK_TRUST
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


def test_the_sign_in_link_names_the_address_it_is_given():
    assert auth.sign_in_url("c", "0.0.0.0", 9000) == "http://127.0.0.1:9000/?login=c"
    assert auth.sign_in_url("c", "::1", 8000) == "http://[::1]:8000/?login=c"


# --------------------------------------------------------------------------- browser sessions
def test_a_session_expires_on_the_server_and_can_be_revoked():
    browser_session.clear()
    sid, check = browser_session.create(now=1000.0)
    assert sid != check and len(sid) >= 40
    live = browser_session.lookup(sid, now=1001.0)
    assert live and browser_session.check_ok(live, check)
    assert not browser_session.check_ok(live, "x" * len(check))
    assert not browser_session.check_ok(live, "")
    assert browser_session.lookup(sid, now=1000.0 + browser_session.SESSION_TTL_S + 1) is None
    sid2, _ = browser_session.create()
    assert browser_session.revoke(sid2) and browser_session.lookup(sid2) is None
    assert browser_session.lookup("") is None and browser_session.lookup("x" * 500) is None


def test_the_session_table_is_bounded_and_holds_no_usable_id():
    browser_session.clear()
    first, _ = browser_session.create()
    for _ in range(browser_session.MAX_SESSIONS):
        browser_session.create()
    assert len(browser_session._sessions) == browser_session.MAX_SESSIONS
    assert browser_session.lookup(first) is None, "the oldest session is dropped"
    assert first not in browser_session._sessions


# --------------------------------------------------------------------------- principals
def test_the_session_only_set_is_the_owners():
    # The owner's four acts, plus `finding:review` (W3-2): an analyst's decision is signed with
    # the analyst's name and settles a finding's verdict, so loopback trust alone cannot make one.
    assert SESSION_ONLY == {Permission.SETTINGS_WRITE, Permission.APPROVAL_GRANT,
                            Permission.PROJECT_DELETE, Permission.RAW_EXPORT,
                            Permission.FINDING_REVIEW}


@pytest.mark.parametrize("principal", [LOOPBACK_OPERATOR, SESSION_COOKIE_OPERATOR])
def test_without_a_checked_session_the_operator_loses_only_the_session_only_acts(principal):
    admin = ROLE_PERMISSIONS[Role.ADMINISTRATOR]
    assert principal.global_permissions() == admin - SESSION_ONLY
    assert principal.subject == LOCAL_OPERATOR.subject           # still owns its projects
    for perm in SESSION_ONLY:
        assert not principal.can(perm, "anyproject")
        assert principal.needs_session(perm)
        assert LOCAL_OPERATOR.can(perm) and SESSION_OPERATOR.can(perm)
    for kept in (Permission.SERVER_MANAGE, Permission.AUDIT_READ, Permission.PROJECT_SHARE,
                 Permission.PROJECT_WRITE):
        assert principal.can(kept), "owner decision: stays with loopback trust"


def test_the_harness_holds_exactly_its_four_permissions():
    assert HARNESS.global_permissions() == HARNESS_PERMISSIONS == {
        Permission.PROJECT_READ, Permission.FINDING_WRITE, Permission.EGRESS_DECLARE,
        Permission.EVIDENCE_RECORD}
    assert not HARNESS.roles and HARNESS.is_harness() and not LOCAL_OPERATOR.is_harness()
    assert HARNESS.describe()["subject"] == "harness"
    assert HARNESS.describe()["acts_for"] == LOCAL_OPERATOR.subject
    for perm in (Permission.SETTINGS_WRITE, Permission.SETTINGS_READ, Permission.APPROVAL_GRANT,
                 Permission.ANALYSIS_RUN, Permission.RAW_EXPORT, Permission.REPORT_EXPORT,
                 Permission.ARTIFACT_UPLOAD, Permission.PROJECT_WRITE, Permission.AUDIT_READ,
                 Permission.PROJECT_DELETE):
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
    # The token lives in the config directory (batch 27); STATE_ROOT is patched too so nothing
    # can reach the suite's shared state folder.
    monkeypatch.setattr(config, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.delenv(harness.TOKEN_ENV, raising=False)
    harness._cache.update(key=None, token="")
    mg._SUMMARY_CACHE.clear()
    browser_session.clear()
    yield tmp_path
    harness._cache.update(key=None, token="")
    browser_session.clear()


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
def test_a_link_is_never_written_through(state, tmp_path_factory):
    elsewhere = tmp_path_factory.mktemp("elsewhere") / "t"
    elsewhere.write_text("z" * 40)
    (state / harness.TOKEN_FILENAME).symlink_to(elsewhere)
    assert harness.current() == ""
    assert harness.ensure() is False, "a planted link must not be written through"
    assert elsewhere.read_text() == "z" * 40


@pytest.mark.skipif(os.name != "posix", reason="POSIX modes")
def test_a_token_others_could_read_is_refused_and_replaced(state):
    """Review L3: tightening the mode would not take back a token someone already read."""
    loose = state / harness.TOKEN_FILENAME
    loose.write_text("y" * 40)
    loose.chmod(0o644)
    assert harness.current() == "", "a readable token must not be used"
    assert harness.ensure() is True
    assert harness.current() not in ("", "y" * 40)
    assert stat.S_IMODE(loose.stat().st_mode) == 0o600


def test_a_short_or_empty_token_is_never_accepted(state, monkeypatch):
    (state / harness.TOKEN_FILENAME).write_text("short\n")
    os.chmod(state / harness.TOKEN_FILENAME, 0o600)
    assert harness.current() == ""
    monkeypatch.setenv(harness.TOKEN_ENV, "tiny")
    assert harness.current() == ""
    assert _admit("", harness_token=harness.current(), host="203.0.113.9") == ""


def test_a_harness_token_equal_to_the_access_token_is_refused(state, monkeypatch):
    """Review L2: with REFORGE_HARNESS_TOKEN equal to the access token the analyst became the
    harness. ReTrace refuses to start on it, and never accepts it."""
    monkeypatch.setenv(harness.TOKEN_ENV, config.AUTH_TOKEN)
    assert harness.env_conflict() and config.AUTH_TOKEN not in harness.env_conflict()
    assert harness.current() == ""
    monkeypatch.setenv(harness.TOKEN_ENV, "d" * 40)
    assert harness.env_conflict() == "" and harness.current() == "d" * 40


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
    monkeypatch.setattr(server, "_sign_in_failures", server._RateLimiter())
    # An answer that names no project is decided under the narrowest profile of every stored
    # project (batch 24 fix round): only this test's projects count, not those other tests left
    # in the shared database.
    earlier = frozenset(str(r.get("id")) for r in server.store.list_projects())
    real = server.store.override_profiles
    monkeypatch.setattr(server.store, "override_profiles", lambda: real(skip=earlier))
    return server


def _client(server, *, loopback=True, headers=None):
    from fastapi.testclient import TestClient

    return TestClient(server.app, client=LOOPBACK_CLIENT if loopback else ("203.0.113.9", 5),
                      follow_redirects=False, headers=headers or {})


def _analyst(server, **kw):
    return _client(server, headers={"X-Reforge-Token": config.AUTH_TOKEN}, **kw)


@pytest.fixture()
def project(app_state):
    """A project the local operator owns, with a finding that carries a secret."""
    with _analyst(app_state) as c:
        pid = c.post("/api/projects", json={"name": "harness-gate"}).json()["id"]
        r = c.post(f"/api/projects/{pid}/findings", json={"finding": {
            "title": f"Hardcoded key {SECRET}", "cwe": "CWE-798", "location": "a.exe+0x10",
            "severity": "HIGH", "status": "HYPOTHESIS", "plain": "p", "description": "d"}})
        assert r.status_code == 200, r.text
    return pid


def _ledger_entries(purpose_prefix="harness-api:"):
    return [e for e in mg.ledger(500) if str(e.get("detail", {}).get("purpose", ""))
            .startswith(purpose_prefix)]


def _session_only_calls(pid):
    return [("POST", "/settings", {"finding_authority": "llm"}),
            ("POST", "/approve", {"session_id": pid, "approval_id": "A-1", "decision": "approve"}),
            ("DELETE", f"/projects/{pid}", None),
            ("GET", f"/projects/{pid}/raw-export", None),
            # W3-2: an analyst's decision on a finding (signed with the analyst's name).
            ("POST", f"/projects/{pid}/findings/F-000000000000/review",
             {"decision": "reject", "reason": "forged by a local process", "title": "x",
              "seen_updated_at": 0})]


def _sign_in(c):
    """Redeem a fresh sign-in link in client `c`; (session id, check value)."""
    r = c.get(f"/?login={auth.mint_login_code(config.AUTH_TOKEN)}")
    assert r.status_code == 303, r.text
    location = r.headers["location"]
    assert location.startswith(f"/#{browser_session.FRAGMENT_KEY}=")
    sid = r.headers["set-cookie"].split(f"{browser_session.COOKIE}=", 1)[1].split(";", 1)[0]
    return sid, location.split("=", 1)[1]


def test_loopback_without_a_session_cannot_perform_the_session_only_acts(app_state, project):
    with _client(app_state) as c:
        assert c.get("/api/projects").status_code == 200        # the SPA still works
        who = c.get("/api/whoami").json()
        assert who["auth_method"] == "loopback" and who["sign_in_needed"] is True
        assert not {p.value for p in SESSION_ONLY} & set(who["permissions"])
        for prefix in ("/api", "/api/v1"):
            for method, path, body in _session_only_calls(project):
                r = c.request(method, prefix + path, json=body)
                assert r.status_code == 403, (method, path, r.text)
                assert r.json()["error"]["code"] == "session_required"
                assert "retrace login" in r.json()["error"]["message"]
    with _analyst(app_state) as c:
        assert c.get(f"/api/projects/{project}").status_code == 200, "nothing was deleted"


def test_the_access_token_header_keeps_full_rights(app_state, project):
    with _analyst(app_state) as c:
        assert c.get("/api/whoami").json()["sign_in_needed"] is False
        r = c.post("/api/approve", json={"session_id": project, "approval_id": "A-1",
                                         "decision": "deny"})
        assert r.status_code == 200 and r.json() == {"ok": False}
        assert c.get(f"/api/projects/{project}/raw-export").status_code == 200


def test_loading_the_page_from_loopback_no_longer_hands_out_a_session(app_state):
    with _client(app_state) as c:
        r = c.get("/")
        assert r.status_code == 200 and "reforge_token=" not in r.headers.get("set-cookie", "")
    # Round 2: nor to a caller with the token in the header. Its session's check value could
    # never reach a page, so it only filled the session table; the header keeps full rights.
    with _analyst(app_state) as c:
        assert "reforge_token=" not in c.get("/").headers.get("set-cookie", "")
        assert c.get("/api/whoami").json()["auth_method"] == "local"


def test_header_clients_cannot_evict_the_analysts_session(app_state):
    """Round 2: 64 `GET /` with the token in the header created 64 sessions whose check value
    nobody received, and the cap dropped the analyst's own."""
    with _client(app_state, loopback=False) as c:
        sid, check = _sign_in(c)
        with _analyst(app_state, loopback=False) as proxy:
            for _ in range(browser_session.MAX_SESSIONS + 5):
                proxy.get("/")
        assert c.get("/api/whoami", headers={CHECK: check}).json()["auth_method"] == "session"


def test_a_sign_in_gives_a_session_never_the_access_token(app_state, project):
    """PoC A (review M1): the redeemed link's Set-Cookie held the permanent access token."""
    with _client(app_state) as c:
        r = c.get(f"/?login={auth.mint_login_code(config.AUTH_TOKEN)}")
        cookie = r.headers.get("set-cookie", "")
        assert config.AUTH_TOKEN not in cookie and config.AUTH_TOKEN not in r.headers["location"]
        assert "httponly" in cookie.lower() and "samesite=strict" in cookie.lower()
        sid = cookie.split("reforge_token=", 1)[1].split(";", 1)[0]
        check = r.headers["location"].split("=", 1)[1]
        assert r.headers.get("cache-control") == "no-store"
        # The cookie and the check value from this tab: full rights.
        who = c.get("/api/whoami", headers={CHECK: check}).json()
        assert who["auth_method"] == "session" and who["sign_in_needed"] is False
        r = c.post("/api/approve", headers={CHECK: check},
                   json={"session_id": project, "approval_id": "A-1", "decision": "deny"})
        assert r.status_code == 200
    # The lifted cookie value is not a token anywhere.
    with _client(app_state, loopback=False, headers={"X-Reforge-Token": sid}) as c:
        assert c.get("/api/projects").status_code == 401
    with _client(app_state, headers={"X-Reforge-Token": sid}) as c:
        r = c.post("/api/settings", json={"finding_authority": "deterministic"})
        assert r.status_code == 403 and r.json()["error"]["code"] == "session_required"


def test_a_replayed_session_cookie_without_the_tabs_check_value_is_not_enough(app_state,
                                                                             project):
    """The browser sends a 127.0.0.1 cookie to every port (RFC 6265 §8.5): another local
    listener, or a process that captured it, holds the cookie but not the tab's check value."""
    with _client(app_state) as c:
        sid, check = _sign_in(c)
    for loopback in (True, False):
        with _client(app_state, loopback=loopback) as thief:
            thief.cookies.set(browser_session.COOKIE, sid)
            who = thief.get("/api/whoami").json()
            assert who["auth_method"] == "session_cookie" and who["sign_in_needed"] is True
            assert thief.get("/api/projects").status_code == 200     # everyday rights
            for method, path, body in _session_only_calls(project):
                r = thief.request(method, "/api/v1" + path, json=body)
                assert r.status_code == 403 and r.json()["error"]["code"] == "session_required"
            wrong = thief.post("/api/settings", headers={CHECK: "x" * len(check)}, json={})
            assert wrong.json()["error"]["code"] == "session_required"


def test_logout_and_restart_end_a_session(app_state):
    with _client(app_state, loopback=False) as c:
        sid, check = _sign_in(c)
        assert c.get("/api/whoami", headers={CHECK: check}).json()["auth_method"] == "session"
        out = c.post("/api/session/logout")
        assert out.status_code == 200 and out.json() == {"signed_out": True}
    with _client(app_state, loopback=False) as c:
        c.cookies.set(browser_session.COOKIE, sid)
        assert c.get("/api/whoami").status_code == 401, "a revoked session is no credential"
    with _client(app_state, loopback=False) as c:
        sid, _check = _sign_in(c)
        browser_session.clear()                         # what a restart does
        assert c.get("/api/whoami").status_code == 401


def test_a_cookie_from_before_the_upgrade_is_cleared(app_state):
    """The old cookie held the access token itself; it matches no session and is removed."""
    with _client(app_state) as c:
        c.cookies.set(browser_session.COOKIE, config.AUTH_TOKEN)
        assert c.get("/api/whoami").json()["auth_method"] == "loopback"
        r = c.get("/")
        assert 'reforge_token=""' in r.headers.get("set-cookie", "") or \
            "max-age=0" in r.headers.get("set-cookie", "").lower()


def test_a_sign_in_link_works_once(app_state):
    code = auth.mint_login_code(config.AUTH_TOKEN)
    with _client(app_state) as c:
        assert c.get(f"/?login={code}").status_code == 303
    with _client(app_state) as fresh:
        again = fresh.get(f"/?login={code}")
        # Adapted (owner decision 2026-12-14): a used code got the SPA (200); it now gets the
        # plain "expired or already used" page (400), still with no cookie.
        assert again.status_code == 400 and "reforge_token=" not in again.headers.get(
            "set-cookie", ""), "a sign-in link must work once"
        assert "expired or was already used" in again.text


def test_refused_sign_ins_are_rate_limited_but_a_valid_link_always_works(app_state, caplog):
    """Review L6, changed in round 2. The limit used to count every attempt per client, and every
    loopback caller is 127.0.0.1: ten junk codes a minute from any local process kept the analyst
    from ever signing in (this test then asserted that a valid code past the limit was NOT
    checked). Now the code is verified first and a valid unused one is always accepted; only
    refusals are counted, and past the limit a refusal answers 429."""
    with caplog.at_level("INFO"), _client(app_state) as c:
        # Adapted (owner decision 2026-12-14): a refused code answered the SPA (200); it now
        # answers the plain refusal page (400). The limit and the 429 are unchanged.
        for i in range(app_state._SIGN_IN_FAILURES_PER_MINUTE):
            assert c.get(f"/?login=1.{i}.junk").status_code == 400
        assert c.get("/?login=1.x.junk").status_code == 429
        assert c.get("/?token=not-the-token").status_code == 429
        good = c.get(f"/?login={auth.mint_login_code(config.AUTH_TOKEN)}")
        assert good.status_code == 303, "a valid link must work whatever junk came before it"
        assert "reforge_token=" in good.headers.get("set-cookie", "")
        assert good.headers["location"].startswith(f"/#{browser_session.FRAGMENT_KEY}=")
        assert c.get("/").status_code == 200, "the page itself is never rate-limited"
    assert not [r for r in caplog.records if "sign-in" in r.getMessage() and r.levelno >= 20]


def test_a_non_ascii_sign_in_attempt_is_refused_and_counted_not_a_500(app_state):
    """Round 3: `secrets.compare_digest` raised TypeError on a non-ASCII `?token=`, answering 500
    with a traceback before the failure limiter counted it."""
    with _client(app_state) as c:
        for i in range(app_state._SIGN_IN_FAILURES_PER_MINUTE // 2):
            # Adapted (owner decision 2026-12-14): both answered the SPA (200). `?token=` now
            # answers the retired-link page (410) and a refused code the refusal page (400).
            r = c.get("/", params={"token": f"jeton-\u00e9t\u00e9-{i}"})
            assert r.status_code == 410 and "reforge_token=" not in r.headers.get("set-cookie", "")
            r = c.get("/", params={"login": f"\u0661\u0662\u0663.\u00f1{i}.\u00fc"})
            assert r.status_code == 400 and "reforge_token=" not in r.headers.get("set-cookie", "")
        assert c.get("/", params={"token": "\u00e9"}).status_code == 429, "counted as failures"
        good = c.get(f"/?login={auth.mint_login_code(config.AUTH_TOKEN)}")
        assert good.status_code == 303


def test_the_sign_in_link_is_printed_not_logged_and_names_the_served_address(
        app_state, capsys, caplog, monkeypatch):
    # Adapted (batch 12 fix round): the link is printed only on a terminal by default; pytest's
    # captured stdout is not one, so this asks for it explicitly.
    monkeypatch.setenv(app_state.SIGN_IN_LINK_ENV, "always")
    monkeypatch.setenv(app_state.SERVE_HOST_ENV, "127.0.0.1")
    monkeypatch.setenv(app_state.SERVE_PORT_ENV, "8766")
    with caplog.at_level("INFO"), _client(app_state) as c:
        c.get("/api/status")
    # Adapted (owner decision 2026-12-14): the link went to stderr, the log's own stream; it now
    # goes to stdout, so redirecting the log to a file does not capture the code.
    captured = capsys.readouterr()
    err = captured.out
    assert "http://127.0.0.1:8766/?login=" in err and config.AUTH_TOKEN not in err
    assert "?login=" not in captured.err
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert "?login=" not in logged and config.AUTH_TOKEN not in logged
    assert harness.current() and harness.current() not in logged + err
    assert str(harness.token_path()) in logged


def test_the_access_log_masks_a_sign_in_code():
    import logging

    from reforge.server import _TokenQueryFilter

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
        assert who["sign_in_needed"] is False
        for prefix in ("/api", "/api/v1"):
            for method, path, body in _session_only_calls(project) + [
                    ("GET", "/settings", None),
                    ("POST", f"/projects/{project}/target", {"path": "/bin/ls"}),
                    ("POST", f"/projects/{project}/mode", {"mode": "dynamic"})]:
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
                        params={"limit": 5, "view": "summary", "order": "newest"}).json()
        assert listing["evidence"][0]["id"] == ev.json()["evidence_id"]
        assert set(listing["evidence"][0]) == {"id", "tool_name", "summary", "location",
                                               "external_agent"}
    entries = _ledger_entries()
    purposes = [e["detail"]["purpose"] for e in entries]
    assert "harness-api:GET /api/projects/{pid}/findings" in purposes
    assert "harness-api:POST /api/projects/{pid}/evidence" in purposes
    assert all(e["actor"]["subject"] == "harness" for e in entries)
    assert all(e["detail"]["provider"] == "external_harness" for e in entries)
    findings_entry = next(e for e in entries if e["detail"]["purpose"].endswith("/findings"))
    assert findings_entry["detail"]["data_class"] == "findings"
    assert findings_entry["detail"]["redactions"] >= 1
    with _analyst(app_state) as c:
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
        # A read-only meta-tool changed nothing: it must not be called applied (review L7).
        ro = c.post(f"/api/projects/{project}/agent-tools/vuln_checklist",
                    json={"args": {"vuln_class": "buffer_overflow"}})
        assert ro.status_code == 403 and "applied" not in ro.text.lower()
        wf = c.post(f"/api/projects/{project}/agent-tools/workflow_status", json={"args": {}})
        assert wf.status_code == 403 and "Do not repeat" not in wf.text
        setp = c.post(f"/api/projects/{project}/agent-tools/workflow_status",
                      json={"args": {"set": "triage"}})
        assert setp.status_code == 200 and setp.json()["applied"] is True
        d = c.post("/api/egress/harness", json={"tool": "retrace_findings",
                                                 "data_class": "findings", "payload_chars": 5,
                                                 "sent_chars": 5, "redactions": 0})
        assert d.status_code == 200 and d.json()["allowed"] is False
    from reforge.server import store
    assert any("BUILTIN" in json.dumps(e) for e in store.get(project).evidence)
    denied = [e for e in _ledger_entries() if e["action"] == "llm.egress_denied"]
    assert len(denied) >= 3


def test_under_hybrid_target_content_is_withheld_whatever_its_text_looks_like(app_state,
                                                                              project,
                                                                              monkeypatch):
    """PoC B (review M2): strings and the full project left as "findings" because the text
    passed the heuristics. Every route now has a least class."""
    s = app_state.store.get(project)
    s.static_strings = ["SELECT * FROM users WHERE name='%s'", "C:\\ProgramData\\license.key"]
    s.static_imports = ["strcpy", "system", "CreateProcessA"]
    s.persist()
    monkeypatch.setattr(config, "OPERATING_PROFILE", "hybrid")
    with _as_harness(app_state) as c:
        for path in (f"/api/projects/{project}/strings", f"/api/projects/{project}",
                     f"/api/projects/{project}/evidence", f"/api/projects/{project}/toollog",
                     f"/api/projects/{project}/graph", f"/api/projects/{project}/source-to-sink",
                     "/api/jobs"):
            r = c.get(path)
            assert r.status_code == 403, (path, r.status_code, r.text[:120])
            assert "license.key" not in r.text and "strcpy" not in r.text
        assert c.get(f"/api/projects/{project}/findings").status_code == 200
    classes = {e["detail"]["purpose"]: e["detail"]["data_class"] for e in _ledger_entries()}
    assert classes["harness-api:GET /api/projects/{pid}/strings"] == "derived_analysis"
    assert classes["harness-api:GET /api/projects/{pid}"] == "derived_analysis"


@pytest.mark.parametrize("profile,has_summary", [("hybrid", False), ("local_only", False),
                                                  ("frontier", True)])
def test_the_evidence_summary_keeps_no_output_line_for_the_harness(app_state, project,
                                                                   monkeypatch, profile,
                                                                   has_summary):
    """Round 2: a summary is "<tool>: <first line of the output>", 300 characters of the target's
    output released as "findings" under hybrid. Off frontier the harness gets no summary."""
    with _analyst(app_state) as c:
        c.post(f"/api/projects/{project}/evidence", json={
            "tool": "manual:notes", "output": "LICENSEFIRSTLINE C:\\ProgramData\\vendor.key"})
    monkeypatch.setattr(config, "OPERATING_PROFILE", profile)
    with _as_harness(app_state) as c:
        r = c.get(f"/api/projects/{project}/evidence",
                  params={"view": "summary", "contains": "LICENSEFIRSTLINE"})
        if profile == "local_only":
            assert r.status_code == 403
        else:
            assert r.status_code == 200
            rows = r.json()["evidence"]
            assert bool(rows) is has_summary, "contains matches only what is returned"
        r = c.get(f"/api/projects/{project}/evidence", params={"view": "summary"})
        if r.status_code == 200:
            assert ("LICENSEFIRSTLINE" in r.text) is has_summary
            assert all(("summary" in row) is has_summary for row in r.json()["evidence"])
    with _analyst(app_state) as c:
        r = c.get(f"/api/projects/{project}/evidence", params={"view": "summary"})
        assert "LICENSEFIRSTLINE" in r.text, "the analyst still sees the summary"


def test_under_hybrid_code_is_withheld_from_the_harness(app_state, project, monkeypatch):
    monkeypatch.setattr(config, "OPERATING_PROFILE", "hybrid")
    code = ("void FUN_00401000(char *param_1) {\n  char local_108[256];\n  strcpy(local_108, "
            "param_1);\n  if (iVar1 == 0) { return; }\n}\n")
    with _analyst(app_state) as c:
        c.post(f"/api/projects/{project}/evidence",
               json={"tool": "mcp__ghidra__decompile_function", "output": code,
                     "args": {"name": "FUN_00401000"}})
    with _as_harness(app_state) as c:
        full = c.get(f"/api/projects/{project}/evidence")
        assert full.status_code == 403 and "strcpy" not in full.text


def test_contains_is_no_oracle_past_a_refused_read(app_state, project, monkeypatch):
    """PoC C (review M3): `contains` matched the whole record, excerpt included, so the count
    of a summary listing answered whether a text was in a refused excerpt."""
    code = ("Ghidra output for the license check\nundefined4 FUN_00401000(void) {\n"
            "  local_c = check(\"LICENSE-KEY-7Q4Z\");\n  return 0;\n}\n")
    with _analyst(app_state) as c:
        c.post(f"/api/projects/{project}/evidence", json={
            "tool": "mcp__ghidra__decompile_function", "args": {"address": "0x401000"},
            "output": code})
    monkeypatch.setattr(config, "OPERATING_PROFILE", "hybrid")
    with _as_harness(app_state) as c:
        assert c.get(f"/api/projects/{project}/evidence").status_code == 403

        def probe(needle):
            r = c.get(f"/api/projects/{project}/evidence",
                      params={"contains": needle, "view": "summary", "limit": 1})
            return r.status_code, r.json().get("evidence")

        assert probe("LICENSE-KEY-7Q") == probe("LICENSE-KEY-7X") == (200, [])
        assert probe("license check") == (200, []), "round 2: no output line under hybrid"
        assert probe("decompile_function")[1], "what is returned can still be searched"
    with _analyst(app_state) as c:
        assert c.get(f"/api/projects/{project}/evidence",
                     params={"contains": "LICENSE-KEY-7Q"}).json()["evidence"]


def test_a_secret_known_only_by_its_key_is_redacted(app_state, project):
    """Review CR1: each value was redacted alone, so `{"password": "Tr0ub4dor&3xyz"}` left."""
    with _analyst(app_state) as c:
        c.post(f"/api/projects/{project}/evidence", json={
            "tool": "manual:config", "output": "configuration dump",
            "args": {"password": "Tr0ub4dor&3xyz", "api_key": "abcd1234efgh5678"}})
    with _as_harness(app_state) as c:
        log = c.get(f"/api/projects/{project}/toollog")
        assert log.status_code == 200
        assert "Tr0ub4dor" not in log.text and "abcd1234efgh5678" not in log.text
        assert "manual" in log.text


def test_numbers_under_a_secret_key_and_odd_keys_are_masked():
    """Round 2: only strings were redacted, so `{"pin": 4711}` left as it was; a key with a quote
    in it changed how the pair was spelt and slipped past the rules; a key could be a secret."""
    from reforge.redact import _MASK, redact

    out, n = harness.redact_json({"password": 123456, "pin": 4711, "count": 3, "ok": True,
                                  "cvss": 7.5, 'pa"ss': "hunter2hunter2", "we\\ird": 5,
                                  SECRET: 1, "note": None}, redact, _MASK)
    assert out["password"] == out["pin"] == _MASK
    assert out["count"] == 3 and out["ok"] is True and out["cvss"] == 7.5
    assert out['pa"ss'] == _MASK and out["we\\ird"] == _MASK
    assert SECRET not in json.dumps(out) and out[_MASK] == _MASK
    assert out["note"] is None and n == 6


def test_project_ids_stay_and_one_time_codes_are_masked():
    """Round 3: `session_id` is a project id in ReTrace's API (jobs, approvals) and was masked,
    so the harness could not tell its jobs apart; real session secrets stay masked. One-time
    codes the rules did not know by name (`otp`, `totp`, `mfa_code`, ...) left as they were."""
    from reforge.redact import _MASK, redact

    out, _n = harness.redact_json({
        "session_id": "0a1b2c3d4e5f", "session_a": "0a1b2c3d4e5f", "project_id": "0a1b2c3d4e5f",
        "jobs": [{"session_id": "0a1b2c3d4e5f", "id": "J-1"}],
        "sessionid": "abcdef123456", "session_token": "zzz-yyy-xxx",
        "otp": "123456", "totp": 482913, "mfa_code": "654321", "verification_code": "777888",
        "one_time_code": "111222", "2fa_code": "999000", "topic": "x", "photo": "y"},
        redact, _MASK)
    assert out["session_id"] == out["session_a"] == out["project_id"] == "0a1b2c3d4e5f"
    assert out["jobs"][0]["session_id"] == "0a1b2c3d4e5f"
    assert out["sessionid"] == out["session_token"] == _MASK
    for key in ("otp", "totp", "mfa_code", "verification_code", "one_time_code", "2fa_code"):
        assert out[key] == _MASK, key
    assert out["topic"] == "x" and out["photo"] == "y"
    odd, _n = harness.redact_json({"session_id": "not an id password=hunter2hunter2"},
                                  redact, _MASK)
    assert "hunter2" not in json.dumps(odd)


def test_redaction_keeps_the_json_and_masks_whole_values():
    from reforge.redact import _MASK, redact

    out, n = harness.redact_json({"args": {"password": "Tr0ub4dor&3xyz", "name": "FUN_1"},
                                  "list": ["plain", f"key {SECRET}"]}, redact, _MASK)
    assert out["args"] == {"password": _MASK, "name": "FUN_1"} and n == 2
    assert out["list"][0] == "plain" and SECRET not in out["list"][1]


def test_every_route_the_harness_can_reach_has_an_egress_class():
    """A route the harness's permissions reach is either classed, ungated (no data) or refused
    before dispatch; nothing is released at whatever class its text happens to look like."""
    from reforge import route_policy

    for (method, path), pol in route_policy.ROUTE_PERMISSIONS.items():
        if pol != route_policy.PUBLIC and Permission(pol) not in HARNESS_PERMISSIONS:
            continue
        key = (method, path)
        assert (key in harness.ROUTE_CLASSES or key in harness.UNGATED
                or key in harness.STREAMING), f"{method} {path} has no egress class"
    assert not set(harness.ROUTE_CLASSES) - set(route_policy.ROUTE_PERMISSIONS), "stale entry"


def test_a_route_without_a_class_is_refused_to_the_harness(app_state, project, monkeypatch):
    monkeypatch.delitem(harness.ROUTE_CLASSES, ("GET", "/api/projects/{pid}/findings"))
    with _as_harness(app_state) as c:
        r = c.get(f"/api/projects/{project}/findings")
        assert r.status_code == 403 and "no egress class" in r.json()["error"]["message"]


def test_head_and_the_event_stream_are_refused_to_the_harness(app_state, project):
    with _as_harness(app_state) as c:
        for method, path in (("GET", f"/api/stream/{project}"),
                             ("HEAD", f"/api/projects/{project}/strings"),
                             ("HEAD", "/api/v1/settings")):
            r = c.request(method, path)
            assert r.status_code == 403, (method, path, r.status_code)


def test_a_harness_declaration_is_audited_not_counted_twice(app_state, project):
    from reforge import audit

    body = {"tool": "retrace_findings", "project_id": project, "data_class": "findings",
            "payload_chars": 10, "sent_chars": 10, "redactions": 0}
    with _as_harness(app_state) as c:
        assert c.post("/api/egress/harness", json=body).json()["allowed"] is True
    assert not _ledger_entries("harness:retrace_findings")
    declared = [e for e in audit.read(limit=50) if e.get("action") == "harness.declared"]
    assert declared and declared[0]["actor"]["subject"] == "harness"
    with _analyst(app_state) as c:
        assert c.post("/api/egress/harness", json=body).json()["allowed"] is True
    entries = _ledger_entries("harness:retrace_findings")
    assert entries, "the analyst's declaration is egress"
    # Review CR2: the declaring principal is the ledger entry's actor, not "system".
    assert entries[0]["actor"]["subject"] == "local-operator"


def test_the_bridge_header_refuses_any_credential_but_the_harness_token(app_state):
    for headers in ({harness.CLIENT_HEADER: "retrace_mcp"},
                    {harness.CLIENT_HEADER: "retrace_mcp", "X-Reforge-Token": config.AUTH_TOKEN}):
        with _client(app_state, headers=headers) as c:
            r = c.get("/api/projects")
            assert r.status_code == 401 and r.json()["error"]["code"] == "harness_token_required"
    with _client(app_state, loopback=False, headers={harness.CLIENT_HEADER: "x"}) as c:
        r = c.get("/api/projects")
        assert str(config.STATE_ROOT) not in r.text, "review L1: no path to an anonymous caller"


def test_the_harness_token_is_refused_off_the_workstation_profile(app_state, monkeypatch):
    harness.ensure()
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "team")
    with _client(app_state, headers={"X-Reforge-Token": harness.current()}) as c:
        assert c.get("/api/projects").status_code == 401


def test_the_access_token_as_harness_token_never_makes_the_analyst_the_harness(app_state,
                                                                              monkeypatch):
    """PoC F."""
    monkeypatch.setenv(harness.TOKEN_ENV, config.AUTH_TOKEN)
    harness._cache.update(key=None, token="")
    with pytest.raises(BaseException):                  # review L2: ReTrace refuses to start
        with _client(app_state):
            pass
    # And a process already running never takes the access token for the harness token.
    c = _client(app_state, loopback=False, headers={"X-Reforge-Token": config.AUTH_TOKEN})
    who = c.get("/api/whoami").json()                   # no lifespan: the request path only
    assert who["subject"] == "local-operator" and who["auth_method"] == "local"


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


# --------------------------------------------------------------------------- hygiene (L4, L5)
def test_the_token_file_is_not_analysable_through_the_workspace(monkeypatch):
    from reforge import workspace
    from reforge.workspace import UnsafePathError

    for name in (".reforge_harness_token", ".reforge_harness_token.1a2b3c4d.tmp"):
        path = Path(config.ROOT) / name
        monkeypatch.setattr(config, "STATE_ROOT", Path(config.ROOT))
        with pytest.raises(UnsafePathError):
            workspace._reject_if_state(path, Path(config.ROOT) / "workspace")


def test_an_isolated_child_gets_no_credentials(monkeypatch):
    from reforge import execution

    secret = ("REFORGE_TOKEN", "REFORGE_HARNESS_TOKEN", "REFORGE_NEO4J_PASSWORD",
              "RETRACE_TOKEN", "ANTHROPIC_API_KEY", "NEO4J_PASSWORD", "AWS_SECRET_ACCESS_KEY",
              "AWS_ACCESS_KEY_ID", "ANTHROPIC_AUTH_TOKEN", "GITHUB_TOKEN", "OPENAI_API_KEY",
              "DB_PASSWD", "SSH_AUTH_SOCK", "SIGNING_KEY", "my_client_secret")
    kept = ("MONKEY_BUSINESS", "KEYBOARD_LAYOUT", "AUTHOR_NAME")
    for name in secret + kept:
        monkeypatch.setenv(name, "value")
    env = execution.child_environment()
    assert not set(secret) & set(env), sorted(set(secret) & set(env))
    assert set(kept) <= set(env)
    assert env.get("REFORGE_STATE_DIR") == os.environ["REFORGE_STATE_DIR"]
    assert env.get("PATH") == os.environ["PATH"]
    assert execution.run_isolated("os", "getenv", args=["REFORGE_TOKEN"]) is None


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


def test_retrace_mcp_finds_the_token_in_the_config_directory_first(monkeypatch, tmp_path):
    """Batch 27 (security S6): REFORGE_CONFIG_DIR wins over REFORGE_STATE_DIR, the rule
    `config.CONFIG_DIR` uses."""
    bridge, sent = _bridge(monkeypatch)
    monkeypatch.delenv(bridge.TOKEN_FILE_ENV, raising=False)
    cfg, state = tmp_path / "cfg", tmp_path / "state"
    cfg.mkdir()
    state.mkdir()
    monkeypatch.setenv("REFORGE_CONFIG_DIR", str(cfg))
    monkeypatch.setenv("REFORGE_STATE_DIR", str(state))
    (cfg / harness.TOKEN_FILENAME).write_text("c" * 43)
    (state / harness.TOKEN_FILENAME).write_text("s" * 43)
    assert bridge._token_file() == os.path.join(os.path.realpath(cfg), harness.TOKEN_FILENAME)
    bridge.retrace_projects()
    assert sent[0][2]["X-Reforge-Token"] == "c" * 43


def test_retrace_mcp_without_a_config_or_state_dir_uses_the_per_user_folder_without_config(
        monkeypatch, tmp_path):
    """Review CR6, batch 27: with neither REFORGE_CONFIG_DIR nor REFORGE_STATE_DIR set, the token
    is in the per-user config directory (`state_root.default_config_dir`), for a source checkout
    too; found without importing `reforge.config` (which reads the secrets store), so a
    monkeypatched `config.CONFIG_DIR` has no say. Only the path is computed: nothing is read."""
    from reforge import state_root

    bridge, _sent = _bridge(monkeypatch)
    monkeypatch.delenv(bridge.TOKEN_FILE_ENV, raising=False)
    monkeypatch.delenv("REFORGE_STATE_DIR", raising=False)
    monkeypatch.delenv("REFORGE_CONFIG_DIR", raising=False)
    monkeypatch.setattr(config, "CONFIG_DIR", tmp_path)
    assert bridge._token_file() == os.path.join(
        os.path.realpath(str(state_root.user_data_dir())), harness.TOKEN_FILENAME)
    import inspect
    assert "reforge import config" not in inspect.getsource(bridge._token_file)


def test_retrace_mcp_asks_for_the_newest_evidence_summaries(monkeypatch):
    bridge, _sent = _bridge(monkeypatch)
    calls = []
    monkeypatch.setattr(bridge, "_call",
                        lambda method, path, body=None, params=None:
                        calls.append((method, path, params)) or {"evidence": []})
    monkeypatch.setattr(bridge, "_hand_over", lambda tool, project, text, wrote=False: text)
    bridge.retrace_list_evidence(contains="icacls", limit=7, project="p0a1b2")
    assert calls == [("GET", "/projects/p0a1b2/evidence",
                      {"contains": "icacls", "limit": 7, "view": "summary", "order": "newest"})]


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
