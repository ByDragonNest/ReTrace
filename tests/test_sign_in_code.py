"""One-time sign-in codes replace `GET /?token=` (owner decision 2026-12-14).

The permanent access token must no longer travel in a URL, where it ends up in browser history,
proxy logs and Referer headers. A browser signs in with a single-use code that expires
(`?login=`, printed on stdout at start, from `retrace login`, or from the authenticated
`POST /api/auth/sign-in-code`); `?token=` signs nothing in. The token in the `X-Reforge-Token`
header is unchanged.

No test here prints a code or a token: a check involving one is reduced to a bool before the
`assert` (`_absent`), so pytest's failure report shows `False`, never the value; the test
client's own request log (httpx, which logs every URL) is silenced in this module.
"""
from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from reforge import audit, auth, browser_session, config, harness, route_policy  # noqa: E402
from reforge import model_gateway as mg  # noqa: E402

LOOPBACK = ("127.0.0.1", 50123)
REMOTE = ("203.0.113.9", 5)
ROUTE = "/api/auth/sign-in-code"
REFUSED_TITLE = "This sign-in link has expired or was already used"
RETIRED_TITLE = "Sign-in links have changed"


@pytest.fixture()
def server(tmp_path, monkeypatch):
    from reforge import agent_bridge, server as srv

    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.delenv(harness.TOKEN_ENV, raising=False)
    harness._cache.update(key=None, token="")
    mg._SUMMARY_CACHE.clear()
    browser_session.clear()
    monkeypatch.setattr(config, "AUTH_REQUIRED", True)
    monkeypatch.setattr(config, "AUTH_TRUST_LOCALHOST", True)
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "local")
    monkeypatch.setattr(config, "OPERATING_PROFILE", "frontier")
    monkeypatch.setattr(agent_bridge, "_decl_times", {})
    monkeypatch.setattr(srv, "_USED_LOGIN_CODES", {})
    monkeypatch.setattr(srv, "_sign_in_failures", srv._RateLimiter())
    # The test client logs every request URL at INFO; that is the harness, not the server.
    quiet = {name: logging.getLogger(name).level for name in ("httpx", "httpx2", "httpcore")}
    for name in quiet:
        logging.getLogger(name).setLevel(logging.WARNING)
    # Pinned clock: one window for the whole test, so a minute boundary cannot double the cap.
    monkeypatch.setattr(srv, "_sign_in_refusal_audit",
                        srv._RateLimiter(max_keys=1, clock=lambda: 6000.0))
    monkeypatch.setattr(srv, "_sign_in_refusals_unaudited", 0)
    yield srv
    for name, level in quiet.items():
        logging.getLogger(name).setLevel(level)
    harness._cache.update(key=None, token="")
    browser_session.clear()


def _absent(secret: str, text: str) -> bool:
    """True when `secret` is not in `text`. Call as `ok = _absent(...)` then `assert ok`."""
    return bool(secret) and secret not in text


def _client(srv, *, addr=REMOTE, headers=None):
    from fastapi.testclient import TestClient

    return TestClient(srv.app, client=addr, follow_redirects=False, headers=headers or {})


def _code() -> str:
    return auth.mint_login_code(config.AUTH_TOKEN)


def _audit_text() -> str:
    path = Path(config.STATE_ROOT) / "audit" / "audit.jsonl"
    return path.read_text(encoding="utf-8") if path.exists() else ""


def _audit_entries(action: str):
    return [e for e in (json.loads(line) for line in _audit_text().splitlines() if line.strip())
            if e["action"] == action]


# --------------------------------------------------------------------------- a valid code
def test_a_valid_code_signs_in_once_and_redirects_to_a_clean_url(server):
    code = _code()
    with _client(server) as c:
        assert c.get("/api/status").status_code == 401           # remote, no credential yet
        r = c.get(f"/?login={code}")
        assert r.status_code == 303
        location = r.headers["location"]
        assert location.split("#", 1)[0] == "/", "the redirect must lead to /"
        ok = _absent(code, location) and "login=" not in location
        assert ok, "the code was left in Location"
        ok = _absent(config.AUTH_TOKEN, location)
        assert ok, "the token is in Location"
        cookie = r.headers.get("set-cookie", "")
        ok = _absent(code, cookie)
        assert f"{browser_session.COOKIE}=" in cookie and ok
        assert "httponly" in cookie.lower() and "samesite=strict" in cookie.lower()
        assert r.headers["cache-control"] == "no-store"
        assert r.headers["referrer-policy"] == "no-referrer"
        # The cookie set exactly as before authenticates the API, and the check value in the
        # fragment unlocks the session-only acts.
        assert c.get("/api/status").status_code == 200
        check = location.split(f"#{browser_session.FRAGMENT_KEY}=", 1)[1]
        who = c.get("/api/whoami", headers={browser_session.CHECK_HEADER: check}).json()
        assert who["auth_method"] == "session"
        assert c.get("/api/whoami").json()["auth_method"] == "session_cookie"
    with _client(server) as fresh:
        again = fresh.get(f"/?login={code}")
        assert again.status_code == 400 and "set-cookie" not in again.headers


def test_the_page_without_a_sign_in_query_keeps_the_same_origin_referrer_policy(server):
    with _client(server) as c:
        assert c.get("/").headers["referrer-policy"] == "same-origin"


# --------------------------------------------------------------------------- refused codes
def test_used_expired_and_garbage_codes_get_the_same_page_and_no_cookie(server, monkeypatch):
    used = _code()
    expired = _code()
    with _client(server) as c:
        assert c.get(f"/?login={used}").status_code == 303
    answers = []
    with _client(server) as c:
        answers.append(c.get(f"/?login={used}"))
        monkeypatch.setattr(server, "_sign_in_clock",
                            lambda: auth.time.time() + auth.LOGIN_TTL_S + 1)
        answers.append(c.get(f"/?login={expired}"))
        monkeypatch.setattr(server, "_sign_in_clock", auth.time.time)
        answers.append(c.get("/?login=garbage"))
        answers.append(c.get("/?login="))
        answers.append(c.get("/?login=" + used[:-1] + ("0" if used[-1] != "0" else "1")))
    for r in answers:
        assert r.status_code == 400
        assert "set-cookie" not in r.headers
        assert r.headers["cache-control"] == "no-store"
        assert r.headers["referrer-policy"] == "no-referrer"
        assert REFUSED_TITLE in r.text and "retrace login" in r.text
        assert "<script" not in r.text.lower()
    assert len({r.text for r in answers}) == 1, "the refusals must not be told apart"
    assert c.get("/api/status").status_code == 401


def test_the_expired_code_is_still_unused_inside_its_lifetime(server, monkeypatch):
    """Expiry is judged against the injected clock, not a side effect of the attempt."""
    code = _code()
    monkeypatch.setattr(server, "_sign_in_clock", lambda: auth.time.time() + auth.LOGIN_TTL_S + 1)
    with _client(server) as c:
        assert c.get(f"/?login={code}").status_code == 400
    monkeypatch.setattr(server, "_sign_in_clock", auth.time.time)
    with _client(server) as c:
        assert c.get(f"/?login={code}").status_code == 303


def test_a_code_minted_before_the_server_started_is_refused(server, monkeypatch):
    """The record of used codes is in memory only; without this a used code would work again
    after a restart."""
    code = _code()
    monkeypatch.setattr(server, "_SIGN_IN_NOT_BEFORE", int(auth.time.time()) + 5)
    with _client(server) as c:
        r = c.get(f"/?login={code}")
    assert r.status_code == 400 and "set-cookie" not in r.headers


def test_a_code_is_consumed_even_if_the_sign_in_then_fails(server, monkeypatch):
    code = _code()
    real_create = browser_session.create

    def broken():
        raise RuntimeError("session table unavailable")

    monkeypatch.setattr(browser_session, "create", broken)
    from fastapi.testclient import TestClient
    with TestClient(server.app, client=REMOTE, follow_redirects=False,
                    raise_server_exceptions=False) as failing:
        r = failing.get(f"/?login={code}")
        assert r.status_code == 500 and "set-cookie" not in r.headers
    monkeypatch.setattr(browser_session, "create", real_create)
    with _client(server) as c:
        r = c.get(f"/?login={code}")
    assert r.status_code == 400 and "set-cookie" not in r.headers, "a code must work only once"


def test_the_ten_minute_lifetime():
    assert auth.LOGIN_TTL_S == 600
    now = auth.time.time()
    code = auth.mint_login_code("k" * 40, now=now)
    assert auth.check_login_code(code, "k" * 40, {}, now=now + 599)
    assert not auth.check_login_code(code, "k" * 40, {}, now=now + 601)


def test_the_code_has_at_least_128_random_bits():
    nonces = {auth.mint_login_code("k" * 40).split(".")[1] for _ in range(50)}
    assert len(nonces) == 50
    assert all(len(n) * 4 >= 128 for n in nonces)


def test_the_mac_is_compared_in_constant_time(monkeypatch):
    calls = []
    real = auth.hmac.compare_digest

    def spy(a, b):
        calls.append((len(a), len(b)))
        return real(a, b)

    monkeypatch.setattr(auth.hmac, "compare_digest", spy)
    code = auth.mint_login_code("k" * 40)
    assert auth.check_login_code(code, "k" * 40, {})
    assert calls, "check_login_code must compare the MAC with hmac.compare_digest"
    calls.clear()
    forged = code[:-1] + ("0" if code[-1] != "0" else "1")
    assert not auth.check_login_code(forged, "k" * 40, {})
    assert calls, "a forged MAC must be refused by the constant-time compare"


# --------------------------------------------------------------------------- ?token= retired
@pytest.mark.parametrize("which", ["right", "wrong", "empty"])
def test_a_token_in_the_url_signs_nothing_in_and_explains_the_new_link(server, which):
    value = {"right": config.AUTH_TOKEN, "wrong": "not-the-token", "empty": ""}[which]
    with _client(server) as c:
        r = c.get("/", params={"token": value})
        assert r.status_code == 410
        assert "set-cookie" not in r.headers
        assert RETIRED_TITLE in r.text and "retrace login" in r.text
        assert "<script" not in r.text.lower()
        ok = not value or _absent(value, r.text)
        assert ok, "the page echoed the URL's token"
        assert r.headers["cache-control"] == "no-store"
        assert r.headers["referrer-policy"] == "no-referrer"
        assert c.get("/api/status").status_code == 401


def test_a_token_next_to_a_valid_code_signs_nothing_in_and_leaves_the_code_usable(server):
    code = _code()
    with _client(server) as c:
        r = c.get(f"/?token=x&login={code}")
        assert r.status_code == 410 and "set-cookie" not in r.headers
        assert c.get(f"/?login={code}").status_code == 303


def test_the_header_token_is_unchanged(server):
    with _client(server) as c:
        assert c.get("/api/projects").status_code == 401
        assert c.get("/api/projects", params={"token": config.AUTH_TOKEN}).status_code == 401
        assert c.get("/api/projects",
                     headers={"X-Reforge-Token": config.AUTH_TOKEN}).status_code == 200
        assert c.get("/api/projects", headers={"X-Reforge-Token": "wrong"}).status_code == 401


# --------------------------------------------------------------------------- the refresh route
def test_the_refresh_route_is_declared_with_a_session_only_permission(server):
    declared, policy = route_policy.lookup("POST", ROUTE)
    assert declared and policy == "settings:write"
    from reforge.identity import SESSION_ONLY, Permission
    assert Permission(policy) in SESSION_ONLY
    assert route_policy.undeclared(server.app.routes) == []


def test_the_refresh_route_needs_the_token_or_a_signed_in_tab(server):
    with _client(server) as anon:
        assert anon.post(ROUTE).status_code == 401
    with _client(server, addr=LOOPBACK) as loop:
        r = loop.post(ROUTE)
        assert r.status_code == 403, "loopback trust must not mint a session"
        assert "url" not in r.json()
    assert harness.ensure()
    with _client(server, addr=LOOPBACK,
                 headers={"X-Reforge-Token": harness.current()}) as h:
        assert h.post(ROUTE).status_code == 403, "the harness must not mint a session"
    # A session cookie without the tab's check value (replayed cookie): refused.
    with _client(server) as c:
        signed = c.get(f"/?login={_code()}")
        assert signed.status_code == 303
        assert c.post(ROUTE).status_code == 403
        check = signed.headers["location"].split(f"#{browser_session.FRAGMENT_KEY}=", 1)[1]
        ok = c.post(ROUTE, headers={browser_session.CHECK_HEADER: check})
        assert ok.status_code == 200 and ok.json()["url"]


def test_the_refresh_route_returns_a_working_single_use_code(server):
    with _client(server, headers={"X-Reforge-Token": config.AUTH_TOKEN}) as cli:
        r = cli.post(ROUTE)
    assert r.status_code == 200
    body = r.json()
    assert body["expires_in_s"] == auth.LOGIN_TTL_S
    assert r.headers["cache-control"] == "no-store"
    url = body["url"]
    ok = _absent(config.AUTH_TOKEN, url)
    assert url.startswith("http://") and "/?login=" in url and ok
    path = "/" + url.split("/", 3)[3]
    with _client(server) as browser:
        signed = browser.get(path)
        assert signed.status_code == 303 and browser.get("/api/status").status_code == 200
        assert browser.get(path).status_code == 400
    issued = _audit_entries("session.sign_in_code")
    assert len(issued) == 1 and issued[0]["outcome"] == "ok"


def test_the_refresh_route_refuses_when_authentication_is_off(server, monkeypatch):
    monkeypatch.setattr(config, "AUTH_REQUIRED", False)
    with _client(server, addr=LOOPBACK) as c:
        r = c.post(ROUTE)
    assert r.status_code == 409 and r.json()["error"]["code"] == "auth_disabled"
    assert "url" not in r.json()


# --------------------------------------------------------------------------- never logged
class _Capture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.lines = []

    def emit(self, record):
        if record.name.split(".")[0] in ("httpx", "httpx2", "httpcore"):
            return          # the test client's own request log: not the server's, not in prod
        try:
            self.lines.append(self.format(record))
        except Exception:
            self.lines.append(str(record.msg))


def test_codes_never_reach_the_log_or_the_audit_trail(server, capsys, monkeypatch):
    capture = _Capture()
    capture.setFormatter(logging.Formatter("%(name)s %(message)s"))
    root = logging.getLogger()
    loggers = [root, logging.getLogger("uvicorn.access"), logging.getLogger("reforge")]
    old_level = root.level
    for lg in loggers:
        lg.addHandler(capture)
    root.setLevel(logging.DEBUG)
    codes = []
    try:
        with _client(server, headers={"X-Reforge-Token": config.AUTH_TOKEN}) as cli:
            printed = capsys.readouterr()
            # The startup line goes to stdout only.
            started = [w for w in printed.out.split() if "/?login=" in w]
            assert started, "the startup link must be printed on stdout"
            assert "/?login=" not in printed.err
            codes += [w.split("?login=", 1)[1] for w in started]
            issued = cli.post(ROUTE).json()["url"]
            codes.append(issued.split("?login=", 1)[1])
        with _client(server) as browser:
            assert browser.get("/?login=" + codes[-1]).status_code == 303
            assert browser.get("/?login=" + codes[-1]).status_code == 400
            assert browser.get("/?login=" + codes[0] + "x").status_code == 400
            assert browser.get("/", params={"token": config.AUTH_TOKEN}).status_code == 410
    finally:
        for lg in loggers:
            lg.removeHandler(capture)
        root.setLevel(old_level)
    logged = "\n".join(capture.lines)
    trail = _audit_text()
    assert codes and all(len(c) > 40 for c in codes)
    leaky = sorted({line.split(" ", 1)[0] for line in capture.lines
                    if any(not _absent(code, line) for code in codes)})
    assert not leaky, "a sign-in code reached a log handler"
    ok = all(_absent(code, trail) for code in codes)
    assert ok, "a sign-in code reached the audit trail"
    ok = all(_absent(code.split(".")[1], logged + trail) for code in codes)
    assert ok, "a code's nonce was recorded"
    ok = _absent(config.AUTH_TOKEN, logged) and _absent(config.AUTH_TOKEN, trail)
    assert ok, "the access token was logged or audited"
    assert "?login=" not in logged
    refused = _audit_entries("session.sign_in")
    assert {e["detail"]["method"] for e in refused if e["outcome"] == "refused"} == {
        "one_time_link", "access_token_link_retired"}


def test_refusals_are_audited_with_bounded_volume(server):
    cap = server._SIGN_IN_REFUSALS_AUDITED_PER_MINUTE
    per_client = server._SIGN_IN_FAILURES_PER_MINUTE
    sent = 0
    for n in range(4):
        with _client(server, addr=(f"198.51.100.{n + 1}", 7)) as c:
            for i in range(per_client + 3):
                r = c.get(f"/?login=junk{i}")
                assert r.status_code == (400 if i < per_client else 429)
                sent += 1
    refused = [e for e in _audit_entries("session.sign_in") if e["outcome"] == "refused"]
    assert 1 <= len(refused) <= cap + 1, "refusals must not flood the trail"
    assert sent > 4 * per_client
    for e in refused:
        assert set(e["detail"]) == {"method", "client", "unaudited_before"}
