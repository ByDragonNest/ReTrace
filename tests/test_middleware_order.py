"""The middleware order is a control (server.py, the middleware-order block).

A security review found two docstrings contradicting the real registration order:

* `_request_policy` (rate limit, cross-origin) said it ran before authentication but sat inside
  `_auth_guard` and `_route_policy`, so it counted only authenticated requests: an
  unauthenticated flood or token guessing was answered 401 without any limit;
* `_observe` said it was outermost but sat inside authentication and the route policy, so the
  metrics never showed a 401 or a 403, which its own docstring says they must.

These tests pin the order itself and the behaviour that follows from it.
"""
from __future__ import annotations

import pytest

from reforge import config, observability
from reforge import harness as _harness_mod
from reforge.server import app

#: Outermost first. Starlette puts the last registered middleware at `user_middleware[0]` and
#: wraps the router in reverse, so this list is the order a request passes through.
_EXPECTED = [
    "_VersionPrefix",
    "_SecurityHeaders",
    "_observe",
    "_request_policy",
    "_auth_guard",
    "_route_policy",
    "_harness_gate",
    "_RequestBodyLimit",
]


def _names() -> list:
    names = []
    for m in app.user_middleware:
        dispatch = m.kwargs.get("dispatch")
        names.append(dispatch.__name__ if dispatch is not None else m.cls.__name__)
    return [n for n in names if n != "CORSMiddleware"]   # present only when configured


def test_the_middleware_stack_is_in_the_documented_order():
    assert _names() == _EXPECTED


def test_the_last_registered_middleware_is_the_outermost_in_this_starlette():
    """The order above is read under this rule; if a Starlette upgrade changed it, every layer
    would silently swap places, so the rule is checked against the installed version."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    seen = []
    probe = FastAPI()

    @probe.get("/")
    def root():
        return {}

    @probe.middleware("http")
    async def first(request, call_next):
        seen.append("first")
        return await call_next(request)

    @probe.middleware("http")
    async def second(request, call_next):
        seen.append("second")
        return await call_next(request)

    with TestClient(probe) as c:
        assert c.get("/").status_code == 200
    assert seen == ["second", "first"]


@pytest.fixture()
def door(tmp_path, monkeypatch):
    """A client factory on the workstation profile with authentication required and loopback NOT
    trusted, so a request with no credential is refused 401."""
    from fastapi.testclient import TestClient
    from reforge import server

    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(config, "AUTH_REQUIRED", True)
    monkeypatch.setattr(config, "AUTH_TRUST_LOCALHOST", False)
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "local")
    monkeypatch.setattr(config, "RATE_LIMIT_PER_MINUTE", 0)
    monkeypatch.delenv(_harness_mod.TOKEN_ENV, raising=False)
    _harness_mod._cache.update(key=None, token="")
    server._rate_limiter._hits.clear()
    clients = []

    def make(token: str = "", host: str = "127.0.0.1"):
        c = TestClient(app, client=(host, 5))
        if token:
            c.headers.update({"X-Reforge-Token": token})
        clients.append(c.__enter__())
        return c

    yield make
    for c in clients:
        c.__exit__(None, None, None)
    server._rate_limiter._hits.clear()
    _harness_mod._cache.update(key=None, token="")


def _limit(monkeypatch, n: int):
    from reforge import server

    monkeypatch.setattr(config, "RATE_LIMIT_PER_MINUTE", n)
    server._rate_limiter._hits.clear()


# --------------------------------------------------------------------------- rate limit
def test_unauthenticated_requests_are_counted_by_the_rate_limit(door, monkeypatch):
    """Before the fix every one of these was a 401: the limiter never saw them."""
    c = door()
    _limit(monkeypatch, 3)
    codes = [c.get("/api/projects").status_code for _ in range(5)]
    assert codes == [401, 401, 401, 429, 429]
    assert c.get("/api/projects").json()["error"]["code"] == "rate_limited"


def test_token_guessing_is_rate_limited(door, monkeypatch):
    c = door(token="not-the-token")
    _limit(monkeypatch, 2)
    codes = [c.get("/api/projects").status_code for _ in range(4)]
    assert codes == [401, 401, 429, 429]


def test_a_credential_less_flood_does_not_lock_out_the_signed_in_or_token_caller(
        door, monkeypatch):
    """Same address (loopback is everyone on a workstation), different buckets: a hostile page
    driving the browser sends neither the token header nor the SameSite=Strict cookie, so it can
    only exhaust the credential-less bucket."""
    flood = door()
    owner = door(token=config.AUTH_TOKEN)
    _limit(monkeypatch, 3)
    for _ in range(6):
        flood.get("/api/projects")
    assert flood.get("/api/projects").status_code == 429
    assert owner.get("/api/projects").status_code == 200


def test_the_rate_key_names_the_presented_credential_kind():
    from types import SimpleNamespace

    from reforge import browser_session, server

    def req(headers=None, cookies=None, host="127.0.0.1"):
        return SimpleNamespace(client=SimpleNamespace(host=host), headers=headers or {},
                               cookies=cookies or {})

    assert server._rate_key(req()) == "127.0.0.1|none"
    assert server._rate_key(req(headers={"X-Reforge-Token": "x"})) == "127.0.0.1|token"
    assert server._rate_key(req(cookies={browser_session.COOKIE: "s"})) == "127.0.0.1|session"
    assert server._rate_key(req(host="203.0.113.9")) == "203.0.113.9|none"


def test_a_cross_site_write_is_refused_before_authentication_and_not_counted(door, monkeypatch):
    """403 `cross_origin_denied` even without a credential (it used to be 401), and a hostile page
    cannot spend the bucket with writes."""
    c = door()
    _limit(monkeypatch, 2)
    for _ in range(4):
        r = c.post("/api/projects", json={"name": "x"}, headers={"Origin": "https://evil.example"})
        assert r.status_code == 403
        assert r.json()["error"]["code"] == "cross_origin_denied"
    assert c.get("/api/projects").status_code == 401          # the bucket is untouched


# --------------------------------------------------------------------------- metrics
def _count(status: str, route: str) -> float:
    counters = observability.METRICS.snapshot()["counters"]
    return sum(v for k, v in counters.items()
               if k.startswith("retrace_http_requests_total{")
               and f'status="{status}"' in k and f'route="{route}"' in k)


def test_metrics_record_authentication_refusals(door):
    c = door()
    before = _count("401", "/api/projects")
    assert c.get("/api/projects").status_code == 401
    assert _count("401", "/api/projects") == before + 1


def test_metrics_record_route_policy_refusals(door):
    """The harness token lacks `settings:write`: the route policy answers 403."""
    _harness_mod.ensure()
    c = door(token=_harness_mod.current())
    before = _count("403", "/api/settings")
    r = c.post("/api/settings", json={})
    assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden"
    assert _count("403", "/api/settings") == before + 1


def test_metrics_record_rate_limit_refusals(door, monkeypatch):
    c = door()
    _limit(monkeypatch, 1)
    c.get("/api/projects")
    before = _count("429", "/api/projects")
    assert c.get("/api/projects").status_code == 429
    assert _count("429", "/api/projects") == before + 1


def test_refusals_carry_the_correlation_id(door):
    r = door().get("/api/projects", headers={"X-Correlation-Id": "cid-123"})
    assert r.status_code == 401
    assert r.headers.get("X-Correlation-Id") == "cid-123"


# --------------------------------------------------------------------------- body limit
def test_an_oversized_body_without_a_credential_is_still_401(door):
    """The body limit stays inside authentication on purpose: nothing is buffered for a caller
    who may not reach the route."""
    from reforge import server

    big = b"x" * (server.MAX_JSON_BODY_BYTES + 1)
    r = door().post("/api/projects", content=big, headers={"Content-Type": "application/json"})
    assert r.status_code == 401
