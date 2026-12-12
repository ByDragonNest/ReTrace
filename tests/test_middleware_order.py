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


def _session_client(door):
    from reforge import browser_session

    sid, _check = browser_session.create()
    c = door()
    c.cookies.set(browser_session.COOKIE, sid)
    return c


def test_a_flood_with_no_or_junk_credentials_does_not_lock_out_real_callers(door, monkeypatch):
    """Same address (loopback is everyone on a workstation; NAT and proxies share one too).
    Junk tokens, junk cookies and no credential at all land in `anon`; the access-token caller
    and the signed-in session keep their own buckets. On the first cut (bucketing by the
    presented, unchecked kind) a junk token put the token caller on 429."""
    from reforge import browser_session

    junk_token = door(token="not-the-token")
    junk_cookie = door()
    junk_cookie.cookies.set(browser_session.COOKIE, "not-a-session")
    bare = door()
    owner = door(token=config.AUTH_TOKEN)
    signed_in = _session_client(door)
    _limit(monkeypatch, 3)
    for flood in (junk_token, junk_cookie, bare):
        for _ in range(4):
            flood.get("/api/projects")
    for flood in (junk_token, junk_cookie, bare):
        assert flood.get("/api/projects").status_code == 429
    assert owner.get("/api/projects").status_code == 200
    assert signed_in.get("/api/projects").status_code == 200


def test_the_rate_key_buckets_on_the_verified_credential(door, monkeypatch):
    from types import SimpleNamespace

    from reforge import browser_session, server

    def req(headers=None, cookies=None, host="127.0.0.1"):
        return SimpleNamespace(client=SimpleNamespace(host=host), headers=headers or {},
                               cookies=cookies or {})

    sid, _ = browser_session.create()
    _harness_mod.ensure()
    assert server._rate_key(req()) == "127.0.0.1|anon"
    assert server._rate_key(req(headers={"X-Reforge-Token": "junk"})) == "127.0.0.1|anon"
    assert server._rate_key(req(headers={"X-Reforge-Token": config.AUTH_TOKEN})) == "127.0.0.1|token"
    assert server._rate_key(req(headers={"X-Reforge-Token": _harness_mod.current()})) \
        == "127.0.0.1|token"
    assert server._rate_key(req(cookies={browser_session.COOKIE: "junk"})) == "127.0.0.1|anon"
    key = server._rate_key(req(cookies={browser_session.COOKIE: sid}))
    assert key.startswith("127.0.0.1|session:") and sid not in key
    # A bearer is its own kind under OIDC only (presence: the JWT is checked by `_auth_guard`).
    bearer = {"authorization": "Bearer abc.def.ghi"}
    assert server._rate_key(req(headers=bearer)) == "127.0.0.1|anon"
    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "oidc_bearer")
    assert server._rate_key(req(headers=bearer)) == "127.0.0.1|bearer"
    assert server._rate_key(req(headers={"authorization": "Basic x"})) == "127.0.0.1|anon"


def test_the_client_address_is_validated_and_ipv6_is_bucketed_by_its_64():
    from reforge.server import _client_bucket

    assert _client_bucket("203.0.113.9") == "203.0.113.9"
    assert _client_bucket("2001:db8:1:2:aaaa::1") == _client_bucket("2001:db8:1:2:bbbb::9") \
        == "2001:db8:1:2::/64"
    assert _client_bucket("2001:db8:1:3::1") != _client_bucket("2001:db8:1:2::1")
    assert _client_bucket("::ffff:192.0.2.1") == "192.0.2.1"
    assert _client_bucket("fe80::1%en0") == "fe80::/64"
    for junk in ("testclient", "", "unknown", "127.0.0.1|token", "../../x"):
        assert _client_bucket(junk) == "non-ip"


def test_the_limiter_tracks_at_most_its_cap_then_shares_an_overflow_bucket():
    from reforge.server import _RateLimiter

    limiter = _RateLimiter(max_keys=3)
    for i in range(3):
        assert limiter.allow(f"k{i}", 2)
    assert limiter.allow("new-1", 2) and limiter.allow("new-2", 2)
    assert not limiter.allow("new-3", 2)          # the overflow bucket is spent
    assert len(limiter._hits) == 4 and limiter._hits[_RateLimiter.OVERFLOW] == 3
    assert limiter.allow("k0", 2)                  # a tracked key keeps its own bucket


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


def test_cross_site_refusals_are_audited_once_per_origin_per_minute(door, monkeypatch):
    from reforge import server

    events = []
    monkeypatch.setattr(server.audit, "record", lambda action, **kw: events.append((action, kw)))
    monkeypatch.setattr(server, "_cross_origin_audit", server._CrossOriginAudit(max_origins=2))
    c = door()
    for _ in range(5):
        assert c.post("/api/settings", json={},
                      headers={"Origin": "https://evil.example"}).status_code == 403
    c.post("/api/projects", json={"name": "x"}, headers={"Origin": "https://other.example"})
    c.post("/api/projects", json={"name": "x"}, headers={"Origin": "https://third.example"})
    c.post("/api/projects", json={"name": "x"}, headers={"Origin": "https://fourth.example"})
    c.post("/api/projects", json={"name": "x"},
           headers={"Origin": "https://" + "a" * 300 + ".example"})
    denied = [kw for action, kw in events if action == "cross_origin.denied"]
    assert len(denied) == 3          # evil, other, then every further origin as one "(other)"
    first = denied[0]
    assert first["origin"] == "https://evil.example" and first["method"] == "POST"
    assert first["path"] == "/api/settings" and first["session_only"] is True
    assert first["outcome"] == "denied"
    assert denied[1]["path"] == "/api/projects" and denied[1]["session_only"] is False
    assert denied[2]["origin"] == "(other)"
    assert all(len(kw["origin"]) <= 120 for kw in denied)


def test_repeats_are_carried_to_the_next_minutes_first_event(monkeypatch):
    from reforge import server

    agg = server._CrossOriginAudit()
    clock = [600.0]
    monkeypatch.setattr(server.time, "time", lambda: clock[0])
    assert agg.note("https://e") == {"origin": "https://e", "repeats_previous_minute": 0}
    assert agg.note("https://e") is None and agg.note("https://e") is None
    clock[0] += 60
    assert agg.note("https://e") == {"origin": "https://e", "repeats_previous_minute": 2}
    assert agg.note("x" * 500)["origin"] == "x" * 120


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


@pytest.mark.parametrize("offered", ["a" * 65, "has space", "x<script>", "line\\nbreak", ""])
def test_an_invalid_correlation_id_is_replaced(door, offered):
    r = door().get("/api/projects", headers={"X-Correlation-Id": offered} if offered else {})
    got = r.headers.get("X-Correlation-Id")
    assert got and got != offered
    assert server_correlation_ok(got)


def server_correlation_ok(value: str) -> bool:
    from reforge import server
    return bool(server._CORRELATION_ID.fullmatch(value))


def test_the_metrics_method_label_is_from_a_fixed_set(door):
    from reforge.server import _metric_method

    assert _metric_method("get") == "GET" and _metric_method("PATCH") == "PATCH"
    assert _metric_method("BREW") == "OTHER" and _metric_method("") == "OTHER"
    door().request("BREW", "/api/projects")
    counters = observability.METRICS.snapshot()["counters"]
    assert not any('method="BREW"' in k for k in counters)
    assert any(k.startswith("retrace_http_requests_total{") and 'method="OTHER"' in k
               for k in counters)


def test_availability_leaves_refusals_out():
    """A refusal flood reaches the metrics now; it must not make availability look better."""
    from reforge.observability import METRICS, service_level_indicators

    METRICS.reset()
    for _ in range(9):
        METRICS.increment("retrace_http_requests_total", route="/a", method="GET", status="200")
    METRICS.increment("retrace_http_requests_total", route="/a", method="GET", status="500")
    assert service_level_indicators()["api_availability"] == 0.9
    for status in ("401", "403", "429"):
        for _ in range(300):
            METRICS.increment("retrace_http_requests_total", route="/a", method="GET",
                              status=status)
    sli = service_level_indicators()
    assert sli["api_availability"] == 0.9
    assert sli["sample_sizes"]["http_requests"] == 10
    METRICS.reset()


# --------------------------------------------------------------------------- body limit
def test_an_oversized_body_without_a_credential_is_still_401(door):
    """The body limit stays inside authentication on purpose: nothing is buffered for a caller
    who may not reach the route."""
    from reforge import server

    big = b"x" * (server.MAX_JSON_BODY_BYTES + 1)
    r = door().post("/api/projects", content=big, headers={"Content-Type": "application/json"})
    assert r.status_code == 401
