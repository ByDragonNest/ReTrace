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
    "_HostAllowlist",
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
    # A pinned window: a minute rolling over mid-test would reset the counts these tests read.
    frozen = server.time.time()
    monkeypatch.setattr(server, "_rate_limiter", server._RateLimiter(clock=lambda: frozen))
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
    server._rate_limiter._foreign.clear()
    _harness_mod._cache.update(key=None, token="")


def _limit(monkeypatch, n: int):
    from reforge import server

    monkeypatch.setattr(config, "RATE_LIMIT_PER_MINUTE", n)
    server._rate_limiter._hits.clear()
    server._rate_limiter._foreign.clear()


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
    # Hardening item 4: the harness token has its own bucket (it shared `token` with the
    # analyst's CLI, so a busy harness could rate-limit the CLI on the same address).
    assert server._rate_key(req(headers={"X-Reforge-Token": _harness_mod.current()})) \
        == "127.0.0.1|harness"
    assert server._rate_key(req(cookies={browser_session.COOKIE: "junk"})) == "127.0.0.1|anon"
    key = server._rate_key(req(cookies={browser_session.COOKIE: sid}))
    assert key.startswith("127.0.0.1|session:") and sid not in key
    # A bearer is its own kind under OIDC only (presence: the JWT is checked by `_auth_guard`).
    bearer = {"authorization": "Bearer abc.def.ghi"}
    assert server._rate_key(req(headers=bearer)) == "127.0.0.1|anon"
    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "oidc_bearer")
    assert server._rate_key(req(headers=bearer)) == "127.0.0.1|bearer"
    assert server._rate_key(req(headers={"authorization": "Basic x"})) == "127.0.0.1|anon"


def test_a_busy_harness_does_not_rate_limit_the_analysts_cli(door, monkeypatch):
    """Hardening item 4: same address, both credentials verified constant-time, two buckets.
    The harness spending its bucket leaves the CLI's untouched, and the other way round; a
    junk token still lands in `anon`, never in either."""
    _harness_mod.ensure()
    harness = door(token=_harness_mod.current())
    cli = door(token=config.AUTH_TOKEN)
    junk = door(token="not-the-token")
    _limit(monkeypatch, 3)
    codes = [harness.get("/api/projects").status_code for _ in range(5)]
    assert codes[3:] == [429, 429] and 429 not in codes[:3], codes
    assert cli.get("/api/projects").status_code == 200
    for _ in range(4):
        cli.get("/api/projects")
    assert cli.get("/api/projects").status_code == 429
    for _ in range(4):
        junk.get("/api/projects")
    from reforge import server

    hits = server._rate_limiter._hits
    assert hits["127.0.0.1|harness"] == 5 and hits["127.0.0.1|token"] == 6
    assert hits["127.0.0.1|anon"] == 4


def test_the_harness_token_is_verified_constant_time_and_audited_at_once(monkeypatch):
    """`harness` is a verified kind like `token`: decided by `auth._same` (constant time), so a
    near miss is `anon`, and a cross-site refusal carrying it is recorded at once (it cannot be
    forged to fill the cap; the event names the kind)."""
    from types import SimpleNamespace

    from reforge import auth, server

    _harness_mod.ensure()
    real = _harness_mod.current()
    compared = []
    original = auth._same

    def spy(provided, expected):
        compared.append(expected)
        return original(provided, expected)

    monkeypatch.setattr(server._auth, "_same", spy)

    def req(token):
        return SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"),
                               headers={"X-Reforge-Token": token}, cookies={})

    assert server._verified_credential(req(real)) == "harness"
    assert real in compared
    assert server._verified_credential(req(real[:-1] + ("x" if real[-1] != "x" else "y"))) == ""
    assert "harness" in server._CrossOriginAudit.AUDITED_AT_ONCE
    notes = server._CrossOriginAudit().note("https://evil.example", "harness")
    assert notes["verified"] == {"origin": "https://evil.example", "credential": "harness"}
    assert notes["aggregate"] is None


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


def _denied(events):
    return [kw for action, kw in events if action == "cross_origin.denied"]


@pytest.fixture()
def recorded(monkeypatch):
    """Audit writes captured in memory, a fresh aggregator and a controllable clock."""
    from reforge import server

    events = []
    clock = [6000.0]
    monkeypatch.setattr(server.audit, "record", lambda action, **kw: events.append((action, kw)))
    monkeypatch.setattr(server, "_cross_origin_audit", server._CrossOriginAudit())
    monkeypatch.setattr(server.time, "time", lambda: clock[0])
    return events, clock


def test_a_credential_less_origin_rotating_flood_writes_one_audit_event_per_minute(door, recorded):
    """The regression: one event per origin per minute let an unauthenticated client rotating
    Origin append ~257 fsynced entries a minute to the never-pruned trail. Now the whole flood is
    one aggregate event, and its counts arrive with the next minute's."""
    events, clock = recorded
    c = door()
    for i in range(300):
        r = c.post("/api/settings", json={}, headers={"Origin": f"https://evil{i}.example"})
        assert r.status_code == 403 and r.json()["error"]["code"] == "cross_origin_denied"
    denied = _denied(events)
    assert len(denied) == 1
    first = denied[0]
    assert first["aggregate"] is True and first["credential"] == "none"
    assert first["origin"] == "https://evil0.example" and first["method"] == "POST"
    assert first["path"] == "/api/settings" and first["session_only"] is True
    assert first["outcome"] == "denied" and first["earlier"] is None

    clock[0] += 60
    # The first request of any kind after the roll-over flushes the minute's counts, even a read.
    assert c.get("/api/projects").status_code == 401
    denied = _denied(events)
    assert len(denied) == 2
    second = denied[1]
    assert second["aggregate"] is True and second["flush"] is True and "path" not in second
    earlier = second["earlier"]
    assert earlier["refused"] == 300
    assert earlier["distinct_origins"] == 256 and earlier["distinct_origins_capped"] is True
    assert len(earlier["top_origins"]) == 5
    assert earlier["top_origins"][0] == {"origin": "(other)", "count": 44}
    assert earlier["verified_over_cap"] == 0 and earlier["since"] == 6000.0
    for i in range(3):            # this minute's aggregate is spent by the flush: counted only
        c.post("/api/projects", json={"name": "x"}, headers={"Origin": "https://late.example"})
    assert len(_denied(events)) == 2

    clock[0] += 60
    c.post("/api/projects", json={"name": "x"}, headers={"Origin": "https://x" + "a" * 300})
    third = _denied(events)[2]
    assert third["flush"] is True
    assert third["earlier"]["refused"] == 3
    assert third["earlier"]["top_origins"] == [{"origin": "https://late.example", "count": 3}]
    assert len(_denied(events)) == 3        # the flush spent this minute's aggregate too


def test_a_trigger_is_counted_in_the_next_totals(monkeypatch):
    from reforge import server

    agg = server._CrossOriginAudit()
    clock = [600.0]
    monkeypatch.setattr(server.time, "time", lambda: clock[0])
    first = agg.note("https://" + "a" * 300)
    assert first["aggregate"]["earlier"] is None and len(first["aggregate"]["origin"]) == 120
    clock[0] += 60
    assert agg.note("https://b")["aggregate"]["earlier"]["refused"] == 1


def test_a_forged_bearer_under_oidc_is_counted_not_audited_at_once(door, recorded, monkeypatch):
    """Presence of a bearer is not verification (the JWT is checked by `_auth_guard`): a forged
    one must not fill the immediate-audit cap with misleading `credential: bearer` entries."""
    events, clock = recorded
    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "oidc_bearer")
    c = door()
    c.headers.update({"Authorization": "Bearer junk"})
    for minute in range(3):
        for i in range(100):
            c.post("/api/settings", json={}, headers={"Origin": f"https://m{minute}-{i}.example"})
        assert len(_denied(events)) == minute + 1          # exactly one write per minute
        clock[0] += 60
    denied = _denied(events)
    assert all(kw["aggregate"] is True for kw in denied)
    assert not any(kw.get("credential") == "bearer" and not kw.get("aggregate") for kw in denied)
    assert denied[1]["earlier"]["refused"] == 100 and denied[1]["earlier"]["verified_over_cap"] == 0
    # The rate-limit buckets are unchanged (a bearer keeps its own): pinned by
    # test_the_rate_key_buckets_on_the_verified_credential.


def test_an_over_cap_session_refusal_never_puts_the_session_in_the_trail(door, recorded,
                                                                          monkeypatch):
    from reforge import server

    events, clock = recorded
    monkeypatch.setattr(server, "_cross_origin_audit", server._CrossOriginAudit(max_verified=1))
    signed_in = _session_client(door)
    from reforge import browser_session

    sid = signed_in.cookies.get(browser_session.COOKIE)
    assert sid
    for i in range(5):
        signed_in.post("/api/projects", json={"name": "x"},
                       headers={"Origin": f"https://e{i}.example"})
    clock[0] += 60
    door().get("/api/projects")                       # flushes the over-cap count
    server._flush_cross_origin(force=True)
    denied = _denied(events)
    assert any(kw.get("flush") and kw["earlier"]["verified_over_cap"] == 4 for kw in denied)
    import hashlib
    digest = hashlib.sha256(sid.encode()).hexdigest()[:16]
    trail = repr(denied)
    assert sid not in trail and digest not in trail and "session:" not in trail


def test_shutdown_flushes_pending_counts_even_when_the_minute_is_spent(recorded):
    from reforge import server

    events, _clock = recorded
    agg = server._cross_origin_audit
    agg.note("https://a")
    agg.note("https://b")
    assert agg.flush() is None                        # this minute's aggregate is spent
    server._flush_cross_origin(force=True)
    flushed = _denied(events)
    assert len(flushed) == 1 and flushed[0]["earlier"]["refused"] == 2
    server._flush_cross_origin(force=True)            # nothing pending: nothing written
    assert len(_denied(events)) == 1


def test_the_lifespan_flushes_on_shutdown(tmp_path, monkeypatch, recorded):
    from fastapi.testclient import TestClient

    from reforge import server

    events, _clock = recorded
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    with TestClient(app):
        server._cross_origin_audit.note("https://a")
        server._cross_origin_audit.note("https://b")
    assert [kw.get("flush") for kw in _denied(events)] == [True]


def test_windows_only_move_forward(monkeypatch):
    """A clock stepped back must not reopen a spent minute (nor wipe rate-limit counts)."""
    from reforge import server

    clock = [6000.0]
    monkeypatch.setattr(server.time, "time", lambda: clock[0])
    agg = server._CrossOriginAudit()
    assert agg.note("https://a")["aggregate"] is not None
    clock[0] -= 3600
    assert agg.note("https://a")["aggregate"] is None
    limiter = server._RateLimiter()
    clock[0] = 6000.0
    assert limiter.allow("k", 1) and not limiter.allow("k", 1)
    clock[0] -= 3600
    assert not limiter.allow("k", 1)
    clock[0] = 6060.0
    assert limiter.allow("k", 1)


def test_concurrent_notes_write_one_aggregate_and_at_most_the_verified_cap(monkeypatch):
    import threading

    from reforge import server

    monkeypatch.setattr(server.time, "time", lambda: 6000.0)     # one minute, deterministically
    agg = server._CrossOriginAudit(max_verified=10)
    results, start = [], threading.Barrier(16)

    def worker(n):
        start.wait()
        for i in range(200):
            results.append(agg.note(f"https://w{n}-{i}", "token" if i % 2 else ""))

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    aggregates = [r["aggregate"] for r in results if r["aggregate"]]
    verified = [r["verified"] for r in results if r["verified"]]
    assert len(results) == 16 * 200
    assert len(aggregates) == 1 and len(verified) == 10
    # Every refusal is accounted for: written at once, or counted for the next summary.
    assert len(verified) + agg._carry["refused"] + agg._carry["verified_over_cap"] == 16 * 200
    assert agg._carry["refused"] == 16 * 100 and agg._carry["verified_over_cap"] == 16 * 100 - 10


def test_a_same_site_port_flood_with_a_live_session_is_aggregated_not_audited_at_once(
        door, recorded):
    """The regression: a page on another port of this host is same-site, so the browser sends
    the SameSite=Strict session cookie; every refusal named a live session and was written at
    once, up to the 60/min global cap (fsynced, never pruned), spending it for genuine events.
    Now only the first refusal per origin per hour is written at once (one detailed entry each);
    the rest take the counted path, <= 1 aggregate a minute, and the totals still say how many
    there were and from where."""
    events, clock = recorded
    signed_in = _session_client(door)
    origins = ("http://testserver:5173", "http://testserver:3000")
    for minute in range(3):
        for i in range(100):
            # TestClient's Host is `testserver`: same host, another port, as a 127.0.0.1 page.
            hdrs = {"Origin": origins[i % 2]}
            if i % 4 == 1:
                hdrs["Sec-Fetch-Site"] = "same-site"
            r = signed_in.post("/api/projects", json={"name": "x"}, headers=hdrs)
            assert r.status_code == 403 and r.json()["error"]["code"] == "cross_origin_denied"
        aggregates = [kw for kw in _denied(events) if kw.get("aggregate")]
        assert len(aggregates) <= minute + 1               # at most one aggregate per minute
        clock[0] += 60
    from reforge import server
    server._flush_cross_origin(force=True)
    denied = _denied(events)
    at_once = [kw for kw in denied if not kw.get("aggregate")]
    assert sorted(kw["origin"] for kw in at_once) == sorted(origins)   # one per origin per hour
    assert all(kw["same_site"] is True and kw["credential"] == "session" for kw in at_once)
    aggregates = [kw for kw in denied if kw.get("aggregate")]
    assert aggregates[0]["same_site"] is True and aggregates[0]["earlier"] is None
    assert sum(kw["earlier"]["same_site_session"] for kw in aggregates if kw["earlier"]) == 298
    assert all(kw["earlier"]["verified_over_cap"] == 0 for kw in aggregates if kw["earlier"])
    first_totals = aggregates[1]["earlier"]
    assert first_totals["same_site_session"] == 98 and first_totals["refused"] == 0
    assert {o["origin"]: o["count"] for o in first_totals["same_site_origins"]} == {
        origins[0]: 49, origins[1]: 49}
    assert "session:" not in repr(denied)

    # The global cap is untouched by the flood: a genuine cross-site event is still at once.
    owner = door(token=config.AUTH_TOKEN)
    owner.post("/api/projects", json={"name": "x"}, headers={"Origin": "https://evil.example"})
    last = _denied(events)[-1]
    assert last["credential"] == "token" and "aggregate" not in last

    # A new hour: one more detailed entry per origin.
    clock[0] += 3600
    signed_in.post("/api/projects", json={"name": "x"}, headers={"Origin": origins[0]})
    assert [kw for kw in _denied(events) if not kw.get("aggregate")][-1]["origin"] == origins[0]


def test_a_sibling_subdomain_session_refusal_stays_on_the_at_once_path(door, recorded):
    """Same-site but another host (a sibling subdomain behind a tunnel): not downgraded, bounded
    by the per-origin cap (5) and the global cap."""
    events, _clock = recorded
    signed_in = _session_client(door)
    for _ in range(20):
        signed_in.post("/api/projects", json={"name": "x"},
                       headers={"Origin": "https://other.example.com",
                                "Sec-Fetch-Site": "same-site"})
    at_once = [kw for kw in _denied(events) if not kw.get("aggregate")]
    assert len(at_once) == 5 and all("same_site" not in kw for kw in at_once)
    assert all(kw["credential"] == "session" for kw in at_once)


def test_same_site_is_decided_by_sec_fetch_site_or_the_origin_port():
    from types import SimpleNamespace

    from reforge import server

    def req(headers):
        return SimpleNamespace(headers={"host": "127.0.0.1:8000", **headers})

    assert server._same_site_refusal(req({"origin": "http://127.0.0.1:5173"}))
    assert server._same_site_refusal(req({"origin": "http://127.0.0.1"}))
    assert server._same_site_refusal(req({"origin": "http://127.0.0.1:5173",
                                          "sec-fetch-site": "Same-Site"}))
    # Sec-Fetch-Site, when present, decides alone: cross-site is never downgraded.
    assert not server._same_site_refusal(req({"origin": "https://127.0.0.1:8443",
                                              "sec-fetch-site": "cross-site"}))
    # Only another port on this host: a sibling subdomain is not matched.
    assert not server._same_site_refusal(req({"sec-fetch-site": "same-site"}))
    assert not server._same_site_refusal(SimpleNamespace(headers={
        "host": "retrace.example.com", "origin": "https://other.example.com",
        "sec-fetch-site": "same-site"}))
    assert not server._same_site_refusal(req({"origin": "https://evil.example"}))
    assert not server._same_site_refusal(req({"origin": "https://evil.example",
                                              "sec-fetch-site": "cross-site"}))
    assert not server._same_site_refusal(req({"origin": "http://localhost:5173"}))
    assert not server._same_site_refusal(req({"origin": "http://127.0.0.1:8000"}))
    assert not server._same_site_refusal(req({"origin": "http://127.0.0.1:99999"}))
    assert not server._same_site_refusal(req({"origin": "null"}))
    assert not server._same_site_refusal(req({}))


def test_only_an_ambient_credential_is_downgraded_on_a_same_site_refusal(monkeypatch):
    """A token or the harness token is not attached by the browser: a same-site refusal that
    carries one still means the credential was handed to a page, so it is audited at once."""
    from reforge import server

    monkeypatch.setattr(server.time, "time", lambda: 6000.0)
    agg = server._CrossOriginAudit()
    for kind in ("token", "harness"):
        for _ in range(3):
            notes = agg.note("http://127.0.0.1:5173", kind, same_site=True)
            assert notes["verified"] == {"origin": "http://127.0.0.1:5173", "credential": kind}
    notes = agg.note("https://evil.example", "session:abcd", same_site=False)
    assert notes["verified"] == {"origin": "https://evil.example", "credential": "session"}
    first = agg.note("http://127.0.0.1:5173", "session:abcd", same_site=True)
    assert first["verified"] == {"origin": "http://127.0.0.1:5173", "credential": "session",
                                 "same_site": True}
    notes = agg.note("http://127.0.0.1:5173", "session:abcd", same_site=True)
    assert notes["verified"] is None and notes["aggregate"]["same_site"] is True


def test_the_first_same_site_entry_per_hour_is_bounded(monkeypatch):
    """At most `max_same_site_origins` origins get a detailed entry per hour (rotating ports
    cannot buy unbounded at-once writes); the rest are counted. A first that misses the caps is
    counted as same-site and keeps its origin's chance."""
    from reforge import server

    clock = [7200.0]
    monkeypatch.setattr(server.time, "time", lambda: clock[0])
    agg = server._CrossOriginAudit(max_same_site_origins=3, max_verified=60)
    results = [agg.note(f"http://127.0.0.1:{5000 + i}", "session:x", same_site=True)
               for i in range(10)]
    assert sum(1 for r in results if r["verified"]) == 3
    assert len(agg._same_site_seen) == 3
    assert agg._carry["same_site_session"] == 7 and agg._carry["verified_over_cap"] == 0
    full = server._CrossOriginAudit(max_verified=0)
    assert full.note("http://127.0.0.1:1", "session:x", same_site=True)["verified"] is None
    assert not full._same_site_seen and full._carry["same_site_session"] == 1
    clock[0] -= 3600                                   # a clock step back reopens nothing
    assert agg.note("http://127.0.0.1:9999", "session:x", same_site=True)["verified"] is None
    clock[0] = 7200.0 + 3600
    assert agg.note("http://127.0.0.1:5000", "session:x", same_site=True)["verified"]


def test_one_origin_cannot_spend_the_global_cap(monkeypatch):
    """At most `max_per_origin` at-once events per (credential kind, origin) per minute; the
    overflow is counted (`verified_over_cap`, of which `verified_over_origin_cap`), and another
    origin or kind still gets through in the same minute."""
    from reforge import server

    clock = [6000.0]
    monkeypatch.setattr(server.time, "time", lambda: clock[0])
    agg = server._CrossOriginAudit(max_verified=60, max_per_origin=5)
    results = [agg.note("https://loud.example", "token") for _ in range(100)]
    assert sum(1 for r in results if r["verified"]) == 5
    assert sum(1 for r in results if r["aggregate"]) == 1      # the first overflow
    assert agg.note("https://other.example", "token")["verified"] is not None
    assert agg.note("https://loud.example", "harness")["verified"] is not None
    assert agg.note("https://loud.example", "session:x")["verified"] is not None
    clock[0] += 60
    flushed = agg.flush()
    assert flushed["earlier"]["verified_over_cap"] == 95
    assert flushed["earlier"]["verified_over_origin_cap"] == 95
    # A new minute reopens the per-origin allowance (forward-only windows unchanged).
    assert agg.note("https://loud.example", "token")["verified"] is not None


def test_the_global_cap_still_holds_across_origins(monkeypatch):
    from reforge import server

    monkeypatch.setattr(server.time, "time", lambda: 6000.0)
    agg = server._CrossOriginAudit(max_verified=10, max_per_origin=5)
    loud = [agg.note("https://loud.example", "token") for _ in range(8)]   # 5 at once, 3 over
    results = loud + [agg.note(f"https://o{i % 7}.example", "token") for i in range(192)]
    assert sum(1 for r in results if r["verified"]) == 10
    assert sum(1 for r in results if r["aggregate"]) == 1
    assert agg._carry["verified_over_cap"] == 190
    # Below the global cap the overflow came from the per-origin cap; past it, from the global.
    assert agg._carry["verified_over_origin_cap"] == 3
    assert len(agg._per_origin) <= 10


# --------------------------------------------------------------------------- foreign-origin buckets
def _spa_client(door):
    """The signed-in SPA: the session cookie AND its check value, as app.js's fetch wrapper
    sends it on every /api/ call."""
    from reforge import browser_session

    sid, check = browser_session.create()
    c = door()
    c.cookies.set(browser_session.COOKIE, sid)
    c.headers.update({browser_session.CHECK_HEADER: check})
    return c


def test_a_foreign_page_carrying_the_session_cannot_lock_the_spa_out(door, monkeypatch):
    """The residual: a page on another port of 127.0.0.1 is same-site, so the browser sends the
    SameSite=Strict session cookie with its GETs; they drew from the SPA's own session bucket
    and 1000 of them put the SPA on 429. Now they draw from the foreign bucket."""
    from reforge import browser_session, server

    spa = _spa_client(door)
    hostile = door()                                   # the same browser, the cookie only
    hostile.cookies.set(browser_session.COOKIE, spa.cookies.get(browser_session.COOKIE))
    _limit(monkeypatch, 30)
    hdrs = {"Origin": "http://127.0.0.1:9999"}
    codes = [hostile.get("/api/projects", headers=hdrs).status_code for _ in range(1000)]
    # The foreign bucket itself throttles: exactly the limit gets through.
    assert codes.count(200) == 30 and codes.count(429) == 970 and codes[:30] == [200] * 30
    # The same-origin SPA, however it presents itself, is in the owner bucket and unthrottled.
    for h in ({}, {"Sec-Fetch-Site": "same-origin"}, {"Sec-Fetch-Site": "none"},
              {"Origin": "http://testserver"}, {"Origin": ""}):
        for _ in range(5):
            assert spa.get("/api/projects", headers=h).status_code == 200, h
    owner_keys = [k for k in server._rate_limiter._hits if "|session:" in k]
    assert len(owner_keys) == 1 and server._rate_limiter._hits[owner_keys[0]] == 25
    assert list(server._rate_limiter._foreign) == [owner_keys[0] + "|foreign"]
    assert server._rate_limiter._foreign[owner_keys[0] + "|foreign"] == 1000


def test_rotating_the_origin_buys_no_budget(door, monkeypatch):
    """F1 of the review: one foreign bucket per Origin value let a client rotating the header
    multiply its budget (~1025x). Now all foreign traffic of one address and credential shares
    one bucket, whatever the Origin or Sec-Fetch-Site says."""
    from reforge import server

    c = door()
    _limit(monkeypatch, 20)
    codes = [c.get("/api/projects", headers={"Origin": f"http://127.0.0.1:{10000 + i}"})
             .status_code for i in range(2000)]
    assert sum(1 for x in codes if x != 429) == 20
    assert server._rate_limiter._foreign == {"127.0.0.1|anon|foreign": 2000}
    _limit(monkeypatch, 20)
    server._rate_limiter._foreign.clear()
    codes = [c.get("/api/projects", headers={"Sec-Fetch-Site": f"cross-site-{i}"}).status_code
             for i in range(1000)]
    codes += [c.get("/api/projects", headers={"Sec-Fetch-Site": site}).status_code
              for site in ("same-site", "cross-site") * 500]
    assert sum(1 for x in codes if x != 429) == 20
    assert server._rate_limiter._foreign == {"127.0.0.1|anon|foreign": 2000}
    assert not server._rate_limiter._hits                  # nothing reached the owner table


def test_rotating_the_origin_does_not_grow_the_audit(door, recorded, monkeypatch):
    """F1's audit side: each admitted request a session-only route refuses writes one
    `authz.denied`; with the budget no longer multiplied by rotation, those writes are bounded
    by the limit."""
    events, _clock = recorded
    hostile = _session_client(door)                    # the ambient cookie, no check value
    _limit(monkeypatch, 20)
    codes = [hostile.get("/api/projects/p1/raw-export",
                         headers={"Origin": f"http://127.0.0.1:{10000 + i}"}).status_code
             for i in range(2000)]
    assert codes.count(429) == 1980
    denied = [kw for action, kw in events if action == "authz.denied"]
    assert 0 < len(denied) <= 20


def test_an_origin_less_cross_site_get_is_foreign_by_sec_fetch_site(door, monkeypatch):
    """An `<img>` or `<script>` GET carries no Origin, only `Sec-Fetch-Site`; with loopback
    trusted the SPA is `anon`, so the same flood would hit it through `anon`."""
    monkeypatch.setattr(config, "AUTH_TRUST_LOCALHOST", True)
    spa = door()
    _limit(monkeypatch, 10)
    codes = [spa.get("/api/projects", headers={"Sec-Fetch-Site": site}).status_code
             for site in ("same-site", "cross-site") * 50]
    assert codes.count(429) == 90
    assert spa.get("/api/projects").status_code == 200
    assert spa.get("/api/projects", headers={"Sec-Fetch-Site": "same-origin"}).status_code == 200


def test_a_session_cookie_without_its_check_value_and_no_browser_signal_is_foreign(
        door, monkeypatch):
    """F2 of the review: over plain HTTP on a LAN address the browser sends no `Sec-Fetch-*`,
    so an `<img>` GET from another port carries the cookie and no header at all. It cannot set
    `X-Retrace-Session`, so a session without its check value and without any browser signal
    draws from the foreign bucket; the SPA's fetches carry the check value and stay owner."""
    from reforge import browser_session, server

    spa = _spa_client(door)
    img = door()
    img.cookies.set(browser_session.COOKIE, spa.cookies.get(browser_session.COOKIE))
    _limit(monkeypatch, 10)
    codes = [img.get("/api/projects").status_code for _ in range(100)]
    assert codes.count(429) == 90
    for _ in range(9):
        assert spa.get("/api/projects").status_code == 200
    # A wrong check value is no check value.
    assert img.get("/api/projects",
                   headers={browser_session.CHECK_HEADER: "wrong"}).status_code == 429
    # With `Sec-Fetch-Site: same-origin` the browser vouches: the SPA's EventSource and
    # window.open exports on a trustworthy URL stay owner without the header.
    assert img.get("/api/projects", headers={"Sec-Fetch-Site": "same-origin"}).status_code == 200
    assert len(server._rate_limiter._hits) == 1 and len(server._rate_limiter._foreign) == 1


def test_the_origin_class_of_each_kind_of_request(door):
    """No Origin and no Sec-Fetch-Site (and no session): the owner class, so a non-browser
    client keeps exactly the key it had. An empty Origin is absent, as in `_origin_allowed`."""
    from types import SimpleNamespace

    from reforge import browser_session, server

    def req(headers, cookies=None):
        return SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"),
                               headers={"host": "127.0.0.1:8000", **headers},
                               cookies=cookies or {})

    oc = server._origin_class
    assert oc(req({})) == "" and server._rate_key(req({})) == "127.0.0.1|anon"
    assert oc(req({"sec-fetch-site": "same-origin"})) == ""
    assert oc(req({"sec-fetch-site": "None"})) == ""
    assert oc(req({"origin": "http://127.0.0.1:8000"})) == ""
    # Origin decides alone when present.
    assert oc(req({"origin": "http://127.0.0.1:8000", "sec-fetch-site": "cross-site"})) == ""
    assert oc(req({"origin": "http://127.0.0.1:9999", "sec-fetch-site": "same-origin"})) \
        == "origin:http://127.0.0.1:9999"
    assert oc(req({"origin": "null"})) == "origin:null"
    assert oc(req({"origin": "HTTPS://Evil.example"})) == "origin:https://evil.example"
    assert len(oc(req({"origin": "https://" + "a" * 500}))) == 7 + 120
    # F3: an empty Origin is absent: Sec-Fetch-Site decides, else the owner class.
    assert oc(req({"origin": ""})) == ""
    assert oc(req({"origin": "", "sec-fetch-site": "cross-site"})) == "sec-fetch-site:cross-site"
    assert oc(req({"sec-fetch-site": "same-site"})) == "sec-fetch-site:same-site"
    # The rate key never carries the origin: one foreign bucket per address and credential.
    assert server._rate_key(req({"origin": "https://evil.example"})) == "127.0.0.1|anon|foreign"
    assert server._rate_key(req({"origin": "https://other.example"})) == "127.0.0.1|anon|foreign"
    # The session check-value rule applies only with no browser signal.
    sid, check = browser_session.create()
    jar = {browser_session.COOKIE: sid}
    cred = server._verified_credential(req({}, jar))
    assert oc(req({}, jar), cred) == "session-without-check"
    assert server._rate_key(req({}, jar)) == f"127.0.0.1|{cred}|foreign"
    assert oc(req({browser_session.CHECK_HEADER: check}, jar), cred) == ""
    assert server._rate_key(req({browser_session.CHECK_HEADER: check}, jar)) == f"127.0.0.1|{cred}"
    assert oc(req({"sec-fetch-site": "same-origin"}, jar), cred) == ""
    assert oc(req({"origin": "http://127.0.0.1:8000"}, jar), cred) == ""


def test_a_configured_cors_origin_is_the_owner_class(monkeypatch):
    """A UI the operator deliberately serves elsewhere (`CORS_ALLOW_ORIGINS`) is the SPA."""
    from types import SimpleNamespace

    from reforge import server

    monkeypatch.setattr(config, "CORS_ALLOW_ORIGINS", ["https://ui.example"])
    r = SimpleNamespace(headers={"host": "api.example", "origin": "https://ui.example",
                                 "sec-fetch-site": "cross-site"})
    assert server._origin_class(r) == ""
    r.headers["origin"] = "https://ui.example.evil"
    assert server._origin_class(r) == "origin:https://ui.example.evil"


def test_foreign_key_state_is_bounded_and_overflow_is_foreign_only():
    """Foreign keys are one per address and credential, so bounded like owner keys; past
    `max_foreign_keys` they share a foreign-only overflow, never an owner bucket."""
    from reforge.server import _RateLimiter

    limiter = _RateLimiter(max_keys=4, max_foreign_keys=3, clock=lambda: 6000.0)
    for i in range(1000):
        limiter.allow(f"10.0.{i // 250}.{i % 250}|anon|foreign", 5, foreign=True)
    assert len(limiter._foreign) == 4
    assert limiter._foreign[_RateLimiter.FOREIGN_OVERFLOW] == 1000 - 3
    assert not limiter._hits
    assert limiter.allow("10.9.9.9|anon", 5)               # the owner table is untouched
    assert not limiter.allow("10.9.9.10|anon|foreign", 5, foreign=True)   # spent overflow
    limiter.clock = lambda: 6060.0                         # a window roll clears both tables
    assert limiter.allow("10.9.9.10|anon|foreign", 5, foreign=True)
    assert len(limiter._foreign) == 1 and not limiter._hits


# --------------------------------------------------------------------------- per-kind audit cap
def test_sibling_origins_cannot_spend_the_global_cap_for_a_token_refusal(monkeypatch):
    """The residual: 12 sibling origins x 5 (each within the per-origin cap) filled the global
    60/min, so a genuine token refusal from a cross-site attacker afterwards was only counted.
    The session kind now stops at `max_per_kind` (40), leaving room for token and harness."""
    from reforge import server

    clock = [6000.0]
    monkeypatch.setattr(server.time, "time", lambda: clock[0])
    agg = server._CrossOriginAudit()
    results = [agg.note(f"https://s{i}.example.com", "session:x")
               for i in range(12) for _ in range(5)]
    assert sum(1 for r in results if r["verified"]) == 40
    assert agg._carry["verified_over_cap"] == 20 and agg._carry["verified_over_kind_cap"] == 20
    token = agg.note("https://evil.example", "token")
    assert token["verified"] == {"origin": "https://evil.example", "credential": "token"}
    assert agg.note("https://evil2.example", "harness")["verified"] is not None
    clock[0] += 60
    flushed = agg.flush()
    assert flushed["earlier"]["verified_over_kind_cap"] == 20
    assert flushed["earlier"]["verified_over_origin_cap"] == 0


def test_sibling_floods_leave_a_token_refusal_at_once_through_the_server(door, recorded):
    events, _clock = recorded
    signed_in = _session_client(door)
    for i in range(12):
        for _ in range(5):
            signed_in.post("/api/projects", json={"name": "x"},
                           headers={"Origin": f"https://s{i}.example.com",
                                    "Sec-Fetch-Site": "same-site"})
    owner = door(token=config.AUTH_TOKEN)
    owner.post("/api/projects", json={"name": "x"}, headers={"Origin": "https://evil.example"})
    at_once = [kw for kw in _denied(events) if not kw.get("aggregate")]
    assert len(at_once) == 41
    assert at_once[-1]["credential"] == "token" and at_once[-1]["origin"] == "https://evil.example"


def test_the_entries_per_minute_bound_holds_under_origin_rotation(monkeypatch):
    """10,000 rotated origins over every credential kind and both same-site flags: per minute at
    most `max_verified` (60) at-once entries plus one aggregate; the per-kind cap holds; state
    stays bounded."""
    from reforge import server

    clock = [6000.0]
    monkeypatch.setattr(server.time, "time", lambda: clock[0])
    agg = server._CrossOriginAudit()
    kinds = ("session:a", "session:b", "token", "harness", "", "bearer")
    per_minute = []
    for minute in range(3):
        written, by_kind = 0, {}
        for i in range(10_000):
            kind = kinds[i % len(kinds)]
            notes = agg.note(f"https://r{minute}-{i}.example", kind, same_site=bool(i % 4 == 0))
            if notes["verified"]:
                written += 1
                k = notes["verified"]["credential"]
                by_kind[k] = by_kind.get(k, 0) + 1
            if notes["aggregate"]:
                written += 1
            assert len(agg._per_origin) <= agg.max_verified
            assert set(agg._per_kind) <= set(server._CrossOriginAudit.AUDITED_AT_ONCE)
        assert written <= agg.max_verified + 1
        assert all(n <= agg.max_per_kind for n in by_kind.values()), by_kind
        assert by_kind.get("token", 0) > 0 and by_kind.get("harness", 0) > 0
        per_minute.append(written)
        clock[0] += 60
    assert per_minute == [61, 61, 61]
    assert len(agg._same_site_seen) <= agg.max_same_site_origins
    assert len(agg._carry["origins"]) <= agg.max_origins + 1
    # The per-kind cap never exceeds the global one: the global stays the hard bound.
    assert server._CrossOriginAudit(max_verified=10).max_per_kind == 10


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
