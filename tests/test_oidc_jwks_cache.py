"""OIDC bearer verification keeps one JWKS client per issuer (batch 11).

A PyJWKClient used to be built per request, so every bearer request fetched the JWKS
synchronously (on the event loop, from the API middleware): a request flood became outbound
traffic. Now the key set is cached per (issuer, jwks_uri), an unknown `kid` refreshes it at most
once per interval, and a failed fetch backs off. The fetch is mocked at `urlopen`, below
PyJWKClient, so its own JWK-set cache is what is exercised; nothing leaves the machine.
"""
from __future__ import annotations

import io
import json
import time

import pytest

jwt = pytest.importorskip("jwt")
pytest.importorskip("cryptography")

from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from jwt.algorithms import RSAAlgorithm  # noqa: E402

from reforge import identity_providers as idp  # noqa: E402

ISSUER = "https://issuer.test"
JWKS = "https://issuer.test/jwks"
AUD = "retrace-api"


def _rsa():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


_KEY_A = _rsa()
_KEY_B = _rsa()


def _jwk(private, kid):
    d = RSAAlgorithm.to_jwk(private.public_key(), as_dict=True)
    d.update({"kid": kid, "use": "sig", "alg": "RS256"})
    return d


def _token(private, kid, **over):
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": AUD, "sub": "alice", "exp": now + 300, "iat": now}
    claims.update(over)
    return jwt.encode(claims, private, algorithm="RS256", headers={"kid": kid})


class _Fetcher:
    """Stands in for urlopen: serves `self.keys` as the JWK set and counts the fetches.
    `fail`: a refused connection; `body`: a raw body to serve instead (e.g. not JSON);
    `hook`: called first with the request (to block, or to record the thread)."""

    def __init__(self, keys):
        self.keys = list(keys)
        self.calls = 0
        self.fail = False
        self.body = None
        self.hook = None

    def __call__(self, request, timeout=None, context=None):
        from urllib.error import URLError

        assert getattr(request, "full_url", "").startswith("https://"), request
        self.calls += 1
        if self.hook:
            self.hook(request)
        if self.fail:
            raise URLError("connection refused (mocked)")
        if self.body is not None:
            return io.BytesIO(self.body)
        return io.BytesIO(json.dumps({"keys": self.keys}).encode())


@pytest.fixture
def fetch(monkeypatch):
    """The mocked fetch, and one fake monotonic clock for ReTrace's limits and for PyJWT's own
    JWK-set cache (`jwt.jwk_set_cache.time.monotonic`, `jwt.api_jwk.time.monotonic`)."""
    from types import SimpleNamespace

    import jwt.api_jwk
    import jwt.jwk_set_cache
    import jwt.jwks_client as jc

    idp._reset_caches()
    f = _Fetcher([_jwk(_KEY_A, "a")])
    monkeypatch.setattr(jc.urllib.request, "urlopen", f)
    clock = [1000.0]
    fake_time = SimpleNamespace(monotonic=lambda: clock[0], time=time.time)
    monkeypatch.setattr(jwt.jwk_set_cache, "time", fake_time)
    monkeypatch.setattr(jwt.api_jwk, "time", fake_time)
    monkeypatch.setattr(idp, "_now", lambda: clock[0])
    f.clock = clock
    yield f
    idp._reset_caches()


def _verify(token):
    return idp.validate_bearer(token, issuer=ISSUER, audience=AUD, jwks_url=JWKS)


def test_a_thousand_verifications_make_one_fetch(fetch):
    token = _token(_KEY_A, "a")
    for _ in range(1000):
        assert _verify(token)["sub"] == "alice"
    assert fetch.calls == 1


def test_an_unknown_kid_refreshes_once_then_is_refused(fetch):
    _verify(_token(_KEY_A, "a"))
    assert fetch.calls == 1
    forged = _token(_KEY_B, "unknown")
    with pytest.raises(idp.AuthenticationError, match="not valid"):
        _verify(forged)
    assert fetch.calls == 2, "one refresh for the unknown kid"
    with pytest.raises(idp.AuthenticationError):
        _verify(forged)
    assert fetch.calls == 2, "refused again without another fetch inside the interval"
    assert _verify(_token(_KEY_A, "a"))["sub"] == "alice", "the known key still works"
    assert fetch.calls == 2


def test_a_flood_of_forged_kids_stays_at_the_refresh_rate_limit(fetch):
    _verify(_token(_KEY_A, "a"))
    for n in range(500):
        with pytest.raises(idp.AuthenticationError):
            _verify(_token(_KEY_B, f"forged-{n}"))
    assert fetch.calls == 2, "one initial fetch and one refresh, not one per forged kid"
    # One more refresh is allowed once the interval has passed, and only one.
    fetch.clock[0] += idp.JWKS_REFRESH_INTERVAL_S
    for n in range(500):
        with pytest.raises(idp.AuthenticationError):
            _verify(_token(_KEY_B, f"again-{n}"))
    assert fetch.calls == 3


def test_a_token_without_a_kid_is_refused_within_the_rate_limit(fetch):
    _verify(_token(_KEY_A, "a"))
    no_kid = jwt.encode({"iss": ISSUER, "aud": AUD, "sub": "x", "exp": int(time.time()) + 60},
                        _KEY_A, algorithm="RS256")
    for _ in range(50):
        with pytest.raises(idp.AuthenticationError):
            _verify(no_kid)
    assert fetch.calls == 2


def test_a_rotated_key_is_accepted_after_the_refresh(fetch):
    _verify(_token(_KEY_A, "a"))
    fetch.keys = [_jwk(_KEY_A, "a"), _jwk(_KEY_B, "b")]      # the provider publishes key b
    assert _verify(_token(_KEY_B, "b"))["sub"] == "alice"
    assert fetch.calls == 2
    for _ in range(100):
        _verify(_token(_KEY_B, "b"))
        _verify(_token(_KEY_A, "a"))
    assert fetch.calls == 2, "both keys served from the refreshed set"


def test_a_key_signed_with_the_wrong_private_key_is_refused(fetch):
    """The kid names key a, the signature is key b's: the cache changes nothing about it."""
    with pytest.raises(idp.AuthenticationError):
        _verify(_token(_KEY_B, "a"))
    assert fetch.calls == 1


@pytest.mark.parametrize("over", [
    {"aud": "another-api"}, {"iss": "https://evil.test"}, {"exp": int(time.time()) - 3600},
])
def test_verification_strictness_is_unchanged(fetch, over):
    _verify(_token(_KEY_A, "a"))
    with pytest.raises(idp.AuthenticationError):
        _verify(_token(_KEY_A, "a", **over))


def test_a_missing_sub_is_refused(fetch):
    now = int(time.time())
    token = jwt.encode({"iss": ISSUER, "aud": AUD, "exp": now + 60}, _KEY_A, algorithm="RS256",
                       headers={"kid": "a"})
    with pytest.raises(idp.AuthenticationError):
        _verify(token)


def test_an_hs256_token_is_refused(fetch):
    """Algorithm confusion: an HMAC token keyed with anything never verifies."""
    token = jwt.encode({"iss": ISSUER, "aud": AUD, "sub": "x", "exp": int(time.time()) + 60},
                       "secret-key-of-at-least-32-bytes-long!!", algorithm="HS256",
                       headers={"kid": "a"})
    with pytest.raises(idp.AuthenticationError):
        _verify(token)


def test_a_failing_fetch_backs_off(fetch):
    """An unreachable JWKS endpoint is the provider's problem (503), not a bad credential."""
    fetch.fail = True
    token = _token(_KEY_A, "a")
    for _ in range(100):
        with pytest.raises(idp.IdentityProviderUnavailable):
            _verify(token)
    assert fetch.calls == 1, "an unreachable JWKS endpoint is not contacted per request"
    fetch.clock[0] += idp.JWKS_FAILURE_BACKOFF_S
    fetch.fail = False
    assert _verify(token)["sub"] == "alice"
    assert fetch.calls == 2


def test_the_cache_is_per_issuer_and_bounded(fetch, monkeypatch):
    monkeypatch.setattr(idp, "JWKS_CACHE_MAX", 3)
    for n in range(10):
        idp._issuer_keys(f"https://issuer-{n}.test", JWKS)
    assert len(idp._key_sets) == 3
    assert list(idp._key_sets) == [(f"https://issuer-{n}.test", JWKS) for n in (7, 8, 9)]
    a = idp._issuer_keys(ISSUER, JWKS)
    assert idp._issuer_keys(ISSUER, JWKS) is a


def test_discovery_is_cached_and_its_failure_backs_off(fetch, monkeypatch):
    calls = []

    def discover(issuer):
        calls.append(issuer)
        if len(calls) == 1:
            raise idp.IdentityProviderUnavailable("could not reach the identity provider (mock)")
        return JWKS

    monkeypatch.setattr(idp, "_discover_jwks_url", discover)
    token = _token(_KEY_A, "a")
    for _ in range(20):
        with pytest.raises(idp.IdentityProviderUnavailable, match="could not reach"):
            idp.validate_bearer(token, issuer=ISSUER, audience=AUD)
    assert len(calls) == 1
    fetch.clock[0] += idp.JWKS_FAILURE_BACKOFF_S
    for _ in range(200):
        assert idp.validate_bearer(token, issuer=ISSUER, audience=AUD)["sub"] == "alice"
    assert len(calls) == 2 and fetch.calls == 1
    fetch.clock[0] += idp.JWKS_LIFESPAN_S
    idp.validate_bearer(token, issuer=ISSUER, audience=AUD)
    assert len(calls) == 3, "discovery is fetched again after the lifespan"


def test_resolve_maps_a_cached_verification_to_a_principal(fetch, monkeypatch):
    from types import SimpleNamespace

    cfg = SimpleNamespace(DEPLOYMENT_PROFILE="team", IDENTITY_PROVIDER="oidc_bearer",
                          OIDC_ISSUER=ISSUER, OIDC_AUDIENCE=AUD, OIDC_JWKS_URL=JWKS,
                          OIDC_ROLES_CLAIM="roles", OIDC_ROLE_MAP={"sec": "analyst"},
                          OIDC_DEFAULT_ROLE="")
    req = SimpleNamespace(headers={"authorization": "Bearer " + _token(_KEY_A, "a",
                                                                      roles=["sec"])})
    for _ in range(50):
        p = idp.resolve(req, cfg)
        assert p.subject == "alice" and p.auth_method == "oidc_bearer"
    assert fetch.calls == 1


# ------------------------------------------------------------------------- fix round (batch 11)
def test_a_non_json_body_backs_off_like_any_other_failure(fetch):
    """A 200 that is not JSON used to escape the backoff: every request refetched."""
    fetch.body = b"<html>maintenance</html>"
    token = _token(_KEY_A, "a")
    for _ in range(200):
        with pytest.raises(idp.IdentityProviderUnavailable):
            _verify(token)
    assert fetch.calls == 1
    fetch.clock[0] += idp.JWKS_FAILURE_BACKOFF_S
    fetch.body = None
    assert _verify(token)["sub"] == "alice" and fetch.calls == 2


@pytest.mark.parametrize("body", [b'["not", "an", "object"]', b'{"keys": []}', b"{\"keys\": ["])
def test_other_malformed_sets_back_off_too(fetch, body):
    fetch.body = body
    for _ in range(50):
        with pytest.raises(idp.IdentityProviderUnavailable):
            _verify(_token(_KEY_A, "a"))
    assert fetch.calls == 1


def test_a_failed_refresh_does_not_lock_out_valid_tokens(fetch):
    good = _token(_KEY_A, "a")
    assert _verify(good)["sub"] == "alice"
    fetch.fail = True
    with pytest.raises(idp.AuthenticationError):
        _verify(_token(_KEY_B, "forged"))           # the refresh fails: the kid stays unknown
    assert fetch.calls == 2
    for _ in range(100):
        assert _verify(good)["sub"] == "alice", "the cached set still answers while backing off"
    assert fetch.calls == 2


def test_a_withdrawn_key_is_refused_once_the_set_expires(fetch):
    """The bound on a withdrawn key: accepted until the set's lifespan ends, refused after."""
    token = _token(_KEY_A, "a")
    _verify(token)
    t0 = fetch.clock[0]
    fetch.keys = [_jwk(_KEY_B, "b")]                  # the provider withdraws key a
    fetch.clock[0] = t0 + 299
    assert _verify(token)["sub"] == "alice"
    assert fetch.calls == 1
    fetch.clock[0] = t0 + 301
    with pytest.raises(idp.AuthenticationError):
        _verify(token)
    assert fetch.calls >= 2


# ---------------------------------------------------------------------- off the event loop
def _cfg(**over):
    from types import SimpleNamespace

    base = dict(DEPLOYMENT_PROFILE="team", IDENTITY_PROVIDER="oidc_bearer", OIDC_ISSUER=ISSUER,
                OIDC_AUDIENCE=AUD, OIDC_JWKS_URL=JWKS, OIDC_ROLES_CLAIM="roles",
                OIDC_ROLE_MAP={}, OIDC_DEFAULT_ROLE="")
    base.update(over)
    return SimpleNamespace(**base)


def _req(token):
    from types import SimpleNamespace

    return SimpleNamespace(headers={"authorization": "Bearer " + token})


def test_a_cache_miss_runs_off_the_loop_and_a_hit_on_it(fetch, monkeypatch):
    import asyncio
    import threading

    fetch_threads = []
    fetch.hook = lambda request: fetch_threads.append(threading.get_ident())
    resolved_in = []
    real = idp.resolve

    def spy(request, cfg):
        resolved_in.append((threading.get_ident(), idp._fetch_allowed.get()))
        return real(request, cfg)

    monkeypatch.setattr(idp, "resolve", spy)
    token = _token(_KEY_A, "a")

    async def main():
        loop_thread = threading.get_ident()
        first = await idp.resolve_async(_req(token), _cfg())
        second = await idp.resolve_async(_req(token), _cfg())
        return loop_thread, first, second

    loop_thread, first, second = asyncio.run(main())
    assert first.subject == second.subject == "alice"
    assert fetch.calls == 1 and fetch_threads and fetch_threads[0] != loop_thread
    # Miss: tried on the loop without fetching, then fetched in a worker. Hit: on the loop only.
    assert resolved_in[0] == (loop_thread, False)
    assert resolved_in[1][0] != loop_thread and resolved_in[1][1] is True
    assert resolved_in[2] == (loop_thread, False) and len(resolved_in) == 3


def test_a_forged_kid_flood_is_answered_on_the_loop(fetch, monkeypatch):
    import asyncio

    _verify(_token(_KEY_A, "a"))
    with pytest.raises(idp.AuthenticationError):
        _verify(_token(_KEY_B, "forged-0"))           # uses the one refresh
    calls_before = fetch.calls

    async def main():
        for n in range(200):
            with pytest.raises(idp.AuthenticationError):
                await idp.resolve_async(_req(_token(_KEY_B, f"forged-{n + 1}")), _cfg())

    monkeypatch.setattr(idp, "_fetch_limiter", lambda: (_ for _ in ()).throw(
        AssertionError("a forged kid within the limit needs no thread")))
    asyncio.run(main())
    assert fetch.calls == calls_before


def test_the_fetch_limiter_bounds_concurrent_fetches(fetch, monkeypatch):
    """Fetches for distinct issuers (no shared lock) run at most JWKS_FETCH_THREADS at once;
    a miss that finds every fetch thread busy is answered 503, not queued."""
    import asyncio
    import threading

    monkeypatch.setattr(idp, "JWKS_FETCH_THREADS", 2)
    release = threading.Event()
    active, peak = [0], [0]
    guard = threading.Lock()

    def hook(request):
        with guard:
            active[0] += 1
            peak[0] = max(peak[0], active[0])
        release.wait(5)
        with guard:
            active[0] -= 1

    fetch.hook = hook

    async def one(n):
        issuer = f"https://issuer-{n}.test"
        cfg = _cfg(OIDC_ISSUER=issuer, OIDC_JWKS_URL=f"{issuer}/jwks")
        token = jwt.encode({"iss": issuer, "aud": AUD, "sub": f"u{n}",
                            "exp": int(time.time()) + 60}, _KEY_A, algorithm="RS256",
                           headers={"kid": "a"})
        try:
            return (await idp.resolve_async(_req(token), cfg)).subject
        except idp.IdentityProviderUnavailable:
            return "503"

    async def main():
        tasks = [asyncio.create_task(one(n)) for n in range(6)]
        await asyncio.sleep(0.3)
        release.set()
        return await asyncio.gather(*tasks)

    results = asyncio.run(main())
    assert peak[0] == 2, peak
    assert sorted(r for r in results if r != "503") == ["u0", "u1"]
    assert results.count("503") == 4


def test_a_request_behind_a_slow_fetch_gets_503_not_a_queue(fetch, monkeypatch):
    import threading

    monkeypatch.setattr(idp, "JWKS_LOCK_WAIT_S", 0.2)
    release = threading.Event()
    fetch.hook = lambda request: release.wait(5)
    token = _token(_KEY_A, "a")
    first = threading.Thread(target=lambda: _verify(token))
    first.start()
    time.sleep(0.1)
    start = time.monotonic()
    with pytest.raises(idp.IdentityProviderUnavailable, match="busy"):
        _verify(token)
    assert time.monotonic() - start < 2
    release.set()
    first.join(5)
    assert fetch.calls == 1
    assert _verify(token)["sub"] == "alice"


# ------------------------------------------------------------------------------ discovery
def test_discovery_is_single_flight(fetch, monkeypatch):
    import threading

    calls = []
    gate = threading.Event()

    def discover(issuer):
        calls.append(issuer)
        gate.wait(2)
        return JWKS

    monkeypatch.setattr(idp, "_discover_jwks_url", discover)
    out = []
    threads = [threading.Thread(target=lambda: out.append(idp._jwks_url_for(ISSUER)))
               for _ in range(8)]
    for t in threads:
        t.start()
    time.sleep(0.2)
    gate.set()
    for t in threads:
        t.join(5)
    assert calls == [ISSUER] and out == [JWKS] * 8


@pytest.mark.parametrize("issuer,discovered,why", [
    ("http://issuer.test", "https://issuer.test/jwks", "https"),
    ("https://issuer.test", "http://issuer.test/jwks", "https"),
    ("https://issuer.test", "https://keys.elsewhere.test/jwks", "issuer's host"),
])
def test_a_shared_install_checks_the_discovered_jwks_uri(fetch, monkeypatch, issuer, discovered,
                                                         why):
    monkeypatch.setattr(idp, "_discover_jwks_url", lambda i: discovered)
    with pytest.raises(idp.IdentityProviderUnavailable, match=why):
        idp.resolve(_req(_token(_KEY_A, "a", iss=issuer)),
                    _cfg(OIDC_ISSUER=issuer, OIDC_JWKS_URL=""))
    assert fetch.calls == 0


def test_the_workstation_profile_may_use_another_jwks_host(fetch, monkeypatch):
    other = "https://keys.elsewhere.test/jwks"
    monkeypatch.setattr(idp, "_discover_jwks_url", lambda i: other)
    p = idp.resolve(_req(_token(_KEY_A, "a")),
                    _cfg(DEPLOYMENT_PROFILE="workstation", OIDC_JWKS_URL=""))
    assert p.subject == "alice" and fetch.calls == 1



# ------------------------------------------------------------------------------ explicit JWKS URL
@pytest.mark.parametrize("url", ["http://keys.elsewhere.test/jwks", "ftp://issuer.test/jwks",
                                 "keys.elsewhere.test/jwks", "https:///jwks"])
def test_a_shared_install_refuses_an_explicit_jwks_url_that_is_not_https(fetch, url):
    """Batch 13: an explicitly configured oidc_jwks_url used to be fetched unchecked. Off the
    workstation profile it must be https with a host, checked before any fetch."""
    with pytest.raises(idp.IdentityProviderUnavailable, match="oidc_jwks_url"):
        idp.resolve(_req(_token(_KEY_A, "a")), _cfg(OIDC_JWKS_URL=url))
    assert fetch.calls == 0


def test_an_explicit_jwks_url_may_be_on_another_host_than_the_issuers(fetch):
    p = idp.resolve(_req(_token(_KEY_A, "a")),
                    _cfg(OIDC_JWKS_URL="https://keys.elsewhere.test/jwks"))
    assert p.subject == "alice" and fetch.calls == 1


def test_the_workstation_profile_may_use_an_explicit_http_jwks_url(monkeypatch):
    seen = []

    class _Keys:
        def __init__(self, url, lifespan=None):
            seen.append(url)
            self.lifespan = float(lifespan)

        def signing_key(self, kid, allow_fetch=True):
            raise idp.IdentityProviderUnavailable("stop here (test)")

    monkeypatch.setattr(idp, "_IssuerKeys", _Keys)
    idp._reset_caches()
    try:
        with pytest.raises(idp.IdentityProviderUnavailable, match="stop here"):
            idp.resolve(_req(_token(_KEY_A, "a")),
                        _cfg(DEPLOYMENT_PROFILE="workstation",
                             OIDC_JWKS_URL="http://localhost:8080/jwks"))
    finally:
        idp._reset_caches()
    assert seen == ["http://localhost:8080/jwks"], "the explicit URL was not used as given"

# ------------------------------------------------------------------------------ the 503 body
def test_the_503_body_does_not_echo_the_provider_detail(monkeypatch, tmp_path):
    """Pre-existing leak: the body carried the well-known URL and the exception text."""
    from fastapi.testclient import TestClient

    from reforge import config
    from reforge.server import app

    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "oidc_bearer")
    monkeypatch.setattr(config, "OIDC_ISSUER", "https://idp.internal.test")
    monkeypatch.setattr(config, "OIDC_AUDIENCE", AUD, raising=False)
    monkeypatch.setattr(config, "OIDC_JWKS_URL", "", raising=False)

    def down(issuer):
        raise idp.IdentityProviderUnavailable(
            "could not reach the identity provider at "
            "https://idp.internal.test/.well-known/openid-configuration: secret-detail")

    monkeypatch.setattr(idp, "_discover_jwks_url", down)
    idp._reset_caches()
    try:
        with TestClient(app) as c:
            c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN,
                              "Authorization": "Bearer " + _token(_KEY_A, "a")})
            r = c.get("/api/projects")
    finally:
        idp._reset_caches()
    assert r.status_code == 503, r.status_code
    assert "idp.internal.test" not in r.text and "secret-detail" not in r.text
    assert "identity_provider_unavailable" in r.text


# ------------------------------------------------------------------------- oidc_jwks_ttl_s (batch 14)
def test_a_withdrawn_key_stops_working_after_the_configured_lifetime(fetch):
    """A key the provider withdraws stays trusted until the cached set expires: revoking a key
    already cached needs a refetch. `oidc_jwks_ttl_s` sets how soon that refetch happens."""
    token = _token(_KEY_A, "a")
    verify = lambda: idp.validate_bearer(token, issuer=ISSUER, audience=AUD,  # noqa: E731
                                         jwks_url=JWKS, jwks_ttl_s=30)
    assert verify()["sub"] == "alice" and fetch.calls == 1
    fetch.keys = [_jwk(_KEY_B, "b")]                       # the provider withdraws key "a"
    fetch.clock[0] += 29
    assert verify()["sub"] == "alice", "still cached: no refetch inside the lifetime"
    assert fetch.calls == 1
    fetch.clock[0] += 2                                    # past the lifetime (PyJWT: strictly)
    with pytest.raises(idp.AuthenticationError):
        verify()
    assert fetch.calls == 2, "the expired set was fetched again and no longer has the key"


def test_the_default_lifetime_is_unchanged(fetch):
    token = _token(_KEY_A, "a")
    _verify(token)
    fetch.keys = [_jwk(_KEY_B, "b")]
    fetch.clock[0] += idp.JWKS_LIFESPAN_S - 1
    assert _verify(token)["sub"] == "alice" and fetch.calls == 1
    assert idp.JWKS_LIFESPAN_S == 300.0


def test_a_shortened_lifetime_applies_to_a_set_already_cached(fetch):
    """The entry made under 300 s is replaced when the lifetime changes, so a key withdrawn
    meanwhile is not trusted for the rest of the old lifetime."""
    token = _token(_KEY_A, "a")
    _verify(token)
    fetch.keys = [_jwk(_KEY_B, "b")]
    fetch.clock[0] += 60
    with pytest.raises(idp.AuthenticationError):
        idp.validate_bearer(token, issuer=ISSUER, audience=AUD, jwks_url=JWKS, jwks_ttl_s=30)
    assert fetch.calls == 2


@pytest.mark.parametrize("value,expected", [
    (None, 300.0), (30, 30.0), (3600, 3600.0), ("120", 120.0), (29, 30.0), (3601, 30.0),
    (0, 30.0), (-5, 30.0), ("soon", 30.0), (True, 30.0), (float("nan"), 30.0)])
def test_the_lifetime_is_bounded_where_it_is_used(value, expected):
    assert idp.jwks_lifespan(value) == expected


def test_resolve_passes_the_configured_lifetime(fetch):
    from types import SimpleNamespace

    cfg = SimpleNamespace(DEPLOYMENT_PROFILE="team", IDENTITY_PROVIDER="oidc_bearer",
                          OIDC_ISSUER=ISSUER, OIDC_AUDIENCE=AUD, OIDC_JWKS_URL=JWKS,
                          OIDC_ROLES_CLAIM="roles", OIDC_ROLE_MAP={}, OIDC_DEFAULT_ROLE="",
                          OIDC_JWKS_TTL_S=45)
    req = SimpleNamespace(headers={"authorization": "Bearer " + _token(_KEY_A, "a")})
    idp.resolve(req, cfg)
    with idp._cache_lock:
        assert [e.lifespan for e in idp._key_sets.values()] == [45.0]
