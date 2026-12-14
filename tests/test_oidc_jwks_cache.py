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
    """Stands in for urlopen: serves `self.keys` as the JWK set and counts the fetches."""

    def __init__(self, keys):
        self.keys = list(keys)
        self.calls = 0
        self.fail = False

    def __call__(self, request, timeout=None, context=None):
        from urllib.error import URLError

        assert getattr(request, "full_url", "") == JWKS, request
        self.calls += 1
        if self.fail:
            raise URLError("connection refused (mocked)")
        return io.BytesIO(json.dumps({"keys": self.keys}).encode())


@pytest.fixture
def fetch(monkeypatch):
    import jwt.jwks_client as jc

    idp._reset_caches()
    f = _Fetcher([_jwk(_KEY_A, "a")])
    monkeypatch.setattr(jc.urllib.request, "urlopen", f)
    clock = [1000.0]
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
    fetch.fail = True
    token = _token(_KEY_A, "a")
    for _ in range(100):
        with pytest.raises(idp.AuthenticationError):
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
